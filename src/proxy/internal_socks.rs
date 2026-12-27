//! 内部临时 SOCKS5: 仅绑回环 + **一次性随机凭据**, 供**进程内消费者** (当前是 geo 下载)
//! 经隧道出网, 不依赖用户配置任何 socks/mixed 入站。
//!
//! 背景: geo `via: proxy` 要经隧道下载 (中国直连 GitHub 被墙), 但透明网关模式下没有 socks
//! 入站, 此前只能自连用户的 socks 入站 (还得过其认证, 见 brain unified-outbound-stream 记的
//! auth bug)。这里进程内自动起一个 SOCKS, reqwest 用它当代理 —— TLS/重定向/HTTP 全复用
//! reqwest, 我们只提供"经隧道拨号"。用户看不见、不用配, 等价于 sing-box 的 download_detour。
//!
//! 路由: 复用 handler::handle_client —— 每个 CONNECT 走**完整路由** (router 按规则选出站),
//! 所以 geo 仍受路由规则控制 (可让 geo 走特定出站), 不写死某条隧道。
//!
//! 认证: 每次 bind 生成一次性随机密码 (ring SystemRandom), URL 形如
//! `socks5h://mirage-geo:<随机>@127.0.0.1:<port>` —— 用 **socks5h** 而不是 socks5,
//! 让 reqwest 把**域名解析也交给 SOCKS5 代理** (经隧道解析), 避免本地 DNS 泄漏/污染。

use std::sync::Arc;

use arc_swap::ArcSwap;
use tokio::net::TcpListener;
use tracing::{info, warn};

use crate::config_watcher::CoreState;

/// 预绑的内部 SOCKS 监听器 + 它的一次性凭据 (serve 时交给 handler 强制认证)。
pub struct InternalSocksListener {
    listener: TcpListener,
    auth: Arc<crate::config::InboundAuth>,
}

impl InternalSocksListener {
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.listener.local_addr()
    }
}

/// 绑一个仅回环的临时端口, 返回 (listener, `socks5h://mirage-geo:<随机密码>@127.0.0.1:port`)。
/// 先绑 (拿到 URL 交给 geo updater), accept 循环等 CoreState 就绪后再由 [`serve`] 起。
///
/// 凭据是**一次性随机**的 (进程生命周期内有效): 回环口虽不可外达, 但本机其他进程/用户
/// 仍可能连上来; 随机密码 + 强制认证确保只有拿到 URL 的进程内消费者能用。
pub async fn bind_loopback() -> anyhow::Result<(InternalSocksListener, String)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();

    // 16 字节随机密码 (hex), 来自 OS CSPRNG; 失败即放弃 (不回退到固定/弱凭据)。
    let mut rand = [0u8; 16];
    use ring::rand::SecureRandom as _;
    ring::rand::SystemRandom::new()
        .fill(&mut rand)
        .map_err(|e| anyhow::anyhow!("SystemRandom failed: {e:?}"))?;
    let password: String = rand.iter().map(|b| format!("{b:02x}")).collect();

    let auth = Arc::new(crate::config::InboundAuth {
        username: "mirage-geo".to_string(),
        password,
    });
    // socks5h: 域名解析也走代理 (经隧道), 不用本地 DNS —— 防泄漏/污染。
    let url = format!(
        "socks5h://{}:{}@127.0.0.1:{port}",
        auth.username, auth.password
    );
    Ok((InternalSocksListener { listener, auth }, url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn bind_loopback_gives_valid_loopback_socks5h_url() {
        let (listener, url) = bind_loopback().await.unwrap();
        // 必须是 socks5h (域名解析交给代理), 且带一次性凭据。
        assert!(
            url.starts_with("socks5h://mirage-geo:"),
            "应是带凭据的 socks5h 回环 URL: {url}"
        );
        let rest = url
            .strip_prefix("socks5h://mirage-geo:")
            .unwrap()
            .to_string();
        let (password, hostport) = rest
            .split_once('@')
            .expect("URL 应含 @ 分隔的凭据");
        assert!(!password.is_empty(), "密码不应为空");
        assert_eq!(
            hostport,
            format!("127.0.0.1:{}", listener.local_addr().unwrap().port())
        );
        // 端口真的在监听: 能 TCP 连上 (未起 accept 循环, 连接进 backlog 即算通)。
        let port = listener.local_addr().unwrap().port();
        let _c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    }

    #[tokio::test]
    async fn bind_loopback_credentials_are_random_each_time() {
        let (_, url1) = bind_loopback().await.unwrap();
        let (_, url2) = bind_loopback().await.unwrap();
        let pw = |u: &String| u.split_once(':').unwrap().1.split('@').next().unwrap().to_string();
        assert_ne!(pw(&url1), pw(&url2), "每次 bind 的凭据应随机不同");
    }

    /// serve 必须强制认证: 只报 0x00 (免认证) 的客户端应被回 [0x05, 0xFF] 拒绝。
    #[tokio::test]
    async fn serve_rejects_client_without_credentials() {
        let (listener, _url) = bind_loopback().await.unwrap();
        let addr = listener.local_addr().unwrap();

        // 握手拒绝发生在 state.load() 之前, 用最小 dummy CoreState 即可。
        let router = Arc::new(
            crate::router::RouterEngine::new(
                vec![],
                "direct".to_string(),
                "/nonexistent",
                &std::collections::HashMap::new(),
            )
            .unwrap(),
        );
        let cfg: crate::config::Config = serde_json::from_str(
            r#"{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"routing":{"default_outbound":"direct"}}"#,
        )
        .unwrap();
        let om = Arc::new(crate::proxy::outbound::OutboundManager::new(&cfg).unwrap());
        let state = Arc::new(ArcSwap::from_pointee(CoreState {
            router,
            outbounds: om,
            advanced_dns: None,
            auto_classify: None,
            rate_limiter: Arc::new(crate::proxy::rate_limit::RateLimiter::from_device_profiles(&[])),
        }));
        serve(listener, state);

        let mut cli = tokio::net::TcpStream::connect(addr).await.unwrap();
        cli.write_all(&[0x05, 0x01, 0x00]).await.unwrap(); // 只报 0x00 (我不想认证)
        let mut r = [0u8; 2];
        cli.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [0x05, 0xFF], "免认证客户端必须被拒 (无可接受方法)");
    }
}

/// 起 accept 循环: 每个连接交给标准 socks 入站处理器 (**强制一次性凭据认证**, 走完整路由)。
pub fn serve(listener: InternalSocksListener, state: Arc<ArcSwap<CoreState>>) {
    let tag: Arc<str> = Arc::from("internal-geo");
    info!("内部 geo SOCKS 已就绪 (回环, 一次性凭据认证, 供 via=proxy 经隧道下载)");
    tokio::spawn(async move {
        loop {
            match listener.listener.accept().await {
                Ok((conn, _peer)) => {
                    let st = state.clone();
                    let tg = tag.clone();
                    let au = listener.auth.clone();
                    tokio::spawn(async move {
                        // ebpf/fake_ip 对 geo (真实域名, 经 router 正常解析) 无关, 传 None;
                        // auth 为一次性随机凭据 —— 强制 0x02 用户名/密码认证,
                        // 只有拿到 bind_loopback URL 的进程内消费者能过。
                        crate::proxy::handler::handle_client(conn, st, None, None, Some(au), Some(tg)).await;
                    });
                }
                Err(e) => {
                    warn!("内部 geo SOCKS accept 失败: {e}");
                    // 短暂退避避免忙循环 (罕见: fd 耗尽等)。
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            }
        }
    });
}
