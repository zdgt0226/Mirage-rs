//! Shadowsocks 入站 (链式代理 ②): 网关接受 SS 客户端连接, 解出目标, 经**统一出站接口**
//! (`OutboundNode::connect`) 走路由/隧道出。仅 SIP004 AEAD (SIP022 服务端未实现)。
//!
//! 这是 `connect()` 统一出站流在**数据面**的首个消费者: SS 入 → router 选出站 → connect →
//! 双向 relay。配合 routing 的 `inbound` 条件, 即可实现"SS 入 X → 出站 Y"任意编排。

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

use crate::config_watcher::CoreState;
use crate::proxy::outbound::{Address, OutboundNode, OutStream};
use crate::proxy::shadowsocks::{
    decode_socks_addr, server_handshake, Method, SsReader, SsWriter,
};
use crate::router::RoutingRequest;

/// SS 入站握手 + 首 chunk 的超时: 防慢速/静默客户端占住连接资源 (连上不发数据即拒)。
pub const SS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// 握手阶段的失败方式: 超时 vs 其它错误 (调用方据此区分日志级别)。
enum SsHandshakeErr {
    Timeout,
    Failed(anyhow::Error),
}

/// SS 入站握手阶段: 服务端握手 + 首 chunk 读取, 包在**单个** `timeout` 里。
/// 超时时长由参数传入, 便于单测注入短超时; 生产路径用 [`SS_HANDSHAKE_TIMEOUT`]。
async fn handshake_phase<R, W>(
    read_half: R,
    write_half: W,
    method: Method,
    password: &str,
    timeout: Duration,
) -> Result<(SsReader<R>, SsWriter<W>, Vec<u8>), SsHandshakeErr>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    match tokio::time::timeout(
        timeout,
        async {
            let (mut ssr, ssw) = server_handshake(read_half, write_half, method, password).await?;
            let first = ssr.read_chunk().await?;
            Ok::<_, anyhow::Error>((ssr, ssw, first))
        },
    )
    .await
    {
        Ok(Ok(x)) => Ok(x),
        Ok(Err(e)) => Err(SsHandshakeErr::Failed(e)),
        Err(_) => Err(SsHandshakeErr::Timeout),
    }
}

/// 构造路由请求。独立成纯函数: `source_ip` 必须来自真实 peer (归一 v4-mapped v6),
/// 恒 None 会让 `source_ip_cidr` 设备分流规则静默失效 (审计 P2 修的 bug) —— 单测钉死。
fn build_routing_request<'a>(
    addr: &'a Address,
    peer_ip: Option<std::net::IpAddr>,
    inbound_tag: &'a str,
) -> RoutingRequest<'a> {
    let (dom, ipopt) = match addr {
        Address::Domain(h, _) => (Some(h.as_str()), None),
        Address::Socket(sa) => (None, Some(sa.ip())),
    };
    RoutingRequest {
        domain: dom,
        ip: ipopt,
        port: addr.port(),
        protocol: "tcp",
        source_ip: peer_ip.map(crate::proxy::handler::normalize_peer_ip),
        source_mac: None,
        inbound: Some(inbound_tag),
        process_name: None,
        user: None,
    }
}

/// 处理一条 SS 入站连接。免认证由 SS 协议本身的密钥保证 (解不开 = 拒)。
pub async fn handle_ss_client(
    conn: TcpStream,
    state: Arc<ArcSwap<CoreState>>,
    method: Method,
    password: Arc<str>,
    inbound_tag: Arc<str>,
) {
    let peer = conn.peer_addr().ok();
    conn.set_nodelay(true).ok();
    let (r, w) = conn.into_split();

    // 1. SS 服务端握手 (发下行 salt; 读端懒读客户端上行 salt) + 2. 首个解密 chunk 前缀
    //    (= SOCKS 目标头): 共用一个 deadline, 握手阶段挂住即拒 (见 SS_HANDSHAKE_TIMEOUT)。
    //    有界性 (P0-09): salt 重放拒绝 / 解密失败 / 静默客户端全部被同一 deadline
    //    吸收, 失败即 return 释放连接两半 —— 不存在无界慢速攻击 (slowloris) 挂持。
    let (mut ssr, mut ssw, first) =
        match handshake_phase(r, w, method, &password, SS_HANDSHAKE_TIMEOUT).await {
            Ok(x) => x,
            Err(SsHandshakeErr::Failed(e)) => {
                warn!("SS inbound handshake failed (peer={peer:?}): {e}");
                return;
            }
            Err(SsHandshakeErr::Timeout) => {
                debug!(
                    "SS inbound handshake timed out after {}s (peer={peer:?})",
                    SS_HANDSHAKE_TIMEOUT.as_secs()
                );
                return;
            }
        };
    if first.is_empty() {
        return; // EOF
    }
    let (target, hlen) = match decode_socks_addr(&first) {
        Ok(x) => x,
        Err(e) => {
            warn!("SS inbound invalid target header (peer={peer:?}): {e}");
            return;
        }
    };
    let initial = first[hlen..].to_vec();

    // 3. 路由 → 选出站。source_ip 来自真实 peer (见 build_routing_request)。
    let addr = match Address::parse(&target) {
        Ok(a) => a,
        Err(e) => {
            warn!("SS inbound invalid target `{target}`: {e}");
            return;
        }
    };
    let st = state.load();
    let req = build_routing_request(&addr, peer.map(|a| a.ip()), &inbound_tag);
    let outbound_tag = st.router.route(req);
    let outbound = match st.outbounds.get(&outbound_tag) {
        Some(o) => o.clone(),
        None => {
            warn!("SS inbound: selected outbound `{outbound_tag}` does not exist");
            return;
        }
    };
    drop(st);
    debug!("SS inbound {target} -> outbound [{outbound_tag}]");

    // 4. 经统一出站接口连目标。
    //    ⚠️ Direct 叶子走**带 SSRF 过滤**的连接: SS 入站客户端可指定任意目标, 直连出站若不过滤,
    //    就能借本服务端打回环/内网/云元数据 (SSRF)。connect_smart_filtered 在建连前对每个候选
    //    IP 应用 egress_allowed (拒绝回环/未指定/链路本地/云元数据/本机网卡地址; 域名在解析后
    //    过滤 → 抗 DNS rebinding)。其余叶子类型 (Mirage/WG/SS) 的目标由对端或隧道内解析,
    //    不在本机直连, 不适用此过滤。
    let leaf = outbound.resolve_leaf_active();
    let out = if matches!(&*leaf, OutboundNode::Direct { .. }) {
        match crate::proxy::resolver::connect_smart_filtered(&target, |ip| {
            crate::net_util::egress_allowed(ip, false)
        })
        .await
        {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                OutStream::Direct(s)
            }
            Err(e) => {
                warn!("SS inbound direct outbound connect to {target} blocked/failed: {e}");
                return;
            }
        }
    } else {
        // 已由上方 resolve_leaf_active() 标活跃并选定叶子, 直接用该 leaf 建连, 避免 LoadBalance 等组二次解析不一致。
        match leaf.connect(&addr).await {
            Ok(s) => s,
            Err(e) => {
                warn!("SS inbound via outbound [{outbound_tag}] failed to connect to {target}: {e}");
                return;
            }
        }
    };
    let (mut out_r, mut out_w) = tokio::io::split(out);

    // 首块附带的初始载荷 (我们的 SS 客户端 addr 单独成块 → 通常空; 通用客户端可能带)。
    if !initial.is_empty() && out_w.write_all(&initial).await.is_err() {
        return;
    }

    // 5. 双向 relay: 客户端(解密) ↔ 目标(明文)。
    use std::sync::atomic::{AtomicU64, Ordering};
    use crate::proxy::{idle_timeout, relay_idle, CopyResult, IdleClock, IdleElapsed, DRAIN_IDLE};

    let clock = IdleClock::new();
    let idle = relay_idle();
    let up_progress = AtomicU64::new(initial.len() as u64);
    let down_progress = AtomicU64::new(0);

    let up = async {
        let res = idle_timeout(&clock, idle, async {
            loop {
                match ssr.read_chunk().await {
                    Ok(b) if !b.is_empty() => {
                        out_w.write_all(&b).await?;
                        clock.touch();
                        up_progress.fetch_add(b.len() as u64, Ordering::Relaxed);
                    }
                    Ok(_) => break, // EOF
                    Err(e) => return Err(e),
                }
            }
            out_w.flush().await?;
            out_w.shutdown().await?;
            Ok::<(), std::io::Error>(())
        })
        .await;

        match res {
            Ok(Ok(())) => CopyResult::Finished(up_progress.load(Ordering::Relaxed)),
            Ok(Err(e)) => CopyResult::Err(e),
            Err(IdleElapsed) => CopyResult::Idle,
        }
    };

    let down = async {
        let res = idle_timeout(&clock, idle, async {
            let mut buf = vec![0u8; 16384];
            loop {
                match out_r.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        ssw.write_all(&buf[..n]).await?;
                        clock.touch();
                        down_progress.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) => return Err(e),
                }
            }
            // SsWriter 本身无 shutdown 方法, 取出底层写半程对其 shutdown, 向客户端传递半关闭 (FIN)。
            let mut raw_w = ssw.into_inner();
            raw_w.flush().await?;
            raw_w.shutdown().await?;
            Ok::<(), std::io::Error>(())
        })
        .await;

        match res {
            Ok(Ok(())) => CopyResult::Finished(down_progress.load(Ordering::Relaxed)),
            Ok(Err(e)) => CopyResult::Err(e),
            Err(IdleElapsed) => CopyResult::Idle,
        }
    };

    tokio::pin!(up);
    tokio::pin!(down);

    tokio::select! {
        r = &mut up => match r {
            CopyResult::Err(e) => {
                debug!("SS inbound [{inbound_tag}] uplink error: {e}");
            }
            CopyResult::Idle => {
                debug!("SS inbound [{inbound_tag}] relay idle timeout ({}s)", idle.as_secs_f64());
            }
            CopyResult::Finished(up_n) => {
                if let Err(e) = crate::proxy::drain_wait(&mut down, &down_progress, DRAIN_IDLE).await {
                    debug!("SS inbound [{inbound_tag}] downlink drain error: {e}");
                }
                let down_n = down_progress.load(Ordering::Relaxed);
                debug!("SS inbound [{inbound_tag}] relay completed (up {up_n} down {down_n})");
            }
        },
        r = &mut down => match r {
            CopyResult::Err(e) => {
                debug!("SS inbound [{inbound_tag}] downlink error: {e}");
            }
            CopyResult::Idle => {
                debug!("SS inbound [{inbound_tag}] relay idle timeout ({}s)", idle.as_secs_f64());
            }
            CopyResult::Finished(down_n) => {
                if let Err(e) = crate::proxy::drain_wait(&mut up, &up_progress, DRAIN_IDLE).await {
                    debug!("SS inbound [{inbound_tag}] uplink drain error: {e}");
                }
                let up_n = up_progress.load(Ordering::Relaxed);
                debug!("SS inbound [{inbound_tag}] relay completed (up {up_n} down {down_n})");
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use tokio::net::TcpListener;

    /// 回归 (审计 P2): source_ip 必须来自真实 peer (归一 v4-mapped v6), 不得恒 None ——
    /// 否则 `source_ip_cidr` 设备分流规则静默失效。用真 RouterEngine 钉死路由行为。
    #[test]
    fn source_ip_from_peer_drives_source_ip_cidr_routing() {
        let engine = crate::router::RouterEngine::new(
            vec![crate::router::Rule {
                id: 0,
                mode: "or".into(),
                outbound: "block".into(),
                domain_suffix: vec![],
                domain_keyword: vec![],
                domain_regex: vec![],
                geosite: vec![],
                ip_cidr: vec![],
                geoip: vec![],
                source_ip_cidr: vec!["127.0.0.1/32".parse().unwrap()],
                source_mac: vec![],
                protocol: vec![],
                port: vec![],
                inbound: vec![],
                process_name: vec![],
                user: vec![],
            }],
            "direct".into(),
            "/nonexistent",
            &HashMap::new(),
        )
        .expect("引擎应能构建");
        let addr = Address::parse("example.com:443").unwrap();

        // peer = 127.0.0.1 → 命中 source_ip_cidr 规则 → block
        let req = build_routing_request(&addr, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), "ss-in");
        assert_eq!(req.source_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert_eq!(engine.route(req), "block");

        // v4-mapped v6 (::ffff:127.0.0.1, 双栈 socket 常见) 归一后也必须命中
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let req = build_routing_request(&addr, Some(mapped), "ss-in");
        assert_eq!(
            req.source_ip,
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            "v4-mapped 应归一成 v4"
        );
        assert_eq!(engine.route(req), "block");

        // peer 不在规则段内 → 不命中 → default (direct)
        let req = build_routing_request(&addr, Some("192.0.2.1".parse().unwrap()), "ss-in");
        assert_eq!(engine.route(req), "direct");

        // source_ip 缺失 → 带 source_ip 条件的规则不匹配 (信息缺失不放宽), 落 default
        let req = build_routing_request(&addr, None, "ss-in");
        assert_eq!(req.source_ip, None);
        assert_eq!(engine.route(req), "direct");
    }

    /// 握手超时: 静默客户端 (连上但不发一字节) → 握手阶段在超时后返回, 不挂死。
    #[tokio::test]
    async fn handshake_phase_times_out_on_silent_client() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (conn, _) = listener.accept().await.unwrap();
            let (r, w) = conn.into_split();
            handshake_phase(r, w, Method::Aes256Gcm, "pw", Duration::from_millis(100)).await
        });
        // 客户端连上但一字节不发 (静默客户端), 保持连接。
        let _client = TcpStream::connect(addr).await.unwrap();
        match srv.await.unwrap() {
            Err(SsHandshakeErr::Timeout) => {}
            Ok(_) => panic!("静默客户端必须触发握手超时"),
            Err(SsHandshakeErr::Failed(e)) => panic!("应是超时而非失败: {e}"),
        }
    }
}
