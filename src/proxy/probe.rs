//! 节点可用性探测: 对一个 mirage 出站做一次**完整握手 + 认证验证**, 报 RTT。
//!
//! 为什么不是裸 TCP connect: mirage 的伪装前置是真站点, `:443` 本来就通, 连上 ≠ 节点
//! 能用。真正的可用 = 完成 TLS 伪装握手后, 用密码派生的会话密钥**成功解开**服务端下发的
//! 首帧 (TIME_SYNC)。认证没过时服务端会把连接转发给伪装站, 我们用会话密钥去解伪装站的
//! 真 TLS 流量必然失败 —— 这正是"密码不符 / 非 Mirage 服务端"的确定信号。
//!
//! 复用客户端握手原语 (pool::connect_upstream 的同一套), 但判定更严: 必须解密成功。

use std::time::{Duration, Instant};

use anyhow::anyhow;
use tokio::net::TcpStream;
use tokio::time::timeout;

/// 探测结果。RTT 单位毫秒。
pub enum ProbeOutcome {
    /// 握手 + 认证均通过。tcp_ms = TCP 建连往返; handshake_ms = 建连后到认证确认的往返;
    /// http_ms = 可选的穿隧道 HTTP 端到端往返 (含 VPS 出口), None = 未测或探测失败。
    Ok { tcp_ms: u64, handshake_ms: u64, http_ms: Option<u64> },
    /// TCP + TLS 伪装握手可达, 但没收到可解密的首帧确认认证 (旧服务端不下发 TIME_SYNC?)。
    /// 可达但认证未确认 —— 不算失败, 也不能保证密码正确。
    Unconfirmed { tcp_ms: u64, note: String },
    /// 不可用。原因: 连接失败/超时、握手失败、认证解密失败等。
    Fail(String),
}

/// 对一个 mirage 节点做一次探测。永不返回 Err —— 所有错误折叠进 `ProbeOutcome::Fail`,
/// 便于调用方 (CLI / import --test) 直接按结果分支。
///
/// `pfs`: 须与服务端一致 —— 开时握手做一次性 X25519 ECDH (见 crypto::pfs),
/// 会话密钥混入 ECDH 共享秘密; 不一致会在首帧解密阶段暴露为认证失败。
///
/// `http_probe`: Some(url) 则在认证确认后额外做一次**穿隧道 HTTP 探测** (拉 url, 计端到端
/// 往返, 含 VPS 出口质量); None 则只做握手+认证 (不产生出口流量, import --test 用)。
/// 探测本身失败不影响可用性判定 (节点仍 Ok, 只是 http_ms=None)。
pub async fn probe_mirage(
    server: &str,
    port: u16,
    password: &str,
    camouflage_host: &str,
    pfs: bool,
    timeout_secs: u64,
    http_probe: Option<&str>,
) -> ProbeOutcome {
    match probe_inner(server, port, password, camouflage_host, pfs, timeout_secs, http_probe).await {
        Ok(o) => o,
        Err(e) => ProbeOutcome::Fail(e.to_string()),
    }
}

async fn probe_inner(
    server: &str,
    port: u16,
    password: &str,
    camouflage_host: &str,
    pfs: bool,
    timeout_secs: u64,
    http_probe: Option<&str>,
) -> anyhow::Result<ProbeOutcome> {
    let dl = Duration::from_secs(timeout_secs);
    let addr = crate::net_util::join_host_port(server, port);

    // 1. TCP 建连 (计 RTT)。黑洞路由下会挂到内核 syn_retries, 故必须带超时。
    let t0 = Instant::now();
    let stream = timeout(dl, TcpStream::connect(&addr))
        .await
        .map_err(|_| anyhow!("TCP connect to {addr} timed out ({timeout_secs}s, blackhole route/port unreachable?)"))?
        .map_err(|e| anyhow!("TCP connect to {addr} failed: {e}"))?;
    let tcp_ms = t0.elapsed().as_millis() as u64;
    let _ = stream.set_nodelay(true);
    let (mut read_half, mut write_half) = stream.into_split();

    let t1 = Instant::now();

    // 2. 发带 token 的伪装 ClientHello, 读服务端握手 flight, 回假 Finished tail —— 与
    //    pool::connect_upstream 共用同一套原语 (perform_fake_tls_handshake)。整段包一个总超时。
    //    server_key = 本节点 host:port (每服务器时钟偏移隔离, 与暖池一致)。
    let hs = crate::proxy::pool::perform_fake_tls_handshake(
        &mut read_half,
        &mut write_half,
        password,
        camouflage_host,
        Some(&addr),
        pfs,
    );
    // 握手阶段超时**下限 15s**: read_server_handshake 本身对真实慢链路容忍到 ~10-14s
    // (CCS 前), 若用外层 8s 总超时去卡它, 慢但可用的服务端会被误判 Fail (--require-live
    // 就会拒掉一个其实能用的节点)。故握手取 max(用户超时, 15s), 不低于协议自身容忍。
    let hs_dl = dl.max(Duration::from_secs(15));
    let hs = timeout(hs_dl, hs)
        .await
        .map_err(|_| anyhow!("TLS camouflage handshake timed out ({}s)", hs_dl.as_secs()))?
        .map_err(|e| anyhow!("TLS camouflage handshake failed: {e}"))?;

    // 3. 派生会话密钥, 尝试解服务端首帧。解密成功 = 密钥正确 = 密码对且是真 Mirage 服务端。
    //    PFS 开时混入 ECDH 共享秘密; 关时 ecdh=None, 与旧 create_crypto_pair 严格等价。
    let (mut reader, mut writer) = match hs.ecdh {
        Some(ecdh) => crate::crypto::aead::create_crypto_pair_pfs(
            read_half,
            write_half,
            password,
            &hs.client_random,
            &hs.server_random,
            &ecdh,
            true, // is_initiator
        ),
        None => crate::crypto::aead::create_crypto_pair(
            read_half,
            write_half,
            password,
            &hs.client_random,
            &hs.server_random,
            true, // is_initiator
        ),
    };
    // 认证确认单独一个超时 (对齐 connect_upstream 的 TIME_SYNC 10s 基准等待, 不超过总超时)。
    let auth_wait = auth_wait_budget(dl);
    match timeout(auth_wait, reader.recv_data()).await {
        // 解密成功 (任意帧): 会话密钥正确 → 认证通过。
        Ok(Ok(_data)) => {
            let handshake_ms = t1.elapsed().as_millis() as u64;
            // 认证已确认。可选: 穿隧道 HTTP 探测端到端质量 (探测失败不影响可用判定)。
            let http_ms = match http_probe {
                Some(url) => fetch_via_tunnel(&mut reader, &mut writer, url, dl).await.ok(),
                None => None,
            };
            Ok(ProbeOutcome::Ok { tcp_ms, handshake_ms, http_ms })
        }
        // 首帧接收/解密失败: 最常见是服务端拒认证、把连接转给伪装站, 会话密钥解不开其真
        // TLS。也可能是服务端解密后提前关连接 (close_notify/空帧)。措辞不武断指向密码。
        Ok(Err(e)) => Ok(ProbeOutcome::Fail(format!(
            "认证/首帧失败: 会话数据接收或解密错 (多为密码不符 / 非 Mirage 服务端 / 时钟偏差; \
             也可能服务端提前关连接): {e}"
        ))),
        // 超时未收到首帧: TLS 握手过了但没确认认证 (旧服务端不下发 TIME_SYNC?)。
        Err(_) => Ok(ProbeOutcome::Unconfirmed {
            tcp_ms,
            note: "TLS 握手可达但未收到认证确认帧 (旧服务端?)".to_string(),
        }),
    }
}

fn auth_wait_budget(dl: Duration) -> Duration {
    dl.min(crate::proxy::pool::CONTROL_FRAME_TIMEOUT_BASE)
}

/// 解析明文 HTTP 探测 URL → (host, port, path)。只支持 `http://` (穿隧道到目标是裸 TCP,
/// 拉 HTTP/80 免去对目标再套 TLS)。无端口默认 80, 无路径默认 `/`。方括号 IPv6 字面量
/// (`http://[::1]:80/x` 或 `http://[::1]/x`) 也支持 —— host 保留方括号供 host:port 目标头。
fn parse_http_probe_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        // 方括号 IPv6: [addr] 可选 :port。不能用 rsplit_once(':') —— 地址内部全是冒号。
        let close = inner.find(']')?;
        let addr = &inner[..close];
        if addr.is_empty() {
            return None;
        }
        let after = &inner[close + 1..];
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse().ok()?,
            None if after.is_empty() => 80,
            None => return None, // ']' 后有杂字符
        };
        (format!("[{addr}]"), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse().ok()?),
            None => (authority.to_string(), 80),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((host, port, path))
}

/// 认证确认后, 借已建好的隧道拉一次 HTTP, 计端到端往返 (ms)。协议: 先发目标头
/// `[2B len][host:port]` (与 handler.rs 客户端一致), 再发 `GET`, 收首个响应即计时。
/// 计时从发目标头到收到响应 —— 含 VPS 连目标 + 拉取 + 回程, 即出口质量。
async fn fetch_via_tunnel<R, W>(
    reader: &mut crate::crypto::aead::CryptoReader<R>,
    writer: &mut crate::crypto::aead::CryptoWriter<W>,
    url: &str,
    dl: Duration,
) -> anyhow::Result<u64>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let (host, port, path) = parse_http_probe_url(url)
        .ok_or_else(|| anyhow!("probe URL invalid (requires http://host[:port]/path): {url}"))?;
    let target = format!("{host}:{port}");
    let mut header = Vec::with_capacity(2 + target.len());
    header.extend_from_slice(&(target.len() as u16).to_be_bytes());
    header.extend_from_slice(target.as_bytes());
    let req = format!(
        "GET {path} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: mirage-probe\r\nConnection: close\r\n\r\n"
    );

    let t = Instant::now();
    // 全部 IO (两次写 + 一次读) 包一个 dl 超时: 写侧 stall (server 不读/发缓冲满) 也不会
    // 永久挂死, 否则单个坏节点会卡住整个 test。
    let io = async {
        writer.send_data(&header).await?;
        writer.send_data(req.as_bytes()).await?;
        reader.recv_data().await
    };
    let resp = timeout(dl, io)
        .await
        .map_err(|_| anyhow!("through-tunnel HTTP probe timed out"))??;
    let ms = t.elapsed().as_millis() as u64;
    // 正常结束发 close_notify, 否则服务端按截断 RST 上游。
    let _ = writer.send_close_notify().await;
    // 收到像样的 HTTP 响应即算出口通 (非 HTTP 头 = 出口异常/被劫持)。
    if resp.starts_with(b"HTTP/") {
        Ok(ms)
    } else {
        Err(anyhow!("through-tunnel response is not HTTP (abnormal egress?)"))
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_http_probe_url, probe_mirage, ProbeOutcome};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn parse_probe_url_variants() {
        assert_eq!(
            parse_http_probe_url("http://www.gstatic.com/generate_204"),
            Some(("www.gstatic.com".into(), 80, "/generate_204".into()))
        );
        // 带端口
        assert_eq!(
            parse_http_probe_url("http://example.com:8080/x"),
            Some(("example.com".into(), 8080, "/x".into()))
        );
        // 无路径 → /
        assert_eq!(
            parse_http_probe_url("http://example.com"),
            Some(("example.com".into(), 80, "/".into()))
        );
        // 非 http:// (https / 缺 scheme / 空) → None
        assert!(parse_http_probe_url("https://example.com/").is_none());
        assert!(parse_http_probe_url("example.com/x").is_none());
        assert!(parse_http_probe_url("http:///path").is_none()); // 空 host
        // 方括号 IPv6: 带端口 / 无端口(默认80) / 空地址
        assert_eq!(
            parse_http_probe_url("http://[::1]:8080/x"),
            Some(("[::1]".into(), 8080, "/x".into()))
        );
        assert_eq!(
            parse_http_probe_url("http://[2001:db8::1]/"),
            Some(("[2001:db8::1]".into(), 80, "/".into()))
        );
        assert!(parse_http_probe_url("http://[]/x").is_none()); // 空 IPv6
    }

    const PROBE_TEST_PASSWORD: &str = "probe_e2e_test_pwd";

    /// 最小本地回环 "Mirage 服务端" (仅测试替身, 非真实服务端路径): 读 ClientHello 取
    /// client_random, 回放 ServerHello flight (pfs: server_random = 一次性公钥) + CCS + 哑加密段,
    /// 消费假 tail, 再用会话密钥加密下发 TIME_SYNC 帧。不校验 token (真实服务端鉴权逻辑由
    /// mirage_server::handshake 的测试覆盖), 全程不访问公网 (仅 127.0.0.1)。
    /// 可重复接受连接 (每次 probe 调用一条), 由调用方 abort 结束。
    async fn spawn_fake_mirage_server(
        pfs: bool,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((stream, _peer)) = listener.accept().await else {
                    return; // listener 已 drop (测试结束)
                };
                serve_one_probe_conn(stream, pfs).await;
            }
        });
        (addr, handle)
    }

    async fn serve_one_probe_conn(mut stream: tokio::net::TcpStream, pfs: bool) {
        // 1. 读 ClientHello 记录: [0x16][2B len][body]; body 布局 [0x01][3B len][2B ver][32B random]...
        let mut hdr = [0u8; 5];
        if stream.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x16 {
            return;
        }
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut ch = vec![0u8; len];
        if stream.read_exact(&mut ch).await.is_err() || ch.first() != Some(&0x01) || ch.len() < 38 {
            return;
        }
        let client_random: [u8; 32] = ch[6..38].try_into().unwrap();

        // 2. ServerHello flight: pfs 时 server_random = 服务端一次性公钥 (与客户端 random 做 ECDH)。
        let server_eph = if pfs { crate::crypto::pfs::Ephemeral::generate().ok() } else { None };
        let server_random = match &server_eph {
            Some(e) => e.public,
            None => {
                let mut r = [0u8; 32];
                rand::fill(&mut r);
                r
            }
        };
        let mut sh = vec![0x02u8, 0x00, 0x00, 0x00, 0x03, 0x03];
        sh.extend_from_slice(&server_random);
        sh.push(0x00); // session_id_len = 0
        sh.extend_from_slice(&[0x13, 0x01]); // cipher_suite = TLS_AES_128_GCM_SHA256
        let mut flight = vec![0x16u8, 0x03, 0x03];
        flight.extend_from_slice(&(sh.len() as u16).to_be_bytes());
        flight.extend_from_slice(&sh);
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]); // ChangeCipherSpec
        flight.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x01, 0xAA]); // 哑加密段 (客户端只认记录类型)
        if stream.write_all(&flight).await.is_err() || stream.flush().await.is_err() {
            return;
        }

        // 3. 消费假 Finished tail (cipher 0x1301 → 64B), 再用会话密钥包 TIME_SYNC 帧。
        let mut tail = [0u8; 64];
        if stream.read_exact(&mut tail).await.is_err() {
            return;
        }
        let (rd, wr) = stream.into_split();
        let (_reader, mut writer) = match server_eph {
            Some(e) => match e.agree(&client_random) {
                Ok(ecdh) => crate::crypto::aead::create_crypto_pair_pfs(
                    rd,
                    wr,
                    PROBE_TEST_PASSWORD,
                    &client_random,
                    &server_random,
                    &ecdh,
                    false, // is_initiator = false (Server)
                ),
                // pfs 不匹配: client_random 不是合法临时公钥 (低阶点拒绝) → 断开。
                Err(_) => return,
            },
            None => crate::crypto::aead::create_crypto_pair(
                rd,
                wr,
                PROBE_TEST_PASSWORD,
                &client_random,
                &server_random,
                false, // is_initiator = false (Server)
            ),
        };
        // TIME_SYNC 帧: [0x01 type][0x01 proto_ver][8B u64 BE server unix sec] = 10 字节。
        let mut frame = [0u8; 10];
        frame[0] = 0x01;
        frame[1] = 0x01;
        frame[2..].copy_from_slice(&crate::time_sync::local_now_sec().to_be_bytes());
        // 发送失败 (客户端已断开 / 对端密钥不匹配已断) 属预期分支, 结束本连接即可。
        let _ = writer.send_data(&frame).await;
    }

    #[tokio::test]
    async fn probe_mirage_succeeds_with_pfs_enabled() {
        let (addr, srv) = spawn_fake_mirage_server(true).await;
        let host = addr.ip().to_string();
        // 两端都开 pfs → 会话密钥一致 → 认证成功。
        assert!(
            matches!(
                probe_mirage(&host, addr.port(), PROBE_TEST_PASSWORD, "camouflage.test", true, 20, None).await,
                ProbeOutcome::Ok { .. }
            ),
            "pfs 两端同开应探测成功"
        );
        // 客户端关 pfs → 会话密钥派生不含 ecdh, 解不开服务端 pfs 密钥加密的首帧 → 认证失败。
        let mismatch = probe_mirage(&host, addr.port(), PROBE_TEST_PASSWORD, "camouflage.test", false, 20, None).await;
        match mismatch {
            ProbeOutcome::Fail(_) => {}
            _ => panic!("pfs 不匹配应探测失败, 实际未 Fail"),
        }
        srv.abort();
    }

    #[tokio::test]
    async fn probe_mirage_succeeds_without_pfs() {
        let (addr, srv) = spawn_fake_mirage_server(false).await;
        let host = addr.ip().to_string();
        // 两端都关 pfs → 会话密钥一致 → 认证成功。
        assert!(
            matches!(
                probe_mirage(&host, addr.port(), PROBE_TEST_PASSWORD, "camouflage.test", false, 20, None).await,
                ProbeOutcome::Ok { .. }
            ),
            "pfs 两端同关应探测成功"
        );
        // 客户端开 pfs → 客户端派生混入 ecdh, 解不开服务端非 pfs 密钥加密的首帧 → 认证失败。
        let mismatch = probe_mirage(&host, addr.port(), PROBE_TEST_PASSWORD, "camouflage.test", true, 20, None).await;
        match mismatch {
            ProbeOutcome::Fail(_) => {}
            _ => panic!("pfs 不匹配应探测失败, 实际未 Fail"),
        }
        srv.abort();
    }

    #[test]
    fn auth_wait_budget_aligns_with_control_frame_base() {
        use std::time::Duration;
        assert_eq!(super::auth_wait_budget(Duration::from_secs(20)), Duration::from_secs(10));
        assert_eq!(super::auth_wait_budget(Duration::from_secs(10)), Duration::from_secs(10));
        assert_eq!(super::auth_wait_budget(Duration::from_secs(5)), Duration::from_secs(5));
    }
}
