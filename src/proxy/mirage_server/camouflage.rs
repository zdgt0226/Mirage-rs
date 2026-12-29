//! Auth 失败 / 读取异常时的伪装路径: 把已收到的原始字节原样转发到真实
//! `camouflage_host:443`, 表现得完全像普通 TLS 反向代理. GFW 探测打过来的
//! "任何 ClientHello" 都会得到一个来自真实站点的 ServerHello, 无识别特征.
//!
//! **对齐靠预连、容错靠判定期限** (见 `docs/client-hello-timing-design.md`):
//! - 正常路径: 服务端在 accept 后延迟 `preconnect_delay` 仍未见完整 ClientHello 时, 已在后台
//!   **推测性预连**一条伪装站连接 (`handshake.rs::Preconnect`)。真站的空闲计时从它 accept 起算,
//!   故探测者看到的关闭时间与"直连真站"只差一个预连触发延迟 (数十~数百 ms), 而非旧预热池的 8~14s。
//! - 这里优先使用那条预连 socket; 不可用 (或未预连) 才按需即时建连。
//! - 降级链 (P0-01): **仅当 `write_all(client_hello)` 失败** (预连 TOCTOU 死连接) 才换一条
//!   重试; 写成功后上游的**任何** `Ok(0)`/`Err` 都是真站的响应 (空闲超时 / 拒非 TLS / RST),
//!   **绝不重试、绝不回落合成模板** —— 重试会把探针字节向真站送两次, 合成模板更是真站
//!   绝不会产生的识别特征。仅当 `connect_camouflage` 本身失败 (上游不可达) 且探针字节是
//!   **结构完整**的 `0x16` ClientHello (未截断、`record_len != 0`) 才回落 `HandshakeCache`
//!   合成模板; 明文 / 0 字节 / 半截探测直接断开。
//!   写失败绝不能把 RST 暴露给探针 (与真实站点行为不一致 → 暴露 camouflage)。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, info, warn};

use super::handshake::{TLS_RECORD_HEADER_LEN, TLS_RECORD_MAX_BODY};
use super::CamouflageRtt;

/// 伪装站默认端口 (配置的 host 未带端口时)。
const CAMOUFLAGE_PORT: u16 = 443;
/// 单次 connect 尝试上限 (多候选 IP 逐个试)。
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
/// 解析 + 连接的总预算 (与旧版单次 5s 超时同量级, 避免多候选叠加成十几秒)。
const CONNECT_TOTAL_TIMEOUT: Duration = Duration::from_secs(5);
/// 最多尝试几个候选 IP (CDN 常有多个 A 记录; IPv4 已由 resolver 排在前)。
const MAX_CANDIDATES: usize = 3;

/// 连一条伪装站连接 (推测性预连与按需转发共用)。
///
/// - **解析**走 `proxy::resolver` 的缓存与保活 (并尊重 `tuning.dns_tcp_resolver`), 且**不计入
///   `cam_rtt` 样本 (`observe_connect`)**; 于是 `observe_connect` 收到的是**纯 TCP connect RTT** ——
///   auth-succ 的时序注入量 (`2 × cam_RTT`) 才准。注意: 解析耗时曾计入 `pc_ready_us` 与 F
///   (在 S1 导致 ~156ms 偏差), 现已由 `resolver::keep_warm_dns` 主动保活使其开销恒 ≈ 0 (E13 闭环)。
/// - 返回 None = 解析失败 / 所有候选连接失败 (调用方回落合成模板)。
pub(super) async fn connect_camouflage(
    host: &str,
    cam_rtt: &Arc<CamouflageRtt>,
) -> Option<TcpStream> {
    let (h, port) = crate::proxy::resolver::split_host_port(host).unwrap_or((host, CAMOUFLAGE_PORT));

    let candidates: Vec<IpAddr> = match h.parse::<IpAddr>() {
        Ok(ip) => vec![ip], // IP 字面量: 无需解析
        Err(_) => {
            let t_res = Instant::now();
            let resolved = crate::proxy::resolver::resolve_cached(h, port).await;
            // 解析耗时会被算进预连就绪时刻 (ready_us) 与 auth-fail 的 F ⇒ 1:1 传导到可观测
            // 的关闭时间偏差。由 `resolver::keep_warm_dns` 保活后应恒 ≈0 (E13)。
            cam_rtt.observe_resolve(t_res.elapsed());
            match resolved {
                Ok(v) if !v.is_empty() => v,
                Ok(_) => {
                    warn!("camouflage_host `{h}` resolved to empty list");
                    return None;
                }
                Err(e) => {
                    warn!("camouflage_host `{h}` resolution failed: {e}");
                    return None;
                }
            }
        }
    };

    let deadline = Instant::now() + CONNECT_TOTAL_TIMEOUT;
    for ip in candidates.into_iter().take(MAX_CANDIDATES) {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            break;
        }
        let sa = SocketAddr::new(ip, port);
        let t0 = Instant::now();
        match tokio::time::timeout(remain.min(CONNECT_ATTEMPT_TIMEOUT), TcpStream::connect(sa)).await
        {
            Ok(Ok(s)) => {
                // 只测 TCP connect (解析在计时之外) → RTT 样本纯净。
                cam_rtt.observe_connect(t0.elapsed());
                log_cam_edge(sa.ip());
                return Some(s);
            }
            Ok(Err(e)) => debug!("camouflage connect {sa} failed: {e}"),
            Err(_) => debug!("camouflage connect {sa} timed out"),
        }
    }
    warn!("camouflage_host `{h}` all candidates failed to connect (budget {CONNECT_TOTAL_TIMEOUT:?})");
    cam_rtt.observe_connect_failure();
    None
}

/// 记录出站伪装站连接**实际落到的边缘 IP**, 仅在变更时打印一次。
///
/// 用途: 同源 baseline 口径核对 —— 转发连接与"服务端本机直连伪装站"的 baseline 探针
/// **必须落在同一 IP/边缘**, 否则实测 `Δ = T_mirage − B_srv` 会混入"不同 CDN 边缘的空闲超时差",
/// 使 `Δ ≈ ① + cam_RTT` 的模型核对失效 (见 `docs/phase4-real-machine-verification-report.md` §8)。
fn log_cam_edge(ip: IpAddr) {
    static LAST: std::sync::Mutex<Option<IpAddr>> = std::sync::Mutex::new(None);
    let mut last = match LAST.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    if *last != Some(ip) {
        info!("Camouflage site outbound edge: {ip} (printed on change; baseline probe must use same IP)");
        *last = Some(ip);
    }
}

/// 透传时在**首个非零读** (cam → probe) 采样 F 的薄包装.
///
/// 替代旧版"先阻塞 `cam.read()` 等真站首块、再写回"的做法: 旧法下探针的剩余字节 (如
/// 分两次写的 split HTTP 探针的第二段) 在首块到达前无法透传, 若真站正等待完整请求才响应
/// 便互相干等 → 死锁. 新版 `write_all` 成功后立即 `copy_bidirectional` 双向并行流动,
/// F 采样在此完成 (仅 `fail_sample == Some`, 即完整 CH auth-fail 且即时建连时).
struct FirstByteSampler<'a> {
    inner: &'a mut TcpStream,
    /// `(T0, cam_rtt)`: 仅在应采样 F 时为 Some (完整 CH auth-fail 且 preconnect==0 即时建连);
    /// `Fallback` 探测 / 预连连接为 None, 防污染 `cam_rtt` 自校准样本 (P1-01).
    fail_sample: Option<(Instant, &'a CamouflageRtt)>,
    done: bool,
}

impl AsyncRead for FirstByteSampler<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let inner: &mut TcpStream = self.as_mut().get_mut().inner;
        match Pin::new(inner).poll_read(cx, buf) {
            // 非零读 (任何填充, EOF 除外) → 首个非零读采样 F。
            Poll::Ready(Ok(())) if !buf.filled().is_empty() => {
                let this = self.as_mut().get_mut();
                if !this.done {
                    this.done = true;
                    if let Some((t0, rtt)) = this.fail_sample {
                        rtt.observe_fail_forward(t0.elapsed().as_micros() as u64);
                    }
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl AsyncWrite for FirstByteSampler<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let inner: &mut TcpStream = self.get_mut().inner;
        Pin::new(inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner: &mut TcpStream = self.get_mut().inner;
        Pin::new(inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let inner: &mut TcpStream = self.get_mut().inner;
        Pin::new(inner).poll_shutdown(cx)
    }
}

/// 结构完整性门禁 (P0-01): 仅 `0x16` 记录头齐全、`record_len ∈ [1, 16384]` 且**整条记录体
/// 已收齐** (未截断) 的探针才允许回落合成 `ServerHello`. 明文 / 0 字节超时 / `record_len == 0`
/// / 半截记录得到 ServerHello 反成识别特征 (真站不会这样回).
fn is_complete_client_hello(ch: &[u8]) -> bool {
    if ch.first() != Some(&0x16) || ch.len() < TLS_RECORD_HEADER_LEN {
        return false;
    }
    let record_len = u16::from_be_bytes([ch[3], ch[4]]) as usize;
    record_len > 0
        && record_len <= TLS_RECORD_MAX_BODY
        && ch.len() >= TLS_RECORD_HEADER_LEN + record_len
}

/// 尝试用一条 camouflage 连接转发探针握手. **仅当 `write_all(client_hello)` 失败** (预连
/// TOCTOU 死连接) 才返回 `Err` 让调用方换一条重试.
///
/// 写成功后连接已被证明存活、探针字节已在去往真站的路上, 此后上游**任何** `Ok(0)`/`Err`
/// 都是真站的正常响应 (空闲超时 / 拒非 TLS / RST), 绝不重试、绝不回落合成模板 (P0-01).
/// 随即立即开始双向透传, F 采样由 `FirstByteSampler` 在 cam→probe 首个非零读完成 ——
/// 消除旧版"先阻塞 `cam.read()`"在 split/非 TLS 探针上的死锁.
/// probe 泛型 (TCP=TcpStream, QUIC=QuicBiStream): auth 失败路径对任意传输一致伪装。
async fn try_forward<S>(
    probe: &mut S,
    mut cam: TcpStream,
    client_hello: &[u8],
    cam_rtt: &Arc<CamouflageRtt>,
    sample_fail_latency: bool,
    t_start: Option<Instant>,
) -> Result<(), ()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if cam.write_all(client_hello).await.is_err() {
        // 写失败 = 连接已死 (TOCTOU) → 调用方换一条重试; 绝不把 RST 暴露给探针.
        return Err(());
    }

    // write_all 成功 → 立即双向透传 (两方向并行流动, 探针剩余字节不再被 `cam.read()` 阻塞).
    let fail_sample = match (sample_fail_latency, t_start) {
        (true, Some(t0)) => Some((t0, &**cam_rtt)),
        _ => None,
    };
    let mut sampler = FirstByteSampler { inner: &mut cam, fail_sample, done: false };
    let _ = tokio::time::timeout(
        Duration::from_secs(300),
        tokio::io::copy_bidirectional(probe, &mut sampler),
    )
    .await;
    Ok(())
}

pub(super) async fn run_camouflage_forward<S>(
    mut stream: S,
    client_hello: &[u8],
    camouflage_host: &str,
    cam_rtt: &Arc<CamouflageRtt>,
    preconnected: Option<TcpStream>,
    sample_fail_latency: bool,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 1. 推测性预连的 socket 优先 —— 它的 connect 时刻 ≈ 探测者连上 + 预连触发延迟, 于是真站的
    //    空闲计时起点与"直连真站"基本一致 (**对齐**)。
    //
    //    至多两次"取连接 → 转发", 但 `Err` 现在**仅表示 `write_all` 失败** (预连 TOCTOU 死连接):
    //    只有这种情况才换按需建连重试; 写成功后上游的任何响应都是真站行为, 绝不重试、绝不
    //    回落合成模板 (P0-01)。
    //    (connect 失败本身不重试: 多候选 IP 已在 connect_camouflage 内逐个试过, 立刻重试无益且会
    //     叠加超时 —— 此时快速回落模板更贴近"伪装站不可达"的真实行为。)
    let mut cam = preconnected;
    for attempt in 0..2 {
        let is_on_demand = cam.is_none();
        // 仅在即时建连 (preconnect==0) 时记录 T0, 供首字节到达 T1 采样 F
        let t_start = if is_on_demand { Some(Instant::now()) } else { None };
        let sock = match cam.take() {
            Some(s) => s,
            None => match connect_camouflage(camouflage_host, cam_rtt).await {
                Some(s) => s,
                None => break, // 伪装站不可达 → 合成模板兜底 (仅限结构完整的 CH)
            },
        };
        match try_forward(&mut stream, sock, client_hello, cam_rtt, sample_fail_latency, t_start).await {
            Ok(()) => return,
            Err(()) => {
                debug!(
                    "Mirage Server: camouflage forward write failed (attempt {}/2), retrying with fresh connection",
                    attempt + 1
                );
            }
        }
    }

    // 2. camouflage_host 不可达 (或两次写均失败), 回落 HandshakeCache 合成模板。仅当
    //    client_hello 是**结构完整**的 `0x16` ClientHello (未截断、record_len != 0) 才回
    //    ServerHello; 明文探测 / 0 字节超时 / 半截记录回 ServerHello 反成特征, 直接断开。
    if !is_complete_client_hello(client_hello) {
        return;
    }
    let template =
        crate::crypto::handshake_cache::get_server_hello(camouflage_host, client_hello).await;
    let _ = tokio::time::timeout(
        Duration::from_secs(5),
        stream.write_all(&template),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// 核心行为: **按需即时建连** —— 触发转发前不产生任何到伪装站的连接 (旧预热池会后台
    /// 持续建连), 触发后恰好新建一条。这是消除 T2/T3 "池龄传导给真站 idle-timeout"
    /// 侧信道的机制断言 (确定性: 只看连接数, 不依赖壁钟时序)。
    #[tokio::test]
    async fn forward_connects_on_demand_not_before() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let c = conns.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    let _ = sock.read(&mut b).await;
                    let _ = sock.write_all(b"ok").await;
                    tokio::time::sleep(Duration::from_secs(2)).await; // hold
                });
            }
        });

        let cam_rtt = CamouflageRtt::new();
        // 触发前静置: 不得有任何连接 (旧池此处会有后台预连 churn)。
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(conns.load(Ordering::SeqCst), 0, "触发转发前不得有后台预连 (旧池行为)");

        // 触发一次转发 (probe 用 duplex 的 server 端当被转发方; 未预连 → 走按需建连)。
        let (_probe_peer, probe) = tokio::io::duplex(1024);
        let host = addr.to_string();
        let rtt = cam_rtt.clone();
        let h = tokio::spawn(async move {
            run_camouflage_forward(probe, b"\x16\x03\x01\x00\x05hello", &host, &rtt, None, true).await;
        });

        for _ in 0..50 {
            if conns.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1, "触发转发后应恰好新建一条连接");
        assert!(cam_rtt.rtt_us() > 0, "即时建连应更新 RTT 估计 (供 auth-succ 时序对齐)");
        h.abort();
    }

    /// 预连 socket 优先: 传入已建好的 socket 时**不得**再新建连接 (对齐依赖它)。
    #[tokio::test]
    async fn preconnected_socket_is_used_without_new_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let c = conns.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    let _ = sock.read(&mut b).await;
                    let _ = sock.write_all(b"ok").await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                });
            }
        });

        // 先手工建一条 (模拟预连), 再交给 run_camouflage_forward。
        let cam_rtt = CamouflageRtt::new();
        let pre = connect_camouflage(&addr.to_string(), &cam_rtt).await.expect("预连应成功");
        // accept 侧是异步的, 等它计数 (不直接断言, 否则是测试竞态)。
        for _ in 0..50 {
            if conns.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(conns.load(Ordering::SeqCst), 1, "预连应恰好一条");
        let before_rtt = cam_rtt.rtt_us();
        assert!(before_rtt > 0, "预连自身就是 RTT 样本");

        let (_probe_peer, probe) = tokio::io::duplex(1024);
        let host = addr.to_string();
        let rtt = cam_rtt.clone();
        let h = tokio::spawn(async move {
            run_camouflage_forward(probe, b"\x16\x03\x01\x00\x05hello", &host, &rtt, Some(pre), true).await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(conns.load(Ordering::SeqCst), 1, "已有预连时不得再新建连接");
        h.abort();
    }
    /// 构造一条**结构完整**的 `0x16` 记录 (头齐全、record_len != 0、体收齐)。
    fn complete_ch_record() -> Vec<u8> {
        let mut v = vec![0x16, 0x03, 0x01, 0x00, 0x04];
        v.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]);
        v
    }

    /// P0-01 回归: 分两次写的 split HTTP 探针不得死锁。旧版先阻塞 `cam.read()` 等真站首块
    /// 才开始透传 —— 探针流里剩余的字节 (第二段写) 到不了真站, 而真站 (HTTP 服务器) 正等待
    /// 完整请求才响应 → 互相干等。新版 `write_all` 成功后立即 `copy_bidirectional`, 第二段
    /// 及时透传, 真站响应完整回到探针。
    #[tokio::test]
    async fn split_http_probe_completes_without_deadlock() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // 上游 = 等待完整请求的真站: 收到 `\r\n\r\n` 才响应。
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 64];
            loop {
                match sock.read(&mut tmp).await {
                    Ok(0) => return,
                    Ok(n) => {
                        buf.extend_from_slice(&tmp[..n]);
                        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                            return;
                        }
                    }
                    Err(_) => return,
                }
            }
        });

        let (mut peer, mut probe) = tokio::io::duplex(1024);
        let part1 = b"GET / HT";
        let part2 = b"TP/1.1\r\nHost: camouflage.example\r\n\r\n";
        // 模拟 `read_client_hello` 已消费 part1 (client_hello=part1), part2 留在探针流里。
        peer.write_all(part1).await.unwrap();
        peer.write_all(part2).await.unwrap();
        let mut head = vec![0u8; part1.len()];
        probe.read_exact(&mut head).await.unwrap();
        assert_eq!(head, part1);

        let host = addr.to_string();
        let cam_rtt = CamouflageRtt::new();
        let rtt = cam_rtt.clone();
        let h = tokio::spawn(async move {
            // Fallback (HTTP) 探针 → 不采样 F。
            run_camouflage_forward(probe, part1, &host, &rtt, None, false).await;
        });

        // 旧版在此死锁 (cam.read() 永远等不到首块); 新版 5s 内必须收到真站响应。
        let mut got = vec![0u8; 32];
        let res = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut got)).await;
        let n = res
            .expect("超时: split 探针死锁 (旧版阻塞在 cam.read())")
            .expect("read failed");
        assert!(
            got.starts_with(b"HTTP/1.1 200 OK"),
            "应原样收到真站响应 (前 {n} 字节): {got:?}"
        );
        assert_eq!(cam_rtt.fail_latency_us(), 0, "Fallback 探针不得采样 F");
        h.abort();
    }

    /// P0-01 回归: 半截 `0x16` 探针 + 真站空闲 EOF。`write_all` 成功后上游 EOF 是真站行为:
    /// 只连上游一次 (不得换连接重试), 且不给探针发合成 `ServerHello`。旧版把读 EOF 当"连接
    /// 已死"重试, 两次失败后回落模板 → 探针收到假 ServerHello + 真站被送两次探针字节。
    #[tokio::test]
    async fn partial_ch_upstream_eof_no_retry_no_fake_serverhello() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let c = conns.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                c.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut b = [0u8; 128];
                    let _ = sock.read(&mut b).await; // 吃掉探针字节
                    // 空闲超时/直接丢弃: 不响应, 关闭连接 (EOF)。
                });
            }
        });

        let (mut peer, probe) = tokio::io::duplex(1024);
        // 半截 `0x16` 记录: 声称 body 100B 却只发 20B (截断探针)。
        let mut ch = vec![0x16, 0x03, 0x03, 0x00, 0x64];
        ch.extend_from_slice(&[0xAA; 20]);
        let host = addr.to_string();
        let cam_rtt = CamouflageRtt::new();
        let rtt = cam_rtt.clone();
        let h = tokio::spawn(async move {
            run_camouflage_forward(probe, &ch, &host, &rtt, None, true).await;
        });

        // 上游立即关闭 → EOF 经 copy_bidirectional 传播到探针 (对另一侧 shutdown)。
        let mut got = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut got)).await;
        match res {
            Ok(Ok(0)) => {} // EOF: 探针没收到任何字节 ✓ (无假 ServerHello)
            Ok(Ok(n)) => panic!(
                "探针收到 {n} 字节, 不得回落合成 ServerHello: {:?}",
                &got[..n]
            ),
            Ok(Err(e)) => panic!("探针读取失败: {e}"),
            Err(_) => panic!("超时: 期望上游关闭后 EOF 传播到探针"),
        }
        // 稍候转发任务收尾, 断言上游只被连接一次 (没有第二条连接 = 没有重试)。
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            conns.load(Ordering::SeqCst),
            1,
            "write 成功后上游 EOF 是真站行为, 不得换连接重试"
        );
        h.abort();
    }

    /// P0-01 回归: 上游不可达时, `record_len == 0` / 半截的 `0x16` 探针不得收到合成
    /// `ServerHello` (结构不完整 → 直接断开); 结构完整的则仍回落模板 (对照)。
    #[tokio::test]
    async fn malformed_ch_no_fake_serverhello_even_if_upstream_fails() {
        let cam_rtt = CamouflageRtt::new();

        // 1) record_len == 0: 上游不可达 (127.0.0.1:1 无监听, 立即拒绝连接) → 不得回模板。
        let (mut peer, probe) = tokio::io::duplex(1024);
        run_camouflage_forward(probe, &[0x16, 0x03, 0x03, 0x00, 0x00], "127.0.0.1:1", &cam_rtt, None, true).await;
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buf))
            .await
            .expect("超时")
            .expect("read failed");
        assert_eq!(n, 0, "record_len == 0 的探针不得收到合成 ServerHello");
        drop(peer);

        // 2) 半截记录 (声称 100B 只给 20B): 同样不得回模板。
        let (mut peer, probe) = tokio::io::duplex(1024);
        let mut ch = vec![0x16, 0x03, 0x03, 0x00, 0x64];
        ch.extend_from_slice(&[0xAA; 20]);
        run_camouflage_forward(probe, &ch, "127.0.0.1:1", &cam_rtt, None, true).await;
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buf))
            .await
            .expect("超时")
            .expect("read failed");
        assert_eq!(n, 0, "半截 0x16 记录的探针不得收到合成 ServerHello");
        drop(peer);

        // 3) 对照: 结构完整的 0x16 记录 + 上游不可达 → 仍回落合成模板 (行为不变)。
        let (mut peer, probe) = tokio::io::duplex(4096);
        let ch = complete_ch_record();
        run_camouflage_forward(probe, &ch, "127.0.0.1:1", &cam_rtt, None, true).await;
        let n = tokio::time::timeout(Duration::from_secs(5), peer.read(&mut buf))
            .await
            .expect("超时: 完整 CH 应回落模板")
            .expect("read failed");
        assert!(n > 0, "结构完整的 CH 在上游不可达时仍应收到合成模板");
        assert_eq!(buf[0], 0x16, "合成模板必须是 TLS 记录");
    }

    /// P1-01 回归: `Fallback` 探针 (HTTP/畸形/半截) 不得采样 F —— 否则自校准
    /// (`cam_rtt.observe_fail_forward` → auth-succ 注入) 被非完整 CH 的时延污染。
    /// 对照: 完整 CH auth-fail (sample=true) 必须采样。
    #[tokio::test]
    async fn fallback_probe_does_not_poison_fail_latency() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // 上游: 收到数据立即回一个字节 (保证"首个非零读"会发生), 然后 hold。
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 64];
                    let _ = sock.read(&mut b).await;
                    let _ = sock.write_all(b"\x16").await;
                    tokio::time::sleep(Duration::from_secs(2)).await; // hold
                });
            }
        });
        let host = addr.to_string();
        let host_fb = host.clone();

        // 1) Fallback 探针 (sample=false): 首个非零读发生后也不得记录 F。
        let cam_rtt = CamouflageRtt::new();
        let rtt = cam_rtt.clone();
        let (mut peer, probe) = tokio::io::duplex(1024);
        let h = tokio::spawn(async move {
            run_camouflage_forward(probe, b"GET / HTTP/1.1\r\n\r\n", &host_fb, &rtt, None, false).await;
        });
        let mut buf = [0u8; 8];
        tokio::time::timeout(Duration::from_secs(5), peer.read(&mut buf))
            .await
            .expect("超时: 应收到上游回字节")
            .expect("read failed");
        assert_eq!(cam_rtt.fail_latency_us(), 0, "Fallback 探针不得污染 cam_rtt fail latency");
        h.abort();

        // 2) 对照: 完整 CH auth-fail (sample=true) 必须采样 F。
        let cam_rtt2 = CamouflageRtt::new();
        let rtt2 = cam_rtt2.clone();
        let (_peer2, probe2) = tokio::io::duplex(1024);
        let h2 = tokio::spawn(async move {
            run_camouflage_forward(probe2, &complete_ch_record(), &host, &rtt2, None, true).await;
        });
        for _ in 0..150 {
            if cam_rtt2.fail_latency_us() > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(cam_rtt2.fail_latency_us() > 0, "完整 CH auth-fail 应采样 F");
        h2.abort();
    }
}
