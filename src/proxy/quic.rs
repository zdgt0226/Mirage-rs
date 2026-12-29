//! QUIC 传输 (实验, `--features quic`)。见 docs/quic-transport-design.md。
//!
//! **Model X (精简)**: 一个共享 QUIC 连接 (QuicMux) 承载多条双向流, 每条 = 一条隧道。每流首部
//! `[token(32B)][2B target_len][host:port]`, 之后裸转发 —— **无 per-stream fake-TLS 握手、无内层
//! AEAD** (QUIC 自己的 TLS1.3 已加密所有流; fake-TLS 在 QUIC 里不可见故抗检测价值为零)。token 为
//! 无状态每流认证 (HMAC 密码+时间), 防开放代理。SNI 用良性 camouflage_host (抗 GFW SNI 封锁, 见 §7)。
//!
//! ⚠️ **不隐蔽**: quinn 默认 QUIC 指纹裸奔, 证书自签+客户端不校验 (机密性靠 QUIC 自身 TLS, 认证靠
//! token; 主动 MITM 弱于密码绑定 AEAD)。勿用于敌对网络。抗审查主力是 TCP fake-TLS 主链路。

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use anyhow::{Context as _, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// ALPN = `h3` (HTTP/3): QUIC Initial 的 ClientHello 明文可读, 用真 h3 ALPN 混进浏览器 QUIC 人群
/// (P0 曾用 "mirage-p0" 是活靶子)。⚠️ **仅 ALPN 不够** —— rustls 的 ClientHello 扩展顺序/GREASE
/// 仍是 rustls 指纹, JA4-QUIC 可辨。完整仿真 (patch rustls / Rust-uTLS) 是 P1 未竟部分, 见
/// docs/quic-transport-design.md §3.1 + §7。
const ALPN: &[u8] = b"h3";

/// QUIC 专用的流重置错误码: 目标不可达 / 服务端路由拒绝 (与 TCP inner type 0x18 同义)。
/// 避免使用默认错误码 0 导致客户端无法区分"服务端主动拒绝"与"传输异常/对端断开", 进而误罚节点。
pub const QUIC_RESET_TARGET_UNREACHABLE: u32 = 0x18;

/// 检查 `quinn::ReadError` 是否为 `QUIC_RESET_TARGET_UNREACHABLE` (0x18)。
pub fn is_quic_target_unreachable_read_error(re: &quinn::ReadError) -> bool {
    matches!(re, quinn::ReadError::Reset(code) if *code == quinn::VarInt::from_u32(QUIC_RESET_TARGET_UNREACHABLE))
}

/// 检查 `io::Error` 是否是由服务端返回的 `QUIC_RESET_TARGET_UNREACHABLE` (0x18) 流重置导致。
pub fn is_quic_target_unreachable_err(e: &std::io::Error) -> bool {
    e.get_ref()
        .and_then(|x| x.downcast_ref::<quinn::ReadError>())
        .map(is_quic_target_unreachable_read_error)
        .unwrap_or(false)
}

/// 绑客户端 UDP socket。`low_src_port` 时尝试源端口 ≤ 目标端口 (GFW "仅 src>dst 才查 QUIC" 规避,
/// USENIX Security 2025)。优先非特权范围 [1024, dst_port); dst≤1024 需特权口, 失败回落临时口。
fn bind_client_socket(is_ipv6: bool, dst_port: u16, low_src_port: bool) -> std::io::Result<std::net::UdpSocket> {
    let any = if is_ipv6 { "::" } else { "0.0.0.0" };
    if low_src_port && dst_port > 1 {
        let (lo, hi) = if dst_port > 1024 { (1024u16, dst_port) } else { (1u16, dst_port) };
        for _ in 0..8 {
            let sp = lo + fastrand::u16(0..(hi - lo).max(1));
            if let Ok(s) = std::net::UdpSocket::bind(format!("{any}:{sp}")) {
                tracing::debug!("QUIC: source port {} <= target {} (GFW src-port evasion)", sp, dst_port);
                return Ok(s);
            }
        }
        tracing::warn!("QUIC: failed to bind source port <={} (requires root? in use?), falling back to ephemeral port - src-port evasion degraded", dst_port);
    }
    std::net::UdpSocket::bind(format!("{any}:0"))
}

/// 建客户端 endpoint (自建 socket, 支持源端口规避 + pre-packet)。`pre_packet` 时在 QUIC 握手前
/// 先发一个随机 UDP 包到 server, desync GFW 的 UDP 四元组追踪 (USENIX Security 2025 规避法之一)。
fn make_client_endpoint(server_addr: SocketAddr, low_src_port: bool, pre_packet: bool, obfs: Option<&str>) -> Result<quinn::Endpoint> {
    let sock = bind_client_socket(server_addr.is_ipv6(), server_addr.port(), low_src_port)
        .context("QUIC: failed to bind client UDP socket")?;
    // P0-04: pre_packet 严格门控在 `pre_packet && obfs.is_none()` —— obfs 开时裸 pre-packet 不混淆,
    // 本身就是反常流量 (会被服务端 obfs socket 当无效包丢), 故 obfs 存在时一律不发。
    if pre_packet && obfs.is_none() {
        // 随机长度 (8~64B) 随机内容, 在同一 4-tuple 上先发, 让 GFW 对该四元组的 QUIC 追踪失准。
        // 到达我们的 QUIC 服务端会被当无效包丢弃, 无副作用。
        let n = 8 + fastrand::usize(0..=56);
        let junk: Vec<u8> = (0..n).map(|_| fastrand::u8(..)).collect();
        let _ = sock.send_to(&junk, server_addr);
        tracing::debug!("QUIC: sending {}B pre-packet to {} (GFW 4-tuple desync)", n, server_addr);
    } else if pre_packet {
        tracing::debug!("QUIC: pre-packet suppressed (quic_obfs enabled; raw un-obfuscated packet would be anomalous)");
    }
    let runtime = quinn::default_runtime().context("QUIC: missing tokio runtime")?;
    match obfs {
        Some(pw) => {
            tracing::info!("QUIC: Salamander obfuscation enabled (client)");
            let inner = runtime.wrap_udp_socket(sock).context("QUIC: failed to wrap socket")?;
            let obf = crate::proxy::quic_obfs::ObfsSocket::wrap(inner, pw);
            quinn::Endpoint::new_with_abstract_socket(endpoint_config(true), None, obf, runtime)
                .context("QUIC: failed to build client endpoint (obfs)")
        }
        None => quinn::Endpoint::new(quinn::EndpointConfig::default(), None, sock, runtime)
            .context("QUIC: failed to build client endpoint"),
    }
}

/// EndpointConfig。obfs 开时缩小 max_udp_payload_size, 让 +8B salt 后的包仍 ≤ MTU 不分片。
fn endpoint_config(obfs: bool) -> quinn::EndpointConfig {
    let mut ec = quinn::EndpointConfig::default();
    if obfs {
        let _ = ec.max_udp_payload_size(crate::proxy::quic_obfs::OBFS_MAX_UDP_PAYLOAD);
    }
    ec
}

/// QUIC 拥塞控制选择。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicCc {
    /// quinn 原生 CC。
    Stock,
    /// erasure-aware CC (默认, 见 quic_cc::ErasureConfig)。
    Erasure,
    /// 定速 (brutal 语义, 见 quic_cc::FixedRateConfig), 字节/秒。
    FixedRate(u64),
}

impl QuicCc {
    /// 由配置推出: 配了 `brutal_rate_mbps` (>0) → 定速 (优先); 否则按 `quic_erasure_cc` 选 erasure / 原生。
    pub fn from_config(erasure: bool, brutal_bytes_per_sec: Option<u64>) -> Self {
        match brutal_bytes_per_sec.filter(|r| *r > 0) {
            Some(r) => QuicCc::FixedRate(r),
            None if erasure => QuicCc::Erasure,
            None => QuicCc::Stock,
        }
    }
}

/// RFC 9114 §6.2: HTTP/3 端点必须支持单向流 —— ALPN=h3 却通告
/// `initial_max_streams_uni = 0` 自相矛盾 (部分实现对端会直接拒连/报错)。
/// 取小非零值 (4): 控制面语义 (如 QUIC datagram/扩展) 够用, 同时给未认证的
/// uni-stream 内存封顶 (P0-04)。
const MAX_CONCURRENT_UNI_STREAMS: u32 = 4;

/// 解析 `MIRAGE_QUIC_WND` (MB) 并钳制到 1..=256 (P1-10): 防离谱值打爆流控窗口
/// (u64 溢出 / 内存放大)。缺失或非法值回落 config 默认值。
fn wnd_mb_from_env(raw: Option<&str>, default_mb: u64) -> u64 {
    match raw.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(v) => v.clamp(1, 256),
        None => default_mb.clamp(1, 256),
    }
}

/// QUIC TransportConfig。`window_mb`/`cc` 来自 config, 环境变量 `MIRAGE_QUIC_WND` (MB) /
/// `MIRAGE_QUIC_CC=off|erasure` 优先覆盖 (供真机 A/B 调参; 覆盖时不走定速)。
fn transport_config(window_mb: u64, cc: QuicCc) -> Arc<quinn::TransportConfig> {
    let mut tc = quinn::TransportConfig::default();

    // 流控窗口: quinn 默认偏小 (~1MB 级), 高 BDP 长肥路径上单流被窗口卡死 (实测 JP↔US 111ms 仅
    // ~9MB/s, 而 TCP 自动调窗到 48MB/s)。默认见 config::DEFAULT_QUIC_WINDOW_MB (8MB)。
    // 上游 quinn MAX_CHUNKS=1024 时大窗口在丢包/重排序线路会因乱序 gap 超限被关连接 (真机实证 4MB 仍切、
    // 2MB 稳); 本仓库已补丁到 8192 (third_party/quinn-proto), 8MB 在 20% 丢包下实验室验证不断连, 见
    // quic_cc.rs GAP_SAFE_CHUNKS + docs §5.5 / §5.9。干净长肥路径可调大 (16-64)。过大 (128+) 在并发+丢包下会过冲。
    let wnd_mb: u64 = wnd_mb_from_env(std::env::var("MIRAGE_QUIC_WND").ok().as_deref(), window_mb);
    let stream_wnd = wnd_mb * 1024 * 1024;
    let conn_wnd = stream_wnd.saturating_mul(4);
    tc.stream_receive_window(quinn::VarInt::from_u64(stream_wnd).unwrap_or(quinn::VarInt::MAX));
    tc.receive_window(quinn::VarInt::from_u64(conn_wnd).unwrap_or(quinn::VarInt::MAX));
    tc.send_window(conn_wnd);
    // mux 架构: 一个连接承载多条流 (每条=一条隧道), 服务端须允许客户端开足够多的并发双向流
    // (quinn 默认 ~100, 高并发代理不够)。这是对端向本端advertise的上限, 故 client+server 都设。
    tc.max_concurrent_bidi_streams(quinn::VarInt::from_u32(2048));
    tc.max_concurrent_uni_streams(quinn::VarInt::from_u32(MAX_CONCURRENT_UNI_STREAMS));
    if let Ok(idle) = std::time::Duration::from_secs(60).try_into() {
        tc.max_idle_timeout(Some(idle));
    }

    let cc = match std::env::var("MIRAGE_QUIC_CC").ok().as_deref() {
        Some("off" | "bbr" | "default" | "stock") => QuicCc::Stock,
        Some("erasure" | "on") => QuicCc::Erasure,
        _ => cc,
    };
    match cc {
        QuicCc::FixedRate(bps) => {
            tc.congestion_controller_factory(Arc::new(crate::proxy::quic_cc::FixedRateConfig { bytes_per_sec: bps }));
            tracing::info!("QUIC: fixed-rate CC enabled ({} Mbps, window {}MB)", bps / 125_000, wnd_mb);
        }
        QuicCc::Erasure => {
            tc.congestion_controller_factory(Arc::new(crate::proxy::quic_cc::ErasureConfig::default()));
            tracing::info!("QUIC: erasure-aware CC enabled (window {}MB)", wnd_mb);
        }
        QuicCc::Stock => tracing::info!("QUIC: CC = quinn stock (erasure disabled, window {}MB)", wnd_mb),
    }
    Arc::new(tc)
}

// ───────────────────────── 客户端 ─────────────────────────

/// 拨号失败后的短暂退避窗口: 防止并发或连续新流在网络故障/配置错误时紧密重拨形成风暴。
const DIAL_FAIL_BACKOFF: std::time::Duration = std::time::Duration::from_millis(250);

#[derive(Clone)]
enum DialOutcome {
    Connected(quinn::Connection),
    Failed(String),
    Cancelled,
}
type DialWatchRx = tokio::sync::watch::Receiver<Option<DialOutcome>>;
type DialWatchTx = tokio::sync::watch::Sender<Option<DialOutcome>>;

/// QUIC mux (P4/mux 架构): **一个共享 QUIC 连接承载多条 bi-stream** (每条 = 一条 Mirage 隧道),
/// 取代 P0 的"一隧道一连接"。收益: 服务端每客户端只见一个连接 = 一个 CC = 天然共享瓶颈, 连接级
/// receive_window 封顶聚合在途量 (治多连接过冲/128MB 崩溃); 省 per-conn crypto/CC/UDP-flow 开销。
///
/// endpoint + 当前连接存在内部, 跨 open_stream 复用; 连接死了 (close_reason) 下次 open_stream 重拨。
/// 建连采用单飞 (Singleflight) 状态机: 锁仅保护内存状态切换, 不跨 DNS/握手网络等待。
pub struct QuicMux {
    inner: Arc<std::sync::Mutex<MuxInner>>,
    host: String,
    port: u16,
    /// QUIC ClientHello 里发的 SNI —— **良性域名 (camouflage_host)**, 而非 server 的真 IP/域名。
    /// GFW 解密 QUIC Initial 读 SNI 按黑名单封 (USENIX Security 2025); 用良性 SNI 即使被查也过。
    /// P0 证书不校验, SNI 值不影响握手成败。
    sni: String,
    /// 尝试把源端口绑到 ≤ 目标端口 (GFW "仅 src>dst 才查 QUIC" 规则的规避)。best-effort:
    /// dst≤1024 需特权端口, 无 root 会回落临时口。默认关 (良性 SNI 已是主防御, 低源口本身略反常)。
    low_src_port: bool,
    /// QUIC 握手前先发随机 UDP 包 desync GFW 四元组追踪 (USENIX Security 2025)。默认关。
    pre_packet: bool,
    /// Salamander 混淆密码 (Some = 开混淆, 把 QUIC 藏成随机 UDP; 两端须一致)。默认关。见 quic_obfs。
    obfs: Option<String>,
    window_mb: u64,
    cc: QuicCc,
    pin: Option<String>,
}

#[derive(Default)]
struct MuxInner {
    endpoint: Option<quinn::Endpoint>,
    conn: Option<quinn::Connection>,
    /// 正在进行中的单飞建连广播通道: Follower 订阅此 Receiver 共享同一次建连结果 (含失败结果)。
    dialing: Option<DialWatchRx>,
    /// 代号 (P1-10): `reset_on_network_change` 时 +1。在途拨号持有发起时的代号,
    /// 完成时若代号已变 (期间发生过网络重置) → 结果是陈旧的: 显式关闭陈旧连接,
    /// 不写回 conn/endpoint/last_failure, 也不占用新代号的 dialing 槽位。
    generation: u64,
    /// 最近一次建连失败的时间戳与错误消息 (供 DIAL_FAIL_BACKOFF 退避窗口快速失败)。
    last_failure: Option<(std::time::Instant, String)>,
    /// 当前连接的建立时刻; 连接被观察到关闭并结算后清空 (防同一连接被重复计入拒绝)。
    conn_since: Option<std::time::Instant>,
    /// 连续被服务端拒绝 (刚建连就被应用层 close(0)) 的次数, 驱动 `reject_until` 指数退避。
    reject_streak: u32,
    /// 被服务端拒绝后的冷却截止时刻: 期间 `get_or_dial_conn` 直接快速失败, 不再重做握手。
    reject_until: Option<std::time::Instant>,
}

/// 刚建连就被服务端应用层 close(0) 的判定窗口: 超过它才被关说明会话曾正常工作 (如中途吊销), 不算拒绝。
const REJECT_WINDOW: std::time::Duration = std::time::Duration::from_secs(10);
/// 拒绝退避上限。
const REJECT_BACKOFF_MAX: std::time::Duration = std::time::Duration::from_secs(30);

/// 服务端拒绝类关闭: 应用层 close 且错误码 0 (服务端对 口令/时钟不符、IP 被屏蔽、凭据吊销、
/// 配了上游中继的 lean 路径 都用同一个通用码 0, 以免给主动探测者留下可区分的指纹), 且是刚建连不久。
fn is_server_rejection(reason: &quinn::ConnectionError, lived: std::time::Duration) -> bool {
    matches!(reason, quinn::ConnectionError::ApplicationClosed(ac) if ac.error_code == quinn::VarInt::from_u32(0))
        && lived < REJECT_WINDOW
}

/// 第 `streak` 次连续拒绝后的冷却时长: 1s, 2s, 4s ... 封顶 30s。
fn reject_backoff(streak: u32) -> std::time::Duration {
    let secs = 1u64 << streak.saturating_sub(1).min(5);
    std::time::Duration::from_secs(secs).min(REJECT_BACKOFF_MAX)
}

impl MuxInner {
    /// 连接被观察到已关闭时结算一次: 刚建连即被服务端拒绝 → 连续计数 + 启动冷却; 其它关闭 (空闲超时、
    /// 长会话后被关等) → 清零。
    ///
    /// 为什么需要: 服务端为抗探测把认证失败的 reset 码统一成通用 0 并直接关整条连接, 客户端不再能靠专用
    /// 错误码识别 "口令不符"。若不退避, 口令/时钟配错时每条新流都会重做一次完整 QUIC 握手 (两端都耗 CPU)。
    fn note_conn_closed(&mut self, reason: &quinn::ConnectionError) {
        let Some(since) = self.conn_since.take() else {
            return; // 已结算过
        };
        if is_server_rejection(reason, since.elapsed()) {
            self.reject_streak = self.reject_streak.saturating_add(1);
            let wait = reject_backoff(self.reject_streak);
            self.reject_until = Some(std::time::Instant::now() + wait);
            static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            let msg = format!(
                "QUIC: 服务端刚建连就关闭了连接 (连续第 {} 次, {}s 后重试): 常见原因 口令不符 / 时钟偏差超容差 / 本机 IP 被服务端屏蔽 / 凭据已吊销 / 服务端配置了上游中继 (QUIC 暂不支持)",
                self.reject_streak,
                wait.as_secs()
            );
            if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!("{msg}");
            } else {
                tracing::debug!("{msg}");
            }
        } else {
            self.reject_streak = 0;
            self.reject_until = None;
        }
    }
}

/// 单飞建连 Leader 取消守卫: 若发起拨号的任务在 await DNS/握手期间被取消 (drop),
/// 自动清理 `dialing` 槽位并广播 `DialOutcome::Cancelled`, 让等待中的 Follower 自动选出新 Leader 继续建连。
struct DialLeaderGuard<'a> {
    mux: &'a QuicMux,
    tx: Option<DialWatchTx>,
    /// 发起拨号时的代号 (P1-10): drop 时仅当代号未变才清 `dialing` 槽位 ——
    /// 防止网络重置后旧 Leader 的迟到清理误清新代号 Leader 的槽位。
    gen: u64,
}

impl Drop for DialLeaderGuard<'_> {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take() {
            let mut g = self.mux.inner.lock().unwrap_or_else(|e| e.into_inner());
            if g.generation == self.gen {
                g.dialing = None;
            }
            drop(g);
            let _ = tx.send(Some(DialOutcome::Cancelled));
        }
    }
}

enum MuxAcquireAction {
    Wait(DialWatchRx),
    /// (广播通道, 发起拨号时的代号)
    Dial(DialWatchTx, u64),
}

impl QuicMux {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        host: &str,
        port: u16,
        sni: &str,
        low_src_port: bool,
        pre_packet: bool,
        obfs: Option<String>,
        window_mb: u64,
        cc: QuicCc,
        pin: Option<String>,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner: Arc::new(std::sync::Mutex::new(MuxInner::default())),
            host: host.to_string(),
            port,
            sni: sni.to_string(),
            low_src_port,
            pre_packet,
            obfs,
            window_mb,
            cc,
            pin,
        })
    }

    fn validate_pin(&self) -> Result<&str> {
        match &self.pin {
            Some(p) if crate::config::is_valid_quic_pin(p) => Ok(p.as_str()),
            Some(p) => {
                tracing::error!("QUIC: quic_pin format invalid (`{p}`), rejecting connection (fail-closed)");
                anyhow::bail!("QUIC: quic_pin format invalid, rejecting connection (fail-closed)");
            }
            None => {
                tracing::error!("QUIC: quic_pin not configured (server certificate SPKI fingerprint required, fail-closed)");
                anyhow::bail!("QUIC: quic_pin not configured, rejecting connection (fail-closed)");
            }
        }
    }

    /// 获取或单飞建立共享 QUIC 连接 (锁仅保护内存状态切换, 不跨网络等待)。
    /// 返回 `(Connection, was_cached)`。
    async fn get_or_dial_conn(&self) -> Result<(quinn::Connection, bool)> {
        loop {
            let action = {
                let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                let closed = match &g.conn {
                    Some(c) => match c.close_reason() {
                        None => return Ok((c.clone(), true)),
                        Some(r) => Some(r),
                    },
                    None => None,
                };
                if let Some(reason) = closed {
                    g.note_conn_closed(&reason);
                    g.conn = None;
                    g.endpoint = None;
                }
                if let Some(rx) = &g.dialing {
                    MuxAcquireAction::Wait(rx.clone())
                } else {
                    if let Some(until) = g.reject_until {
                        let now = std::time::Instant::now();
                        if now < until {
                            anyhow::bail!(
                                "QUIC: server rejected this client's connection (wrong password / clock skew / IP blocked / credentials revoked), in cooldown, retry after {}s",
                                (until - now).as_secs() + 1
                            );
                        }
                        g.reject_until = None;
                    }
                    if let Some((failed_at, err_msg)) = &g.last_failure {
                        if failed_at.elapsed() < DIAL_FAIL_BACKOFF {
                            anyhow::bail!("{err_msg}");
                        }
                        g.last_failure = None;
                    }
                    let (tx, rx) = tokio::sync::watch::channel(None);
                    g.dialing = Some(rx);
                    MuxAcquireAction::Dial(tx, g.generation)
                }
            };

            match action {
                MuxAcquireAction::Wait(mut rx) => loop {
                    if let Some(outcome) = rx.borrow_and_update().clone() {
                        match outcome {
                            DialOutcome::Connected(conn) => return Ok((conn, false)),
                            DialOutcome::Failed(msg) => anyhow::bail!("{msg}"),
                            DialOutcome::Cancelled => break, // Leader 任务被取消，重新循环竞争新 Leader
                        }
                    }
                    if rx.changed().await.is_err() {
                        break; // 通道关闭，重新循环竞争新 Leader
                    }
                },
                MuxAcquireAction::Dial(tx, my_gen) => {
                    let mut leader_guard = DialLeaderGuard {
                        mux: self,
                        tx: Some(tx),
                        gen: my_gen,
                    };

                    let dial_res: Result<(quinn::Endpoint, quinn::Connection)> = async {
                        let pin = self.validate_pin()?;
                        // 单次 DNS 解析: 每次建连按当前解析结果新建 Endpoint (匹配 IPv4/IPv6 地址族、刷新本地源端口四元组并发送 pre-packet)
                        let addr = resolve(&self.host, self.port).await?;
                        let mut ep = make_client_endpoint(
                            addr,
                            self.low_src_port,
                            self.pre_packet,
                            self.obfs.as_deref(),
                        )?;
                        ep.set_default_client_config(client_config(self.window_mb, self.cc, pin)?);
                        let conn = ep
                            .connect(addr, &self.sni) // SNI = 良性 camouflage_host, 非 server 真身
                            .context("QUIC: invalid connect configuration")?
                            .await
                            .map_err(classify_quic_handshake_error)?;
                        Ok((ep, conn))
                    }
                    .await;

                    let tx = leader_guard.tx.take().unwrap();
                    return match dial_res {
                        Ok((ep, conn)) => {
                            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                            if g.generation != my_gen {
                                // P1-10: 拨号在途时发生过网络重置 —— 本连接/endpoint 已陈旧。
                                // 显式关闭陈旧连接 (只 drop 句柄不保证发出 close 帧, 会在服务端
                                // 占到闲置超时), 不写回任何缓存状态, 并通知旧 Follower 重新选 Leader。
                                drop(g);
                                conn.close(quinn::VarInt::from_u32(0), b"superseded");
                                let _ = tx.send(Some(DialOutcome::Cancelled));
                                return Err(anyhow::anyhow!("QUIC: dial superseded by network change, please retry"));
                            }
                            g.endpoint = Some(ep);
                            g.conn = Some(conn.clone());
                            g.conn_since = Some(std::time::Instant::now());
                            g.last_failure = None;
                            g.dialing = None;
                            drop(g);
                            let _ = tx.send(Some(DialOutcome::Connected(conn.clone())));

                            // 后台监控连接关闭: 一旦服务端在首条流认证失败后 close(0), 立即结算拒绝并记录 WARN,
                            // 不必等到客户端发起"下一次"请求调 open_stream 时才感知并报警。
                            let conn_for_watcher = conn.clone();
                            let inner_weak = Arc::downgrade(&self.inner);
                            tokio::spawn(async move {
                                let reason = conn_for_watcher.closed().await;
                                if let Some(inner) = inner_weak.upgrade() {
                                    let mut g = inner.lock().unwrap_or_else(|e| e.into_inner());
                                    if g.conn.as_ref().is_some_and(|c| c.stable_id() == conn_for_watcher.stable_id()) {
                                        g.note_conn_closed(&reason);
                                        g.conn = None;
                                        g.endpoint = None;
                                    }
                                }
                            });

                            Ok((conn, false))
                        }
                        Err(e) => {
                            let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                            if g.generation != my_gen {
                                // P1-10: 拨号在途时发生过网络重置, 失败结果已陈旧 ——
                                // 不写回 last_failure (否则新接口上的首次拨号被旧错误退避误伤)。
                                drop(g);
                                let _ = tx.send(Some(DialOutcome::Cancelled));
                                return Err(e);
                            }
                            let msg = format!("{e:#}");
                            g.last_failure = Some((std::time::Instant::now(), msg.clone()));
                            g.dialing = None;
                            drop(g);
                            let _ = tx.send(Some(DialOutcome::Failed(msg)));
                            Err(e)
                        }
                    };
                }
            }
        }
    }

    /// 在共享连接上开一条 bi-stream。首次/断线时惰性单飞建 endpoint + 拨号;
    /// 若复用的缓存连接静默失效导致 `open_bi` 报错，自动清理并透明重连重试 1 次。
    pub async fn open_stream(&self) -> Result<(quinn::SendStream, quinn::RecvStream)> {
        for attempt in 0..2 {
            let (conn, was_cached) = self.get_or_dial_conn().await?;
            match conn.open_bi().await {
                Ok(s) => return Ok(s),
                Err(e) => {
                    let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                    if g.conn.as_ref().is_some_and(|c| c.stable_id() == conn.stable_id()) {
                        if let Some(reason) = conn.close_reason() {
                            g.note_conn_closed(&reason);
                        }
                        g.conn = None;
                        g.endpoint = None;
                    }
                    drop(g);
                    if !was_cached || attempt == 1 {
                        return Err(anyhow::anyhow!("QUIC: open_bi failed (connection closed): {e}"));
                    }
                    tracing::debug!("QUIC: cached connection invalidated ({e}), retrying with automatic reconnect...");
                }
            }
        }
        unreachable!()
    }

    /// 检查并结算当前连接的关闭状态 (防首个流在传输期间被服务端关闭连接后延迟结算)。
    pub fn check_conn_closed(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = &g.conn {
            if let Some(reason) = c.close_reason() {
                g.note_conn_closed(&reason);
                g.conn = None;
                g.endpoint = None;
            }
        }
    }

    /// 网络变更 (Wi-Fi ↔ 5G 等接口切换) 时重置: 关闭旧连接并清空全部缓存状态
    /// (conn/endpoint/conn_since/last_failure/拒绝退避)。下一次 `open_stream()` 立即在
    /// 新接口上重新拨号, 不等旧连接的闲置超时或旧的拒绝冷却。
    pub fn reset_on_network_change(&self) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(conn) = g.conn.take() {
            // 显式关闭旧连接 (只 drop 句柄不保证发出 close 帧, 旧连接会在服务端占到闲置超时);
            // 错误码 0 + reason 仅作日志辨识, 不携带业务语义。
            conn.close(quinn::VarInt::from_u32(0), b"net_change");
        }
        g.endpoint = None;
        g.conn_since = None;
        g.last_failure = None;
        g.reject_streak = 0;
        g.reject_until = None;
        // P1-10: 代号 +1 使所有在途拨号的结果失效 (完成时显式关闭陈旧连接、不写回状态);
        // 清空 dialing 槽位让下一次 open_stream 在新接口上立即重新选 Leader 建连。
        g.generation = g.generation.wrapping_add(1);
        g.dialing = None;
    }

    /// 连续被服务端拒绝的次数 (供测试与状态断言)。
    pub fn reject_streak(&self) -> u32 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).reject_streak
    }

    /// 是否正处于服务端拒绝后的退避冷却期内。
    pub fn is_in_rejection_cooldown(&self) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match g.reject_until {
            Some(until) => std::time::Instant::now() < until,
            None => false,
        }
    }
}

pub fn client_config(window_mb: u64, cc: QuicCc, pin: &str) -> Result<quinn::ClientConfig> {
    let mut crypto = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .context("QUIC: rustls client builder failed")?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(PinnedVerifier::new(pin.to_string())))
    .with_no_client_auth();
    crypto.alpn_protocols = vec![ALPN.to_vec()];
    let qcc = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .context("QUIC: failed to convert rustls->quinn client config")?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(qcc));
    cfg.transport_config(transport_config(window_mb, cc));
    Ok(cfg)
}

// ───────────────────────── 证书固定 (SPKI Pinning) ─────────────────────────

/// 计算 SPKI DER 的证书固定指纹: base64url 无填充 (SHA-256(SPKI DER)), 43 字符。
pub fn spki_pin(spki_der: &[u8]) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(spki_der);
    URL_SAFE_NO_PAD.encode(digest)
}

/// 生成与目标私钥文件同目录的唯一随机 `.tmp` 路径 (P1-10):
/// 固定名 tmp 会被预测/预占 (符号链接攻击、并发互踩), 随机后缀 + O_EXCL 彻底封死。
fn key_tmp_path(key_path: &std::path::Path, nonce: u64) -> std::path::PathBuf {
    let name = key_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("quic_key"));
    let mut tmp_name = name;
    tmp_name.push(format!(".{nonce:016x}.tmp"));
    key_path.with_file_name(tmp_name)
}

/// 以 O_CREAT|O_EXCL|O_NOFOLLOW + 0600 新建临时私钥文件 (P1-10):
/// O_EXCL 拒绝打开已存在的文件 (含攻击者预铺的符号链接), O_NOFOLLOW 拒绝跟随符号链接。
#[cfg(unix)]
fn create_key_tmp_file(tmp: &std::path::Path) -> std::io::Result<std::fs::File> {
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true) // = O_CREAT | O_EXCL
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(tmp)
}

/// 以 0600 权限原子写入私钥 (唯一随机 .tmp + O_CREAT|O_EXCL|O_NOFOLLOW + fsync + rename, P1-10)。
fn write_key_atomic_0600(path: &std::path::Path, content: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp_path = key_tmp_path(path, fastrand::u64(..));

    #[cfg(unix)]
    {
        use std::io::Write;
        let mut f = create_key_tmp_file(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.flush()?;
        // 先落盘再 rename: 防掉电后 rename 成功但内容是空/截断的私钥。
        f.sync_all()?;
        drop(f);
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
        f.write_all(content.as_bytes())?;
        f.flush()?;
        let _ = f.sync_all();
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path); // 失败时清掉临时私钥, 不留 0600 残片
        return Err(e);
    }
    Ok(())
}

/// 加载已有的 QUIC 私钥 (PEM), 或新生成一把并以 0600 原子写入。
/// 关键: 若文件已存在但读取/解析失败, 必须返回错误, 绝不静默重新生成!
/// PEM 明文用后 volatile 清零, 缩小私钥明文在内存中的存活窗口 (P1-10)。
pub fn load_or_generate_key(path: &std::path::Path) -> Result<rcgen::KeyPair> {
    use zeroize::Zeroize;
    if path.exists() {
        let mut pem = std::fs::read_to_string(path)
            .with_context(|| format!("QUIC: failed to read private key file `{}`", path.display()))?;
        let parsed = rcgen::KeyPair::from_pem(&pem);
        pem.zeroize();
        let key_pair = parsed
            .with_context(|| format!("QUIC: failed to parse private key file `{}` (corrupted PEM or format error)", path.display()))?;
        Ok(key_pair)
    } else {
        let key_pair = rcgen::KeyPair::generate()
            .context("QUIC: failed to generate ECDSA P-256 private key")?;
        let mut pem = key_pair.serialize_pem();
        let res = write_key_atomic_0600(path, &pem);
        pem.zeroize();
        res.with_context(|| format!("QUIC: failed to save private key to `{}`", path.display()))?;
        Ok(key_pair)
    }
}

/// 解析 PEM 证书链: 提取每个 `-----BEGIN CERTIFICATE-----`...`-----END CERTIFICATE-----`
/// 块的 base64 体并 DER 解码 (首证书 = 末端实体证书, 后续为中间证书)。
/// 其它 PEM 块 (如 PRIVATE KEY) 被忽略。手写解析以免新增依赖 (P0-04)。
fn parse_pem_cert_chain(pem: &str) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    use base64::Engine;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut certs = Vec::new();
    let mut rest = pem;
    while let Some(s) = rest.find(BEGIN) {
        rest = &rest[s + BEGIN.len()..];
        let Some(e) = rest.find(END) else {
            anyhow::bail!("QUIC: PEM certificate block is missing its END marker (truncated/corrupted file?)");
        };
        let body: String = rest[..e].chars().filter(|c| !c.is_whitespace()).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(body)
            .context("QUIC: PEM certificate block is not valid base64")?;
        certs.push(rustls::pki_types::CertificateDer::from(der));
        rest = &rest[e + END.len()..];
    }
    Ok(certs)
}

// ───────────────────────── 服务端 ─────────────────────────

/// 建一个 QUIC 服务端 endpoint, 监听 UDP `listen_addr`。
/// 私钥持久化于 `key_path` (默认 "quic_key.pem", 见下: 未配时 CWD 回落有警告)。
/// `cert_path` 配了则读真实 PEM 证书链 (首证书为末端实体证书, 可含中间证书);
/// 未配则沿用自签 `localhost` 证书, 并通过 SPKI Pinning 认证客户端。
pub fn server_endpoint(
    listen_addr: SocketAddr,
    window_mb: u64,
    cc: QuicCc,
    obfs: Option<&str>,
    key_path: Option<&str>,
    cert_path: Option<&str>,
) -> Result<quinn::Endpoint> {
    let key_path_str = match key_path {
        Some(p) => p,
        None => {
            // 向后兼容默认 "quic_key.pem", 但 CWD 回落意味着换工作目录 = 换密钥 = 换 pin =
            // 全体客户端断连, 必须显式警告 (P1-10)。
            tracing::warn!(
                "QUIC: quic_key_path 未配置, 回落到当前工作目录的 `quic_key.pem` (若重启时工作目录变化, \n\
                 私钥/pin 会变导致全体客户端断连; 生产环境请显式配置绝对路径)"
            );
            "quic_key.pem"
        }
    };
    let key_pair = load_or_generate_key(std::path::Path::new(key_path_str))?;
    let pin = spki_pin(&key_pair.public_key_der());
    tracing::info!("QUIC server certificate fingerprint (quic_pin): {pin}");

    // 证书链 (P0-04): 配了 quic_cert_path 用真实证书, 否则自签 localhost (实验默认)。
    let cert_chain: Vec<rustls::pki_types::CertificateDer<'static>> = match cert_path {
        Some(cp) => {
            let text = std::fs::read_to_string(cp)
                .with_context(|| format!("QUIC: failed to read certificate chain file `{cp}`"))?;
            let chain = parse_pem_cert_chain(&text)
                .with_context(|| format!("QUIC: failed to parse certificate chain `{cp}`"))?;
            let Some(end_entity) = chain.first() else {
                anyhow::bail!(
                    "QUIC: certificate chain file `{cp}` contains no certificates (expected PEM -----BEGIN CERTIFICATE----- blocks)"
                );
            };
            // 末端实体证书公钥必须与私钥匹配, 否则全体客户端 quic_pin 校验必败 —— 启动即失败快报错。
            let ee = webpki::EndEntityCert::try_from(end_entity)
                .with_context(|| format!("QUIC: end-entity certificate in `{cp}` is malformed"))?;
            let ee_pin = spki_pin(ee.subject_public_key_info().as_ref());
            if ee_pin != pin {
                anyhow::bail!(
                    "QUIC: end-entity certificate in `{cp}` does not match private key at `{key_path_str}` (cert pin {ee_pin} != key pin {pin})"
                );
            }
            tracing::info!("QUIC server: using configured certificate chain `{cp}` ({} certificate(s), end-entity pin matches private key)", chain.len());
            chain
        }
        None => {
            if obfs.is_none() {
                // P0-04: 自签 localhost 证书 + obfs 关闭 = 裸奔模式, 必须响铃警告。
                tracing::warn!(
                    "QUIC server: 正在以自签 `localhost` 证书运行且 quic_obfs 已关闭 —— \n\
                     ALPN h3 只能 camouflage 握手, 流量本身仍是中间盒可读/可测的明文 UDP; \n\
                     客户端认证完全依赖 quic_pin (自签证书无公共信任链)。\n\
                     生产环境请配 quic_cert_path 使用真实证书链, 或开启 quic_obfs。见 docs/quic-transport-design.md"
                );
            }
            let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
                .context("QUIC: failed to construct certificate params")?;
            let cert = params.self_signed(&key_pair)
                .context("QUIC: failed to self-sign certificate")?;
            vec![cert.der().clone()]
        }
    };
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());

    let mut crypto = rustls::ServerConfig::builder_with_provider(
        rustls::crypto::ring::default_provider().into(),
    )
    .with_protocol_versions(&[&rustls::version::TLS13])
    .context("QUIC: rustls server builder failed")?
    .with_no_client_auth()
    .with_single_cert(cert_chain, key_der.into())
    .context("QUIC: failed to configure certificate chain")?;
    crypto.alpn_protocols = vec![ALPN.to_vec()];

    let qsc = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
        .context("QUIC: failed to convert rustls->quinn server config")?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(qsc));
    server_cfg.transport_config(transport_config(window_mb, cc));
    server_cfg.max_incoming(4096);
    match obfs {
        Some(pw) => {
            tracing::info!("QUIC: Salamander obfuscation enabled (server)");
            // 混淆开: 自建 socket + 包 ObfsSocket + new_with_abstract_socket。
            let sock = std::net::UdpSocket::bind(listen_addr).context("QUIC: failed to bind server UDP socket")?;
            let runtime = quinn::default_runtime().context("QUIC: missing tokio runtime")?;
            let inner = runtime.wrap_udp_socket(sock).context("QUIC: failed to wrap socket")?;
            let obf = crate::proxy::quic_obfs::ObfsSocket::wrap(inner, pw);
            quinn::Endpoint::new_with_abstract_socket(endpoint_config(true), Some(server_cfg), obf, runtime)
                .context("QUIC: failed to bind server endpoint (obfs)")
        }
        None => quinn::Endpoint::server(server_cfg, listen_addr).context("QUIC: failed to bind server endpoint"),
    }
}

// ───────────────────────── 双向流适配器 ─────────────────────────

/// 把 QUIC 一条双向流的 (send, recv) 合成单个 AsyncRead+AsyncWrite, 供服务端握手阶段 (读头/体、
/// 写模板、读 tail) 当作一条 "TcpStream 等价物" 用。握手成功后 `into_halves` 拆回两半送 crypto 层。
pub struct QuicBiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl QuicBiStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }
    pub fn into_halves(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}

impl AsyncRead for QuicBiStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    // quinn SendStream 有同名 inherent poll_write (返 WriteError), 会抢 trait 方法, 故全限定。
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

// ───────────────────────── 辅助与验证器 ─────────────────────────

async fn resolve(host: &str, port: u16) -> Result<SocketAddr> {
    // P1-10: 走全局 DNS 缓存 (60s TTL, IPv4 优先, 并发封顶, 可选 DNS-over-TCP 上游),
    // 不再每次重拨都做一次裸 getaddrinfo (阻塞池占用 + 无缓存重复解析)。
    let ips = crate::proxy::resolver::resolve_cached(host, port)
        .await
        .map_err(|e| anyhow::anyhow!("QUIC: DNS resolution failed: {e}"))?;
    let ip = ips
        .first()
        .copied()
        .with_context(|| format!("QUIC: {host}:{port} resolved to no addresses"))?;
    Ok(SocketAddr::new(ip, port))
}

/// 基于 SPKI 指纹的服务端证书验证器 (替换原 NoVerify)。
///
/// 1. `verify_server_cert`: 仅用 SHA-256(SPKI) 指纹匹配认证服务端 (常数时间比较, 不验证书链/域名/有效期)。
/// 2. `verify_tls13_signature` / `verify_tls12_signature`: 真正验签, 证明服务端持有该 SPKI 对应的私钥 (修复 A1)。
#[derive(Debug)]
pub struct PinnedVerifier {
    pin: String,
}

impl PinnedVerifier {
    pub fn new(pin: String) -> Self {
        Self { pin }
    }
}

impl rustls::client::danger::ServerCertVerifier for PinnedVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let cert = webpki::EndEntityCert::try_from(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        let actual_pin = spki_pin(cert.subject_public_key_info().as_ref());

        use subtle::ConstantTimeEq;
        if actual_pin.len() != self.pin.len()
            || actual_pin.as_bytes().ct_eq(self.pin.as_bytes()).unwrap_u8() != 1
        {
            return Err(rustls::Error::General(format!(
                "quic_pin mismatch: expected {}, got {}",
                self.pin, actual_pin
            )));
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 判定 QUIC 连接失败是否由证书指纹 (SPKI pin) 或签名校验失败引起。
pub fn is_pin_mismatch_error(e: &quinn::ConnectionError) -> bool {
    match e {
        quinn::ConnectionError::TransportError(te) => {
            te.reason.contains("quic_pin mismatch")
                || te.reason.contains("ApplicationVerificationFailure")
                || te.reason.contains("BadSignature")
        }
        _ => {
            let s = e.to_string();
            s.contains("quic_pin mismatch")
                || s.contains("ApplicationVerificationFailure")
                || s.contains("BadSignature")
        }
    }
}

/// 分类 QUIC 握手失败错误: 若为证书指纹 (pin) 不符则给出明确排查指导, 其它情况保留原文案。
pub fn classify_quic_handshake_error(e: quinn::ConnectionError) -> anyhow::Error {
    if is_pin_mismatch_error(&e) {
        anyhow::anyhow!(
            "QUIC: server certificate fingerprint does not match quic_pin (incorrect pin, or server changed private key; run `mirage-rs quic-pin -c <config>` on server to obtain current fingerprint)"
        )
    } else {
        anyhow::Error::new(e).context("QUIC: handshake failed (peer not listening on QUIC? UDP blocked?)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quic_cc_from_config() {
        assert_eq!(QuicCc::from_config(true, None), QuicCc::Erasure);
        assert_eq!(QuicCc::from_config(false, None), QuicCc::Stock);
        assert_eq!(QuicCc::from_config(true, Some(0)), QuicCc::Erasure); // 0 = 未启用
        assert_eq!(QuicCc::from_config(true, Some(12_500_000)), QuicCc::FixedRate(12_500_000));
        assert_eq!(QuicCc::from_config(false, Some(12_500_000)), QuicCc::FixedRate(12_500_000));
    }
    use rustls::client::danger::ServerCertVerifier;

    #[test]
    fn test_spki_pin_consistency() {
        // 1. 同一 rcgen 私钥, spki_pin(key.public_key_der()) == 客户端从自签证书经 webpki 解析的 SPKI 指纹
        let key = rcgen::KeyPair::generate().unwrap();
        let server_pin = spki_pin(&key.public_key_der());

        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();

        let ee = webpki::EndEntityCert::try_from(cert.der()).unwrap();
        let client_pin = spki_pin(ee.subject_public_key_info().as_ref());

        assert_eq!(server_pin, client_pin);
        assert_eq!(server_pin.len(), 43);
    }

    #[test]
    fn test_quic_pin_format_and_config_validation() {
        // 2. 编码 43 字符 base64url; config 对缺 pin / 非法 pin 报语义问题
        let key = rcgen::KeyPair::generate().unwrap();
        let valid_pin = spki_pin(&key.public_key_der());
        assert_eq!(valid_pin.len(), 43);
        assert!(crate::config::is_valid_quic_pin(&valid_pin));

        // 长度不对
        assert!(!crate::config::is_valid_quic_pin("too_short"));
        // 含有非法字符 (+ / =)
        assert!(!crate::config::is_valid_quic_pin("+++++++++++++++++++++++++++++++++++++++++++"));

        // 测试 Config 语义检查: transport=quic 缺 pin 报错
        let cfg_no_pin = r#"{
            "inbounds": [],
            "outbounds": [{
                "type": "mirage",
                "tag": "proxy-quic",
                "server": "1.2.3.4",
                "server_port": 443,
                "password": "secret_password",
                "camouflage_host": "www.apple.com",
                "transport": "quic"
            }],
            "routing": { "default_outbound": "proxy-quic", "rules": [] }
        }"#;
        let (_, issues) = crate::config::Config::parse_with_diagnostics(cfg_no_pin).unwrap();
        assert!(issues.iter().any(|i| i.contains("quic_pin") && i.contains("必填")), "{:?}", issues);

        // transport=quic pin 格式非法报错
        let cfg_bad_pin = r#"{
            "inbounds": [],
            "outbounds": [{
                "type": "mirage",
                "tag": "proxy-quic",
                "server": "1.2.3.4",
                "server_port": 443,
                "password": "secret_password",
                "camouflage_host": "www.apple.com",
                "transport": "quic",
                "quic_pin": "invalid_pin_length"
            }],
            "routing": { "default_outbound": "proxy-quic", "rules": [] }
        }"#;
        let (_, issues) = crate::config::Config::parse_with_diagnostics(cfg_bad_pin).unwrap();
        assert!(issues.iter().any(|i| i.contains("quic_pin") && i.contains("格式非法")), "{:?}", issues);

        // transport=quic pin 正确无报错
        let cfg_good_pin = format!(r#"{{
            "inbounds": [],
            "outbounds": [{{
                "type": "mirage",
                "tag": "proxy-quic",
                "server": "1.2.3.4",
                "server_port": 443,
                "password": "secret_password",
                "camouflage_host": "www.apple.com",
                "transport": "quic",
                "quic_pin": "{valid_pin}"
            }}],
            "routing": {{ "default_outbound": "proxy-quic", "rules": [] }}
        }}"#);
        let (_, issues) = crate::config::Config::parse_with_diagnostics(&cfg_good_pin).unwrap();
        assert!(!issues.iter().any(|i| i.contains("quic_pin")), "{:?}", issues);
    }

    #[test]
    fn test_pinned_verifier_rejects_mismatched_cert() {
        // 3. PinnedVerifier 对指纹不符证书返回错误
        let key_a = rcgen::KeyPair::generate().unwrap();
        let key_b = rcgen::KeyPair::generate().unwrap();

        let pin_a = spki_pin(&key_a.public_key_der());
        let pin_b = spki_pin(&key_b.public_key_der());
        assert_ne!(pin_a, pin_b);

        let params_b = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert_b = params_b.self_signed(&key_b).unwrap();

        let verifier_a = PinnedVerifier::new(pin_a.clone());
        let server_name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let now = rustls::pki_types::UnixTime::now();

        // 用 verifier_a 去验 cert_b，必须失败
        let res = verifier_a.verify_server_cert(cert_b.der(), &[], &server_name, &[], now);
        assert!(res.is_err(), "指纹不匹配应被拒绝");

        // 用 verifier_b 去验 cert_b，必须成功
        let verifier_b = PinnedVerifier::new(pin_b);
        let res_ok = verifier_b.verify_server_cert(cert_b.der(), &[], &server_name, &[], now);
        assert!(res_ok.is_ok(), "指纹匹配应通过");
    }

    #[test]
    fn test_signature_verification_regression() {
        // 4. 签名校验回归 (关键): 用证书 A 但以另一把私钥 B 对消息签名构造 DigitallySignedStruct,
        // verify_tls13_signature 必须返回错误; 正确私钥签名必须通过。
        let key_a = rcgen::KeyPair::generate().unwrap();
        let key_b = rcgen::KeyPair::generate().unwrap();

        let params_a = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert_a = params_a.self_signed(&key_a).unwrap();

        let message = b"tls13 handshake signature transcript test message";
        let rng = ring::rand::SystemRandom::new();

        fn make_dss(scheme: rustls::SignatureScheme, sig_bytes: &[u8]) -> rustls::DigitallySignedStruct {
            use rustls::internal::msgs::codec::{Codec, Reader};
            let mut buf = Vec::new();
            scheme.encode(&mut buf);
            (sig_bytes.len() as u16).encode(&mut buf);
            buf.extend_from_slice(sig_bytes);

            let mut reader = Reader::init(&buf);
            rustls::DigitallySignedStruct::read(&mut reader).expect("valid dss")
        }

        // 构造私钥 A 的真实签名
        let ring_key_a = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &key_a.serialize_der(),
            &rng,
        ).unwrap();
        let sig_a = ring_key_a.sign(&rng, message).unwrap();
        let dss_a = make_dss(
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            sig_a.as_ref(),
        );

        // 构造私钥 B 的签名 (冒充者签名)
        let ring_key_b = ring::signature::EcdsaKeyPair::from_pkcs8(
            &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            &key_b.serialize_der(),
            &rng,
        ).unwrap();
        let sig_b = ring_key_b.sign(&rng, message).unwrap();
        let dss_b = make_dss(
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            sig_b.as_ref(),
        );

        let verifier = PinnedVerifier::new(spki_pin(&key_a.public_key_der()));

        // 正确私钥签名必须通过
        let verify_ok = verifier.verify_tls13_signature(message, cert_a.der(), &dss_a);
        assert!(verify_ok.is_ok(), "正确私钥签名必须验签成功");

        // 冒充私钥 B 的签名必须失败 (修 A1 核心安全漏洞)
        let verify_err = verifier.verify_tls13_signature(message, cert_a.der(), &dss_b);
        assert!(verify_err.is_err(), "错误私钥签名必须验签失败 (拒绝无私钥 MITM)");
    }

    #[tokio::test]
    async fn test_quic_e2e_correct_and_wrong_pin() {
        // 5. 端到端: 进程内起 QUIC 服务端 + 客户端, 正确 pin 能通信, 错误 pin 握手失败。
        let temp_dir = std::env::temp_dir().join(format!("mirage_quic_test_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&temp_dir);
        let key_path = temp_dir.join("quic_key.pem");
        let key_path_str = key_path.to_str().unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ep_server = server_endpoint(listen_addr, 2, QuicCc::Stock, None, Some(key_path_str), None).unwrap();
        let server_addr = ep_server.local_addr().unwrap();

        // 读回服务端的正确 pin
        let server_key = load_or_generate_key(&key_path).unwrap();
        let correct_pin = spki_pin(&server_key.public_key_der());

        // 服务端后台 echo 任务
        let srv_handle = tokio::spawn(async move {
            while let Some(incoming) = ep_server.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let mut buf = [0u8; 11];
                            if tokio::io::AsyncReadExt::read_exact(&mut recv, &mut buf).await.is_ok() {
                                let _ = tokio::io::AsyncWriteExt::write_all(&mut send, b"pong-quic").await;
                                let _ = tokio::io::AsyncWriteExt::shutdown(&mut send).await;
                                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                            }
                        }
                    }
                });
            }
        });

        // 1) 正确 pin 客户端: 能握手并读写数据
        let client_cfg = client_config(2, QuicCc::Stock, &correct_pin).unwrap();
        let mut ep_client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep_client.set_default_client_config(client_cfg);

        let connecting = ep_client.connect(server_addr, "localhost").unwrap();
        let conn = connecting.await.expect("正确 pin 握手应成功");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut send, b"ping-quic11").await.unwrap();
        tokio::io::AsyncWriteExt::shutdown(&mut send).await.unwrap();
        let mut reply = [0u8; 9];
        tokio::io::AsyncReadExt::read_exact(&mut recv, &mut reply).await.unwrap();
        assert_eq!(&reply, b"pong-quic");

        // 2) 错误 pin 客户端: 握手失败
        let wrong_key = rcgen::KeyPair::generate().unwrap();
        let wrong_pin = spki_pin(&wrong_key.public_key_der());
        let bad_client_cfg = client_config(2, QuicCc::Stock, &wrong_pin).unwrap();
        let mut ep_bad = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep_bad.set_default_client_config(bad_client_cfg);

        let bad_connecting = ep_bad.connect(server_addr, "localhost").unwrap();
        let bad_conn_res = bad_connecting.await;
        assert!(bad_conn_res.is_err(), "错误 pin 握手必须失败 (fail-closed)");
        let err = bad_conn_res.unwrap_err();
        assert!(is_pin_mismatch_error(&err), "错误 pin 必须被识别为 pin mismatch");
        let classified = classify_quic_handshake_error(err);
        assert!(classified.to_string().contains("server certificate fingerprint does not match quic_pin"));

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_quic_key_persistence_and_file_mode_and_corruption() {
        // 6. 持久化: 两次加载同一路径指纹不变; 文件权限 0600; 损坏的私钥文件 → 返回错误而非重新生成。
        let temp_dir = std::env::temp_dir().join(format!("mirage_key_test_{}", fastrand::u64(..)));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let key_path = temp_dir.join("quic_key.pem");

        // 第一次生成
        let key1 = load_or_generate_key(&key_path).unwrap();
        let pin1 = spki_pin(&key1.public_key_der());

        // 检查权限为 0600
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&key_path).unwrap();
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "私钥文件必须是 0600 权限");
        }

        // 第二次加载同一路径: 指纹不变
        let key2 = load_or_generate_key(&key_path).unwrap();
        let pin2 = spki_pin(&key2.public_key_der());
        assert_eq!(pin1, pin2, "两次加载同一私钥指纹必须一致");

        // 损坏测试: 篡改内容为非法垃圾数据
        std::fs::write(&key_path, b"CORRUPTED_GARBAGE_DATA_NOT_A_PEM").unwrap();
        let load_res = load_or_generate_key(&key_path);
        assert!(load_res.is_err(), "损坏的私钥文件必须返回错误 (绝不静默重新生成)");

        // 确认文件没有被静默改写
        let read_back = std::fs::read(&key_path).unwrap();
        assert_eq!(read_back, b"CORRUPTED_GARBAGE_DATA_NOT_A_PEM");

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_quic_error_classification_unit() {
        let err_pin = quinn::ConnectionError::TransportError(quinn_proto::TransportError {
            code: quinn_proto::TransportErrorCode::crypto(42),
            frame: None,
            reason: "quic_pin mismatch: expected abc, got def".to_string(),
        });
        assert!(is_pin_mismatch_error(&err_pin));
        let classified_pin = classify_quic_handshake_error(err_pin);
        assert!(classified_pin.to_string().contains("server certificate fingerprint does not match quic_pin"));

        let err_app_fail = quinn::ConnectionError::TransportError(quinn_proto::TransportError {
            code: quinn_proto::TransportErrorCode::crypto(46),
            frame: None,
            reason: "ApplicationVerificationFailure".to_string(),
        });
        assert!(is_pin_mismatch_error(&err_app_fail));

        let err_timeout = quinn::ConnectionError::TimedOut;
        assert!(!is_pin_mismatch_error(&err_timeout));
        let classified_timeout = classify_quic_handshake_error(err_timeout);
        assert!(classified_timeout.to_string().contains("QUIC: handshake failed (peer not listening on QUIC? UDP blocked?)"));
    }

    #[tokio::test]
    async fn test_quic_mux_singleflight_shares_connection_and_backoff() {
        let temp_dir = std::env::temp_dir().join(format!("mirage_mux_sf_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&temp_dir);
        let key_path = temp_dir.join("quic_key.pem");
        let key_path_str = key_path.to_str().unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ep_server = server_endpoint(listen_addr, 2, QuicCc::Stock, None, Some(key_path_str), None).unwrap();
        let server_addr = ep_server.local_addr().unwrap();
        let server_key = load_or_generate_key(&key_path).unwrap();
        let correct_pin = spki_pin(&server_key.public_key_der());

        // 统计服务端实际接受的 QUIC 连接数: 并发 open_stream 必须只产生 1 条连接
        let accepted_conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_conns_srv = accepted_conns.clone();
        let srv_handle = tokio::spawn(async move {
            while let Some(incoming) = ep_server.accept().await {
                let c_cnt = accepted_conns_srv.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        c_cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        while let Ok((mut send, _recv)) = conn.accept_bi().await {
                            let _ = tokio::io::AsyncWriteExt::write_all(&mut send, b"ok").await;
                            let _ = tokio::io::AsyncWriteExt::shutdown(&mut send).await;
                        }
                    }
                });
            }
        });

        let mux = QuicMux::new(
            "127.0.0.1",
            server_addr.port(),
            "localhost",
            false,
            false,
            None,
            2,
            QuicCc::Stock,
            Some(correct_pin.clone()),
        );

        // 8 个并发调用同时触发冷启动建连
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let m = mux.clone();
            tasks.push(tokio::spawn(async move {
                let (mut send, mut recv) = m.open_stream().await.expect("并发 open_stream 应成功");
                let _ = tokio::io::AsyncWriteExt::shutdown(&mut send).await;
                let mut out = [0u8; 2];
                tokio::io::AsyncReadExt::read_exact(&mut recv, &mut out).await.unwrap();
                out
            }));
        }
        for t in tasks {
            assert_eq!(&t.await.unwrap(), b"ok");
        }
        assert_eq!(
            accepted_conns.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "并发 open_stream 必须通过单飞共享同一条 QUIC 连接"
        );

        // 验证 Leader 取消接力: 模拟 Leader 在拨号期间被取消 (DialOutcome::Cancelled), 等待中的 Follower 应自动接力完成建连
        let cancel_mux = QuicMux::new(
            "127.0.0.1",
            server_addr.port(),
            "localhost",
            false,
            false,
            None,
            2,
            QuicCc::Stock,
            Some(correct_pin),
        );
        let (tx, rx) = tokio::sync::watch::channel(None);
        cancel_mux.inner.lock().unwrap().dialing = Some(rx);
        let m_wait = cancel_mux.clone();
        let waiter = tokio::spawn(async move {
            let (mut send, mut recv) = m_wait.open_stream().await.expect("Leader 取消后 Follower 应自动接力建连");
            let _ = tokio::io::AsyncWriteExt::shutdown(&mut send).await;
            let mut out = [0u8; 2];
            tokio::io::AsyncReadExt::read_exact(&mut recv, &mut out).await.unwrap();
            out
        });
        for _ in 0..100 {
            if tx.receiver_count() >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        tokio::task::yield_now().await;
        {
            let gen = cancel_mux.inner.lock().unwrap().generation;
            let guard = DialLeaderGuard {
                mux: &cancel_mux,
                tx: Some(tx),
                gen,
            };
            drop(guard); // 触发 DialOutcome::Cancelled
        }
        assert_eq!(&waiter.await.unwrap(), b"ok");

        // 验证失败退避: 错误 pin 建连失败后, 退避窗口内的紧随调用立即失败且复用错误消息
        let wrong_pin = spki_pin(&rcgen::KeyPair::generate().unwrap().public_key_der());
        let bad_mux = QuicMux::new(
            "127.0.0.1",
            server_addr.port(),
            "localhost",
            false,
            false,
            None,
            2,
            QuicCc::Stock,
            Some(wrong_pin),
        );
        let err1 = bad_mux.open_stream().await.unwrap_err();
        let t0 = std::time::Instant::now();
        let err2 = bad_mux.open_stream().await.unwrap_err();
        assert!(t0.elapsed() < DIAL_FAIL_BACKOFF, "退避窗口内应立即快速失败");
        assert!(err1.to_string().contains("server certificate fingerprint does not match quic_pin"));
        assert_eq!(err1.to_string(), err2.to_string());

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn rejection_predicate_and_backoff_schedule() {
        use std::time::Duration;
        let app = |code: u32| {
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: quinn::VarInt::from_u32(code),
                reason: Default::default(),
            })
        };
        assert!(is_server_rejection(&app(0), Duration::from_secs(1)), "刚建连就被 close(0) 算拒绝");
        assert!(!is_server_rejection(&app(0), Duration::from_secs(11)), "长会话后被关不算拒绝");
        assert!(!is_server_rejection(&app(7), Duration::from_secs(1)), "非 0 码不算拒绝");
        assert!(!is_server_rejection(&quinn::ConnectionError::TimedOut, Duration::from_secs(1)), "空闲超时不算拒绝");

        let secs = |n| reject_backoff(n).as_secs();
        assert_eq!((secs(1), secs(2), secs(3), secs(4)), (1, 2, 4, 8));
        assert_eq!((secs(6), secs(7), secs(50)), (30, 30, 30), "封顶 30s");
    }

    #[tokio::test]
    async fn test_quic_mux_backs_off_after_server_rejects_connection() {
        let temp_dir = std::env::temp_dir().join(format!("mirage_mux_rej_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&temp_dir);
        let key_path = temp_dir.join("quic_key.pem");
        let key_path_str = key_path.to_str().unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ep_server = server_endpoint(listen_addr, 2, QuicCc::Stock, None, Some(key_path_str), None).unwrap();
        let server_addr = ep_server.local_addr().unwrap();
        let pin = spki_pin(&load_or_generate_key(&key_path).unwrap().public_key_der());

        // 假服务端: 与真服务端认证失败时一致 —— 收到首条流就用通用码 0 关整条连接。
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_srv = accepted.clone();
        let srv_handle = tokio::spawn(async move {
            while let Some(incoming) = ep_server.accept().await {
                let cnt = accepted_srv.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if conn.accept_bi().await.is_ok() {
                            conn.close(quinn::VarInt::from_u32(0), b"");
                        }
                    }
                });
            }
        });

        let mux = QuicMux::new("127.0.0.1", server_addr.port(), "localhost", false, false, None, 2, QuicCc::Stock, Some(pin));

        let (mut send, mut recv) = mux.open_stream().await.expect("首次建连应成功");
        tokio::io::AsyncWriteExt::write_all(&mut send, b"x").await.unwrap(); // 让服务端看到这条流
        let mut b = [0u8; 1];
        let r = tokio::time::timeout(std::time::Duration::from_secs(2), tokio::io::AsyncReadExt::read(&mut recv, &mut b))
            .await
            .expect("服务端应在 2s 内关闭连接");
        assert!(r.is_err(), "连接被服务端关闭后读取应报错");

        // 冷却窗口内: 立即快速失败, 不再重做 QUIC 握手 (服务端只见过 1 条连接)。
        let t0 = std::time::Instant::now();
        let err = mux.open_stream().await.unwrap_err();
        assert!(t0.elapsed() < std::time::Duration::from_millis(300), "冷却内应立即失败, 实际 {:?}", t0.elapsed());
        assert!(err.to_string().contains("server rejected"), "错误应提示服务端拒绝: {err}");
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1, "冷却期内不得重新拨号");

        // 冷却 (第 1 次 = 1s) 结束后可以重新建连。
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        let _ = mux.open_stream().await.expect("冷却结束后应能重新建连");
        // 服务端的 accept 计数与客户端握手完成之间有先后差, 轮询等它追上 (上限 1s)。
        for _ in 0..100 {
            if accepted.load(std::sync::atomic::Ordering::SeqCst) >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 2);

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    /// 客户端 QUIC 出站口令错误时，第一次请求失败（如首个流读报错 / 连接被服务端 close(0)）
    /// 必须立即结算拒绝并进入退避冷却期，而无需等到第二次调用 open_stream。
    #[tokio::test]
    async fn test_quic_mux_first_failure_settles_rejection() {
        let temp_dir = std::env::temp_dir().join(format!("mirage_mux_first_rej_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&temp_dir);
        let key_path = temp_dir.join("quic_key.pem");
        let key_path_str = key_path.to_str().unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ep_server = server_endpoint(listen_addr, 2, QuicCc::Stock, None, Some(key_path_str), None).unwrap();
        let server_addr = ep_server.local_addr().unwrap();
        let pin = spki_pin(&load_or_generate_key(&key_path).unwrap().public_key_der());

        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let accepted_srv = accepted.clone();
        let srv_handle = tokio::spawn(async move {
            while let Some(incoming) = ep_server.accept().await {
                let cnt = accepted_srv.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        cnt.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if conn.accept_bi().await.is_ok() {
                            conn.close(quinn::VarInt::from_u32(0), b"");
                        }
                    }
                });
            }
        });

        let mux = QuicMux::new("127.0.0.1", server_addr.port(), "localhost", false, false, None, 2, QuicCc::Stock, Some(pin));

        // 第一次发起请求: open_stream 建立连接并开出流
        let (mut send, mut recv) = mux.open_stream().await.expect("首条流建连应成功");
        assert_eq!(mux.reject_streak(), 0, "建连成功时 streak 仍为 0");

        // 发送首包触发展示: 服务端认证失败 close(0)
        tokio::io::AsyncWriteExt::write_all(&mut send, b"dummy_bad_token").await.unwrap();
        let mut b = [0u8; 1];
        let r = tokio::time::timeout(std::time::Duration::from_secs(2), tokio::io::AsyncReadExt::read(&mut recv, &mut b))
            .await
            .expect("服务端应在 2s 内关闭连接");
        assert!(r.is_err(), "服务端关闭后读流报错");

        // 模拟 handler 完成后调用 check_conn_closed (或后台 watcher 结算)
        mux.check_conn_closed();

        // 核心验证: 第一次失败即完成拒绝结算, streak 升为 1 且处于冷却中
        assert_eq!(mux.reject_streak(), 1, "第一次失败必须已立即完成结算，streak = 1");
        assert!(mux.is_in_rejection_cooldown(), "第一次失败后必须已处于冷却中");

        // 后续请求在冷却期内直接返回服务端拒绝的明确错误提示
        let err = mux.open_stream().await.unwrap_err();
        assert!(err.to_string().contains("server rejected this client's connection"), "错误提示必须明确指示拒绝: {err}");
        assert_eq!(mux.reject_streak(), 1, "同一连接不得重复累加拒绝计数");
        assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1, "冷却期间不得重新发起拨号建连");

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_quic_mux_reset_on_network_change_clears_cached_state() {
        let mux = QuicMux::new("127.0.0.1", 1, "localhost", false, false, None, 2, QuicCc::Stock, None);
        // 模拟"刚被拒绝/拨号失败"的残留状态。
        {
            let mut g = mux.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.conn_since = Some(std::time::Instant::now());
            g.last_failure = Some((std::time::Instant::now(), "stale dial failure".to_string()));
            g.reject_streak = 3;
            g.reject_until = Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
        }
        assert_eq!(mux.reject_streak(), 3);
        assert!(mux.is_in_rejection_cooldown());

        mux.reset_on_network_change();

        // 重置后: 无缓存 conn/endpoint, 无失败/退避残留 —— 下一次 open_stream 立即在新接口上拨号。
        assert_eq!(mux.reject_streak(), 0);
        assert!(!mux.is_in_rejection_cooldown());
        let g = mux.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert!(g.conn.is_none());
        assert!(g.endpoint.is_none());
        assert!(g.conn_since.is_none());
        assert!(g.last_failure.is_none());
    }

    #[test]
    fn test_quic_target_unreachable_err_predicate() {
        let err_unreachable = std::io::Error::from(quinn::ReadError::Reset(quinn::VarInt::from_u32(QUIC_RESET_TARGET_UNREACHABLE)));
        assert!(is_quic_target_unreachable_err(&err_unreachable));

        let err_other_reset = std::io::Error::from(quinn::ReadError::Reset(quinn::VarInt::from_u32(0)));
        assert!(!is_quic_target_unreachable_err(&err_other_reset));

        let err_another_reset = std::io::Error::from(quinn::ReadError::Reset(quinn::VarInt::from_u32(1)));
        assert!(!is_quic_target_unreachable_err(&err_another_reset));

        let err_closed = std::io::Error::from(quinn::ReadError::ClosedStream);
        assert!(!is_quic_target_unreachable_err(&err_closed));

        let err_io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "generic reset");
        assert!(!is_quic_target_unreachable_err(&err_io));
    }

    #[tokio::test]
    async fn test_quic_stream_reset_target_unreachable_loopback() {
        let temp_dir = std::env::temp_dir().join(format!("mirage_quic_rst_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&temp_dir);
        let key_path = temp_dir.join("quic_key.pem");
        let key_path_str = key_path.to_str().unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ep_server = server_endpoint(listen_addr, 2, QuicCc::Stock, None, Some(key_path_str), None).unwrap();
        let server_addr = ep_server.local_addr().unwrap();
        let pin = spki_pin(&load_or_generate_key(&key_path).unwrap().public_key_der());

        let srv_handle = tokio::spawn(async move {
            while let Some(incoming) = ep_server.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        if let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            // 模拟服务端路由拒绝: 用 0x18 重置流
                            let _ = send.reset(quinn::VarInt::from_u32(QUIC_RESET_TARGET_UNREACHABLE));
                            let _ = recv.stop(quinn::VarInt::from_u32(QUIC_RESET_TARGET_UNREACHABLE));
                        }
                        let _ = conn.closed().await;
                    }
                });
            }
        });

        let mux = QuicMux::new("127.0.0.1", server_addr.port(), "localhost", false, false, None, 2, QuicCc::Stock, Some(pin));
        let (mut send, mut recv) = mux.open_stream().await.expect("open_stream should succeed");
        tokio::io::AsyncWriteExt::write_all(&mut send, b"hello").await.unwrap();

        let mut buf = [0u8; 16];
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tokio::io::AsyncReadExt::read(&mut recv, &mut buf),
        )
        .await
        .expect("read should complete within 2s");

        assert!(res.is_err(), "reading from reset stream must return Err");
        let err = res.unwrap_err();
        assert!(
            is_quic_target_unreachable_err(&err),
            "expected QUIC_RESET_TARGET_UNREACHABLE, got: {err:?}"
        );

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_max_concurrent_uni_streams_is_nonzero() {
        // P0-04 / RFC 9114 §6.2: ALPN=h3 的端点必须支持单向流, 通告 initial_max_streams_uni=0
        // 与协议自相矛盾; 同时上限必须小 —— 未认证 uni-stream 的内存要有界。
        const {
            assert!(MAX_CONCURRENT_UNI_STREAMS > 0, "ALPN=h3 要求通告非零的 max_concurrent_uni_streams");
            assert!(MAX_CONCURRENT_UNI_STREAMS <= 8, "上限必须小: 未认证 uni-stream 内存须有界");
        };
    }

    #[tokio::test]
    async fn test_quic_uni_stream_limit_enforced_by_server() {
        // 服务端通告的 uni-stream 上限被真实执行: 前 MAX 条可开, 第 MAX+1 条因预算耗尽而挂起
        // (quinn 对超额 open_uni 不报错而是等待服务端 MAX_STREAMS 补额 —— 超时未返回即上限生效)。
        let temp_dir = std::env::temp_dir().join(format!("mirage_quic_uni_{}", fastrand::u64(..)));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let key_path = temp_dir.join("quic_key.pem");
        let key_path_str = key_path.to_str().unwrap();

        let listen_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let ep_server = server_endpoint(listen_addr, 2, QuicCc::Stock, None, Some(key_path_str), None).unwrap();
        let server_addr = ep_server.local_addr().unwrap();
        let pin = spki_pin(&load_or_generate_key(&key_path).unwrap().public_key_der());

        let srv_handle = tokio::spawn(async move {
            while let Some(incoming) = ep_server.accept().await {
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        let _ = conn.closed().await; // 保持连接存活至客户端结束, 无需读流
                    }
                });
            }
        });

        let client_cfg = client_config(2, QuicCc::Stock, &pin).unwrap();
        let mut ep_client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep_client.set_default_client_config(client_cfg);
        let conn = ep_client.connect(server_addr, "localhost").unwrap().await.unwrap();

        let mut streams = Vec::new();
        for i in 0..MAX_CONCURRENT_UNI_STREAMS {
            streams.push(
                conn.open_uni()
                    .await
                    .unwrap_or_else(|e| panic!("uni stream #{i} 应可打开: {e}")),
            );
        }
        let overflow = tokio::time::timeout(std::time::Duration::from_millis(400), conn.open_uni()).await;
        assert!(
            overflow.is_err(),
            "超出通告的 max_concurrent_uni_streams 时 open_uni 应因预算耗尽而挂起 (无 MAX_STREAMS 补额)"
        );

        srv_handle.abort();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_wnd_mb_from_env_clamped() {
        // P1-10: MIRAGE_QUIC_WND 鈐制到 1..=256; 缺失/非法值回落 config 默认。
        assert_eq!(wnd_mb_from_env(None, 8), 8);
        assert_eq!(wnd_mb_from_env(Some(""), 8), 8);
        assert_eq!(wnd_mb_from_env(Some("abc"), 8), 8);
        assert_eq!(wnd_mb_from_env(Some("0"), 8), 1, "0 鈐到下限 1");
        assert_eq!(wnd_mb_from_env(Some("-1"), 8), 8, "u64 解析失败 → 默认值");
        assert_eq!(wnd_mb_from_env(Some("4"), 8), 4);
        assert_eq!(wnd_mb_from_env(Some("256"), 8), 256);
        assert_eq!(wnd_mb_from_env(Some("999999"), 8), 256, "鈐到上限 256");
        assert_eq!(wnd_mb_from_env(Some("18446744073709551615"), 8), 256, "u64::MAX 鈐到 256 (防窗口溢出)");
    }

    #[test]
    fn test_write_key_atomic_0600_and_tmp_hardening() {
        // P1-10: 0600 权限; 唯一随机 tmp; tmp 创建助手拒绝符号链接与已存在文件 (O_EXCL|O_NOFOLLOW)。
        let temp_dir = std::env::temp_dir().join(format!("mirage_keyw_{}", fastrand::u64(..)));
        std::fs::create_dir_all(&temp_dir).unwrap();
        let key_path = temp_dir.join("quic_key.pem");

        write_key_atomic_0600(&key_path, "PEM-CONTENT").unwrap();
        assert_eq!(std::fs::read_to_string(&key_path).unwrap(), "PEM-CONTENT");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "私钥文件必须是 0600 权限");

            // 写入后不得有任何 .tmp 残留 (rename 成功路径)。
            let leftovers: Vec<String> = std::fs::read_dir(&temp_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".tmp"))
                .collect();
            assert!(leftovers.is_empty(), "写入后不得有 .tmp 残留: {leftovers:?}");

            // tmp 路径唯一且同目录。
            let t1 = key_tmp_path(&key_path, 1);
            let t2 = key_tmp_path(&key_path, 2);
            assert_ne!(t1, t2, "tmp 路径必须随 nonce 唯一");
            assert_eq!(t1.parent(), Some(key_path.parent().unwrap()), "tmp 必须与目标同目录");

            // O_EXCL: 打开已存在的 tmp 路径必须失败。
            let existing = temp_dir.join("exist.tmp");
            std::fs::write(&existing, b"x").unwrap();
            assert!(create_key_tmp_file(&existing).is_err(), "O_EXCL 必须拒绝已存在文件");

            // O_NOFOLLOW: 把符号链接当 tmp 打开必须失败 (绝不写入链接目标)。
            let link = temp_dir.join("link.tmp");
            std::os::unix::fs::symlink(&key_path, &link).unwrap();
            assert!(create_key_tmp_file(&link).is_err(), "O_NOFOLLOW 必须拒绝符号链接");
        }

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_mux_generation_invalidates_stale_dial_state() {
        // P1-10: reset_on_network_change 升代号并清 dialing; 旧代号 guard 的迟到清理
        // 不得误清新代号的 dialing 槽位。
        let mux = QuicMux::new("127.0.0.1", 1, "localhost", false, false, None, 2, QuicCc::Stock, None);
        let gen0 = mux.inner.lock().unwrap().generation;

        // 模拟旧代号 Leader 占用 dialing 槽位。
        let (tx, rx) = tokio::sync::watch::channel(None);
        {
            let mut g = mux.inner.lock().unwrap();
            g.dialing = Some(rx);
        }
        let stale_guard = DialLeaderGuard { mux: &mux, tx: Some(tx), gen: gen0 };

        // 网络切换: 代号 +1, dialing 清空, 其余缓存状态照旧清空。
        mux.reset_on_network_change();
        {
            let g = mux.inner.lock().unwrap();
            assert_eq!(g.generation, gen0 + 1);
            assert!(g.dialing.is_none());
            assert!(g.conn.is_none() && g.endpoint.is_none() && g.last_failure.is_none());
        }

        // 新代号 Leader 重新占用槽位。
        let (_tx2, rx2) = tokio::sync::watch::channel(None);
        {
            let mut g = mux.inner.lock().unwrap();
            g.dialing = Some(rx2);
        }

        // 旧 Leader 的 guard 迟到 drop: 不得清掉新代号的 dialing 槽位。
        drop(stale_guard);
        {
            let g = mux.inner.lock().unwrap();
            assert!(g.dialing.is_some(), "旧代号 guard 不得清除新代号的 dialing 槽位");
            assert_eq!(g.generation, gen0 + 1);
        }
    }

    #[tokio::test]
    async fn test_pre_packet_suppressed_when_obfs_enabled() {
        // P0-04: pre_packet 严格门控在 obfs.is_none() —— obfs 开时不得发裸包。
        let recv = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = recv.local_addr().unwrap();
        recv.set_read_timeout(Some(std::time::Duration::from_millis(400))).unwrap();

        // obfs 开: pre_packet=true 也不应有包到达。
        {
            let ep = make_client_endpoint(addr, false, true, Some("test-obfs-pw")).unwrap();
            let mut buf = [0u8; 128];
            let r = recv.recv_from(&mut buf);
            assert!(r.is_err(), "obfs 开启时不得发送 pre-packet: {:?}", r.map(|(_, n)| n));
            drop(ep);
        }

        // obfs 关: pre_packet=true 应有包到达 (8~64B 随机长度)。
        {
            let ep = make_client_endpoint(addr, false, true, None).unwrap();
            let mut buf = [0u8; 128];
            let r = recv.recv_from(&mut buf);
            assert!(r.is_ok(), "obfs 关闭时应发送 pre-packet");
            assert!((8..=64).contains(&r.unwrap().0), "pre-packet 长度须为 8~64B");
            drop(ep);
        }
    }
}
