//! WireGuard 隧道运行时: 异步 pump 把 UDP socket、boringtun `Tunn`、smoltcp 三者串起来。
//!
//! 一个 `WgTunnel` = 一条到某 WG peer 的隧道, 内部跑一个 pump 任务:
//!
//! 1. **收**: UDP recv → `Tunn::decapsulate` → 明文 IP 包 → `WgDevice::push_rx`
//! 2. **poll**: `Interface::poll` 驱动 smoltcp (它消费 rx、产出 tx)
//! 3. **发**: `WgDevice::pop_tx` → `Tunn::encapsulate` → UDP send
//! 4. **定时器**: 周期 `Tunn::update_timers` (握手重试 / 密钥轮换 / keepalive)
//!
//! 三个必须做对、做错就静默不通的点:
//!
//! - `decapsulate` 返回 `WriteToNetwork` 时**必须把包发回网络**(那是握手应答/cookie),
//!   且要**反复用空 datagram 再调**直到 `Done` —— 一次 UDP 报文可能解出多个待发包,
//!   漏了后续调用会卡在握手中间。
//! - `update_timers` 必须周期驱动: 不调则握手永不重试、密钥不轮换、keepalive 不发,
//!   表现为"连一会儿就悄悄断"。
//! - smoltcp 的 `poll` 要在 rx 入队后、tx 出队前调, 否则包在队列里空转一轮。

use super::device::WgDevice;
use super::WgConfig;
use anyhow::{Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use smoltcp::iface::{Config as IfConfig, Interface, SocketSet};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use std::sync::Mutex;
use tokio::sync::Notify;

/// 收包缓冲。取 UDP 载荷上限, 免得对端用大 MTU 时 `recv` 静默截断 —— 截断的包
/// 认证必然失败, 表现为"隧道通但偶发丢包", 极难查。每隧道两块, 开销可忽略。
const MAX_DATAGRAM: usize = 65535;
/// boringtun 数据包头开销 (4 类型 + 4 index + 8 counter + 16 tag)。
const WG_DATA_OVERHEAD: usize = 32;
/// 允许的最大隧道 MTU。**超了 boringtun 会 panic 而非报错**
/// (`format_packet_data`: `panic!("The destination buffer is too small")`),
/// 而 pump 跑在 spawn 任务里, panic 只会让隧道静默死掉。故在建隧道时就挡住。
const MAX_MTU: usize = MAX_DATAGRAM - WG_DATA_OVERHEAD;
/// 定时器驱动间隔。WG 协议的重传/轮换都是秒级, 250ms 足够精细又不烧 CPU。
const TIMER_TICK: Duration = Duration::from_millis(250);

/// 一条 WireGuard 隧道的共享状态。pump 任务与调用方 (创建 socket 的一侧) 共用。
///
/// drop 时 pump 任务会被 abort (见 `Drop`) —— pump 持有 `inner` 的 Arc 克隆, 单靠引用计数
/// 永远归不了零, 不显式 abort 就是每条废弃隧道留一个每 250ms 空转的任务。
pub struct WgTunnel {
    pub(crate) inner: Arc<Mutex<TunnelInner>>,
    /// 隧道内本端地址, 建 smoltcp socket 时作源地址。
    pub local_addr: std::net::IpAddr,
    /// smoltcp 单调时钟起点。必须与 pump 用同一个, 否则两边时间轴对不上。
    pub(crate) start: std::time::Instant,
    /// 通知 pump "有出站数据待发", 别干等下个 tick。
    pub(crate) wake: Arc<Notify>,
    /// 隧道内本端端口分配游标。见 [`WgTunnel::alloc_port`]。
    next_port: std::sync::atomic::AtomicU32,
    /// 隧道内 DNS 解析器 (配了 `dns` 才有)。每条隧道一份缓存。
    pub(crate) dns: Option<super::dns::TunnelDns>,
    /// pump 是否还活着。pump 退出 (致命错误 / panic / abort) 时经 RAII guard 置 `false`,
    /// 调用方据此发现死隧道并重建。
    alive: Arc<std::sync::atomic::AtomicBool>,
    pump: tokio::task::JoinHandle<()>,
}

impl Drop for WgTunnel {
    fn drop(&mut self) {
        self.pump.abort();
    }
}

pub(crate) struct TunnelInner {
    pub(crate) tunn: Tunn,
    pub(crate) device: WgDevice,
    pub(crate) iface: Interface,
    pub(crate) sockets: SocketSet<'static>,
}

/// 锁中毒即隧道已废 (某处 panic 过), 但没必要因此再 panic 一次级联炸掉调用方。
pub(crate) fn lock_inner(m: &Mutex<TunnelInner>) -> std::sync::MutexGuard<'_, TunnelInner> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// smoltcp 需要一个单调时钟。用进程启动起点的相对毫秒。
fn smol_now(start: std::time::Instant) -> SmolInstant {
    SmolInstant::from_millis(start.elapsed().as_millis() as i64)
}

/// 按 peer 地址族选本地绑定地址: v6 peer 绑 `[::]:0`, v4 peer 绑 `0.0.0.0:0`。
/// 绑错地址族的话 `connect` 会直接报 "address family not supported" /
/// "cannot assign requested address"。
pub(crate) fn bind_addr_for(peer: std::net::SocketAddr) -> &'static str {
    match peer {
        std::net::SocketAddr::V6(_) => "[::]:0",
        std::net::SocketAddr::V4(_) => "0.0.0.0:0",
    }
}

/// 把 peer endpoint 解析成单个具体 `SocketAddr`。
///
/// 已是字面量地址 (`192.0.2.1:51820` / `[2001:db8::1]:51820`) 时直接用, 不打 DNS;
/// 否则走 `lookup_host` (支持域名)。v4/v6 都解析出来时优先 IPv4; 只有 v6 可用
/// (endpoint 是 `[v6]:port` 或域名只有 v6 记录) 时用 v6。
async fn resolve_peer_endpoint(endpoint: &str) -> Result<std::net::SocketAddr> {
    if let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() {
        return Ok(addr);
    }
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(endpoint)
        .await
        .with_context(|| format!("WireGuard: failed to resolve endpoint {endpoint}"))?
        .collect();
    addrs
        .iter()
        .find(|a| a.is_ipv4())
        .or_else(|| addrs.first())
        .copied()
        .with_context(|| format!("WireGuard: endpoint {endpoint} resolved to no address"))
}

impl WgTunnel {
    /// 建立隧道: 绑本地 UDP、connect 到 peer endpoint、装配 smoltcp 接口, 并起 pump 任务。
    ///
    /// 注意这里**不等握手完成** —— WG 握手由首个数据触发, 或由 `update_timers` 驱动。
    /// 调用方拿到 tunnel 后直接建 socket 即可, smoltcp 的重传会兜住握手期间的丢包。
    pub async fn connect(cfg: &WgConfig) -> Result<Self> {
        if cfg.mtu == 0 || cfg.mtu > MAX_MTU {
            anyhow::bail!(
                "WireGuard mtu invalid: {} (must be in 1..={}); exceeding limit causes panic during boringtun encryption, \
                 silently breaking the tunnel. Common value is 1420.",
                cfg.mtu,
                MAX_MTU
            );
        }
        // 先解析 peer, 再按 peer 地址族绑本地 socket (v6 peer 必须绑 [::]:0);
        // connect 后 send/recv 只与该 peer 通信。
        let peer_addr = resolve_peer_endpoint(&cfg.endpoint).await?;
        let udp = UdpSocket::bind(bind_addr_for(peer_addr))
            .await
            .context("WireGuard: failed to bind local UDP socket")?;
        udp.connect(peer_addr)
            .await
            .with_context(|| format!("WireGuard: failed to connect to peer endpoint {}", cfg.endpoint))?;
        let udp = Arc::new(udp);

        let tunn = super::build_tunn(cfg, 1);

        let mut device = WgDevice::new(cfg.mtu);
        // Medium::Ip 无硬件地址。
        let if_cfg = IfConfig::new(HardwareAddress::Ip);
        let start = std::time::Instant::now();
        let mut iface = Interface::new(if_cfg, &mut device, smol_now(start));
        iface.update_ip_addrs(|addrs| {
            let cidr = match cfg.address {
                std::net::IpAddr::V4(v4) => IpCidr::new(IpAddress::Ipv4(v4), 32),
                std::net::IpAddr::V6(v6) => IpCidr::new(IpAddress::Ipv6(v6), 128),
            };
            let _ = addrs.push(cidr);
        });

        let inner = Arc::new(Mutex::new(TunnelInner {
            tunn,
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
        }));

        let wake = Arc::new(Notify::new());
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let pump = tokio::spawn(pump(inner.clone(), udp, start, wake.clone(), alive.clone()));

        Ok(Self {
            inner,
            local_addr: cfg.address,
            start,
            wake,
            // 起点随机: 不同隧道/不同进程不要都从 1024 开始复用同一批端口。
            next_port: std::sync::atomic::AtomicU32::new(fastrand::u32(..)),
            dns: cfg.dns.map(super::dns::TunnelDns::new),
            alive,
            pump,
        })
    }

    /// pump 任务是否还活着。`false` 表示隧道已死 (pump 已退出), 调用方应重建。
    pub fn is_alive(&self) -> bool {
        self.alive.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 分配一个隧道内本端端口。
    ///
    /// **顺序分配而非随机**: 端口空间只有约 64K, 随机取在 500 条并发时碰撞概率已达 86%
    /// (生日问题)。而 smoltcp 按 (本地端口, 对端) 派发 —— 同端口**且**同目标的两个 socket
    /// 会造成派发歧义, 数据被送进另一条连接。代理场景大量连接打同一个热门目标, 这不是
    /// 理论风险。顺序分配把碰撞推迟到 6.4 万条**同时存活**的连接之后。
    pub(crate) fn alloc_port(&self) -> u16 {
        let n = self.next_port.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        1024 + (n % (65536 - 1024)) as u16
    }

    /// 驱动一次 smoltcp poll 并叫醒 pump 立刻发包。**同步**, 以便从 `poll_read`/
    /// `poll_write` 这类非 async 上下文调用。
    ///
    /// 应用往 smoltcp socket 写完数据后必须调用: 否则出站包躺在队列里, 要等下一次
    /// UDP 收包或 250ms tick 才发得出去 —— 每个往返白加最多 250ms 延迟。
    pub(crate) fn poll_now(&self) {
        {
            let mut g = lock_inner(&self.inner);
            let g = &mut *g;
            g.iface.poll(smol_now(self.start), &mut g.device, &mut g.sockets);
        }
        self.wake.notify_one();
    }
}

/// 持锁期间**只做纯计算**, 把要发的加密数据报收集起来由调用方在锁外发送。
///
/// 这是硬约束而非风格选择: `TunnelInner` 用同步 `Mutex` (`poll_read`/`poll_write` 是同步的,
/// 锁不了 async mutex), 一旦持锁 `.await` 就会把整个 runtime worker 连同锁一起卡住。
fn poll_and_collect(g: &mut TunnelInner, start: std::time::Instant) -> Vec<Vec<u8>> {
    g.iface.poll(smol_now(start), &mut g.device, &mut g.sockets);
    let mut out = Vec::new();
    let mut buf = vec![0u8; MAX_DATAGRAM];
    while let Some(pkt) = g.device.pop_tx() {
        match g.tunn.encapsulate(&pkt, &mut buf) {
            TunnResult::WriteToNetwork(p) => out.push(p.to_vec()),
            TunnResult::Err(e) => tracing::debug!("[WG] encapsulate: {e:?}"),
            _ => {}
        }
    }
    out
}

/// 榨干 boringtun 内部排队的待发包。
///
/// **必须循环**: 一次 `decapsulate` 可能产生多个待发包 (握手应答 + 排队的数据),
/// 只发第一个会卡在握手中途。
fn drain_queued(g: &mut TunnelInner, out: &mut Vec<Vec<u8>>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        match g.tunn.decapsulate(None, &[], &mut buf) {
            TunnResult::WriteToNetwork(p) => out.push(p.to_vec()),
            _ => break,
        }
    }
}

/// RAII 守卫: pump 无论怎么退出 (正常返回 / panic / 任务被 abort) 都把隧道标记为已死,
/// 调用方靠 `is_alive()` 发现并重建。
struct AliveDrop(Arc<std::sync::atomic::AtomicBool>);

impl Drop for AliveDrop {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::Relaxed);
    }
}

/// UDP recv 的错误是否"暂时性" (peer 重启、瞬时 ICMP 不可达等) —— 这类错误不该拆隧道,
/// 重试即可。
///
/// Linux 上已 connect 的 UDP socket 收到 ICMP Port Unreachable (如对端进程重启、旧
/// 五元组失效) 时 recv 返回 ECONNREFUSED; peer 主机/网络瞬时不可达则报
/// EHOSTUNREACH/ENETUNREACH 等。这些都自行恢复 —— WG 的重传/keepalive 会重建会话。
fn is_transient_udp_recv_err(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    if matches!(
        e.kind(),
        ErrorKind::ConnectionRefused | ErrorKind::Interrupted | ErrorKind::WouldBlock
    ) {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = e.raw_os_error() {
        return matches!(
            code,
            libc::EHOSTUNREACH
                | libc::ENETUNREACH
                | libc::ECONNRESET
                | libc::EHOSTDOWN
                | libc::ENETDOWN
                | libc::EMSGSIZE
        );
    }
    false
}

/// pump 主循环。任一步失败只记日志继续 —— 隧道是尽力而为, 单个包出错不该拆掉整条隧道;
/// 只有 recv 遇到非暂时性致命错误才退出 (并经 `AliveDrop` 把 `alive` 置 false)。
async fn pump(
    inner: Arc<Mutex<TunnelInner>>,
    udp: Arc<UdpSocket>,
    start: std::time::Instant,
    wake: Arc<Notify>,
    alive: Arc<std::sync::atomic::AtomicBool>,
) {
    let _alive_guard = AliveDrop(alive);

    let mut net_buf = vec![0u8; MAX_DATAGRAM];
    let mut dec_buf = vec![0u8; MAX_DATAGRAM];
    let mut tick = tokio::time::interval(TIMER_TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    // 暂时性 recv 错误的日志限速用: 至多 10s 一条, 免得对端持续不可达时刷屏。
    let mut last_transient_err_log: Option<std::time::Instant> = None;

    loop {
        // 每轮产出一批待发数据报, 统一在锁外发送。
        let out: Vec<Vec<u8>> = tokio::select! {
            // ── 收: UDP → decapsulate → smoltcp rx ──
            r = udp.recv(&mut net_buf) => {
                let n = match r {
                    Ok(n) => n,
                    Err(e) => {
                        if is_transient_udp_recv_err(&e) {
                            // 暂时性错误 (peer 重启 / 瞬时 ICMP 不可达): 不拆隧道, 稍候重试。
                            // sleep 防对端持续不可达时紧循环烧 CPU; 日志限速防刷屏。
                            let now = std::time::Instant::now();
                            if last_transient_err_log
                                .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(10))
                            {
                                tracing::debug!("[WG] transient UDP recv error, will retry: {e}");
                                last_transient_err_log = Some(now);
                            }
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                        tracing::warn!("[WG] UDP recv failed (fatal), tunnel exiting: {e}");
                        return;
                    }
                };
                let mut g = lock_inner(&inner);
                let g = &mut *g;
                let mut out = Vec::new();
                match g.tunn.decapsulate(None, &net_buf[..n], &mut dec_buf) {
                    // 握手应答/cookie: 发回网络。
                    TunnResult::WriteToNetwork(p) => {
                        out.push(p.to_vec());
                        drain_queued(g, &mut out);
                    }
                    TunnResult::WriteToTunnelV4(pkt, _) | TunnResult::WriteToTunnelV6(pkt, _) => {
                        g.device.push_rx(pkt.to_vec());
                    }
                    TunnResult::Err(e) => tracing::debug!("[WG] decapsulate: {e:?}"),
                    TunnResult::Done => {}
                }
                out.extend(poll_and_collect(g, start));
                out
            }

            // ── 定时器: 握手重试 / 密钥轮换 / keepalive ──
            _ = tick.tick() => {
                let mut g = lock_inner(&inner);
                let g = &mut *g;
                let mut out = Vec::new();
                let mut tbuf = vec![0u8; MAX_DATAGRAM];
                if let TunnResult::WriteToNetwork(p) = g.tunn.update_timers(&mut tbuf) {
                    out.push(p.to_vec());
                }
                out.extend(poll_and_collect(g, start));
                out
            }

            // ── 被叫醒: 应用刚写了数据, 立刻发, 别等 tick ──
            _ = wake.notified() => {
                let mut g = lock_inner(&inner);
                poll_and_collect(&mut g, start)
            }
        };

        for p in out {
            if udp.send(&p).await.is_err() {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 隧道能建立且不阻塞: connect 只做 bind/connect + 装配, **不等握手**。
    /// (对端是黑洞地址, 握手不会成功, 但 connect 必须立刻返回。)
    #[tokio::test]
    async fn connect_does_not_block_on_handshake() {
        let cfg = WgConfig {
            private_key: [0x01u8; 32],
            peer_public_key: [0x02u8; 32],
            preshared_key: None,
            // 保留段, 不会有回应
            endpoint: "192.0.2.1:51820".into(),
            address: "10.0.0.2".parse().unwrap(),
            mtu: 1420,
            persistent_keepalive: None,
            dns: None,
        };
        let t = tokio::time::timeout(Duration::from_secs(3), WgTunnel::connect(&cfg))
            .await
            .expect("connect 不该阻塞等握手")
            .expect("建隧道应成功");
        assert_eq!(t.local_addr, cfg.address);
    }

    /// pump 起来后应主动发出握手 initiation —— 证明定时器真在驱动 Tunn。
    /// 用一个本地 UDP socket 冒充 peer, 收第一个包检查是不是 WG handshake-init。
    #[tokio::test]
    async fn pump_sends_handshake_to_peer() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();

        let cfg = WgConfig {
            private_key: [0x03u8; 32],
            peer_public_key: [0x04u8; 32],
            preshared_key: None,
            endpoint: peer_addr.to_string(),
            address: "10.0.0.2".parse().unwrap(),
            mtu: 1420,
            // 开 keepalive, 让定时器有活干
            persistent_keepalive: Some(1),
            dns: None,
        };
        let _t = WgTunnel::connect(&cfg).await.unwrap();

        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
            .await
            .expect("5s 内应收到 WG 握手包 (说明 pump 定时器在驱动)")
            .unwrap();
        assert_eq!(buf[0], 1, "应为 handshake initiation (type=1)");
        assert_eq!(n, 148, "handshake-init 固定 148 字节");
    }

    fn cfg_to(endpoint: String, mtu: usize) -> WgConfig {
        WgConfig {
            private_key: [0x05u8; 32],
            peer_public_key: [0x06u8; 32],
            preshared_key: None,
            endpoint,
            address: "10.0.0.2".parse().unwrap(),
            mtu,
            persistent_keepalive: Some(1),
            dns: None,
        }
    }

    /// MTU 超限必须在建隧道时就报错。放过去的话 boringtun 加密时会
    /// `panic!("The destination buffer is too small")`, 而 pump 在 spawn 任务里,
    /// panic 只让隧道静默死掉 —— 用户看到的是"配好了但什么都不通", 根因指不到 MTU。
    #[tokio::test]
    async fn oversized_mtu_is_rejected_not_panicking_later() {
        let e = match WgTunnel::connect(&cfg_to("127.0.0.1:1".into(), MAX_MTU + 1)).await {
            Err(e) => e.to_string(),
            Ok(_) => panic!("超限 MTU 必须被拒"),
        };
        assert!(e.contains("mtu invalid"), "实际: {e}");
        // 0 也不合法
        assert!(WgTunnel::connect(&cfg_to("127.0.0.1:1".into(), 0)).await.is_err());
    }

    /// `poll_now()` 必须**立刻**叫醒 pump 把出站队列排空, 而不是干等下一个 250ms tick。
    ///
    /// 判据用"tx 队列是否被排空"而非"对端是否收到包": 握手进行中 boringtun 对 encapsulate
    /// 一律返回 Done (5s 内不发任何包), 用收包做判据恒真、证明不了唤醒路径。
    ///
    /// 用 10 次重复试验压掉 tick 的偶然干扰: 每次注入一个包后只给 3ms 窗口, 靠 tick
    /// (250ms 一次) 排空的概率极低, 而唤醒路径正常时应次次排空。
    #[tokio::test]
    async fn wake_drains_tx_promptly() {
        use smoltcp::phy::{Device, TxToken};

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let t = WgTunnel::connect(&cfg_to(peer.local_addr().unwrap().to_string(), 1420))
            .await
            .unwrap();
        // 让起始握手先跑完, 免得和试验窗口重叠
        tokio::time::sleep(Duration::from_millis(300)).await;

        let mut drained = 0;
        for _ in 0..10 {
            {
                let mut g = lock_inner(&t.inner);
                let tx = g.device.transmit(smol_now(t.start)).unwrap();
                tx.consume(4, |b| b.copy_from_slice(&[0x45, 0, 0, 4]));
            }
            t.poll_now();
            tokio::time::sleep(Duration::from_millis(3)).await;
            if lock_inner(&t.inner).device.pop_tx().is_none() {
                drained += 1;
            }
        }
        assert!(
            drained >= 8,
            "10 次里只有 {drained} 次被及时排空 —— poll_now 的唤醒路径没生效, \
             出站数据要等 250ms tick"
        );
    }

    /// 隧道 drop 后 pump 任务必须停。pump 持有 inner 的 Arc 克隆, 光靠引用计数永远
    /// 归不了零 —— 不 abort 的话每条废弃隧道都留一个每 250ms 空转的任务, 长跑必然堆积。
    ///
    /// 判据是**引用计数**而非"drop 后还收不收得到包": 发完首个握手 init 后 boringtun 会
    /// 标记握手进行中, `update_timers` 在 REKEY_TIMEOUT(5s) 内一律返回 Done, 短窗口里
    /// 死活两种情况都收不到包 —— 那种测试恒过, 证明不了任何事 (本测试初版就踩了这个坑)。
    #[tokio::test]
    async fn dropping_tunnel_stops_pump() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let t = WgTunnel::connect(&cfg_to(peer_addr.to_string(), 1420)).await.unwrap();

        // 先确认 pump 活着 (收到握手包)
        let mut buf = [0u8; 2048];
        tokio::time::timeout(Duration::from_secs(5), peer.recv_from(&mut buf))
            .await
            .expect("pump 应先是活的")
            .unwrap();

        // 留一个引用, 用来观察 pump 是否释放了它那份
        let watch = t.inner.clone();
        assert!(Arc::strong_count(&watch) >= 2, "pump 应持有 inner 的克隆");

        drop(t);

        // abort 后任务在下次调度时被取消并释放捕获的 Arc。轮询等待, 最多 2s。
        let mut count = 0;
        for _ in 0..200 {
            count = Arc::strong_count(&watch);
            if count == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(count, 1, "隧道 drop 后 pump 仍持有 inner —— 任务泄漏了");
    }

    /// 双栈绑定地址选择: v6 peer 绑 `[::]:0`, v4 peer 绑 `0.0.0.0:0`。
    #[test]
    fn bind_addr_for_matches_peer_family() {
        assert_eq!(bind_addr_for("192.0.2.1:51820".parse().unwrap()), "0.0.0.0:0");
        assert_eq!(bind_addr_for("0.0.0.0:0".parse().unwrap()), "0.0.0.0:0");
        assert_eq!(bind_addr_for("[2001:db8::1]:51820".parse().unwrap()), "[::]:0");
        assert_eq!(bind_addr_for("[::]:0".parse().unwrap()), "[::]:0");
    }

    /// 暂时性 recv 错误 (peer 重启的 ICMP 不可达等) 不得拆隧道; 真正致命的 (EBADF 等) 必须。
    #[test]
    fn transient_recv_err_classification() {
        use std::io::Error;
        assert!(is_transient_udp_recv_err(&Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "icmp port unreachable",
        )));
        assert!(is_transient_udp_recv_err(&Error::new(std::io::ErrorKind::Interrupted, "e")));
        assert!(is_transient_udp_recv_err(&Error::new(std::io::ErrorKind::WouldBlock, "e")));
        #[cfg(unix)]
        {
            assert!(is_transient_udp_recv_err(&Error::from_raw_os_error(libc::EHOSTUNREACH)));
            assert!(is_transient_udp_recv_err(&Error::from_raw_os_error(libc::ENETUNREACH)));
            assert!(!is_transient_udp_recv_err(&Error::from_raw_os_error(libc::EBADF)));
        }
        assert!(!is_transient_udp_recv_err(&Error::new(std::io::ErrorKind::BrokenPipe, "e")));
    }

    /// 双栈: endpoint 为 IPv6 字面量 (`[::1]:port`) 时也能建隧道 —— 绑 `[::]:0` 并
    /// connect 成功。主机没有 IPv6 loopback 时优雅跳过 (不算失败)。
    #[tokio::test]
    async fn connect_supports_ipv6_loopback_endpoint() {
        let probe = match UdpSocket::bind("[::1]:0").await {
            Ok(s) => s,
            Err(_) => {
                eprintln!("IPv6 loopback unavailable on this host, skipping");
                return;
            }
        };
        let peer_addr = probe.local_addr().unwrap();
        let t = tokio::time::timeout(
            Duration::from_secs(3),
            WgTunnel::connect(&cfg_to(peer_addr.to_string(), 1420)),
        )
        .await
        .expect("connect 不该阻塞等握手")
        .expect("对 IPv6 loopback endpoint 应能建隧道");
        assert!(t.is_alive());
    }
}
