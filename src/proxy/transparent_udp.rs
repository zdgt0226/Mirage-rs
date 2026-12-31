//! eBPF 透明 UDP 代理 (sk_lookup + IP_TRANSPARENT)
//!
//! 与 TCP 透明并行. sk_lookup 按 protocol 把命中 fake-IP 的 UDP 数据报 assign
//! 到本模块注册的主 socket. UDP 无 accept, 因此:
//!   - 主 socket 设 IP_TRANSPARENT + IP_RECVORIGDSTADDR, recvmsg 逐包取
//!     (client_src, orig_dst=fake-IP:port)
//!   - 回包必须从 fake-IP:port 伪造源发回: 每个 orig_dst 建一个 IP_TRANSPARENT
//!     + IP_FREEBIND 绑定到该地址的 reply socket (源 IP+端口都对)
//!   - 出口用普通 egress socket 跟真目标收发
//!
//! v1: Direct/Block 完整; Mirage 路由的 UDP 记日志丢弃 (客户端 QUIC 回落到已
//! 透明的 TCP); 仅 IPv4. 需部署验证 (CAP_NET_ADMIN + 内核 ≥5.9).

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
#[cfg(target_os = "linux")]
use std::os::fd::OwnedFd;
#[cfg(target_os = "linux")]
use std::os::unix::io::{FromRawFd, IntoRawFd};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
#[cfg(target_os = "linux")]
use nix::sys::socket::{
    bind, getsockopt, recvmsg, setsockopt, socket, sockopt, AddressFamily, ControlMessageOwned,
    MsgFlags, SockFlag, SockType, SockaddrIn,
};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use crate::config_watcher::CoreState;
use crate::dns::fake_ip::FakeIpMapper;
use crate::ebpf::TransparentEngine;
use crate::proxy::IdleOutcome;
use crate::proxy::handler::human_bytes;
use crate::proxy::outbound::OutboundNode;
use crate::router::RoutingRequest;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
// 首个下行到达前的短超时: 上游/VPS 过滤出向 UDP (如 QUIC) 时, 整段收不到下行, 用它
// 快速拆流, 别死等 IDLE_TIMEOUT(60s) 白占一条隧道 (QUIC 站点每 flow 都占 = 大量浪费)。
// 收到任一下行后转 IDLE_TIMEOUT —— 正常 UDP 会话可长期存活。8s 远宽于隧道往返首响。
const FIRST_DOWNLINK_TIMEOUT: Duration = Duration::from_secs(8);
const UDP_BUF: usize = 65536;
/// 主收包 socket 的内核接收缓冲。全部 LAN UDP 汇入这一个 socket, 默认 rmem (~208KB)
/// 只够缓冲约 200 个包: 收包循环一次调度延迟就溢出 (`UdpRcvbufErrors`)。实测 2000 并发
/// 流时该 socket 丢包由上千降到 0 (docs/real-machine-verification.md D1)。
#[cfg(target_os = "linux")]
const MAIN_RCVBUF: usize = 4 * 1024 * 1024;
// uplink 机会式合帧上限: 一次 send_data 前把此刻已排队的 UDP 数据报榨干打包, 直到累计
// 超过此阈值。拉大/打散 TLS 记录尺寸 (对抗"UDP-over-TCP 记录众数卡在 ~MTU"的长度指纹),
// 只合并本已在 channel 里的突发包 → 近乎零新增延迟。超阈值/超大帧交 send_data 自行切记录,
// 服务端 udp_relay reassembler 本就支持一条记录内多帧、也支持帧跨记录, 无需协议/服务端改动。
const UPLINK_COALESCE_CAP: usize = 16 * 1024;
/// 并发透明 UDP 流上限。每流 ≈ 1 出口 socket FD + 1 task + 64KB downlink buf
/// (+ 共享 reply socket)。透明 UDP 仅跑在 64 位网关 (内核≥5.9+CAP_NET_ADMIN),
/// 内存充裕; 家用/小企业合法峰值数百~低千, 4096 留足余量, 同时给恶意 LAN
/// 客户端狂建流封一个天花板 (最坏 ~256MB downlink buf + ~4-8K FD)。
const MAX_FLOWS: usize = 4096;

/// 到顶丢包累计计数, 用于限流打印 (每 1000 次告警一次, 免刷屏)。
static CAP_DROPS: AtomicU64 = AtomicU64::new(0);

/// 单调时钟基准点 (进程启动): 共享双向活动戳按"距启动毫秒数"存储, 不受墙钟调整
/// (NTP 跳变) 影响。
static CLOCK_START: std::sync::LazyLock<Instant> = std::sync::LazyLock::new(Instant::now);

/// 当前单调毫秒 (进程启动起)。共享双向活动戳 (FlowSlot.activity / MuxFlowStats.activity)
/// 均以此为单位。
pub(crate) fn now_ms() -> u64 {
    CLOCK_START.elapsed().as_millis() as u64
}

/// 共享双向活动 → 本次 recv 的超时 (抽成纯函数供单测)。
/// - 已收到首个下行: `IDLE_TIMEOUT - 共享双向 idle` —— 上行活动也续期, 单向流
///   (仅一个方向有流量) 不被 60s 误杀。
/// - 未收到首个下行: 锚定首下行截止时刻快拆 (FIRST_DOWNLINK_TIMEOUT / MUX_FIRST_DOWNLINK,
///   8s), **不被上行活动续期** —— 否则上游过滤出向 UDP (QUIC 典型) 的流会白占
///   隧道/sid 60s。
pub(crate) fn next_activity_timeout(
    now: u64,
    last_activity: u64,
    got_first_downlink: bool,
    first_dl_deadline: u64,
) -> Duration {
    if got_first_downlink {
        IDLE_TIMEOUT.saturating_sub(Duration::from_millis(now.saturating_sub(last_activity)))
    } else {
        Duration::from_millis(first_dl_deadline.saturating_sub(now))
    }
}

/// Mirage 路由的 UDP 流**子上限**。每条 Mirage-UDP 流独占一条到服务器的 TCP 隧道
/// (per-flow, 未做多路复用), 若不限, 局域网 UDP 噪音 (大量代理域名的 QUIC/游戏)
/// 会把 WarmPool 隧道抽干, 饿死高价值的 TCP 网页浏览。设为 MAX_FLOWS 的一小部分
/// (256), UDP 隧道占用封顶, 其余留给 TCP。超限时该 UDP 流丢弃 → 客户端 QUIC 回落
/// 已透明的 TCP。
const MAX_MIRAGE_UDP_FLOWS: usize = 256;
static MIRAGE_UDP_FLOWS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Mirage-UDP 流并发额度的 RAII 令牌: 获取即占一个名额, drop 即释放。
struct MirageUdpPermit;
impl MirageUdpPermit {
    /// 名额未满则占一个返回 Some; 满则 None。fetch_add 后回滚的软上限 (高并发下
    /// 可能瞬时略超, 自校正, 对软限足够)。
    fn try_acquire() -> Option<Self> {
        if MIRAGE_UDP_FLOWS.fetch_add(1, Ordering::Relaxed) >= MAX_MIRAGE_UDP_FLOWS {
            MIRAGE_UDP_FLOWS.fetch_sub(1, Ordering::Relaxed);
            None
        } else {
            Some(MirageUdpPermit)
        }
    }
}
impl Drop for MirageUdpPermit {
    fn drop(&mut self) {
        MIRAGE_UDP_FLOWS.fetch_sub(1, Ordering::Relaxed);
    }
}

type FlowKey = (SocketAddrV4, SocketAddrV4); // (client, orig_dst)

/// 递增 flow id, 供 teardown 守卫辨认"是不是自己那条"(两种 sink 通用, 取代
/// 仅对 UDP socket 有效的 Arc::ptr_eq)。
static NEXT_FLOW_ID: AtomicU64 = AtomicU64::new(1);

/// 流的上行出口. Direct = 直发 UDP socket; Mirage = 送进 per-flow 隧道任务的
/// channel (任务负责封帧 + 走加密隧道)。
#[derive(Clone)]
enum FlowSink {
    Direct(Arc<UdpSocket>),
    Mirage(tokio::sync::mpsc::Sender<Vec<u8>>),
    /// WireGuard 隧道内的 UDP socket + 已解析的目标地址 (隧道内没 DNS, 地址在建流时定好)。
    #[cfg(feature = "wg-upstream")]
    Wireguard(Arc<crate::proxy::wg::socket::WgUdpSocket>, SocketAddr),
}

/// 会话槽. Setting = setup_flow 正在建流 (占位, 防突发包重复 spawn);
/// Ready = 出口就绪, 主循环快路径按 sink 分发。id 供守卫辨认。
/// activity = 共享双向活动戳 (ms, 进程启动起 monotonic): 主循环上行 store, 各腿下行
/// 循环 store; idle 超时 = IDLE_TIMEOUT - (now - activity) —— 单向流不被 60s 误杀。
enum FlowSlot {
    Setting,
    Ready { id: u64, sink: FlowSink, activity: Arc<AtomicU64> },
}

/// 回包 socket + 引用计数 (同 orig_dst 的多客户端 flow 共享一个)。refs 归 0
/// 即从表移除 → drop → 关 FD, 防句柄泄漏。
struct ReplyEntry {
    sock: Arc<UdpSocket>,
    refs: usize,
}

type Sessions = Arc<StdMutex<HashMap<FlowKey, FlowSlot>>>;
type Replies = Arc<StdMutex<HashMap<SocketAddrV4, ReplyEntry>>>;

fn lock_sessions(s: &Sessions) -> std::sync::MutexGuard<'_, HashMap<FlowKey, FlowSlot>> {
    s.lock().unwrap_or_else(|e| e.into_inner())
}
fn lock_replies(r: &Replies) -> std::sync::MutexGuard<'_, HashMap<SocketAddrV4, ReplyEntry>> {
    r.lock().unwrap_or_else(|e| e.into_inner())
}

/// flow 生命周期的 RAII 清理, **保证执行**(含 panic 展开 / 任何 early-return):
///   - committed_id=None (未 commit): 移除主循环占位的 Setting 槽, 否则该 key
///     永久卡 Setting → 后续包被当"建流中"丢弃 → 目标黑洞。
///   - committed_id=Some(id) (已 commit): 若槽仍是本流 (id 匹配) 则移除 (防误删
///     被替换的会话) + reply refs-- 归 0 移除关 FD。
///
/// 关键: 清理内联在收发循环后会被 panic/未来 early-return 跳过 → 泄漏, 故收进
/// Drop 强制保证 (同 reply-socket FD 泄漏那次的教训)。
struct FlowGuard {
    key: FlowKey,
    orig_dst: SocketAddrV4,
    sessions: Sessions,
    replies: Replies,
    committed_id: Option<u64>,
    /// acquire_reply 成功后立即置 true。reply refs-- 与 commit **解耦**: 只要
    /// 取过 reply 就在 drop 时减 —— 否则若 acquire 与 committed_id 赋值之间发生
    /// panic/未来 early-return, refs 会虚漏 (socket FD 永不归 0)。
    reply_acquired: bool,
}
impl Drop for FlowGuard {
    fn drop(&mut self) {
        // ① 会话槽: 按是否 commit 分支移除
        match self.committed_id {
            None => {
                let mut s = lock_sessions(&self.sessions);
                if matches!(s.get(&self.key), Some(FlowSlot::Setting)) {
                    s.remove(&self.key);
                }
            }
            Some(id) => {
                let mut s = lock_sessions(&self.sessions);
                if matches!(s.get(&self.key), Some(FlowSlot::Ready { id: cur, .. }) if *cur == id) {
                    s.remove(&self.key);
                }
            }
        }
        // ② reply refs--: 独立于 commit, 只要取过就减 (堵住虚漏)
        if self.reply_acquired {
            release_reply(&self.replies, self.orig_dst);
        }
    }
}

#[cfg(target_os = "linux")]
fn new_dgram_fd() -> anyhow::Result<OwnedFd> {
    Ok(socket(
        AddressFamily::Inet,
        SockType::Datagram,
        SockFlag::SOCK_NONBLOCK,
        None,
    )?)
}

/// 主收包 socket: 透明 + 记录原始目的地.
#[cfg(target_os = "linux")]
fn build_main_socket(bind_addr: SocketAddrV4) -> anyhow::Result<UdpSocket> {
    let fd = new_dgram_fd()?;
    setsockopt(&fd, sockopt::ReuseAddr, &true)?;
    setsockopt(&fd, sockopt::IpTransparent, &true)?;
    setsockopt(&fd, sockopt::Ipv4OrigDstAddr, &true)?; // IP_RECVORIGDSTADDR

    // SO_RCVBUFFORCE 不受 net.core.rmem_max 限制 (需 CAP_NET_ADMIN, 透明网关本就要);
    // 失败回落 SO_RCVBUF (被 rmem_max 截断, 聊胜于无)。非致命。
    if setsockopt(&fd, sockopt::RcvBufForce, &MAIN_RCVBUF).is_err() {
        let _ = setsockopt(&fd, sockopt::RcvBuf, &MAIN_RCVBUF);
    }
    if let Ok(n) = getsockopt(&fd, sockopt::RcvBuf) {
        info!("Transparent UDP main socket recv buffer {} KB", n / 1024);
    }
    bind(fd.as_raw_fd(), &SockaddrIn::from(bind_addr))?;
    let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd.into_raw_fd()) };
    std_sock.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(std_sock)?)
}

#[cfg(not(target_os = "linux"))]
fn build_main_socket(_bind_addr: SocketAddrV4) -> anyhow::Result<UdpSocket> {
    Err(anyhow::anyhow!(
        "transparent UDP proxy (TPROXY) is only supported on Linux"
    ))
}

/// 回包 socket: 绑定到 fake-IP:port (非本地地址, 需 FREEBIND), 透明发源.
#[cfg(target_os = "linux")]
fn build_reply_socket(orig_dst: SocketAddrV4) -> anyhow::Result<UdpSocket> {
    let fd = new_dgram_fd()?;
    setsockopt(&fd, sockopt::ReuseAddr, &true)?;
    setsockopt(&fd, sockopt::IpTransparent, &true)?;
    setsockopt(&fd, sockopt::IpFreebind, &true)?;
    bind(fd.as_raw_fd(), &SockaddrIn::from(orig_dst))?;
    let std_sock = unsafe { std::net::UdpSocket::from_raw_fd(fd.into_raw_fd()) };
    std_sock.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(std_sock)?)
}

#[cfg(not(target_os = "linux"))]
fn build_reply_socket(_orig_dst: SocketAddrV4) -> anyhow::Result<UdpSocket> {
    Err(anyhow::anyhow!(
        "transparent UDP proxy (TPROXY) is only supported on Linux"
    ))
}

/// recvmsg 一次, 取 (字节数, 客户端源, 原始目的 fake-IP:port).
#[cfg(target_os = "linux")]
fn recv_with_origdst(fd: RawFd, buf: &mut [u8]) -> nix::Result<(usize, SocketAddrV4, SocketAddrV4)> {
    let mut iov = [std::io::IoSliceMut::new(buf)];
    let mut cmsg = nix::cmsg_space!(libc::sockaddr_in);
    let msg = recvmsg::<SockaddrIn>(fd, &mut iov, Some(&mut cmsg), MsgFlags::empty())?;

    let client = msg.address.ok_or(nix::errno::Errno::EINVAL)?;
    let client = SocketAddrV4::new(client.ip(), client.port());

    let mut orig = None;
    for c in msg.cmsgs()? {
        if let ControlMessageOwned::Ipv4OrigDstAddr(sa) = c {
            let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
            let port = u16::from_be(sa.sin_port);
            orig = Some(SocketAddrV4::new(ip, port));
        }
    }
    Ok((msg.bytes, client, orig.ok_or(nix::errno::Errno::ENOMSG)?))
}

#[cfg(not(target_os = "linux"))]
fn recv_with_origdst(
    _fd: RawFd,
    _buf: &mut [u8],
) -> nix::Result<(usize, SocketAddrV4, SocketAddrV4)> {
    Err(nix::errno::Errno::ENOSYS)
}

fn nix_to_io(e: nix::errno::Errno) -> std::io::Error {
    std::io::Error::from_raw_os_error(e as i32)
}

/// 取/建 orig_dst 的回包 socket 并 refs++。**调用方须紧接 commit**(中间无早退),
/// 以保证与 FlowGuard teardown 的 refs-- 配平。None = build 失败。
fn acquire_reply(replies: &Replies, orig_dst: SocketAddrV4) -> Option<Arc<UdpSocket>> {
    let mut r = lock_replies(replies);
    if let Some(e) = r.get_mut(&orig_dst) {
        e.refs += 1;
        Some(e.sock.clone())
    } else {
        match build_reply_socket(orig_dst) {
            Ok(rs) => {
                let rs = Arc::new(rs);
                r.insert(orig_dst, ReplyEntry { sock: rs.clone(), refs: 1 });
                Some(rs)
            }
            Err(e) => {
                error!("[TPROXY-UDP] reply socket for {} failed: {}", orig_dst, e);
                None
            }
        }
    }
}

/// reply refs-- (FlowGuard 与 DNS 劫持任务共用)。
fn release_reply(replies: &Replies, orig_dst: SocketAddrV4) {
    let mut r = lock_replies(replies);
    if let Some(e) = r.get_mut(&orig_dst) {
        e.refs = e.refs.saturating_sub(1);
        if e.refs == 0 {
            r.remove(&orig_dst);
        }
    }
}

/// DNS 劫持任务的 reply refs RAII (该任务无 FlowGuard, 发送完成 / panic 展开都要释放 refs)。
struct ReplyRefsGuard {
    replies: Replies,
    orig_dst: SocketAddrV4,
}
impl Drop for ReplyRefsGuard {
    fn drop(&mut self) {
        release_reply(&self.replies, self.orig_dst);
    }
}

/// DNS 劫持任务池并发任务上限: 每条查询在 resolve_query 期间占一个 permit, 防查询
/// 风暴把 spawned 任务 / 上游解析放大到无界。
const DNS_HIJACK_MAX_TASKS: usize = 512;
/// 单个 LAN 设备在途 DNS 查询上限: 防单设备占满任务池。
const DNS_HIJACK_MAX_PER_IP: usize = 64;
/// per-IP 在途表条目上限 (防伪造源 IP 令 map 无界增长)。
const DNS_HIJACK_IP_CAP: usize = 4096;

/// DNS 劫持并发治理: **与 sessions/MAX_FLOWS 完全解耦**。port-53 查询由本机应答、
/// 不建流 —— 固定源端口的解析器 (systemd-resolved/dnsmasq 等) 全部查询会撞成同一
/// flow key, 此前重传会被"建流中"丢弃或被 MAX_FLOWS 拒; 现走独立有界任务池
/// (semaphore) + per-IP 在途上限。
struct DnsHijackPool {
    sem: Arc<tokio::sync::Semaphore>,
    max_per_ip: usize,
    inflight: Arc<StdMutex<HashMap<Ipv4Addr, usize>>>,
}

/// DNS 劫持槽位许可: drop 时释放 semaphore + per-IP 在途计数 (RAII, 含 panic 展开)。
struct DnsHijackPermit {
    inflight: Arc<StdMutex<HashMap<Ipv4Addr, usize>>>,
    ip: Ipv4Addr,
    _sem: tokio::sync::OwnedSemaphorePermit,
}

impl DnsHijackPool {
    fn new(max_tasks: usize, max_per_ip: usize) -> Self {
        Self {
            sem: Arc::new(tokio::sync::Semaphore::new(max_tasks)),
            max_per_ip,
            inflight: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    /// 尝试占槽: semaphore 满 (任务池上限) 或该 IP 在途到顶 → None (调用方丢包;
    /// DNS 无状态, 解析器会重传)。成功返回 RAII 许可。
    fn try_acquire(self: &Arc<Self>, ip: Ipv4Addr) -> Option<DnsHijackPermit> {
        // 先拿 semaphore (任务池总闸); 拿不到直接返, 不动 per-IP 表。
        let Ok(sem) = self.sem.clone().try_acquire_owned() else {
            return None;
        };
        let mut m = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if !m.contains_key(&ip) && m.len() >= DNS_HIJACK_IP_CAP {
            return None; // 表满且是新 IP: 不再扩 (防伪造源 IP 攻击面)
        }
        let n = m.entry(ip).or_default();
        if *n >= self.max_per_ip {
            return None; // sem 随提前 return 释放
        }
        *n += 1;
        Some(DnsHijackPermit {
            inflight: self.inflight.clone(),
            ip,
            _sem: sem,
        })
    }
}

impl Drop for DnsHijackPermit {
    fn drop(&mut self) {
        let mut m = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = m.get_mut(&self.ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.ip);
            }
        }
    }
}

/// 封 Mirage UDP 隧道帧: [2B bodyLen][ATYP=3][1B dlen][domain][2B port][payload]。
/// 与服务端 mirage_server::udp_relay 的解码格式一致。domain > 255 (dlen u8 放不下,
/// 静默截断会发往错误主机) 或 body 长度 > u16::MAX 时返回 None —— 调用方必须丢弃
/// 该数据报, 不可静默截断 corrupt 隧道流。
fn frame_udp_domain(domain: &str, port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    if domain.len() > 255 {
        return None;
    }
    let dlen = domain.len();
    let body_len = 1 + 1 + dlen + 2 + payload.len();
    if body_len > u16::MAX as usize {
        return None;
    }
    let mut f = Vec::with_capacity(2 + body_len);
    f.extend_from_slice(&(body_len as u16).to_be_bytes());
    f.push(0x03);
    f.push(dlen as u8);
    f.extend_from_slice(domain.as_bytes());
    f.extend_from_slice(&port.to_be_bytes());
    f.extend_from_slice(payload);
    Some(f)
}

/// 封 Mirage UDP 隧道帧 (裸 IPv4 目的): [2B bodyLen][ATYP=1][4B IP][2B port][payload]。
/// tc_divert 抓来的无 DNS 裸公网 IP UDP (QUIC/网游) 走这条, 服务端 udp_relay 按
/// ATYP=1 直接构造地址不解析。body 长度 > u16::MAX 时返回 None, 调用方丢弃该数据报。
fn frame_udp_ipv4(ip: &Ipv4Addr, port: u16, payload: &[u8]) -> Option<Vec<u8>> {
    let body_len = 1 + 4 + 2 + payload.len();
    if body_len > u16::MAX as usize {
        return None;
    }
    let mut f = Vec::with_capacity(2 + body_len);
    f.extend_from_slice(&(body_len as u16).to_be_bytes());
    f.push(0x01);
    f.extend_from_slice(&ip.octets());
    f.extend_from_slice(&port.to_be_bytes());
    f.extend_from_slice(payload);
    Some(f)
}

/// 从累积 buffer 解一帧回程 [2B len][ATYP][ADDR][2B port][payload], 返回
/// (payload, 消费字节数=2+len)。不完整返回 None。源地址被忽略 —— 透明回包一律从
/// orig_dst 发回客户端。畸形内层(坏 ATYP/越界)仍消费整帧以重同步, payload 空。
fn parse_udp_frame_payload(buf: &[u8]) -> Option<(Vec<u8>, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let flen = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    let total = 2 + flen;
    if buf.len() < total {
        return None; // 帧未收全
    }
    let frame = &buf[2..total];
    let empty = (Vec::new(), total);
    if frame.is_empty() {
        return Some(empty);
    }
    let mut off = 1usize;
    match frame[0] {
        1 => off += 4,
        4 => off += 16,
        3 => {
            if frame.len() < off + 1 {
                return Some(empty);
            }
            let dl = frame[off] as usize;
            off += 1 + dl;
        }
        _ => return Some(empty),
    }
    off += 2; // port
    if off > frame.len() {
        return Some(empty);
    }
    Some((frame[off..].to_vec(), total))
}

/// 从 `buf` 一次解出**全部完整帧**: cursor 推进收集 (payload, consumed) 列表并返回
/// 总消费字节 —— 调用方在循环外单次 `drain(0..cursor)`, 避免内层逐帧 `drain(0..n)`
/// 每次搬移整个缓冲 (O(n²))。
fn parse_all_udp_frames(buf: &[u8]) -> (Vec<(Vec<u8>, usize)>, usize) {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some((payload, consumed)) = parse_udp_frame_payload(&buf[cursor..]) {
        out.push((payload, consumed));
        cursor += consumed;
    }
    (out, cursor)
}

pub async fn start_transparent_udp(
    inbound_tag: Arc<str>,
    listen_addr: SocketAddrV4,
    state: Arc<ArcSwap<CoreState>>,
    fake_ip_mapper: Arc<FakeIpMapper>,
    transparent_engine: Arc<Mutex<TransparentEngine>>,
    // DNS 劫持 forwarder (Some=开启): port-53 的 UDP 数据报由本机应答, 不建流。
    dns_hijack_fwd: Option<Arc<crate::dns::server::DnsForwarder>>,
) -> anyhow::Result<()> {
    let main = Arc::new(build_main_socket(listen_addr)?);
    // sk_lookup UDP sockmap 注册非致命: tc_divert 用内核 bpf_sk_lookup_udp 直接找本
    // socket 并 sk_assign, 不依赖 sockmap。把 UDP socket 塞 SOCKMAP 在多数内核 EINVAL,
    // 若 `?` 硬失败会 drop main socket → tc_divert 无 socket 可 assign、UDP 全断。
    if let Err(e) = transparent_engine.lock().await.register_udp_listener(&main) {
        warn!("sk_lookup register_udp_listener failed (does not affect tc_divert forwarding interception): {}", e);
    }
    info!("Transparent UDP proxy on {}", listen_addr);

    // (client, orig_dst) → 会话槽; orig_dst → 回包 socket (引用计数)
    let sessions: Sessions = Arc::new(StdMutex::new(HashMap::new()));
    let replies: Replies = Arc::new(StdMutex::new(HashMap::new()));

    // DNS 劫持独立任务池 (仅劫持开启时创建): 有界 semaphore + per-IP 在途上限,
    // 与 sessions/MAX_FLOWS 解耦 (见 DnsHijackPool)。
    let dns_pool: Option<Arc<DnsHijackPool>> = dns_hijack_fwd
        .as_ref()
        .map(|_| Arc::new(DnsHijackPool::new(DNS_HIJACK_MAX_TASKS, DNS_HIJACK_MAX_PER_IP)));

    let fd = main.as_raw_fd();
    let mut buf = vec![0u8; UDP_BUF];
    loop {
        let recv = main
            .async_io(Interest::READABLE, || {
                recv_with_origdst(fd, &mut buf).map_err(nix_to_io)
            })
            .await;
        let (size, client, orig_dst) = match recv {
            Ok(v) => v,
            Err(e) => {
                error!("udp-t recv error: {}", e);
                continue;
            }
        };

        // DNS 劫持: port-53 由本机应答, **完全不进 sessions/MAX_FLOWS** (见 DnsHijackPool):
        // 固定源端口的解析器重传不被当"建流中"丢弃, 也不占流名额。有界任务池 +
        // per-IP 在途上限防放大; 拿不到槽即丢 (DNS 无状态, 解析器会重传)。
        if orig_dst.port() == 53 {
            if let (Some(fwd), Some(pool)) = (dns_hijack_fwd.as_ref(), dns_pool.as_ref()) {
                let Some(permit) = pool.try_acquire(*client.ip()) else {
                    continue;
                };
                let payload = buf[..size].to_vec();
                let fwd = fwd.clone();
                let replies = replies.clone();
                tokio::spawn(async move {
                    let _permit = permit; // RAII: drop 释放 semaphore + per-IP 在途计数
                    let Some(reply) = acquire_reply(&replies, orig_dst) else {
                        return;
                    };
                    let refs = ReplyRefsGuard {
                        replies: replies.clone(),
                        orig_dst,
                    };
                    if let Some(resp) = fwd.resolve_query(&payload).await {
                        let _ = reply.send_to(&resp, SocketAddr::V4(client)).await;
                    }
                    drop(refs);
                });
                continue;
            }
        }

        // 单锁内决策 (原子): Ready→取出 (sink, 共享活动戳); Setting→建流中丢包; None→占位并建流。
        // 关键: 只在锁内取 Arc, 出锁再 send —— 不把锁跨越 .await (原实现把
        // sessions 锁持有到 send().await 期间, 阻塞其他锁者)。
        let key = (client, orig_dst);
        let mut do_setup = false;
        let mut at_cap = false;
        let forward = {
            let mut s = lock_sessions(&sessions);
            match s.get(&key) {
                Some(FlowSlot::Ready { sink, activity, .. }) => {
                    Some((sink.clone(), activity.clone()))
                }
                Some(FlowSlot::Setting) => None, // 建流中, 丢本包 (UDP 可丢, 应用会重传)
                None if s.len() >= MAX_FLOWS => {
                    // 并发流到顶: 丢新流的包, 防恶意 LAN 客户端狂建流耗尽 FD/内存。
                    at_cap = true;
                    None
                }
                None => {
                    s.insert(key, FlowSlot::Setting);
                    do_setup = true;
                    None
                }
            }
        };

        if at_cap {
            // 出锁后再记 (不在锁内 format/写日志)。限流打印, 免刷屏。
            let n = CAP_DROPS.fetch_add(1, Ordering::Relaxed);
            if n.is_multiple_of(1000) {
                warn!(
                    "[TPROXY-UDP] concurrent flows reached limit {}, dropping new flow (cumulative dropped {})",
                    MAX_FLOWS,
                    n + 1
                );
            }
            continue;
        }

        if let Some((sink, activity)) = forward {
            // 上行限速 (policing): 令牌不足丢本包 (UDP 无背压)。per-packet 解析 —— 未配限速时
            // buckets_for 在 cidrs 空即早返 (不加锁), 热路径廉价。
            if state
                .load()
                .rate_limiter
                .buckets_for(std::net::IpAddr::V4(*client.ip()))
                .is_some_and(|b| !b.up.try_consume(size))
            {
                continue;
            }
            // 共享双向活动: 上行也计入 (配合各腿下行循环, 单向流不被 60s 误杀)。
            activity.store(now_ms(), Ordering::Relaxed);
            match sink {
                FlowSink::Direct(out) => {
                    // 非阻塞 (P1-05): 出口 socket 缓冲满即丢本包 (UDP 可丢), 绝不 .await
                    // —— 原实现单条流对端慢/阻塞会卡住整个主收包循环, 全局 LAN UDP 停摆。
                    let _ = out.try_send(&buf[..size]);
                }
                // 非阻塞: channel 满即丢本包 (UDP 可丢), 不阻塞收包循环。
                FlowSink::Mirage(tx) => {
                    let _ = tx.try_send(buf[..size].to_vec());
                }
                // send_to 是同步的 (数据进 smoltcp 缓冲), 不阻塞收包循环。
                #[cfg(feature = "wg-upstream")]
                FlowSink::Wireguard(sock, dst) => {
                    let _ = sock.send_to(&buf[..size], dst);
                }
            }
        } else if do_setup {
            // 首包同样过上行限速 (policing): 不让 do_setup 绕过限速 (P1-05)。
            if state
                .load()
                .rate_limiter
                .buckets_for(std::net::IpAddr::V4(*client.ip()))
                .is_some_and(|b| !b.up.try_consume(size))
            {
                // 限速拒收: 必须同步移除 Setting 占位, 否则该 key 永卡 Setting,
                // 后续所有包 (含重传) 都被当"建流中"丢弃 → 黑洞。
                let mut s = lock_sessions(&sessions);
                if matches!(s.get(&key), Some(FlowSlot::Setting)) {
                    s.remove(&key);
                }
                continue;
            }
            let payload = buf[..size].to_vec();
            let st = state.clone();
            let fm = fake_ip_mapper.clone();
            let sessions = sessions.clone();
            let replies = replies.clone();
            let tg = inbound_tag.clone();
            tokio::spawn(async move {
                setup_flow(client, orig_dst, payload, st, fm, sessions, replies, tg).await;
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn setup_flow(
    client: SocketAddrV4,
    orig_dst: SocketAddrV4,
    first_payload: Vec<u8>,
    state: Arc<ArcSwap<CoreState>>,
    fake_ip_mapper: Arc<FakeIpMapper>,
    sessions: Sessions,
    replies: Replies,
    // 本流来自哪个入站。TCP 侧已经带上, UDP 侧不带的话同一个 transparent 入站会出现
    // "TCP 认 inbound 规则、UDP 不认" —— 同一个站点两个出口 IP, 且完全无声。
    inbound_tag: Arc<str>,
) {
    // DNS 劫持 (port-53) 已在主收包循环入口拦下 (DnsHijackPool, 与 sessions 解耦),
    // 不会带 dns_hijack_fwd 走到这里建流。
    let key = (client, orig_dst);
    // RAII 清理: 早退清占位, commit 后清完整会话。始终保证执行 (含 panic)。
    let mut guard = FlowGuard {
        key,
        orig_dst,
        sessions: sessions.clone(),
        replies: replies.clone(),
        committed_id: None,
        reply_acquired: false,
    };

    let fake_ip = *orig_dst.ip();
    let port = orig_dst.port();
    let domain = fake_ip_mapper.lookup_domain(&fake_ip);

    // 实际转发目标: fake-IP 反查到域名 → 用域名; 否则若是 tc_divert 抓来的裸公网
    // IP (非 fake-IP 段) → 用裸 IP 直发/隧道 ATYP=1; fake-IP 但查不到域名(被淘汰)
    // → 无目标, 只能丢 (无从恢复原域名)。补齐与 TCP 侧一致的裸-IP 兼容。
    enum UdpTarget {
        Domain(String),
        Ip(Ipv4Addr),
    }
    let target = match &domain {
        Some(d) => Some(UdpTarget::Domain(d.clone())),
        None if !fake_ip_mapper.is_fake_ip(&fake_ip) => Some(UdpTarget::Ip(fake_ip)),
        None => None,
    };

    // 路由决策
    let snapshot = state.load();
    let mut req = RoutingRequest {
        domain: None,
        ip: None,
        port,
        protocol: "udp",
        source_ip: Some(IpAddr::V4(*client.ip())),
        source_mac: None,
        inbound: Some(&inbound_tag),
        process_name: None, // 透明 UDP: LAN 转发, 无本机进程
        user: None,
    };
    match &domain {
        Some(d) => req.domain = Some(d.as_str()),
        None => req.ip = Some(IpAddr::V4(fake_ip)),
    }
    let tag = snapshot.router.route(req);
    let outbound = match snapshot.outbounds.get(&tag) {
        Some(o) => o.clone(),
        None => {
            warn!("[TPROXY-UDP] outbound [{}] not found, dropping", tag);
            return;
        }
    };
    // leaf 是独立 Arc (不借 snapshot)。提取路由类型, Mirage 需要 pool。
    let leaf = outbound.resolve_leaf_active();
    enum Route {
        Direct,
        Mirage(Arc<crate::proxy::pool::WarmPool>),
        #[cfg(feature = "wg-upstream")]
        Wireguard(Arc<OutboundNode>),
    }
    let route = match &*leaf {
        OutboundNode::Direct { .. } => Route::Direct,
        OutboundNode::Block { .. } => {
            debug!("[TPROXY-UDP] blocked {:?}", domain);
            return;
        }
        OutboundNode::Mirage { pool, .. } => Route::Mirage(pool.clone()),
        #[cfg(feature = "wg-upstream")]
        OutboundNode::Wireguard { .. } => Route::Wireguard(leaf.clone()),
        other => {
            if other.is_group() {
                debug!("[TPROXY-UDP] outbound group `{}` has no available member (all dead), dropping", other.tag());
            } else {
                warn!("[TPROXY-UDP] unsupported outbound leaf {:?}, dropping", other.tag());
            }
            return;
        }
    };
    drop(snapshot);

    let flow_id = NEXT_FLOW_ID.fetch_add(1, Ordering::Relaxed);
    // 下行字节计数 (供关闭汇总)。downlink 均在本任务单线程推进 (Direct 内联循环 /
    // Mirage select! 分支), Relaxed 足够。上行在主循环逐包分发, 不按流计, 故只汇总下行。
    let t_start = Instant::now();
    let down_ctr = Arc::new(AtomicU64::new(0));

    // WebUI 连接登记 (Phase 1b: UDP 纳入登记表)。_conn drop (本 flow 结束) 时注销并入最近关闭环。
    // up = 首包 (后续上行在主循环逐包分发, 不按流计, 同上注释); down 在 Direct/WG/非-mux Mirage
    // 三条下行循环里累加 (与 down_ctr 并行)。Mirage-MUX 下行走 demux 任务不经这些循环, 其字节暂不计
    // (仍登记可见)。SOCKS-UDP / client-mux 关联级登记留后续 (per-outbound sink 无 per-flow 对象)。
    let target_str = match &target {
        Some(UdpTarget::Domain(d)) => format!("{d}:{port}"),
        Some(UdpTarget::Ip(ip)) => format!("{ip}:{port}"),
        None => format!("{fake_ip}:{port}"),
    };
    let _conn = crate::monitor::register(target_str, inbound_tag.to_string(), tag.clone(), "udp", None, Some(client.ip().to_string()), None);
    _conn.counter().up(first_payload.len() as u64);
    let conn_ctr = _conn.counter();
    let mut cancel_rx = _conn.cancel_rx();
    let conn_id = _conn.id();

    // 下行限速 (device_profiles rate_limit_kbps): 按 LAN 设备源 IP 取桶, policing (令牌不足丢包)。
    // 每流解析一次 (跨该 IP 全部流共享同一桶)。上行在主循环逐包 policing (见 start_transparent_udp)。
    let dev_buckets = state
        .load()
        .rate_limiter
        .buckets_for(std::net::IpAddr::V4(*client.ip()));

    let flow_fut = async {
    match route {
        // ── Direct 腿: 本地解析 + 直发 UDP socket ──
        Route::Direct => {
            let real: SocketAddr = match &target {
                Some(UdpTarget::Domain(d)) => match crate::proxy::resolver::resolve_first(d, port).await {
                    Ok(sa) => sa,
                    Err(_) => {
                        debug!("[TPROXY-UDP] resolve {} failed", d);
                        return;
                    }
                },
                Some(UdpTarget::Ip(ip)) => SocketAddr::V4(SocketAddrV4::new(*ip, port)),
                None => {
                    warn!("[TPROXY-UDP] evicted fake-ip {} has no domain to recover, dropping", fake_ip);
                    return;
                }
            };
            // V6 出口: 客户端仍是 V4 LAN, 但解析出的目标可能是 V6 (AAAA-only 域名, resolve_first
            // V4 优先但无 A 时返 V6)。egress socket 按目标族绑 ([::] vs 0.0.0.0), 回包仍发回 V4
            // 客户端 (reply 路径不变)。WG 腿的 V6 出口待后续。
            let bind_addr = if real.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
            let out = match UdpSocket::bind(bind_addr).await {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    error!("[TPROXY-UDP] bind outbound failed: {}", e);
                    return;
                }
            };
            if out.connect(real).await.is_err() {
                return;
            }
            // reply refs++ 紧接 commit (中间无早退, 保证与 teardown 的 refs-- 配平)。
            let reply = match acquire_reply(&replies, orig_dst) {
                Some(r) => r,
                None => return,
            };
            guard.reply_acquired = true; // 与 commit 解耦, 保证 refs-- 不虚漏
            // 共享双向活动戳: 主循环上行 store, 本循环下行 store → 单向流不被 60s 误杀。
            let activity = Arc::new(AtomicU64::new(now_ms()));
            lock_sessions(&sessions).insert(
                key,
                FlowSlot::Ready {
                    id: flow_id,
                    sink: FlowSink::Direct(out.clone()),
                    activity: activity.clone(),
                },
            );
            guard.committed_id = Some(flow_id);
            debug!("[TPROXY-UDP] new Direct flow {} -> {} (real {})", client, domain.as_deref().unwrap_or("?"), real);

            let _ = out.send(&first_payload).await;
            let mut dbuf = vec![0u8; UDP_BUF];
            loop {
                // 共享双向 idle 超时 (Direct 无首下行快拆语义 → got_first_downlink=true,
                // deadline 不用): 上行活动也续期, 防单向流 60s 被误杀。
                let to = next_activity_timeout(now_ms(), activity.load(Ordering::Relaxed), true, 0);
                if to.is_zero() {
                    break;
                }
                match crate::proxy::idle_read_timeout(to, out.recv(&mut dbuf)).await {
                    IdleOutcome::Value(Ok(n)) => {
                        activity.store(now_ms(), Ordering::Relaxed);
                        // 下行限速 (policing): 令牌不足丢本报文; 只计已投递字节。
                        if dev_buckets.as_ref().is_none_or(|b| b.down.try_consume(n)) {
                            let _ = reply.send_to(&dbuf[..n], SocketAddr::V4(client)).await;
                            down_ctr.fetch_add(n as u64, Ordering::Relaxed);
                            conn_ctr.down(n as u64);
                        }
                    }
                    IdleOutcome::Value(Err(_)) => break,
                    IdleOutcome::Idle => continue, // 重算共享双向活动超时 (上行可能已续期)
                }
            }
        }

        // ── WireGuard 腿: 隧道内 UDP socket。地址在建流时解析好 —— 隧道内没有 DNS ──
        #[cfg(feature = "wg-upstream")]
        Route::Wireguard(node) => {
            // 先建隧道: 域名可能要经隧道解析 (配了 dns 时), 所以顺序不能反。
            let tunnel = match node.wg_tunnel().await {
                Ok(t) => t,
                Err(e) => {
                    error!("[TPROXY-UDP/WG] failed to establish tunnel: {}", e);
                    return;
                }
            };
            let real: SocketAddr = match &target {
                Some(UdpTarget::Domain(d)) => {
                    match crate::proxy::wg::resolve_target(&tunnel, d, port).await {
                        Ok(sa) => sa,
                        Err(e) => {
                            debug!("[TPROXY-UDP/WG] failed to resolve {}: {}", d, e);
                            return;
                        }
                    }
                }
                Some(UdpTarget::Ip(ip)) => SocketAddr::V4(SocketAddrV4::new(*ip, port)),
                None => {
                    warn!("[TPROXY-UDP/WG] evicted fake-ip {} has no domain to recover, dropping", fake_ip);
                    return;
                }
            };
            if real.is_ipv6() {
                warn!("[TPROXY-UDP/WG] IPv6 target {} is not supported yet, dropping", real);
                return;
            }
            let sock = match crate::proxy::wg::socket::WgUdpSocket::bind(tunnel) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    error!("[TPROXY-UDP/WG] failed to bind UDP in tunnel: {}", e);
                    return;
                }
            };

            // reply refs++ 紧接 commit (中间无早退, 保证与 teardown 的 refs-- 配平)。
            let reply = match acquire_reply(&replies, orig_dst) {
                Some(r) => r,
                None => return,
            };
            guard.reply_acquired = true;
            // 共享双向活动戳: 主循环上行 store, 本循环下行 store → 单向流不被 60s 误杀。
            let activity = Arc::new(AtomicU64::new(now_ms()));
            lock_sessions(&sessions).insert(
                key,
                FlowSlot::Ready {
                    id: flow_id,
                    sink: FlowSink::Wireguard(sock.clone(), real),
                    activity: activity.clone(),
                },
            );
            guard.committed_id = Some(flow_id);
            debug!("[TPROXY-UDP/WG] new flow {} -> {} (real {})", client, domain.as_deref().unwrap_or("?"), real);

            let _ = sock.send_to(&first_payload, real);
            // buf 必须 ≥ 隧道 MTU: UDP 是逐数据报的, 缓冲不足会截断而不是分片。
            let mut dbuf = vec![0u8; UDP_BUF];
            loop {
                // 共享双向 idle 超时 (WG 无首下行快拆语义, 同 Direct 腿注释)。
                let to = next_activity_timeout(now_ms(), activity.load(Ordering::Relaxed), true, 0);
                if to.is_zero() {
                    break;
                }
                match crate::proxy::idle_read_timeout(to, sock.recv_from(&mut dbuf)).await {
                    IdleOutcome::Value(Ok((n, _from))) => {
                        activity.store(now_ms(), Ordering::Relaxed);
                        // 下行限速 (policing): 令牌不足丢本报文; 只计已投递字节。
                        if dev_buckets.as_ref().is_none_or(|b| b.down.try_consume(n)) {
                            let _ = reply.send_to(&dbuf[..n], SocketAddr::V4(client)).await;
                            down_ctr.fetch_add(n as u64, Ordering::Relaxed);
                            conn_ctr.down(n as u64);
                        }
                    }
                    IdleOutcome::Value(Err(_)) => break,
                    IdleOutcome::Idle => continue, // 重算共享双向活动超时 (上行可能已续期)
                }
            }
        }

        // ── Mirage 腿: 走加密隧道。有域名发 ATYP=3 让服务端远程解析; tc_divert 抓来的
        //    裸公网 IP (无 DNS, QUIC/网游) 发 ATYP=1 让服务端直接构造地址不解析 ──
        Route::Mirage(pool) => {
            let target = match target {
                Some(UdpTarget::Domain(d)) if d.len() <= 255 => UdpTarget::Domain(d),
                Some(UdpTarget::Domain(_)) => {
                    warn!("[TPROXY-UDP] Mirage domain too long, dropping");
                    return;
                }
                Some(UdpTarget::Ip(ip)) => UdpTarget::Ip(ip),
                None => {
                    warn!("[TPROXY-UDP] Mirage evicted fake-ip {} has no target, dropping", fake_ip);
                    return;
                }
            };
            let tdesc = match &target {
                UdpTarget::Domain(d) => d.clone(),
                UdpTarget::Ip(ip) => ip.to_string(),
            };
            if pool.udp_unsupported() {
                return;
            }
            // ── UDP mux 路径: 多流复用少量共享隧道, 脱钩 pool_size 上限。默认关。 ──
            // 注: 不占 MirageUdpPermit (那个 256 子上限的前提是"每流独占一条隧道", mux 下
            // 不成立)。mux 流的并发由主循环的 MAX_FLOWS(4096) 总闸兜底, 无需再叠 256。
            if crate::proxy::udp_mux::udp_mux_enabled() {
                let mtun = match crate::proxy::udp_mux::get_mux_tunnel(&pool, &key).await {
                    Ok(t) => t,
                    Err(e) => {
                        error!("[TPROXY-UDP] Mirage-MUX tunnel unavailable: {}", e);
                        return;
                    }
                };
                let sid = mtun.alloc_sid();
                let reply = match acquire_reply(&replies, orig_dst) {
                    Some(r) => r,
                    None => return,
                };
                guard.reply_acquired = true;
                // 共享双向活动戳: 主循环上行 store (经 FlowSlot), demux 泵下行 store。
                let activity = Arc::new(AtomicU64::new(now_ms()));
                // 注册 sid → (reply, client): 返回 (RAII 守卫, got_downlink 标志)。守卫 drop 保证
                // 注销 (含 panic), 防 sid 泄漏吊住 reply socket (对齐 FlowGuard 契约)。单隧道 sid 到
                // 上限则 None → 丢本流 (客户端回落 TCP), 别撑爆客户端表 (与服务端 512 对齐)。
                // 同时注入下行治理: policing 桶 + down_ctr/conn_ctr 字节计数 + 共享活动时钟。
                let (_sid_guard, got_downlink) = match mtun.try_register_with_stats(
                    sid,
                    reply,
                    client,
                    Some(crate::proxy::udp_mux::MuxFlowStats {
                        down_buckets: dev_buckets.clone(),
                        down_ctr: down_ctr.clone(),
                        conn_ctr: Some(conn_ctr.clone()),
                        activity: activity.clone(),
                    }),
                ) {
                    Some(v) => v,
                    None => {
                        debug!("[TPROXY-UDP] Mirage-MUX per-tunnel sid reached cap, dropping (client will fall back to TCP)");
                        return;
                    }
                };
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
                lock_sessions(&sessions).insert(
                    key,
                    FlowSlot::Ready {
                        id: flow_id,
                        sink: FlowSink::Mirage(tx.clone()),
                        activity: activity.clone(),
                    },
                );
                guard.committed_id = Some(flow_id);
                debug!("[TPROXY-UDP] new Mirage-MUX flow {} -> {} (sid {})", client, tdesc, sid);
                let _ = tx.try_send(first_payload);

                let shared = mtun.uplink();
                let mk_frame = |pkt: &[u8]| -> Option<Vec<u8>> {
                    match &target {
                        UdpTarget::Domain(d) => {
                            crate::proxy::udp_mux::frame_mux_domain(sid, d, port, pkt)
                        }
                        UdpTarget::Ip(ip) => {
                            crate::proxy::udp_mux::frame_mux_ipv4(sid, ip, port, pkt)
                        }
                    }
                };
                // per-flow 上行泵: rx → 封 sid 帧 (合本流突发) → 共享上行。
                // 首下行到达前用短超时快拆 (MUX_FIRST_DOWNLINK): 整段无下行 (VPS 过滤出向 UDP /
                // 服务端 sid 表满黑洞) 就别死等 60s 白占 sid, 尽快释放回落 TCP (不被上行活动续期)。
                // 收到下行后转共享双向活动 idle (上行活动也续期, 单向流不被误杀)。
                let first_dl_ms =
                    now_ms() + crate::proxy::udp_mux::MUX_FIRST_DOWNLINK.as_millis() as u64;
                loop {
                    let to = next_activity_timeout(
                        now_ms(),
                        activity.load(Ordering::Relaxed),
                        got_downlink.load(Ordering::Relaxed),
                        first_dl_ms,
                    );
                    if to.is_zero() {
                        break; // 首下行窗口内无下行 → 快拆
                    }
                    let pkt = match crate::proxy::idle_read_timeout(to, rx.recv()).await {
                        IdleOutcome::Value(Some(p)) => p,
                        IdleOutcome::Value(None) => break, // 通道关闭
                        IdleOutcome::Idle => continue, // 回到循环顶部重算 (可能已收到下行或有双向活动)
                    };
                    let mut batch = match mk_frame(&pkt) {
                        Some(f) => f,
                        None => continue,
                    };
                    while batch.len() < UPLINK_COALESCE_CAP {
                        match rx.try_recv() {
                            Ok(p) => {
                                if let Some(f) = mk_frame(&p) {
                                    batch.extend_from_slice(&f);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    if shared.send(batch).await.is_err() {
                        break; // 共享隧道死
                    }
                }
                // sid 注销由 _sid_guard drop 保证; session 槽 + reply refs-- 由 FlowGuard::drop 保证。
                return;
            }

            // 子上限 (仅 legacy 一流一隧道路径): 占一个 Mirage-UDP 隧道名额 (drop 时释放)。
            // 满则丢, 别抽干隧道池。mux 路径不走这里 (已在上面 return)。
            let _udp_permit = match MirageUdpPermit::try_acquire() {
                Some(p) => p,
                None => {
                    debug!("[TPROXY-UDP] Mirage-UDP flows reached sub-cap {}, dropping (client will fall back to TCP)", MAX_MIRAGE_UDP_FLOWS);
                    return;
                }
            };
            let mut tunnel = match pool.get().await {
                Ok(t) => t,
                Err(e) => {
                    error!("[TPROXY-UDP] Mirage pool unavailable: {}", e);
                    return;
                }
            };
            // UDP 模式 sentinel
            if tunnel.writer.send_data(&[0x00]).await.is_err() {
                return;
            }
            let reply = match acquire_reply(&replies, orig_dst) {
                Some(r) => r,
                None => return,
            };
            guard.reply_acquired = true; // 与 commit 解耦, 保证 refs-- 不虚漏
            let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
            // 共享双向活动戳 + 首下行标志 (上行泵与下行循环共享): 首下行前 8s 快拆
            // (不被上行续期); 收到下行后转 60s 共享 idle (上行活动也续期)。
            let activity = Arc::new(AtomicU64::new(now_ms()));
            let got_downlink = Arc::new(AtomicBool::new(false));
            let first_dl_ms = now_ms() + FIRST_DOWNLINK_TIMEOUT.as_millis() as u64;
            lock_sessions(&sessions).insert(
                key,
                FlowSlot::Ready {
                    id: flow_id,
                    sink: FlowSink::Mirage(tx.clone()),
                    activity: activity.clone(),
                },
            );
            guard.committed_id = Some(flow_id);
            debug!("[TPROXY-UDP] new Mirage flow {} -> {} (via tunnel)", client, tdesc);

            // 首包入 channel, 由 uplink 统一封帧
            let _ = tx.try_send(first_payload);

            let mut writer = tunnel.writer;
            let mut reader = tunnel.reader;

            // uplink: channel → 封帧 (域名 ATYP=3 / 裸 IP ATYP=1) → 隧道。
            // 机会式合帧: 每次 send_data 前用 try_recv 把此刻已排队的数据报一并打包成一条
            // TLS 记录 (见 UPLINK_COALESCE_CAP), 拉大/打散记录尺寸抗长度指纹, 不等新包故近零延迟。
            let up_activity = activity.clone();
            let up_got = got_downlink.clone();
            let uplink = async move {
                // 单个数据报封帧: 超大 (u16 帧长放不下, 真实 UDP 极少 >60KB) 或域名过长
                // (>255) → frame_* 返回 None → 丢弃该包 (好过静默截断 corrupt 隧道流)。
                let mk_frame = |pkt: &[u8]| -> Option<Vec<u8>> {
                    let f = match &target {
                        UdpTarget::Domain(d) => frame_udp_domain(d, port, pkt),
                        UdpTarget::Ip(ip) => frame_udp_ipv4(ip, port, pkt),
                    };
                    if f.is_none() {
                        debug!("[TPROXY-UDP] datagram ({}B) unframeable (oversized/long domain), dropping", pkt.len());
                    }
                    f
                };
                loop {
                    // 共享双向活动超时: 首下行前 8s 快拆 (锚定循环起点, 不被上行续期);
                    // 之后上下行共用 60s idle (上行活动也续期, 防单向流被误拆)。
                    let to = next_activity_timeout(
                        now_ms(),
                        up_activity.load(Ordering::Relaxed),
                        up_got.load(Ordering::Relaxed),
                        first_dl_ms,
                    );
                    if to.is_zero() {
                        break;
                    }
                    let pkt = match crate::proxy::idle_read_timeout(to, rx.recv()).await {
                        IdleOutcome::Value(Some(p)) => p,
                        IdleOutcome::Value(None) => break, // channel 关
                        IdleOutcome::Idle => continue, // 重算共享双向活动超时 (下行可能已续期)
                    };
                    let mut batch = match mk_frame(&pkt) {
                        Some(f) => f,
                        None => continue,
                    };
                    // 榨干此刻队列里已到的突发包, 合进同一次 send_data (不阻塞、不等新包)
                    while batch.len() < UPLINK_COALESCE_CAP {
                        match rx.try_recv() {
                            Ok(p) => {
                                if let Some(f) = mk_frame(&p) {
                                    batch.extend_from_slice(&f);
                                }
                            }
                            Err(_) => break, // 队列空 / 关 → 立即发
                        }
                    }
                    if writer.send_data(&batch).await.is_err() {
                        break;
                    }
                }
            };

            // downlink: 隧道 → 解帧取 payload → reply_socket 发回客户端 (伪源 orig_dst)
            let dl_ctr = down_ctr.clone();
            let dl_conn = conn_ctr.clone();
            let dn_buckets = dev_buckets.clone();
            let dl_activity = activity.clone();
            let dl_got = got_downlink.clone();
            let downlink = async move {
                let mut acc: Vec<u8> = Vec::new();
                loop {
                    // 首个下行前用短超时快速拆流 (FIRST_DOWNLINK_TIMEOUT, 锚定循环起点,
                    // 不被上行活动续期); 收到后转共享双向活动 idle (见 next_activity_timeout)。
                    let to = next_activity_timeout(
                        now_ms(),
                        dl_activity.load(Ordering::Relaxed),
                        dl_got.load(Ordering::Relaxed),
                        first_dl_ms,
                    );
                    if to.is_zero() {
                        break;
                    }
                    let chunk = match crate::proxy::idle_read_timeout(to, reader.recv_data()).await {
                        IdleOutcome::Value(Ok(c)) => c,
                        IdleOutcome::Value(Err(_)) => break,
                        IdleOutcome::Idle => continue, // 重算共享双向活动超时 (上行可能已续期)
                    };
                    dl_activity.store(now_ms(), Ordering::Relaxed); // 下行也计入共享活动
                    acc.extend_from_slice(&chunk);
                    // cursor 推进 + 循环外单次 drain (P2): 原内层逐帧 drain(0..n) 每次
                    // 搬移整个缓冲, O(n²)。
                    let (frames, cursor) = parse_all_udp_frames(&acc);
                    for (payload, _consumed) in frames {
                        if !payload.is_empty() {
                            dl_got.store(true, Ordering::Relaxed); // 收到下行 (拆流节奏), 与是否 policing 丢无关
                            // 下行限速 (policing): 令牌不足丢本报文; 只计已投递字节。
                            if dn_buckets.as_ref().is_none_or(|b| b.down.try_consume(payload.len())) {
                                let _ = reply.send_to(&payload, SocketAddr::V4(client)).await;
                                dl_ctr.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                dl_conn.down(payload.len() as u64);
                            }
                        }
                    }
                    if cursor > 0 {
                        acc.drain(0..cursor);
                    }
                    if acc.len() > UDP_BUF * 2 {
                        break; // 防异常累积
                    }
                }
                // 整段没收到任何下行 = 上游/VPS 很可能过滤了出向 UDP (QUIC 典型)。刷屏没用,
                // 一次性提示到点子上 (这次真机排障就卡在这)。
                if !dl_got.load(Ordering::Relaxed) {
                    static HINTED: std::sync::atomic::AtomicBool =
                        std::sync::atomic::AtomicBool::new(false);
                    if !HINTED.swap(true, Ordering::Relaxed) {
                        warn!(
                            "[TPROXY-UDP] UDP flow torn down after zero downlink traffic - server VPS likely filters outbound UDP \
                             (common for QUIC/UDP:443), client will fall back to TCP. If this occurs on many QUIC sites, check \
                             the server VPS outbound UDP policy (cheap VPS often block UDP to prevent abuse)."
                        );
                    }
                }
            };

            tokio::select! {
                _ = uplink => {},
                _ = downlink => {},
            }
        }
    }
    };
    tokio::select! {
        biased;
        _ = cancel_rx.wait_for(|&v| v) => {
            debug!("[TPROXY-UDP] conn #{} ({:?}) cancelled via monitor", conn_id, key);
        }
        _ = flow_fut => {}
    }

    // teardown (session 移除 + reply refs--) 由 FlowGuard::drop 保证执行。
    debug!(
        "[TPROXY-UDP] flow {:?} closed (down {}, alive {:.1}s)",
        key,
        human_bytes(down_ctr.load(Ordering::Relaxed)),
        t_start.elapsed().as_secs_f64()
    );
}

#[cfg(test)]
mod tests {
    use super::{
        frame_udp_domain, frame_udp_ipv4, next_activity_timeout, parse_all_udp_frames,
        parse_udp_frame_payload, DnsHijackPool, FIRST_DOWNLINK_TIMEOUT, IDLE_TIMEOUT, MAX_FLOWS,
        MAX_MIRAGE_UDP_FLOWS,
    };
    use std::net::Ipv4Addr;
    use std::sync::Arc;
    use std::time::Duration;

    /// 容量守卫: UDP 流总闸不得被静默调低到威胁已验带机量之下。
    ///
    /// 真机实测 UDP mux 并发拐点 20→450 (22.5×, 见 [[udp-capacity-findings]])。MAX_FLOWS 是客户端
    /// 侧总并发流上限, 若有人把它从 4096 悄悄改小 (如回到几百), 450 并发直接被这道闸截断 = 容量
    /// 静默回归。设 1024 下限 (远高于 450 实测, 留足余量; 真正天花板在服务端 fd/CPU 非此闸)。
    /// mux 子闸 MAX_MIRAGE_UDP_FLOWS 同理不得低于 128 (太小会让 mux 流被无谓限死)。
    // 常量断言故意为之: 就是要在**改小常量时编译期/CI 即红**的容量下限守卫。
    #[allow(clippy::assertions_on_constants)]
    #[test]
    fn udp_flow_caps_stay_above_proven_capacity() {
        assert!(
            MAX_FLOWS >= 1024,
            "MAX_FLOWS={MAX_FLOWS} 低于 1024 下限 —— 会截断已验的 450 并发带机量 (容量回归)"
        );
        assert!(
            MAX_MIRAGE_UDP_FLOWS >= 128,
            "MAX_MIRAGE_UDP_FLOWS={MAX_MIRAGE_UDP_FLOWS} 过低 —— mux 流会被无谓限死"
        );
    }

    #[test]
    fn frame_ipv4_bytes_and_roundtrip() {
        // ATYP=1 8.8.8.8:53 payload "dns"; body=1+4+2+3=10
        let f = frame_udp_ipv4(&"8.8.8.8".parse().unwrap(), 53, b"dns").unwrap();
        assert_eq!(&f[0..2], &[0x00, 0x0A]); // bodyLen=10
        assert_eq!(f[2], 0x01); // ATYP IPv4
        assert_eq!(&f[3..7], &[8, 8, 8, 8]);
        assert_eq!(&f[7..9], &[0x00, 0x35]); // 53
        assert_eq!(&f[9..12], b"dns");
        // 服务端/回程解析器按 ATYP=1 跳过 4B 地址后能取回 payload
        let (payload, consumed) = parse_udp_frame_payload(&f).unwrap();
        assert_eq!(payload, b"dns");
        assert_eq!(consumed, f.len());
    }

    #[test]
    fn frame_domain_bytes() {
        // ATYP=3 "ab.com":443 payload "hi"; body=1+1+6+2+2=12
        let f = frame_udp_domain("ab.com", 443, b"hi").unwrap();
        assert_eq!(&f[0..2], &[0x00, 0x0C]); // bodyLen=12
        assert_eq!(f[2], 0x03); // ATYP domain
        assert_eq!(f[3], 6); // dlen
        assert_eq!(&f[4..10], b"ab.com");
        assert_eq!(&f[10..12], &[0x01, 0xBB]); // 443
        assert_eq!(&f[12..14], b"hi");
    }

    #[test]
    fn parse_ipv4_reply_frame() {
        // 服务端回程帧 ATYP=1 1.2.3.4:53 payload "resp"; body=1+4+2+4=11
        let mut buf = vec![0x00, 0x0B, 0x01, 1, 2, 3, 4, 0x00, 0x35];
        buf.extend_from_slice(b"resp");
        let (payload, consumed) = parse_udp_frame_payload(&buf).unwrap();
        assert_eq!(payload, b"resp");
        assert_eq!(consumed, buf.len());
    }

    #[test]
    fn parse_domain_frame_roundtrip() {
        // frame_udp_domain 产出的帧, parse 应能取回 payload (ATYP=3 也解析)
        let f = frame_udp_domain("x.io", 8080, b"PING").unwrap();
        let (payload, consumed) = parse_udp_frame_payload(&f).unwrap();
        assert_eq!(payload, b"PING");
        assert_eq!(consumed, f.len());
    }

    #[test]
    fn parse_incomplete_returns_none() {
        assert!(parse_udp_frame_payload(&[0x00]).is_none()); // 不足 2B 长度
        // 声明 body=11 但只给 5B
        assert!(parse_udp_frame_payload(&[0x00, 0x0B, 0x01, 1, 2]).is_none());
    }

    #[test]
    fn parse_malformed_consumes_frame_empty_payload() {
        // 坏 ATYP=9, body=3: 消费整帧, payload 空 (重同步)
        let (payload, consumed) = parse_udp_frame_payload(&[0x00, 0x03, 0x09, 0xAA, 0xBB]).unwrap();
        assert!(payload.is_empty());
        assert_eq!(consumed, 5);
    }

    #[test]
    fn frame_udp_domain_rejects_oversized() {
        // domain=256 字节: dlen u8 放不下 → None (不静默截断成错误主机)
        let d = "a".repeat(256);
        assert!(frame_udp_domain(&d, 53, b"").is_none());
        // domain=255 字节: 合法边界
        let d = "a".repeat(255);
        assert!(frame_udp_domain(&d, 53, b"").is_some());
        // body > u16::MAX → None
        let big = vec![0u8; u16::MAX as usize];
        assert!(frame_udp_domain("a.b", 53, &big).is_none(), "超大 payload 应返回 None");
    }

    #[test]
    fn frame_udp_ipv4_rejects_oversized_payload() {
        let ip: std::net::Ipv4Addr = "192.0.2.1".parse().unwrap();
        // payload.len() > u16::MAX - 7 → body 超 u16 → None
        let big = vec![0u8; u16::MAX as usize - 7 + 1];
        assert!(frame_udp_ipv4(&ip, 53, &big).is_none(), "超大 payload 应返回 None");
        // body 恰好 u16::MAX: 合法边界
        let ok = vec![0u8; u16::MAX as usize - 7];
        assert!(frame_udp_ipv4(&ip, 53, &ok).is_some());
    }

    #[test]
    fn parse_two_frames_in_buffer() {
        // 一次 recv 收到两帧, 逐帧解析
        let mut buf = frame_udp_domain("a.b", 1, b"one").unwrap();
        buf.extend(frame_udp_domain("c.d", 2, b"two").unwrap());
        let (p1, c1) = parse_udp_frame_payload(&buf).unwrap();
        assert_eq!(p1, b"one");
        let (p2, _) = parse_udp_frame_payload(&buf[c1..]).unwrap();
        assert_eq!(p2, b"two");
    }

    // ── P1-05: 共享双向活动戳超时 ──

    /// 首下行前: 8s 快拆窗口锚定截止时刻, **不被上行活动续期** ——
    /// 否则上游过滤出向 UDP (QUIC 典型) 的流会白占隧道/sid 60s。
    #[test]
    fn activity_timeout_first_downlink_window_not_extended_by_uplink() {
        assert_eq!(FIRST_DOWNLINK_TIMEOUT, Duration::from_secs(8));
        let deadline = 8_000u64;
        // 上行刚刚发生过 (last == now), 仍只剩 3s 就快拆 —— 不回退到 60s。
        assert_eq!(
            next_activity_timeout(5_000, 5_000, false, deadline),
            Duration::from_millis(3_000)
        );
        // 窗口到期 / 超期 → 0 (调用方 break 快拆)。
        assert_eq!(next_activity_timeout(8_000, 7_999, false, deadline), Duration::from_secs(0));
        assert_eq!(
            next_activity_timeout(9_000, 9_000, false, deadline),
            Duration::from_secs(0)
        );
    }

    /// 首下行后: 共享双向 idle —— 上行活动也续期 60s (单向流不被误杀)。
    #[test]
    fn activity_timeout_shared_bidi_protects_unidirectional_flows() {
        // 下行 30s 前发生过, 但上行刚刚有流量 → 仍剩满 60s (旧逻辑只看下行会误杀)。
        assert_eq!(
            next_activity_timeout(40_000, 40_000, true, 0),
            IDLE_TIMEOUT
        );
        // 双向都 25s 无活动 → 剩 35s。
        assert_eq!(
            next_activity_timeout(65_000, 40_000, true, 0),
            IDLE_TIMEOUT - Duration::from_secs(25)
        );
        // 双向 60s 无活动 → 0, 常规 idle 拆流。
        assert_eq!(
            next_activity_timeout(100_000, 40_000, true, 0),
            Duration::from_secs(0)
        );
    }

    // ── P1-05: DNS 劫持 per-IP 并发上限 (与 sessions/MAX_FLOWS 解耦的独立任务池) ──

    #[test]
    fn dns_hijack_pool_per_ip_cap_and_release() {
        let pool = Arc::new(DnsHijackPool::new(64, 2));
        let ip: Ipv4Addr = "192.0.2.10".parse().unwrap();
        let other: Ipv4Addr = "192.0.2.11".parse().unwrap();

        let a = pool.try_acquire(ip);
        let b = pool.try_acquire(ip);
        assert!(a.is_some() && b.is_some(), "同 IP 前两条查询应放行");
        // 固定源端口解析器的重传撞第三并发 → 丢 (客户端会再重传), 不无界放大。
        assert!(pool.try_acquire(ip).is_none(), "同 IP 第三条应被 per-IP 上限丢弃");
        // 其他设备不受影响。
        assert!(pool.try_acquire(other).is_some(), "per-IP 上限不得误伤其他设备");

        drop(a);
        // 在途释放后同 IP 可再进 (重传最终能被应答)。
        assert!(pool.try_acquire(ip).is_some(), "在途释放后同 IP 应能重新占槽");
    }

    #[test]
    fn dns_hijack_pool_task_cap_is_bounded() {
        // 任务池总闸 (semaphore): 满则丢, 与 per-IP 无关。
        let pool = Arc::new(DnsHijackPool::new(2, 64));
        let ip = |i: u8| Ipv4Addr::new(192, 0, 2, 100 + i);
        let a = pool.try_acquire(ip(1));
        let b = pool.try_acquire(ip(2));
        assert!(a.is_some() && b.is_some());
        assert!(pool.try_acquire(ip(3)).is_none(), "任务池满 → 丢弃 (有界池)");
        drop(a);
        assert!(pool.try_acquire(ip(3)).is_some(), "释放一个 permit 后应能再占");
    }

    // ── P2: cursor 推进 + 循环外单次 drain 的帧解析 ──

    #[test]
    fn cursor_frame_drain_single_pass() {
        // 两个完整帧 + 尾部一帧残缺: parse_all_udp_frames 一次解出全部完整帧,
        // cursor = 消费字节数; 循环外单次 drain 后只剩残缺尾帧。
        let mut acc = frame_udp_domain("a.b", 1, b"one").unwrap();
        acc.extend(frame_udp_domain("c.d", 2, b"two").unwrap());
        let tail = frame_udp_domain("e.f", 3, b"thr").unwrap();
        let partial = tail.len() - 1; // 截掉最后一字节 → 不完整帧
        acc.extend_from_slice(&tail[..partial]);

        let (frames, cursor) = parse_all_udp_frames(&acc);
        let payloads: Vec<&[u8]> = frames.iter().map(|(p, _)| p.as_slice()).collect();
        assert_eq!(payloads, vec![&b"one"[..], &b"two"[..]]);
        assert_eq!(cursor, acc.len() - partial);

        // 单次 drain (替代内层逐帧 drain): 只剩残缺尾帧, 等下一个 chunk 续完。
        acc.drain(0..cursor);
        assert_eq!(acc, tail[..partial]);
        assert!(parse_all_udp_frames(&acc).0.is_empty(), "缺尾字节的不完整帧不可解 (Incomplete)");

        // 续上剩余字节后能解出第三帧 (跨 chunk 重同步正常)。
        acc.extend_from_slice(&tail[partial..]);
        let (frames, cursor) = parse_all_udp_frames(&acc);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, b"thr");
        assert_eq!(cursor, acc.len());
    }

    #[test]
    fn cursor_frame_drain_handles_garbage_resync() {
        // 畸形帧 (坏 ATYP) 也计消费: cursor 推进到下一帧起点, 不死循环。
        let mut acc = vec![0x00, 0x03, 0x09, 0xAA, 0xBB]; // 坏 ATYP=9, 消费整帧
        acc.extend(frame_udp_domain("x.y", 4, b"ok").unwrap());
        let (frames, cursor) = parse_all_udp_frames(&acc);
        // 畸形帧也出现在列表里 (payload 空, 投递循环会跳过), 但消费字节重同步到下一帧。
        assert_eq!(frames.len(), 2);
        assert!(frames[0].0.is_empty(), "畸形帧 payload 为空 (不投递, 仅重同步)");
        assert_eq!(frames[1].0, b"ok");
        assert_eq!(cursor, acc.len());
    }
}
