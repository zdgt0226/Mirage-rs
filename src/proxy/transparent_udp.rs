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
use std::sync::atomic::{AtomicU64, Ordering};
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
    Wireguard(Arc<crate::proxy::wg::socket::WgUdpSocket>, SocketAddr),
}

/// 会话槽. Setting = setup_flow 正在建流 (占位, 防突发包重复 spawn);
/// Ready = 出口就绪, 主循环快路径按 sink 分发。id 供守卫辨认。
enum FlowSlot {
    Setting,
    Ready { id: u64, sink: FlowSink },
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
            let mut r = lock_replies(&self.replies);
            if let Some(e) = r.get_mut(&self.orig_dst) {
                e.refs = e.refs.saturating_sub(1);
                if e.refs == 0 {
                    r.remove(&self.orig_dst);
                }
            }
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

        // 单锁内决策 (原子): Ready→取出 socket; Setting→建流中丢包; None→占位并建流。
        // 关键: 只在锁内取 Arc, 出锁再 await send —— 不把锁跨越 .await (原实现把
        // sessions 锁持有到 send().await 期间, 阻塞其他锁者)。
        let key = (client, orig_dst);
        let mut do_setup = false;
        let mut at_cap = false;
        let forward = {
            let mut s = lock_sessions(&sessions);
            match s.get(&key) {
                Some(FlowSlot::Ready { sink, .. }) => Some(sink.clone()),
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

        if let Some(sink) = forward {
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
            match sink {
                FlowSink::Direct(out) => {
                    let _ = out.send(&buf[..size]).await;
                }
                // 非阻塞: channel 满即丢本包 (UDP 可丢), 不阻塞收包循环。
                FlowSink::Mirage(tx) => {
                    let _ = tx.try_send(buf[..size].to_vec());
                }
                // send_to 是同步的 (数据进 smoltcp 缓冲), 不阻塞收包循环。
                FlowSink::Wireguard(sock, dst) => {
                    let _ = sock.send_to(&buf[..size], dst);
                }
            }
        } else if do_setup {
            let payload = buf[..size].to_vec();
            let st = state.clone();
            let fm = fake_ip_mapper.clone();
            let sessions = sessions.clone();
            let replies = replies.clone();
            let tg = inbound_tag.clone();
            let hj = dns_hijack_fwd.clone();
            tokio::spawn(async move {
                setup_flow(client, orig_dst, payload, st, fm, sessions, replies, tg, hj).await;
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
    // DNS 劫持 forwarder (Some=开启): port-53 直接本地应答, 不建 flow。
    dns_hijack_fwd: Option<Arc<crate::dns::server::DnsForwarder>>,
) {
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

    // DNS 劫持: 流经 LAN 的 53/UDP 查询由本机应答, 不建流。每条查询用独立源端口
    // = 独立 flow key, 一问一答后 guard 清占位。resolve_query 解不出即丢弃 (占端口
    // 本就该我们答)。回包必须从 orig_dst 伪造源发回, 复用 reply socket 机制。
    if orig_dst.port() == 53 {
        if let Some(fwd) = &dns_hijack_fwd {
            if let Some(resp) = fwd.resolve_query(&first_payload).await {
                if let Some(reply) = acquire_reply(&replies, orig_dst) {
                    guard.reply_acquired = true;
                    let _ = reply.send_to(&resp, SocketAddr::V4(client)).await;
                }
            }
            return;
        }
    }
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
        Wireguard(Arc<OutboundNode>),
    }
    let route = match &*leaf {
        OutboundNode::Direct { .. } => Route::Direct,
        OutboundNode::Block { .. } => {
            debug!("[TPROXY-UDP] blocked {:?}", domain);
            return;
        }
        OutboundNode::Mirage { pool, .. } => Route::Mirage(pool.clone()),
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
            lock_sessions(&sessions).insert(
                key,
                FlowSlot::Ready { id: flow_id, sink: FlowSink::Direct(out.clone()) },
            );
            guard.committed_id = Some(flow_id);
            debug!("[TPROXY-UDP] new Direct flow {} -> {} (real {})", client, domain.as_deref().unwrap_or("?"), real);

            let _ = out.send(&first_payload).await;
            let mut dbuf = vec![0u8; UDP_BUF];
            loop {
                match tokio::time::timeout(IDLE_TIMEOUT, out.recv(&mut dbuf)).await {
                    Ok(Ok(n)) => {
                        // 下行限速 (policing): 令牌不足丢本报文; 只计已投递字节。
                        if dev_buckets.as_ref().is_none_or(|b| b.down.try_consume(n)) {
                            let _ = reply.send_to(&dbuf[..n], SocketAddr::V4(client)).await;
                            down_ctr.fetch_add(n as u64, Ordering::Relaxed);
                            conn_ctr.down(n as u64);
                        }
                    }
                    _ => break,
                }
            }
        }

        // ── WireGuard 腿: 隧道内 UDP socket。地址在建流时解析好 —— 隧道内没有 DNS ──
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
            lock_sessions(&sessions).insert(
                key,
                FlowSlot::Ready { id: flow_id, sink: FlowSink::Wireguard(sock.clone(), real) },
            );
            guard.committed_id = Some(flow_id);
            debug!("[TPROXY-UDP/WG] new flow {} -> {} (real {})", client, domain.as_deref().unwrap_or("?"), real);

            let _ = sock.send_to(&first_payload, real);
            // buf 必须 ≥ 隧道 MTU: UDP 是逐数据报的, 缓冲不足会截断而不是分片。
            let mut dbuf = vec![0u8; UDP_BUF];
            loop {
                match tokio::time::timeout(IDLE_TIMEOUT, sock.recv_from(&mut dbuf)).await {
                    Ok(Ok((n, _from))) => {
                        // 下行限速 (policing): 令牌不足丢本报文; 只计已投递字节。
                        if dev_buckets.as_ref().is_none_or(|b| b.down.try_consume(n)) {
                            let _ = reply.send_to(&dbuf[..n], SocketAddr::V4(client)).await;
                            down_ctr.fetch_add(n as u64, Ordering::Relaxed);
                            conn_ctr.down(n as u64);
                        }
                    }
                    _ => break,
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
                // 注册 sid → (reply, client): 返回 (RAII 守卫, got_downlink 标志)。守卫 drop 保证
                // 注销 (含 panic), 防 sid 泄漏吊住 reply socket (对齐 FlowGuard 契约)。单隧道 sid 到
                // 上限则 None → 丢本流 (客户端回落 TCP), 别撑爆客户端表 (与服务端 512 对齐)。
                let (_sid_guard, got_downlink) = match mtun.try_register(sid, reply, client) {
                    Some(v) => v,
                    None => {
                        debug!("[TPROXY-UDP] Mirage-MUX per-tunnel sid reached cap, dropping (client will fall back to TCP)");
                        return;
                    }
                };
                let (tx, mut rx) = tokio::sync::mpsc::channel::<Vec<u8>>(256);
                lock_sessions(&sessions).insert(
                    key,
                    FlowSlot::Ready { id: flow_id, sink: FlowSink::Mirage(tx.clone()) },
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
                // 服务端 sid 表满黑洞) 就别死等 60s 白占 sid, 尽快释放回落 TCP。收到下行后转 60s idle。
                let started = Instant::now();
                loop {
                    let to = if got_downlink.load(Ordering::Relaxed) {
                        IDLE_TIMEOUT
                    } else {
                        crate::proxy::udp_mux::MUX_FIRST_DOWNLINK.saturating_sub(started.elapsed())
                    };
                    if to.is_zero() {
                        break; // 首下行窗口内无下行 → 快拆
                    }
                    let pkt = match tokio::time::timeout(to, rx.recv()).await {
                        Ok(Some(p)) => p,
                        _ => break, // idle (已有下行) 或 首下行超时 → 拆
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
            lock_sessions(&sessions).insert(
                key,
                FlowSlot::Ready { id: flow_id, sink: FlowSink::Mirage(tx.clone()) },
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
                    let pkt = match tokio::time::timeout(IDLE_TIMEOUT, rx.recv()).await {
                        Ok(Some(p)) => p,
                        _ => break, // idle / channel 关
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
            let downlink = async move {
                let mut acc: Vec<u8> = Vec::new();
                let mut got_downlink = false;
                loop {
                    // 首个下行前用短超时快速拆流 (见 FIRST_DOWNLINK_TIMEOUT); 收到后转常规 idle。
                    let to = if got_downlink { IDLE_TIMEOUT } else { FIRST_DOWNLINK_TIMEOUT };
                    let chunk = match tokio::time::timeout(to, reader.recv_data()).await {
                        Ok(Ok(c)) => c,
                        _ => break,
                    };
                    acc.extend_from_slice(&chunk);
                    while let Some((payload, consumed)) = parse_udp_frame_payload(&acc) {
                        if !payload.is_empty() {
                            got_downlink = true; // 收到下行 (拆流节奏), 与是否 policing 丢无关
                            // 下行限速 (policing): 令牌不足丢本报文; 只计已投递字节。
                            if dn_buckets.as_ref().is_none_or(|b| b.down.try_consume(payload.len())) {
                                let _ = reply.send_to(&payload, SocketAddr::V4(client)).await;
                                dl_ctr.fetch_add(payload.len() as u64, Ordering::Relaxed);
                                dl_conn.down(payload.len() as u64);
                            }
                        }
                        acc.drain(0..consumed);
                    }
                    if acc.len() > UDP_BUF * 2 {
                        break; // 防异常累积
                    }
                }
                // 整段没收到任何下行 = 上游/VPS 很可能过滤了出向 UDP (QUIC 典型)。刷屏没用,
                // 一次性提示到点子上 (这次真机排障就卡在这)。
                if !got_downlink {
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
    use super::{frame_udp_domain, frame_udp_ipv4, parse_udp_frame_payload, MAX_FLOWS, MAX_MIRAGE_UDP_FLOWS};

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
}
