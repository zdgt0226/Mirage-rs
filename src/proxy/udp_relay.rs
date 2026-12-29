use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tracing::{debug, error, info, warn};

use crate::proxy::IdleOutcome;

/// P1-13 关联空闲超时: 上行与下行都超过该时长没有任何包才拆关联 (与服务端
/// UDP_IDLE_TIMEOUT 对齐)。双向共享活跃时间戳, 单向流 (如纯下行视频) 不会被误杀。
const ASSOC_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// P1-13 下行空闲超时: Mirage 隧道下行超过该时长静默即判路径已死, 退出任务;
/// 上行在下个包发现已完成 handle 后摘掉残留 sink 并按需重建。
const DOWNLINK_IDLE_TIMEOUT: Duration = Duration::from_secs(300);
/// P1-13 写超时: 单次 send_to / send_data 超过该时长未完成即判路径异常。
/// UDP send_to 通常只在内核缓冲满时阻塞; 超时丢该包 (UDP 尽力而为), 不挂死循环。
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// P1-13 Direct 下行回包白名单容量 (与服务端 MAX_SENT_TARGETS 同量级)。
const MAX_SENT_TARGETS: usize = 1024;

/// P1-13 下行回包白名单 + Fake-IP 回包改写表: `实际上行发送目标 → (最后刷新时间, 编回包源地址用地址)`。
/// - 普通目标: 编码源 = 发送目标本身;
/// - Fake-IP 目标: 编码源 = 原 Fake-IP (客户端 socket 连着 Fake-IP, 只认从它回来的回包)。
///
/// Direct 下行只转发来源在表内的包 (非邀请的第三方 UDP 包丢弃); Mirage 下行命中改写、未命中原样透传。
type SentTargets = Arc<std::sync::Mutex<HashMap<SocketAddr, (Instant, SocketAddr)>>>;

/// 记录一次上行发送目标 (重复则刷新时间)。满额 (>= MAX_SENT_TARGETS) 时先淘汰超过
/// ASSOC_IDLE_TIMEOUT 未刷新的条目; 仍满则淘汰最旧一条 (与服务端 record_sent_target 同策略)。
fn record_sent_target(
    targets: &mut HashMap<SocketAddr, (Instant, SocketAddr)>,
    dst: SocketAddr,
    now: Instant,
    encoded: SocketAddr,
) {
    // Occupied: 仅刷新时间与编码地址。(Vacant 时 entry 的临时借用在 if-let 处结束,
    // 下方淘汰逻辑可安全使用 targets —— 与服务端 record_sent_target 同构。)
    if let std::collections::hash_map::Entry::Occupied(mut e) = targets.entry(dst) {
        e.insert((now, encoded));
        return;
    }
    if targets.len() >= MAX_SENT_TARGETS {
        targets.retain(|_, (last, _)| now.saturating_duration_since(*last) <= ASSOC_IDLE_TIMEOUT);
        if targets.len() >= MAX_SENT_TARGETS {
            if let Some((&oldest, _)) = targets.iter().min_by_key(|(_, (t, _))| *t) {
                targets.remove(&oldest);
            }
        }
    }
    targets.insert(dst, (now, encoded));
}

/// 下行回包准入: 来源须在已发送目标白名单内; 返回编回包 SOCKS5 头用的源地址。
fn lookup_sent_target(sent: &SentTargets, src: SocketAddr) -> Option<SocketAddr> {
    sent.lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&src)
        .map(|(_, enc)| *enc)
}

/// SocketAddr 归一 (IPv4-mapped IPv6 → IPv4), 白名单键两侧一致
/// (双栈 socket 上 IPv4 回包可能以 v4-mapped v6 出现)。
fn normalize_addr(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        v4 => v4,
    }
}

// ── Direct 出口 UDP 转发 (SOCKS5 UDP ASSOCIATE, 不走隧道) ──
// 复用 handle_udp_associate 的 SOCKS5-UDP 封装语义, 但把"隧道收发"换成
// 直发 socket 收发. 双栈: 每个 Direct sink 尽力 bind v4/v6 各一个 socket,
// IPv6 目标不再丢弃.

/// SOCKS5 UDP ASSOCIATE 的**逐数据报路由**转发。
///
/// ⚠️ 为什么必须逐包路由: ASSOCIATE 建立时**还没有任何数据报**, 目标是未知的 —— 目标写在
/// 每个数据报自己的 SOCKS5 头里 (`[RSV][FRAG][ATYP][ADDR][PORT][PAYLOAD]`)。旧实现在
/// ASSOCIATE 那一刻就用 `default_outbound` 定死出站, 于是**所有 UDP 完全绕过路由规则**:
/// 默认直连时, 本该走隧道的域名从本机 IP 裸奔出去; 写了 `block` 的域名照发不误。
///
/// 会话按**出站 tag** 建, 不按目标建 —— 这是本实现比 transparent_udp 简单的原因:
/// - Mirage 隧道本身就多路复用目标 (每帧自带地址, 服务端逐帧解析), 一条隧道够用;
/// - 直连 socket 可以 `send_to` 同族任意目标, 每族一个 socket (v4/v6, 尽力 bind) 够用。
///
/// 同一个关联里不同数据报**可以走不同出站** —— 这正是修复的意义所在。
pub async fn handle_udp_associate_routed(
    mut local_tcp: TcpStream,
    state: Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>>,
    inbound_tag: Option<Arc<str>>,
    // Fake-IP 映射表 (P1-13): 客户端经 SOCKS5 直连 Fake-IP 时反查域名用。
    fake_ip_mapper: Option<Arc<crate::dns::fake_ip::FakeIpMapper>>,
) {
    // P0-10: 控制 TCP 的本地/对端地址界定本关联的信任边界:
    // - client_socket 绑到 TCP 本地地址 IP (SOCKS5 入站只监听 127.0.0.1 时, UDP 不再暴露到全网);
    // - 锁定 client_addr 前校验 UDP 来源 IP 与 TCP 对端 IP 一致 (防同网段攻击者抢发劫持关联)。
    let tcp_local = match local_tcp.local_addr() {
        Ok(a) => a,
        Err(e) => {
            error!("UDP relay: failed to get local addr: {}", e);
            return;
        }
    };
    let tcp_peer_ip = match local_tcp.peer_addr() {
        Ok(a) => crate::proxy::handler::normalize_peer_ip(a.ip()),
        Err(e) => {
            error!("UDP relay: failed to get peer addr: {}", e);
            return;
        }
    };
    let bind_ip = crate::proxy::handler::normalize_peer_ip(tcp_local.ip());
    let client_socket = match UdpSocket::bind((bind_ip, 0)).await {
        Ok(s) => Arc::new(s),
        Err(e) => {
            error!(
                "UDP relay: failed to bind client-side socket on {}: {}",
                bind_ip, e
            );
            return;
        }
    };
    let port = match client_socket.local_addr() {
        Ok(a) => a.port(),
        Err(_) => return,
    };

    // SOCKS5 UDP ASSOCIATE 应答: BND.ADDR 须按绑定地址族编码 (ATYP=0x01 → 4B IPv4 /
    // 0x04 → 16B IPv6), 旧实现硬编码 0.0.0.0。
    let mut reply = vec![0x05, 0x00, 0x00];
    match bind_ip {
        IpAddr::V4(v4) => {
            reply.push(0x01);
            reply.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            reply.push(0x04);
            reply.extend_from_slice(&v6.octets());
        }
    }
    reply.extend_from_slice(&port.to_be_bytes());
    if local_tcp.write_all(&reply).await.is_err() {
        return;
    }
    info!("UDP Relay (per-packet routing) started on port {}", port);

    // 每个 (出站 tag, Fake-IP 固定改写源) 一个 sink; 懒创建。普通流量 key=(tag, None);
    // Mirage + Fake-IP 流量按 (tag, Some(fake_addr)) 隔离隧道: 上行直接发 ATYP=0x03 域名给
    // 服务端远程解析 (绝不在本地做明文 DNS, 也避免 proxy_local Fake-IP 自环), 下行整条隧道
    // 统一把回包源地址改回 fake_addr。值里带下行 handle: 上行据此发现死 sink 并重建 (P1-13)。
    const MAX_PER_ASSOC_SINKS: usize = 128;
    let mut sinks: HashMap<(String, Option<SocketAddr>), (Sink, Vec<tokio::task::AbortHandle>)> =
        HashMap::new();
    // 各 sink 的下行任务, 关联结束时统一 abort (drop JoinHandle 不会 abort)。
    let mut downlinks: Vec<tokio::task::AbortHandle> = Vec::new();
    let mut dns_cache = DnsTtlCache::new(DNS_CACHE_TTL);

    // P1-13: Direct 下行回包白名单 + Fake-IP 回包改写表。
    let sent_targets: SentTargets = Arc::new(std::sync::Mutex::new(HashMap::new()));
    // 双向共享活跃时间戳 (ms, 相对关联起点): 上行收包/下行转发都刷新, 空闲判定取两者
    // 较晚者 —— 防止单向流被上行超时误杀。
    let assoc_start = Instant::now();
    let last_activity_ms = Arc::new(AtomicU64::new(0));

    let uplink_sock = client_socket.clone();
    let relay = async {
        let mut buf = vec![0u8; 65536];
        let mut client_addr: Option<SocketAddr> = None;
        // 限速 (device_profiles rate_limit_kbps): 按客户端源 IP 取共享桶。UDP 无背压 → policing
        // (令牌不足丢包, 见 rate_limit::TokenBucket::try_consume)。client 固定后解析一次 (免每包锁)。
        let mut dev_buckets: Option<Arc<crate::proxy::rate_limit::DeviceBuckets>> = None;
        let mut buckets_resolved = false;

        loop {
            // P1-13 关联空闲超时: 上行超时无包时查共享双向活跃时间戳 —— 只有下行流量
            // 的单向流 (如纯下行视频) 不会被误杀。
            let (size, from) =
                match crate::proxy::idle_read_timeout(ASSOC_IDLE_TIMEOUT, uplink_sock.recv_from(&mut buf))
                    .await
                {
                    IdleOutcome::Value(Ok(v)) => v,
                    IdleOutcome::Value(Err(_)) => break,
                    IdleOutcome::Idle => {
                        let idle_ms = assoc_start.elapsed().as_millis() as u64;
                        let last_ms = last_activity_ms.load(Ordering::Relaxed);
                        if idle_ms.saturating_sub(last_ms) >= ASSOC_IDLE_TIMEOUT.as_millis() as u64
                        {
                            debug!("UDP relay for port {} idle too long, closing", port);
                            break;
                        }
                        continue;
                    }
                };
            last_activity_ms.store(assoc_start.elapsed().as_millis() as u64, Ordering::Relaxed);
            // P0-10: 锁定 client_addr 之前先校验来源 IP —— 否则同网段攻击者抢发一个包
            // 就能劫持整个关联 (把 client_addr 锁成攻击者地址)。
            if crate::proxy::handler::normalize_peer_ip(from.ip()) != tcp_peer_ip {
                debug!(
                    "[SOCKS-UDP] dropping UDP packet from {} (TCP peer is {})",
                    from, tcp_peer_ip
                );
                continue;
            }
            // 只认第一个来源, 之后固定 —— 防别的主机往这个 relay 端口灌包。
            let client = *client_addr.get_or_insert(from);
            if from != client {
                continue;
            }
            if !buckets_resolved {
                let src = crate::proxy::handler::normalize_peer_ip(client.ip());
                dev_buckets = state.load().rate_limiter.buckets_for(src);
                buckets_resolved = true;
            }

            let data = &buf[..size];
            // [2B RSV][1B FRAG][1B ATYP]...; FRAG != 0 不支持
            if data.len() < 4 || data[0] != 0 || data[1] != 0 || data[2] != 0 {
                continue;
            }
            let rest = &data[3..];
            let (mut target, off) = match parse_socks_udp_addr(rest) {
                Some(v) => v,
                None => continue,
            };
            let payload = &rest[off..];

            // ── Fake-IP 反查 (P1-13) ──
            // 客户端从我方 DNS 拿到 Fake-IP 后经 SOCKS5 直连该 IP (ATYP=0x01)。Fake-IP 是
            // 合成地址、公网不可路由: 必须反查回域名再路由/解析; 同时记下"真实目标 → 原
            // Fake-IP", 下行把回包源地址改回 Fake-IP, 否则连着 Fake-IP 的客户端 socket 会
            // 丢掉全部回包。
            let mut rewrite_src: Option<SocketAddr> = None;
            if let UdpTarget::Ip(sa) = target {
                if let (Some(m), IpAddr::V4(v4)) = (&fake_ip_mapper, sa.ip()) {
                    if m.is_fake_ip(&v4) {
                        match m.lookup_domain(&v4) {
                            Some(domain) => {
                                rewrite_src = Some(sa);
                                target = UdpTarget::Domain(domain, sa.port());
                            }
                            None => {
                                // Fake-IP 但查不到域名 (槽位被淘汰/网关重启清表): 死地址, 丢包。
                                // 绝不对 Fake-IP 做本地 DNS 解析 —— 它不是真实地址, 解析必然失败
                                // 还泄露查询。
                                debug!("[SOCKS-UDP] fake-IP {} has no domain mapping (evicted?), dropping", sa);
                                continue;
                            }
                        }
                    }
                }
            }

            // ── 逐包路由 ──
            let snap = state.load();
            let (host_for_log, req_domain, req_ip, dport) = match &target {
                UdpTarget::Domain(d, p) => (d.clone(), Some(d.clone()), None, *p),
                UdpTarget::Ip(sa) => (sa.ip().to_string(), None, Some(sa.ip()), sa.port()),
            };
            let tag = {
                let req = crate::router::RoutingRequest {
                    domain: req_domain.as_deref(),
                    ip: req_ip,
                    port: dport,
                    protocol: "udp",
                    // 与 TCP 一致: v4-mapped v6 归一成 v4, 否则双栈 socket 上的 v4 客户端匹配不中
                    // v4 source_ip_cidr 设备规则 (见 handler::normalize_peer_ip)。
                    source_ip: Some(crate::proxy::handler::normalize_peer_ip(client.ip())),
                    source_mac: None,
                    inbound: inbound_tag.as_deref(),
                    process_name: None, // UDP: 无本机进程名查询
                    user: None,
                };
                match snap.router.route_decision(&req) {
                    crate::router::RouteDecision::NeedIp => {
                        // IP 条件缺目标 IP 无法评估: 不为选路去调本地明文 DNS (泄露域名查询;
                        // Fake-IP 流量的解析本就走自有 DNS 通道)。退回仅按域名匹配:
                        // 带 IP 条件的规则不命中 (与 route() 语义一致)。
                        snap.router.route(req)
                    }
                    crate::router::RouteDecision::Matched(t)
                    | crate::router::RouteDecision::Default(t) => t,
                }
            };

            // ── 取或建该出站的 sink ──
            let node_opt = snap.outbounds.get(&tag).map(|o| o.resolve_leaf_active());
            let is_mirage_leaf = node_opt
                .as_ref()
                .is_some_and(|n| matches!(&**n, crate::proxy::outbound::OutboundNode::Mirage { .. }));
            let fixed_reply_src = if is_mirage_leaf { rewrite_src } else { None };
            let sink_key = (tag.clone(), fixed_reply_src);

            // P1-13: 下行任务已退出 (空闲超时/断连) 的 sink 是死的 —— 摘掉并在本包重建,
            // 不留断连 Mirage sink 残留。
            if sinks
                .get(&sink_key)
                .is_some_and(|(_, hs)| hs.iter().any(|h| h.is_finished()))
            {
                debug!("[SOCKS-UDP] downlink of sink [{:?}] exited, rebuilding", sink_key);
                sinks.remove(&sink_key);
            }
            if !sinks.contains_key(&sink_key) {
                let node = match node_opt {
                    Some(o) => o,
                    None => {
                        warn!("[SOCKS-UDP] outbound [{}] does not exist, dropping", tag);
                        continue;
                    }
                };
                drop(snap);
                // 防止单关联在大量 Fake-IP 下无界建隧道: 先清理已退出 sink, 仍满则丢弃新键。
                sinks.retain(|_, (_, hs)| !hs.iter().any(|h| h.is_finished()));
                if sinks.len() >= MAX_PER_ASSOC_SINKS {
                    debug!("[SOCKS-UDP] per-association sink cap ({}) reached, dropping", MAX_PER_ASSOC_SINKS);
                    continue;
                }
                match build_sink(
                    &node,
                    client_socket.clone(),
                    client,
                    dev_buckets.clone(),
                    sent_targets.clone(),
                    fixed_reply_src,
                    last_activity_ms.clone(),
                    assoc_start,
                )
                .await
                {
                    Some((sink, new_ahs)) => {
                        // 弱网下同一关联可反复重建 sink → 旧下行任务已退出但 AbortHandle 仍
                        // 挂在列表里累积。追加前先剔除已完成的, 防长寿命 UDP 关联句柄泄漏。
                        // 关键: clone 进 downlinks, 保留原 new_ahs 存进 sinks 供死 sink 检测!
                        downlinks.retain(|h| !h.is_finished());
                        downlinks.extend(new_ahs.iter().cloned());
                        debug!("[SOCKS-UDP] building sink for outbound [{:?}]", sink_key);
                        sinks.insert(sink_key.clone(), (sink, new_ahs));
                    }
                    None => {
                        if node.is_group() {
                            debug!(
                                "[SOCKS-UDP] outbound group [{}] cannot build sink, dropping",
                                tag
                            );
                        } else {
                            warn!("[SOCKS-UDP] outbound [{}] cannot build sink, dropping", tag);
                        }
                        continue;
                    }
                }
            } else {
                drop(snap);
            }

            // 上行限速 (policing): 令牌不足丢本报文 (UDP 无背压)。按 payload 字节数计。
            if let Some(b) = &dev_buckets {
                if !b.up.try_consume(payload.len()) {
                    continue;
                }
            }

            match sinks.get(&sink_key) {
                Some((Sink::Block, _)) => {
                    debug!("[SOCKS-UDP] {} matched block rule, dropping", host_for_log);
                }
                Some((Sink::Direct { out_v4, out_v6 }, _)) => {
                    let dst = match &target {
                        UdpTarget::Ip(sa) => *sa,
                        UdpTarget::Domain(d, p) => match dns_cache.get(&(d.clone(), *p)) {
                            Some(sa) => sa,
                            None => match crate::proxy::resolver::resolve_first(d, *p).await {
                                Ok(sa) => {
                                    dns_cache.insert((d.clone(), *p), sa);
                                    sa
                                }
                                Err(_) => continue,
                            },
                        },
                    };
                    // P1-13: 记入下行白名单 + Fake-IP 改写表 (发送前记, 防极快回包先于
                    // 记录到达被白名单丢弃)。白名单值 = 编回包源地址用: 普通目标即发送
                    // 目标本身; Fake-IP 目标为原 Fake-IP。
                    {
                        let encoded = rewrite_src.unwrap_or(dst);
                        let mut st = sent_targets.lock().unwrap_or_else(|e| e.into_inner());
                        record_sent_target(
                            &mut st,
                            normalize_addr(dst),
                            Instant::now(),
                            normalize_addr(encoded),
                        );
                    }
                    // 双栈直连: v4 目标走 v4 socket, v6 目标走 v6 socket; 该族建 sink 时
                    // 没 bind 上则丢本报文。
                    let out = if dst.is_ipv6() {
                        out_v6.as_ref()
                    } else {
                        out_v4.as_ref()
                    };
                    match out {
                        Some(s) => {
                            // P1-13 写超时: send_to 通常只在内核缓冲满时阻塞; 超时丢本报文
                            // (UDP 尽力而为), 不挂死上行循环。
                            if crate::proxy::write_timeout(WRITE_TIMEOUT, s.send_to(payload, dst))
                                .await
                                .is_err()
                            {
                                debug!("[SOCKS-UDP] send_to {} timed out, dropping datagram", dst);
                            }
                        }
                        None => debug!(
                            "[SOCKS-UDP] no {} socket bound, dropping target {}",
                            if dst.is_ipv6() { "IPv6" } else { "IPv4" },
                            dst
                        ),
                    }
                }
                Some((Sink::Mirage { writer }, _)) => {
                    // Fake-IP 目标 (P1-13): 绝不在客户端本地做明文 DNS (防泄露与 proxy_local
                    // Fake-IP 自环)。直接编 ATYP=0x03 域名帧交服务端在干净网络远程解析;
                    // 本 sink 已按 (tag, Some(fake)) 隔离, 下行统一将回包源地址改回原 Fake-IP。
                    let body: Vec<u8> = match (&target, rewrite_src) {
                        (UdpTarget::Domain(d, p), Some(_fake)) => {
                            if d.len() > 255 {
                                debug!("[SOCKS-UDP] domain too long for ATYP=0x03 ({}B), dropping", d.len());
                                continue;
                            }
                            let mut b = Vec::with_capacity(4 + d.len() + payload.len());
                            b.push(0x03);
                            b.push(d.len() as u8);
                            b.extend_from_slice(d.as_bytes());
                            b.extend_from_slice(&p.to_be_bytes());
                            b.extend_from_slice(payload);
                            b
                        }
                        _ => rest[..off + payload.len()].to_vec(),
                    };
                    let Some(frame) = frame_mirage_udp(&body) else {
                        // 超大数据报: u16 长度前缀放不下。丢弃好过静默截断长度前缀、
                        // 让服务端解出错位帧 corrupt 整条隧道流。
                        debug!("[SOCKS-UDP] oversized datagram ({}B) exceeds u16 frame limit, dropping", body.len());
                        continue;
                    };
                    // P1-13 写超时 (锁等待 + 发送共享同一 dur 预算): 隧道卡死写不进去即判断连 ——
                    // 摘掉这个 sink, 下个包会重建。
                    let failed = crate::proxy::lock_write_timeout(
                        WRITE_TIMEOUT,
                        writer,
                        |g| Box::pin(async move { g.send_data(&frame).await }),
                    )
                    .await
                    .is_err();
                    if failed {
                        // 隧道断了 / 写超时: 摘掉这个 sink, 下个包会重建
                        sinks.remove(&sink_key);
                    }
                }
                None => {}
            }
        }
    };

    // SOCKS5 标准: 控制 TCP 关闭即结束 UDP 关联。P1-13: 循环读到 EOF/Err 为止 ——
    // 旧实现读 1 字节即退出, 客户端在控制连接上发任何数据 (如保活) 都会误杀关联。
    let tcp_watcher = async move {
        let mut b = [0u8; 512];
        loop {
            match local_tcp.read(&mut b).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };

    tokio::select! {
        _ = relay => {},
        _ = tcp_watcher => {},
    }

    // 各 sink 的下行是 spawn 出去的, 必须显式 abort —— drop JoinHandle 不会停任务,
    // 否则每个关联都会留下永久阻塞在 recv 的僵尸 (连带泄漏 socket / 隧道)。
    for ah in downlinks {
        ah.abort();
    }
    debug!("UDP Relay closed for port {}", port);
}

/// 一个出站对应的 UDP 出口。
enum Sink {
    /// 直连: 每族一个出向 socket (v4/v6, 建 sink 时尽力 bind), `send_to` 对应族的任意目标。
    Direct {
        out_v4: Option<Arc<UdpSocket>>,
        out_v6: Option<Arc<UdpSocket>>,
    },
    /// 经 Mirage 隧道: 一条隧道多路复用所有目标。
    Mirage {
        writer: Arc<
            tokio::sync::Mutex<
                crate::crypto::aead::CryptoWriter<crate::proxy::tunnel::TunnelWrite>,
            >,
        >,
    },
    /// 命中 block 规则: 逐包丢弃 (而不是拒绝整个关联)。
    Block,
}

/// 按出站类型建 sink, 并起对应的下行任务 (Block 无下行)。
async fn build_sink(
    node: &Arc<crate::proxy::outbound::OutboundNode>,
    client_socket: Arc<UdpSocket>,
    client: SocketAddr,
    // 下行限速桶 (policing); None = 该源 IP 不限速。
    dev_buckets: Option<Arc<crate::proxy::rate_limit::DeviceBuckets>>,
    // P1-13 下行回包白名单 + Fake-IP 改写表 / Mirage 固定 Fake-IP 源 / 双向共享活跃时间戳 / 关联起点。
    sent_targets: SentTargets,
    fixed_reply_src: Option<SocketAddr>,
    last_activity_ms: Arc<AtomicU64>,
    assoc_start: Instant,
) -> Option<(Sink, Vec<tokio::task::AbortHandle>)> {
    use crate::proxy::outbound::OutboundNode;
    match &**node {
        OutboundNode::Block { .. } => Some((Sink::Block, Vec::new())),
        OutboundNode::Direct { .. } => {
            // 双栈: 每族尽力 bind 一个出向 socket; 两族都 bind 不上才放弃本 sink
            // (v4-only/v6-only 容器里单族 bind 失败是常态)。
            let out_v4 = UdpSocket::bind("0.0.0.0:0").await.ok().map(Arc::new);
            let out_v6 = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
            if out_v4.is_none() && out_v6.is_none() {
                return None;
            }
            // 每个 bind 成功的 socket 起一个下行 reader 任务; 全部 handle 交调用方在
            // 关联结束时统一 abort。
            let mut handles = Vec::new();
            for out in out_v4.iter().chain(out_v6.iter()) {
                let dn_out = out.clone();
                let dn_buckets = dev_buckets.clone();
                let dn_client_socket = client_socket.clone();
                let dn_sent = sent_targets.clone();
                let dn_activity = last_activity_ms.clone();
                let h = tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    loop {
                        let (n, src) = match dn_out.recv_from(&mut buf).await {
                            Ok(v) => v,
                            Err(_) => break,
                        };
                        // P1-13 回包白名单: 只转发确实发送过的目标的回包 —— 非邀请的第三方
                        // UDP 包丢弃。白名单值即编回包源地址用 (Fake-IP 目标 → 改回原
                        // Fake-IP, 让连着 Fake-IP 的客户端 socket 能收下回包)。
                        let Some(encoded_src) = lookup_sent_target(&dn_sent, normalize_addr(src))
                        else {
                            continue;
                        };
                        // 下行限速 (policing): 令牌不足丢本报文。按 payload 字节计。
                        if let Some(b) = &dn_buckets {
                            if !b.down.try_consume(n) {
                                continue;
                            }
                        }
                        // 共享活跃时间戳 (下行方向): 防单向流被上行空闲超时误杀。
                        dn_activity
                            .store(assoc_start.elapsed().as_millis() as u64, Ordering::Relaxed);
                        let mut resp = vec![0u8, 0, 0]; // RSV + FRAG
                        resp.extend_from_slice(&encode_socks_udp_addr(encoded_src));
                        resp.extend_from_slice(&buf[..n]);
                        // P1-13 写超时: 客户端 socket 卡住 (内核缓冲满) 时丢本报文继续,
                        // 不阻塞下行循环。
                        let _ = crate::proxy::write_timeout(
                            WRITE_TIMEOUT,
                            dn_client_socket.send_to(&resp, client),
                        )
                        .await;
                    }
                });
                handles.push(h.abort_handle());
            }
            Some((Sink::Direct { out_v4, out_v6 }, handles))
        }
        OutboundNode::Mirage { pool, .. } => {
            if pool.udp_unsupported() {
                return None;
            }
            let mut tunnel = match pool.get().await {
                Ok(t) => t,
                Err(e) => {
                    debug!("UDP relay failed to get tunnel from warm pool: {:#}", e);
                    return None;
                }
            };
            // UDP 模式哨兵
            tunnel.writer.send_data(&[0x00]).await.ok()?;
            let mut reader = tunnel.reader;
            let writer = Arc::new(tokio::sync::Mutex::new(tunnel.writer));
            let dn_buckets = dev_buckets.clone();
            let dn_sent = sent_targets.clone();
            let dn_activity = last_activity_ms.clone();
            let h = tokio::spawn(async move {
                let mut buffer = Vec::new();
                loop {
                    // P1-13 下行空闲超时 + 断连: 隧道静默过久或出错即判死 —— 退出任务;
                    // 上行在下个包发现已完成 handle 后摘掉残留 sink。
                    let chunk =
                        match crate::proxy::idle_read_timeout(DOWNLINK_IDLE_TIMEOUT, reader.recv_data())
                            .await
                        {
                            IdleOutcome::Value(Ok(c)) => c,
                            IdleOutcome::Value(Err(_)) | IdleOutcome::Idle => break,
                        };
                    buffer.extend_from_slice(&chunk);
                    // 共享活跃时间戳 (下行方向): 防单向流被上行空闲超时误杀。
                    dn_activity.store(assoc_start.elapsed().as_millis() as u64, Ordering::Relaxed);
                    // P2: 游标记录已消费字节, 循环外单次 drain —— 旧实现每帧
                    // drain(0..2+flen) 在大 buffer 上是 O(N²) 挪移。
                    let mut cursor = 0usize;
                    while buffer.len() - cursor >= 2 {
                        let flen =
                            u16::from_be_bytes([buffer[cursor], buffer[cursor + 1]]) as usize;
                        if buffer.len() - cursor < 2 + flen {
                            break;
                        }
                        let frame_end = cursor + 2 + flen;
                        // 下行限速 (policing): 令牌不足丢本报文 (仍消费掉 buffer 里这帧, 别卡住)。
                        // 按帧体字节计 (含 SOCKS 地址头, 近似设备下行字节)。
                        let pass = dn_buckets.as_ref().is_none_or(|b| b.down.try_consume(flen));
                        if pass {
                            // P1-13 Fake-IP 回包改写: 若本隧道是专用于某 Fake-IP 的 Mirage sink,
                            // 统一将回包源地址改写为原 Fake-IP (适配服务端远程解析任意多 IP/CDN);
                            // 否则按已发送目标表改写或原样透传。
                            let raw_frame = &buffer[cursor + 2..frame_end];
                            let body = if let Some(fake_src) = fixed_reply_src {
                                if let Some((_, hdr_off)) = parse_socks_udp_addr(raw_frame) {
                                    let mut out = Vec::with_capacity(19 + raw_frame.len() - hdr_off);
                                    out.extend_from_slice(&encode_socks_udp_addr(fake_src));
                                    out.extend_from_slice(&raw_frame[hdr_off..]);
                                    out
                                } else {
                                    raw_frame.to_vec()
                                }
                            } else {
                                rewrite_mirage_reply_source(&dn_sent, raw_frame)
                            };
                            let mut resp = vec![0u8, 0, 0]; // RSV + FRAG
                            resp.extend_from_slice(&body);
                            // P1-13 写超时: 客户端 socket 卡住时丢本报文继续。
                            let _ = crate::proxy::write_timeout(
                                WRITE_TIMEOUT,
                                client_socket.send_to(&resp, client),
                            )
                            .await;
                        }
                        cursor = frame_end;
                    }
                    buffer.drain(0..cursor);
                }
            });
            Some((Sink::Mirage { writer }, vec![h.abort_handle()]))
        }
        other => {
            if other.is_group() {
                debug!("[SOCKS-UDP] outbound group `{}` has no available member (all dead), cannot build sink", other.tag());
            } else {
                warn!("[SOCKS-UDP] unsupported outbound type {:?}", other.tag());
            }
            None
        }
    }
}

/// Mirage 下行帧体 [ATYP][ADDR][PORT][PAYLOAD]: 源地址命中已发送目标白名单时, 把回包
/// 源地址改成登记的地址 (Fake-IP 目标 → 原 Fake-IP, 让连着 Fake-IP 的客户端 socket 能
/// 收下回包)。未命中原样透传 —— 隧道帧来自我方服务器的加密隧道, 来源可信。
fn rewrite_mirage_reply_source(sent: &SentTargets, body: &[u8]) -> Vec<u8> {
    let Some((UdpTarget::Ip(src), off)) = parse_socks_udp_addr(body) else {
        return body.to_vec();
    };
    let Some(encoded) = lookup_sent_target(sent, normalize_addr(src)) else {
        return body.to_vec();
    };
    if encoded == src {
        return body.to_vec();
    }
    let mut out = Vec::with_capacity(19 + body.len() - off);
    out.extend_from_slice(&encode_socks_udp_addr(encoded));
    out.extend_from_slice(&body[off..]);
    out
}

/// 封 Mirage UDP 隧道帧体: [2B 大端 len][body]。body 超过 u16::MAX 时长度前缀会
/// 静默截断、服务端解出错位帧 corrupt 整条隧道流 —— 此时返回 None, 调用方丢弃该
/// 数据报。
fn frame_mirage_udp(body: &[u8]) -> Option<Vec<u8>> {
    if body.len() > u16::MAX as usize {
        return None;
    }
    let mut f = Vec::with_capacity(2 + body.len());
    f.extend_from_slice(&(body.len() as u16).to_be_bytes());
    f.extend_from_slice(body);
    Some(f)
}

/// DNS 缓存 TTL / 容量: TTL 防陈旧答案长期生效 (DNS 答案会变), CAP 防域名爆炸
/// 无界增长。
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_CACHE_CAP: usize = 1024;

/// 有界 TTL DNS 缓存: `(域名, 端口) → SocketAddr`。
/// - 查找忽略过期条目 (并顺手移除);
/// - 插入时已满先清过期条目, 仍满则整体清空 —— 宁可重解析, 不可无界增长。
struct DnsTtlCache {
    map: HashMap<(String, u16), (SocketAddr, Instant)>,
    ttl: Duration,
}

impl DnsTtlCache {
    fn new(ttl: Duration) -> Self {
        Self {
            map: HashMap::new(),
            ttl,
        }
    }

    fn get(&mut self, key: &(String, u16)) -> Option<SocketAddr> {
        let (sa, at) = *self.map.get(key)?;
        if at.elapsed() >= self.ttl {
            self.map.remove(key);
            return None;
        }
        Some(sa)
    }

    fn insert(&mut self, key: (String, u16), sa: SocketAddr) {
        if self.map.len() >= DNS_CACHE_CAP {
            self.map.retain(|_, (_, at)| at.elapsed() < self.ttl);
            if self.map.len() >= DNS_CACHE_CAP {
                self.map.clear();
            }
        }
        self.map.insert(key, (sa, Instant::now()));
    }
}

/// SOCKS5 UDP 请求头里的目标地址.
enum UdpTarget {
    Ip(SocketAddr),
    Domain(String, u16),
}

/// 解析从 ATYP 开始的 SOCKS5 地址. 返回 (目标, payload 相对偏移).
fn parse_socks_udp_addr(b: &[u8]) -> Option<(UdpTarget, usize)> {
    match b.first()? {
        0x01 => {
            if b.len() < 1 + 4 + 2 {
                return None;
            }
            let ip = std::net::Ipv4Addr::new(b[1], b[2], b[3], b[4]);
            let port = u16::from_be_bytes([b[5], b[6]]);
            Some((UdpTarget::Ip(SocketAddr::from((ip, port))), 7))
        }
        0x04 => {
            if b.len() < 1 + 16 + 2 {
                return None;
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&b[1..17]);
            let ip = std::net::Ipv6Addr::from(o);
            let port = u16::from_be_bytes([b[17], b[18]]);
            Some((UdpTarget::Ip(SocketAddr::from((ip, port))), 19))
        }
        0x03 => {
            let len = *b.get(1)? as usize;
            if b.len() < 2 + len + 2 {
                return None;
            }
            let host = std::str::from_utf8(&b[2..2 + len]).ok()?.to_string();
            let port = u16::from_be_bytes([b[2 + len], b[3 + len]]);
            Some((UdpTarget::Domain(host, port), 2 + len + 2))
        }
        _ => None,
    }
}

/// 把回程源地址编码成 SOCKS5 UDP 头的 [ATYP][ADDR][PORT] 部分.
fn encode_socks_udp_addr(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match addr {
        SocketAddr::V4(a) => {
            out.push(0x01);
            out.extend_from_slice(&a.ip().octets());
        }
        SocketAddr::V6(a) => {
            out.push(0x04);
            out.extend_from_slice(&a.ip().octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::fake_ip::FakeIpMapper;
    use std::net::SocketAddr;
    use std::time::Duration;
    use tokio::net::TcpListener;

    #[test]
    fn parse_v4_addr() {
        // ATYP=1, 1.2.3.4:443, payload "hi"
        let b = [0x01, 1, 2, 3, 4, 0x01, 0xBB, b'h', b'i'];
        let (t, off) = parse_socks_udp_addr(&b).unwrap();
        assert_eq!(off, 7);
        assert!(matches!(t, UdpTarget::Ip(sa) if sa == "1.2.3.4:443".parse().unwrap()));
        assert_eq!(&b[off..], b"hi");
    }

    #[test]
    fn parse_domain_addr() {
        // ATYP=3, len=3 "abc", :80, payload "x"
        let b = [0x03, 3, b'a', b'b', b'c', 0x00, 0x50, b'x'];
        let (t, off) = parse_socks_udp_addr(&b).unwrap();
        assert_eq!(off, 7);
        match t {
            UdpTarget::Domain(h, p) => {
                assert_eq!(h, "abc");
                assert_eq!(p, 80);
            }
            _ => panic!("expected domain"),
        }
    }

    #[test]
    fn parse_truncated_returns_none() {
        assert!(parse_socks_udp_addr(&[]).is_none());
        assert!(parse_socks_udp_addr(&[0x01, 1, 2]).is_none()); // v4 too short
        assert!(parse_socks_udp_addr(&[0x03, 5, b'a']).is_none()); // domain len exceeds
        assert!(parse_socks_udp_addr(&[0x02, 0, 0]).is_none()); // bad ATYP
    }

    #[test]
    fn encode_v4_roundtrip() {
        let sa: SocketAddr = "9.8.7.6:1234".parse().unwrap();
        let enc = encode_socks_udp_addr(sa);
        assert_eq!(enc, vec![0x01, 9, 8, 7, 6, 0x04, 0xD2]);
    }

    #[test]
    fn frame_mirage_udp_u16_boundary() {
        // 恰好 u16::MAX: 合法边界
        let body = vec![0xAB; u16::MAX as usize];
        let f = frame_mirage_udp(&body).expect("u16::MAX 字节应可封帧");
        assert_eq!(&f[..2], &[0xFF, 0xFF], "长度前缀 = 0xFFFF");
        assert_eq!(f.len(), 2 + u16::MAX as usize);
        // u16::MAX + 1: 长度前缀放不下 → None (调用方丢弃, 不静默截断)
        let body = vec![0u8; u16::MAX as usize + 1];
        assert!(frame_mirage_udp(&body).is_none(), "超大数据报应返回 None");
    }

    #[test]
    fn dns_ttl_cache_evicts_expired() {
        let mut c = DnsTtlCache::new(Duration::from_millis(20));
        let key = ("example.com".to_string(), 53);
        c.insert(key.clone(), "192.0.2.53:53".parse().unwrap());
        assert!(c.get(&key).is_some(), "未过期待遇命中");
        std::thread::sleep(Duration::from_millis(60));
        assert!(c.get(&key).is_none(), "过期条目不应再返回");
    }

    #[test]
    fn dns_ttl_cache_stays_bounded() {
        // 长 TTL (测试期内无过期) + 超容量插入: prune-then-clear 兜底, 容量恒 ≤ DNS_CACHE_CAP。
        let mut c = DnsTtlCache::new(Duration::from_secs(60));
        for i in 0..(DNS_CACHE_CAP + 512) {
            c.insert(
                (format!("host{i}.example"), 443),
                "192.0.2.1:443".parse().unwrap(),
            );
            assert!(c.map.len() <= DNS_CACHE_CAP, "缓存不得超容量上限");
        }
    }

    /// 造一个只有 direct/block 出站的最小 CoreState。
    /// `blocked_ports` 里的**目标端口**会被路由到 block 出站。
    ///
    /// 用端口而非 IP 段区分, 是为了让被 block 的目标也能是一个**真在监听**的 echo ——
    /// 否则"收不到回程"在没有路由的情况下也成立, 判据恒真 (本测试初版就是这么错的)。
    fn test_state(
        blocked_ports: Vec<u16>,
    ) -> Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>> {
        let rules: Vec<crate::router::Rule> = blocked_ports
            .iter()
            .enumerate()
            .map(|(i, p)| crate::router::Rule {
                id: i,
                mode: "or".into(),
                outbound: "block".into(),
                domain_suffix: vec![],
                domain_keyword: vec![],
                domain_regex: vec![],
                geosite: vec![],
                ip_cidr: vec![],
                source_ip_cidr: vec![],
                source_mac: vec![],
                geoip: vec![],
                port: vec![*p],
                protocol: vec![],
                inbound: vec![],
                process_name: vec![],
                user: vec![],
            })
            .collect();
        test_state_with_rules(rules)
    }

    /// 用自定义规则建 CoreState (direct/block 出站骨架与 test_state 相同)。
    fn test_state_with_rules(
        rules: Vec<crate::router::Rule>,
    ) -> Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>> {
        let router = crate::router::RouterEngine::new(
            rules,
            "direct".into(),
            ".",
            &std::collections::HashMap::new(),
        )
        .expect("引擎应能构建");
        let cfg: crate::config::Config = serde_json::from_str(
            r#"{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"}],"routing":{"default_outbound":"direct","rules":[]}}"#,
        )
        .unwrap();
        Arc::new(arc_swap::ArcSwap::from_pointee(
            crate::config_watcher::CoreState {
                router: Arc::new(router),
                outbounds: Arc::new(crate::proxy::outbound::OutboundManager::new(&cfg).unwrap()),
                advanced_dns: None,
                auto_classify: None,
                rate_limiter: Arc::new(
                    crate::proxy::rate_limit::RateLimiter::from_device_profiles(&[]),
                ),
            },
        ))
    }

    /// **逐数据报路由**的回归测试 —— 这是本次修复的核心契约。
    ///
    /// 旧实现在 ASSOCIATE 时就用 `default_outbound` 定死出站, 于是所有 UDP 完全绕过路由:
    /// 写了 `block` 的目标照发不误。这里在**同一个 ASSOCIATE 里**往两个目标各发一包,
    /// 一个命中 block 规则、一个不命中, 断言前者收不到回程、后者能。
    #[tokio::test]
    async fn per_datagram_routing_applies_block_rule() {
        async fn spawn_echo() -> SocketAddr {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let a = s.local_addr().unwrap();
            tokio::spawn(async move {
                let mut b = vec![0u8; 1500];
                while let Ok((n, from)) = s.recv_from(&mut b).await {
                    let _ = s.send_to(&b[..n], from).await;
                }
            });
            a
        }
        fn pkt(dst: SocketAddr, body: &[u8]) -> Vec<u8> {
            let mut p = vec![0u8, 0, 0, 0x01];
            if let SocketAddr::V4(v4) = dst {
                p.extend_from_slice(&v4.ip().octets());
                p.extend_from_slice(&v4.port().to_be_bytes());
            }
            p.extend_from_slice(body);
            p
        }

        // ⚠️ 两个 echo **都真在监听** —— 被 block 的那个如果没人监听, "收不到回程"
        // 在完全没有路由的情况下也成立, 判据就恒真了 (初版正是这么错的, 变异测试拆穿)。
        let echo_ok = spawn_echo().await;
        let echo_blocked = spawn_echo().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let mut client_tcp = TcpStream::connect(laddr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        tokio::spawn(handle_udp_associate_routed(
            server_tcp,
            test_state(vec![echo_blocked.port()]),
            None,
            None,
        ));

        let mut reply = [0u8; 10];
        client_tcp.read_exact(&mut reply).await.unwrap();
        let relay: SocketAddr = ([127, 0, 0, 1], u16::from_be_bytes([reply[8], reply[9]])).into();

        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut rbuf = vec![0u8; 1500];

        // ① 未命中 block → 应有回程 (证明链路本身是通的)
        cli.send_to(&pkt(echo_ok, b"ok"), relay).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf)).await;
        assert!(got.is_ok(), "未命中 block 的目标应能收到回程");

        // ② 命中 block → 不该有回程。注意这个 echo **是在监听的**, 所以唯一能解释
        //    "收不到"的原因就是路由把它拦了。
        cli.send_to(&pkt(echo_blocked, b"nope"), relay)
            .await
            .unwrap();
        let after =
            tokio::time::timeout(Duration::from_millis(700), cli.recv_from(&mut rbuf)).await;
        assert!(
            after.is_err(),
            "命中 block 规则的目标仍收到了回程 —— UDP 绕过了路由规则"
        );
    }

    // 端到端: 本地 echo UDP server + 走 Direct relay 打一发, 验证回程封装正确
    #[tokio::test]
    async fn direct_udp_echo_roundtrip() {
        // echo server
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            loop {
                match echo.recv_from(&mut b).await {
                    Ok((n, from)) => {
                        let _ = echo.send_to(&b[..n], from).await;
                    }
                    Err(_) => break,
                }
            }
        });

        // 控制 TCP (loopback)
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let mut client_tcp = TcpStream::connect(laddr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();

        let state = test_state(vec![]);
        tokio::spawn(handle_udp_associate_routed(server_tcp, state, None, None));

        // 读 SOCKS5 reply 拿 relay UDP 端口
        let mut reply = [0u8; 10];
        client_tcp.read_exact(&mut reply).await.unwrap();
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
        let relay_addr: SocketAddr = ([127, 0, 0, 1], relay_port).into();

        // 构造 SOCKS5-UDP 包发到 relay: RSV+FRAG+ATYP(v4)+IP+PORT+"hello"
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0u8, 0, 0, 0x01];
        if let SocketAddr::V4(v4) = echo_addr {
            pkt.extend_from_slice(&v4.ip().octets());
            pkt.extend_from_slice(&v4.port().to_be_bytes());
        }
        pkt.extend_from_slice(b"hello");
        cli.send_to(&pkt, relay_addr).await.unwrap();

        // 收回程
        let mut rbuf = vec![0u8; 1500];
        let n = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
            .await
            .expect("timed out waiting for echo")
            .unwrap()
            .0;
        // 回程 = RSV(2)+FRAG(1)+ATYP(1)+IP(4)+PORT(2)+"hello"
        assert_eq!(rbuf[0], 0);
        assert_eq!(rbuf[3], 0x01); // v4 ATYP
        assert_eq!(&rbuf[n - 5..n], b"hello");
    }

    /// P0-10: client_socket 必须绑到控制 TCP 的本地地址, 而不是 0.0.0.0。
    /// 用 127.0.0.5 (Linux/macOS 整个 127/8 都是 loopback) 区分"绑 TCP 本地地址"与
    /// "绑 0.0.0.0 / 127.0.0.1"。
    #[tokio::test]
    async fn client_socket_binds_to_tcp_local_ip() {
        let listener = TcpListener::bind("127.0.0.5:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        // 控制连接源地址显式绑 127.0.0.5 (内核缺省源地址选择会选 127.0.0.1),
        // 这样下面从 127.0.0.5 发出的 UDP 客户端才能通过 P0-10 的来源 IP 校验。
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.5:0".parse::<SocketAddr>().unwrap())
            .unwrap();
        let mut client_tcp = sock.connect(laddr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        tokio::spawn(handle_udp_associate_routed(
            server_tcp,
            test_state(vec![]),
            None,
            None,
        ));

        // SOCKS5 应答: [VER][RSV][RSV][ATYP][BND.ADDR][BND.PORT]
        let mut reply = [0u8; 10];
        client_tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[3], 0x01, "BND.ADDR 应按 IPv4 编码 (ATYP=0x01)");
        assert_eq!(&reply[4..8], &[127, 0, 0, 5], "BND.ADDR 应为 TCP 本地地址");
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);

        // echo server (在 127.0.0.5 上, 与控制连接同段)
        let echo = UdpSocket::bind("127.0.0.5:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            loop {
                match echo.recv_from(&mut b).await {
                    Ok((n, from)) => {
                        let _ = echo.send_to(&b[..n], from).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let cli = UdpSocket::bind("127.0.0.5:0").await.unwrap();
        let mut pkt = vec![0u8, 0, 0, 0x01];
        if let SocketAddr::V4(v4) = echo_addr {
            pkt.extend_from_slice(&v4.ip().octets());
        }
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"bind-me");
        let mut rbuf = vec![0u8; 1500];

        // ① 从与 TCP 对端同 IP (127.0.0.5) 发往绑定地址 → 应有回程。
        cli.send_to(&pkt, ("127.0.0.5", relay_port)).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
            .await
            .expect("绑到 TCP 本地地址后应能收到回程")
            .unwrap();
        assert_eq!(&rbuf[got.0 - 7..got.0], b"bind-me");

        // ② 同一源再发往 127.0.0.1:relay_port: 若 client_socket 绑的是 0.0.0.0 (旧实现)
        //    会收到这个包并回 echo; 绑 127.0.0.5 时 127.0.0.1 上没有 socket,
        //    包根本到不了 relay。
        cli.send_to(&pkt, ("127.0.0.1", relay_port)).await.unwrap();
        let after =
            tokio::time::timeout(Duration::from_millis(700), cli.recv_from(&mut rbuf)).await;
        assert!(
            after.is_err(),
            "发往 127.0.0.1 的包不应到达绑在 127.0.0.5 的 UDP socket (而非 0.0.0.0)"
        );
    }

    /// P0-10: 锁定 client_addr 之前必须校验 UDP 来源 IP 与 TCP 对端 IP 一致 ——
    /// 否则同网段攻击者抢发一个包就能劫持整个关联。
    #[tokio::test]
    async fn mismatched_peer_ip_rejected_before_client_lock() {
        // 控制 TCP 在 127.0.0.5 上 (源地址显式绑定, 内核缺省会选 127.0.0.1) →
        // 关联的信任对端 IP 是 127.0.0.5。
        let listener = TcpListener::bind("127.0.0.5:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind("127.0.0.5:0".parse::<SocketAddr>().unwrap())
            .unwrap();
        let mut client_tcp = sock.connect(laddr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        tokio::spawn(handle_udp_associate_routed(
            server_tcp,
            test_state(vec![]),
            None,
            None,
        ));

        let mut reply = [0u8; 10];
        client_tcp.read_exact(&mut reply).await.unwrap();
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);

        let echo = UdpSocket::bind("127.0.0.5:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            loop {
                match echo.recv_from(&mut b).await {
                    Ok((n, from)) => {
                        let _ = echo.send_to(&b[..n], from).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let mut pkt = vec![0u8, 0, 0, 0x01];
        if let SocketAddr::V4(v4) = echo_addr {
            pkt.extend_from_slice(&v4.ip().octets());
        }
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"peer-check");

        // ① 同机"攻击者"从 127.0.0.1 (≠ TCP 对端 127.0.0.5) 抢发, 目的地正是绑定的
        //    127.0.0.5:relay_port (绕过绑定隔离, 只测来源 IP 校验): 应被丢弃,
        //    且不得锁定 client_addr。
        let evil = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        evil.send_to(&pkt, ("127.0.0.5", relay_port)).await.unwrap();

        // ② 合法客户端从 127.0.0.5 发: 若 ① 把 client_addr 锁成了攻击者, 这个包会被
        //    `from != client` 丢掉收不到回包 → 能收到 echo 即证明锁未被劫持。
        let good = UdpSocket::bind("127.0.0.5:0").await.unwrap();
        good.send_to(&pkt, ("127.0.0.5", relay_port)).await.unwrap();
        let mut rbuf = vec![0u8; 1500];
        let got = tokio::time::timeout(Duration::from_secs(2), good.recv_from(&mut rbuf))
            .await
            .expect("攻击者抢发后合法客户端仍应收到回程 (client_addr 未被劫持)")
            .unwrap();
        assert_eq!(&rbuf[got.0 - 10..got.0], b"peer-check");

        // ③ 攻击者再发: 仍被来源 IP 校验丢弃, 收不到任何回包。
        evil.send_to(&pkt, ("127.0.0.5", relay_port)).await.unwrap();
        let after =
            tokio::time::timeout(Duration::from_millis(700), evil.recv_from(&mut rbuf)).await;
        assert!(
            after.is_err(),
            "攻击者的包应被丢弃 (来源 IP 与 TCP 对端不符)"
        );
    }

    /// P1-13: Direct 下行只转发确实发送过的目标的回包 (SentTargets 白名单),
    /// 非邀请的第三方 UDP 包被丢弃。
    #[tokio::test]
    async fn sent_targets_whitelist_drops_unsolicited_replies() {
        // echo server: 把它看到的源地址 (= relay Direct 出口 socket) 报给测试,
        // 好让"攻击者"能朝那个 socket 发伪造回包。
        let (tx, rx) = tokio::sync::oneshot::channel::<SocketAddr>();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            let (n, from) = echo.recv_from(&mut b).await.unwrap();
            let _ = tx.send(from);
            let _ = echo.send_to(&b[..n], from).await;
            loop {
                match echo.recv_from(&mut b).await {
                    Ok((n, from)) => {
                        let _ = echo.send_to(&b[..n], from).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let mut client_tcp = TcpStream::connect(laddr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        tokio::spawn(handle_udp_associate_routed(
            server_tcp,
            test_state(vec![]),
            None,
            None,
        ));

        let mut reply = [0u8; 10];
        client_tcp.read_exact(&mut reply).await.unwrap();
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
        let relay_addr: SocketAddr = ([127, 0, 0, 1], relay_port).into();

        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0u8, 0, 0, 0x01];
        if let SocketAddr::V4(v4) = echo_addr {
            pkt.extend_from_slice(&v4.ip().octets());
        }
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"whitelist");
        cli.send_to(&pkt, relay_addr).await.unwrap();

        // ① 合法回包: 来自白名单目标 (echo) → 应被转发, 且回包源地址 = 目标本身。
        let mut rbuf = vec![0u8; 1500];
        let got = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
            .await
            .expect("白名单目标的回包应被转发")
            .unwrap();
        assert_eq!(&rbuf[got.0 - 9..got.0], b"whitelist");
        assert_eq!(rbuf[3], 0x01);
        assert_eq!(u16::from_be_bytes([rbuf[8], rbuf[9]]), echo_addr.port());

        // ② 攻击者从 echo 的报告拿到 Direct 出口 socket 地址, 用非白名单来源
        //    (同 IP、不同源端口) 伪造"第三方回包" → 应被白名单丢弃。
        let out_sock = rx.await.unwrap();
        let attacker = loop {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let p = s.local_addr().unwrap().port();
            if p != out_sock.port() && p != echo_addr.port() {
                break s;
            }
        };
        attacker.send_to(b"spoofed-reply", out_sock).await.unwrap();
        let after =
            tokio::time::timeout(Duration::from_millis(700), cli.recv_from(&mut rbuf)).await;
        assert!(
            after.is_err(),
            "非邀请的第三方回包应被 SentTargets 白名单丢弃"
        );
    }

    /// P1-13: tcp_watcher 必须循环读到 EOF/Err 才结束关联 —— 旧实现读 1 字节即退出,
    /// 客户端在控制连接上发任何数据 (如保活) 都会误杀关联。
    #[tokio::test]
    async fn tcp_watcher_survives_until_eof() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            loop {
                match echo.recv_from(&mut b).await {
                    Ok((n, from)) => {
                        let _ = echo.send_to(&b[..n], from).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let mut client_tcp = TcpStream::connect(laddr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        tokio::spawn(handle_udp_associate_routed(
            server_tcp,
            test_state(vec![]),
            None,
            None,
        ));

        let mut reply = [0u8; 10];
        client_tcp.read_exact(&mut reply).await.unwrap();
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
        let relay_addr: SocketAddr = ([127, 0, 0, 1], relay_port).into();

        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0u8, 0, 0, 0x01];
        if let SocketAddr::V4(v4) = echo_addr {
            pkt.extend_from_slice(&v4.ip().octets());
        }
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"alive");

        // ① 控制 TCP 上发任意数据: 关联必须仍在 (旧实现在这里就死了)。
        client_tcp.write_all(b"keepalive").await.unwrap();

        let mut rbuf = vec![0u8; 1500];
        cli.send_to(&pkt, relay_addr).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf)).await;
        assert!(
            got.is_ok(),
            "控制 TCP 上发过数据后关联应仍存活 (tcp_watcher 不应读 1 字节即退出)"
        );
        let n = got.unwrap().unwrap().0;
        assert_eq!(&rbuf[n - 5..n], b"alive");

        // ② 关闭控制 TCP → EOF → 关联必须结束, 后续 UDP 不再有回包。
        drop(client_tcp);
        tokio::time::sleep(Duration::from_millis(100)).await;
        cli.send_to(&pkt, relay_addr).await.unwrap();
        let after =
            tokio::time::timeout(Duration::from_millis(700), cli.recv_from(&mut rbuf)).await;
        assert!(after.is_err(), "控制 TCP 关闭 (EOF) 后关联应结束");
    }

    /// P1-13: Fake-IP 目标必须反查域名后按域名路由, 且回包源地址改写回原 Fake-IP。
    /// 规则用 ip_cidr 命中 Fake-IP 段 → block: 旧实现按 Fake-IP 路由会命中被丢;
    /// 新实现反查出域名 (localhost) 按域名路由 → 不命中 IP 规则 → 走 direct 能收到回包。
    #[tokio::test]
    async fn fake_ip_target_routed_by_domain_and_reply_rewritten() {
        let mapper = Arc::new(FakeIpMapper::new("198.18.0.0/16").unwrap());
        let fake = mapper.lookup_or_assign("localhost");
        assert!(mapper.is_fake_ip(&fake));

        let state = test_state_with_rules(vec![crate::router::Rule {
            id: 0,
            mode: "or".into(),
            outbound: "block".into(),
            domain_suffix: vec![],
            domain_keyword: vec![],
            domain_regex: vec![],
            geosite: vec![],
            ip_cidr: vec!["198.18.0.0/16".parse().unwrap()],
            source_ip_cidr: vec![],
            source_mac: vec![],
            geoip: vec![],
            port: vec![],
            protocol: vec![],
            inbound: vec![],
            process_name: vec![],
            user: vec![],
        }]);

        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            loop {
                match echo.recv_from(&mut b).await {
                    Ok((n, from)) => {
                        let _ = echo.send_to(&b[..n], from).await;
                    }
                    Err(_) => break,
                }
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let laddr = listener.local_addr().unwrap();
        let mut client_tcp = TcpStream::connect(laddr).await.unwrap();
        let (server_tcp, _) = listener.accept().await.unwrap();
        tokio::spawn(handle_udp_associate_routed(
            server_tcp,
            state,
            None,
            Some(mapper),
        ));

        let mut reply = [0u8; 10];
        client_tcp.read_exact(&mut reply).await.unwrap();
        let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
        let relay_addr: SocketAddr = ([127, 0, 0, 1], relay_port).into();

        // 客户端直连 Fake-IP 发 SOCKS5-UDP 包 (ATYP=0x01) —— 模仿浏览器拿着 DNS 给的
        // Fake-IP 直接连接。
        let cli = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut pkt = vec![0u8, 0, 0, 0x01];
        pkt.extend_from_slice(&fake.octets());
        pkt.extend_from_slice(&echo_addr.port().to_be_bytes());
        pkt.extend_from_slice(b"fakeip");
        cli.send_to(&pkt, relay_addr).await.unwrap();

        let mut rbuf = vec![0u8; 1500];
        let got = tokio::time::timeout(Duration::from_secs(2), cli.recv_from(&mut rbuf))
            .await
            .expect("Fake-IP 应被反查成域名按域名路由并收到回包 (旧实现会命中 IP 规则被丢)")
            .unwrap();
        let n = got.0;
        // 回包源地址被改写回原 Fake-IP (连着 Fake-IP 的客户端 socket 才能收下)。
        assert_eq!(rbuf[3], 0x01);
        assert_eq!(&rbuf[4..8], &fake.octets(), "回包源地址应改写回原 Fake-IP");
        assert_eq!(u16::from_be_bytes([rbuf[8], rbuf[9]]), echo_addr.port());
        assert_eq!(&rbuf[n - 6..n], b"fakeip");
    }
}
