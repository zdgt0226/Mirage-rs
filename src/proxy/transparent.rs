use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info, debug, warn};

use crate::config_watcher::CoreState;
use crate::dns::fake_ip::FakeIpMapper;
use crate::ebpf::TransparentEngine;
use arc_swap::ArcSwap;

// 引入嗅探器
use crate::proxy::sniff::{server_first_port, sniff_with_timeout, TRANSPARENT_SNIFF_TIMEOUT};

/// 构造带 IP_TRANSPARENT 的 TCP listener (v4)。与 transparent_udp.rs 的
/// build_main_socket 同范式 (nix socket + setsockopt + from_std)。
/// 构建透明 listener, 保证成功: 先试 IP_TRANSPARENT 路径 (raw-IP 分流需要), 任何
/// 一步失败就回落普通 TcpListener::bind (fake-IP 靠 local 路由已是本地、完全够用,
/// 只损 raw-IP 直连分流)。绝不因 setsockopt/listen EINVAL 而让整个透明代理起不来。
fn build_transparent_listener(listen_addr: &str) -> anyhow::Result<TcpListener> {
    match build_transparent_listener_inner(listen_addr) {
        Ok(l) => Ok(l),
        Err(e) => {
            warn!("IP_TRANSPARENT listener build failed ({}); falling back to standard listener - fake-IP forwarding functional, raw-IP direct routing limited", e);
            let std_l = std::net::TcpListener::bind(listen_addr)?;
            std_l.set_nonblocking(true)?;
            Ok(TcpListener::from_std(std_l)?)
        }
    }
}

#[cfg(target_os = "linux")]
fn build_transparent_listener_inner(listen_addr: &str) -> anyhow::Result<TcpListener> {
    use anyhow::Context;
    use nix::sys::socket::{
        bind, listen, setsockopt, socket, sockopt, AddressFamily, Backlog, SockFlag, SockType,
        SockaddrIn,
    };
    use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};

    let addr: std::net::SocketAddrV4 = listen_addr
        .parse()
        .map_err(|e| anyhow::anyhow!("transparent TCP listen address is not IPv4 ({}): {}", listen_addr, e))?;
    let fd = socket(AddressFamily::Inet, SockType::Stream, SockFlag::SOCK_NONBLOCK, None)
        .context("socket(AF_INET, SOCK_STREAM)")?;
    setsockopt(&fd, sockopt::ReuseAddr, &true).context("setsockopt SO_REUSEADDR")?;
    // IP_TRANSPARENT 非致命: 仅 tc_divert 的 raw-IP 路径需要 (以非本地目的完成握手);
    // fake-IP 路径靠 `ip route add local` 已是本地地址, 普通 listener 即可 accept。
    // 某些内核/受限环境 setsockopt 会 EINVAL —— 失败则降级为普通 listener, fake-IP
    // 转发照常, 只有 raw-IP 直连分流受限。绝不能因它 drop 掉整个 listener。
    if let Err(e) = setsockopt(&fd, sockopt::IpTransparent, &true) {
        warn!("transparent listener IP_TRANSPARENT setsockopt failed ({}); fake-IP still usable, raw-IP routing limited", e);
    }
    bind(fd.as_raw_fd(), &SockaddrIn::from(addr)).with_context(|| format!("bind {}", addr))?;
    // Backlog::MAXCONN (=SOMAXCONN) 恒合法; 早前 Backlog::new(1024) 在 SOMAXCONN=128
    // 的内核上直接 EINVAL (nix 校验 val < SOMAXCONN), 是真机 listener 起不来的真凶。
    listen(&fd, Backlog::MAXCONN).context("listen")?;
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd.into_raw_fd()) };
    std_listener.set_nonblocking(true)?;
    Ok(TcpListener::from_std(std_listener)?)
}

#[cfg(not(target_os = "linux"))]
fn build_transparent_listener_inner(_listen_addr: &str) -> anyhow::Result<TcpListener> {
    Err(anyhow::anyhow!("IP_TRANSPARENT is only supported on Linux"))
}

/**
 * [eBPF 透明代理监听服务]
 * 这个服务会绑定到一个本地端口，并通过 eBPF sk_lookup 截获所有针对 fake_ip 的流量。
 */
pub async fn start_transparent(
    inbound_tag: Arc<str>,
    listen_addr: &str,
    state: Arc<ArcSwap<CoreState>>,
    ebpf_engine: Option<Arc<tokio::sync::Mutex<crate::ebpf::EbpfEngine>>>,
    fake_ip_mapper: Arc<FakeIpMapper>,
    transparent_engine: Arc<tokio::sync::Mutex<TransparentEngine>>,
    fake_ip_net: std::net::Ipv4Addr,
    fake_ip_prefix: u8,
    // 本机出向重定向引擎: cgroup/connect4 把本机 fake-IP 连接改写进本 listener,
    // local_addr() 变成 127.0.0.1:lport, 需按 peer 端口查回原始 fake-IP。
    cgroup_engine: Option<Arc<crate::ebpf::CgroupConnectEngine>>,
    // DNS 劫持 forwarder (Some=开启): tc_divert 已把流经 LAN 的 53/UDP+TCP 裸-IP
    // 流量 sk_assign 进本 listener; 开启时这些 port-53 流量由本机直接应答, 不外发。
    dns_hijack_fwd: Option<Arc<crate::dns::server::DnsForwarder>>,
) -> anyhow::Result<()> {
    // IP_TRANSPARENT listener: tc_divert 用 sk_assign 把外网-IP 的 TCP SYN 偷进来后,
    // listener 必须透明才能以非本地目的地址完成三次握手, accept 出的 socket 的
    // local_addr() = 原始 foreign 目的 (裸-IP 分流的分水岭)。fake-IP 路径靠本地
    // 路由已是"本地"、不依赖此选项, 但开着无害且统一。
    let listener = build_transparent_listener(listen_addr)?;
    info!("Transparent proxy listener bound to {} (IP_TRANSPARENT)", listen_addr);

    // 1./2. sk_lookup 旧路径 (sockmap + attach netns): 非致命。tc_divert 已用内核
    // bpf_sk_lookup_tcp 直接在 socket 表找本 listener 并 sk_assign, 不依赖 sockmap。
    // 而 register_listener 把 TCP_LISTEN socket 塞进 SOCKMAP 在多数内核返回 EINVAL ——
    // 若此处 `?` 硬失败会连累整个 start_transparent 返回 Err、把 listener socket 也
    // drop 掉, 导致 tc_divert 无 socket 可 assign、fake-IP TCP 全部放行转发被墙。
    // 故降级为 warn: sk_lookup 能装则装 (覆盖本机 local 流量), 装不上也不影响
    // tc_divert 对转发流量的接管。
    {
        let engine = transparent_engine.lock().await;
        if let Err(e) = engine.register_listener(&listener) {
            warn!("sk_lookup register_listener failed (does not affect tc_divert forwarding interception): {}", e);
        }
    }
    {
        let mut engine = transparent_engine.lock().await;
        if let Err(e) = engine.attach_to_netns(fake_ip_net, fake_ip_prefix) {
            warn!("sk_lookup attach_to_netns failed (does not affect tc_divert forwarding interception): {}", e);
        }
    }

    // 2.5 装 fake-IP 本地路由: sk_lookup 只在本地投递路径触发, 不加这条路由
    // fake-IP 会被内核判为转发/默认路由发出, 拦截静默失效. 自动装, 退出清理,
    // 用户无感. 见 transparent_net.rs 顶注释.
    crate::proxy::transparent_net::install(fake_ip_net, fake_ip_prefix).await;

    // UDP 透明代理: 与 TCP 并行. sk_lookup 按 protocol 把 UDP 分流到 udp sockmap.
    // (QUIC/HTTP3/DNS-over-UDP 的网关支持)
    if let Ok(std::net::SocketAddr::V4(udp_bind)) = listen_addr.parse::<std::net::SocketAddr>() {
        let st = state.clone();
        let fm = fake_ip_mapper.clone();
        let te = transparent_engine.clone();
        let udp_tag = inbound_tag.clone();
        let udp_hijack = dns_hijack_fwd.clone();
        tokio::spawn(async move {
            if let Err(e) =
                crate::proxy::transparent_udp::start_transparent_udp(udp_tag, udp_bind, st, fm, te, udp_hijack).await
            {
                error!("Transparent UDP proxy failed: {}", e);
            }
        });
    } else {
        warn!("Transparent UDP proxy skipped: listen addr {} is not IPv4", listen_addr);
    }

    info!("Transparent proxy pipeline fully initialized and attached.");

    // 本 listener 的实际端口, 用于拦截"目标 == 自己监听端口"的自连 (见下面 spawn 内)。
    let listen_port = listener.local_addr().map(|a| a.port()).unwrap_or(0);

    loop {
        match listener.accept().await {
            Ok((stream, peer_addr)) => {
                let state_clone = state.clone();
                let fake_ip_mapper_clone = fake_ip_mapper.clone();
                let ebpf_clone = ebpf_engine.clone();
                let tag_clone = inbound_tag.clone();
                let cgroup_clone = cgroup_engine.clone();
                let dns_hijack_fwd = dns_hijack_fwd.clone();
                let lport = listen_port;

                tokio::spawn(async move {
                    // 原始目的: tc_divert 路径下 local_addr() 即 fake-IP; cgroup/connect4
                    // 路径下被改写成 127.0.0.1:lport, 需按 peer 源端口查回原始 fake-IP。
                    let dst = stream.local_addr();
                    if let Ok(mut dst_addr) = dst {
                        if dst_addr.ip().is_loopback() {
                            match cgroup_clone.as_ref().and_then(|eng| eng.lookup_origdst(peer_addr.port())) {
                                Some((ip, port)) => dst_addr = std::net::SocketAddr::from((ip, port)),
                                None => {
                                    // ⚠️ 外部审计 #2: cgroup/connect4 是异步的 —— TCP_CONNECT_CB 写
                                    // cc_port map 与用户态 accept 存在竞态, accept 抢在 map 写入前时
                                    // lookup 落空。此刻 dst 仍是 127.0.0.1:lport, **绝不能拿它当目标**:
                                    // 那会让代理连回自己 (至少是一次注定失败的自连, 表现为偶发卡顿)。
                                    // 直接丢弃 —— 客户端 TCP 会重传, 届时 map 多半已同步。
                                    debug!(
                                        "[TPROXY] {} origdst lookup missed (cgroup map race), dropping to prevent self-connect to 127.0.0.1:{}",
                                        peer_addr, dst_addr.port()
                                    );
                                    return;
                                }
                            }
                        }
                        // 双保险: 无论走哪条路径, 目标若恰是本 listener 端口 = 自连, 丢弃。
                        if dst_addr.ip().is_loopback() && dst_addr.port() == lport {
                            debug!("[TPROXY] {} target is own listen port 127.0.0.1:{}, dropping to prevent loop", peer_addr, lport);
                            return;
                        }
                        // DNS 劫持: 流经 LAN 的 53/TCP 查询由本机应答 (tc_divert 已把它
                        // sk_assign 进来)。TCP DNS 是 [2B 长度][报文], 逐条读→本地解析→
                        // 回写, 不外发。开启劫持才走此分支, 否则 53/TCP 照常路由。
                        if dst_addr.port() == 53 {
                            if let Some(fwd) = &dns_hijack_fwd {
                                handle_tcp_dns(stream, fwd.clone()).await;
                                return;
                            }
                        }
                        if let std::net::IpAddr::V4(dst_v4) = dst_addr.ip() {

                            // 从 fake-ip mapper 反查真实域名。
                            // 优化: fake-IP 已反查到域名的 —— 客户端连的就是它、SNI 必与之
                            // 一致, 直接用, **不再阻塞 sniff**(省掉每条网页连接的一次嗅探)。
                            // sniff 只对**裸-IP**(无 fake-IP 映射)才做: 嗅 SNI 拿域名交服务端
                            // 在干净网络解析(抗污染), 拿不到才退回裸 IP。
                            // TLS 指纹捕获 (armed 时): 独立于 sniff (fake-IP 命中时不 sniff), 故常规网页连接也能抓。
                            crate::proxy::tls_capture::maybe_capture(&stream).await;

                            let target_host = match fake_ip_mapper_clone.lookup_domain(&dst_v4) {
                                Some(d) => format!("{}:{}", d, dst_addr.port()),
                                None => {
                                    // M-5: server-first 端口 (SSH/SMTP/POP3/IMAP/MySQL/PG) 服务端先说话,
                                    // 客户端不发首包 → 嗅探必然白等超时, 直接跳过用裸 IP 作目标;
                                    // 其余端口 500ms 封顶嗅探 (从 2s 降下来, TLS/HTTP 首包几乎立即到)。
                                    let sniffed = if server_first_port(dst_addr.port()) {
                                        None
                                    } else {
                                        sniff_with_timeout(&stream, TRANSPARENT_SNIFF_TIMEOUT).await
                                    };
                                    match sniffed {
                                        Some(sniffed) => {
                                            debug!("[TPROXY] TCP {} raw-IP sniffed SNI/Host [{}]", peer_addr, sniffed);
                                            format!("{}:{}", sniffed, dst_addr.port())
                                        }
                                        // 段内 fake-IP 反查 miss + 非 HTTP 嗅不到域名: 连字面 fake-IP (198.18.x) 不可
                                        // 路由 = 死地址, 非标端口国内服务就卡在这。fail-fast reset, 客户端重解析拿新
                                        // fake-IP (多因网关重启清内存表; 设 fakeip.persist_path 可扛)。裸真实 IP 才直连。
                                        None if fake_ip_mapper_clone.is_fake_ip(&dst_v4) => {
                                            warn!("[TPROXY] TCP {} -> fake-IP {} reverse lookup miss and non-HTTP cannot sniff domain -> reset (client will re-resolve). Suggest enabling advanced_dns.fakeip.persist_path", peer_addr, dst_v4);
                                            return;
                                        }
                                        None => format!("{}:{}", dst_v4, dst_addr.port()),
                                    }
                                }
                            };

                            debug!("[TPROXY] TCP {} -> {} -> [{}]", peer_addr, dst_addr, target_host);

                            // 复用现有的 TCP 处理逻辑，根据 rule_engine 进行路由分发
                            crate::proxy::handler::proxy_tcp_target(
                                stream,
                                target_host,
                                vec![],
                                state_clone,
                                ebpf_clone,
                                Some(fake_ip_mapper_clone),
                                Some(tag_clone),
                                // transparent 上面已经嗅过一轮, 别再重复等一个超时
                                true,
                            ).await;
                        }
                    }
                });
            }
            Err(e) => {
                error!("Transparent proxy listener accept error: {}", e);
                // EMFILE/ENFILE 等持续错误下 accept 会立即返回 → 100% CPU 空转 + 日志刷屏。
                // 退避 100ms 再试。
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// DNS-over-TCP 劫持: 逐条读 [2B 长度][DNS 报文], 本地解析, 回写 [2B 长度][响应]。
/// 单连接可承载多条查询 (RFC 7766), 读到 EOF / 出错 / 解析失败即收工。
/// 报文长度受 u16 天然封顶 (≤65535), 无需额外上限校验。
///
/// 空闲读超时是硬要求: 网关面向 LAN, 恶意/半开客户端 (连上不发、或发了 2B 长度不发
/// body) 否则会让 read_exact 永久阻塞, 每条连接泄漏一个 task (slowloris)。DNS 客户端
/// 都是即发即等, 8s 远宽于正常往返; 超时即当收工关连接。
async fn handle_tcp_dns(mut stream: tokio::net::TcpStream, fwd: Arc<crate::dns::server::DnsForwarder>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const READ_IDLE: std::time::Duration = std::time::Duration::from_secs(8);
    loop {
        let mut len_buf = [0u8; 2];
        // 读长度前缀带空闲超时: 超时/EOF/出错都收工 (这条包住"连上不发"的挂死)。
        match tokio::time::timeout(READ_IDLE, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen == 0 {
            return;
        }
        let mut query = vec![0u8; qlen];
        // body 也带超时 (包住"发了长度不发 body"的挂死)。
        match tokio::time::timeout(READ_IDLE, stream.read_exact(&mut query)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let Some(resp) = fwd.resolve_query(&query).await else {
            return; // 解析不出 = 丢弃并关连接
        };
        if stream.write_all(&frame_tcp_dns(&resp)).await.is_err() {
            return;
        }
    }
}

/// DNS-over-TCP 帧: [2B 大端长度][DNS 报文]。resp 由 u16 长度天然封顶。
fn frame_tcp_dns(resp: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + resp.len());
    out.extend_from_slice(&(resp.len() as u16).to_be_bytes());
    out.extend_from_slice(resp);
    out
}

#[cfg(test)]
mod tests {
    use super::frame_tcp_dns;

    #[test]
    fn frame_prepends_be_length() {
        // 3 字节响应 → [0x00, 0x03, b0, b1, b2]
        assert_eq!(frame_tcp_dns(&[0xAA, 0xBB, 0xCC]), vec![0x00, 0x03, 0xAA, 0xBB, 0xCC]);
    }

    #[test]
    fn frame_length_is_big_endian() {
        // 258 字节 → 长度前缀 0x01 0x02 (大端), 端序写反会变 0x02 0x01
        let resp = vec![0u8; 258];
        let framed = frame_tcp_dns(&resp);
        assert_eq!(&framed[..2], &[0x01, 0x02]);
        assert_eq!(framed.len(), 260);
    }

    #[test]
    fn frame_empty() {
        assert_eq!(frame_tcp_dns(&[]), vec![0x00, 0x00]);
    }
}
