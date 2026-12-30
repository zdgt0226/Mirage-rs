//! 直连目标的智能连接: DNS 缓存 + prefer-IPv4 + 每尝试超时.
//!
//! v0.4.5-alpha.8: 修国内直连延迟. 客户端常跑在 musl libc (Alpine) 环境, 无
//! nscd/systemd-resolved DNS 缓存, `TcpStream::connect(域名)` 每次连接都走一次
//! 完整 getaddrinfo (实测 ~120ms, GSLB/CDN 域名更慢). 一个页面 200 子请求累积
//! 秒级延迟. 且 tokio connect 顺序试地址无 Happy-Eyeballs, IPv6 受限网络会 hang
//! 在 v6 尝试上.
//!
//! 修法:
//! - 域名解析结果按 TTL 缓存 (60s), 重复访问 0 解析开销
//! - IPv4 优先排序, 受限 IPv6 网络不会 hang 在 v6
//! - 每个候选地址独立 3s 连接超时, 单个坏地址不拖垮整体
//! - target 本身就是 IP 时直接连, 不碰缓存/解析

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::warn;

const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const PER_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(3);
/// 竞速胜者钉选时长: DNS_CACHE_TTL / 2, 约束在 [3s, 300s] (参考 hikyaku dial.go)。
const WINNER_PIN_TTL: Duration = Duration::from_secs(30);
/// 钉选地址单独建连等待窗口 (RFC 8305 Connection Attempt Delay); 超时或早败即全量并发竞速。
const PIN_ATTEMPT_DELAY: Duration = Duration::from_millis(250);
/// 单次并发竞速的最大候选 IP 数 (防超大 RRSet 瞬间发大量 SYN)。
const MAX_RACE_CONCURRENT: usize = 8;
/// 保活刷新失败时, 旧 IP 最长可继续用的时长 (此后不再延长, 避免域名 IP 已漂移仍长期生效)。
const DNS_STALE_CAP: Duration = Duration::from_secs(3600);
/// 保活首次解析的等待上限。正常 3~153ms; 解析器挂死时不至于把启动拖过久
/// (之后 prewarm 本就有 5s 上限, 两者叠起来要可控)。
const KEEP_WARM_FIRST_WAIT: Duration = Duration::from_secs(2);
/// 缓存容量上限. 超过时清理过期项; 仍超过则整体清空 (粗暴但有界, 家用/网关
/// 域名基数不会持续爆这个数).
const CACHE_MAX_ENTRIES: usize = 8192;
/// 全局并发 DNS 解析上限. tokio lookup_host 走 spawn_blocking 阻塞池 (默认 512
/// 线程). UDP 转发场景若遭唯一域名洪泛 (每包不同随机域名, 缓存无效), 会瞬间打满
/// 阻塞池饿死其他任务 (文件 IO / 其他 TCP 解析). 用信号量把并发解析封顶 128,
/// 洪泛时新解析排队等待而非无限 spawn, 给阻塞池留 384 线程给别的活.
const DNS_MAX_CONCURRENT: usize = 128;
/// keep_warm_dns 为多少个 (host, port) 伪装站保活后台任务的上限. 多入站服务器
/// 各有 camouflage_host, 基数有限; 超限时整体清空重建 (与 DNS 缓存同策略).
const KEEP_WARM_MAX_SITES: usize = 64;

/// DNS-over-TCP 探测超时 (连接 + 收发)。
const DNS_TCP_TIMEOUT: Duration = Duration::from_secs(5);

/// 可选的 DNS-over-TCP 上游。设了 (服务端 `tuning.dns_tcp_resolver`) 则**所有域名解析走
/// 它、经 TCP:53 查**, 不再用系统 getaddrinfo (glibc 默认 UDP)。用于 UDP 出向被封的 VPS ——
/// 否则 getaddrinfo 用 UDP 查 DNS, 封 UDP 就解析不了代理目标域名。启动时 set 一次, 不热重载。
static TCP_RESOLVER: OnceLock<SocketAddr> = OnceLock::new();

/// 设置 DNS-over-TCP 上游 (启动时调用一次)。已设过则忽略 (返回 false)。
pub fn set_tcp_resolver(addr: SocketAddr) -> bool {
    TCP_RESOLVER.set(addr).is_ok()
}

fn tcp_resolver() -> Option<SocketAddr> {
    TCP_RESOLVER.get().copied()
}

struct CacheEntry {
    ips: Vec<IpAddr>,
    expiry: Instant,
    /// 最近一次**成功解析**的时刻。仅用于保活刷新失败时判断还能容忍多久的陈旧。
    resolved_at: Instant,
    /// 最近一次竞速胜出 IP 及钉选有效期; 下次优先独跑 `PIN_ATTEMPT_DELAY`。
    pin: Option<(IpAddr, Instant)>,
    /// 后台陈旧刷新单飞去重标志。
    refreshing: bool,
}

fn dns_cache() -> &'static Mutex<HashMap<String, CacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn dns_semaphore() -> &'static tokio::sync::Semaphore {
    static SEM: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    SEM.get_or_init(|| tokio::sync::Semaphore::new(DNS_MAX_CONCURRENT))
}

/// 解析 host → Vec<IpAddr>, 命中缓存则 0 网络开销. 返回的 Vec 已经 IPv4 优先排序.
/// 保活刷新间隔 = `TTL × [0.65, 0.85]`（**必须 < TTL**, 才能在上次条目过期前刷完）。
/// 抖动是刻意的: 固定周期的 DNS 心跳本身就是可观测的时序指纹（本项目主题是反指纹）。
fn keep_warm_interval() -> Duration {
    use rand::RngExt;
    DNS_CACHE_TTL.mul_f64(rand::rng().random_range(0.65..0.85))
}

/// 刷新失败时延长旧条目的有效期。返回新的 expiry; `None` = 已超 `DNS_STALE_CAP`, 不再延长。
/// 抽成纯函数便于单测（不碰全局缓存）。
fn stale_extended_expiry(now: Instant, resolved_at: Instant, current_expiry: Instant) -> Option<Instant> {
    if now.saturating_duration_since(resolved_at) >= DNS_STALE_CAP {
        return None;
    }
    Some((now + DNS_CACHE_TTL).max(current_expiry))
}

/// 缓存里是否有 `host` 的**未过期**条目（供"依赖缓存已热"的动作做前置门禁）。
#[allow(dead_code)]
pub(crate) fn cache_fresh(host: &str) -> bool {
    let (h, _) = split_host_port(host).unwrap_or((host, 0));
    let now = Instant::now();
    dns_cache()
        .lock()
        .map(|c| c.get(h).map(|e| e.expiry > now).unwrap_or(false))
        .unwrap_or(false)
}

/// 伪装站 DNS 保活: 立即解析一次 (await, 有 2s 上限), 之后按 TTL 抖动后台刷新。幂等。
///
/// **为什么需要** (见 `docs/phase5-real-machine-verification-report.md` E13): `resolve_cached`
/// 的 60s TTL 对"连接间隔 > 60s"的场景必然过期 —— `empty` 探测、`badauth` 转发后等真站
/// idle 关闭、安静服务器的偶发合法连接都是这种。而解析耗时会被算进 `Preconnect` 的就绪时刻
/// (`pc_ready_us`) 与 auth-fail 的 F ⇒ **真站 idle 计时起点与首字节时延整体后移**, 1:1 传导到
/// 探测者可观测的关闭时间偏差。实测 S1 解析 ≈153ms（该节点系统解析器慢）、S2/S3 ≈3ms ⇒
/// S1 的 Δ 从 ~53ms 涨到 ~206ms。保活后两条路径的解析开销恒 ≈0。
/// 强制发起一次网络解析并写回缓存, 刷新 TTL 与 resolved_at.
/// 供保活任务 (`keep_warm_dns`) 与缓存穿透使用.
async fn resolve_fresh(host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
    let _permit = dns_semaphore().acquire().await.ok();
    let mut ips: Vec<IpAddr> = match tcp_resolver() {
        Some(upstream) => resolve_via_tcp(host, upstream).await?,
        None => tokio::net::lookup_host((host, port))
            .await?
            .map(|sa| sa.ip())
            .collect(),
    };

    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("no addresses resolved for {host}"),
        ));
    }

    ips.sort_by_key(|ip| if ip.is_ipv4() { 0 } else { 1 });
    let mut dedup_seen = HashSet::with_capacity(ips.len());
    ips.retain(|ip| dedup_seen.insert(*ip));

    if let Ok(mut cache) = dns_cache().lock() {
        let now = Instant::now();
        if cache.len() >= CACHE_MAX_ENTRIES && !cache.contains_key(host) {
            cache.retain(|_, e| e.expiry > now);
            if cache.len() >= CACHE_MAX_ENTRIES {
                cache.clear();
            }
        }
        // 保留仍在新解析集合内且未过期的胜者钉选, 避免刷新把热路径打回竞速。
        let prev_pin = cache
            .get(host)
            .and_then(|e| e.pin)
            .filter(|(ip, until)| *until > now && ips.contains(ip));
        cache.insert(
            host.to_string(),
            CacheEntry {
                ips: ips.clone(),
                expiry: now + DNS_CACHE_TTL,
                resolved_at: now,
                pin: prev_pin,
                refreshing: false,
            },
        );
    }

    Ok(ips)
}

/// 调用点须在 `handshake_cache::prewarm` **之前** —— 否则 prewarm 的 F 播种会带上解析耗时。
pub async fn keep_warm_dns(host: &str, port: u16) {
    let (h, p) = split_host_port(host).unwrap_or((host, port));
    if h.parse::<IpAddr>().is_ok() {
        return; // IP 字面量: 本就不解析
    }
    // 首次解析: await, 保证调用方返回时"缓存已热"是确定状态 (即便失败也返回, 不阻断开机)。
    if tokio::time::timeout(KEEP_WARM_FIRST_WAIT, resolve_fresh(h, p))
        .await
        .is_err()
    {
        warn!("Camouflage site DNS keepalive initial resolve timed out ({:?}), startup not blocked; will retry in background", KEEP_WARM_FIRST_WAIT);
    }

    // 每 (host, port) 一个保活任务, 按对去重 (start_server 可能被多次调用; 多入站
    // 服务器各有 camouflage 站 → 每个不同站点都需要自己的后台任务)。
    static STARTED: LazyLock<Mutex<HashSet<(String, u16)>>> =
        LazyLock::new(|| Mutex::new(HashSet::new()));
    let host = h.to_string();
    let key = (host.clone(), p);
    {
        let mut started = STARTED.lock().unwrap_or_else(|e| e.into_inner());
        // 有界: 满表且是新键 → 整体清空再插。
        if started.len() >= KEEP_WARM_MAX_SITES && !started.contains(&key) {
            started.clear();
        }
        if !started.insert(key) {
            return; // 该 (host, port) 已有保活任务
        }
    }
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(keep_warm_interval()).await;
            if resolve_fresh(&host, p).await.is_ok() {
                continue;
            }
            // 失败: 保留旧 IP 并有限延长 —— 否则一次解析抖动就让后续连接全部退化成
            // 关键路径解析 (E13 复发)。
            let now = Instant::now();
            let extended = {
                match dns_cache().lock() {
                    Ok(mut c) => c
                        .get_mut(&host)
                        .and_then(|e| stale_extended_expiry(now, e.resolved_at, e.expiry)),
                    Err(_) => None,
                }
            };
            match extended {
                Some(x) => {
                    if let Ok(mut c) = dns_cache().lock() {
                        if let Some(e) = c.get_mut(&host) {
                            e.expiry = x;
                        }
                    }
                }
                None => warn!(
                    "Camouflage site DNS keepalive continuously failed for over {}s, no longer extending stale IP (waiting for DNS recovery)",
                    DNS_STALE_CAP.as_secs()
                ),
            }
        }
    });
}

/// 解析 host → Vec<IpAddr>, 命中缓存则 0 网络开销. 返回的 Vec 已经 IPv4 优先排序.
///
/// `pub(crate)`: 伪装站转发路径 (`mirage_server::camouflage`) 也走这里 —— 拿缓存解析 + 尊重
/// `tuning.dns_tcp_resolver`, 并把 DNS 耗时排在计时之外 (RTT 样本只含 TCP connect).
pub(crate) async fn resolve_cached(host: &str, port: u16) -> io::Result<Vec<IpAddr>> {
    // 1. 查缓存
    if let Ok(cache) = dns_cache().lock() {
        if let Some(entry) = cache.get(host) {
            if entry.expiry > Instant::now() {
                return Ok(entry.ips.clone());
            }
        }
    }

    // 2. miss / 过期 → 解析. 先拿信号量封顶并发, 防洪泛打满阻塞池. permit 解析完即释放.
    //    配了 dns_tcp_resolver 则走 DNS-over-TCP (UDP 被封的 VPS 用); 否则系统 getaddrinfo.
    resolve_fresh(host, port).await
}

/// 解析 "host:port" 为 (host, port). 支持 IPv6 字面量 "[::1]:443".
/// 裸 IP (v4/v6, 无端口) → None; 不带方括号且 host 含 ':' (非 RFC 3986 合法 host:port,
/// 如裸 v6 "2001:db8::1" / "2001:db8::1:443") → None —— 否则 rsplitn 会把 "2001:db8::1"
/// 误拆成 ("2001:db8:", 1)。
/// `pub(crate)`: 伪装站转发路径复用 (伪装站 host 可能配了端口, 如 `127.0.0.1:4443`).
pub(crate) fn split_host_port(target: &str) -> Option<(&str, u16)> {
    // 1. 裸 IP 字面量 (含裸 v6) 无端口 → None (也防裸 v6 被误拆成 host:port)。
    if target.parse::<IpAddr>().is_ok() {
        return None;
    }
    // 2. 带方括号 [v6]:port → strip_prefix('[') + split_once("]:") 干净剥离。
    if let Some(rest) = target.strip_prefix('[') {
        let (v6, port_str) = rest.split_once("]:")?;
        let port: u16 = port_str.parse().ok()?;
        return Some((v6, port));
    }
    // 3. 不带方括号: host 部分不得含 ':' (不带方括号的 v6 字面量不是合法 host:port)。
    let (host, port_str) = target.rsplit_once(':')?;
    if host.contains(':') {
        return None;
    }
    let port: u16 = port_str.parse().ok()?;
    Some((host, port))
}

/// 解析 host+port 为首选 SocketAddr (IPv4 优先), 并应用自定义 filter 过滤 (用于服务端出站防 SSRF)。
/// 若 host 为 IP 字面量, 校验 filter; 若为域名则走 60s 缓存解析并选首个通过 filter 的 IP。
/// 若全部解析 IP 均被过滤, 返回 io::ErrorKind::PermissionDenied。
pub(crate) async fn resolve_first_filtered<F>(
    host: &str,
    port: u16,
    mut filter: F,
) -> io::Result<SocketAddr>
where
    F: FnMut(IpAddr) -> bool,
{
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !filter(ip) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("egress to {ip} not allowed"),
            ));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let ips = resolve_cached(host, port).await?;
    if ips.is_empty() {
        // 与原 resolve_first 一致: 无解析结果 = NotFound, 别误报成"被过滤" (客户端路径也走这里)。
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("no address for {host}")));
    }
    for ip in ips {
        if filter(ip) {
            return Ok(SocketAddr::new(ip, port));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("all addresses for {host} were filtered"),
    ))
}

/// 解析 host+port 为**首选** SocketAddr (IPv4 优先). host 是 IP 字面量则直接构造
/// 不解析; 是域名则走 60s 缓存 + 并发限流. 默认不过滤 (供客户端 handler 等使用)。
pub(crate) async fn resolve_first(host: &str, port: u16) -> io::Result<SocketAddr> {
    resolve_first_filtered(host, port, |_| true).await
}

/// 查缓存供拨号使用: 允许乐观复用已过期但未超 `DNS_STALE_CAP` 的条目 (配合后台异步刷新)。
/// 返回 `(ips, valid_pin, is_expired)`。
fn cache_lookup_for_dial(host: &str) -> Option<(Vec<IpAddr>, Option<IpAddr>, bool)> {
    let now = Instant::now();
    let cache = dns_cache().lock().ok()?;
    let entry = cache.get(host)?;
    if entry.ips.is_empty() || now.saturating_duration_since(entry.resolved_at) >= DNS_STALE_CAP {
        return None;
    }
    let valid_pin = entry
        .pin
        .and_then(|(ip, until)| (until > now && entry.ips.contains(&ip)).then_some(ip));
    Some((entry.ips.clone(), valid_pin, entry.expiry <= now))
}

fn pin_winner(host: &str, winner: IpAddr) {
    if let Ok(mut cache) = dns_cache().lock() {
        if let Some(entry) = cache.get_mut(host) {
            if entry.ips.contains(&winner) {
                entry.pin = Some((winner, Instant::now() + WINNER_PIN_TTL));
            }
        }
    }
}

fn unpin_winner(host: &str) {
    if let Ok(mut cache) = dns_cache().lock() {
        if let Some(entry) = cache.get_mut(host) {
            entry.pin = None;
        }
    }
}

fn trigger_background_refresh(host: &str, port: u16) {
    let should_spawn = dns_cache()
        .lock()
        .ok()
        .and_then(|mut cache| {
            let entry = cache.get_mut(host)?;
            if entry.refreshing {
                return Some(false);
            }
            entry.refreshing = true;
            Some(true)
        })
        .unwrap_or(false);
    if !should_spawn {
        return;
    }
    let host_owned = host.to_string();
    tokio::spawn(async move {
        let _ = resolve_fresh(&host_owned, port).await;
        if let Ok(mut cache) = dns_cache().lock() {
            if let Some(entry) = cache.get_mut(&host_owned) {
                entry.refreshing = false;
            }
        }
    });
}

fn spawn_connect_attempt(
    set: &mut tokio::task::JoinSet<(IpAddr, io::Result<TcpStream>)>,
    ip: IpAddr,
    port: u16,
    attempt_timeout: Duration,
) {
    let addr = SocketAddr::new(ip, port);
    set.spawn(async move {
        let res = match tokio::time::timeout(attempt_timeout, TcpStream::connect(addr)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect {addr} timed out after {}s", attempt_timeout.as_secs()),
            )),
        };
        (ip, res)
    });
}

fn abort_and_reset_losers(mut set: tokio::task::JoinSet<(IpAddr, io::Result<TcpStream>)>) {
    set.abort_all();
    while let Some(res) = set.try_join_next() {
        if let Ok((_, Ok(stream))) = res {
            #[cfg(unix)]
            {
                use std::os::fd::AsRawFd;
                crate::net_util::abort_socket(stream.as_raw_fd());
            }
            drop(stream);
        }
    }
}

/// 并发竞速连接候选 IP (Happy Eyeballs v2):
/// - `pinned` 命中候选时, 先独跑 `pin_delay` (默认 250ms); 成功直接返回, 早败或超时则立即并发竞速其余候选
/// - 首个连上者胜出, 其余在途/晚到连接立即取消并以 RST (`abort_socket`) 丢弃, 不占对端连接资源
async fn race_connect_candidates(
    candidates: &[IpAddr],
    port: u16,
    pinned: Option<IpAddr>,
    pin_delay: Duration,
    attempt_timeout: Duration,
) -> io::Result<(TcpStream, IpAddr)> {
    let mut list: Vec<IpAddr> = Vec::with_capacity(candidates.len().min(MAX_RACE_CONCURRENT));
    let active_pin = pinned.filter(|p| candidates.contains(p));
    if let Some(pin_ip) = active_pin {
        list.push(pin_ip);
    }
    for &ip in candidates {
        if list.len() >= MAX_RACE_CONCURRENT {
            break;
        }
        if !list.contains(&ip) {
            list.push(ip);
        }
    }
    if list.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "no candidate addresses to connect",
        ));
    }

    // 单候选零额外任务开销。
    if list.len() == 1 {
        let ip = list[0];
        let addr = SocketAddr::new(ip, port);
        let stream = match tokio::time::timeout(attempt_timeout, TcpStream::connect(addr)).await {
            Ok(r) => r?,
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("connect {addr} timed out after {}s", attempt_timeout.as_secs()),
                ));
            }
        };
        return Ok((stream, ip));
    }

    let mut set = tokio::task::JoinSet::new();
    let mut last_err: Option<io::Error> = None;

    if let Some(pin_ip) = active_pin {
        spawn_connect_attempt(&mut set, pin_ip, port, attempt_timeout);
        let pin_early = tokio::select! {
            res = set.join_next() => Some(res),
            _ = tokio::time::sleep(pin_delay) => None,
        };
        if let Some(Some(joined)) = pin_early {
            match joined {
                Ok((winner, Ok(stream))) => return Ok((stream, winner)),
                Ok((_, Err(e))) => last_err = Some(e),
                Err(e) => last_err = Some(io::Error::other(e.to_string())),
            }
        }
        for &ip in &list[1..] {
            spawn_connect_attempt(&mut set, ip, port, attempt_timeout);
        }
    } else {
        for &ip in &list {
            spawn_connect_attempt(&mut set, ip, port, attempt_timeout);
        }
    }

    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((winner, Ok(stream))) => {
                abort_and_reset_losers(set);
                return Ok((stream, winner));
            }
            Ok((_, Err(e))) => last_err = Some(e),
            Err(e) => last_err = Some(io::Error::other(e.to_string())),
        }
    }

    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::AddrNotAvailable, "all candidate addresses failed")
    }))
}

/// 智能连接 "host:port" 并应用自定义 filter 过滤 (用于服务端出站防 SSRF)。
/// host 是 IP 字面量则校验 filter 后直连; 是域名则走缓存解析、Happy Eyeballs v2 并发竞速、
/// 胜者钉选 (250ms 独跑窗口)、过期乐观复用与后台刷新，并跳过被拒候选。
///
/// 若全部解析 IP 均被过滤, 返回 io::ErrorKind::PermissionDenied。
pub async fn connect_smart_filtered<F>(target: &str, mut filter: F) -> io::Result<TcpStream>
where
    F: FnMut(IpAddr) -> bool,
{
    let (host, port) = split_host_port(target).ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("bad target: {target}"))
    })?;

    // host 已是 IP → 直连, 不解析不缓存
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !filter(ip) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("egress to {ip} not allowed"),
            ));
        }
        let addr = SocketAddr::new(ip, port);
        return match tokio::time::timeout(PER_ATTEMPT_TIMEOUT, TcpStream::connect(addr)).await {
            Ok(r) => r,
            Err(_) => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("connect {addr} timed out after {}s", PER_ATTEMPT_TIMEOUT.as_secs()),
            )),
        };
    }

    // 域名 → 先查缓存 (允许乐观复用过期但未超 DNS_STALE_CAP 的 IP 并后台刷新)
    if let Some((cached_ips, valid_pin, is_expired)) = cache_lookup_for_dial(host) {
        let allowed: Vec<IpAddr> = cached_ips.into_iter().filter(|ip| filter(*ip)).collect();
        if allowed.is_empty() {
            if !is_expired {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("all resolved addresses for {host} were filtered"),
                ));
            }
        } else {
            if is_expired {
                trigger_background_refresh(host, port);
            }
            let pin = valid_pin.filter(|ip| allowed.contains(ip));
            match race_connect_candidates(&allowed, port, pin, PIN_ATTEMPT_DELAY, PER_ATTEMPT_TIMEOUT).await {
                Ok((stream, winner)) => {
                    pin_winner(host, winner);
                    return Ok(stream);
                }
                Err(e) => {
                    unpin_winner(host);
                    if !is_expired {
                        return Err(e);
                    }
                }
            }
        }
    }

    // 缓存未命中或过期旧 IP 全部失败 → 同步刷新解析并并发竞速
    let ips = resolve_fresh(host, port).await?;
    let allowed: Vec<IpAddr> = ips.into_iter().filter(|ip| filter(*ip)).collect();
    if allowed.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("all resolved addresses for {host} were filtered"),
        ));
    }
    let (stream, winner) =
        race_connect_candidates(&allowed, port, None, PIN_ATTEMPT_DELAY, PER_ATTEMPT_TIMEOUT)
            .await?;
    pin_winner(host, winner);
    Ok(stream)
}

/// 智能连接 "host:port". host 是 IP 字面量则直连; 是域名则走缓存解析 +
/// IPv4 优先 + 每尝试超时. 默认不过滤 (供客户端 handler 使用).
pub async fn connect_smart(target: &str) -> io::Result<TcpStream> {
    connect_smart_filtered(target, |_| true).await
}

// ── DNS-over-TCP 解析 (tuning.dns_tcp_resolver, UDP 被封的 VPS 用) ─────────────

/// 经 TCP 向 upstream 查 host 的 A + AAAA, 合并返回。与 getaddrinfo 双栈行为对齐
/// (后续 resolve_cached 会 IPv4 优先排序)。两族并发查, 任一有结果即可用。
async fn resolve_via_tcp(host: &str, upstream: SocketAddr) -> io::Result<Vec<IpAddr>> {
    let (ra, raaaa) = tokio::join!(
        query_one(host, 1, upstream),   // A
        query_one(host, 28, upstream),  // AAAA
    );
    let mut ips = Vec::new();
    // 保留真实错误: 两族都失败时 (超时/连不上/域名非法) 把最后一个真错误抛出, 便于诊断
    // 死/错配的 dns_tcp_resolver, 而非一律吞成通用 NotFound。
    let mut last_err = None;
    match ra {
        Ok(v) => ips.extend(v),
        Err(e) => last_err = Some(e),
    }
    match raaaa {
        Ok(v) => ips.extend(v),
        Err(e) => last_err = Some(e),
    }
    if ips.is_empty() {
        return Err(last_err.unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("DNS-over-TCP: {host} has no A/AAAA records (upstream {upstream})"),
            )
        }));
    }
    Ok(ips)
}

/// 一次 DNS-over-TCP 查询 (RFC 7766: 连接 → [2B 长度][报文] → 收 [2B 长度][响应])。
async fn query_one(host: &str, qtype: u16, upstream: SocketAddr) -> io::Result<Vec<IpAddr>> {
    let query = build_dns_query(host, qtype)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, format!("invalid domain: {host}")))?;
    // TXID 在 query 头 2 字节 (build_dns_query 生成), 收响应时用它校验 ID 防串号/注入。
    let tx = u16::from_be_bytes([query[0], query[1]]);
    let fut = async {
        let mut s = TcpStream::connect(upstream).await?;
        let mut framed = (query.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&query);
        s.write_all(&framed).await?;
        let mut len_buf = [0u8; 2];
        s.read_exact(&mut len_buf).await?;
        let n = u16::from_be_bytes(len_buf) as usize;
        let mut resp = vec![0u8; n];
        s.read_exact(&mut resp).await?;
        Ok::<_, io::Error>(parse_answer_ips(&resp, tx))
    };
    tokio::time::timeout(DNS_TCP_TIMEOUT, fut)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("DNS-over-TCP {upstream} timed out")))?
}

/// 构造一个标准 DNS 查询报文 (RD=1, QDCOUNT=1, 单问题)。域名 label 空或 >63 → None。
fn build_dns_query(host: &str, qtype: u16) -> Option<Vec<u8>> {
    static TXID: AtomicU16 = AtomicU16::new(1);
    let tx = TXID.fetch_add(1, Ordering::Relaxed);
    let mut q = Vec::with_capacity(host.len() + 18);
    q.extend_from_slice(&tx.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // flags: RD=1
    q.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR=0
    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0); // root label
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&[0x00, 0x01]); // QCLASS=IN
    // TCP DNS 长度前缀是 u16: 报文超 65535 则前缀会截断、与实际字节错位。真实域名远不及此,
    // 但畸形超长 host 得拦住, 否则帧错位。
    if q.len() > u16::MAX as usize {
        return None;
    }
    Some(q)
}

/// 从 DNS 响应的 answer 段抽出 A/AAAA 记录的 IP。畸形/截断即尽力而止 (返回已解出的)。
/// 名字压缩指针只跳过不追 (取 rdata 不需要解名), 故不会有指针环。
///
/// `expect_tx` = 发出查询时的 TXID。响应 ID 不匹配、或 QR 位非响应 → 视为伪造/串号,
/// 返回空 (不缓存)。防注入响应把别的域名的 A 记录污进本域名 (对齐 dns/server.rs、
/// wg/dns.rs 的校验; 这条最常用的 UDP-relay 解析路径此前漏检)。
fn parse_answer_ips(resp: &[u8], expect_tx: u16) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    if resp.len() < 12 {
        return ips;
    }
    // TXID 必须与查询一致, 且 QR=1 (bit 15 of flags) 是响应。
    if u16::from_be_bytes([resp[0], resp[1]]) != expect_tx || (resp[2] & 0x80) == 0 {
        return ips;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(resp, pos);
        pos += 4; // QTYPE + QCLASS
    }
    for _ in 0..an {
        pos = skip_name(resp, pos);
        if pos + 10 > resp.len() {
            break;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            break;
        }
        match (rtype, rdlen) {
            (1, 4) => ips.push(IpAddr::V4(Ipv4Addr::new(
                resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3],
            ))),
            (28, 16) => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&resp[pos..pos + 16]);
                ips.push(IpAddr::V6(Ipv6Addr::from(o)));
            }
            _ => {}
        }
        pos += rdlen;
    }
    ips
}

/// 跳过一个 DNS 名字, 返回其后位置。压缩指针 (0xC0) = 2 字节即止, 不追 (只求跳过)。
fn skip_name(buf: &[u8], mut pos: usize) -> usize {
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            return pos + 1;
        }
        if len & 0xC0 == 0xC0 {
            return pos + 2; // 指针占 2 字节, 名字到此结束
        }
        pos += 1 + len as usize;
    }
    pos
}

#[cfg(test)]
mod keep_warm_tests {
    use super::*;

    /// 保活间隔必须**严格小于** TTL, 否则刷新赶不上过期; 且必须在抖动区间内。
    #[test]
    fn keep_warm_interval_is_below_ttl_with_jitter() {
        let lo = DNS_CACHE_TTL.mul_f64(0.6);
        for _ in 0..200 {
            let d = keep_warm_interval();
            assert!(d < DNS_CACHE_TTL, "保活间隔必须 < TTL: {d:?}");
            assert!(d >= lo, "间隔超出抖动区间: {d:?}");
        }
    }

    /// 陈旧延长的边界: 未超 cap 就延长, 超了不延 (防 IP 漂移后长期用旧地址)。
    #[test]
    fn stale_extension_is_bounded() {
        let now = Instant::now();
        let fresh = now - Duration::from_secs(10);
        assert!(stale_extended_expiry(now, fresh, now).is_some());
        let too_old = now - (DNS_STALE_CAP + Duration::from_secs(1));
        assert!(stale_extended_expiry(now, too_old, now).is_none());
        // 新 expiry 不得倒退 (至少不早于原 expiry)。
        let later = now + DNS_CACHE_TTL * 2;
        assert_eq!(stale_extended_expiry(now, fresh, later), Some(later));
    }

    /// IP 字面量: 保活应立即返回, 不解析、不起后台任务 (可精确断言: 不报错也不阻塞)。
    /// 用 RFC 5737 文档保留地址 (不会真连)。
    #[tokio::test]
    async fn keep_warm_dns_skips_ip_literal() {
        keep_warm_dns("203.0.113.7:443", 443).await;
        keep_warm_dns("2001:db8::1", 443).await;
    }

    #[test]
    fn cache_fresh_false_when_absent() {
        assert!(!cache_fresh("203.0.113.9:443"), "未解析过应为 false");
    }
}

#[cfg(test)]
mod split_host_port_tests {
    use super::split_host_port;

    #[test]
    fn bare_ipv6_is_not_misparsed() {
        // 裸 v6 (无端口) 必须 None —— 旧 rsplitn 实现会误拆成 ("2001:db8:", 1)。
        assert_eq!(split_host_port("2001:db8::1"), None);
        // 不带方括号的 v6+端口: 非 RFC 3986 合法 host:port (歧义不可解) → None。
        assert_eq!(split_host_port("2001:db8::1:443"), None);
    }

    #[test]
    fn bracketed_ipv6_with_port() {
        assert_eq!(split_host_port("[2001:db8::1]:443"), Some(("2001:db8::1", 443)));
        assert_eq!(split_host_port("[::1]:80"), Some(("::1", 80)));
    }

    #[test]
    fn domain_and_v4_with_port() {
        assert_eq!(split_host_port("example.com:443"), Some(("example.com", 443)));
        assert_eq!(split_host_port("192.0.2.1:80"), Some(("192.0.2.1", 80)));
    }

    #[test]
    fn bare_ips_without_port() {
        assert_eq!(split_host_port("192.0.2.1"), None);
        assert_eq!(split_host_port("example.com"), None);
    }
}

#[cfg(test)]
mod dns_tcp_tests {
    use super::*;

    #[test]
    fn build_query_shape() {
        let q = build_dns_query("example.com", 1).unwrap();
        // header 12B: flags RD=1, QDCOUNT=1
        assert_eq!(&q[2..4], &[0x01, 0x00]);
        assert_eq!(&q[4..6], &[0x00, 0x01]);
        // question: 7"example" 3"com" 0 + QTYPE(A=1) + QCLASS(IN=1)
        assert_eq!(q[12], 7);
        assert_eq!(&q[13..20], b"example");
        assert_eq!(q[20], 3);
        assert_eq!(&q[21..24], b"com");
        assert_eq!(q[24], 0);
        assert_eq!(&q[25..29], &[0x00, 0x01, 0x00, 0x01]);
        // 非法域名
        assert!(build_dns_query("", 1).is_none());
        assert!(build_dns_query(&"x".repeat(64), 1).is_none());
    }

    #[test]
    fn parse_answers_a_and_aaaa() {
        // header: tx=0x1234, QR=1, QD=1, AN=2
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        // question: 1"a" 3"com" 0 A IN
        r.push(1); r.push(b'a'); r.push(3); r.extend_from_slice(b"com"); r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]);
        // answer 1: name ptr(0xC00C) A IN ttl rdlen=4 1.2.3.4
        r.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
        // answer 2: name ptr AAAA rdlen=16 ::1
        r.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0, 0, 1, 44, 0, 16]);
        r.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let ips = parse_answer_ips(&r, 0x1234);
        assert_eq!(ips.len(), 2);
        assert_eq!(ips[0], "1.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(ips[1], "::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn parse_rejects_txid_mismatch() {
        // 与上同报文 (tx=0x1234, 含合法 A/AAAA), 但期望 tx=0x9999 → 视为注入/串号, 返回空。
        let mut r = vec![0x12, 0x34, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        r.push(1); r.push(b'a'); r.push(3); r.extend_from_slice(b"com"); r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]);
        r.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
        assert!(parse_answer_ips(&r, 0x9999).is_empty()); // ID 不匹配
        assert_eq!(parse_answer_ips(&r, 0x1234).len(), 1); // ID 匹配则正常解出
    }

    #[test]
    fn parse_rejects_non_response_qr() {
        // tx 匹配但 QR=0 (查询而非响应, flags 高位 0) → 拒。
        let mut r = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 1, 0, 0, 0, 0];
        r.push(1); r.push(b'a'); r.push(3); r.extend_from_slice(b"com"); r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]);
        r.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 1, 44, 0, 4, 1, 2, 3, 4]);
        assert!(parse_answer_ips(&r, 0x1234).is_empty());
    }

    #[test]
    fn parse_ignores_cname_and_truncation() {
        // AN=1 但 rdata 截断 → 尽力而止, 不 panic, 返回空。tx=0 匹配 + QR=1。
        let mut r = vec![0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0];
        r.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 1, 44, 0, 4, 1, 2]); // rdlen=4 但只剩 2B
        assert!(parse_answer_ips(&r, 0).is_empty());
    }

    #[tokio::test]
    async fn test_filtered_rejects_domain_resolving_to_loopback() {
        // localhost 必然解析为 127.0.0.1 / ::1
        // 当 allow_local = false 时, resolve_first_filtered 与 connect_smart_filtered 必须拒绝
        let res_first = super::resolve_first_filtered("localhost", 80, |ip| {
            crate::net_util::egress_allowed(ip, false)
        }).await;
        assert!(res_first.is_err());
        assert_eq!(res_first.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);

        let res_conn = super::connect_smart_filtered("localhost:80", |ip| {
            crate::net_util::egress_allowed(ip, false)
        }).await;
        assert!(res_conn.is_err());
        assert_eq!(res_conn.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);

        // 当 allow_local = true 时, resolve_first_filtered 应放行 localhost
        let res_allowed = super::resolve_first_filtered("localhost", 80, |ip| {
            crate::net_util::egress_allowed(ip, true)
        }).await;
        assert!(res_allowed.is_ok());
        let addr = res_allowed.unwrap();
        assert!(addr.ip().is_loopback());
        assert_eq!(addr.port(), 80);
    }

    // 真实网络: DNS-over-TCP 对 1.1.1.1 解析已知域名。默认 ignore (CI 无出口时不挂),
    // 手动跑: cargo test --lib resolver::dns_tcp_tests::real -- --ignored --nocapture
    #[tokio::test]
    #[ignore]
    async fn real_resolve_via_tcp_1111() {
        let up = "1.1.1.1:53".parse().unwrap();
        let ips = resolve_via_tcp("example.com", up).await.expect("应解出 IP");
        println!("example.com via TCP 1.1.1.1 → {ips:?}");
        assert!(ips.iter().any(|ip| ip.is_ipv4()), "至少一个 A 记录");
    }
}

#[cfg(test)]
mod race_dial_tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn race_connect_beats_unreachable_first_candidate() {
        let lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = lis.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = lis.accept().await;
        });

        // 首个候选是 RFC 5737 TEST-NET-1 黑洞/不可达地址, 第二个是本机健康监听:
        // 并发竞速应在远小于 attempt_timeout (2s) 内直接连上 127.0.0.1。
        let candidates = vec![
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ];
        let t0 = Instant::now();
        let (_stream, winner) = race_connect_candidates(
            &candidates,
            port,
            None,
            Duration::from_millis(250),
            Duration::from_secs(2),
        )
        .await
        .expect("并发竞速应通过健康候选建连成功");
        assert_eq!(winner, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "并发竞速不应串行等待黑洞 IP 超时: elapsed={:?}",
            t0.elapsed()
        );
        let _ = accept_task.await;
    }

    #[tokio::test]
    async fn race_pinned_winner_prefers_pin_and_falls_back_when_pin_dead() {
        let lis1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = lis1.local_addr().unwrap().port();
        let ok_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let dead_ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));

        // 1. 钉选健康地址: 直接命中 pinned
        let accept1 = tokio::spawn(async move {
            let _ = lis1.accept().await;
            let _ = lis1.accept().await;
        });
        let (_s1, w1) = race_connect_candidates(
            &[dead_ip, ok_ip],
            port,
            Some(ok_ip),
            Duration::from_millis(250),
            Duration::from_secs(2),
        )
        .await
        .expect("pinned 健康地址应直连成功");
        assert_eq!(w1, ok_ip);

        // 2. 钉选黑洞/失效地址: 至多等 pin_delay (100ms) 或早败后立刻并发竞速到 ok_ip
        let t0 = Instant::now();
        let (_s2, w2) = race_connect_candidates(
            &[dead_ip, ok_ip],
            port,
            Some(dead_ip),
            Duration::from_millis(100),
            Duration::from_secs(2),
        )
        .await
        .expect("pinned 失效时应回落并发竞速成功");
        assert_eq!(w2, ok_ip);
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "pinned 失效回落不应等到 attempt_timeout: elapsed={:?}",
            t0.elapsed()
        );
        let _ = accept1.await;
    }

    #[test]
    fn winner_pin_and_stale_cache_lookup_lifecycle() {
        let host = "race-pin-lifecycle.test";
        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let now = Instant::now();

        {
            let mut cache = dns_cache().lock().unwrap();
            cache.insert(
                host.to_string(),
                CacheEntry {
                    ips: vec![ip1, ip2],
                    expiry: now + DNS_CACHE_TTL,
                    resolved_at: now,
                    pin: None,
                    refreshing: false,
                },
            );
        }

        pin_winner(host, ip2);
        let (ips, pin, expired) = cache_lookup_for_dial(host).expect("fresh entry");
        assert_eq!(ips, vec![ip1, ip2]);
        assert_eq!(pin, Some(ip2));
        assert!(!expired);

        // 模拟 TTL 过期但仍在 DNS_STALE_CAP 内: 仍可乐观复用, is_expired = true
        {
            let mut cache = dns_cache().lock().unwrap();
            cache.get_mut(host).unwrap().expiry = now - Duration::from_secs(1);
        }
        let (_, pin2, expired2) = cache_lookup_for_dial(host).expect("stale entry");
        assert_eq!(pin2, Some(ip2));
        assert!(expired2);

        unpin_winner(host);
        let (_, pin3, _) = cache_lookup_for_dial(host).expect("unpinned entry");
        assert_eq!(pin3, None);

        // 清理测试条目
        dns_cache().lock().unwrap().remove(host);
    }
}

#[cfg(test)]
mod prop_tests {
    //! 模糊/属性测试: 任意字节 + 任意 TXID 喂给 DNS 应答解析器, **绝不 panic**
    //! (偏移遍历 / name 压缩指针 / rdlen 全部要边界安全)。
    use super::parse_answer_ips;
    use proptest::prelude::*;

    proptest! {
        // 纯随机字节 (浅层)。
        #[test]
        fn parse_answer_ips_raw_never_panics(data: Vec<u8>, tx: u16) {
            let _ = parse_answer_ips(&data, tx);
        }

        // 构造合规 12B 头 (匹配 tx + QR=1) + 小 QD/AN 计数 + 随机 rdata, 钻进 question/answer
        // 循环 (skip_name 压缩指针 / rtype / rdlen 偏移全部要边界安全)。
        #[test]
        fn parse_answer_ips_structured_never_panics(
            tx: u16,
            qd in 0u8..3,
            an in 0u8..8,
            rest in prop::collection::vec(any::<u8>(), 0..200),
        ) {
            let mut msg = Vec::new();
            msg.extend_from_slice(&tx.to_be_bytes());
            msg.extend_from_slice(&[0x81, 0x80]); // flags: QR=1
            msg.extend_from_slice(&(qd as u16).to_be_bytes());
            msg.extend_from_slice(&(an as u16).to_be_bytes());
            msg.extend_from_slice(&[0, 0, 0, 0]); // NS/AR = 0
            msg.extend_from_slice(&rest);
            let _ = parse_answer_ips(&msg, tx);
        }
    }
}
