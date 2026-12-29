use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::collections::{HashMap, VecDeque};
use std::time::Instant;

pub static GLOBAL_UP: AtomicU64 = AtomicU64::new(0);
pub static GLOBAL_DOWN: AtomicU64 = AtomicU64::new(0);
pub static DROPPED_LOGS: AtomicU64 = AtomicU64::new(0);

pub fn add_up(bytes: u64) {
    GLOBAL_UP.fetch_add(bytes, Ordering::Relaxed);
}

pub fn add_down(bytes: u64) {
    GLOBAL_DOWN.fetch_add(bytes, Ordering::Relaxed);
}

// ============================================================================
// 活跃连接登记表 (WebUI「域名连接信息」数据源)
//
// 每条 relay 建连时 register() 拿一个 ConnGuard, 断连 (guard drop) 自动注销并把
// 快照压进"最近关闭"环形 buffer。字节数: Mirage 路径在 relay 循环里 live 累加,
// splice/WG 只在关闭时补总量 (它们的 relay 原语只在结束时返回总字节)。
// 全用户态、与 eBPF 无关, lite/网关模式都有数据 (区别于仅 eBPF 的 bpf/tunnels)。
// ============================================================================

// 最近关闭连接环 (WebUI「连接历史」轻量内存版, 无持久化 → 重启清零)。300 条 ≈ 数十 KB,
// 够看"最近谁连过哪"; 真跨重启历史需内嵌存储 (评估后暂不加依赖)。
const CLOSED_RING_CAP: usize = 300;
// 域名/设备统计上限: 满且遇新键时淘汰一条 (域名淘最小流量、设备淘最久未活跃), 防长跑网关
// (数周) 无界增长到数十 MB。与 CLOSED_RING_CAP / fake-ip / DNS 缓存的有界风格一致。
const DOMAIN_STATS_CAP: usize = 4096;
const DEVICE_STATS_CAP: usize = 4096;
static CONN_SEQ: AtomicU64 = AtomicU64::new(1);

/// 单条连接的活跃状态。up/down 是原子, relay 侧无锁累加。
pub struct ConnInfo {
    pub id: u64,
    pub target: String,        // 域名:端口 或 IP:端口
    pub inbound: String,       // 入站 tag
    pub outbound: String,      // 路由选中的出站 tag
    pub proto: &'static str,   // "tcp" / "udp"
    pub process: Option<String>,
    pub source: Option<String>, // 发起方 IP (LAN 设备 / 连接的客户端); None=不适用
    pub user: Option<String>,   // 多用户: 命中的用户名 (服务端 mirage_server); None=不适用 (客户端侧)
    pub matched_rule: Option<String>, // 命中的路由规则标识/名称 (如 "rule#0" / "default"); None=未提供
    pub start: Instant,
    pub up: AtomicU64,
    pub down: AtomicU64,
    cancel_tx: tokio::sync::watch::Sender<bool>,
}

/// API/环形 buffer 用的连接快照 (脱离锁与原子)。
#[derive(Clone, serde::Serialize)]
pub struct ConnSnapshot {
    pub id: u64,
    pub target: String,
    pub inbound: String,
    pub outbound: String,
    pub proto: &'static str,
    pub process: Option<String>,
    pub source: Option<String>,
    pub matched_rule: Option<String>,
    pub age_ms: u128,
    pub up: u64,
    pub down: u64,
    pub closed: bool,
}

fn snapshot(c: &ConnInfo, closed: bool) -> ConnSnapshot {
    ConnSnapshot {
        id: c.id,
        target: c.target.clone(),
        inbound: c.inbound.clone(),
        outbound: c.outbound.clone(),
        proto: c.proto,
        process: c.process.clone(),
        source: c.source.clone(),
        matched_rule: c.matched_rule.clone(),
        age_ms: c.start.elapsed().as_millis(),
        up: c.up.load(Ordering::Relaxed),
        down: c.down.load(Ordering::Relaxed),
        closed,
    }
}

struct Registry {
    live: HashMap<u64, Arc<ConnInfo>>,
    closed: VecDeque<ConnSnapshot>,
}

static REGISTRY: LazyLock<Mutex<Registry>> = LazyLock::new(|| {
    Mutex::new(Registry { live: HashMap::new(), closed: VecDeque::with_capacity(CLOSED_RING_CAP) })
});

/// per-出站累计统计 (WebUI「分流量」)。up/down/conns 累计, 跨连接生命周期存活 ——
/// 连接进登记环会被淘汰, 但累计量不丢。live 数在快照时从 REGISTRY 现算 (不在此存)。
#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
struct OutboundAgg {
    up: u64,
    down: u64,
    conns: u64,
}

static OUTBOUND_STATS: LazyLock<Mutex<HashMap<String, OutboundAgg>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 单个出站的统计快照 (API 用)。
#[derive(Clone, serde::Serialize)]
pub struct OutboundStat {
    pub tag: String,
    pub up: u64,
    pub down: u64,
    pub conns: u64, // 累计连接数
    pub live: u64,  // 当前活跃连接数
}

/// 域名累计统计 (WebUI「域名排行」, 服务端 Admin)。按目标域名/IP 聚合连接数 + 上下行字节,
/// 跨连接生命周期存活。key = target 去掉 :port (IPv6 `[..]` 亦剥)。
#[derive(Default, Clone, serde::Serialize, serde::Deserialize)]
struct DomainAgg {
    conns: u64,
    up: u64,
    down: u64,
}
static DOMAIN_STATS: LazyLock<Mutex<HashMap<String, DomainAgg>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// 单个域名的排行快照。
#[derive(Clone, serde::Serialize)]
pub struct DomainStat {
    pub host: String,
    pub conns: u64,
    pub up: u64,
    pub down: u64,
}

/// per-设备/来源统计 (WebUI 客户端「LAN 设备」/ 服务端「连接的客户端」)。按发起方 IP 聚合。
struct DeviceAgg {
    conns: u64,
    up: u64,
    down: u64,
    last: Instant,
}
static DEVICE_STATS: LazyLock<Mutex<HashMap<String, DeviceAgg>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// per-用户统计 (多用户: mirage_server 按命中的用户名聚合)。conns=累计连接, active=当前活跃。
#[derive(Default)]
struct UserAgg {
    conns: u64,
    up: u64,
    down: u64,
    active: u64,
}
static USER_STATS: LazyLock<Mutex<HashMap<String, UserAgg>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

// ── 统计持久化 (gui.stats_persist_path): 重启保住 WebUI 排行/总量/多用户/屏蔽名单 ────────
// 持久化六部分状态:
// 1. outbound: per-出站聚合 (up/down/conns)
// 2. domain: 域名聚合排行 (up/down/conns)
// 3. device: 设备/来源聚合 (up/down/conns), DeviceAgg.last (Instant) 不可序列化, 落盘丢弃、load 时重置为 now
// 4. user: 多用户累计聚合 (up/down/conns), UserAgg.active 为当前活跃连接数是瞬态, 落盘丢弃、load 时归 0
// 5. global_up / global_down: 全局上/下行字节总量 (AtomicU64)
// 6. blocklist: 服务端按源 IP 屏蔽名单 (HashSet<IpAddr>)
// live 连接 (REGISTRY.live) 与 closed 连接环 (REGISTRY.closed) 为刻意瞬态, 不存。

#[derive(serde::Serialize, serde::Deserialize, Clone, Default)]
struct DevicePersist {
    conns: u64,
    up: u64,
    down: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Default)]
struct UserPersist {
    conns: u64,
    up: u64,
    down: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct PersistedStats {
    #[serde(default)]
    outbound: HashMap<String, OutboundAgg>,
    #[serde(default)]
    domain: HashMap<String, DomainAgg>,
    #[serde(default)]
    device: HashMap<String, DevicePersist>,
    #[serde(default)]
    user: HashMap<String, UserPersist>,
    #[serde(default)]
    global_up: u64,
    #[serde(default)]
    global_down: u64,
    #[serde(default)]
    blocklist: Vec<std::net::IpAddr>,
    #[serde(default)]
    user_quota: HashMap<String, crate::proxy::user_limits::UserQuotaPersist>,
}

/// 串行化落盘: 周期落盘与关服落盘可能并发写同一个 .tmp → 文件交错损坏。
/// 加一把全局锁串行化落盘 (参照 src/dns/fake_ip.rs ~19-25)。
static STATS_FLUSH_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// 当前活跃的统计持久化路径 (None = 未启用持久化)。
static STATS_PERSIST_PATH: LazyLock<std::sync::RwLock<Option<String>>> =
    LazyLock::new(|| std::sync::RwLock::new(None));

/// 设置持久化路径 (供启动或测试配置)。
pub fn set_persist_path(path: &str) {
    let mut lock = STATS_PERSIST_PATH.write().unwrap_or_else(|e| e.into_inner());
    *lock = Some(path.to_string());
}

/// 重置持久化路径 (测试清理用)。
pub fn reset_persist_path() {
    let mut lock = STATS_PERSIST_PATH.write().unwrap_or_else(|e| e.into_inner());
    *lock = None;
}

/// 若已配置持久化路径, 立即落盘 (供屏蔽/解封等关键状态变更立即持久化)。
pub fn flush_current() {
    let path = {
        let lock = STATS_PERSIST_PATH.read().unwrap_or_else(|e| e.into_inner());
        lock.clone()
    };
    if let Some(p) = path {
        flush_stats(&p);
    }
}

/// 启动时从持久化文件恢复各聚合表、全局总量与屏蔽名单。best-effort: 文件缺失/损坏则空启动 (仅 warn)。
/// 向后兼容: 旧版文件缺失 user/global/blocklist 字段时, 自动取 default 正常启动。
pub fn load_stats(path: &str) {
    set_persist_path(path);
    let content = match std::fs::read_to_string(path) {
        Ok(c) => c,
        Err(_) => return, // 首次运行无文件, 正常
    };
    let parsed: PersistedStats = match serde_json::from_str(&content) {
        Ok(p) => p,
        Err(e) => {
            tracing::warn!("[STATS] failed to parse persist file {} ({}), starting empty", path, e);
            return;
        }
    };
    let now = Instant::now();
    *OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner()) = parsed.outbound;
    *DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner()) = parsed.domain;
    let mut dev = DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner());
    *dev = parsed
        .device
        .into_iter()
        .map(|(k, v)| (k, DeviceAgg { conns: v.conns, up: v.up, down: v.down, last: now }))
        .collect();
    let mut us = USER_STATS.lock().unwrap_or_else(|e| e.into_inner());
    *us = parsed
        .user
        .into_iter()
        .map(|(k, v)| (k, UserAgg { conns: v.conns, up: v.up, down: v.down, active: 0 }))
        .collect();
    GLOBAL_UP.store(parsed.global_up, Ordering::Relaxed);
    GLOBAL_DOWN.store(parsed.global_down, Ordering::Relaxed);
    crate::proxy::user_limits::restore_persisted_quotas(parsed.user_quota);
    crate::blocklist::restore_all(parsed.blocklist);
    tracing::info!("[STATS] restored statistics from {} (domain/device/outbound/user tables, global traffic, blocklist, user quotas)", path);
}

/// 落盘聚合表、全局总量与屏蔽名单。先以 0600 写 .tmp 再原子 rename。
/// 全程持全局锁串行化, 避免并发 flush 撕裂临时文件。best-effort, 失败仅 warn (下轮重试)。
pub fn flush_stats(path: &str) {
    set_persist_path(path);
    let _flush_guard = STATS_FLUSH_LOCK.lock().unwrap_or_else(|e| e.into_inner());

    let snap = PersistedStats {
        outbound: OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        domain: DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        device: DEVICE_STATS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), DevicePersist { conns: v.conns, up: v.up, down: v.down }))
            .collect(),
        user: USER_STATS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(k, v)| (k.clone(), UserPersist { conns: v.conns, up: v.up, down: v.down }))
            .collect(),
        global_up: GLOBAL_UP.load(Ordering::Relaxed),
        global_down: GLOBAL_DOWN.load(Ordering::Relaxed),
        blocklist: crate::blocklist::all_ips(),
        user_quota: crate::proxy::user_limits::export_persisted_quotas(),
    };
    let json = match serde_json::to_string(&snap) {
        Ok(j) => j,
        Err(e) => {
            tracing::warn!("[STATS] failed to serialize: {}", e);
            return;
        }
    };
    if let Some(parent) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    // 软链接: 写到其指向的真实文件旁再 rename 到真实路径, 保持软链接本身不变 (同 atomic_write_config)。
    let resolved = std::fs::canonicalize(path)
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string());
    let path: &str = &resolved;
    let tmp = format!("{path}.tmp");

    #[cfg(unix)]
    let mode: u32 = 0o600;

    let write_res: std::io::Result<()> = (|| {
        #[cfg(unix)]
        {
            use std::fs::OpenOptions;
            use std::os::unix::fs::OpenOptionsExt;
            use std::os::unix::fs::PermissionsExt;
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(mode)
                .open(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.flush()?;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(mode));
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)?;
            // rename 后尽力对父目录 fsync (失败忽略, 仅 unix)
            if let Some(parent) = std::path::Path::new(path).parent() {
                let parent_path = if parent.as_os_str().is_empty() {
                    std::path::Path::new(".")
                } else {
                    parent
                };
                if let Ok(dir) = std::fs::File::open(parent_path) {
                    let _ = dir.sync_all();
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.flush()?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, path)?;
            Ok(())
        }
    })();

    if let Err(e) = write_res {
        tracing::warn!("[STATS] failed to write persist file {}: {}", path, e);
        let _ = std::fs::remove_file(&tmp);
    }
}

/// 单个设备/来源快照。
#[derive(Clone, serde::Serialize)]
pub struct DeviceStat {
    pub ip: String,
    pub conns: u64,
    pub up: u64,
    pub down: u64,
    pub idle_ms: u128, // 距上次新建连接 (越小越活跃)
}

/// "host:port" 取 host (剥 :port; IPv6 字面量 "[::1]:443" → "[::1]")。
fn target_host(target: &str) -> String {
    if let Some(end) = target.rfind(']') {
        // IPv6 字面量: 取到 ] 为止 (含), 丢弃后面的 :port
        return target[..=end].to_string();
    }
    match target.rsplit_once(':') {
        Some((h, _)) if !h.is_empty() => h.to_string(),
        _ => target.to_string(),
    }
}

/// 归一目标主机名用于按目标断开匹配: 去空白、剥 `:port`、去外层 `[..]`、去尾点并转小写。
fn normalize_host_for_match(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let host = if trimmed.starts_with('[') {
        target_host(trimmed)
    } else if trimmed.matches(':').count() == 1 {
        // host:port 形态才剥端口; 裸 IPv6 (多个冒号) 完整保留
        target_host(trimmed)
    } else {
        trimmed.to_string()
    };
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

/// relay 侧无锁累加字节的句柄 (Arc 克隆, 可 move 进各方向的 async 块)。
#[derive(Clone)]
pub struct ConnCounter(Arc<ConnInfo>);

impl ConnCounter {
    pub fn up(&self, n: u64) {
        self.0.up.fetch_add(n, Ordering::Relaxed);
    }
    pub fn down(&self, n: u64) {
        self.0.down.fetch_add(n, Ordering::Relaxed);
    }

    /// 当前累计上/下行字节 (测试/观测用, 无锁读)。
    pub fn bytes(&self) -> (u64, u64) {
        (self.0.up.load(Ordering::Relaxed), self.0.down.load(Ordering::Relaxed))
    }
}

/// 连接生命周期 RAII 句柄: drop 时从活跃表移除并压进最近关闭环。
pub struct ConnGuard(Arc<ConnInfo>);

impl ConnGuard {
    pub fn id(&self) -> u64 {
        self.0.id
    }

    pub fn counter(&self) -> ConnCounter {
        ConnCounter(self.0.clone())
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.cancel_tx.borrow()
    }

    /// 订阅该连接的取消信号 (`watch::Receiver<bool>`)，供 `tokio::select!` 监听。
    pub fn cancel_rx(&self) -> tokio::sync::watch::Receiver<bool> {
        self.0.cancel_tx.subscribe()
    }

    /// 异步等待该连接被取消；若在 await 前已被取消则立即返回（无丢唤醒）。
    pub async fn cancelled(&self) {
        let mut rx = self.cancel_rx();
        let _ = rx.wait_for(|&v| v).await;
    }

    /// 触发该连接的取消信号。
    pub fn cancel(&self) {
        let _ = self.0.cancel_tx.send_replace(true);
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
        reg.live.remove(&self.0.id);
        let snap = snapshot(&self.0, true);
        if reg.closed.len() >= CLOSED_RING_CAP {
            reg.closed.pop_front();
        }
        reg.closed.push_back(snap);
        drop(reg);
        // per-出站累计字节 (连接终态才有 splice/WG 的最终量; Mirage 的 live 累加也在此定格)。
        let up = self.0.up.load(Ordering::Relaxed);
        let down = self.0.down.load(Ordering::Relaxed);
        let mut os = OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner());
        let agg = os.entry(self.0.outbound.clone()).or_default();
        agg.up += up;
        agg.down += down;
        drop(os);
        // per-域名累计字节 (域名排行)。
        let mut ds = DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner());
        let host = target_host(&self.0.target);
        if !ds.contains_key(&host) && ds.len() >= DOMAIN_STATS_CAP {
            // 满 + 新域名: 淘汰流量最小的一条 (保留头部排行)。
            if let Some(k) = ds.iter().min_by_key(|(_, a)| a.up + a.down).map(|(k, _)| k.clone()) {
                ds.remove(&k);
            }
        }
        let d = ds.entry(host).or_default();
        d.up += up;
        d.down += down;
        drop(ds);
        // per-设备/来源累计字节。
        if let Some(src) = &self.0.source {
            let mut dev = DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(e) = dev.get_mut(src) {
                e.up += up;
                e.down += down;
            }
        }
        // per-用户累计字节 + 活跃 -1 (连接终态定格)。
        if let Some(u) = &self.0.user {
            let mut us = USER_STATS.lock().unwrap_or_else(|e| e.into_inner());
            let e = us.entry(u.clone()).or_default();
            e.up += up;
            e.down += down;
            e.active = e.active.saturating_sub(1);
        }
    }
}

/// 登记一条新连接, 返回生命周期句柄 (drop 即注销)。
/// `source` = 发起方 IP (客户端: LAN 设备; 服务端: 连接的客户端); None = 不适用/未知。
pub fn register(
    target: String,
    inbound: String,
    outbound: String,
    proto: &'static str,
    process: Option<String>,
    source: Option<String>,
    user: Option<String>,
) -> ConnGuard {
    register_with_rule(target, inbound, outbound, proto, process, source, user, None)
}

/// 登记一条新连接并记录命中的路由规则标识/名称 (如 `"rule#0"` 或 `"default"`)。
#[allow(clippy::too_many_arguments)]
pub fn register_with_rule(
    target: String,
    inbound: String,
    outbound: String,
    proto: &'static str,
    process: Option<String>,
    source: Option<String>,
    user: Option<String>,
    matched_rule: Option<String>,
) -> ConnGuard {
    let id = CONN_SEQ.fetch_add(1, Ordering::Relaxed);
    let (cancel_tx, _cancel_rx) = tokio::sync::watch::channel(false);
    let info = Arc::new(ConnInfo {
        id,
        target,
        inbound,
        outbound,
        proto,
        process,
        source,
        user,
        matched_rule,
        start: Instant::now(),
        up: AtomicU64::new(0),
        down: AtomicU64::new(0),
        cancel_tx,
    });
    // per-出站累计连接数 +1 (登记即计, 与字节在 drop 时补齐)。
    OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner())
        .entry(info.outbound.clone()).or_default().conns += 1;
    // per-域名累计连接数 +1 (域名排行)。
    let host = target_host(&info.target);
    {
        let mut ds = DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner());
        if !ds.contains_key(&host) && ds.len() >= DOMAIN_STATS_CAP {
            // 满 + 新域名: 淘汰流量/连接数最小的一条 (保留头部排行)。
            if let Some(k) = ds.iter().min_by_key(|(_, a)| (a.up + a.down, a.conns)).map(|(k, _)| k.clone()) {
                ds.remove(&k);
            }
        }
        ds.entry(host).or_default().conns += 1;
    }
    // per-设备/来源累计连接数 +1 + 刷新 last (LAN 设备 / 连接的客户端)。
    if let Some(src) = &info.source {
        let mut dev = DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner());
        if !dev.contains_key(src) && dev.len() >= DEVICE_STATS_CAP {
            // 满 + 新设备/源: 淘汰最久未活跃的一条。
            if let Some(k) = dev.iter().min_by_key(|(_, a)| a.last).map(|(k, _)| k.clone()) {
                dev.remove(&k);
            }
        }
        let e = dev.entry(src.clone()).or_insert_with(|| DeviceAgg { conns: 0, up: 0, down: 0, last: Instant::now() });
        e.conns += 1;
        e.last = Instant::now();
    }
    // per-用户累计连接数 +1 + 活跃 +1 (多用户: 按命中的用户名聚合)。
    if let Some(u) = &info.user {
        let mut us = USER_STATS.lock().unwrap_or_else(|e| e.into_inner());
        let e = us.entry(u.clone()).or_default();
        e.conns += 1;
        e.active += 1;
    }
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).live.insert(id, info.clone());
    ConnGuard(info)
}

/// per-用户统计快照 (多用户): 按累计流量降序。**只含 name + 用量, 无 password** (供 /api/users)。
#[derive(serde::Serialize)]
pub struct UserStat {
    pub name: String,
    pub conns: u64,
    pub up: u64,
    pub down: u64,
    pub active: u64,
}

/// per-用户统计快照 (累计流量降序)。API 会把 config 里存在但尚无流量的用户也补进来 (active/up/down=0)。
pub fn user_stats() -> Vec<UserStat> {
    let us = USER_STATS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<UserStat> = us.iter().map(|(name, a)| UserStat {
        name: name.clone(), conns: a.conns, up: a.up, down: a.down, active: a.active,
    }).collect();
    out.sort_by_key(|s| std::cmp::Reverse(s.up + s.down));
    out
}

/// 设备/来源统计快照: 按活跃度 (idle 升序 = 最近活跃在前)。
pub fn device_stats() -> Vec<DeviceStat> {
    let dev = DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<DeviceStat> = dev.iter().map(|(ip, a)| DeviceStat {
        ip: ip.clone(), conns: a.conns, up: a.up, down: a.down, idle_ms: a.last.elapsed().as_millis(),
    }).collect();
    out.sort_by_key(|d| d.idle_ms);
    out
}

/// 域名排行快照: 按累计流量降序 top-N (n<=0 = 全部)。
pub fn domain_stats(limit: usize) -> Vec<DomainStat> {
    let ds = DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<DomainStat> = ds.iter().map(|(h, a)| DomainStat {
        host: h.clone(), conns: a.conns, up: a.up, down: a.down,
    }).collect();
    out.sort_by(|a, b| (b.up + b.down).cmp(&(a.up + a.down)).then(b.conns.cmp(&a.conns)));
    if limit > 0 { out.truncate(limit); }
    out
}

/// per-出站统计快照 (累计 up/down/conns + 当前活跃 live)。live 从活跃登记表现算。
pub fn outbound_stats() -> Vec<OutboundStat> {
    // 现算每个出站的活跃连接数。
    let mut live: HashMap<String, u64> = HashMap::new();
    {
        let reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
        for c in reg.live.values() {
            *live.entry(c.outbound.clone()).or_insert(0) += 1;
        }
    }
    let os = OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner());
    let mut out: Vec<OutboundStat> = os.iter().map(|(tag, a)| OutboundStat {
        tag: tag.clone(),
        up: a.up,
        down: a.down,
        conns: a.conns,
        live: live.get(tag).copied().unwrap_or(0),
    }).collect();
    // 累计流量降序 (大头在前)。
    out.sort_by(|a, b| (b.up + b.down).cmp(&(a.up + a.down)).then(a.tag.cmp(&b.tag)));
    out
}

/// (活跃连接快照, 最近关闭快照)。活跃按 id 升序 (稳定展示)。
pub fn conn_snapshots() -> (Vec<ConnSnapshot>, Vec<ConnSnapshot>) {
    let reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    let mut live: Vec<ConnSnapshot> = reg.live.values().map(|c| snapshot(c, false)).collect();
    live.sort_by_key(|s| s.id);
    let closed: Vec<ConnSnapshot> = reg.closed.iter().cloned().collect();
    (live, closed)
}

/// 当前活跃连接数 (供 overview 卡片, 替换此前硬编码的 0)。
pub fn live_conn_count() -> usize {
    REGISTRY.lock().unwrap_or_else(|e| e.into_inner()).live.len()
}

/// 按连接 ID 触发单条活跃连接的取消信号；找到并通知返回 `true`，连接不存在返回 `false`。
pub fn cancel_connection(id: u64) -> bool {
    let reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(info) = reg.live.get(&id) {
        let _ = info.cancel_tx.send_replace(true);
        true
    } else {
        false
    }
}

/// 按目标主机名（不区分大小写、容忍尾点/IPv6 方括号/可选端口）取消所有匹配的活跃连接，返回命中数量。
pub fn cancel_connections_by_target(host: &str) -> usize {
    let want = normalize_host_for_match(host);
    if want.is_empty() {
        return 0;
    }
    let reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    let mut cancelled = 0usize;
    for info in reg.live.values() {
        if normalize_host_for_match(&target_host(&info.target)) == want {
            let _ = info.cancel_tx.send_replace(true);
            cancelled += 1;
        }
    }
    cancelled
}

/// 取消当前所有活跃连接，返回触发取消的连接总数。
pub fn cancel_all_connections() -> usize {
    let reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    let mut cancelled = 0usize;
    for info in reg.live.values() {
        let _ = info.cancel_tx.send_replace(true);
        cancelled += 1;
    }
    cancelled
}

#[derive(Clone)]
pub struct MemoryWriter {
    tx: std::sync::mpsc::SyncSender<String>,
    buffer: Arc<Mutex<VecDeque<(u64, String)>>>,
}

impl Default for MemoryWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryWriter {
    pub fn new() -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel(1000);
        // (seq, line): seq 单调递增, 供游标增量拉取 (契约 §10 P2, 免每 2s 全量传日志)。
        let buffer = Arc::new(Mutex::new(VecDeque::<(u64, String)>::with_capacity(500)));
        let bg_buf = buffer.clone();

        std::thread::spawn(move || {
            let mut seq: u64 = 0;
            while let Ok(s) = rx.recv() {
                let mut q = bg_buf.lock().unwrap_or_else(|e| e.into_inner());
                if q.len() >= 500 {
                    q.pop_front();
                }
                seq += 1;
                q.push_back((seq, s));
            }
        });

        Self {
            tx,
            buffer,
        }
    }

    /// 全量当前缓冲 (向后兼容; 内置 WebUI 用)。
    pub fn get_logs(&self) -> Vec<String> {
        let q = self.buffer.lock().unwrap_or_else(|e| e.into_inner());
        q.iter().map(|(_, s)| s.clone()).collect()
    }

    /// 游标增量: 返回 seq > `after` 的行 (至多 `limit` 条) + 新游标 (末行 seq)。无新行则游标推到
    /// 当前 max (让客户端越过已被 500-cap 淘汰的旧行, 不卡死)。首次传 after=0 即拿最近全量。
    pub fn get_logs_after(&self, after: u64, limit: usize) -> (Vec<String>, u64) {
        let q = self.buffer.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        let mut cursor = after;
        for (seq, line) in q.iter() {
            if *seq > after {
                out.push(line.clone());
                cursor = *seq;
                if out.len() >= limit {
                    break;
                }
            }
        }
        if out.is_empty() {
            if let Some((max, _)) = q.back() {
                cursor = (*max).max(after);
            }
        }
        (out, cursor)
    }
}

impl Write for MemoryWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let s = String::from_utf8(buf.to_vec())
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        if s.trim().is_empty() {
            return Ok(buf.len());
        }
        
        if self.tx.try_send(s).is_err() {
            DROPPED_LOGS.fetch_add(1, Ordering::Relaxed);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

lazy_static::lazy_static! {
    pub static ref GLOBAL_LOGGER: MemoryWriter = MemoryWriter::new();
}

/// 单个日志文件超过此大小即滚动 (rotate)。
const LOG_ROTATE_BYTES: u64 = 10 * 1024 * 1024; // 10 MB
/// 保留的历史归档数 (server.log.1.gz ... server.log.N.gz), 超出的最老归档删除。
/// 归档经 gzip 压缩 (日志约 10:1), 10 份 ≈ 磁盘 ~10MB。
const LOG_KEEP_ARCHIVES: usize = 10;

/// 在 `path` 后接 `.{i}.gz` 生成归档名 (不改变原扩展名, 便于 `ls server.log*`)。
fn archive_name(path: &std::path::Path, i: usize) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{}.gz", i));
    std::path::PathBuf::from(s)
}

/// 以追加模式打开日志文件; unix 上新建为 0600, 已存在的旧文件 (历史 0644) 也收紧为 0600。
/// 日志含客户端源 IP、访问域名等, 不应对同机其他账户可读。
fn open_log_append(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600);
        let f = opts.open(path)?;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        Ok(f)
    }
    #[cfg(not(unix))]
    {
        opts.open(path)
    }
}

/// gzip 压缩 src → dst (纯 Rust flate2/miniz_oxide, 无外部 gzip 依赖)。
fn gzip_file(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    let input = std::fs::File::open(src)?;
    let mut reader = std::io::BufReader::new(input);
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let output = opts.open(dst)?;
    let mut encoder = flate2::write::GzEncoder::new(output, flate2::Compression::default());
    std::io::copy(&mut reader, &mut encoder)?;
    encoder.finish()?;
    Ok(())
}

struct RotatingFile {
    path: std::path::PathBuf,
    file: std::fs::File,
    written: u64,
    rotate_at: u64,
    keep_archives: usize,
}

impl RotatingFile {
    /// 滚动: 归档号后移 (.i.gz→.(i+1).gz, 删最老), 当前日志改名为临时文件后重开一个新的,
    /// 再在后台线程 gzip 临时文件为 .1.gz。压缩在后台跑, 不阻塞日志写入热路径。
    /// 全程 best-effort: 任一步失败只 eprintln, 绝不让日志写入本身失败。
    fn rotate(&mut self) {
        let _ = self.file.flush();
        let path = self.path.clone();

        // 1. 删最老归档
        let _ = std::fs::remove_file(archive_name(&path, self.keep_archives));
        // 2. .i.gz → .(i+1).gz (从高到低, 避免覆盖)
        for i in (1..self.keep_archives).rev() {
            let from = archive_name(&path, i);
            if from.exists() {
                let _ = std::fs::rename(&from, archive_name(&path, i + 1));
            }
        }
        // 3. 当前日志 → 唯一临时名 (纳秒后缀防并发/未压缩完的碰撞), 再重开新日志
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let mut pending = path.as_os_str().to_owned();
        pending.push(format!(".{}.pending", nanos));
        let pending = std::path::PathBuf::from(pending);

        if std::fs::rename(&path, &pending).is_err() {
            // 改名失败 (罕见): 放弃本次滚动, 继续用当前文件, 下次再试。
            self.written = 0; // 复位避免每条日志都重试滚动刷屏
            return;
        }
        match open_log_append(&path) {
            Ok(f) => {
                self.file = f;
                self.written = 0;
            }
            Err(e) => {
                // 重开失败: 尽量把 pending 改回原名保住写入, 否则后续写入会丢。
                eprintln!("[log-rotate] reopen {} failed: {}", path.display(), e);
                let _ = std::fs::rename(&pending, &path);
                return;
            }
        }
        // 4. 后台压缩 pending → .1.gz, 完成后删 pending
        let target = archive_name(&path, 1);
        std::thread::spawn(move || {
            if let Err(e) = gzip_file(&pending, &target) {
                eprintln!("[log-rotate] gzip {} failed: {}", pending.display(), e);
            }
            let _ = std::fs::remove_file(&pending);
        });
    }
}

/// 磁盘日志写入器 (带按大小自动滚动 + gzip 压缩归档)。
/// 用 Arc<Mutex<RotatingFile>> 支持 Clone (每次 tracing 事件触发都要 make_writer,
/// 要能廉价 clone). Mutex 保证多线程 append 不错乱且滚动串行化。
/// config.log_file 设了才会实例化。
#[derive(Clone)]
pub struct FileLogger(std::sync::Arc<std::sync::Mutex<RotatingFile>>);

impl FileLogger {
    /// 打开 (append 模式) 并按当前文件大小初始化已写字节数 —— 重启后接着已有大文件
    /// 也能及时滚动, 不会等重新累积 10MB。
    pub fn new(path: impl Into<std::path::PathBuf>) -> std::io::Result<Self> {
        Self::with_rotate_bytes(path, LOG_ROTATE_BYTES)
    }

    /// 用显式滚动阈值 (MB) 与归档保留数构造。0/None 退回默认。
    pub fn with_settings(
        path: impl Into<std::path::PathBuf>,
        rotate_mb: Option<u64>,
        keep_archives: Option<usize>,
    ) -> std::io::Result<Self> {
        let rotate_at = match rotate_mb {
            Some(mb) if mb > 0 => mb * 1024 * 1024,
            _ => LOG_ROTATE_BYTES,
        };
        let fl = Self::with_rotate_bytes(path, rotate_at)?;
        if let Some(keep) = keep_archives {
            fl.0.lock().unwrap_or_else(|e| e.into_inner()).keep_archives = keep;
        }
        Ok(fl)
    }

    fn with_rotate_bytes(path: impl Into<std::path::PathBuf>, rotate_at: u64) -> std::io::Result<Self> {
        let path = path.into();
        let file = open_log_append(&path)?;
        let written = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self(std::sync::Arc::new(std::sync::Mutex::new(RotatingFile {
            path,
            file,
            written,
            rotate_at,
            keep_archives: LOG_KEEP_ARCHIVES,
        }))))
    }
}

impl std::io::Write for FileLogger {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.file.write_all(buf)?;
        g.written += buf.len() as u64;
        if g.written >= g.rotate_at {
            g.rotate();
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).file.flush()
    }
}

use tokio::io::{AsyncRead, ReadBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct MonitoredReader<R> {
    inner: R,
    is_up: bool,
}

impl<R> MonitoredReader<R> {
    pub fn new(inner: R, is_up: bool) -> Self {
        Self { inner, is_up }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for MonitoredReader<R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        let after = buf.filled().len();
        
        let read_bytes = (after - before) as u64;
        if read_bytes > 0 {
            if self.is_up {
                add_up(read_bytes);
            } else {
                add_down(read_bytes);
            }
        }
        res
    }
}

#[cfg(test)]
mod log_rotate_tests {
    use super::*;
    use std::io::{Read, Write};

    fn tmp_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("mirage_logtest_{}_{}", nanos, name))
    }

    /// 轮询等待 gz 归档写全并成功解压 (背景压缩线程完成), 返回其明文。超时 panic。
    fn wait_read_gz(path: &std::path::Path) -> String {
        for _ in 0..60 {
            if path.exists() {
                if let Ok(f) = std::fs::File::open(path) {
                    let mut dec = flate2::read::GzDecoder::new(f);
                    let mut s = String::new();
                    if dec.read_to_string(&mut s).is_ok() && !s.is_empty() {
                        return s;
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        panic!("timed out waiting for gz archive {}", path.display());
    }

    #[test]
    fn archive_name_format() {
        let p = std::path::Path::new("/var/log/mirage/server.log");
        assert_eq!(archive_name(p, 1), std::path::PathBuf::from("/var/log/mirage/server.log.1.gz"));
        assert_eq!(archive_name(p, 10), std::path::PathBuf::from("/var/log/mirage/server.log.10.gz"));
    }

    #[cfg(unix)]
    #[test]
    fn log_files_created_0600_and_legacy_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        // 新建日志: 0600
        let log = tmp_path("perm.log");
        drop(open_log_append(&log).unwrap());
        assert_eq!(mode(&log), 0o600);
        // 历史 0644 日志: 打开即收紧
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();
        drop(open_log_append(&log).unwrap());
        assert_eq!(mode(&log), 0o600);
        // 压缩归档: 0600
        let gz = tmp_path("perm.log.1.gz");
        gzip_file(&log, &gz).unwrap();
        assert_eq!(mode(&gz), 0o600);
        let _ = std::fs::remove_file(&log);
        let _ = std::fs::remove_file(&gz);
    }

    #[test]
    fn gzip_roundtrip() {
        let src = tmp_path("src.txt");
        let dst = tmp_path("src.txt.gz");
        std::fs::write(&src, b"hello mirage log rotation\n").unwrap();
        gzip_file(&src, &dst).unwrap();
        assert_eq!(wait_read_gz(&dst), "hello mirage log rotation\n");
        let _ = std::fs::remove_file(&src);
        let _ = std::fs::remove_file(&dst);
    }

    #[test]
    fn rotation_compresses_and_resets() {
        let log = tmp_path("server.log");
        let mut fl = FileLogger::with_rotate_bytes(&log, 1024).unwrap();

        // 单次大写 (>1024) 触发滚动: 写在旧文件后 rotate → 归档含它、当前文件重置为空
        let first = "FIRST-BATCH-".repeat(200); // ~2400B > 1024
        fl.write_all(first.as_bytes()).unwrap();
        // 滚动后写第二批到新文件
        fl.write_all(b"SECOND-ONLY\n").unwrap();
        fl.flush().unwrap();

        // 归档 .1.gz 应含第一批
        let archived = wait_read_gz(&archive_name(&log, 1));
        assert!(archived.contains("FIRST-BATCH"), "归档应含滚动前日志");

        // 当前 log 应是新文件: 含第二批, 不含已归档内容
        let current = std::fs::read_to_string(&log).unwrap();
        assert!(current.contains("SECOND-ONLY"), "新日志应含滚动后写入");
        assert!(!current.contains("FIRST-BATCH"), "新日志不应含已归档内容");

        let _ = std::fs::remove_file(&log);
        let _ = std::fs::remove_file(archive_name(&log, 1));
    }

    #[test]
    fn second_rotation_shifts_archives() {
        let log = tmp_path("app.log");
        let big = "X".repeat(2048);
        let mut fl = FileLogger::with_rotate_bytes(&log, 1024).unwrap();

        // 第一次滚动 → .1.gz (含 AAA)
        fl.write_all(b"AAA-marker ").unwrap();
        fl.write_all(big.as_bytes()).unwrap();
        fl.flush().unwrap();
        let first_archive = wait_read_gz(&archive_name(&log, 1)); // 等第一次压缩完成后再触发第二次
        assert!(first_archive.contains("AAA-marker"));

        // 第二次滚动 → 原 .1.gz 移到 .2.gz, 新 .1.gz (含 BBB)
        fl.write_all(b"BBB-marker ").unwrap();
        fl.write_all(big.as_bytes()).unwrap();
        fl.flush().unwrap();

        // .2.gz = 第一批 (AAA), .1.gz = 第二批 (BBB)
        assert!(wait_read_gz(&archive_name(&log, 2)).contains("AAA-marker"), ".2.gz 应是移位后的第一批");
        assert!(wait_read_gz(&archive_name(&log, 1)).contains("BBB-marker"), ".1.gz 应是最新第二批");

        for p in [log.clone(), archive_name(&log, 1), archive_name(&log, 2)] {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod conn_registry_tests {
    use super::*;

    // REGISTRY 是进程全局单例; 两个测试并行会互相扰动活跃计数, 用锁串行化。
    pub(super) static TEST_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn register_count_counter_and_drop_to_closed_ring() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let base_live = live_conn_count();

        let g1 = register("example.com:443".into(), "socks".into(), "proxy".into(), "tcp", Some("curl".into()), Some("192.168.1.5".into()), Some("alice".into()));
        let g2 = register("1.1.1.1:80".into(), "tproxy".into(), "direct".into(), "tcp", None, None, None);
        assert_eq!(live_conn_count(), base_live + 2);

        // 无锁累加
        g1.counter().up(100);
        g1.counter().down(250);

        let (active, _) = conn_snapshots();
        let s1 = active.iter().find(|s| s.id == g1.0.id).expect("g1 在活跃表");
        assert_eq!((s1.up, s1.down), (100, 250));
        assert_eq!(s1.target, "example.com:443");
        assert_eq!(s1.outbound, "proxy");
        assert_eq!(s1.process.as_deref(), Some("curl"));
        assert!(!s1.closed);
        // 活跃按 id 升序
        let ids: Vec<u64> = active.iter().map(|s| s.id).collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);

        let g1_id = g1.0.id;
        drop(g1);
        assert_eq!(live_conn_count(), base_live + 1); // g2 仍活跃

        // g1 进最近关闭环, closed=true, 保留最终字节
        let (_, closed) = conn_snapshots();
        let c1 = closed.iter().find(|s| s.id == g1_id).expect("g1 入最近关闭环");
        assert!(c1.closed);
        assert_eq!((c1.up, c1.down), (100, 250));

        drop(g2);
        assert_eq!(live_conn_count(), base_live);
    }

    #[test]
    fn closed_ring_capped() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 连开连关多于容量, 环长不超过 CLOSED_RING_CAP。
        for i in 0..(CLOSED_RING_CAP + 20) {
            let g = register(format!("h{i}:1"), "in".into(), "out".into(), "tcp", None, None, None);
            drop(g);
        }
        let (_, closed) = conn_snapshots();
        assert!(closed.len() <= CLOSED_RING_CAP, "closed ring 超容量: {}", closed.len());
    }

    #[test]
    fn domain_stats_capped() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // 预填或登记多于 DOMAIN_STATS_CAP 个唯一域名
        {
            let mut ds = DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner());
            ds.clear();
            for i in 0..DOMAIN_STATS_CAP {
                ds.insert(format!("domain-{i}.example.com"), DomainAgg { conns: 1, up: 10, down: 10 });
            }
            assert_eq!(ds.len(), DOMAIN_STATS_CAP);
        }
        // 再 register 新域名, 触发淘汰
        let g = register("new-domain-overflow.example.com:443".into(), "in".into(), "out".into(), "tcp", None, None, None);
        {
            let ds = DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner());
            assert_eq!(ds.len(), DOMAIN_STATS_CAP, "满后注册新域名仍保持 DOMAIN_STATS_CAP 上限");
            assert!(ds.contains_key("new-domain-overflow.example.com"), "新域名应被记录");
        }
        drop(g);
        // 清掉灌入的 4096 条假数据, 免得污染其它读域名统计的测试。
        DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    // 多用户 per-user 统计: 用唯一 user 名避免与其它测试共享全局 USER_STATS 污染。
    #[test]
    fn user_stats_accumulates_bytes_and_active() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let uname = "p1-multiuser-test-user";
        let g = register("t:443".into(), "in".into(), "out".into(), "tcp", None, Some("9.9.9.9".into()), Some(uname.into()));
        // 活跃期: active >= 1, 字节累加。
        g.counter().up(500);
        g.counter().down(1500);
        let mid = user_stats();
        let s = mid.iter().find(|s| s.name == uname).expect("活跃期应在 user_stats");
        assert!(s.active >= 1, "活跃连接 active>=1");
        assert!(s.conns >= 1, "累计连接 conns>=1");
        drop(g); // 终态: 字节定格, active -1。
        let after = user_stats();
        let s2 = after.iter().find(|s| s.name == uname).expect("终态仍在 (累计量保留)");
        assert_eq!((s2.up, s2.down), (500, 1500), "per-user 字节定格");
        assert_eq!(s2.active, s.active - 1, "drop 后 active 减 1");
    }

    #[test]
    fn matched_rule_recorded_in_live_and_closed_snapshots() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let g = register_with_rule(
            "api.example.com:443".into(),
            "mixed".into(),
            "proxy".into(),
            "tcp",
            Some("Safari".into()),
            Some("127.0.0.1".into()),
            None,
            Some("rule#2".into()),
        );
        let id = g.id();
        let (live, _) = conn_snapshots();
        let snap = live.iter().find(|s| s.id == id).expect("live snapshot present");
        assert_eq!(snap.matched_rule.as_deref(), Some("rule#2"));
        drop(g);

        let (_, closed) = conn_snapshots();
        let csnap = closed.iter().find(|s| s.id == id).expect("closed snapshot present");
        assert_eq!(csnap.matched_rule.as_deref(), Some("rule#2"));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // 测试序列化锁, 避免并发单测读写全局 REGISTRY 互相干扰
    async fn cancel_connection_by_id_target_and_all() {
        let _serial = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let g1 = register_with_rule(
            "api.example.com:443".into(),
            "mixed".into(),
            "proxy".into(),
            "tcp",
            None,
            None,
            None,
            Some("default".into()),
        );
        let g2 = register_with_rule(
            "API.EXAMPLE.COM:8443".into(),
            "mixed".into(),
            "proxy".into(),
            "tcp",
            None,
            None,
            None,
            Some("rule#0".into()),
        );
        let g3 = register_with_rule(
            "[2001:db8::10]:443".into(),
            "mixed".into(),
            "direct".into(),
            "tcp",
            None,
            None,
            None,
            Some("rule#1".into()),
        );

        assert!(!g1.is_cancelled());
        assert!(!cancel_connection(u64::MAX));
        assert!(cancel_connection(g1.id()));
        assert!(g1.is_cancelled());
        tokio::time::timeout(std::time::Duration::from_millis(100), g1.cancelled())
            .await
            .expect("already cancelled future must resolve immediately");

        // Empty target cancels nothing
        assert_eq!(cancel_connections_by_target("   "), 0);
        // Case-insensitive host match cancels both g1 and g2 (not g3)
        assert_eq!(cancel_connections_by_target("api.example.com."), 2);
        assert!(g2.is_cancelled());
        assert!(!g3.is_cancelled());

        // IPv6 match without brackets
        assert_eq!(cancel_connections_by_target("2001:db8::10"), 1);
        assert!(g3.is_cancelled());

        // cancel_all_connections covers all remaining live entries and wakes active subscribers
        let g4 = register("other.example.com:80".into(), "mixed".into(), "direct".into(), "tcp", None, None, None);
        let mut rx4 = g4.cancel_rx();
        let waiter = tokio::spawn(async move {
            rx4.wait_for(|&v| v).await.is_ok()
        });
        let total = cancel_all_connections();
        assert!(total >= 4);
        assert!(g4.is_cancelled());
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), waiter)
                .await
                .expect("live cancel_rx subscriber must wake immediately")
                .unwrap()
        );

        drop((g1, g2, g3, g4));
    }
}

#[cfg(test)]
mod stats_persist_tests {
    use super::*;

    /// 统计文件是软链接时, 落盘写到链接指向的真实文件, 软链接本身保留。
    #[cfg(unix)]
    #[test]
    fn flush_stats_keeps_symlink() {
        let dir = std::env::temp_dir().join(format!("mirage_stats_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let real = dir.join("real.json");
        let link = dir.join("link.json");
        std::fs::write(&real, "{}").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        flush_stats(link.to_str().unwrap());
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "软链接应保留");
        let content = std::fs::read_to_string(&real).unwrap();
        assert!(content.contains("global_up"), "真实文件应被写入统计");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 纯 serde roundtrip (不碰全局态, 并行安全): 验证持久化数据模型自洽, 包含所有六部分状态
    #[test]
    fn persisted_stats_serde_roundtrip() {
        let mut s = PersistedStats::default();
        s.outbound.insert("ob".into(), OutboundAgg { up: 1, down: 2, conns: 3 });
        s.domain.insert("d".into(), DomainAgg { conns: 4, up: 5, down: 6 });
        s.device.insert("dev".into(), DevicePersist { conns: 7, up: 8, down: 9 });
        s.user.insert("alice".into(), UserPersist { conns: 10, up: 11, down: 12 });
        s.global_up = 13;
        s.global_down = 14;
        s.blocklist.push("192.0.2.1".parse().unwrap());
        s.blocklist.push("2001:db8::1".parse().unwrap());

        let json = serde_json::to_string(&s).unwrap();
        let back: PersistedStats = serde_json::from_str(&json).unwrap();
        assert_eq!(back.outbound["ob"].up, 1);
        assert_eq!(back.outbound["ob"].conns, 3);
        assert_eq!(back.domain["d"].conns, 4);
        assert_eq!(back.device["dev"].down, 9);
        assert_eq!(back.user["alice"].conns, 10);
        assert_eq!(back.user["alice"].up, 11);
        assert_eq!(back.user["alice"].down, 12);
        assert_eq!(back.global_up, 13);
        assert_eq!(back.global_down, 14);
        assert_eq!(back.blocklist.len(), 2);
        assert!(back.blocklist.contains(&"192.0.2.1".parse().unwrap()));
        assert!(back.blocklist.contains(&"2001:db8::1".parse().unwrap()));
    }

    // flush 落盘: 塞唯一 key 到全局表, flush, 读回文件断言含该 key (对并行加的其它 key 稳健)。
    #[test]
    fn flush_stats_writes_file() {
        let _serial = conn_registry_tests::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _reg = crate::proxy::user_limits::REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        DOMAIN_STATS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert("persist-test.example".into(), DomainAgg { conns: 11, up: 22, down: 33 });
        let path = std::env::temp_dir().join("mirage_stats_flush_test.json");
        let path = path.to_str().unwrap();
        flush_stats(path);
        let content = std::fs::read_to_string(path).unwrap();
        let parsed: PersistedStats = serde_json::from_str(&content).unwrap();
        let d = parsed.domain.get("persist-test.example").expect("落盘应含该域名");
        assert_eq!((d.conns, d.up, d.down), (11, 22, 33));
        let _ = std::fs::remove_file(path);
        reset_persist_path();
    }

    // users + global + blocklist 的 flush → 清空内存 → load 往返后数据一致
    // 验证:
    // - USER_STATS: conns/up/down 完整保留, active 重置为 0 (瞬态归零)
    // - GLOBAL_UP / GLOBAL_DOWN: 正确恢复
    // - blocklist: 正确恢复
    // - outbound / domain / device: 正常恢复
    #[test]
    fn stats_persist_flush_load_roundtrip_all() {
        let _serial = conn_registry_tests::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _reg = crate::proxy::user_limits::REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let path = std::env::temp_dir().join("mirage_stats_roundtrip_test.json");
        let path = path.to_str().unwrap();

        // 1. 灌入测试状态
        {
            OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner())
                .insert("rt_ob".into(), OutboundAgg { up: 101, down: 102, conns: 103 });
            DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner())
                .insert("rt-domain.example".into(), DomainAgg { conns: 201, up: 202, down: 203 });
            DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner())
                .insert("192.0.2.77".into(), DeviceAgg { conns: 301, up: 302, down: 303, last: Instant::now() });
            let mut us = USER_STATS.lock().unwrap_or_else(|e| e.into_inner());
            us.insert("rt_alice".into(), UserAgg { conns: 401, up: 402, down: 403, active: 5 });
            GLOBAL_UP.store(50001, Ordering::Relaxed);
            GLOBAL_DOWN.store(60002, Ordering::Relaxed);
            crate::blocklist::clear();
            crate::blocklist::block("198.51.100.77".parse().unwrap());
        }

        // 2. 落盘
        flush_stats(path);

        // 3. 彻底清空内存
        {
            OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
            DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
            DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
            USER_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
            GLOBAL_UP.store(0, Ordering::Relaxed);
            GLOBAL_DOWN.store(0, Ordering::Relaxed);
            crate::blocklist::clear();
        }

        // 验证内存已被清空
        assert!(OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner()).is_empty());
        assert_eq!(GLOBAL_UP.load(Ordering::Relaxed), 0);
        assert!(!crate::blocklist::is_blocked(&"198.51.100.77".parse().unwrap()));

        // 4. 加载恢复
        load_stats(path);

        // 5. 断言恢复后的一致性
        {
            let ob = OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner());
            let entry = ob.get("rt_ob").expect("outbound 应恢复");
            assert_eq!((entry.up, entry.down, entry.conns), (101, 102, 103));

            let ds = DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner());
            let entry = ds.get("rt-domain.example").expect("domain 应恢复");
            assert_eq!((entry.conns, entry.up, entry.down), (201, 202, 203));

            let dev = DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner());
            let entry = dev.get("192.0.2.77").expect("device 应恢复");
            assert_eq!((entry.conns, entry.up, entry.down), (301, 302, 303));

            let us = USER_STATS.lock().unwrap_or_else(|e| e.into_inner());
            let entry = us.get("rt_alice").expect("user 应恢复");
            assert_eq!((entry.conns, entry.up, entry.down), (401, 402, 403));
            assert_eq!(entry.active, 0, "active 为瞬态, 加载时必须归 0");

            assert_eq!(GLOBAL_UP.load(Ordering::Relaxed), 50001);
            assert_eq!(GLOBAL_DOWN.load(Ordering::Relaxed), 60002);

            assert!(crate::blocklist::is_blocked(&"198.51.100.77".parse().unwrap()));
        }

        // 清理现场
        let _ = std::fs::remove_file(path);
        reset_persist_path();
        OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        USER_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        GLOBAL_UP.store(0, Ordering::Relaxed);
        GLOBAL_DOWN.store(0, Ordering::Relaxed);
        crate::blocklist::clear();
    }

    // 旧格式文件 (只含 outbound/domain/device 三张表) 能够正常加载, 新字段自动取 default
    #[test]
    fn stats_persist_backward_compatible_old_format() {
        let _serial = conn_registry_tests::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _reg = crate::proxy::user_limits::REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let path = std::env::temp_dir().join("mirage_stats_old_format_test.json");
        let path = path.to_str().unwrap();

        let old_json = r#"{
            "outbound": {
                "direct": { "up": 10, "down": 20, "conns": 1 }
            },
            "domain": {
                "legacy.example": { "conns": 5, "up": 50, "down": 60 }
            },
            "device": {
                "10.0.0.2": { "conns": 3, "up": 30, "down": 40 }
            }
        }"#;
        std::fs::write(path, old_json).unwrap();

        // 预设一些污染数据
        GLOBAL_UP.store(8888, Ordering::Relaxed);
        GLOBAL_DOWN.store(9999, Ordering::Relaxed);
        crate::blocklist::block("10.0.0.99".parse().unwrap());
        USER_STATS.lock().unwrap_or_else(|e| e.into_inner())
            .insert("dummy".into(), UserAgg { conns: 1, up: 2, down: 3, active: 4 });

        load_stats(path);

        // 验证旧数据正常恢复
        assert_eq!(OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner())["direct"].up, 10);
        assert_eq!(DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner())["legacy.example"].conns, 5);
        assert_eq!(DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner())["10.0.0.2"].down, 40);

        // 验证新字段取默认值
        assert!(USER_STATS.lock().unwrap_or_else(|e| e.into_inner()).is_empty(), "旧文件无 user, 加载后应为空");
        assert_eq!(GLOBAL_UP.load(Ordering::Relaxed), 0, "旧文件无 global_up, 取 0");
        assert_eq!(GLOBAL_DOWN.load(Ordering::Relaxed), 0, "旧文件无 global_down, 取 0");
        assert!(crate::blocklist::all_ips().is_empty(), "旧文件无 blocklist, 取空");

        let _ = std::fs::remove_file(path);
        reset_persist_path();
        OUTBOUND_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        DOMAIN_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
        DEVICE_STATS.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    // 用户周期配额状态 flush -> load 往返验证
    #[test]
    fn stats_persist_user_quota_roundtrip() {
        let _serial = conn_registry_tests::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _reg = crate::proxy::user_limits::REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let path = std::env::temp_dir().join("mirage_stats_user_quota_test.json");
        let path = path.to_str().unwrap();

        let user = crate::config::MirageUser {
            name: "grace".to_string(),
            password: "pwd".to_string(),
            rate_limit_kbps: None,
            quota_gb: Some(5.0),
            quota_reset_day: Some(1),
        };
        crate::proxy::user_limits::init_user_limits(&[user]);
        let h = crate::proxy::user_limits::get_user_limit("grace").unwrap();
        h.record_bytes(1024 * 1024);

        flush_stats(path);

        // 重置内存用量
        h.period_used.store(0, Ordering::Relaxed);
        assert_eq!(h.period_used.load(Ordering::Relaxed), 0);

        load_stats(path);

        assert_eq!(h.period_used.load(Ordering::Relaxed), 1024 * 1024, "重启后用户配额用量应成功恢复");

        let _ = std::fs::remove_file(path);
        reset_persist_path();
    }

    // 旧 stats 文件 (无 user_quota 字段) 仍能平滑加载
    #[test]
    fn stats_persist_user_quota_backward_compat() {
        let _serial = conn_registry_tests::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _reg = crate::proxy::user_limits::REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let path = std::env::temp_dir().join("mirage_stats_old_format_test.json");
        let path = path.to_str().unwrap();

        // 模拟旧版本 stats 文件, 无 user_quota
        let old_json = r#"{
            "outbounds": {},
            "domains": {},
            "devices": {},
            "users": {},
            "global_up": 100,
            "global_down": 200,
            "blocklist": []
        }"#;
        std::fs::write(path, old_json).expect("写入旧格式文件应成功");

        load_stats(path);

        assert_eq!(GLOBAL_UP.load(Ordering::Relaxed), 100);
        assert_eq!(GLOBAL_DOWN.load(Ordering::Relaxed), 200);

        let _ = std::fs::remove_file(path);
        reset_persist_path();
    }

    // 落盘文件权限必须严格为 0600 (仅所有者可读写, 避免域名历史等隐私泄露)
    #[test]
    #[cfg(unix)]
    fn stats_persist_file_permissions_0600() {
        use std::os::unix::fs::PermissionsExt;
        let _serial = conn_registry_tests::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _reg = crate::proxy::user_limits::REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let path = std::env::temp_dir().join("mirage_stats_perm_test.json");
        let path = path.to_str().unwrap();

        flush_stats(path);

        let meta = std::fs::metadata(path).expect("持久化文件应生成");
        let mode = meta.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "持久化文件权限必须为 0600 (当前为 {:o})", mode);

        let _ = std::fs::remove_file(path);
        reset_persist_path();
    }

    // 屏蔽与解封操作要立即落盘 (不能只等 60s 周期)
    #[test]
    fn stats_persist_blocklist_persists_immediately() {
        let _serial = conn_registry_tests::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _reg = crate::proxy::user_limits::REGISTRY_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());

        let path = std::env::temp_dir().join("mirage_stats_immediate_block_test.json");
        let path = path.to_str().unwrap();

        set_persist_path(path);
        crate::blocklist::clear();
        flush_stats(path);

        let ip: std::net::IpAddr = "203.0.113.88".parse().unwrap();

        // 1. 执行屏蔽: 必须立即落盘
        crate::blocklist::block(ip);
        let content = std::fs::read_to_string(path).expect("文件应存在");
        let parsed: PersistedStats = serde_json::from_str(&content).expect("应为有效 JSON");
        assert!(parsed.blocklist.contains(&ip), "屏蔽后必须立即可在文件中查到该 IP");

        // 2. 执行解封: 必须立即落盘
        crate::blocklist::unblock(&ip);
        let content2 = std::fs::read_to_string(path).expect("文件应存在");
        let parsed2: PersistedStats = serde_json::from_str(&content2).expect("应为有效 JSON");
        assert!(!parsed2.blocklist.contains(&ip), "解封后必须立即可在文件中移除该 IP");

        let _ = std::fs::remove_file(path);
        reset_persist_path();
        crate::blocklist::clear();
    }
}
