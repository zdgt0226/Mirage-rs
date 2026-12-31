use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use tokio::sync::Mutex;
use tokio::net::TcpStream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::{info, warn};
use rand::RngExt;
use ring::agreement::{self, EphemeralPrivateKey};
use ring::rand::SystemRandom;

use super::tls_parse;

/// 每 camouflage_host 缓存注册表上限。多入站服务器各有一个 camouflage_host, 基数有限;
/// 满表且新键时整体清空 (与 DNS 缓存同策略, 粗暴但有界)。
const MAX_HOST_CACHES: usize = 64;
/// 模板超过此时长未成功刷新就告警 (刷新周期 30min; 6h = 连续失败 12 次)。
const STALE_WARN_SECS: u64 = 6 * 3600;

/// 最近一次向伪装站建连的 TCP connect 耗时 (微秒, 0=尚无; **跨主机的进程级最后值**, 供旧调用方)。
/// 供 auth-succ 时序对齐的 RTT 初值: 这条路径本来就在启动预热 + 30 分钟刷新时各跑一次 →
/// 拿它播种 EWMA **零新增流量**。按主机隔离的值见 [`last_connect_us_for`]。
static LAST_CONNECT_US: AtomicU64 = AtomicU64::new(0);

/// 见 `LAST_CONNECT_US`。返回微秒, 0 = 尚未测到。
pub fn last_connect_us() -> u64 {
    LAST_CONNECT_US.load(Ordering::Relaxed)
}

/// 单个 camouflage_host 的全部握手缓存状态。原为进程全局单例 —— 多入站服务器
/// (不同 camouflage_host) 共用一份: 入站 B 会回放入站 A 的 ServerHello (auth-succ)
/// 而 auth-fail 又转发到 B 自己的真站 →  trivial 可识别的主动探测指纹。分区后互不污染。
struct HostCache {
    templates: Mutex<Vec<Vec<u8>>>,
    warming_up: AtomicBool,
    refresh_spawned: AtomicBool,
    /// 最近一次**成功**装上模板的 Unix 秒。用于陈旧告警 (见 `install_templates`)。
    last_ok_secs: AtomicU64,
    /// 本主机缓存**创建** (首次尝试) 的 Unix 秒。`last_ok_secs` 从未成功 (== 0) 时
    /// 陈旧告警以它为基准 —— 否则"一直用合成 fallback"的场景下告警永不触发 (P0-02)。
    created_at_secs: AtomicU64,
    /// 最近一次向**本主机**伪装站建连的 TCP connect 耗时 (微秒, 0=尚无)。
    last_connect_us: AtomicU64,
}

impl HostCache {
    fn new() -> Self {
        Self {
            templates: Mutex::new(Vec::new()),
            warming_up: AtomicBool::new(false),
            refresh_spawned: AtomicBool::new(false),
            last_ok_secs: AtomicU64::new(0),
            created_at_secs: AtomicU64::new(now_secs()),
            last_connect_us: AtomicU64::new(0),
        }
    }
}

/// 按 camouflage_host (规范化小写) 分区的缓存注册表 (P1-6 可注入测试接缝): 封装
/// 原进程全局 HOST_CACHES 表 + MAX_HOST_CACHES 有界逻辑。生产单例见 [`HOST_CACHES`]。
///
/// 单测可用 [`HostCacheRegistry::new()`] 建独立实例, 彻底避免并行测试互相污染全局表。
pub(crate) struct HostCacheRegistry {
    caches: std::sync::Mutex<HashMap<String, Arc<HostCache>>>,
}

impl HostCacheRegistry {
    fn new() -> Self {
        Self {
            caches: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// 取出 (或创建) 指定 camouflage_host 的缓存 (键规范化小写)。
    fn get_or_create(&self, camouflage_host: &str) -> Arc<HostCache> {
        let key = camouflage_host.to_lowercase();
        let mut registry = self
            .caches
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = registry.get(&key) {
            return entry.clone();
        }
        // 有界: 满表且是新键 → 整体清空再插。
        if registry.len() >= MAX_HOST_CACHES {
            registry.clear();
        }
        let entry = Arc::new(HostCache::new());
        registry.insert(key, entry.clone());
        entry
    }

    /// 表内当前条目数 (受 MAX_HOST_CACHES 有界)。
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.caches.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 同 [`last_connect_us_for`], 但查本注册表实例 (0 = 尚未测到)。
    fn last_connect_us_for(&self, camouflage_host: &str) -> u64 {
        self.get_or_create(camouflage_host)
            .last_connect_us
            .load(Ordering::Relaxed)
    }

    /// 给指定主机装上一批模板 (测试接缝: 不经网络 fetch 直接注入模板)。
    #[cfg(test)]
    pub(crate) fn install_templates_for(&self, camouflage_host: &str, templates: Vec<Vec<u8>>) {
        let entry = self.get_or_create(camouflage_host);
        let mut guard = entry.templates.blocking_lock();
        let old = std::mem::take(&mut *guard);
        *guard = merge_templates(old, templates);
        entry.last_ok_secs.store(now_secs(), Ordering::Relaxed);
    }

    /// 纯本地缓存命中路径 (测试接缝, 零网络依赖): 选模板 + patch + random 覆写,
    /// 与 [`get_server_hello_pfs`] 的命中分支同逻辑。表空或无匹配模板返 None
    /// (生产路径此时回落现场合成 fallback, 并可能触发懒预热 fetch)。
    #[cfg(test)]
    pub(crate) fn get_server_hello_from_cached(
        &self,
        camouflage_host: &str,
        client_hello: &[u8],
        server_random_override: Option<&[u8; 32]>,
    ) -> Option<(Vec<u8>, [u8; 32])> {
        let entry = self.get_or_create(camouflage_host);
        let client_session_id = get_session_id(client_hello).unwrap_or(&[]);
        let response = {
            let guard = entry.templates.blocking_lock();
            if guard.is_empty() {
                return None;
            }
            let template_idx = select_template(&guard, client_hello)?;
            guard[template_idx].clone()
        };
        Some(apply_server_random(
            patch_server_hello(&response, client_session_id),
            server_random_override,
        ))
    }
}

/// 按 camouflage_host (规范化小写) 分区的缓存注册表 (生产路径单例)。
static HOST_CACHES: LazyLock<HostCacheRegistry> = LazyLock::new(HostCacheRegistry::new);

/// 取出 (或创建) 指定 camouflage_host 的缓存。
fn host_cache(camouflage_host: &str) -> Arc<HostCache> {
    HOST_CACHES.get_or_create(camouflage_host)
}

/// 同 [`last_connect_us`], 但返回**指定 camouflage_host** 的值 (0 = 尚未测到)。
pub fn last_connect_us_for(camouflage_host: &str) -> u64 {
    HOST_CACHES.last_connect_us_for(camouflage_host)
}

/// 预热守卫: Drop 时只清**本主机**的 warming_up (全局版会误清别的主机的懒预热)。
struct WarmGuard {
    cache: Arc<HostCache>,
}
impl Drop for WarmGuard {
    fn drop(&mut self) {
        self.cache.warming_up.store(false, Ordering::SeqCst);
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 单批并发拉取的模板数。
pub(crate) const BATCH: usize = 5;
/// 缓存保留的模板上限 (淘汰最旧)。
pub(crate) const MAX_TEMPLATES: usize = 10;

/// TLS 明文 record 上限 + RFC 8446 §5.2 密文扩展上限。网络 record 声称的 len 在
/// 分配缓冲前必须 clamp 到该值, 否则恶意/异常对端声称 65535 即触发超大分配 (P0-02)。
const MAX_RECORD_BODY: usize = 16384 + 256;
/// 读到首个 0x17 后继续抽干后续 0x17 记录的上限 (证书链 flight 常拆成多条记录;
/// 旧版看到首个 0x17 就 break, 把后面 2-4KB 证书链全丢 → 回放模板与真站字节数悬殊)。
/// 抽干后将全部 0x17 记录体合并为单条 `0x17` 记录 (封顶 `MAX_SINGLE_ENC_RECORD_BODY`,
/// 符合 RFC 8446 §5.1): 既保留真实证书链总字节数, 又与所有客户端 `read_server_handshake`
/// (收到首条 `0x17` 即返回并开始解 `TIME_SYNC`, 含历史版本) 100% 字节对齐, 零额外 RTT。
const MAX_ENC_RECORDS: usize = 16;
const MAX_ENC_BODY_TOTAL: usize = 64 * 1024;
/// 合并后的单条 `0x17` 记录体上限 (TLS 1.3 RFC 8446 §5.1 明文记录上限 16384B,
/// 严格小于客户端 `MAX_HANDSHAKE_RECORD_LEN = 16384 + 256`)。
const MAX_SINGLE_ENC_RECORD_BODY: usize = 16384;
/// 新鲜拉取的真实模板的加密体总长下限 (证书链典型 2-5KB; 低于此几乎必是截断/
/// 异常响应, 不入池)。单元测试的小合成模板不经 fetch 门禁, 不受影响。
const MIN_REAL_ENC_BODY_TOTAL: usize = 1024;
/// 0x17 抽干阶段的帧间短超时: 真服务器整条 flight 一次性发出, 200ms 收不到
/// 下一条即认为 flight 结束 (不让空闲连接吊住 fetch)。
const ENC_DRAIN_GAP: std::time::Duration = std::time::Duration::from_millis(200);

/// 合并新旧模板集。整批成功(>= BATCH)整体替换; 部分成功新在前旧在后, 上限 MAX_TEMPLATES 淘汰最旧。
pub(crate) fn merge_templates(old: Vec<Vec<u8>>, mut new: Vec<Vec<u8>>) -> Vec<Vec<u8>> {
    if new.len() >= BATCH {
        new
    } else {
        new.extend(old);
        new.truncate(MAX_TEMPLATES);
        new
    }
}

/// 陈旧判定: 以最近一次**成功**刷新时间为基准; 从未成功过 (last_ok_secs == 0)
/// 时退到缓存创建时间 —— 否则"长期用合成 fallback"的场景下告警永不触发 (P0-02)。
/// 超过 `STALE_WARN_SECS` 返回 Some(age)。
fn stale_age_secs(last_ok_secs: u64, created_at_secs: u64, now: u64) -> Option<u64> {
    let base = if last_ok_secs != 0 { last_ok_secs } else { created_at_secs };
    if base == 0 {
        return None;
    }
    let age = now.saturating_sub(base);
    if age > STALE_WARN_SECS {
        Some(age)
    } else {
        None
    }
}

/// 装上一批新模板 (写入**本主机**的缓存)。
///
/// 两个不变量 (都关系到反指纹):
/// 1. **不漏多样性**: 部分成功 (如 5 个并发 fetch 只回了 1 个) 不应把旧模板集整体替换成 1 条 ——
///    那样所有客户端会收到**同一个** ServerHello (可被被动侧识别), 故改为与旧集合并。
/// 2. **陈旧可观测**: 刷新失败时旧模板会一直被回放。若伪装站已轮换证书/密钥, 回放的
///    ServerHello 会与真站当前状态不一致（可区分）。无法自动判定轮换, 故一旦超过
///    `STALE_WARN_SECS` 就周期性告警, 由运维介入。从未成功装过模板 (last_ok_secs == 0)
///    时以 `created_at_secs` 为基准, 保证降级用合成 fallback 超期也告警 (P0-02)。
async fn install_templates(entry: &HostCache, new: Vec<Vec<u8>>) {
    if new.is_empty() {
        if let Some(age) = stale_age_secs(
            entry.last_ok_secs.load(Ordering::Relaxed),
            entry.created_at_secs.load(Ordering::Relaxed),
            now_secs(),
        ) {
            warn!(
                "HandshakeCache has not been updated for {age}s (camouflage site unreachable?): continuing to replay old templates - \
                 if camouflage site rotated cert/keys, replayed ServerHello will differ from real site -> distinguishable"
            );
        }
        return;
    }
    let mut guard = entry.templates.lock().await;
    let kept_old = new.len() < BATCH;
    let old = std::mem::take(&mut *guard);
    *guard = merge_templates(old, new);
    let n = guard.len();
    drop(guard);
    entry.last_ok_secs.store(now_secs(), Ordering::Relaxed);
    if kept_old {
        warn!("template refresh only retrieved partial set, merged with old set (now {n} entries) - preventing replay diversity collapse");
    }
}

/// 模板是否**含齐客户端握手所需的三种 content-type**: 0x16 (ServerHello) + 0x14
/// (ChangeCipherSpec) + 0x17 (加密 flight)。
///
/// 为什么必须齐: 客户端 `pool::read_server_handshake` 循环读记录**直到集齐这三种**才
/// 返回、才发 fake tail。若服务端回放的模板缺其一 (如 camouflage_host 是 TLS 1.2 站,
/// 其 ServerHello flight 全是 0x16 Handshake 记录、无中间盒兼容 0x14/无加密 0x17),
/// 客户端会永远等不到 → 握手超时不发 tail → 服务端 `read_exact tail timed out`。
/// 故 fetch 到的不完整模板必须丢弃, 回落到恒完整的 `fallback_server_hello`。
///
/// 顺带校验帧完整性: 每条 record 的 body 必须在 buf 内 (无有头无体的截断帧)。
pub(crate) fn template_is_complete(t: &[u8]) -> bool {
    let (mut sh, mut ccs, mut enc) = (false, false, false);
    let pos = tls_parse::walk_records(t, 0, |rec| match rec.content_type {
        0x16 => sh = true,
        0x14 => ccs = true,
        0x17 => enc = true,
        _ => {}
    });
    // 必须**恰好**消费完整个 buf (无尾部残字节) 且三种齐。
    pos == t.len() && sh && ccs && enc
}

/// 并发拉 5 个真实 ServerHello 模板, 收集成功的.
/// 双路交替拉取 (PC-009): 偶数槽发带 0x11EC 的真 Chrome CH (3/5), 奇数槽发仅
/// 0x001D/P256/P384 的 OkHttp CH (2/5) —— camouflage 站支持 ML-KEM 时池内同时拥有
/// 0x11ec 与 0x001d 两桶真实模板; 不支持时两路均协商回 0x001d, 行为自洽无报错.
async fn fetch_batch(host: &str) -> Vec<Vec<u8>> {
    let mut set = tokio::task::JoinSet::new();
    for i in 0..BATCH {
        let h = host.to_string();
        let prefer_mlkem = i % 2 == 0;
        set.spawn(async move { fetch_real_server_hello(&h, prefer_mlkem).await });
    }
    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(Ok(t)) = res {
            out.push(t);
        }
    }
    out
}

/// 启动一次性的 30 分钟刷新后台任务 (幂等, **每主机**一个; 主动预热或懒预热谁先谁 spawn).
fn spawn_refresh_task(camouflage_host: &str) {
    let entry = host_cache(camouflage_host);
    if entry.refresh_spawned.swap(true, Ordering::SeqCst) {
        return;
    }
    let host = camouflage_host.to_string();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1800)).await;
            let templates = fetch_batch(&host).await;
            install_templates(&entry, templates).await;
        }
    });
}

/// 服务端启动时主动预热 HandshakeCache: 抢先拉真实模板填充 cache + 启动刷新任务.
/// 消除懒预热的冷启动窗口 —— 首个连接不再触发 fetch 或拿 fallback, 避免重启后
/// 头几个连接时序异常被探针识别. 应在 accept loop 之前 await.
///
/// camouflage 不可达时最多阻塞 ~5s (fetch 内建超时) 后返回, cache 留空由懒路径
/// 在首连接时重试 (降级但不阻塞启动过久).
pub async fn prewarm(camouflage_host: &str) {
    let entry = host_cache(camouflage_host);
    if !entry.templates.lock().await.is_empty() {
        return; // 已有模板
    }
    if entry.warming_up.swap(true, Ordering::SeqCst) {
        return; // 已在预热 (启动阶段理论上不会撞)
    }
    let _guard = WarmGuard { cache: entry.clone() };
    info!("Prewarming HandshakeCache from {} at startup", camouflage_host);
    let templates = fetch_batch(camouflage_host).await;
    if !templates.is_empty() {
        let mut guard = entry.templates.lock().await;
        guard.extend(templates);
        info!("HandshakeCache prewarmed with {} real templates", guard.len());
        entry.last_ok_secs.store(now_secs(), Ordering::Relaxed);
    } else {
        warn!(
            "HandshakeCache prewarm got no templates from {} - will retry lazily on first connection",
            camouflage_host
        );
    }
    spawn_refresh_task(camouflage_host);
}

pub async fn get_server_hello(camouflage_host: &str, client_hello: &[u8]) -> Vec<u8> {
    get_server_hello_pfs(camouflage_host, client_hello, None).await.0
}

/// 同 `get_server_hello`, 但可用 `server_random_override` 把回放模板的 ServerHello.random
/// (flight[11..43]) 覆写成指定 32B —— PFS 用它注入服务端一次性 X25519 公钥 (见 crypto::pfs)。
/// 返回 (flight, 实际发出的 server_random)，保证线上发出的 random 与参与密钥派生的 random 严格一致。
/// 覆写在**所有返回路径末尾**统一施加, 故 patch/fallback 各分支都生效。
pub async fn get_server_hello_pfs(
    camouflage_host: &str,
    client_hello: &[u8],
    server_random_override: Option<&[u8; 32]>,
) -> (Vec<u8>, [u8; 32]) {
    let client_session_id = get_session_id(client_hello).unwrap_or(&[]);
    let entry = host_cache(camouflage_host);

    // 末尾统一覆写 ServerHello.random 并返回 (flight, server_random)。
    let apply = |flight: Vec<u8>| -> (Vec<u8>, [u8; 32]) {
        apply_server_random(flight, server_random_override)
    };

    if entry.templates.lock().await.is_empty() {
        // 主动预热正常应已填充; 走到这说明预热失败或未运行 —— 懒预热兜底.
        if !entry.warming_up.swap(true, Ordering::SeqCst) {
            let _guard = WarmGuard { cache: entry.clone() };
            info!("HandshakeCache empty, lazy-warming from {}", camouflage_host);
            let templates = fetch_batch(camouflage_host).await;
            let mut guard = entry.templates.lock().await;
            if !templates.is_empty() {
                guard.extend(templates);
                entry.last_ok_secs.store(now_secs(), Ordering::Relaxed);
            } else {
                // WARN 而非 ERROR: 这是**优雅降级**, 非故障 —— 拉不到真模板 (无外网/camouflage
                // 不可达的 VPS/容器很常见) 就用恒完整的合成 fallback, 握手照常。降级为 WARN 免得
                // 无外网服务端满屏吓人的 ERROR。
                // 合成 fallback **绝不入池** (P0-02): 入池会让后续刷新窗口内所有连接
                // 重放同一条固定长度合成模板 = 可识别指纹; 且 last_ok_secs 保持 0,
                // 陈旧告警靠 created_at_secs 兜底触发。池为空时由本函数末尾现场动态合成。
                warn!("Failed to fetch any templates from {}. Using synthetic fallback (handshake unaffected).", camouflage_host);
            }
            drop(guard);
            spawn_refresh_task(camouflage_host);
        } else {
            // 别人正在预热, 等它完成
            let mut attempts = 0;
            while entry.warming_up.load(Ordering::SeqCst) && attempts < 50 {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                attempts += 1;
            }
            if entry.templates.lock().await.is_empty() {
                let fb = fallback_server_hello(client_hello, client_session_id);
                return apply(patch_server_hello(&fb, client_session_id));
            }
        }
    }

    let guard = entry.templates.lock().await;
    if guard.is_empty() {
        // 池仍为空 (fetch 失败): 现场动态合成 fallback 直接返回, **绝不入池**。
        drop(guard);
        let fb = fallback_server_hello(client_hello, client_session_id);
        return apply(patch_server_hello(&fb, client_session_id));
    }
    let template_idx = match select_template(&guard, client_hello) {
        Some(i) => i,
        None => {
            // 池内没有任何模板的 key_share 曲线在客户端预发集合内 (如 P-256 模板
            // 对 X25519-only 客户端) —— 回放会违反 RFC 8446 §4.2.8, 改用现场合成
            // 的 fallback (恒 X25519, 结构自洽)。
            drop(guard);
            let fb = fallback_server_hello(client_hello, client_session_id);
            return apply(patch_server_hello(&fb, client_session_id));
        }
    };
    let response = guard[template_idx].clone();
    drop(guard);

    apply(patch_server_hello(&response, client_session_id))
}

/// 解析 ClientHello 实际预发的 key_share (0x0033) 曲线列表 (RFC 8446 §4.2.8:
/// 非 HRR ServerHello 只能选择客户端在 key_share 中实际预发的 group, 而非仅在
/// supported_groups 0x000a 里广播的 group)。解析失败/缺扩展返 None。
fn client_key_share_groups(client_hello: &[u8]) -> Option<Vec<u16>> {
    let ch = tls_parse::parse_client_hello(client_hello)?;
    // 只认第一个 0x0033 (与原手写版一致: 命中即返回, 畸形即 None, 不再看后续扩展)。
    let mut result: Option<Vec<u16>> = None;
    let mut seen_key_share = false;
    let _ = tls_parse::walk_extensions(
        client_hello,
        ch.extensions_start,
        ch.extensions_end,
        |ext| {
            if !seen_key_share && ext.ext_type == 0x0033 {
                seen_key_share = true;
                result = tls_parse::parse_client_key_share_groups(ext.data);
            }
        },
    );
    result
}

/// 从池里选模板: **按客户端实际预发 key_share (0x0033) 曲线顺序优先匹配** (PC-009)。
/// 依次遍历 `offered` (Chrome/FF 为 `[0x11ec, 0x001d]`): 优先在匹配 `offered[0]` 的模板中
/// 随机抽取; 池内无匹配 `offered[0]` 的模板再尝试 `offered[1]`, 以此类推。
/// - camouflage 站支持 ML-KEM 时 Chrome/FF 客户端 100% 拿到 0x11ec ServerHello (与真站
///   透明反射行为完全一致; 旧版"所有命中均匀随机"会让主动探针拿到 ~1210B 0x11ec 而合法
///   客户端拿到 ~122B 0x001d 模板 → 同 IP 同 SNI 100% 可区分的长度/曲线分裂);
/// - OkHttp 客户端仅预发 `[0x001d]` → 即使池内有 0x11ec 模板也绝不会被选中 (绝不回错曲线)。
///
/// P0-02 约束不变: 模板曲线必须在客户端预发集合内 (RFC 8446 §4.2.8)。客户端 key_share
/// 解析不出时不限制; 池内无任何模板匹配任一 offered 曲线返 None (调用方现场合成 fallback)。
fn select_template(templates: &[Vec<u8>], client_hello: &[u8]) -> Option<usize> {
    let Some(offered) = client_key_share_groups(client_hello) else {
        // 无 key_share 扩展: 不限制, 任意模板可匹配。
        if templates.is_empty() {
            return None;
        }
        return Some(rand::rng().random_range(0..templates.len()));
    };
    for &g in &offered {
        let matches: Vec<usize> = templates
            .iter()
            .enumerate()
            .filter(|(_, t)| key_share_group(t).map(|(tg, _)| tg) == Some(g))
            .map(|(i, _)| i)
            .collect();
        if !matches.is_empty() {
            return Some(matches[rand::rng().random_range(0..matches.len())]);
        }
    }
    None
}

async fn fetch_real_server_hello(host: &str, prefer_mlkem: bool) -> anyhow::Result<Vec<u8>> {
    // 解析与连接: 走 resolver 缓存 (尊重 `tuning.dns_tcp_resolver`) 后连 IP。
    // 旧实现直接 `TcpStream::connect(host:443)` 每次走 getaddrinfo —— 出向 UDP 被封的 VPS 上
    // 根本取不到真模板 (只能回落合成模板)。这里顺带把 **connect 耗时**记进本主机的缓存
    // (并同步旧版全局值, 供 RTT 播种旧调用方), 作为 auth-succ 时序对齐的 RTT 初值
    // (解析排在计时之外 → 样本只含 TCP connect)。
    let hostname = crate::net_util::extract_hostname(host);
    let (h, port) = crate::proxy::resolver::split_host_port(host).unwrap_or((hostname, 443));
    let ip = match h.parse::<std::net::IpAddr>() {
        Ok(ip) => ip,
        Err(_) => *crate::proxy::resolver::resolve_cached(h, port)
            .await?
            .first()
            .ok_or_else(|| anyhow::anyhow!("no address for {h}"))?,
    };
    let t0 = std::time::Instant::now();
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        TcpStream::connect(std::net::SocketAddr::new(ip, port)),
    )
    .await??;
    let connect_us = t0.elapsed().as_micros() as u64;
    host_cache(host).last_connect_us.store(connect_us, Ordering::Relaxed);
    LAST_CONNECT_US.store(connect_us, Ordering::Relaxed);

    let mut session_id = [0u8; 32];
    rand::fill(&mut session_id);
    // 双路模板 fetch (PC-009): `prefer_mlkem = true` 发带 0x11EC 的真 Chrome CH (~1786B),
    // `false` 发仅 0x001D/P256/P384 的 OkHttp CH。fetch_batch 交替/配对拉取两路 ——
    // camouflage 站支持 ML-KEM (Cloudflare/Google/现代 CDN) 时池内同时拥有 0x11ec (~1210B)
    // 与 0x001d (~122B) 两桶真实模板, `select_template` 按客户端预发曲线顺序优先匹配,
    // Chrome/FF 客户端 100% 拿到 0x11ec ServerHello (与真站透明反射行为完全一致, 消除同 IP
    // 同 SNI 的 ServerHello 长度/曲线分裂), OkHttp 客户端 100% 拿到 0x001d (绝不回错曲线)。
    // 站不支持 ML-KEM 时 Chrome CH 路亦协商回 0x001d (Chrome 同样预发 0x001d, 恒自洽)。
    let mut client_random = [0u8; 32];
    rand::fill(&mut client_random);
    let ch = if prefer_mlkem {
        crate::crypto::tls_raw::build_chromium(hostname.as_bytes(), &session_id, &client_random)
    } else {
        crate::crypto::tls_raw::build_okhttp(hostname.as_bytes(), &session_id, &client_random)
    };

    stream.write_all(&ch).await?;

    let mut buf = Vec::new();
    let mut header = [0u8; 5];
    
    // Read ServerHello (0x16)。超时/读不全绝不能返回 Ok(空 buf) —— fetch_batch
    // 无长度过滤会把它当合法模板灌进 cache 毒化全局 (所有连接随机取到空/残破模板 →
    // 客户端 read_server_handshake 校验崩)。抖动丢包时返回 Err 让上层回落 fallback。
    if tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_exact(&mut header)).await.is_err() {
        return Err(anyhow::anyhow!("timeout reading ServerHello header from camouflage host"));
    }
    // 首记录必须是 Handshake(0x16). 若对端回 Alert(0x15) 说明 ClientHello 被拒,
    // 决不能把 alert 当模板缓存 (会毒化 cache 让所有客户端收到 alert). 返回 Err
    // 让上层回落到 fallback_server_hello.
    if header[0] != 0x16 {
        return Err(anyhow::anyhow!(
            "camouflage host rejected ClientHello (first record type 0x{:02x}, not Handshake)",
            header[0]
        ));
    }
    buf.extend_from_slice(&header);
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    // 网络声称的 record 长度必须先 clamp 再分配 (P0-02): 否则异常对端声称 65535
    // 即触发超大分配。16384 + RFC 8446 §5.2 密文扩展上限。
    if len > MAX_RECORD_BODY {
        return Err(anyhow::anyhow!(
            "camouflage host record length {len} exceeds TLS maximum ({MAX_RECORD_BODY})"
        ));
    }
    let mut body = vec![0u8; len];
    if tokio::time::timeout(std::time::Duration::from_secs(5), stream.read_exact(&mut body)).await.is_err() {
        return Err(anyhow::anyhow!("timeout reading ServerHello body (len={}) from camouflage host", len));
    }
    buf.extend_from_slice(&body);

    // Read subsequent flights (ChangeCipherSpec, ApplicationData/EncryptedExtensions)。
    // header 必须推迟到 body 也读全后再与 body 一起 append —— 否则 body 读超时 break
    // 会在 buf 尾留下有头无体的截断 record, 缓存后客户端解析到该帧报 TLS decode 错。
    // 只追加"完整整数帧", 超时则 buf 停在此前完好帧边界。
    //
    // **读到集齐 0x16+0x14+0x17 才停** (封顶 8 帧防坏站吊死)。旧版固定读 2 帧, 遇到把
    // flight 拆成多条记录的站 (或 TLS 1.2 站) 会漏掉 0x14/0x17, 缓存出不完整模板 → 客户端
    // read_server_handshake 永等不到三型齐、不发 tail → 服务端 read_exact tail timed out。
    // 同时把所有 `0x17` 记录体收集到 `enc_body` 并在末尾合并为**单条** `0x17` 记录:
    // 若原样保留多条 `0x17`, 客户端 `read_server_handshake` 在首条 `0x17` 处即返回,
    // 残留在 TCP 缓冲区的第 2..N 条假 `0x17` 会被 `CryptoReader::recv_data()` 当作首帧
    // `TIME_SYNC` 解密 → `decryption failed: Unspecified`。合并后保留完整证书链总长度且
    // 兼容全部新旧客户端。
    let mut saw_ccs = false;
    let mut enc_records = 0usize;
    let mut enc_body_total = 0usize;
    let mut enc_body = Vec::new();
    let push_enc = |body: &[u8], enc_body: &mut Vec<u8>, enc_records: &mut usize, enc_body_total: &mut usize| {
        *enc_records += 1;
        *enc_body_total += body.len();
        if enc_body.len() < MAX_SINGLE_ENC_RECORD_BODY {
            let take = body.len().min(MAX_SINGLE_ENC_RECORD_BODY - enc_body.len());
            enc_body.extend_from_slice(&body[..take]);
        }
    };
    for _ in 0..8 {
        if saw_ccs && enc_records > 0 {
            break;
        }
        if tokio::time::timeout(std::time::Duration::from_secs(2), stream.read_exact(&mut header)).await.is_ok() {
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if len > MAX_RECORD_BODY {
                break; // 超长 record 拒绝 (不分配/不缓存)
            }
            let mut body = vec![0u8; len];
            if tokio::time::timeout(std::time::Duration::from_secs(2), stream.read_exact(&mut body)).await.is_ok() {
                if header[0] == 0x17 {
                    push_enc(&body, &mut enc_body, &mut enc_records, &mut enc_body_total);
                } else {
                    if header[0] == 0x14 {
                        saw_ccs = true;
                    }
                    buf.extend_from_slice(&header);
                    buf.extend_from_slice(&body);
                }
            } else {
                break;
            }
        } else {
            break;
        }
    }

    // 读到首个 0x17 后继续抽干后续 0x17 记录 (P0-02): 证书链 flight 常拆成多条
    // 0x17 记录, 旧版在首个 0x17 (常仅为 EncryptedExtensions) 处就 break, 丢掉后面
    // 2-4KB 证书链 → 回放模板与真站字节数悬殊。帧间短超时 (200ms): 真服务器整条
    // flight 一次性发出, 200ms 收不到下一条即认为 flight 结束; 封顶 MAX_ENC_RECORDS /
    // MAX_ENC_BODY_TOTAL 防坏站吊死。非 0x17 记录 (或超长) 即停止抽干, 不消费该记录。
    if saw_ccs && enc_records > 0 {
        while enc_records < MAX_ENC_RECORDS && enc_body_total < MAX_ENC_BODY_TOTAL {
            if tokio::time::timeout(ENC_DRAIN_GAP, stream.read_exact(&mut header)).await.is_err() {
                break;
            }
            let len = u16::from_be_bytes([header[3], header[4]]) as usize;
            if header[0] != 0x17 || len > MAX_RECORD_BODY {
                break;
            }
            let mut body = vec![0u8; len];
            if tokio::time::timeout(std::time::Duration::from_secs(2), stream.read_exact(&mut body)).await.is_err() {
                break;
            }
            push_enc(&body, &mut enc_body, &mut enc_records, &mut enc_body_total);
        }
    }
    if !enc_body.is_empty() {
        buf.extend_from_slice(&[0x17, 0x03, 0x03]);
        buf.extend_from_slice(&(enc_body.len() as u16).to_be_bytes());
        buf.extend_from_slice(&enc_body);
    }
    // 完整性门禁: 模板缺三型之一决不缓存 (否则毒化 cache)。返回 Err 让上层回落到恒完整的
    // fallback_server_hello。空 buf 也在此被挡 (不完整)。
    if !template_is_complete(&buf) {
        return Err(anyhow::anyhow!(
            "camouflage host template incomplete (missing 0x16/0x14/0x17 or truncated); {} bytes",
            buf.len()
        ));
    }

    // 新鲜拉取的真实模板门禁 (P0-02): 0x17 加密体总长必须达到合理阈值 (证书链
    // 典型 2-5KB)。低于此几乎必是截断/异常响应 (如只回了 EncryptedExtensions),
    // 不入池, 让上层回落 fallback。单元测试的小合成模板不经 fetch, 不受此门禁影响。
    if enc_body_total < MIN_REAL_ENC_BODY_TOTAL {
        return Err(anyhow::anyhow!(
            "camouflage host template encrypted flight too small ({} bytes of 0x17 body, need >= {MIN_REAL_ENC_BODY_TOTAL})",
            enc_body_total
        ));
    }

    // 校验 ServerHello 的 key_share 是可重生成的 group (X25519 32B / P-256 65B /
    // X25519MLKEM768 ServerHello 1120B = ML-KEM-768 ct 1088 + X25519 pk 32, 符合
    // draft-ietf-tls-ecdhe-mlkem), 否则 key_share 跨连接恒定, 当作不合格模板返回 Err。
    match key_share_group(&buf) {
        Some((0x001d, 32)) | Some((0x0017, 65)) | Some((0x11ec, SERVER_HYBRID_KEYSHARE_LEN)) => {}
        Some((g, len)) => {
            return Err(anyhow::anyhow!(
                "camouflage host template has unsupported key_share group 0x{g:04x} (len {len})"
            ));
        }
        None => {
            return Err(anyhow::anyhow!(
                "camouflage host template missing or malformed key_share extension"
            ));
        }
    }

    Ok(buf)
}

/// 覆写 ServerHello.random (flight[11..43])。真 TLS 的 ServerHello.random **每次握手全新**,
/// 故回放模板必须逐连接改写它, 否则同模板所有连接共享一个 random = 被动可辨指纹。
/// - PFS 开 (`override_random` = Some): 注入服务端一次性 X25519 公钥 (客户端读它做 ECDH, 见 crypto::pfs)。
/// - PFS 关 (None): 填 32B 新随机, 沿 handshake → control 管道传递参与会话密钥派生。
///
/// 返回 (改写后的 flight, 实际注入的 server_random)。
/// flight 恒以 0x16 ServerHello 记录起头; random 在 [11..43] (5B record + 4B hs + 2B version)。
fn apply_server_random(
    mut flight: Vec<u8>,
    override_random: Option<&[u8; 32]>,
) -> (Vec<u8>, [u8; 32]) {
    let mut server_random = [0u8; 32];
    if flight.len() >= 43 && flight[0] == 0x16 {
        match override_random {
            Some(pk) => {
                server_random = *pk;
                flight[11..43].copy_from_slice(pk);
            }
            None => {
                rand::fill(&mut server_random);
                flight[11..43].copy_from_slice(&server_random);
            }
        }
    }
    (flight, server_random)
}

/// 为 ServerHello 生成指定 group 的全新合法公钥。
/// - X25519 (0x001d): ring 生成 32B 公钥。真服务器公钥最高位 (RFC 7748 u 坐标 < 2^255-19) 恒为 0, 保持原样不随机化。
/// - ECDH_P256 (0x0017): ring 生成 65B 未压缩公钥 (0x04 || X || Y)。
/// - 未知 group 返回 None (调用方保持原样)。
fn generate_key_share(group: u16) -> Option<Vec<u8>> {
    let rng = SystemRandom::new();
    match group {
        0x001d => {
            let private = EphemeralPrivateKey::generate(&agreement::X25519, &rng).ok()?;
            let pk = private.compute_public_key().ok()?;
            let pk_bytes = pk.as_ref();
            if pk_bytes.len() == 32 {
                Some(pk_bytes.to_vec())
            } else {
                None
            }
        }
        0x0017 => {
            let private = EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng).ok()?;
            let pk = private.compute_public_key().ok()?;
            let pk_bytes = pk.as_ref();
            if pk_bytes.len() == 65 {
                Some(pk_bytes.to_vec())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// 解析 ServerHello 扩展中的 key_share (0x0033):
/// 返回 Option<(group, key_len, key_start_offset)>
fn key_share_info(flight: &[u8]) -> Option<(u16, usize, usize)> {
    let sh = tls_parse::parse_server_hello(flight)?;
    // 只认第一个 0x0033 (与原手写版一致: 命中即返回, 畸形即 None, 不再看后续扩展)。
    let mut result: Option<(u16, usize, usize)> = None;
    let mut seen_key_share = false;
    let _ = tls_parse::walk_extensions(
        flight,
        sh.extensions_start,
        sh.extensions_end,
        |ext| {
            if !seen_key_share && ext.ext_type == 0x0033 {
                seen_key_share = true;
                result = tls_parse::parse_server_key_share(ext.data, ext.data_offset);
            }
        },
    );
    result
}

/// 解析 ServerHello 扩展中的 key_share group 与公钥长度: (group, klen)。
pub(crate) fn key_share_group(flight: &[u8]) -> Option<(u16, usize)> {
    key_share_info(flight).map(|(g, klen, _)| (g, klen))
}

/// draft-ietf-tls-ecdhe-mlkem: ServerHello X25519MLKEM768 (0x11ec) key_share =
/// ML-KEM-768 ciphertext (1088B) || X25519 public key (32B) = 1120B.
const MLKEM768_CT_LEN: usize = 1088;
const SERVER_HYBRID_KEYSHARE_LEN: usize = MLKEM768_CT_LEN + 32;

/// 解析 ServerHello 扩展, 查找 key_share (0x0033) 并用全新真公钥替换 key_exchange 内容。
/// 全程边界检查, 遇到越界或畸形结构安全退回 (不改 key_share)。
/// X25519MLKEM768 (0x11ec, 1120B) 同样刷新: ML-KEM-768 密文 (1088B 均匀随机) +
/// 全新 32B X25519 公钥尾部, 避免重放同一份静态 KEM 密文 (P0-03 ML-KEM 跨方向对齐)。
fn patch_key_share(buf: &mut [u8], _sh_rec_len: usize) {
    if let Some((group, klen, key_start)) = key_share_info(buf) {
        let key_end = key_start + klen;
        if (group == 0x001d && klen == 32) || (group == 0x0017 && klen == 65) {
            if let Some(new_key) = generate_key_share(group) {
                buf[key_start..key_end].copy_from_slice(&new_key);
            }
        } else if group == 0x11ec && klen == SERVER_HYBRID_KEYSHARE_LEN {
            let mut new_key = vec![0u8; SERVER_HYBRID_KEYSHARE_LEN];
            rand::fill(&mut new_key[..MLKEM768_CT_LEN]);
            match generate_key_share(0x001d) {
                Some(x) => new_key[MLKEM768_CT_LEN..].copy_from_slice(&x),
                None => {
                    rand::fill(&mut new_key[MLKEM768_CT_LEN..]);
                    new_key[SERVER_HYBRID_KEYSHARE_LEN - 1] &= 0x7f;
                }
            }
            buf[key_start..key_end].copy_from_slice(&new_key);
        }
    }
}

/// 遍历 ServerHello 之后的所有记录: 记录头保持, content type 0x17 (ApplicationData) 的记录体
/// 替换为等长随机字节; 0x14 (CCS) 不动。按记录头长度遍历, 遇到截断/畸形记录停止遍历保持剩余原样。
fn randomize_encrypted_records(buf: &mut [u8], sh_rec_len: usize) {
    let mut pos = 5 + sh_rec_len;
    while let Some((rec, next)) = tls_parse::parse_record_at(buf, pos) {
        // 先取出所需字段 (rec 借用 buf, 与下面的可变借用冲突)
        let is_enc = rec.content_type == 0x17;
        let body_offset = rec.body_offset;
        let body_len = rec.body.len();
        if is_enc {
            rand::fill(&mut buf[body_offset..body_offset + body_len]);
        }
        pos = next;
    }
}

fn patch_server_hello(flight: &[u8], client_session_id: &[u8]) -> Vec<u8> {
    if flight.len() < 44 || flight[0] != 0x16 {
        return flight.to_vec();
    }
    
    let sid_len = flight[43] as usize;
    if flight.len() < 44 + sid_len {
        return flight.to_vec();
    }
    
    let diff = client_session_id.len() as isize - sid_len as isize;
    
    let mut result = Vec::with_capacity(flight.len() + client_session_id.len());
    result.extend_from_slice(&flight[..43]);
    result.push(client_session_id.len() as u8);
    result.extend_from_slice(client_session_id);
    result.extend_from_slice(&flight[44 + sid_len..]);
    
    // Server Random
    let mut new_random = [0u8; 32];
    rand::fill(&mut new_random);
    result[11..43].copy_from_slice(&new_random);
    
    let old_record_len = u16::from_be_bytes([flight[3], flight[4]]) as usize;
    let old_hs_len = u32::from_be_bytes([0, flight[6], flight[7], flight[8]]) as usize;
    
    // clamp 到各字段合法范围, 别让负值/越界静默回绕成乱长度 (record 16bit, hs 24bit)。
    // 正常输入 (session_id <= 32B) 恒落区间内, clamp 只是防御。
    let new_record_len = (old_record_len as isize + diff).clamp(0, u16::MAX as isize) as u16;
    let new_hs_len = (old_hs_len as isize + diff).clamp(0, 0xFF_FFFF) as u32;
    
    result[3] = (new_record_len >> 8) as u8;
    result[4] = (new_record_len & 0xFF) as u8;
    
    result[6] = (new_hs_len >> 16) as u8;
    result[7] = (new_hs_len >> 8) as u8;
    result[8] = (new_hs_len & 0xFF) as u8;

    patch_key_share(&mut result, new_record_len as usize);
    randomize_encrypted_records(&mut result, new_record_len as usize);
    
    result
}

fn get_session_id(client_hello: &[u8]) -> Option<&[u8]> {
    tls_parse::parse_client_hello_header(client_hello).map(|(_, sid)| sid)
}

/// 从 ClientHello 选一个客户端**确实提供**的 TLS 1.3 cipher (否则真实服务器不会
/// 选它没提供的套件, 浅层探针可识破). 偏好 AES256>AES128>ChaCha; 解析失败退 1301.
fn pick_cipher(client_hello: &[u8]) -> [u8; 2] {
    let default = [0x13, 0x01];
    // 解析失败 / 极简截断输入安全回落默认 (与原语义一致)。
    let Some(ch) = tls_parse::parse_client_hello(client_hello) else {
        return default;
    };
    // as_chunks::<2> 而非 chunks_exact(2): 常量块大小, 新 clippy 要求前者 (语义同, 丢末尾奇数字节)。
    let (pairs, _rem) = ch.cipher_suites.as_chunks::<2>();
    for pref in [[0x13u8, 0x02], [0x13, 0x01], [0x13, 0x03]] {
        if pairs.contains(&pref) {
            return pref;
        }
    }
    default
}

/// 合成 ServerHello flight (camouflage_host 不可达时的最后回落).
///
/// ⚠️ 根本限制: 无真实后端, 无法产出有效证书/CertVerify/Finished. 完成完整握手的
/// **深度探针必然识破** (推导密钥解密加密 flight → MAC 失败). 本函数只求骗过被动
/// 观测 + 浅层探针 (只读 ServerHello 不完成握手): 结构合法 + 尺寸可信.
/// 真正的解是保持 camouflage 可达 / 多域名备份.
fn fallback_server_hello(client_hello: &[u8], client_session_id: &[u8]) -> Vec<u8> {
    let cipher = pick_cipher(client_hello);

    let mut hs_body = Vec::with_capacity(80);
    hs_body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    let mut rnd = [0u8; 32];
    rand::fill(&mut rnd);
    hs_body.extend_from_slice(&rnd); // server_random
    hs_body.push(client_session_id.len() as u8);
    hs_body.extend_from_slice(client_session_id); // echo legacy_session_id
    hs_body.extend_from_slice(&cipher); // cipher_suite
    hs_body.push(0x00); // compression_method

    // extensions: supported_versions(TLS1.3) + key_share(X25519 合法 32B 公钥)
    let ks = generate_key_share(0x001d).unwrap_or_else(|| {
        let mut k = vec![0u8; 32];
        rand::fill(&mut k[..]);
        k[31] &= 0x7f;
        k
    });
    let mut exts = Vec::with_capacity(48);
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]); // supported_versions
    exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20]); // key_share X25519 len=32
    exts.extend_from_slice(&ks);
    hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    hs_body.extend_from_slice(&exts);

    let mut out = Vec::with_capacity(hs_body.len() + 4096);
    // ServerHello record
    out.extend_from_slice(&[0x16, 0x03, 0x03]);
    out.extend_from_slice(&((4 + hs_body.len()) as u16).to_be_bytes());
    out.push(0x02); // Handshake: ServerHello
    out.extend_from_slice(&(hs_body.len() as u32).to_be_bytes()[1..4]);
    out.extend_from_slice(&hs_body);

    // ChangeCipherSpec (兼容)
    out.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

    // ApplicationData: 模拟加密的 {EncryptedExtensions, Certificate, CertVerify,
    // Finished} flight. 真实约 2-5KB (证书链主导). 加密内容不可读, 随机字节 +
    // 可信尺寸即可骗过被动/浅层. 用 ~2.8-4.2KB 随机, 单条 record (< 16KB 上限).
    let flight_len = 2800 + fastrand::usize(0..1400);
    out.extend_from_slice(&[0x17, 0x03, 0x03]);
    out.extend_from_slice(&(flight_len as u16).to_be_bytes());
    let base = out.len();
    out.resize(base + flight_len, 0);
    rand::fill(&mut out[base..]);

    out
}

#[cfg(test)]
mod tests {
    use super::{apply_server_random, fallback_server_hello, generate_key_share, key_share_group, patch_server_hello, pick_cipher};

    #[test]
    fn server_random_per_connection_and_pfs_override() {
        // 造个最小合法起头的 flight: 0x16 + 占位到 ≥43B, random 段全 0。
        let base = {
            let mut v = vec![0u8; 60];
            v[0] = 0x16;
            v
        };
        // PFS 关: 两次覆写 random 应各不相同 (每连接新随机), 且都非全 0 (确实写了)。
        let (a, r_a) = apply_server_random(base.clone(), None);
        let (b, r_b) = apply_server_random(base.clone(), None);
        assert_ne!(&a[11..43], &b[11..43], "PFS 关时 ServerHello.random 必须每连接不同");
        assert_ne!(&a[11..43], &[0u8; 32], "random 必须被真正写入");
        assert_eq!(&a[11..43], &r_a);
        assert_eq!(&b[11..43], &r_b);
        // PFS 开: random == 注入的公钥。
        let pk = [0x5Au8; 32];
        let (c, r_c) = apply_server_random(base.clone(), Some(&pk));
        assert_eq!(&c[11..43], &pk, "PFS 开时 random 必须 == 注入的 X25519 公钥");
        assert_eq!(r_c, pk);
        // 非 ServerHello (首字节非 0x16) 不动。
        let mut not_sh = base.clone();
        not_sh[0] = 0x17;
        let (d, r_d) = apply_server_random(not_sh.clone(), None);
        assert_eq!(d, not_sh);
        assert_eq!(r_d, [0u8; 32]);
    }

    // 构造一个最小合法 ClientHello 骨架, cipher 列表 = [1301,1302,1303].
    fn make_client_hello() -> Vec<u8> {
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x00]; // record header (len 占位)
        let mut hs = vec![0x01, 0x00, 0x00, 0x00]; // hs type + len 占位
        hs.extend_from_slice(&[0x03, 0x03]); // version
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(32); // sid_len
        hs.extend_from_slice(&[0xAB; 32]); // session_id (token)
        hs.extend_from_slice(&6u16.to_be_bytes()); // cipher_len
        hs.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0x13, 0x03]); // ciphers
        hs.extend_from_slice(&[0x01, 0x00]); // compression
        hs.extend_from_slice(&[0x00, 0x00]); // extensions len = 0
        let body_len = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&body_len.to_be_bytes()[1..4]);
        let rec_len = hs.len() as u16;
        ch[3..5].copy_from_slice(&rec_len.to_be_bytes());
        ch.extend_from_slice(&hs);
        ch
    }

    fn u16(b: &[u8], i: usize) -> usize {
        ((b[i] as usize) << 8) | b[i + 1] as usize
    }

    #[test]
    fn pick_cipher_from_offered() {
        let ch = make_client_hello();
        // 偏好 1302 (AES256), 且必须在提供列表里
        assert_eq!(pick_cipher(&ch), [0x13, 0x02]);
    }

    #[test]
    fn fallback_is_structurally_valid() {
        let ch = make_client_hello();
        let sid = [0xABu8; 32];
        let sh = fallback_server_hello(&ch, &sid);

        // ---- ServerHello record ----
        assert_eq!(sh[0], 0x16, "record type Handshake");
        let rec_len = u16(&sh, 3);
        assert_eq!(sh[5], 0x02, "handshake type ServerHello");
        // session_id 回显 (offset 43 = sid_len, 44.. = sid)
        assert_eq!(sh[43], 32, "echo sid_len");
        assert_eq!(&sh[44..76], &sid, "echo session_id");
        // cipher (紧跟 sid) = 客户端提供的
        let cipher = [sh[76], sh[77]];
        assert!(
            [[0x13, 0x01], [0x13, 0x02], [0x13, 0x03]].contains(&cipher),
            "cipher 必须是 TLS1.3 且客户端提供的"
        );

        // ---- 遍历 extensions, 校验 key_share 合法 ----
        // hs_body: 03 03 | random32 | sid_len(1)+sid | cipher(2) | comp(1) | extlen(2) | exts
        let ext_len_off = 76 + 2 + 1; // cipher(2)+comp(1) 之后
        let ext_len = u16(&sh, ext_len_off);
        let mut i = ext_len_off + 2;
        let ext_end = i + ext_len;
        let mut saw_keyshare = false;
        let mut saw_supver = false;
        while i + 4 <= ext_end {
            let et = u16(&sh, i);
            let el = u16(&sh, i + 2);
            let data = &sh[i + 4..i + 4 + el];
            if et == 0x0033 {
                // ServerHello key_share: group(2) + key_len(2) + key
                saw_keyshare = true;
                let group = u16(data, 0);
                let klen = u16(data, 2);
                assert_eq!(group, 0x001d, "X25519");
                assert_eq!(klen, 32, "X25519 公钥 32 字节");
                assert_eq!(data.len(), 4 + 32, "key_share 内容长度自洽 (旧版畸形已修)");
            }
            if et == 0x002b {
                saw_supver = true;
                assert_eq!(data, &[0x03, 0x04], "supported_versions = TLS 1.3");
            }
            i += 4 + el;
        }
        assert!(saw_keyshare && saw_supver, "必须有 key_share + supported_versions");

        // ---- CCS + ApplicationData flight ----
        let mut j = 5 + rec_len; // ServerHello record 之后
        assert_eq!(&sh[j..j + 6], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01], "ChangeCipherSpec");
        j += 6;
        assert_eq!(sh[j], 0x17, "ApplicationData");
        let flight_len = u16(&sh, j + 3);
        assert!(
            (2800..=4200).contains(&flight_len),
            "加密 flight 应 ~2.8-4.2KB (旧版仅 21B), 实际 {}",
            flight_len
        );
        assert_eq!(j + 5 + flight_len, sh.len(), "总长度自洽");
    }

    use super::{fetch_real_server_hello, last_connect_us_for, template_is_complete};
    #[allow(unused_imports)]
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 拼一条 TLS record: [ct][03 03][len][body(len 个 0)]。
    fn rec(ct: u8, len: usize) -> Vec<u8> {
        let mut r = vec![ct, 0x03, 0x03];
        r.extend_from_slice(&(len as u16).to_be_bytes());
        r.extend(std::iter::repeat_n(0u8, len));
        r
    }

    #[test]
    fn fallback_template_is_complete() {
        let ch = make_client_hello();
        let fb = fallback_server_hello(&ch, &[0xAB; 32]);
        assert!(template_is_complete(&fb), "fallback 必须含齐 0x16+0x14+0x17");
    }

    #[test]
    fn complete_three_types_ok() {
        let mut t = rec(0x16, 40);
        t.extend(rec(0x14, 1));
        t.extend(rec(0x17, 100));
        assert!(template_is_complete(&t));
    }

    #[test]
    fn tls12_all_handshake_records_incomplete() {
        // TLS 1.2 站: ServerHello + Certificate + SKE + Done 全是 0x16, 无 0x14/0x17。
        let mut t = rec(0x16, 40);
        t.extend(rec(0x16, 800));
        t.extend(rec(0x16, 300));
        t.extend(rec(0x16, 4));
        assert!(!template_is_complete(&t), "全 0x16 (缺 CCS/加密) 必须判不完整");
    }

    #[test]
    fn missing_enc_incomplete() {
        let mut t = rec(0x16, 40);
        t.extend(rec(0x14, 1));
        assert!(!template_is_complete(&t), "缺 0x17 应判不完整");
    }

    #[test]
    fn missing_ccs_incomplete() {
        let mut t = rec(0x16, 40);
        t.extend(rec(0x17, 100));
        assert!(!template_is_complete(&t), "缺 0x14 应判不完整");
    }

    #[test]
    fn trailing_junk_incomplete() {
        // 三型齐, 但末尾拖 2B 垃圾 (不足一条记录头, 循环不处理)。
        // 只有 `pos == t.len()` 尾部等长检能挡, 截断守卫挡不到。
        let mut t = rec(0x16, 40);
        t.extend(rec(0x14, 1));
        t.extend(rec(0x17, 100));
        t.extend_from_slice(&[0xFF, 0xFF]);
        assert!(!template_is_complete(&t), "尾部残字节应判不完整");
    }

    #[test]
    fn truncated_record_incomplete() {
        // 记录头声称 body 100B, 实际只给 10B → 截断帧, 判不完整。
        let mut t = rec(0x16, 40);
        t.extend(rec(0x14, 1));
        let mut bad = vec![0x17, 0x03, 0x03];
        bad.extend_from_slice(&100u16.to_be_bytes());
        bad.extend(std::iter::repeat_n(0u8, 10)); // 只 10B, 不足 100
        t.extend(bad);
        assert!(!template_is_complete(&t), "截断帧应判不完整");
    }

    /// fetch 边界端到端: 假 camouflage 站只回一条 ServerHello(0x16) 单帧 (模拟拆帧/
    /// TLS1.2 站), `fetch_real_server_hello` 必须判不完整、返回 Err —— 决不能把它当合法
    /// 模板灌进 cache 毒化全局。这正是用户 read_exact tail timed out 的复现根因。
    #[tokio::test]
    async fn fetch_rejects_serverhello_only_template() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await; // 读掉 ClientHello
            // 只回一条 ServerHello record: [0x16][03 03][len=48][48B]。缺 0x14/0x17。
            let mut sh = vec![0x16, 0x03, 0x03];
            sh.extend_from_slice(&48u16.to_be_bytes());
            sh.extend(std::iter::repeat_n(0u8, 48));
            let _ = sock.write_all(&sh).await;
            // 保持连接开着让后续读走超时路径, 不主动关。
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        let res = fetch_real_server_hello(&addr.to_string(), false).await;
        assert!(res.is_err(), "只回 ServerHello 的不完整模板必须被拒, 得到: {:?}", res.map(|b| b.len()));
        // connect 已成功 (耗时已记录), 只是模板不完整被拒 → 每主机 connect 耗时必须已写入。
        assert!(
            last_connect_us_for(&addr.to_string()) > 0,
            "fetch 成功后必须记录本主机的 connect 耗时"
        );
    }

    fn extract_key_share(flight: &[u8]) -> Option<(u16, Vec<u8>)> {
        if flight.len() < 5 || flight[0] != 0x16 { return None; }
        let rec_len = u16(flight, 3);
        if flight.len() < 5 + rec_len || rec_len < 44 { return None; }
        let sid_len = flight[43] as usize;
        let cipher_off = 44 + sid_len;
        if cipher_off + 5 > 5 + rec_len { return None; }
        let ext_len_off = cipher_off + 3;
        let ext_len = u16(flight, ext_len_off);
        let ext_start = ext_len_off + 2;
        let ext_end = ext_start + ext_len;
        if ext_end > 5 + rec_len { return None; }
        let mut curr = ext_start;
        while curr + 4 <= ext_end {
            let et = u16(flight, curr);
            let el = u16(flight, curr + 2);
            let dstart = curr + 4;
            let dend = dstart + el;
            if dend > ext_end { break; }
            if et == 0x0033 && el >= 4 {
                let group = u16(flight, dstart) as u16;
                let klen = u16(flight, dstart + 2);
                if dstart + 4 + klen == dend {
                    return Some((group, flight[dstart + 4..dend].to_vec()));
                }
            }
            curr = dend;
        }
        None
    }

    fn extract_enc_body(flight: &[u8]) -> Option<Vec<u8>> {
        if flight.len() < 5 || flight[0] != 0x16 { return None; }
        let sh_len = u16(flight, 3);
        let mut pos = 5 + sh_len;
        while pos + 5 <= flight.len() {
            let ct = flight[pos];
            let rlen = u16(flight, pos + 3);
            let body_end = pos + 5 + rlen;
            if body_end > flight.len() { break; }
            if ct == 0x17 {
                return Some(flight[pos + 5..body_end].to_vec());
            }
            pos = body_end;
        }
        None
    }

    #[test]
    fn patch_server_hello_twice_different_keys_and_bodies_same_headers() {
        let ch = make_client_hello();
        let orig_sid = [0x11u8; 32];
        let fb = fallback_server_hello(&ch, &orig_sid);

        let new_sid = [0x22u8; 32];
        let p1 = patch_server_hello(&fb, &new_sid);
        let p2 = patch_server_hello(&fb, &new_sid);

        // 总长度与所有记录头长度不变
        assert_eq!(p1.len(), fb.len(), "总长度不变");
        assert_eq!(p2.len(), fb.len(), "总长度不变");

        let sh_len_fb = u16(&fb, 3);
        let sh_len_p1 = u16(&p1, 3);
        let sh_len_p2 = u16(&p2, 3);
        assert_eq!(sh_len_p1, sh_len_fb, "ServerHello 记录长度不变");
        assert_eq!(sh_len_p2, sh_len_fb, "ServerHello 记录长度不变");

        // CCS 记录头与内容不变
        let ccs_pos = 5 + sh_len_fb;
        assert_eq!(&p1[ccs_pos..ccs_pos + 6], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        assert_eq!(&p2[ccs_pos..ccs_pos + 6], &[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

        // 0x17 记录头不变
        let enc_pos = ccs_pos + 6;
        assert_eq!(&p1[enc_pos..enc_pos + 5], &fb[enc_pos..enc_pos + 5], "0x17 记录头不变");
        assert_eq!(&p2[enc_pos..enc_pos + 5], &fb[enc_pos..enc_pos + 5], "0x17 记录头不变");

        // session_id/random 逻辑不回归
        assert_eq!(&p1[44..76], &new_sid, "p1 session_id 已替换");
        assert_eq!(&p2[44..76], &new_sid, "p2 session_id 已替换");
        assert_ne!(&p1[11..43], &p2[11..43], "两次 patch 的 server random 必须不同");

        // key_share 公钥不同且合法
        let (g1, ks1) = extract_key_share(&p1).expect("p1 须提取到 key_share");
        let (g2, ks2) = extract_key_share(&p2).expect("p2 须提取到 key_share");
        assert_eq!(g1, 0x001d);
        assert_eq!(g2, 0x001d);
        assert_eq!(ks1.len(), 32);
        assert_eq!(ks2.len(), 32);
        assert_ne!(ks1, ks2, "两次 patch 的 key_share 公钥必须不同");
        assert_eq!(ks1[31] & 0x80, 0, "p1 key_share 最高位必须为 0");
        assert_eq!(ks2[31] & 0x80, 0, "p2 key_share 最高位必须为 0");

        // 0x17 记录体不同
        let enc1 = extract_enc_body(&p1).expect("p1 须提取到 0x17 body");
        let enc2 = extract_enc_body(&p2).expect("p2 须提取到 0x17 body");
        assert_ne!(enc1, enc2, "两次 patch 的 0x17 加密记录体必须不同");
    }

    #[test]
    fn x25519_key_share_msb_always_zero() {
        for _ in 0..50 {
            let k = generate_key_share(0x001d).expect("X25519 key generation");
            assert_eq!(k.len(), 32);
            assert_eq!(k[31] & 0x80, 0, "X25519 u 坐标最高位恒为 0");
        }
    }

    #[test]
    fn p256_key_share_patch() {
        let sid = [0x33u8; 32];
        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]);
        hs_body.extend_from_slice(&[0u8; 32]); // random
        hs_body.push(32);
        hs_body.extend_from_slice(&sid);
        hs_body.extend_from_slice(&[0x13, 0x01]);
        hs_body.push(0x00);

        // group = 0x0017 (P-256), klen = 65, dummy key = [0x55; 65]
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x33, 0x00, 0x45, 0x00, 0x17, 0x00, 0x41]);
        exts.extend_from_slice(&[0x55; 65]);
        hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&exts);

        let mut flight = Vec::new();
        flight.extend_from_slice(&[0x16, 0x03, 0x03]);
        flight.extend_from_slice(&((4 + hs_body.len()) as u16).to_be_bytes());
        flight.push(0x02);
        flight.extend_from_slice(&(hs_body.len() as u32).to_be_bytes()[1..4]);
        flight.extend_from_slice(&hs_body);

        let patched1 = patch_server_hello(&flight, &sid);
        let patched2 = patch_server_hello(&flight, &sid);

        let (g1, ks1) = extract_key_share(&patched1).expect("extract P-256 ks1");
        let (g2, ks2) = extract_key_share(&patched2).expect("extract P-256 ks2");
        assert_eq!(g1, 0x0017);
        assert_eq!(g2, 0x0017);
        assert_eq!(ks1.len(), 65);
        assert_eq!(ks2.len(), 65);
        assert_eq!(ks1[0], 0x04, "P-256 uncompressed point prefix");
        assert_eq!(ks2[0], 0x04, "P-256 uncompressed point prefix");
        assert_ne!(ks1, ks2, "两次生成的 P-256 公钥不同");
        assert_ne!(&ks1[..], &[0x55; 65], "dummy key 已被替换");
    }

    #[test]
    fn malformed_truncated_does_not_panic() {
        // 空输入
        assert_eq!(patch_server_hello(&[], &[0x11; 32]), Vec::<u8>::new());
        // 过短输入
        let short = vec![0x16, 0x03, 0x03];
        assert_eq!(patch_server_hello(&short, &[0x11; 32]), short);
        // 首字节不是 0x16
        let mut not_sh = vec![0x17, 0x03, 0x03];
        not_sh.extend_from_slice(&[0u8; 50]);
        assert_eq!(patch_server_hello(&not_sh, &[0x11; 32]), not_sh);

        // 截断 extensions 或截断 key_share
        let ch = make_client_hello();
        let fb = fallback_server_hello(&ch, &[0x11; 32]);
        let mut truncated = fb.clone();
        truncated.truncate(60); // 截断在 ServerHello 内部
        let p_trunc = patch_server_hello(&truncated, &[0x11; 32]);
        assert!(!p_trunc.is_empty(), "不 panic 且安全返回");

        // 未知 group 保持原样不 panic
        let mut unknown_group = fb.clone();
        // 找到 key_share group 0x001d 改为 0x0099
        for i in 0..unknown_group.len() - 4 {
            if unknown_group[i..i + 4] == [0x00, 0x33, 0x00, 0x24] {
                unknown_group[i + 4] = 0x00;
                unknown_group[i + 5] = 0x99;
                let old_key = unknown_group[i + 8..i + 40].to_vec();
                let patched = patch_server_hello(&unknown_group, &[0x11; 32]);
                let (g, k) = extract_key_share(&patched).expect("extract unknown");
                assert_eq!(g, 0x0099);
                assert_eq!(k, old_key, "未知 group 保持原样公钥");
                break;
            }
        }
    }

    #[test]
    fn patch_preserves_template_is_complete() {
        let ch = make_client_hello();
        let sid = [0xAAu8; 32];
        let fb = fallback_server_hello(&ch, &sid);
        assert!(template_is_complete(&fb));

        let new_sid = [0xBBu8; 32];
        let patched = patch_server_hello(&fb, &new_sid);
        assert!(template_is_complete(&patched), "patch 后的模板必须保持 template_is_complete == true");
    }

    #[test]
    fn test_key_share_group_parsing() {
        let ch = make_client_hello();
        let sid = [0xAAu8; 32];
        let fb = fallback_server_hello(&ch, &sid);
        assert_eq!(key_share_group(&fb), Some((0x001d, 32)));

        let mut unknown_group = fb.clone();
        for i in 0..unknown_group.len() - 4 {
            if unknown_group[i..i + 4] == [0x00, 0x33, 0x00, 0x24] {
                unknown_group[i + 4] = 0x00;
                unknown_group[i + 5] = 0x99;
                break;
            }
        }
        assert_eq!(key_share_group(&unknown_group), Some((0x0099, 32)));
    }

    #[tokio::test]
    async fn fetch_rejects_unknown_key_share_template() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ch = make_client_hello();
        let mut unknown_sh = fallback_server_hello(&ch, &[0xAA; 32]);
        for i in 0..unknown_sh.len() - 4 {
            if unknown_sh[i..i + 4] == [0x00, 0x33, 0x00, 0x24] {
                unknown_sh[i + 4] = 0x00;
                unknown_sh[i + 5] = 0x99;
                break;
            }
        }
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(&unknown_sh).await;
        });
        let res = fetch_real_server_hello(&addr.to_string(), false).await;
        assert!(res.is_err(), "未知 key_share group 模板必须被拒: {:?}", res);
    }

    use super::{merge_templates, BATCH, MAX_TEMPLATES};

    #[test]
    fn test_merge_templates_batch_replace() {
        let old = vec![vec![1], vec![2], vec![3]];
        let new = vec![vec![10], vec![11], vec![12], vec![13], vec![14]];
        assert!(new.len() >= BATCH);
        let merged = merge_templates(old, new.clone());
        assert_eq!(merged, new, "整批成功应整体替换旧池");
    }

    #[test]
    fn test_merge_templates_partial_cap_max() {
        let old = vec![vec![1], vec![2], vec![3], vec![4], vec![5], vec![6], vec![7], vec![8]];
        let new = vec![vec![100], vec![101], vec![102]];
        let merged = merge_templates(old, new);
        assert!(merged.len() <= MAX_TEMPLATES, "合并后长度必须 <= MAX_TEMPLATES");
        assert_eq!(merged.len(), MAX_TEMPLATES);
        assert_eq!(merged[0], vec![100]);
        assert_eq!(merged[1], vec![101]);
        assert_eq!(merged[2], vec![102]);
        assert_eq!(merged[3], vec![1]);
    }

    #[test]
    fn test_merge_templates_consecutive_partial_refreshes() {
        let mut pool = vec![vec![0; 4]];
        for i in 1..=20 {
            let new = vec![vec![i as u8, 1], vec![i as u8, 2]];
            pool = merge_templates(pool, new.clone());
            assert!(pool.len() <= MAX_TEMPLATES, "池长度必须始终 <= MAX_TEMPLATES");
            assert_eq!(pool[0], new[0], "最新批的第 0 项必须在最前");
            assert_eq!(pool[1], new[1], "最新批的第 1 项必须在最前");
        }
    }

    #[test]
    fn test_merge_templates_partial_then_full_shrinks() {
        let mut pool = vec![vec![1], vec![2], vec![3], vec![4], vec![5]];
        // 部分刷新扩充到超过 BATCH
        pool = merge_templates(pool, vec![vec![6], vec![7], vec![8]]);
        assert_eq!(pool.len(), 8);
        // 整批成功刷新
        let full = (10..10 + BATCH).map(|i| vec![i as u8]).collect::<Vec<_>>();
        pool = merge_templates(pool, full.clone());
        assert_eq!(pool.len(), BATCH, "整批成功后池收缩回整批大小");
        assert_eq!(pool, full);
    }

    // ── P0-02: 多记录 0x17 抽干 / fallback 不入池 / 陈旧告警 / 曲线分桶 ────────

    use super::{
        client_key_share_groups, get_server_hello_pfs, host_cache, select_template, stale_age_secs,
        MLKEM768_CT_LEN, STALE_WARN_SECS,
    };

    /// 构造带指定 supported_groups 的最小合法 ClientHello (select_template 测试用)。
    fn make_client_hello_with_key_shares(groups: &[u16]) -> Vec<u8> {
        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x00]; // record header (len 占位)
        let mut hs = vec![0x01, 0x00, 0x00, 0x00]; // hs type + len 占位
        hs.extend_from_slice(&[0x03, 0x03]); // version
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // sid_len = 0
        hs.extend_from_slice(&4u16.to_be_bytes()); // cipher_len
        hs.extend_from_slice(&[0x13, 0x01, 0x13, 0x02]); // ciphers
        hs.extend_from_slice(&[0x01, 0x00]); // compression
        // key_share (0x0033) 扩展
        let mut entries = Vec::new();
        for &g in groups {
            entries.extend_from_slice(&g.to_be_bytes());
            entries.extend_from_slice(&32u16.to_be_bytes());
            entries.extend_from_slice(&[0x11u8; 32]);
        }
        let mut ks_data = (entries.len() as u16).to_be_bytes().to_vec();
        ks_data.extend_from_slice(&entries);
        let mut ext_body = vec![0x00, 0x33];
        ext_body.extend_from_slice(&(ks_data.len() as u16).to_be_bytes());
        ext_body.extend_from_slice(&ks_data);
        hs.extend_from_slice(&(ext_body.len() as u16).to_be_bytes()); // extensions total len
        hs.extend_from_slice(&ext_body);
        let body_len = (hs.len() - 4) as u32;
        hs[1..4].copy_from_slice(&body_len.to_be_bytes()[1..4]);
        let rec_len = hs.len() as u16;
        ch[3..5].copy_from_slice(&rec_len.to_be_bytes());
        ch.extend_from_slice(&hs);
        ch
    }

    /// 假 camouflage 站把加密 flight 拆成 3 条 0x17 记录逐条发出 (模拟真站拆帧) ——
    /// fetch 必须全部捕获, 不能在首个 0x17 (EncryptedExtensions) 处截断 (P0-02)。
    #[tokio::test]
    async fn fetch_captures_multi_record_encrypted_flight() {
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        // 造一个完整模板 (fallback: 0x16+0x14+0x17, key_share X25519 合法), 再把它的
        // 0x17 体拆成 3 条记录。
        let ch = make_client_hello();
        let fb = fallback_server_hello(&ch, &[0xAB; 32]);
        let sh_len = u16(&fb, 3);
        let enc_off = 5 + sh_len + 6; // 0x16 record + 0x14 CCS record 之后
        assert_eq!(fb[enc_off], 0x17);
        let enc_body_len = u16(&fb, enc_off + 3);
        let enc_body = fb[enc_off + 5..].to_vec();
        assert_eq!(enc_body.len(), enc_body_len);
        // 拆 3 份 (第一份故意小, 模拟 EncryptedExtensions 短、证书链长的真实分布)
        let c1 = enc_body_len / 4;
        let parts = [enc_body[..c1].to_vec(), enc_body[c1..c1 * 2].to_vec(), enc_body[c1 * 2..].to_vec()];
        let mut flight = fb[..enc_off].to_vec(); // 0x16 + 0x14
        for part in &parts {
            flight.extend_from_slice(&[0x17, 0x03, 0x03]);
            flight.extend_from_slice(&(part.len() as u16).to_be_bytes());
            flight.extend_from_slice(part);
        }
        let head_len = enc_off;
        tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await; // 读掉 ClientHello
            let _ = sock.write_all(&flight[..head_len]).await;
            let mut pos = head_len;
            while pos < flight.len() {
                tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                let rlen = u16::from_be_bytes([flight[pos + 3], flight[pos + 4]]) as usize;
                let _ = sock.write_all(&flight[pos..pos + 5]).await;
                let _ = sock.write_all(&flight[pos + 5..pos + 5 + rlen]).await;
                pos += 5 + rlen;
            }
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        });
        let t = fetch_real_server_hello(&addr.to_string(), false)
            .await
            .expect("多记录 0x17 flight 必须被完整捕获");
        // 扫记录链: 数 0x17 条数与体总长
        let mut pos = 0;
        let (mut n17, mut total) = (0usize, 0usize);
        while pos + 5 <= t.len() {
            let ct = t[pos];
            let l = u16::from_be_bytes([t[pos + 3], t[pos + 4]]) as usize;
            if ct == 0x17 {
                n17 += 1;
                total += l;
            }
            pos += 5 + l;
        }
        assert_eq!(pos, t.len(), "记录链自洽");
        assert_eq!(n17, 1, "全部 3 条 0x17 记录必须合并为单条 0x17, 防客户端 read_server_handshake 残留字节破坏首帧 TIME_SYNC 解密");
        assert_eq!(total, enc_body_len, "合并后的 0x17 体总长必须等于原 3 条之和 (保留真实证书链尺寸)");
        assert!(template_is_complete(&t));

        // 端到端对齐校验: patch 后送入客户端 read_server_handshake, 后面紧跟模拟 AEAD TIME_SYNC 字节,
        // 必须恰好消费完整个模板、零字节残留。
        let patched = patch_server_hello(&t, &[0xCD; 32]);
        let mut wire = patched.clone();
        wire.extend_from_slice(b"TIME_SYNC_NEXT");
        let mut cursor = std::io::Cursor::new(wire);
        let hs = crate::proxy::pool::read_server_handshake(&mut cursor)
            .await
            .expect("客户端 read_server_handshake 必须正常完成");
        assert_ne!(hs.server_random, [0u8; 32]);
        assert_eq!(
            cursor.position() as usize,
            patched.len(),
            "read_server_handshake 必须消费完 100% 模板字节, 下一字节直指 AEAD TIME_SYNC"
        );
    }

    /// fetch 失败 (降级路径) 时返回的合成 fallback **绝不入池** (P0-02): 入池会让
    /// 后续所有连接重放同一条固定长度合成模板 = 可识别指纹。
    #[tokio::test]
    async fn synthetic_fallback_never_pooled() {
        // 127.0.0.1:1 几乎必然无监听 → fetch 必失败 → 走降级路径。
        let host = "127.0.0.1:1";
        let ch = make_client_hello();
        let (flight, _random) = get_server_hello_pfs(host, &ch, None).await;
        assert_eq!(flight[0], 0x16, "应返回合法 ServerHello flight");
        assert!(template_is_complete(&flight));
        let entry = host_cache(host);
        assert!(
            entry.templates.lock().await.is_empty(),
            "合成 fallback 绝不入模板池"
        );
    }

    /// 陈旧告警在 last_ok_secs == 0 (从未成功装模板) 时也要触发: 以 created_at_secs
    /// 为基准 (P0-02; 旧版 `if last != 0` 使告警永不触发)。
    #[test]
    fn stale_warning_fires_when_last_ok_zero() {
        let now = 1_000_000u64;
        // 从未成功过: 创建超期 → 触发。
        assert_eq!(
            stale_age_secs(0, now - STALE_WARN_SECS - 10, now),
            Some(STALE_WARN_SECS + 10)
        );
        // 刚创建: 不触发。
        assert_eq!(stale_age_secs(0, now, now), None);
        // 成功刷新过: 以 last_ok_secs 为基准 (未超期 → 不触发, 尽管创建更早)。
        assert_eq!(stale_age_secs(now - 10, now - STALE_WARN_SECS - 100, now), None);
        // 成功刷新过但已超期 → 触发。
        assert_eq!(
            stale_age_secs(now - STALE_WARN_SECS - 1, now, now),
            Some(STALE_WARN_SECS + 1)
        );
    }

    /// 模板选择按客户端预发曲线分桶: P-256 模板不得回放给 X25519-only 客户端
    /// (RFC 8446 §4.2.8); 无匹配模板返 None (调用方现场合成 fallback)。
    #[test]
    fn select_template_matches_client_groups() {
        // X25519 模板 (fallback 的 key_share = 0x001d/32)。
        let x_tpl = fallback_server_hello(&make_client_hello(), &[0xAA; 32]);
        assert_eq!(key_share_group(&x_tpl), Some((0x001d, 32)));
        // P-256 模板: 把 fallback 的 key_share group 改写为 0x0017 (选择只看 group)。
        let mut p_tpl = x_tpl.clone();
        let mut found = false;
        for i in 0..p_tpl.len() - 6 {
            if p_tpl[i..i + 6] == [0x00, 0x33, 0x00, 0x24, 0x00, 0x1d] {
                p_tpl[i + 4] = 0x00;
                p_tpl[i + 5] = 0x17;
                found = true;
                break;
            }
        }
        assert!(found, "fallback 必须含可改写的 key_share 槽");
        let templates = vec![p_tpl, x_tpl.clone()];

        // X25519-only 客户端: 必须永远选 X25519 模板 (即使 supported_groups 里广播了 P-256)。
        let ch_x_only = make_client_hello_with_key_shares(&[0x001d]);
        assert_eq!(client_key_share_groups(&ch_x_only), Some(vec![0x001d]));
        for _ in 0..20 {
            let i = select_template(&templates, &ch_x_only).expect("X25519 模板应匹配");
            assert_eq!(key_share_group(&templates[i]), Some((0x001d, 32)));
        }
        // 同时预发 0x11ec + 0x001d 的客户端: 两者皆可 (ML-KEM 按 0x11ec 分桶)。
        let ch_mlkem = make_client_hello_with_key_shares(&[0x11ec, 0x001d]);
        for _ in 0..20 {
            let i = select_template(&templates, &ch_mlkem).expect("应匹配");
            let g = key_share_group(&templates[i]).unwrap().0;
            assert!(g == 0x001d || g == 0x11ec);
        }
        // 两者都没预发的客户端: 无匹配模板 → None。
        let ch_other = make_client_hello_with_key_shares(&[0x0018]);
        assert!(select_template(&templates, &ch_other).is_none());
        // 无 key_share 扩展的客户端: 不限制, 任意模板可匹配。
        let ch_nogroups = make_client_hello();
        assert_eq!(client_key_share_groups(&ch_nogroups), None);
        for _ in 0..10 {
            assert!(select_template(&templates, &ch_nogroups).is_some());
        }
        // 畸形 40 字节短 ClientHello (hs_end ∈ 38..=43): 不得在 client_hello[43] 越界 panic。
        let mut short_ch = vec![0x16, 0x03, 0x01, 0x00, 35, 0x01, 0x00, 0x00, 31];
        short_ch.resize(40, 0);
        assert_eq!(client_key_share_groups(&short_ch), None);
    }

    /// 构造带指定 key_share group/长度的完整 ServerHello flight 模板 (0x16+0x14+0x17,
    /// key 内容为占位字节) —— select_template 分桶/优先级测试用。
    fn make_template_with_key_share(group: u16, klen: usize) -> Vec<u8> {
        let sid = [0x66u8; 32];
        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]);
        hs_body.extend_from_slice(&[0u8; 32]); // random
        hs_body.push(32);
        hs_body.extend_from_slice(&sid);
        hs_body.extend_from_slice(&[0x13, 0x01]);
        hs_body.push(0x00);
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&((4 + klen) as u16).to_be_bytes());
        exts.extend_from_slice(&group.to_be_bytes());
        exts.extend_from_slice(&(klen as u16).to_be_bytes());
        exts.extend_from_slice(&vec![0u8; klen]);
        hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&exts);
        let mut t = Vec::new();
        t.extend_from_slice(&[0x16, 0x03, 0x03]);
        t.extend_from_slice(&((4 + hs_body.len()) as u16).to_be_bytes());
        t.push(0x02);
        t.extend_from_slice(&(hs_body.len() as u32).to_be_bytes()[1..4]);
        t.extend_from_slice(&hs_body);
        t.extend_from_slice(&rec(0x14, 1));
        t.extend_from_slice(&rec(0x17, 64));
        t
    }

    /// PC-009: select_template 按客户端 offered 曲线**顺序优先**匹配 ——
    /// Chrome/FF (预发 [0x11ec, 0x001d]) 在池内有 0x11ec 模板时 100% 拿到 0x11ec;
    /// 池内无 0x11ec 时回落 0x001d; OkHttp (仅预发 [0x001d]) 绝不拿 0x11ec。
    #[test]
    fn select_template_prefers_client_first_offered_group() {
        let m_tpl = make_template_with_key_share(0x11ec, MLKEM768_CT_LEN + 32);
        let x_tpl = make_template_with_key_share(0x001d, 32);
        let templates = vec![x_tpl.clone(), m_tpl.clone()];
        let m_len = MLKEM768_CT_LEN + 32;

        // Chrome/FF 客户端: 池内有 0x11ec 模板 → 100% 选 0x11ec (与真站反射一致, 零分裂)。
        let ch_chrome = make_client_hello_with_key_shares(&[0x11ec, 0x001d]);
        for _ in 0..30 {
            let i = select_template(&templates, &ch_chrome).expect("应匹配 0x11ec 模板");
            assert_eq!(key_share_group(&templates[i]), Some((0x11ec, m_len)));
        }
        // 池内无 0x11ec 模板 → 按 offered 顺序回落到下一曲线 0x001d。
        let only_x = vec![x_tpl];
        for _ in 0..10 {
            let i = select_template(&only_x, &ch_chrome).expect("应回落 0x001d 模板");
            assert_eq!(key_share_group(&only_x[i]), Some((0x001d, 32)));
        }
        // OkHttp 客户端: 即使池内有 0x11ec 模板也绝不会被选中 (绝不回错曲线)。
        let ch_ok = make_client_hello_with_key_shares(&[0x001d]);
        for _ in 0..30 {
            let i = select_template(&templates, &ch_ok).expect("应匹配 0x001d 模板");
            assert_eq!(key_share_group(&templates[i]), Some((0x001d, 32)));
        }
        // 两路模板都无匹配曲线 → None (调用方现场合成 fallback)。
        let ch_other = make_client_hello_with_key_shares(&[0x0018]);
        assert!(select_template(&templates, &ch_other).is_none());
    }

    /// PC-009 端到端: 缓存命中路径对预发 [0x11ec, 0x001d] 的客户端必须返回 0x11ec 模板
    /// (独立 HostCacheRegistry 实例, 零网络)。
    #[test]
    fn cached_server_hello_matches_mlkem_first_for_chrome_client() {
        let reg = HostCacheRegistry::new();
        let host = "camo-mlkem.example.com";
        reg.install_templates_for(
            host,
            vec![
                make_template_with_key_share(0x001d, 32),
                make_template_with_key_share(0x11ec, MLKEM768_CT_LEN + 32),
            ],
        );
        let ch = make_client_hello_with_key_shares(&[0x11ec, 0x001d]);
        let (flight, _random) = reg
            .get_server_hello_from_cached(host, &ch, None)
            .expect("缓存命中");
        assert_eq!(
            key_share_group(&flight),
            Some((0x11ec, MLKEM768_CT_LEN + 32)),
            "Chrome 客户端必须 100% 拿到 0x11ec ServerHello"
        );
    }

    // ── P1-6: 基于独立 HostCacheRegistry 实例的隔离单测 (完全不碰全局 HOST_CACHES) ──

    use super::{Arc, HostCacheRegistry, MAX_HOST_CACHES};

    #[test]
    fn registry_case_normalization_and_partition_isolation() {
        let reg = HostCacheRegistry::new();
        // 大小写归一: 不同写法的同一主机 → 同一个分区。
        let a = reg.get_or_create("Example.COM");
        let a2 = reg.get_or_create("example.com");
        assert!(Arc::ptr_eq(&a, &a2), "大小写不同的同一主机必须归一到同一分区");
        // 不同主机 → 不同分区。
        let b = reg.get_or_create("other.example.com");
        assert!(!Arc::ptr_eq(&a, &b), "不同主机必须是不同分区");
        assert_eq!(reg.len(), 2);
    }

    #[test]
    fn registry_stays_bounded_at_max_host_caches() {
        let reg = HostCacheRegistry::new();
        // 灌满 MAX_HOST_CACHES 个不同键。
        for i in 0..MAX_HOST_CACHES {
            reg.get_or_create(&format!("host{i}.example.com"));
        }
        assert_eq!(reg.len(), MAX_HOST_CACHES);

        // 重设已有键: 不得触发清空。
        reg.get_or_create("host0.example.com");
        assert_eq!(reg.len(), MAX_HOST_CACHES);

        // 新键 + 满表: 整体清空后再插, 表仍有界。
        reg.get_or_create("brand-new.example.com");
        assert!(reg.len() <= MAX_HOST_CACHES, "表必须有界, got {}", reg.len());
    }

    #[test]
    fn registry_cached_server_hello_with_pfs_override_no_network() {
        let reg = HostCacheRegistry::new();
        let host = "camo.example.com";
        // 注入完整模板 (0x16+0x14+0x17), 全程零网络。
        let ch = make_client_hello();
        let template = fallback_server_hello(&ch, &[0xAB; 32]);
        reg.install_templates_for(host, vec![template]);

        // PFS 覆写: 返回的 random 与 flight[11..43] 都必须 == 注入的 32B 公钥。
        let pk = [0x5Au8; 32];
        let (flight, random) = reg
            .get_server_hello_from_cached(host, &ch, Some(&pk))
            .expect("缓存命中必须返回 ServerHello flight");
        assert_eq!(random, pk, "PFS 覆写: 返回的 server_random == 注入公钥");
        assert_eq!(&flight[11..43], &pk, "PFS 覆写: ServerHello.random 已被覆写");
        assert_eq!(flight[0], 0x16, "首记录必须是 Handshake");
        assert!(
            template_is_complete(&flight),
            "注入模板生成的 flight 必须含齐 0x16+0x14+0x17"
        );

        // 表空的主机 → None (不触发懒预热/网络, 纯本地语义)。
        assert!(
            reg.get_server_hello_from_cached("empty.example.com", &ch, None)
                .is_none(),
            "表空时必须返回 None (零网络依赖)"
        );
    }

    /// patch_key_share 对 ServerHello X25519MLKEM768 (0x11ec, 1120B = 1088B ct + 32B X25519)
    /// 的刷新: KEM 密文与 X25519 尾部都必须换血 (P0-03)。
    #[test]
    fn patch_key_share_refreshes_mlkem_hybrid() {
        let sid = [0x44u8; 32];
        const KLEN: usize = MLKEM768_CT_LEN + 32;
        let mut hs_body = Vec::new();
        hs_body.extend_from_slice(&[0x03, 0x03]);
        hs_body.extend_from_slice(&[0u8; 32]); // random
        hs_body.push(32);
        hs_body.extend_from_slice(&sid);
        hs_body.extend_from_slice(&[0x13, 0x01]);
        hs_body.push(0x00);
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&((4 + KLEN) as u16).to_be_bytes());
        exts.extend_from_slice(&[0x11, 0xec]); // group = X25519MLKEM768
        exts.extend_from_slice(&(KLEN as u16).to_be_bytes());
        exts.extend_from_slice(&[0u8; KLEN]); // 占位全零 key
        hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&exts);
        let mut flight = Vec::new();
        flight.extend_from_slice(&[0x16, 0x03, 0x03]);
        flight.extend_from_slice(&((4 + hs_body.len()) as u16).to_be_bytes());
        flight.push(0x02);
        flight.extend_from_slice(&(hs_body.len() as u32).to_be_bytes()[1..4]);
        flight.extend_from_slice(&hs_body);

        let patched = patch_server_hello(&flight, &sid);
        let (g, key) = extract_key_share(&patched).expect("extract 0x11ec ks");
        assert_eq!(g, 0x11ec);
        assert_eq!(key.len(), KLEN);
        assert_ne!(&key[..MLKEM768_CT_LEN], &[0u8; MLKEM768_CT_LEN], "ML-KEM ct 必须被刷新");
        assert_ne!(&key[MLKEM768_CT_LEN..], &[0u8; 32], "X25519 尾部必须被刷新");
        assert_eq!(key[MLKEM768_CT_LEN + 31] & 0x80, 0, "X25519 尾部 MSB 必须为 0 (真临时公钥)");
    }
}

#[cfg(test)]
mod host_isolation_tests {
    use super::*;

    /// 两个不同 camouflage_host 的模板缓存与 last_connect_us 必须完全隔离
    /// (多入站服务器各有 camouflage_host; 共用全局 = 入站 B 回放入站 A 的
    /// ServerHello → 主动探测可识别指纹)。
    #[tokio::test]
    async fn two_hosts_isolated_templates_and_connect_us() {
        let a = host_cache("a.example.com");
        let b = host_cache("b.example.com");

        // 同主机 (含大小写规范化) → 同一个 Arc。
        assert!(Arc::ptr_eq(&a, &host_cache("a.example.com")));
        assert!(Arc::ptr_eq(&a, &host_cache("A.EXAMPLE.COM")));
        assert!(!Arc::ptr_eq(&a, &b), "不同主机必须是不同分区");

        a.templates.lock().await.push(vec![0xAA; 16]);
        a.last_connect_us.store(1234, Ordering::Relaxed);
        a.last_ok_secs.store(9999, Ordering::Relaxed);

        assert_eq!(
            b.templates.lock().await.len(),
            0,
            "b 的模板缓存必须与 a 隔离"
        );
        assert_eq!(
            b.last_connect_us.load(Ordering::Relaxed),
            0,
            "b 的 connect 耗时必须与 a 隔离"
        );
        assert_eq!(b.last_ok_secs.load(Ordering::Relaxed), 0);

        assert_eq!(last_connect_us_for("a.example.com"), 1234);
        assert_eq!(last_connect_us_for("b.example.com"), 0);
    }
}
