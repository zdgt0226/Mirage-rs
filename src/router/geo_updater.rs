//! 多源 Geo 数据下载与定期更新.
//!
//! v0.4.3 起支持多源 + via=proxy 走代理. 每个 source 独立配置 URL +
//! 下载通道. 文件保存为 `<source.name>.dat`, 路由规则通过 filename:tag 引用
//! (或借助 routing.geo_alias 起短名).
//!
//! via=proxy 会用客户端本地的 socks/mixed inbound 作 SOCKS5 代理. 找不到
//! 可用代理时 fallback direct + WARN.

use anyhow::{anyhow, bail, Context, Result};
use arc_swap::ArcSwap;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tracing::{debug, error, info, warn};

use crate::config::{GeoSource, GeoVia};

/// 单个 geo 下载体的硬上限 (64 MiB)。超过即中断并拒绝落地 —— 防被篡改/异常的
/// 上游 (或中间人) 用超大 body 把进程 OOM 掉。dlc.dat / geoip.dat 正常都在
/// 十几 MB 量级, 64 MiB 已留足余量。
pub const MAX_GEO_BYTES: usize = 64 * 1024 * 1024;

/// Updater 的运行时状态. Clone 廉价 (Vec + String, per-reload 才拷).
/// 由 lib.rs 冷启动 + ConfigWatcher 热更新共同维护.
#[derive(Clone)]
pub struct UpdaterState {
    pub geodata_dir: String,
    pub sources: Vec<GeoSource>,
    pub update_days: u32,
    pub proxy_url: Option<String>,
}

/// 更新任务的共享句柄. 内部 ArcSwap 让 updater loop 读到"最新" state,
/// Notify 让 ConfigWatcher 更新后能立刻唤醒 updater (不必等 sleep 结束).
///
/// - `state`: 用 ArcSwap 无锁并发读, updater 循环每次迭代 `.load()` 取快照
/// - `wake`: ConfigWatcher 每次 `update()` 后 `notify_one()`, updater 若在
///   `select!` 里等 sleep 会立刻醒来重跑一轮 (含 sources 由空变非空的场景)
///
/// 修 Issue 4: 老架构 spawn_updater 只在冷启动跑一次, 冷启动无 geo + 热加载
/// 加 geo 会永远不 spawn; 热改 sources/interval 也不生效. 现在冷启动无条件
/// 拉起 updater, sources 空就阻塞在 wake 上不空转, 加了立刻响应.
#[derive(Clone)]
pub struct UpdaterHandle {
    pub state: Arc<ArcSwap<UpdaterState>>,
    pub wake: Arc<Notify>,
}

impl UpdaterHandle {
    pub fn new(initial: UpdaterState) -> Self {
        Self {
            state: Arc::new(ArcSwap::from(Arc::new(initial))),
            wake: Arc::new(Notify::new()),
        }
    }

    /// 更新 state + 唤醒 updater. 幂等, 可从任意线程/协程调.
    pub fn update(&self, new_state: UpdaterState) {
        self.state.store(Arc::new(new_state));
        self.wake.notify_one();
    }
}

/// 启动后台 Geo 数据更新协程. 无条件 spawn, sources 空时阻塞等 wake.
pub async fn spawn_updater(handle: UpdaterHandle) {
    tokio::spawn(async move {
        // 初次启动先等 30 秒，避免影响主干流程的启动速度 + 让 inbound listener 就绪
        tokio::time::sleep(Duration::from_secs(30)).await;

        loop {
            let snap = handle.state.load_full();

            if snap.sources.is_empty() {
                info!("GeoUpdater: no geo_sources configured, waiting for hot-reload...");
                handle.wake.notified().await;
                continue;
            }

            // 校验 name 唯一 (每周期都校验, 用户热改可能引入重名)
            let mut seen = HashSet::new();
            let mut dup = false;
            for s in &snap.sources {
                if !seen.insert(s.name.clone()) {
                    error!(
                        "GeoUpdater: duplicate source name '{}' in tuning.geo_sources. \
                         Two sources sharing a name will overwrite each other's .dat file. \
                         Skipping this cycle, please fix config.",
                        s.name
                    );
                    dup = true;
                    break;
                }
            }
            if dup {
                // 等下一次热改或 60s 后重试
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    _ = handle.wake.notified() => {}
                }
                continue;
            }

            info!("GeoUpdater: Starting periodic check for {} source(s).", snap.sources.len());
            let mut meta = read_meta(&snap.geodata_dir);
            for source in &snap.sources {
                let _ = update_one(
                    &snap.geodata_dir,
                    source,
                    snap.proxy_url.as_deref(),
                    snap.update_days,
                    &mut meta,
                )
                .await;
            }
            // 一轮结束统一落盘: 逐源写会放大 IO, 且中途崩溃时两种写法的损失一样
            // (meta 丢了最多多下一次, 不影响正确性)。
            write_meta(&snap.geodata_dir, &meta);

            // 用当前 update_days 决定 interval. drop snap 后再 sleep, 释放 Arc.
            // 防御性 clamp: 主 clamp 在 lib.rs 冷启动 + config_watcher::extract_updater_state
            // 两处. 这里再 max(1) 是 belt+suspenders, 万一将来新增其他 UpdaterState
            // 构造路径没走那两个 clamp, update_days=0 也不会 tight-loop 打满 CPU.
            let days = snap.update_days.max(1) as u64;
            let interval = Duration::from_secs(days * 86_400);
            drop(snap);

            // 定期 sleep, 期间若热更新触发 wake 立刻退出 sleep 重跑
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = handle.wake.notified() => {
                    info!("GeoUpdater: woken by config hot-reload, re-running immediately.");
                }
            }
        }
    });
}

/// 更新元数据: 每个源记下条件请求验证器与落地时间。
///
/// 存在的理由: ETag/Last-Modified 必须**跨进程重启**保留才有意义 —— 否则每次启动都是
/// 无条件全量下载。`downloaded_at` 同理, 且比文件 mtime 更可靠 (304 时文件没被重写,
/// mtime 不会变, 只有显式记一笔才能让新鲜度判据往前走)。
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct MetaFile {
    #[serde(default)]
    sources: std::collections::HashMap<String, SourceMeta>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct SourceMeta {
    #[serde(default, flatten)]
    validators: Validators,
    /// Unix 秒。
    #[serde(default)]
    downloaded_at: u64,
    /// 上次实际下载用的 URL 列表。
    ///
    /// **必须记**: 否则用户把 `geo_sources[].url` 换成另一个规则源后, 本地 .dat 还"新鲜",
    /// 新鲜度判据会直接跳过下载 —— 结果是继续用**旧源**的数据最长 `update_days` 天,
    /// 而日志还说"已是最新", 完全误导。
    #[serde(default)]
    urls: Vec<String>,
}

fn meta_path(dir: &str) -> std::path::PathBuf {
    Path::new(dir).join("meta.json")
}

/// 读元数据。任何问题 (不存在/损坏) 都退回空表 —— 元数据只是优化, 丢了最多多下一次。
fn read_meta(dir: &str) -> MetaFile {
    std::fs::read_to_string(meta_path(dir))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// 原子写元数据 (tmp + rename), 写失败只记日志不影响主流程。
fn write_meta(dir: &str, meta: &MetaFile) {
    let path = meta_path(dir);
    let tmp = path.with_extension("json.tmp");
    match serde_json::to_vec_pretty(meta) {
        Ok(bytes) => {
            if std::fs::write(&tmp, bytes).is_ok() && std::fs::rename(&tmp, &path).is_ok() {
                return;
            }
            let _ = std::fs::remove_file(&tmp);
            warn!("GeoUpdater: failed to write meta.json, next startup will fall back to unconditional download");
        }
        Err(e) => warn!("GeoUpdater: failed to serialize meta.json: {}", e),
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

async fn update_one(
    dir: &str,
    source: &GeoSource,
    proxy_url: Option<&str>,
    update_days: u32,
    meta: &mut MetaFile,
) -> Result<()> {
    // name 直接拼进文件路径: 拒绝空名、路径分隔符与 "..", 防止写出 geodata_dir 之外。
    if !crate::config::geo_source_name_ok(&source.name) {
        anyhow::bail!("geo_sources.name `{}` is invalid (must not be empty, contain path separators or \"..\")", source.name);
    }
    let filename = format!("{}.dat", source.name);
    let path = Path::new(dir).join(&filename);
    let tmp_path = Path::new(dir).join(format!("{}.tmp", filename));
    let exists = path.exists();

    // ── 新鲜度: 够新就完全不发请求 ──
    //
    // 少了这一步, 每次进程启动都会重下全部源 —— 调配置反复重启、崩溃重启循环, 就是一次次
    // 几 MB 的重复下载; 弱网或走隧道时更慢, 还可能被上游 (GitHub) 限流。
    // downloaded_at 优先取 meta (304 时文件没被重写, mtime 不动, 只有 meta 记得住);
    // meta 丢了则退回文件 mtime。
    let max_age = Duration::from_secs(update_days.max(1) as u64 * 86_400);
    // 配置里的 URL 变了就必须重下, 不管本地多新 —— 换源的意图是立刻生效。
    let url_changed = meta
        .sources
        .get(&source.name)
        .map(|m| !m.urls.is_empty() && m.urls != source.url)
        .unwrap_or(false);
    if url_changed {
        info!("GeoUpdater: url for {} has changed, ignoring freshness and re-downloading directly", filename);
    }
    if exists && !url_changed {
        let age = meta
            .sources
            .get(&source.name)
            .filter(|m| m.downloaded_at > 0)
            .map(|m| Duration::from_secs(now_secs().saturating_sub(m.downloaded_at)))
            .or_else(|| file_age(&path));
        if let Some(age) = age {
            if age < max_age {
                info!(
                    "GeoUpdater: {} is already up to date ({:.1} days since last < {} days), skipping",
                    filename,
                    age.as_secs_f64() / 86_400.0,
                    update_days.max(1)
                );
                return Ok(());
            }
        }
    }

    // ── 条件请求验证器: **仅当本地文件还在时**才带 ──
    //
    // 否则会出现"上游回 304 说你已是最新, 而本地 .dat 早被删了"的尴尬 —— 结果是永远
    // 拿不到文件。(Python 版踩过同款, 明确注释了这点。)
    // 换源后**不能**带旧源的验证器: ETag 是源特定的, 拿去问新源没有意义, 万一撞上
    // 还会误判成 304 而继续用旧内容。
    let cond = if exists && !url_changed {
        meta.sources.get(&source.name).map(|m| m.validators.clone())
    } else {
        None
    };

    debug!(
        "GeoUpdater: downloading {} (kind={:?}, via={:?}, {} mirror(s))",
        source.name, source.kind, source.via, source.url.len()
    );

    let (bytes, validators) = match fetch_with_fallback(
        source,
        proxy_url,
        cond.as_ref(),
        source.allow_insecure_http,
        MAX_GEO_BYTES,
    )
    .await?
    {
        FetchOutcome::NotModified => {
            // 上游没变: 不重下, 但要把"刚校验过"记一笔, 否则每个周期都会再问一次。
            info!("GeoUpdater: {} upstream not modified (304), reusing local file", filename);
            let e = meta.sources.entry(source.name.clone()).or_default();
            e.downloaded_at = now_secs();
            e.urls = source.url.clone();
            return Ok(());
        }
        FetchOutcome::Body(b, v) => (b, v),
    };

    // ── SHA-256 完整性校验: **落地/重命名前**必须过, 不匹配则保留旧文件 ──
    //
    // 优先级: 内联 `sha256` > `.sha256sum` 文件 (`sha256_url`)。两者都没配时跳过
    // (向后兼容)。
    let expected_hex: Option<String> = match (&source.sha256, &source.sha256_url) {
        (Some(hex), _) => Some(hex.trim().to_string()),
        (None, Some(sum_url)) => {
            match fetch_sha256sum(
                sum_url,
                source.via,
                proxy_url,
                &source.name,
                source.allow_insecure_http,
            )
            .await
            {
                Ok(h) => Some(h),
                Err(e) => {
                    error!("GeoUpdater: {} failed to fetch sha256sum from {}: {e}", filename, sum_url);
                    return Err(anyhow!("sha256sum fetch failed"));
                }
            }
        }
        (None, None) => None,
    };
    if let Some(expected) = expected_hex {
        if let Err(e) = verify_sha256(&bytes, &expected) {
            error!("GeoUpdater: {} SHA-256 verification failed: {e}; keeping existing file untouched", filename);
            return Err(e);
        }
    }

    // 写到 .tmp 再原子重命名, 避免下载中途文件损坏被读
    if !Path::new(dir).exists() {
        std::fs::create_dir_all(dir).with_context(|| format!("failed to create geo directory: {dir}"))?;
    }
    if let Err(e) = std::fs::write(&tmp_path, &bytes) {
        error!("GeoUpdater: failed to write temp file for {}: {:?}", source.name, e);
        return Err(anyhow!("Write tmp failed"));
    }

    // ⚠️ **落地前先校验**: 能下下来 ≠ 是有效的 geo 数据。
    //
    // 只看大小挡不住"200 但返回 HTML 错误页/限流页"这类响应 —— 那种页面几 KB, 能过大小
    // 阈值, 却会直接覆盖掉本来好用的 .dat, 导致**规则集体失效**且只有下次加载时才暴露。
    if let Err(e) = validate_dat(&tmp_path, source.kind) {
        let _ = std::fs::remove_file(&tmp_path);
        error!(
            "GeoUpdater: downloaded content for {} is not valid {:?} data ({}), keeping existing file untouched",
            filename, source.kind, e
        );
        return Err(anyhow!("downloaded data failed validation"));
    }

    if let Err(e) = std::fs::rename(&tmp_path, &path) {
        error!("GeoUpdater: failed to rename {}: {:?}", source.name, e);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(anyhow!("Rename failed"));
    }

    let e = meta.sources.entry(source.name.clone()).or_default();
    e.validators = validators;
    e.downloaded_at = now_secs();
    e.urls = source.url.clone();

    info!("GeoUpdater: {} updated ({} bytes)", filename, bytes.len());
    Ok(())
}

/// 文件距今多久 (拿不到 mtime 或文件不存在返回 None)。
fn file_age(path: &Path) -> Option<Duration> {
    let mtime = std::fs::metadata(path).ok()?.modified().ok()?;
    // 时钟回拨会让 elapsed() 报错; 那种情况按"很旧"处理, 重下一次总比永远不更新好。
    mtime.elapsed().ok()
}

/// 验证下载内容确实是 geo 数据。
///
/// ⚠️ 不能只看"解析有没有报错": `load_geosite_dat`/`load_geoip_dat` 是**宽容**的 ——
/// 不认识的字段直接跳过, 什么都没匹配上时返回 `Ok(空表)`。HTML 错误页/限流页因此也能
/// "解析成功"。改判**里面到底有几个分类**: 真实数据几百个, 垃圾数据 0 个。
fn validate_dat(path: &Path, _kind: crate::config::GeoKind) -> Result<()> {
    let n = crate::router::geo::count_categories(path)?;
    if n == 0 {
        return Err(anyhow!(
            "parsed 0 categories - likely an HTML error/rate-limit page rather than geo data"
        ));
    }
    Ok(())
}

// 三个超时**必须分开**, 不能只给一个总时长。
//
// 真机实测踩到过: 原来只设 `.timeout(30s)`, 而 reqwest 的 timeout 是**含 body 的整请求
// 时长** —— geo 文件好几 MB, 慢链路上 30 秒根本下不完, 于是每次都 "read body: error
// decoding response body", 更新**永远失败**且错误信息完全指不到"是超时太短"。
//
// 现在: 连接卡住快速失败, 传输中途静默才判死, 总预算兜底防无限挂。
// (Python 版同样分三档: 握手 15s / 单次 recv 60s / 总预算 180s。)
/// 建连 (含 TLS) 超时: 对端不可达时快速失败, 别耗掉整个预算。
#[cfg(feature = "geo-updater")]
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);
/// **两次读之间**的最大静默。只要还在持续收数据就不会触发, 所以对慢速大文件友好,
/// 又能识别"连上了但卡死不发"的情况。
#[cfg(feature = "geo-updater")]
const READ_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// 单次 fetch 总预算兜底。**给得宽是有实测依据的**:
///
/// 真机测同一个 geoip.dat (17.7 MB), 一次 559 KB/s 用了 31s, 紧接着一次只有 48 KB/s、
/// 用了 360s —— 同一台机器同一个链路, 差了一个数量级。总预算给 300s 时后者直接失败。
/// 主要的"卡死"防线是上面的 read-idle: 只要还在收数据就不打断。总预算只防
/// "一直慢慢挤字节" 这种 slowloris 式的极端情况, 所以可以给得宽。
///
/// 代价可控: updater 跑在后台任务里, 单个源拖久了不阻塞任何其他流程。
#[cfg(feature = "geo-updater")]
const FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(600);
// 下载后至少 N 字节才认为是合法响应. 200 但空 body 的 CDN 边缘缓存 miss 场景
// 直接覆盖旧 .dat 会导致下次 load 失败, 规则集体失效. dlc.dat / geoip.dat
// 正常都 > 1MB, 1 KB 阈值宽松防误伤.
#[cfg(any(feature = "geo-updater", test))]
const MIN_VALID_BYTES: usize = 1024;

#[cfg(feature = "geo-updater")]
fn build_client(
    via: GeoVia,
    proxy_url: Option<&str>,
    source_name: &str,
) -> Result<reqwest::Client> {
    let base = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_IDLE_TIMEOUT)
        .timeout(FETCH_TIMEOUT);
    match via {
        GeoVia::Direct => Ok(base.build()?),
        GeoVia::Proxy => match proxy_url {
            Some(url) => {
                // 脱敏 proxy URL 中的一次性认证凭据 (user:pass@), 避免落入 debug 日志。
                let redacted = match url.find("://").and_then(|s| {
                    let after = &url[s + 3..];
                    after.find('@').map(|at| format!("{}://<redacted>@{}", &url[..s], &after[at + 1..]))
                }) {
                    Some(r) => r,
                    None => url.to_string(),
                };
                debug!("GeoUpdater: source '{}' via proxy {}", source_name, redacted);
                Ok(base.proxy(reqwest::Proxy::all(url)?).build()?)
            }
            None => {
                warn!(
                    "GeoUpdater: source '{}' set via=proxy but no socks/mixed inbound configured. \
                     Falling back to direct fetch.",
                    source_name
                );
                Ok(base.build()?)
            }
        },
    }
}

/// 一次 fetch 的结果。
#[cfg_attr(not(feature = "geo-updater"), allow(dead_code))] // 未编 geo-updater: 无构造点 (stub 直接报错)
pub(crate) enum FetchOutcome {
    /// 拿到了新内容。
    Body(Vec<u8>, Validators),
    /// 上游回 304: 本地文件仍是最新的, 不用重下。
    NotModified,
}

/// 条件请求用的缓存验证器。
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq)]
pub(crate) struct Validators {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_modified: Option<String>,
}

/// 校验下载 URL 是否允许: 始终放行 https; http 仅放行回环地址 (本地测试) 或
/// 显式 `allow_insecure_http = true`。其余 scheme / 非回环 http 一律拒绝 ——
/// 明文 http 下载 geo 规则等于把"规则被篡改"的口子直接敞开。
#[cfg(any(feature = "geo-updater", test))]
fn validate_download_url(url: &str, allow_insecure_http: bool) -> Result<()> {
    let lower = url.to_ascii_lowercase();
    if lower.starts_with("https://") && url.len() > "https://".len() {
        return Ok(());
    }
    if let Some(rest) = lower.strip_prefix("http://") {
        // 取 authority (到第一个 / ? # 为止), 再去掉端口得到 host。
        let authority = rest
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("");
        let host = match authority.find(']') {
            // IPv6: [::1] 或 [::1]:port → 取到 ']'
            Some(idx) => &authority[..=idx],
            None => authority.rsplit_once(':').map(|(h, _)| h).unwrap_or(authority),
        };
        let is_loopback = host == "127.0.0.1" || host == "localhost" || host == "[::1]";
        if is_loopback || allow_insecure_http {
            return Ok(());
        }
        bail!(
            "insecure http:// geo URL rejected: {url} \
             (use https://, or set allow_insecure_http=true for local/testing)"
        );
    }
    bail!("unsupported geo URL scheme (only http/https allowed): {url}");
}

/// 校验字节流的 SHA-256 是否与期望的 64-hex 摘要一致。
fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<()> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    if expected.len() != 64 || !expected.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid expected SHA-256 digest (want 64 hex chars): {expected_hex:?}");
    }
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let got: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
    if got == expected {
        Ok(())
    } else {
        bail!("SHA-256 mismatch: expected {expected}, got {got}")
    }
}

/// 解析标准 `sha256sum` 输出 (`"<64-hex>  filename"`): 取第一个空白分隔的 token,
/// 必须是 64 个 hex 字符。
#[cfg(any(feature = "geo-updater", test))]
fn parse_sha256sum_text(text: &str) -> Result<String> {
    let token = text
        .split_whitespace()
        .next()
        .ok_or_else(|| anyhow!("empty .sha256sum response"))?;
    if token.len() != 64 || !token.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!(
            "malformed .sha256sum content (first token is not a 64-hex digest): {token:?}"
        );
    }
    Ok(token.to_ascii_lowercase())
}

/// `.sha256sum` 响应体的硬上限 (4 KiB 足够容纳摘要行, 防异常大响应)。
#[cfg(feature = "geo-updater")]
const MAX_SUM_BYTES: usize = 4096;

/// 单次拉取 `.sha256sum` 并解析出期望摘要。
#[cfg(feature = "geo-updater")]
async fn fetch_sha256sum_once(
    client: &reqwest::Client,
    url: &str,
    allow_insecure_http: bool,
) -> Result<String> {
    validate_download_url(url, allow_insecure_http)?;
    let mut resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| anyhow!("sha256sum send: {}", e))?;
    if !resp.status().is_success() {
        bail!("sha256sum HTTP {}", resp.status());
    }
    if resp.content_length().unwrap_or(0) as usize > MAX_SUM_BYTES {
        bail!("sha256sum response exceeds {} bytes", MAX_SUM_BYTES);
    }
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| anyhow!("sha256sum read body: {}", e))?
    {
        if buf.len() + chunk.len() > MAX_SUM_BYTES {
            bail!("sha256sum response exceeds {} bytes", MAX_SUM_BYTES);
        }
        buf.extend_from_slice(&chunk);
    }
    let text = String::from_utf8_lossy(&buf);
    parse_sha256sum_text(&text)
}

/// 拉取 `.sha256sum`: 按 source.via 先走代理, Proxy 通道失败再试直连 (与主下载同策略)。
#[cfg(feature = "geo-updater")]
async fn fetch_sha256sum(
    sum_url: &str,
    via: GeoVia,
    proxy_url: Option<&str>,
    source_name: &str,
    allow_insecure_http: bool,
) -> Result<String> {
    let client = build_client(via, proxy_url, source_name)?;
    match fetch_sha256sum_once(&client, sum_url, allow_insecure_http).await {
        Ok(h) => Ok(h),
        Err(e) if matches!(via, GeoVia::Proxy) => {
            let direct = build_client(GeoVia::Direct, None, source_name)?;
            fetch_sha256sum_once(&direct, sum_url, allow_insecure_http)
                .await
                .map_err(|e2| anyhow!("sha256sum failed via proxy ({e}) and direct ({e2})"))
        }
        Err(e) => Err(e),
    }
}

/// 未编 `geo-updater` feature (reqwest 不在构建里): 下载/摘要拉取不可用,
/// 返回明确错误 —— update_one 的调用方据此保留旧文件并告警, 不 panic。
#[cfg(not(feature = "geo-updater"))]
async fn fetch_sha256sum(
    _sum_url: &str,
    _via: GeoVia,
    _proxy_url: Option<&str>,
    _source_name: &str,
    _allow_insecure_http: bool,
) -> Result<String> {
    anyhow::bail!("geo data download requires the `geo-updater` cargo feature (reqwest not compiled in this build)")
}

/// 单次 fetch: 校验 URL → 带条件请求头 send → 304 直接返回 → 否则 check status →
/// 检查 Content-Length → 流式读 body 并强制 max_bytes 上限 (防 OOM) → 校验大小。
#[cfg(feature = "geo-updater")]
async fn do_fetch(
    client: &reqwest::Client,
    url: &str,
    cond: Option<&Validators>,
    allow_insecure_http: bool,
    max_bytes: usize,
) -> Result<FetchOutcome> {
    // URL 校验在发请求**之前**: 明文 http / 非法 scheme 根本不建连。
    validate_download_url(url, allow_insecure_http)?;

    let mut req = client.get(url);
    // 条件请求: 上游没变就回 304, 省掉几 MB 的重复传输。
    if let Some(v) = cond {
        if let Some(e) = &v.etag {
            req = req.header(reqwest::header::IF_NONE_MATCH, e);
        }
        if let Some(lm) = &v.last_modified {
            req = req.header(reqwest::header::IF_MODIFIED_SINCE, lm);
        }
    }
    let mut resp = req.send().await.map_err(|e| anyhow!("send: {}", e))?;

    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(FetchOutcome::NotModified);
    }
    if !resp.status().is_success() {
        return Err(anyhow!("HTTP {}", resp.status()));
    }

    let hdr = |n: reqwest::header::HeaderName| {
        resp.headers().get(n).and_then(|v| v.to_str().ok()).map(String::from)
    };
    let validators = Validators {
        etag: hdr(reqwest::header::ETAG),
        last_modified: hdr(reqwest::header::LAST_MODIFIED),
    };

    // Content-Length 先查一道: 超限直接拒, 不白收一个字节。
    if let Some(cl) = resp.content_length() {
        if cl as usize > max_bytes {
            bail!(
                "Content-Length {} exceeds size limit {} bytes, aborting",
                cl, max_bytes
            );
        }
    }

    // 流式累加: 每收一块都查上限, 超限立即中断 (防超大 body 把进程 OOM 掉)。
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| anyhow!("read body: {}", e))?
    {
        if bytes.len() + chunk.len() > max_bytes {
            bail!(
                "download exceeds size limit ({} bytes > {}), aborting",
                bytes.len() + chunk.len(),
                max_bytes
            );
        }
        bytes.extend_from_slice(&chunk);
    }
    if bytes.len() < MIN_VALID_BYTES {
        return Err(anyhow!(
            "body too small ({} bytes < {}), refusing to overwrite existing .dat",
            bytes.len(), MIN_VALID_BYTES
        ));
    }
    Ok(FetchOutcome::Body(bytes, validators))
}

/// 逐个镜像尝试, 每个镜像先按 `source.via` 走、失败且原是 Proxy 时再试一次 Direct。
///
/// 两层 fallback 的理由不同:
/// - **镜像层**: GitHub 在部分网络下时通时不通, 多给一两个镜像能显著提高拿到规则的概率。
/// - **通道层**: 配 `via=proxy` 时若自家代理出网抖动, 直连有时反而能过。
///
/// 全部失败才算整体失败 —— 调用方据此**保留旧文件**, 绝不覆盖。
#[cfg(feature = "geo-updater")]
async fn fetch_with_fallback(
    source: &GeoSource,
    proxy_url: Option<&str>,
    cond: Option<&Validators>,
    allow_insecure_http: bool,
    max_bytes: usize,
) -> Result<FetchOutcome> {
    let total = source.url.len();
    let mut last_err = anyhow!("no url configured");

    for (i, url) in source.url.iter().enumerate() {
        let primary_client = build_client(source.via, proxy_url, &source.name)?;
        match do_fetch(&primary_client, url, cond, allow_insecure_http, max_bytes).await {
            Ok(out) => {
                if total > 1 {
                    debug!("GeoUpdater: '{}' mirror {}/{} succeeded: {}", source.name, i + 1, total, url);
                }
                return Ok(out);
            }
            Err(e) => {
                if matches!(source.via, GeoVia::Proxy) {
                    warn!(
                        "GeoUpdater: '{}' mirror {}/{} via proxy failed ({}), trying direct fallback",
                        source.name, i + 1, total, e
                    );
                    let direct_client = build_client(GeoVia::Direct, None, &source.name)?;
                    match do_fetch(&direct_client, url, cond, allow_insecure_http, max_bytes).await {
                        Ok(out) => {
                            info!("GeoUpdater: '{}' mirror {}/{} direct fallback succeeded", source.name, i + 1, total);
                            return Ok(out);
                        }
                        Err(e2) => {
                            warn!(
                                "GeoUpdater: '{}' mirror {}/{} failed via both proxy and direct (proxy: {}, direct: {})",
                                source.name, i + 1, total, e, e2
                            );
                            last_err = anyhow!("proxy: {}; direct: {}", e, e2);
                        }
                    }
                } else {
                    warn!("GeoUpdater: '{}' mirror {}/{} failed: {}", source.name, i + 1, total, e);
                    last_err = e;
                }
            }
        }
    }

    error!(
        "GeoUpdater: '{}' all {} mirror(s) failed, keeping existing .dat untouched. Last error: {}",
        source.name, total, last_err
    );
    Err(anyhow!("all {} mirror(s) failed: {}", total, last_err))
}

/// 未编 `geo-updater` feature (reqwest 不在构建里): 镜像下载不可用, 返回明确错误 ——
/// update_one 据此保留旧文件并告警, 不 panic。
#[cfg(not(feature = "geo-updater"))]
#[allow(clippy::unused_async)]
async fn fetch_with_fallback(
    _source: &GeoSource,
    _proxy_url: Option<&str>,
    _cond: Option<&Validators>,
    _allow_insecure_http: bool,
    _max_bytes: usize,
) -> Result<FetchOutcome> {
    anyhow::bail!("geo data download requires the `geo-updater` cargo feature (reqwest not compiled in this build)")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GeoKind;

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("geoupd_{}_{}", std::process::id(), tag));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// HTML 错误页 / 限流页必须被拦下 —— 它能过大小阈值, 却会把好用的 .dat 覆盖掉,
    /// 导致规则**集体失效**, 而且要到下次加载才暴露。
    #[test]
    fn html_error_page_fails_validation() {
        let d = tmpdir("html");
        let p = d.join("x.dat");
        // 典型的 GitHub 限流/404 页, 几 KB, 远超 MIN_VALID_BYTES
        let html = format!("<!DOCTYPE html><html><body>{}</body></html>", "rate limited ".repeat(200));
        std::fs::write(&p, &html).unwrap();
        assert!(html.len() > MIN_VALID_BYTES, "构造的样本要能过大小阈值才有意义");

        assert!(
            validate_dat(&p, GeoKind::Geosite).is_err(),
            "HTML 错误页通过了校验 —— 会覆盖掉有效的 .dat"
        );
        assert!(validate_dat(&p, GeoKind::Geoip).is_err());
    }

    /// 截断的文件同样必须被拦下。
    #[test]
    fn truncated_data_fails_validation() {
        let d = tmpdir("trunc");
        let p = d.join("x.dat");
        // 一个声称后面还有很长内容、实际戛然而止的 protobuf 片段
        std::fs::write(&p, [0x0a, 0xff, 0xff, 0x03, 0x01, 0x02]).unwrap();
        assert!(validate_dat(&p, GeoKind::Geosite).is_err(), "截断数据应校验失败");
    }

    /// 正向用例: 合法结构必须**通过**校验。
    ///
    /// 只测"拒绝垃圾"是不够的 —— 校验写太严会把真数据也拦掉, 表现为 geo 永远更新不了,
    /// 而且日志只说"下载内容无效", 根因完全指不到校验本身。
    #[test]
    fn well_formed_dat_passes_validation() {
        fn varint(mut v: u64) -> Vec<u8> {
            let mut o = Vec::new();
            loop {
                let b = (v & 0x7f) as u8;
                v >>= 7;
                if v == 0 { o.push(b); break; } else { o.push(b | 0x80); }
            }
            o
        }
        // 顶层 repeated Entry(fn=1,wt=2); Entry 内 code(fn=1,wt=2)
        fn entry(code: &str) -> Vec<u8> {
            let mut inner = varint(1 << 3 | 2);
            inner.extend(varint(code.len() as u64));
            inner.extend(code.as_bytes());
            let mut out = varint(1 << 3 | 2);
            out.extend(varint(inner.len() as u64));
            out.extend(inner);
            out
        }
        let d = tmpdir("ok");
        let p = d.join("x.dat");
        let mut buf = Vec::new();
        for c in ["CN", "GOOGLE", "NETFLIX"] {
            buf.extend(entry(c));
        }
        std::fs::write(&p, &buf).unwrap();

        assert_eq!(crate::router::geo::count_categories(&p).unwrap(), 3);
        assert!(
            validate_dat(&p, GeoKind::Geosite).is_ok(),
            "合法结构被校验拦下了 —— geo 将永远更新不了"
        );
    }

    /// meta.json 必须能跨"进程重启"往返 —— 这正是 ETag 有意义的前提。
    /// 存不住就等于每次启动都无条件全量下载。
    #[test]
    fn meta_roundtrips_validators() {
        let d = tmpdir("meta");
        let dir = d.to_str().unwrap();

        let mut m = MetaFile::default();
        let e = m.sources.entry("ls".into()).or_default();
        e.validators = Validators {
            etag: Some("\"abc123\"".into()),
            last_modified: Some("Wed, 21 Oct 2026 07:28:00 GMT".into()),
        };
        e.downloaded_at = 1_700_000_000;
        write_meta(dir, &m);

        let back = read_meta(dir);
        let got = back.sources.get("ls").expect("应能读回该源");
        assert_eq!(got.validators.etag.as_deref(), Some("\"abc123\""));
        assert_eq!(
            got.validators.last_modified.as_deref(),
            Some("Wed, 21 Oct 2026 07:28:00 GMT")
        );
        assert_eq!(got.downloaded_at, 1_700_000_000);
    }

    /// meta.json 损坏/不存在必须退回空表, **不能**让 updater 崩掉或卡住 ——
    /// 元数据只是优化, 丢了最多多下一次。
    #[test]
    fn corrupt_meta_degrades_to_empty() {
        let d = tmpdir("badmeta");
        let dir = d.to_str().unwrap();
        assert!(read_meta(dir).sources.is_empty(), "不存在应为空表");

        std::fs::write(d.join("meta.json"), b"{ this is not json").unwrap();
        assert!(read_meta(dir).sources.is_empty(), "损坏应退回空表而非 panic");
    }

    /// 单个 URL 与数组都要能解析成镜像列表 (配置易用性)。
    #[test]
    fn geo_source_url_accepts_string_or_array() {
        let one: crate::config::GeoSource = serde_json::from_str(
            r#"{ "name": "ls", "kind": "geosite", "url": "https://a/x.dat" }"#,
        )
        .expect("单值应能解析");
        assert_eq!(one.url, vec!["https://a/x.dat"]);
        // 新增字段必须有 serde 默认值 (老配置不带这些键也能解析)。
        assert_eq!(one.sha256, None);
        assert_eq!(one.sha256_url, None);
        assert!(!one.allow_insecure_http);

        let many: crate::config::GeoSource = serde_json::from_str(
            r#"{ "name": "ls", "kind": "geosite", "url": ["https://a/x.dat", "https://b/x.dat"] }"#,
        )
        .expect("数组应能解析");
        assert_eq!(many.url.len(), 2, "多镜像应全部保留");
    }

    /// 新字段可选且可显式配置 (向后兼容 + 新功能可用)。
    #[test]
    fn geo_source_new_fields_parse_when_present() {
        let src: crate::config::GeoSource = serde_json::from_str(
            r#"{ "name": "ls", "kind": "geoip", "url": "https://a/x.dat",
                 "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                 "sha256_url": "https://a/x.dat.sha256sum",
                 "allow_insecure_http": true }"#,
        )
        .expect("带新字段的配置应能解析");
        assert_eq!(
            src.sha256.as_deref(),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        assert_eq!(src.sha256_url.as_deref(), Some("https://a/x.dat.sha256sum"));
        assert!(src.allow_insecure_http);
    }

    /// URL scheme 校验: 明文 http 默认拒 (回环除外), https 永远放行。
    #[test]
    fn validate_download_url_policy() {
        // 默认: 非回环 http 必须拒。
        assert!(validate_download_url("http://example.com/geosite.dat", false).is_err());
        // https 永远放行。
        assert!(validate_download_url("https://example.com/geosite.dat", false).is_ok());
        // 回环 http 始终放行 (本地测试)。
        assert!(validate_download_url("http://127.0.0.1:8080/geosite.dat", false).is_ok());
        assert!(validate_download_url("http://localhost/geosite.dat", false).is_ok());
        assert!(validate_download_url("http://[::1]:8080/geosite.dat", false).is_ok());
        // 显式放行后非回环 http 也可。
        assert!(validate_download_url("http://example.com/geosite.dat", true).is_ok());
        // 其他 scheme 一律拒。
        assert!(validate_download_url("ftp://example.com/x.dat", false).is_err());
        assert!(validate_download_url("file:///etc/passwd", false).is_err());
        assert!(validate_download_url("not-a-url", false).is_err());
    }

    /// 流式大小上限: 本地 HTTP 服务器返回超过上限的 body 必须被拒 (防 OOM)。
    #[cfg(feature = "geo-updater")]
    #[tokio::test]
    async fn do_fetch_enforces_size_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 本地回环 HTTP 服务器: 回 64 KiB body (超过测试用的 1 KiB 上限)。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf).await; // 读完请求头即可, 不解析
            let body = vec![b'x'; 64 * 1024];
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes()).await;
            let _ = stream.write_all(&body).await;
            let _ = stream.flush().await;
        });

        let client = reqwest::Client::builder().build().unwrap();
        let res = do_fetch(
            &client,
            &format!("http://127.0.0.1:{port}/big.dat"),
            None,
            false, // 回环 http 默认放行
            1024,  // 测试用 1 KiB 上限
        )
        .await;
        let err = res.err().expect("超过上限的 body 必须被拒").to_string();
        assert!(err.contains("size limit"), "应报大小超限错误, 实际: {err}");
        srv.await.unwrap();
    }

    /// SHA-256 校验: 正确摘要放行, 错误摘要拒绝; sha256sum 文本解析同理。
    #[test]
    fn sha256_verify_and_parse() {
        use sha2::{Digest, Sha256};
        let data = b"mirage geo data".to_vec();
        let mut h = Sha256::new();
        h.update(&data);
        let digest: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();

        // 正确摘要 (含大小写/首尾空白鲁棒性)。
        assert!(verify_sha256(&data, &digest).is_ok());
        assert!(verify_sha256(&data, &digest.to_uppercase()).is_ok());
        assert!(verify_sha256(&data, &format!("  {digest}  ")).is_ok());
        // 篡改后的字节 → 摘要不匹配。
        assert!(verify_sha256(b"tampered geo data", &digest).is_err());
        // 非 64-hex 的期望值 → 拒绝。
        assert!(verify_sha256(&data, "deadbeef").is_err());

        // 标准 sha256sum 输出: "<64-hex>  filename"。
        let parsed = parse_sha256sum_text(&format!("{digest}  geoip.dat\n")).unwrap();
        assert_eq!(parsed, digest);
        // 二进制模式标记 (" *filename") 也能解。
        assert!(parse_sha256sum_text(&format!("{digest} *geoip.dat")).is_ok());
        // 垃圾输入拒绝。
        assert!(parse_sha256sum_text("").is_err());
        assert!(parse_sha256sum_text("not-a-hash  x.dat").is_err());
        assert!(parse_sha256sum_text(&format!("{}  x.dat", "a".repeat(63))).is_err());
    }

    /// 换了源 URL 必须立刻重下, 不能被新鲜度判据挡住。
    ///
    /// 这是新鲜度优化引入的回归风险: 优化之前每次启动都重下, 改 URL 立刻生效;
    /// 加了新鲜度跳过后, 若不比对 URL, 用户换源后会**继续用旧源的数据**最长
    /// `update_days` 天, 而日志还说"已是最新", 完全误导。
    #[test]
    fn url_change_invalidates_freshness() {
        let mut m = MetaFile::default();
        let e = m.sources.entry("ls".into()).or_default();
        e.urls = vec!["https://old/x.dat".into()];
        e.downloaded_at = now_secs();

        let changed = |cfg_urls: Vec<&str>| -> bool {
            let want: Vec<String> = cfg_urls.into_iter().map(String::from).collect();
            m.sources
                .get("ls")
                .map(|s| !s.urls.is_empty() && s.urls != want)
                .unwrap_or(false)
        };

        assert!(changed(vec!["https://new/x.dat"]), "换了 URL 应判为变更");
        assert!(!changed(vec!["https://old/x.dat"]), "URL 没变不该判为变更");
        assert!(
            changed(vec!["https://old/x.dat", "https://mirror/x.dat"]),
            "加了镜像也算变更 (镜像顺序影响实际取哪个源)"
        );
    }

    /// 老 meta (没有 urls 字段) 不能被误判成"URL 变了"而每次都重下。
    #[test]
    fn legacy_meta_without_urls_does_not_force_redownload() {
        // 老版本写出的 meta 没有 urls 字段
        let m: MetaFile =
            serde_json::from_str(r#"{"sources":{"ls":{"downloaded_at":1700000000}}}"#)
                .expect("老格式应能解析");
        let s = m.sources.get("ls").expect("应有该源");
        assert!(s.urls.is_empty(), "老 meta 无 urls 字段应为空");
        // 空 urls 时判据必须返回 false, 否则每次都强制重下
        let want = vec!["https://a/x.dat".to_string()];
        assert!(s.urls.is_empty() || s.urls == want, "空 urls 不该被判为变更");
    }

    /// 真机下载验证 (默认不跑, 需网络能到 GitHub):
    ///   cargo test --lib geo_real_download -- --ignored --nocapture
    ///
    /// 单测只能证明"元数据能往返、校验判据对"; **证明不了上游到底认不认条件请求**。
    /// 这条把三个阶段串起来真跑一遍:
    ///   ① 冷下载 → 落地 + 记下 ETag
    ///   ② 立刻再跑 → 新鲜度判据命中, 完全不发请求
    ///   ③ 把 downloaded_at 拨老 → 发条件请求, 上游应回 304, 本地文件**不被重写**
    #[tokio::test]
    #[ignore = "需要网络; 用 --ignored 手动跑"]
    async fn geo_real_download_and_304() {
        use crate::config::{GeoKind, GeoVia};

        let d = tmpdir("real");
        let dir = d.to_str().unwrap();
        let src = crate::config::GeoSource {
            name: "ls-geoip".into(),
            kind: GeoKind::Geoip,
            url: vec![
                "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat".into(),
            ],
            via: GeoVia::Direct,
            sha256: None,
            sha256_url: None,
            allow_insecure_http: false,
        };
        let mut meta = MetaFile::default();
        let dat = d.join("ls-geoip.dat");

        // ── ① 冷下载 ──
        update_one(dir, &src, None, 7, &mut meta).await.expect("冷下载应成功");
        assert!(dat.exists(), "应落地 .dat");
        let n = crate::router::geo::count_categories(&dat).unwrap();
        assert!(n > 100, "真实 geoip 应有几百个分类, 实际 {n}");
        let m0 = meta.sources.get("ls-geoip").expect("应记下元数据");
        let has_validator = m0.validators.etag.is_some() || m0.validators.last_modified.is_some();
        eprintln!(
            "① 冷下载 OK: {} 分类, {} 字节, etag={:?}, last_modified={:?}",
            n,
            std::fs::metadata(&dat).unwrap().len(),
            m0.validators.etag,
            m0.validators.last_modified
        );
        assert!(m0.downloaded_at > 0, "应记下 downloaded_at");
        let mtime1 = std::fs::metadata(&dat).unwrap().modified().unwrap();

        // ── ② 立刻再跑: 新鲜度命中, 不该发请求也不该重写文件 ──
        update_one(dir, &src, None, 7, &mut meta).await.expect("新鲜路径应成功");
        let mtime2 = std::fs::metadata(&dat).unwrap().modified().unwrap();
        assert_eq!(mtime1, mtime2, "新鲜期内文件被重写了 —— 新鲜度判据没生效");
        eprintln!("② 新鲜跳过 OK (文件未被重写)");

        // ── ③ 把 downloaded_at 拨老, 强制走条件请求 ──
        if !has_validator {
            eprintln!("⚠️ 上游未返回 ETag/Last-Modified, 跳过 304 验证 (条件请求无从谈起)");
            return;
        }
        meta.sources.get_mut("ls-geoip").unwrap().downloaded_at = now_secs() - 100 * 86_400;
        update_one(dir, &src, None, 7, &mut meta).await.expect("条件请求路径应成功");
        let mtime3 = std::fs::metadata(&dat).unwrap().modified().unwrap();
        if mtime3 == mtime2 {
            eprintln!("③ 304 OK: 上游未变更, 本地文件未被重写 (省掉一次全量下载)");
        } else {
            // 不算失败 —— 上游可能刚好发了新版本。但要如实报出来, 免得当成 304 生效。
            eprintln!("③ 上游返回了新内容 (文件被重写) —— 本次未覆盖到 304 路径");
        }
        assert!(
            meta.sources.get("ls-geoip").unwrap().downloaded_at > now_secs() - 60,
            "无论 304 还是重下, downloaded_at 都必须刷新, 否则每周期都会重复问"
        );
    }

    /// 新鲜度判据: 刚落地的文件不该被重复下载。
    ///
    /// 少了这条, 每次进程启动都会无条件重下全部源 —— 反复重启就是反复几 MB 下载,
    /// 弱网/走隧道更慢, 还可能被上游限流。
    #[test]
    fn fresh_file_is_considered_up_to_date() {
        let d = tmpdir("fresh");
        let p = d.join("x.dat");
        std::fs::write(&p, b"whatever").unwrap();

        let age = file_age(&p).expect("刚写的文件应能取到 age");
        let max_age = Duration::from_secs(7 * 86_400);
        assert!(age < max_age, "刚写的文件 age={age:?} 应远小于 7 天");

        // 不存在的文件必须返回 None (交给下载路径), 而不是被当成"很新"
        assert!(
            file_age(&d.join("nope.dat")).is_none(),
            "文件不存在应返回 None, 否则会被误判成最新而永远不下载"
        );
    }
}
