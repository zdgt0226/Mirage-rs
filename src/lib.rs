// ── 全局 clippy allow: 均为刻意/组织性模式, 非缺陷; 逐条说明理由后翻 -D warnings ──
// while_let_loop: relay/隧道循环刻意用 `loop { match timeout(..).await { Ok(Ok(x)) => body,
//   _ => break } }` 显式表达"任一方向超时/读错 → 拆流", 循环体内还有基于 send 结果的 break,
//   clippy 自己标 MaybeIncorrect(不敢自动改)。改 while-let 会藏起拆流语义且有行为风险。
#![allow(clippy::while_let_loop)]
// items_after_test_module: 少数文件的 #[cfg(test)] mod 后还有非测试项, 纯组织性 lint;
//   为它移动整块 test 模块是无意义的大 churn, 不值当。
#![allow(clippy::items_after_test_module)]
// large_enum_variant: 适配器状态机(MirageStream/SsStream)的 Idle 变体持真实 half(较大),
//   Busy 只是 boxed future; 尺寸差固有。装箱 Idle 反给每次 poll 加一层间接, 每连接一个非热点。
#![allow(clippy::large_enum_variant)]
// too_many_arguments: 数据面入口(proxy_tcp_target / start_transparent)参数多, 但都是独立
//   运行期依赖, 塞进临时结构体只增噪声不增清晰。
#![allow(clippy::too_many_arguments)]

pub mod crypto;
pub mod proxy;
pub mod router;
pub mod dns;
pub mod config;
pub mod time_sync;
pub mod config_watcher;
pub mod ebpf;
pub mod monitor;
pub mod blocklist;
pub mod client_info;
pub mod net_monitor;
pub mod net_util;
pub mod node_uri;
pub mod lite;
#[cfg(feature = "gui")]
pub mod api;
mod startup;

use anyhow::Result;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use tracing::{info, warn, error};

/// 监听非回环地址却没配 auth = **开放代理**: 任何能连到该端口的人都能白嫖隧道,
/// 流量从你的服务端出去, 出口 IP 会被滥用/拉黑 (对抗审查部署尤其致命 —— 招来注意力)。
/// 不阻止启动 (向后兼容既有配置 + 可信内网仍是合法用法), 但必须让用户看见。
fn warn_if_open_proxy(kind: &str, listen: &str, port: u16, has_auth: bool) {
    if has_auth {
        return;
    }
    let loopback = listen.starts_with("127.") || listen == "::1" || listen == "localhost";
    if loopback {
        return;
    }
    warn!(
        "WARNING: {kind} inbound listening on {listen}:{port} with no auth configured = open proxy, \
         anyone who can reach this port can use your tunnel (egress IP may be abused/blacklisted). \
         Please add \"auth\": {{\"username\": \"...\", \"password\": \"...\"}} to this inbound, \
         or change listen back to 127.0.0.1 for local-only use."
    );
}

/// 入站连接计数默认上限: 全局 4096、单 IP 512。
const INBOUND_MAX_GLOBAL: usize = 4096;
const INBOUND_MAX_PER_IP: usize = 512;

/// 单 IP 计数键: 先把 v4-mapped v6 归一成 v4 (复用 [`normalize_peer_ip`](crate::proxy::handler::normalize_peer_ip)),
/// 再把纯 v6 的低 64 位抹 0 (按 /64 前缀分组) —— 否则单一 /64 就能用海量地址绕过单 IP 上限。
fn inbound_conn_key(ip: IpAddr) -> IpAddr {
    match crate::proxy::handler::normalize_peer_ip(ip) {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & !0xffff_ffff_ffff_ffff)),
        v4 => v4,
    }
}

/// 入站连接计数器状态 (全局 + 按 IP 计数)。
struct InboundConnInner {
    global: usize,
    per_ip: HashMap<IpAddr, usize>,
}

/// 入站连接计数: 全局 + 单 IP 双重上限, RAII 守卫 drop 时归还名额。
///
/// 防单一来源用海量连接占满入站名额 (slowloris / 连接洪水): 达上限即关新连接而非排队。
/// 锁用普通 std Mutex —— 计数操作只有几次哈希表操作、从不 await, 无需异步锁; 容忍中毒。
pub(crate) struct InboundConnLimiter {
    inner: Arc<Mutex<InboundConnInner>>,
    max_global: usize,
    max_per_ip: usize,
}

/// 连接名额守卫: drop 时归还 (全局计数 -1; 该 IP 计数 -1, 归零时移除 map 条目)。
pub(crate) struct InboundConnGuard {
    inner: Arc<Mutex<InboundConnInner>>,
    key: IpAddr,
}

impl Drop for InboundConnGuard {
    fn drop(&mut self) {
        // Drop 里不 unwrap 锁, 容忍中毒 (与 mirage_server 的 ConnIpGuard 同理)。
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.global = inner.global.saturating_sub(1);
        if let Some(c) = inner.per_ip.get_mut(&self.key) {
            *c = c.saturating_sub(1);
            if *c == 0 {
                inner.per_ip.remove(&self.key);
            }
        }
    }
}

impl Default for InboundConnLimiter {
    fn default() -> Self {
        Self::with_limits(INBOUND_MAX_GLOBAL, INBOUND_MAX_PER_IP)
    }
}

impl InboundConnLimiter {
    /// 自定义上限 (供单测注入小上限; 生产用 [`Default::default`])。
    pub(crate) fn with_limits(max_global: usize, max_per_ip: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(InboundConnInner {
                global: 0,
                per_ip: HashMap::new(),
            })),
            max_global,
            max_per_ip,
        }
    }

    /// 取一个连接名额; 全局或单 IP 任一达上限返回 None (调用方直接关闭连接)。
    pub(crate) fn try_acquire(&self, peer: IpAddr) -> Option<InboundConnGuard> {
        let key = inbound_conn_key(peer);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.global >= self.max_global {
            return None;
        }
        let cur = inner.per_ip.get(&key).copied().unwrap_or(0);
        if cur >= self.max_per_ip {
            return None;
        }
        inner.global += 1;
        inner.per_ip.insert(key, cur + 1);
        Some(InboundConnGuard {
            inner: self.inner.clone(),
            key,
        })
    }
}

/// 把配置里的上游出口翻译成运行期的 [`UpstreamOutlet`]。配了就说明本服务端当**中转站**。
///
/// 任何错配都返回 Err 而非静默降级为直连 —— 用户配了中转却悄悄走直连, 意味着出口 IP
/// 与预期完全不同(流量从本服务端 IP 裸奔出去), 属于必须让人立刻知道的错配。
pub(crate) fn build_upstream(
    cfg: Option<&crate::config::UpstreamConfig>,
) -> Result<Option<Arc<crate::proxy::upstream::UpstreamOutlet>>> {
    use crate::config::UpstreamConfig;
    use crate::proxy::upstream::UpstreamOutlet;
    #[cfg(feature = "wg-upstream")]
    use crate::proxy::upstream::WgUpstream;

    let Some(cfg) = cfg else { return Ok(None) };

    // UDP 策略的告警两种上游共用: 原因完全相同 —— UDP 未接到上游通道, 放行就会出口 IP 不一致。
    let warn_udp = |block_udp: bool, why: &str| {
        if block_udp {
            info!(
                "UDP policy: block (default) - {why}, allowing it would let UDP connect directly from local machine \
                 (egress IP differs from TCP, causing region mismatch in landing/unlocking scenarios). UDP relay is rejected: \
                 QUIC will fall back to TCP, games/WebRTC unavailable. To keep legacy behavior, explicitly set \"udp\": \"direct\"."
            );
        } else {
            warn!(
                "WARNING: UDP policy: direct - UDP will connect directly from local IP, which differs from TCP upstream egress. \
                 Streaming media over QUIC will be detected as local IP region (and will not fall back to TCP, causing intermittent unlocking issues). \
                 Unless you are sure you want this, it is recommended to revert to default \"udp\": \"block\"."
            );
        }
    };

    match cfg {
        UpstreamConfig::Shadowsocks { server, server_port, password, method, udp } => {
            let m = crate::proxy::shadowsocks::Method::parse(method)?;
            // SIP022: 密钥格式/长度错不会让服务起不来, 而是每条连接都静默失败 (服务看着健康却
            // 代理不了任何东西)。在这里提前解一次, 让它变成"拒绝启动 + 明确报错"。
            if m.is_2022() {
                crate::proxy::shadowsocks::decode_ss2022_psk(password, m.key_len())?;
            }
            info!(
                "Upstream outlet: Shadowsocks {}:{} ({}) - this server acts as transit relay, TCP traffic forwarded via SS",
                server, server_port, method
            );
            let block_udp = matches!(udp, crate::config::UdpPolicy::Block);
            warn_udp(block_udp, "SS UDP is not yet implemented");
            Ok(Some(Arc::new(UpstreamOutlet::Shadowsocks(Arc::new(
                crate::proxy::shadowsocks::SsConfig {
                    server: server.clone(),
                    port: *server_port,
                    password: password.clone(),
                    method: m,
                    block_udp,
                },
            )))))
        }
        #[cfg(feature = "wg-upstream")]
        UpstreamConfig::Wireguard {
            private_key, peer_public_key, preshared_key, endpoint, address, mtu,
            persistent_keepalive, udp, dns,
        } => {
            let wg = crate::proxy::wg::WgConfig {
                private_key: crate::proxy::wg::decode_wg_key(private_key, "private_key")?,
                peer_public_key: crate::proxy::wg::decode_wg_key(peer_public_key, "peer_public_key")?,
                preshared_key: preshared_key
                    .as_deref()
                    .map(|k| crate::proxy::wg::decode_wg_key(k, "preshared_key"))
                    .transpose()?,
                endpoint: endpoint.clone(),
                address: address.parse().map_err(|_| {
                    anyhow::anyhow!("upstream WireGuard: address `{address}` is not a valid IP (without netmask, e.g. 10.0.0.2)")
                })?,
                mtu: *mtu,
                persistent_keepalive: *persistent_keepalive,
                // 隧道内 DNS: 配了则经本隧道解析 (出口与 WG 一致)。非法 IP → 报错不静默。
                dns: dns
                    .as_deref()
                    .map(|s| {
                        s.parse::<std::net::IpAddr>().map_err(|_| {
                            anyhow::anyhow!("upstream WireGuard: dns `{s}` is not a valid IP")
                        })
                    })
                    .transpose()?,
            };
            info!(
                "Upstream outlet: WireGuard {} (in-tunnel address {}) - this server acts as transit relay, TCP traffic forwarded via WG",
                wg.endpoint, wg.address
            );
            match udp {
                crate::config::UdpPolicy::Tunnel => info!(
                    "UDP policy: tunnel (default) - UDP also traverses WG tunnel, sharing same egress IP with TCP."
                ),
                crate::config::UdpPolicy::Block => info!(
                    "UDP policy: block - UDP relay directly rejected. Note that WG tunnel can carry UDP \
                     (tunnel by default); unless intentionally disabled, block will cause QUIC to fall back to TCP, \
                     and games/WebRTC to be unavailable."
                ),
                crate::config::UdpPolicy::Direct => warn!(
                    "WARNING: UDP policy: direct - UDP will connect directly from local IP, which differs from TCP WG egress. \
                     WG tunnel can carry UDP (tunnel by default); unless you know what you are doing, \
                     reverting to \"udp\": \"tunnel\" is recommended."
                ),
            }
            Ok(Some(Arc::new(UpstreamOutlet::Wireguard(WgUpstream::new(wg, *udp)))))
        }
        #[cfg(not(feature = "wg-upstream"))]
        UpstreamConfig::Wireguard { .. } => {
            // 未编 `wg-upstream` feature (boringtun/smoltcp 不在构建里): 明确报错拒绝启动
            // (热重载则拒绝并保留旧表) —— 绝不静默降级为直连 (出口 IP 会裸奔到本机)。
            anyhow::bail!(
                "upstream `wireguard` is configured, but this binary was built without the \
                 `wg-upstream` feature (boringtun/smoltcp not compiled in); \
                 refusing to start rather than relaying traffic directly"
            )
        }
    }
}

/// 配置文件缺失时写一份最小模板, 避免启动直接崩溃。
///
/// ⚠️ **必须在 `scan_runtime_config` 之前调用**（见 `start_proxy` 里的说明）：那个函数负责把
/// config + 环境变量里的全局调参设进全局静态；文件缺失时它会读不到配置，于是所有参数静默回落
/// 到编译期默认值且不打印生效日志，排查很难。
///
/// 模板是**客户端**形态（SOCKS5 入站）。服务端模式会额外 WARN：服务端应走 `install.sh` 或手写
/// 含 `mirage_server` 入站的配置。
fn ensure_default_config(config_path: &str, is_server: bool) -> Result<()> {
    if std::path::Path::new(config_path).exists() {
        return Ok(());
    }
    if is_server {
        warn!(
            "{} does not exist: writing a client default template (SOCKS5 inbound). For server mode, please use install.sh or manually write \
             a config with mirage_server inbound.",
            config_path
        );
    } else {
        info!("{} does not exist, writing client default template", config_path);
    }
    let default_cfg = r#"{
    "log_level": "info",
    "inbounds": [
        {
            "type": "socks",
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": 1080
        }
    ],
    "outbounds": [
        {
            "type": "direct",
            "tag": "direct"
        },
        {
            "type": "block",
            "tag": "block"
        }
    ],
    "routing": {
        "default_outbound": "direct",
        "rules": []
    }
}"#;
    if let Err(e) = std::fs::write(config_path, default_cfg) {
        tracing::error!("Failed to write default config to {}: {}", config_path, e);
        return Err(e.into());
    }
    Ok(())
}

pub async fn start_proxy(config_path: &str, is_server: bool) -> Result<()> {
    crate::startup::init_logging(config_path);

    // ⚠️ 必须在 `scan_runtime_config` **之前**保证配置文件存在: 该函数负责把所有全局调参
    // (含 `tuning.client_hello_guard` 与 `MIRAGE_CH_*` 环境变量覆盖) 设进全局静态。若文件缺失,
    // 它会读不到配置 → 这些参数静默回落到编译期默认值（且不打印生效日志）—— 在"全新安装首启"
    // 这种场景下很难排查。旧实现把默认模板的创建放在 scan 之后 (见 git 历史), 此处提前。
    ensure_default_config(config_path, is_server)?;

    // v0.4 协议: 时间同步从 NTP/HTTP 改为 server 在 handshake 后通过加密 channel
    // 主动下发 (见 src/proxy/mirage_server.rs 和 src/proxy/pool.rs). 这里不再
    // 启动后台 NTP 探测协程.

    // 启动 ConfigWatcher 监控配置热更新
    let crate::startup::RuntimeScan {
        geodata_dir,
        needs_geo,
        ebpf_mode,
        geo_sources,
        geo_update_days,
        socks_proxy_url,
        mut internal_socks_listener,
    } = crate::startup::scan_runtime_config(config_path).await;

    // eBPF 加载决策: ebpf_mode (auto/force/off) × is_server (来自 CLI 子命令).
    // 服务端跑 BPF 全部子系统都无价值 (详见 TuningConfig::ebpf_mode 注释), auto
    // 模式下服务端自动跳过. Off 任何情况都不加载. Force 调试用, 强制加载.
    let enable_ebpf = crate::startup::decide_enable_ebpf(ebpf_mode, is_server);

    // 无条件建 UpdaterHandle + spawn updater. 冷启动无 sources 时 updater 阻
    // 塞在 wake 上不消耗资源, 热更新加了 sources 后 ConfigWatcher 会 notify
    // 醒它立刻拉一轮. 修 Issue 4 方案 C.
    let updater_handle = crate::router::geo_updater::UpdaterHandle::new(
        crate::router::geo_updater::UpdaterState {
            geodata_dir: geodata_dir.clone(),
            sources: geo_sources,
            update_days: geo_update_days,
            proxy_url: socks_proxy_url,
        },
    );
    crate::router::geo_updater::spawn_updater(updater_handle.clone()).await;
    if needs_geo && updater_handle.state.load().sources.is_empty() {
        warn!("Routing rules reference geosite/geoip but `tuning.geo_sources` is empty. \
               Updater is waiting for hot-reload to add sources.");
    } else if !needs_geo {
        info!("No geosite/geoip rules configured - geo updater running but idle (no sources).");
    }
    
    // 自定义 fake-TLS 指纹模板 (client_hello_template): 装入 tls_raw 全局, 出站握手复刻其 JA3/JA4。
    crate::startup::load_tls_fingerprint_template(config_path);

    // ConfigWatcher::new() 会立刻解析配置并加载 Router 和 Outbounds，同时启动后台文件监控线程
    let watcher = match crate::config_watcher::ConfigWatcher::new(config_path, &geodata_dir, updater_handle.clone()) {
        Ok(w) => w,
        Err(e) => {
            tracing::error!("Failed to initialize config watcher: {}", e);
            return Err(e);
        }
    };

    // CoreState 就绪, 起内部 geo SOCKS 的 accept 循环 (端口已在上面绑好并给了 updater)。
    if let Some(l) = internal_socks_listener.take() {
        crate::proxy::internal_socks::serve(l, watcher.state.clone());
    }

    // 初始化 eBPF 引擎 (仅当 enable_ebpf 为 true, server-only 模式默认跳过)
    let (ebpf_engine, xdp_engine, transparent_engine) = crate::startup::init_engines(enable_ebpf);
    
    crate::startup::spawn_ebpf_monitor_tasks(&ebpf_engine, &watcher.state);

    if let Some(xdp) = &xdp_engine {
        let xdp_clone = xdp.clone();
        watcher.set_reload_hook(move |_st| {
            if let Err(e) = xdp_clone.clear_dns_cache() {
                warn!("config hot reload: failed to clear XDP DNS cache map: {}", e);
            }
        });
    }

    let mut inbounds = Vec::new();
    let mut fake_ip_mapper: Option<Arc<crate::dns::fake_ip::FakeIpMapper>> = None;
    let mut gui_enabled = false;
    let mut gui_listen = "127.0.0.1:9090".to_string();
    let mut gui_token: Option<String> = None;
    let mut stats_persist_path: Option<String> = None;
    #[cfg(feature = "gui")]
    let mut gui_cors_origins: Vec<String> = Vec::new();
    #[cfg(feature = "gui")]
    let mut gui_trusted_proxies: Vec<String> = Vec::new();

    if let Ok(content) = std::fs::read_to_string(config_path) {
        if let Ok(config) = serde_json::from_str::<crate::config::Config>(&content) {
            inbounds = config.inbounds;
            // 启动前校验 mirage_server 入站 tag 唯一性: 重复 tag 会导致凭据快照覆盖、鉴权串号
            {
                let mut seen_tags = std::collections::HashSet::new();
                for ib in &inbounds {
                    if let crate::config::InboundConfig::MirageServer { tag, .. } = ib {
                        if !seen_tags.insert(tag.as_str()) {
                            let msg = format!("inbound tag `{tag}` is duplicated");
                            tracing::error!("{msg}");
                            return Err(anyhow::anyhow!("{msg}"));
                        }
                    }
                }
            }
            // 服务端限速: 按 config.routing.device_profiles 装进程级 limiter (mirage_server relay 泵按
            // 连接的客户端 IP 取桶整形)。客户端侧限速走 CoreState.rate_limiter (config_watcher), 互不影响;
            // 纯客户端无 MirageServer 入站时这个全局装了也不会被读, 无副作用。
            {
                let rl = std::sync::Arc::new(
                    crate::proxy::rate_limit::RateLimiter::from_device_profiles(&config.routing.device_profiles),
                );
                if !rl.is_empty() {
                    info!("rate limit (server): device_profiles configured bandwidth limit (TCP traffic shaping per client IP)");
                }
                crate::proxy::rate_limit::set_server_limiter(rl);
            }
            // 多用户限速与配额及本机地址集合: 初始化 mirage_server 的 users 配置与本机网卡 IP 刷新
            if inbounds.iter().any(|ib| matches!(ib, crate::config::InboundConfig::MirageServer { .. })) {
                crate::proxy::user_limits::init_user_limits(&crate::proxy::user_limits::collect_users(&inbounds));
                crate::proxy::user_limits::start_rollover_task();
                crate::net_util::start_local_ips_updater();
            }
            if let Some(gui) = config.gui {
                gui_enabled = gui.enabled;
                gui_listen = gui.listen;
                gui_token = gui.token;
                stats_persist_path = gui.stats_persist_path;
                #[cfg(feature = "gui")]
                {
                    gui_cors_origins = gui.cors_origins;
                    gui_trusted_proxies = gui.trusted_proxies;
                }
            }
            // 统计持久化: 启动即加载 (在流量累积前), 再挂 60s 周期落盘任务。退出落盘见 shutdown。
            if let Some(path) = stats_persist_path.clone() {
                crate::monitor::load_stats(&path);
                tokio::spawn(async move {
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
                    tick.tick().await; // 跳过 interval 的立即首触
                    loop {
                        tick.tick().await;
                        crate::monitor::flush_stats(&path);
                    }
                });
            }
            if let Some(adv) = config.advanced_dns {
                if let Some(iface) = &adv.xdp_interface {
                    if let Some(engine) = &xdp_engine {
                        if let Err(e) = engine.attach(iface) {
                            error!("Failed to attach XDP to interface {}: {}", iface, e);
                        } else {
                            engine.attached.store(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                if let Some(fakeip) = adv.fakeip {
                    if fakeip.enabled {
                        match crate::dns::fake_ip::FakeIpMapper::with_persist(&fakeip.inet4_range, fakeip.persist_path.clone()) {
                            Ok(mapper) => {
                                let mapper = mapper.with_exclude(&fakeip.exclude);
                                info!(
                                    "Fake-IP Mapper initialized with range {} (persist: {}, exclude: {})",
                                    fakeip.inet4_range,
                                    fakeip.persist_path.as_deref().unwrap_or("off"),
                                    fakeip.exclude.len()
                                );
                                let m = Arc::new(mapper);
                                m.clone().spawn_flusher(); // 持久化启用时周期落盘
                                fake_ip_mapper = Some(m);
                            }
                            Err(e) => error!("Failed to initialize Fake-IP Mapper with range {}: {}", fakeip.inet4_range, e),
                        }
                    }
                }
            }
        }
    }

    // 热重载钩子 (P1-16):
    // 1. fake-ip 排除名单随 advanced_dns.fakeip.exclude 更新 (mapper 内原子换新, 不阻塞并发查询)。
    //    新配置未启用 fakeip 时保持现名单不动 (mapper 无法在运行时拆除)。
    if let Some(fm) = &fake_ip_mapper {
        let fm = fm.clone();
        watcher.set_reload_hook(move |st| {
            if let Some(rs) = st
                .advanced_dns
                .as_ref()
                .and_then(|adv| adv.fakeip.as_ref())
                .filter(|f| f.enabled)
                .map(|f| &f.exclude)
            {
                fm.update_exclude(rs);
            }
        });
    }
    // 2. 清空所有 DNS forwarder 缓存: 防热重载后旧上游/旧规则的陈旧答案继续存活。
    watcher.set_reload_hook(|_st| {
        crate::dns::server::clear_all_dns_caches();
    });


    if gui_enabled {
        // WebUI 走 `gui` 编译特性 (默认开)。headless/纯服务端可 `--no-default-features` 剔掉整个
        // api 模块 (无 axum/tower-http、无 HTTP 面/config 写/日志读, 更小二进制 + 更小攻击面)。
        #[cfg(feature = "gui")]
        {
            let gui_state = watcher.state.clone();
            let ebp = ebpf_engine.clone();
            let xdp = xdp_engine.clone();
            let listen = gui_listen.clone();
            let cfg_path = config_path.to_string();
            let token = gui_token.clone();
            let cors_origins = gui_cors_origins.clone();
            // 可信反向代理 (P1-03): 仅直连源 IP 落在这些网段内时才采信 X-Forwarded-For /
            // X-Forwarded-Proto (见 api::auth_mw / api::request_is_https)。非法项在 config
            // check (semantic_issues) 阶段已被拦; 这里逐项防御性跳过并 WARN (fail-closed:
            // 解析失败 = 不信任该段, 对应 header 被忽略)。
            let mut trusted_proxies: Vec<ipnet::IpNet> = Vec::new();
            for s in &gui_trusted_proxies {
                match crate::router::parse_ip_nets(std::slice::from_ref(s)) {
                    Ok(mut nets) => trusted_proxies.append(&mut nets),
                    Err(bad) => tracing::warn!("gui.trusted_proxies: `{bad}` is not a valid IP/CIDR; ignored"),
                }
            }
            tokio::spawn(async move {
                crate::api::start_server(&listen, gui_state, ebp, xdp, cfg_path, token, is_server, cors_origins, trusted_proxies).await;
            });
        }
        #[cfg(not(feature = "gui"))]
        {
            let _ = (&gui_listen, &gui_token); // 抑制未用告警 (headless 构建)
            warn!(
                "config has gui.enabled but this binary was built without WebUI (feature `gui` not enabled) - console unavailable. \
                 For console, please use default build (with gui)."
            );
        }
    }

    if inbounds.is_empty() {
        warn!("No inbounds configured!");
    }

    // 退出时要显式摘掉的 tc 过滤器 (见 TcDivertEngine::detach)。
    let mut tc_divert_engine: Option<std::sync::Arc<crate::ebpf::TcDivertEngine>> = None;

    for inbound in inbounds {
        let state_clone = watcher.state.clone();
        let ebpf_clone = ebpf_engine.clone();
        let fake_mapper_clone = fake_ip_mapper.clone();

        match inbound {
            crate::config::InboundConfig::Socks { tag, listen, port, auth } => {
                let listen_addr = crate::net_util::join_host_port(&listen, port);
                let inbound_tag: std::sync::Arc<str> = tag.as_str().into();
                warn_if_open_proxy("socks", &listen, port, auth.is_some());
                let auth = auth.clone().map(std::sync::Arc::new);
                tokio::spawn(async move {
                    if let Ok(listener) = tokio::net::TcpListener::bind(&listen_addr).await {
                        info!("SOCKS5 listening on {}", listen_addr);
                        // 连接双重上限守卫: 达上限即关不排队 (防 slowloris / 连接洪水占满名额)。
                        let limiter = Arc::new(InboundConnLimiter::default());
                        loop {
                            match listener.accept().await {
                                Ok((stream, peer)) => {
                                    let Some(guard) = limiter.try_acquire(peer.ip()) else {
                                        warn!(
                                            "SOCKS5 inbound connection limit reached, closing {}",
                                            peer.ip()
                                        );
                                        drop(stream);
                                        continue;
                                    };
                                    let st = state_clone.clone();
                                    let ebp = ebpf_clone.clone();
                                    let fm = fake_mapper_clone.clone();
                                    let au = auth.clone();
                                    let tg = inbound_tag.clone();
                                    tokio::spawn(async move {
                                        let _guard = guard;
                                        crate::proxy::handler::handle_client(
                                            stream,
                                            st,
                                            ebp,
                                            fm,
                                            au,
                                            Some(tg),
                                        )
                                        .await;
                                    });
                                }
                                Err(e) => {
                                    error!("SOCKS5 accept error: {}", e);
                                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                }
                            }
                        }
                    } else {
                        error!("Failed to bind SOCKS5 on {}", listen_addr);
                    }
                });
            }
            crate::config::InboundConfig::Shadowsocks { tag, listen, port, method, password } => {
                let listen_addr = crate::net_util::join_host_port(&listen, port);
                let inbound_tag: std::sync::Arc<str> = tag.as_str().into();
                let m = match crate::proxy::shadowsocks::Method::parse(&method) {
                    Ok(m) if m.is_2022() => {
                        error!("SS inbound `{tag}` method `{method}` is SIP022, inbound not supported yet, not started");
                        continue;
                    }
                    Ok(m) => m,
                    Err(e) => {
                        error!("SS inbound `{tag}` method is invalid: {e}, not started");
                        continue;
                    }
                };
                let pw: std::sync::Arc<str> = password.as_str().into();
                tokio::spawn(async move {
                    if let Ok(listener) = tokio::net::TcpListener::bind(&listen_addr).await {
                        info!("Shadowsocks inbound listening on {} (SIP004 {:?})", listen_addr, m);
                        // 连接双重上限守卫: 达上限即关不排队 (防 slowloris / 连接洪水占满名额)。
                        let limiter = Arc::new(InboundConnLimiter::default());
                        loop {
                            match listener.accept().await {
                                Ok((stream, peer)) => {
                                    let Some(guard) = limiter.try_acquire(peer.ip()) else {
                                        warn!("Shadowsocks inbound connection limit reached, closing {}", peer.ip());
                                        drop(stream);
                                        continue;
                                    };
                                    let st = state_clone.clone();
                                    let pwc = pw.clone();
                                    let tg = inbound_tag.clone();
                                    tokio::spawn(async move {
                                        let _guard = guard;
                                        crate::proxy::ss_inbound::handle_ss_client(
                                            stream, st, m, pwc, tg,
                                        )
                                        .await;
                                    });
                                }
                                Err(e) => {
                                    error!("Shadowsocks accept error: {}", e);
                                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                }
                            }
                        }
                    } else {
                        error!("Failed to bind Shadowsocks inbound on {}", listen_addr);
                    }
                });
            }
            crate::config::InboundConfig::MirageServer {
                tag,
                listen,
                port,
                password,
                users,
                camouflage_host,
                brutal_rate_mbps,
                auth_ts_tolerance_secs,
                upstream,
                pfs,
                transport,
                quic_window_mb,
                quic_erasure_cc,
                quic_obfs,
                quic_key_path,
                quic_cert_path,
                allow_local_targets,
                ..
            } => {
                #[cfg(not(feature = "quic"))]
                let _ = (&quic_window_mb, &quic_erasure_cc, &quic_obfs, &quic_key_path, &quic_cert_path); // 仅 quic 特性下使用
                let listen_addr = crate::net_util::join_host_port(&listen, port);
                let cam_host = camouflage_host.unwrap_or_else(|| "www.apple.com".to_string());
                // 凭据快照: [0]=("default", 主密码), 其余=多用户 users。按 tag 注册到全局表, 支持热重载原子替换。
                let creds_vec = crate::proxy::mirage_server::build_creds(&password, &users);
                let creds = crate::proxy::mirage_server::register_creds(&tag, creds_vec);
                let ebp = ebpf_clone.clone();
                // 0 视为未启用 (兼容旧 install.sh 模板里写 0 表示 "no brutal")
                let brutal_bps = brutal_rate_mbps
                    .filter(|m| *m > 0)
                    .map(|m| m * 125_000);
                // 入站旧 upstream: 用服务端路由表里那份实例 (同一个 Arc), 不另建 —— 另建会以同一
                // WG 私钥起第二个会话, 对端在两个会话间漫游, 两边连接互相打断。
                let ss_upstream = match crate::proxy::mirage_server::server_router::current_server_router_state() {
                    Some(st) => st.inbound_upstreams.get(&tag).cloned(),
                    None => match build_upstream(upstream.as_ref()) {
                        Ok(v) => v,
                        Err(e) => { error!("invalid upstream outlet config, server not started: {e}"); continue; }
                    },
                };
                match transport {
                    crate::config::Transport::Quic => {
                        #[cfg(feature = "quic")]
                        tokio::spawn(async move {
                            crate::proxy::mirage_server::start_quic_server(
                                &listen_addr,
                                creds,
                                &cam_host,
                                auth_ts_tolerance_secs,
                                ss_upstream,
                                pfs,
                                quic_window_mb.unwrap_or(crate::config::DEFAULT_QUIC_WINDOW_MB),
                                // 配了 brutal_rate_mbps → 下行定速; 否则 erasure / 原生
                                crate::proxy::quic::QuicCc::from_config(quic_erasure_cc.unwrap_or(true), brutal_bps),
                                quic_obfs.clone(),
                                quic_key_path.as_deref(),
                                quic_cert_path.as_deref(),
                                allow_local_targets,
                                Some(tag.clone()),
                            ).await;
                        });
                        #[cfg(not(feature = "quic"))]
                        error!("MirageServer transport=quic requires building with `--features quic`, this inbound not started (see docs/quic-transport-design.md)");
                    }
                    crate::config::Transport::Tcp => {
                        tokio::spawn(async move {
                            crate::proxy::mirage_server::start_server(
                                &listen_addr,
                                creds,
                                &cam_host,
                                ebp,
                                brutal_bps,
                                auth_ts_tolerance_secs,
                                ss_upstream,
                                pfs,
                                allow_local_targets,
                                Some(tag.clone()),
                            ).await;
                        });
                    }
                }
            }
            crate::config::InboundConfig::Mixed { tag, listen, port, auth } => {
                let listen_addr = crate::net_util::join_host_port(&listen, port);
                let inbound_tag: std::sync::Arc<str> = tag.as_str().into();
                warn_if_open_proxy("mixed", &listen, port, auth.is_some());
                let auth = auth.clone().map(std::sync::Arc::new);
                tokio::spawn(async move {
                    if let Ok(listener) = tokio::net::TcpListener::bind(&listen_addr).await {
                        tracing::info!("Mixed inbound listening on {}", listen_addr);
                        // 连接双重上限守卫: 达上限即关不排队 (防 slowloris / 连接洪水占满名额)。
                        let limiter = Arc::new(InboundConnLimiter::default());
                        loop {
                            match listener.accept().await {
                                Ok((stream, peer)) => {
                                    let Some(guard) = limiter.try_acquire(peer.ip()) else {
                                        warn!(
                                            "Mixed inbound connection limit reached, closing {}",
                                            peer.ip()
                                        );
                                        drop(stream);
                                        continue;
                                    };
                                    let st = state_clone.clone();
                                    let ebp = ebpf_clone.clone();
                                    let fm = fake_mapper_clone.clone();
                                    let au = auth.clone();
                                    let tg = inbound_tag.clone();
                                    tokio::spawn(async move {
                                        let _guard = guard;
                                        crate::proxy::mixed::handle_client(
                                            stream,
                                            st,
                                            ebp,
                                            fm,
                                            au,
                                            Some(tg),
                                        )
                                        .await;
                                    });
                                }
                                Err(e) => {
                                    error!("Mixed accept error: {}", e);
                                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                                }
                            }
                        }
                    } else {
                        tracing::error!("Failed to bind Mixed inbound on {}", listen_addr);
                    }
                });
            }
            crate::config::InboundConfig::Transparent { tag, listen, port, interface, proxy_local, dns_hijack, ipv6_fail_closed } => {
                let inbound_tag: std::sync::Arc<str> = tag.as_str().into();
                let listen_addr = crate::net_util::join_host_port(&listen, port);
                // 本机出向重定向 (cgroup/connect4): 开启后网关本机自身 fake-IP 流量也走代理。
                let cgroup_engine = if let (true, true, Some(fm)) = (proxy_local, enable_ebpf, &fake_ip_mapper) {
                    let net = fm.network();
                    let prefix = fm.prefix_len();
                    match crate::ebpf::CgroupConnectEngine::init(port, net, prefix) {
                        Ok(eng) => match eng.attach("/sys/fs/cgroup") {
                            Ok(()) => {
                                info!("cgroup_connect took over local outbound fake-IP traffic (local traffic also proxied)");
                                Some(std::sync::Arc::new(eng))
                            }
                            Err(e) => {
                                error!("cgroup_connect attach failed, local traffic will not be proxied: {}", e);
                                None
                            }
                        },
                        Err(e) => {
                            warn!("cgroup_connect initialization failed, local traffic will not be proxied: {}", e);
                            None
                        }
                    }
                } else {
                    None
                };
                // 纯 eBPF 抓裸-IP 转发流量 (与 sk_lookup fake-IP 拦截互补): 配了网卡才挂 tc_divert。
                if let Some(iface) = interface {
                    if enable_ebpf {
                        // MSS clamp 的 mtu: 取该网卡 MTU (PPPoE 会是 1492), 读不到则 1500。
                        let mtu: u32 = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", iface))
                            .ok().and_then(|s| s.trim().parse().ok()).unwrap_or(1500);
                        // fake-IP 段传给 tc_divert 做 ICMP echo 本地反射 (LAN 客户端 ping 代理域名可通)。
                        // fake-ip 未启用 (mapper None) → 传 0.0.0.0/0, mask=0 关闭反射。
                        let (fk_net, fk_prefix) = fake_ip_mapper.as_ref()
                            .map(|fm| (fm.network(), fm.prefix_len()))
                            .unwrap_or((std::net::Ipv4Addr::UNSPECIFIED, 0));
                        match crate::ebpf::TcDivertEngine::init(port, mtu, fk_net, fk_prefix, dns_hijack, ipv6_fail_closed) {
                            Ok(engine) => {
                                let engine = std::sync::Arc::new(engine);
                                let cidrs = watcher.state.load().direct_v4_cidrs();
                                if let Err(e) = engine.sync_direct_cidrs(&cidrs) {
                                    warn!("tc_divert direct_cidr initial load failed: {}", e);
                                }
                                match engine.attach(&iface) {
                                    Ok(()) => {
                                        info!("tc_divert took over raw IP forward traffic on {} ({} direct fast-path prefixes)", iface, cidrs.len());
                                        tc_divert_engine = Some(engine.clone());
                                        // 热重载后按新规则刷新 direct_cidr map
                                        let eng = engine.clone();
                                        watcher.set_reload_hook(move |st| {
                                            if let Err(e) = eng.sync_direct_cidrs(&st.direct_v4_cidrs()) {
                                                warn!("tc_divert direct_cidr hot reload refresh failed: {}", e);
                                            }
                                        });
                                    }
                                    Err(e) => error!("tc_divert attach {} failed, raw IP forward traffic will not be taken over: {}", iface, e),
                                }
                            }
                            Err(e) => warn!("tc_divert initialization failed, raw IP forward traffic will not be taken over: {}", e),
                        }
                    } else {
                        warn!("Transparent interface={} configured but eBPF not enabled, tc_divert skipped", iface);
                    }
                }
                let trans_eng = transparent_engine.clone();
                // DNS 劫持: 开启时建一个"只处理查询、不 serve"的 forwarder, 与 dns 入站
                // 共用同一个 fake_ip_mapper, 交给透明 UDP/TCP 路径应答 port-53 流量。
                let hijack_state = state_clone.clone();
                let hijack_fm = fake_mapper_clone.clone();
                let hijack_xdp = xdp_engine.clone();
                tokio::spawn(async move {
                    if let (Some(te), Some(fm)) = (trans_eng, fake_mapper_clone) {
                        let dns_hijack_fwd = if dns_hijack {
                            match crate::dns::server::DnsForwarder::for_hijack(
                                hijack_state, hijack_fm, hijack_xdp,
                            ).await {
                                Ok(f) => { info!("DNS hijack enabled: port 53 queries through LAN will be answered locally"); Some(f) }
                                Err(e) => { error!("failed to construct DNS hijack forwarder, hijacking disabled: {}", e); None }
                            }
                        } else { None };
                        let net = fm.network();
                        let prefix = fm.prefix_len();
                        if let Err(e) = crate::proxy::transparent::start_transparent(
                            inbound_tag.clone(), &listen_addr, state_clone, ebpf_clone, fm, te, net, prefix, cgroup_engine, dns_hijack_fwd
                        ).await {
                            tracing::error!("Transparent proxy listener failed: {}", e);
                        }
                    } else {
                        tracing::error!("Transparent inbound requires fake_ip and eBPF transparent engine to be enabled");
                    }
                });
            }
            crate::config::InboundConfig::Dns { tag, listen, port } => {
                let listen_addr = crate::net_util::join_host_port(&listen, port);
                let dns_tag: std::sync::Arc<str> = tag.as_str().into();
                let st_for_dns = state_clone.clone();
                let fm_for_dns = fake_mapper_clone.clone();
                let xdp_for_dns = xdp_engine.clone();
                tokio::spawn(async move {
                    if let Ok(addr) = listen_addr.parse::<std::net::SocketAddr>() {
                        let _ = crate::dns::server::DnsForwarder::start(
                            dns_tag,
                            addr,
                            st_for_dns,
                            fm_for_dns,
                            xdp_for_dns,
                        ).await;
                    }
                });
            }
        }
    }

    // Keep main thread alive
    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(mut sigterm) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = sigterm.recv() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
    info!("Shutting down Mirage-rs...");
    // 退出前最终落盘 fake-IP 映射 (周期 flush 之外, 保住最近 <60s 的新分配)。
    if let Some(m) = &fake_ip_mapper {
        m.flush();
    }
    // 退出前最终落盘统计 (周期 flush 之外, 保住最近 <60s 的增量)。
    if let Some(path) = &stats_persist_path {
        crate::monitor::flush_stats(path);
    }
    // 清理透明代理 fake-IP 本地路由 (若装过). best-effort, 失败无害.
    crate::proxy::transparent_net::cleanup().await;
    // 摘掉 tc 过滤器: 下面是 process::exit(0), 析构不跑, 不显式摘就会留在网卡上。
    if let Some(e) = &tc_divert_engine {
        e.detach();
    }
    std::process::exit(0);
}

#[cfg(test)]
mod inbound_conn_limiter_tests {
    use super::{inbound_conn_key, InboundConnLimiter};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn v4(o1: u8, o2: u8, o3: u8, o4: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(o1, o2, o3, o4))
    }

    #[test]
    fn default_limits_are_4096_and_512() {
        let l = InboundConnLimiter::default();
        assert_eq!(l.max_global, 4096);
        assert_eq!(l.max_per_ip, 512);
    }

    #[test]
    fn per_ip_cap_enforced_and_released_on_drop() {
        let l = InboundConnLimiter::with_limits(100, 2);
        let a = v4(10, 0, 0, 1);
        let g1 = l.try_acquire(a).unwrap();
        let g2 = l.try_acquire(a).unwrap();
        assert!(l.try_acquire(a).is_none(), "单 IP 达上限应拒");

        // IPv6 /64 分组: 同一 /64 的两个地址共享单 IP 上限。
        let v6a = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 1));
        let v6b = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0xdb8, 0, 1, 0xffff, 0xffff, 0xffff, 0xffff,
        ));
        assert_eq!(
            inbound_conn_key(v6a),
            inbound_conn_key(v6b),
            "同一 /64 应归入同一计数键"
        );
        let h1 = l.try_acquire(v6a).unwrap();
        let h2 = l.try_acquire(v6b).unwrap();
        assert!(
            l.try_acquire(v6a).is_none(),
            "同 /64 的两个地址应共享单 IP 上限"
        );

        // Drop 归还: 全部名额归还后, map 应清理为空。
        drop(g1);
        drop(g2);
        drop(h1);
        drop(h2);
        let inner = l.inner.lock().unwrap();
        assert!(inner.per_ip.is_empty(), "全部归还后 per_ip map 应清理为空");
        assert_eq!(inner.global, 0);
    }

    #[test]
    fn global_cap_across_distinct_ips_and_released_on_drop() {
        let l = InboundConnLimiter::with_limits(3, 100);
        let ga = l.try_acquire(v4(1, 1, 1, 1)).unwrap();
        let gb = l.try_acquire(v4(2, 2, 2, 2)).unwrap();
        let gc = l.try_acquire(v4(3, 3, 3, 3)).unwrap();
        assert!(
            l.try_acquire(v4(4, 4, 4, 4)).is_none(),
            "全局达上限应拒 (即使是新 IP)"
        );

        drop(gb);
        let gd = l.try_acquire(v4(5, 5, 5, 5)).unwrap();
        drop(ga);
        drop(gc);
        drop(gd);
        let inner = l.inner.lock().unwrap();
        assert_eq!(inner.global, 0);
        assert!(inner.per_ip.is_empty());
    }

    #[test]
    fn v4_mapped_v6_normalizes_to_v4() {
        assert_eq!(
            inbound_conn_key(IpAddr::V6(Ipv6Addr::new(
                0, 0, 0, 0, 0, 0xffff, 0x0102, 0x0304
            ))),
            v4(1, 2, 3, 4),
            "v4-mapped v6 应归一成 v4"
        );
    }
}
