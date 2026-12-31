use anyhow::Context;
use serde::Deserialize;

/// 允许路由规则的列表字段既写**单个标量**也写**数组** —— 与 sing-box/Clash 一致。
///
/// 三种形式都接受, 反序列化成 `Vec<T>`:
/// - 缺省(字段不写)  → `[]`(由 `#[serde(default)]` 提供, 不经过本函数)
/// - 单值 `"port": 443` / `"domain_suffix": "cn"` → `[443]` / `["cn"]`
/// - 数组 `"port": [80, 443]` → 原样
///
/// 早前只接受数组, 写单值会**解析失败**(用户实测踩到)。这纯属易用性,
/// 不改变任何匹配语义。
fn one_or_many<'de, D, T>(de: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany<T> {
        One(T),
        Many(Vec<T>),
    }
    Ok(match OneOrMany::<T>::deserialize(de)? {
        OneOrMany::One(v) => vec![v],
        OneOrMany::Many(v) => v,
    })
}

#[derive(Deserialize, Clone)]
pub struct GuiConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_gui_listen")]
    pub listen: String,
    /// 可选 API 鉴权 token。设了则所有 /api/* 请求必须携带它 (Authorization: Bearer /
    /// mirage_token cookie / ?token= 三选一)。不设 = 不鉴权 —— localhost 默认部署安全,
    /// 但把 listen 改成 0.0.0.0 暴露到公网时**强烈建议**设一个随机 token, 否则任何人可读
    /// 日志/配置、改路由规则。浏览器访问 http://host:9090/?token=XXX 一次即种 cookie。
    #[serde(default)]
    pub token: Option<String>,
    /// 可选: 统计 (出站/域名/设备/用户/全局总量/屏蔽名单) 持久化文件路径。设了则启动加载 + 周期/退出落盘,
    /// 屏蔽/解封立即落盘 (0600 权限), 重启后 WebUI 排行/总量/规则不清零。不设 = 纯内存 (重启清零, 向后兼容)。
    /// install.sh 默认按角色填 /var/lib/mirage-rs/stats_{server,client}.json (同机装两种角色时互不覆盖)。
    #[serde(default)]
    pub stats_persist_path: Option<String>,
    /// 可选: 允许跨源 (CORS) 调用 API 的前端 origin 列表 (如 `["https://ui.example.com"]`)。
    /// 供 UI 独立成项目后跨 origin 对接。默认空 = 不加 CORS 头 (仅同源, 向后兼容)。`["*"]` = 允许
    /// 任意 origin (API 用 Bearer 鉴权非 cookie, 故 `*` 不配 credentials, 无 cookie 泄露面)。
    #[serde(default)]
    pub cors_origins: Vec<String>,
    /// 可选: 可信反向代理列表 (IP 或 CIDR, 如 `["10.0.0.1", "10.0.0.0/8", "2001:db8::/32"]`; 裸 IP
    /// 按 /32、/128 处理, 与 `routing` 的 ip_cidr 同语义)。仅当请求的**直连源 IP** 落在其中一段
    /// 网络内时, 才采信其 `X-Forwarded-For` (认证限流按真实客户端 IP 聚合) 与
    /// `X-Forwarded-Proto` (判定 HTTPS / cookie Secure 标志); 否则这两个 header 一律忽略 ——
    /// 它们可被客户端任意伪造, 直接采信会让攻击者伪造源 IP 绕过 per-IP 锁定、或伪造 Secure
    /// cookie。默认空 = 不信任任何 X-Forwarded-* header (向后兼容)。
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
}

fn default_gui_listen() -> String {
    "127.0.0.1:9090".to_string()
}

#[derive(Debug, Deserialize)]
#[serde(from = "RawConfig")]
pub struct Config {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// 可选日志文件路径. 设了就同时写文件 (append 模式) 和 stdout, systemd
    /// journalctl 也仍能抓到 stdout 副本. 不设保持 stdout-only (老行为).
    /// 常见值 "/var/log/mirage-rs/server.log" 或 client.log.
    #[serde(default)]
    pub log_file: Option<String>,
    /// 单个日志文件滚动阈值 (MB)。不设 = 默认 10。仅在配了 log_file 时有意义。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_rotate_mb: Option<u64>,
    /// 保留的 gzip 历史归档数。不设 = 默认 10。0 = 不保留归档 (滚动即删旧)。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_keep_archives: Option<usize>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default = "default_outbounds")]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
    pub advanced_dns: Option<AdvancedDnsConfig>,
    pub tuning: Option<TuningConfig>,
    #[serde(default)]
    pub gui: Option<GuiConfig>,
    /// 自定义出站 fake-TLS 指纹模板路径 (捕获的真实浏览器 ClientHello, 见 `mirage tls-capture`)。
    /// 设了则出站握手复刻该模板的 JA3/JA4, 仅替换 SNI(→camouflage_host)/session_id(token)/random(PFS 公钥);
    /// 不设 = 内置 Chrome/FF/OkHttp 加权轮换。装载失败 (文件缺失/非法) 只 WARN 并落回轮换, 不阻断启动。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_hello_template: Option<String>,
}

#[derive(Deserialize)]
struct RawConfig {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default = "default_log_level")]
    pub log_level: String,
    #[serde(default)]
    pub log_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_rotate_mb: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_keep_archives: Option<usize>,
    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,
    #[serde(default = "default_outbounds")]
    pub outbounds: Vec<OutboundConfig>,
    #[serde(default)]
    pub routing: RawRoutingConfig,
    pub advanced_dns: Option<AdvancedDnsConfig>,
    pub tuning: Option<TuningConfig>,
    #[serde(default)]
    pub gui: Option<GuiConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_hello_template: Option<String>,
}

impl From<RawConfig> for Config {
    fn from(raw: RawConfig) -> Self {
        let default_outbound = resolve_default_outbound(
            raw.routing.default_outbound.as_deref(),
            &raw.outbounds,
        );
        Config {
            schema_version: raw.schema_version,
            log_level: raw.log_level,
            log_file: raw.log_file,
            log_rotate_mb: raw.log_rotate_mb,
            log_keep_archives: raw.log_keep_archives,
            inbounds: raw.inbounds,
            outbounds: raw.outbounds,
            routing: RoutingConfig {
                default_outbound,
                geo_alias: raw.routing.geo_alias,
                rules: raw.routing.rules,
                profiles: raw.routing.profiles,
                device_profiles: raw.routing.device_profiles,
            },
            advanced_dns: raw.advanced_dns,
            tuning: raw.tuning,
            gui: raw.gui,
            client_hello_template: raw.client_hello_template,
        }
    }
}

/// 服务端的**上游出口**配置 —— 配了它, Mirage 服务端就不再直连目标, 而是把流量
/// 再经 Shadowsocks 发往上游 SS 服务器, 即把 Mirage 当作中转站:
///
/// ```text
/// 客户端 ──(Mirage 隧道)──▶ Mirage 服务端 ──(Shadowsocks)──▶ SS 服务器 ──▶ 目标
/// ```
///
/// ⚠️ **仅作用于 TCP**。SS 的 UDP 是另一套包格式, 当前未实现 —— 配了 SS 上游时
/// 服务端的 UDP 中继**仍走直连**, 意味着 TCP 与 UDP 的出口 IP 不同。启动时会 WARN。
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UpstreamConfig {
    Shadowsocks {
        server: String,
        server_port: u16,
        password: String,
        /// aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305。
        /// legacy 流式加密 (aes-256-cfb 等) 无完整性校验、已废弃, 不支持。
        method: String,
        /// 配了上游时 UDP 怎么办。默认 `block`, 理由见 [`UdpPolicy`]。
        #[serde(default)]
        udp: UdpPolicy,
    },
    /// 上游走 WireGuard: 本服务端把流量再经 WG 隧道发往 peer。
    ///
    /// 与 SS 上游同样**目前仅作用于 TCP** —— 服务端的 UDP 中继尚未接到 WG 隧道上,
    /// 故 `udp` 同样默认 `block` (放行会让 UDP 从本机 IP 直连出去, 与 TCP 出口 IP 不一致)。
    Wireguard {
        private_key: String,
        peer_public_key: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preshared_key: Option<String>,
        endpoint: String,
        address: String,
        #[serde(default = "default_wg_mtu")]
        mtu: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        persistent_keepalive: Option<u16>,
        /// 隧道内 DNS 服务器 (如 `10.0.0.1`), 对齐 wg-quick 的 `DNS =`。
        /// 配了则走本隧道的域名**经隧道解析**; 不配 = 本机解析 (原行为)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns: Option<String>,
        /// 默认 `tunnel` (UDP 也走 WG 隧道, 与 TCP 同出口)。
        #[serde(default = "default_wg_udp")]
        udp: UdpPolicy,
    },
}

impl std::fmt::Debug for UpstreamConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shadowsocks { server, server_port, password: _, method, udp } => {
                f.debug_struct("Shadowsocks")
                    .field("server", server)
                    .field("server_port", server_port)
                    .field("password", &"[REDACTED]")
                    .field("method", method)
                    .field("udp", udp)
                    .finish()
            }
            Self::Wireguard {
                private_key: _,
                peer_public_key,
                preshared_key,
                endpoint,
                address,
                mtu,
                persistent_keepalive,
                dns,
                udp,
            } => {
                let psk_redacted = preshared_key.as_ref().map(|_| "[REDACTED]");
                f.debug_struct("Wireguard")
                    .field("private_key", &"[REDACTED]")
                    .field("peer_public_key", peer_public_key)
                    .field("preshared_key", &psk_redacted)
                    .field("endpoint", endpoint)
                    .field("address", address)
                    .field("mtu", mtu)
                    .field("persistent_keepalive", persistent_keepalive)
                    .field("dns", dns)
                    .field("udp", udp)
                    .finish()
            }
        }
    }
}

/// 配置了上游出口时, 服务端对 UDP 的处理策略。
///
/// **默认 `Block`, 这是刻意的**: SS 的 UDP 尚未实现, 若放行则 UDP 会从 Mirage 服务端
/// **自己的 IP** 直连出去, 而 TCP 从上游出口出去 —— 两者出口 IP 不同。
///
/// 这对中转最典型的用途(落地解锁)不是"不一致"而是**功能性错误**: 流媒体越来越多走
/// QUIC, QUIC 走直连意味着目标看到的是错误的 IP → 区域判定错。而且它**不会**像"UDP 被封"
/// 那样回落 TCP —— QUIC 成功了, 只是从错误的出口成功的, 结果是解锁时灵时不灵且极难排查。
///
/// 你配了中转, 意图就是流量从上游出去。**安全的失败方式是"不发", 而不是"发到别处去"。**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UdpPolicy {
    /// 拒绝 UDP 中继 (默认)。客户端会立刻收到失败而非静默走错出口;
    /// QUIC 会回落 TCP(页面照常), 但游戏/WebRTC 不可用。
    #[default]
    Block,
    /// 保持旧行为: UDP 从本机直连出去。**出口 IP 与 TCP 不同**, 仅在你确认
    /// 不介意(例如上游只为绕路而非隐藏出口)时才选。
    Direct,
    /// UDP 也走上游隧道, 与 TCP 同一个出口。
    ///
    /// 仅 WireGuard 上游支持 (WG 隧道本就跑 IP 包, UDP 天然可承载); SS 的 UDP 是另一套
    /// 包格式、尚未实现, 给 SS 配这个会在 check 阶段报错而不是静默降级。
    Tunnel,
}

/// WireGuard 上游的 UDP 默认策略 = 走隧道。
///
/// 与 SS 上游默认 `block` 不同, 因为 block 的理由 (UDP 从本机 IP 出去、与 TCP 出口不一致)
/// 在 WG 上**不成立** —— WG 隧道能承载 UDP, 出口与 TCP 完全一致。
fn default_wg_udp() -> UdpPolicy {
    UdpPolicy::Tunnel
}

/// SOCKS5 / HTTP 入站的认证凭据 (可选)。
///
/// **不配 = 不鉴权**(向后兼容既有配置)。但 socks/mixed 入站一旦监听非回环地址而又不配它,
/// 就是一个**开放代理** —— 任何能连到该端口的人都能白嫖隧道, 流量从你的服务端出去,
/// 出口 IP 会被滥用/拉黑。故 `lib.rs` 在这种组合下启动时 WARN。
#[derive(Clone, Deserialize)]
pub struct InboundAuth {
    pub username: String,
    pub password: String,
}

impl std::fmt::Debug for InboundAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InboundAuth")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl InboundAuth {
    /// 常量时间校验用户名+密码。
    ///
    /// 用非短路的 `&` 且两侧都算完, 避免"用户名错就立刻返回"这类时序差把凭据前缀泄漏出去。
    pub fn verify(&self, username: &[u8], password: &[u8]) -> bool {
        let u = ct_eq(username, self.username.as_bytes());
        let p = ct_eq(password, self.password.as_bytes());
        u & p
    }
}

/// 常量时间字节比较 (长度不同直接 false —— 长度本身不是秘密)。
/// 用 subtle 带优化屏障, 与全仓 ct 比较统一 (原手写累加器功能正确但 LLVM 不保证)。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.ct_eq(b).into()
}

/// DNS 劫持路径的合成入站 tag。劫持的 DNS 查询本身不是一个声明的 inbound (它由
/// transparent 入站的 dns_hijack 顺带产生), 但路由时仍需一个 `inbound` 维度值。
/// 用这个稳定常量, 使用户可写 `"inbound":["dns-hijack"]` 规则专门路由劫持的 DNS
/// 解析 —— 校验器在有 transparent 开启 dns_hijack 时会把它登记为已知 tag。
pub const DNS_HIJACK_INBOUND_TAG: &str = "dns-hijack";

/// Mirage 隧道的底层传输。默认 `tcp` (fake-TLS-over-TCP, 主链路)。`quic` 为实验传输
/// (实验; release 二进制已含, 自行编译需 `--features quic`; 见 docs/quic-transport-design.md)。两端须同设。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    #[default]
    Tcp,
    Quic,
}

/// 多用户凭据 (mirage_server `users[]`)。每个 user 一个独立 password —— 握手按 token tag 认出
/// 是哪个用户。password 是秘密, **绝不出 API/日志** (GET /api/users 只返 name + 用量)。
#[derive(Clone, Deserialize, serde::Serialize)]
pub struct MirageUser {
    pub name: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_kbps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quota_reset_day: Option<u8>,
}

impl std::fmt::Debug for GuiConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuiConfig")
            .field("enabled", &self.enabled)
            .field("listen", &self.listen)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("stats_persist_path", &self.stats_persist_path)
            .field("cors_origins", &self.cors_origins)
            .field("trusted_proxies", &self.trusted_proxies)
            .finish()
    }
}

impl std::fmt::Debug for MirageUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MirageUser")
            .field("name", &self.name)
            .field("password", &"[REDACTED]")
            .field("rate_limit_kbps", &self.rate_limit_kbps)
            .field("quota_gb", &self.quota_gb)
            .field("quota_reset_day", &self.quota_reset_day)
            .finish()
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InboundConfig {
    Socks {
        tag: String,
        listen: String,
        port: u16,
        /// 可选认证。不设 = 不鉴权 (见 InboundAuth 的开放代理告警)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<InboundAuth>,
    },
    /// Shadowsocks 入站 (链式代理): 网关接受 SS 客户端连接 → 经路由/隧道出。仅 **SIP004** AEAD
    /// (aes-128/256-gcm / chacha20-ietf-poly1305); SIP022 服务端未实现 (check 阶段挡)。
    Shadowsocks {
        tag: String,
        listen: String,
        port: u16,
        /// 加密方式 (SIP004 only): aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305。
        method: String,
        /// 密码 (经 EVP_BytesToKey 派生主密钥, 与 SS 客户端一致)。
        password: String,
    },
    Dns {
        tag: String,
        listen: String,
        port: u16,
    },
    MirageServer {
        tag: String,
        listen: String,
        port: u16,
        password: String,
        /// 多用户凭据 (P1)。每个 user 一个独立 password, 握手时按 tag 认出是哪个用户 → per-user
        /// 密钥隔离 + 统计。**协议零改动**: token 格式不变, 客户端仍只配自己那个 password。
        /// 主 `password` 恒为凭据 "default" (向后兼容); users 追加。不配 = 单用户 (原行为)。
        /// name 非空且唯一, password 非空 (校验见 check)。
        #[serde(default)]
        users: Vec<MirageUser>,
        camouflage_host: Option<String>,
        // 服务端 → 客户端 (下载) 方向的 brutal 速率上限, 单位 Mbps.
        // 不设 (或 = 0) 则不启用 brutal, 走系统默认 CC (BBR/Cubic).
        // Note: 服务端这一侧决定下载速度, 比客户端的 brutal 设置重要得多.
        // transport=quic 时同一字段启用 QUIC 定速 CC (按此速率发送、遇丢包不退让, 见 quic_cc::FixedRateConfig);
        // 不设则 QUIC 走 erasure CC (quic_erasure_cc)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        brutal_rate_mbps: Option<u64>,
        // 握手 token 的时间戳容忍窗口 (秒). 客户端时钟与本机相差超过它 → auth 失败.
        // 默认 60 (见 hello_auth::DEFAULT_AUTH_TS_TOLERANCE_SECS)。别设太小: 首次握手
        // 用未同步的裸系统时钟, TIME_SYNC 卡在这个窗口上无法 bootstrap → 偏差大的机器锁死。
        #[serde(default = "default_auth_ts_tolerance")]
        auth_ts_tolerance_secs: u64,
        /// 可选上游出口: 配了则本服务端作为中转站, 流量再经 SS 发往上游 (仅 TCP)。
        /// 不配 = 直连目标 (原行为)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        upstream: Option<UpstreamConfig>,
        /// 前向保密 (PFS): 开则握手做一次性 X25519 ECDH, 口令泄露也解不了已录流量。
        /// **两端必须同开** (改了会话密钥派生, 一端开一端没开会解密失败)。默认关 (向后兼容)。
        #[serde(default)]
        pfs: bool,
        /// 底层传输 (默认 tcp)。`quic` 为实验传输 (release 二进制已含, 自行编译需 `--features quic`), 两端须同设。
        #[serde(default)]
        transport: Transport,
        /// QUIC 流控窗口 (MB, 默认 8, 见 DEFAULT_QUIC_WINDOW_MB)。丢包时窗口小于 ≈2.5×BDP 会被队头阻塞卡住
        /// (2MB 在 180ms/10% 丢包下仅 ≈30 Mbps)。上游 quinn MAX_CHUNKS=1024 时大窗口丢包即断连, 本仓库已补丁到
        /// 8192。干净长肥路径可再调大 (16-64)。仅 transport=quic 生效。`MIRAGE_QUIC_WND` 环境变量可覆盖。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_window_mb: Option<u64>,
        /// QUIC erasure-aware 拥塞控制 (默认开)。丢包路径上无视信道 erasure、补偿窗口 (实测 27% 丢包
        /// 75x)。仅 transport=quic 生效。`MIRAGE_QUIC_CC=off` 环境变量可覆盖。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_erasure_cc: Option<bool>,
        /// QUIC Salamander 混淆密码 (藏成随机 UDP, 抗 GFW QUIC/SNI 封锁)。**须与客户端出站的 quic_obfs
        /// 一致**。默认关。仅 transport=quic。见 docs §7。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_obfs: Option<String>,
        /// QUIC 服务端私钥路径 (PEM 格式, 默认 "quic_key.pem")。存在则读取, 不存在则生成并以 0600 保存。仅 transport=quic。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_key_path: Option<String>,
        /// QUIC 服务端证书链路径 (PEM): 首块 `-----BEGIN CERTIFICATE-----` 为末端实体证书,
        /// 可附中间证书。配置后替代默认自签 `localhost` 证书 (客户端 quic_pin 须对应此证书
        /// 的 SPKI 指纹; 末端实体证书公钥与 quic_key_path 私钥不匹配时启动即报错)。
        /// 仅 transport=quic。未配 = 原自签行为。见 docs/quic-transport-design.md。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_cert_path: Option<String>,
        /// 是否允许服务端直连回环与链路本地目标 (默认 false, 拒绝 SSRF)。
        /// 为 true 时放开回环 (127.0.0.0/8, ::1)、链路本地 (169.254.0.0/16, fe80::/10) 及云元数据地址。
        /// ⚠️ 安全风险警告: 开启后认证客户端可直连本机管理 API (如 :9090) 或偷取云元数据凭据。
        /// 注意: RFC1918 (10/8, 172.16/12, 192.168/16)、IPv6 ULA (fc00::/7)、CGNAT (100.64.0.0/10)
        /// 等私网段不受本开关影响, 默认仍放行; 如需额外封禁 (防内网跳板), 设
        /// `tuning.block_private_targets = true` (该开关仅在本开关为 false 时生效)。
        #[serde(default)]
        allow_local_targets: bool,
    },
    Mixed {
        tag: String,
        listen: String,
        port: u16,
        /// 可选认证, 同时作用于 SOCKS5 (RFC 1929) 与 HTTP (Proxy-Authorization: Basic)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth: Option<InboundAuth>,
    },
    Transparent {
        tag: String,
        listen: String,
        port: u16,
        // 挂 tc_divert 的 LAN 网卡 (纯 eBPF 抓裸-IP 转发流量)。不设则只跑
        // sk_lookup fake-IP 拦截, 不接管裸-IP 转发流量。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interface: Option<String>,
        // 是否让网关本机自身流量也走代理 (cgroup/connect4 重定向本机出向 fake-IP)。
        // 需本机 DNS 指向 mirage 才能拿到 fake-IP。默认 false (仅转发流量走代理)。
        #[serde(default)]
        proxy_local: bool,
        // 劫持流经 LAN 的 DNS (53/UDP+TCP): 转发的 DNS 查询不再放行/转发到用户指定的
        // 上游, 而是交给本机 DNS server 应答 (分配 fake-IP)。这样 LAN 设备**无需改 DNS**
        // 就能享受 fake-IP 分流。默认 false (关闭 —— 保持转发, 需要用户自己把设备 DNS
        // 指向本网关)。纯用户态实现 (tc_divert 的 sk_assign + 透明回包), 不改包、无 conntrack。
        // 仅在配了 `interface` (tc_divert 生效) 时才有意义。
        // 路由维度: 劫持的 DNS 解析走合成入站 tag `dns-hijack` (见 DNS_HIJACK_INBOUND_TAG),
        // **不**继承 `dns` 入站的规则。要专门路由劫持查询, 写 `"inbound":["dns-hijack"]`。
        #[serde(default)]
        dns_hijack: bool,
        /// IPv6 fail-closed 开关 (H-4, 默认 false = 旧行为 IPv6 一律放行, 向后兼容)。
        /// 开启后 tc_divert 对转发的 IPv6 流量只放行白名单 (ICMPv6 保 SLAAC/NDP/RA 不断网、
        /// 链路本地 fe80::/10、组播 ff00::/8、环回 ::1), 其余 (全球单播) 直接丢弃 ——
        /// 防止 IPv6 流量绕过透明代理裸奔。代理侧仍不支持 IPv6 代理 (架构限制, 同 IPv4
        /// fake-IP), 故开启即"宁丢不绕"。仅在配了 `interface` (tc_divert 生效) 时有意义。
        #[serde(default)]
        ipv6_fail_closed: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InboundProto {
    Tcp,
    Udp,
}

impl std::fmt::Display for InboundProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp => write!(f, "tcp"),
            Self::Udp => write!(f, "udp"),
        }
    }
}

impl InboundConfig {
    pub fn bound_protocols(&self) -> &'static [InboundProto] {
        match self {
            Self::Socks { .. } => &[InboundProto::Tcp],
            Self::Mixed { .. } => &[InboundProto::Tcp],
            Self::Shadowsocks { .. } => &[InboundProto::Tcp],
            Self::Dns { .. } => &[InboundProto::Udp],
            Self::Transparent { .. } => &[InboundProto::Tcp, InboundProto::Udp],
            Self::MirageServer { transport, .. } => match transport {
                Transport::Tcp => &[InboundProto::Tcp],
                Transport::Quic => &[InboundProto::Udp],
            },
        }
    }
}

impl std::fmt::Debug for InboundConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Socks { tag, listen, port, auth } => {
                f.debug_struct("Socks")
                    .field("tag", tag)
                    .field("listen", listen)
                    .field("port", port)
                    .field("auth", auth)
                    .finish()
            }
            Self::Shadowsocks { tag, listen, port, method, password: _ } => {
                f.debug_struct("Shadowsocks")
                    .field("tag", tag)
                    .field("listen", listen)
                    .field("port", port)
                    .field("method", method)
                    .field("password", &"[REDACTED]")
                    .finish()
            }
            Self::Dns { tag, listen, port } => {
                f.debug_struct("Dns")
                    .field("tag", tag)
                    .field("listen", listen)
                    .field("port", port)
                    .finish()
            }
            Self::MirageServer {
                tag,
                listen,
                port,
                password: _,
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
            } => {
                let obfs_redacted = quic_obfs.as_ref().map(|_| "[REDACTED]");
                f.debug_struct("MirageServer")
                    .field("tag", tag)
                    .field("listen", listen)
                    .field("port", port)
                    .field("password", &"[REDACTED]")
                    .field("users", users)
                    .field("camouflage_host", camouflage_host)
                    .field("brutal_rate_mbps", brutal_rate_mbps)
                    .field("auth_ts_tolerance_secs", auth_ts_tolerance_secs)
                    .field("upstream", upstream)
                    .field("pfs", pfs)
                    .field("transport", transport)
                    .field("quic_window_mb", quic_window_mb)
                    .field("quic_erasure_cc", quic_erasure_cc)
                    .field("quic_obfs", &obfs_redacted)
                    .field("quic_key_path", quic_key_path)
                    .field("quic_cert_path", quic_cert_path)
                    .field("allow_local_targets", allow_local_targets)
                    .finish()
            }
            Self::Mixed { tag, listen, port, auth } => {
                f.debug_struct("Mixed")
                    .field("tag", tag)
                    .field("listen", listen)
                    .field("port", port)
                    .field("auth", auth)
                    .finish()
            }
            Self::Transparent { tag, listen, port, interface, proxy_local, dns_hijack, ipv6_fail_closed } => {
                f.debug_struct("Transparent")
                    .field("tag", tag)
                    .field("listen", listen)
                    .field("port", port)
                    .field("interface", interface)
                    .field("proxy_local", proxy_local)
                    .field("dns_hijack", dns_hijack)
                    .field("ipv6_fail_closed", ipv6_fail_closed)
                    .finish()
            }
        }
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OutboundConfig {
    #[serde(alias = "pyreality")]
    Mirage {
        tag: String,
        server: String,
        server_port: u16,
        password: String,
        camouflage_host: String,
        #[serde(default = "default_pool_size")]
        pool_size: usize,
        /// 客户端 → 服务端 (上传) 方向的 brutal 速率 (Mbps)。transport=quic 时改作 QUIC 定速 CC 的上行速率。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        brutal_rate_mbps: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        brutal_base_rtt_ms: Option<u64>,
        /// 链式代理 (Mirage-over-X): 设了则本 Mirage 隧道对 server:port 的连接**经该 tag 指定的
        /// 出站拨号** (而非物理网卡), 实现套娃 (如 Mirage-over-WG 经 WG 网到达 server, 或
        /// Mirage-over-Mirage 双跳)。所引 outbound 必须先定义且不能形成环。不设 = 直连 (原行为)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        underlying: Option<String>,
        /// 前向保密 (PFS): 开则握手做一次性 X25519 ECDH。**须与服务端 `pfs` 同开** (改了
        /// 会话密钥派生, 失配会解密失败)。默认关 (向后兼容)。
        #[serde(default)]
        pfs: bool,
        /// 底层传输 (默认 tcp)。`quic` 为实验传输 (release 二进制已含, 自行编译需 `--features quic`), 两端须同设。
        #[serde(default)]
        transport: Transport,
        /// QUIC 流控窗口 (MB, 默认 8, 见 DEFAULT_QUIC_WINDOW_MB)。下载方向起作用的是客户端这一侧的接收窗口。
        /// 干净长肥可调大 (16-64)。仅 transport=quic。`MIRAGE_QUIC_WND` 可覆盖。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_window_mb: Option<u64>,
        /// QUIC erasure-aware CC (默认开)。仅 transport=quic。`MIRAGE_QUIC_CC=off` 可覆盖。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_erasure_cc: Option<bool>,
        /// QUIC ClientHello 的 SNI (良性域名)。GFW 解密 QUIC Initial 读 SNI 按黑名单封
        /// (USENIX Security 2025); 用良性 SNI 规避。默认 = camouflage_host。仅 transport=quic。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_sni: Option<String>,
        /// 尝试把源端口绑到 ≤ 目标端口 (GFW "仅 src>dst 才查 QUIC" 规则的规避, best-effort)。
        /// dst≤1024 需特权口, 无 root 回落临时口。默认 false (良性 SNI 已是主防御)。仅 transport=quic。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_low_src_port: Option<bool>,
        /// QUIC 握手前先发随机 UDP 包, desync GFW 的 UDP 四元组追踪 (USENIX Security 2025 规避法)。
        /// 默认 false。仅 transport=quic。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_pre_packet: Option<bool>,
        /// QUIC Salamander 混淆密码 (设了则把 QUIC 藏成随机 UDP, 抗 GFW 的 QUIC/SNI 封锁)。**两端须一致**
        /// (客户端出站 + 服务端入站同填)。默认关。仅 transport=quic。见 docs §7。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_obfs: Option<String>,
        /// QUIC 服务端证书 SPKI 指纹 (43 字符 base64url SHA-256 SPKI 指纹)。transport=quic 时必填。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quic_pin: Option<String>,
    },
    /// Shadowsocks 出站: 选中流量经 SS 加密发往 SS 服务器。配 `underlying` 即 SS-over-X
    /// (如 underlying=mirage → SS 连接骑 Mirage 隧道 = 类 shadow-tls+ss 嵌套)。
    Shadowsocks {
        tag: String,
        server: String,
        server_port: u16,
        method: String,
        password: String,
        /// SS-over-X: SS 到 server 的连接经该出站拨号 (而非物理网卡)。不设 = 直连。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        underlying: Option<String>,
        /// 配了上游时 UDP 怎么办。默认 `block`。仅服务端语义 (含义同 UpstreamConfig 的 udp 策略)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp: Option<UdpPolicy>,
    },
    /// WireGuard 出站: 选中的流量经 WG 隧道发往 peer, 不走 Mirage 隧道。
    ///
    /// 密钥都是标准 WireGuard 的 **base64 32 字节 x25519 密钥** (与 `wg genkey`/`wg pubkey`
    /// 一致), 不是任意密码 —— 填错长度会在启动时被拦下, 而不是留到每条连接静默失败。
    Wireguard {
        tag: String,
        /// 本端私钥 (base64)。
        private_key: String,
        /// 对端公钥 (base64)。
        peer_public_key: String,
        /// 可选预共享密钥 (base64)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        preshared_key: Option<String>,
        /// peer 的 UDP endpoint, `host:port`。
        endpoint: String,
        /// 本端在隧道内的地址, 如 `10.0.0.2`。
        address: String,
        /// 隧道 MTU, 默认 1420。
        #[serde(default = "default_wg_mtu")]
        mtu: usize,
        /// persistent-keepalive 秒数, 穿 NAT 用; 0 = 关。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        persistent_keepalive: Option<u16>,
        /// 隧道内 DNS 服务器 (如 `10.0.0.1`), 对齐 wg-quick 的 `DNS =`。
        /// 配了则走本隧道的域名**经隧道解析**; 不配 = 本机解析 (原行为)。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dns: Option<String>,
        /// 仅服务端语义: 选到本出站的 UDP 怎么走。默认 `tunnel` (与 TCP 同出口); `block` 丢弃;
        /// `direct` 从本机直发。客户端忽略。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        udp: Option<UdpPolicy>,
    },
    Direct {
        tag: String,
    },
    Block {
        tag: String,
    },
    Urltest {
        tag: String,
        #[serde(default)]
        outbounds: Vec<String>,
        #[serde(default)]
        filter: Option<String>,
        #[serde(default = "default_probe_url")]
        url: String,
        #[serde(default = "default_urltest_interval")]
        interval: u64,
        #[serde(default = "default_urltest_tolerance")]
        tolerance: u64,
        #[serde(default = "default_test_type")]
        test_type: String,
    },
    Fallback {
        tag: String,
        #[serde(default)]
        outbounds: Vec<String>,
        #[serde(default)]
        filter: Option<String>,
        #[serde(default = "default_probe_url")]
        url: String,
        #[serde(default = "default_urltest_interval")]
        interval: u64,
    },
    Selector {
        tag: String,
        #[serde(default)]
        outbounds: Vec<String>,
        #[serde(default)]
        filter: Option<String>,
    },
    /// 负载均衡组: 把连接**分摊**到多个健康成员 (与 urltest 选最优不同)。
    /// v1 仅 `round-robin` (每连接轮流)。健康检查同 urltest (url + interval)。
    /// type = `load_balance`。
    LoadBalance {
        tag: String,
        #[serde(default)]
        outbounds: Vec<String>,
        #[serde(default)]
        filter: Option<String>,
        /// 分摊策略。v1 只支持 `round-robin`; 其它值在 check/启动时报错 (留给后续
        /// consistent-hash 等作显式扩展, 不静默降级)。
        #[serde(default = "default_lb_strategy")]
        strategy: String,
        /// 健康检查探测地址 (同 urltest)。
        #[serde(default = "default_probe_url")]
        url: String,
        /// 健康检查间隔秒 (同 urltest; 0=关)。
        #[serde(default = "default_urltest_interval")]
        interval: u64,
    },
}

impl OutboundConfig {
    pub fn tag(&self) -> &str {
        match self {
            Self::Mirage { tag, .. }
            | Self::Wireguard { tag, .. }
            | Self::Direct { tag }
            | Self::Block { tag }
            | Self::Shadowsocks { tag, .. }
            | Self::Urltest { tag, .. }
            | Self::Fallback { tag, .. }
            | Self::Selector { tag, .. }
            | Self::LoadBalance { tag, .. } => tag.as_str(),
        }
    }

    pub fn filter(&self) -> Option<&str> {
        match self {
            Self::Urltest { filter, .. }
            | Self::Fallback { filter, .. }
            | Self::Selector { filter, .. }
            | Self::LoadBalance { filter, .. } => filter.as_deref(),
            _ => None,
        }
    }

    pub fn explicit_outbounds(&self) -> &[String] {
        match self {
            Self::Urltest { outbounds, .. }
            | Self::Fallback { outbounds, .. }
            | Self::Selector { outbounds, .. }
            | Self::LoadBalance { outbounds, .. } => outbounds.as_slice(),
            _ => &[],
        }
    }

    /// 获取出站组的实际成员列表 (非组变体返回空 Vec):
    /// - 结果 = 显式 `outbounds` (保持原顺序) + 按 `all` 的声明顺序追加 tag 匹配 `filter` 的出站。
    /// - 只匹配叶子代理节点: Mirage / Wireguard / Shadowsocks。不匹配 Direct / Block / 其它组。
    /// - 去重 (已在显式列表里的不再追加); 永远不包含组自己的 tag。
    /// - 正则编译失败返回 Err (带组 tag 与正则原文)。区分大小写按正则原样, 用户可写 `(?i)`。
    pub fn group_members(&self, all: &[OutboundConfig]) -> anyhow::Result<Vec<String>> {
        let (tag, explicit_outbounds, filter, kind) = match self {
            Self::Urltest { tag, outbounds, filter, .. } => (tag.as_str(), outbounds, filter, "urltest"),
            Self::Fallback { tag, outbounds, filter, .. } => (tag.as_str(), outbounds, filter, "fallback"),
            Self::Selector { tag, outbounds, filter, .. } => (tag.as_str(), outbounds, filter, "selector"),
            Self::LoadBalance { tag, outbounds, filter, .. } => (tag.as_str(), outbounds, filter, "load_balance"),
            _ => return Ok(Vec::new()),
        };

        let mut result = explicit_outbounds.clone();
        if let Some(pattern) = filter {
            let re = regex::Regex::new(pattern).map_err(|e| {
                anyhow::anyhow!("{kind} `{tag}` filter `{pattern}` is not a valid regex: {e}")
            })?;
            for cand in all {
                let cand_tag = cand.tag();
                if cand_tag == tag {
                    continue;
                }
                if matches!(cand, Self::Mirage { .. } | Self::Wireguard { .. } | Self::Shadowsocks { .. })
                    && re.is_match(cand_tag)
                    && !result.iter().any(|t| t == cand_tag)
                {
                    result.push(cand_tag.to_string());
                }
            }
        }
        Ok(result)
    }
}

/// 判断出站类型是否为出站组 (urltest / fallback / selector / load_balance)
pub fn is_group_type(t: &str) -> bool {
    matches!(
        t,
        "urltest" | "fallback" | "selector" | "load_balance"
    )
}

impl std::fmt::Debug for OutboundConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mirage {
                tag,
                server,
                server_port,
                password: _,
                camouflage_host,
                pool_size,
                brutal_rate_mbps,
                brutal_base_rtt_ms,
                underlying,
                pfs,
                transport,
                quic_window_mb,
                quic_erasure_cc,
                quic_sni,
                quic_low_src_port,
                quic_pre_packet,
                quic_obfs,
                quic_pin,
            } => {
                let obfs_redacted = quic_obfs.as_ref().map(|_| "[REDACTED]");
                f.debug_struct("Mirage")
                    .field("tag", tag)
                    .field("server", server)
                    .field("server_port", server_port)
                    .field("password", &"[REDACTED]")
                    .field("camouflage_host", camouflage_host)
                    .field("pool_size", pool_size)
                    .field("brutal_rate_mbps", brutal_rate_mbps)
                    .field("brutal_base_rtt_ms", brutal_base_rtt_ms)
                    .field("underlying", underlying)
                    .field("pfs", pfs)
                    .field("transport", transport)
                    .field("quic_window_mb", quic_window_mb)
                    .field("quic_erasure_cc", quic_erasure_cc)
                    .field("quic_sni", quic_sni)
                    .field("quic_low_src_port", quic_low_src_port)
                    .field("quic_pre_packet", quic_pre_packet)
                    .field("quic_obfs", &obfs_redacted)
                    .field("quic_pin", quic_pin)
                    .finish()
            }
            Self::Shadowsocks { tag, server, server_port, method, password: _, underlying, udp } => {
                f.debug_struct("Shadowsocks")
                    .field("tag", tag)
                    .field("server", server)
                    .field("server_port", server_port)
                    .field("method", method)
                    .field("password", &"[REDACTED]")
                    .field("underlying", underlying)
                    .field("udp", udp)
                    .finish()
            }
            Self::Wireguard {
                tag,
                private_key: _,
                peer_public_key,
                preshared_key,
                endpoint,
                address,
                mtu,
                persistent_keepalive,
                dns,
                udp,
            } => {
                let psk_redacted = preshared_key.as_ref().map(|_| "[REDACTED]");
                f.debug_struct("Wireguard")
                    .field("tag", tag)
                    .field("private_key", &"[REDACTED]")
                    .field("peer_public_key", peer_public_key)
                    .field("preshared_key", &psk_redacted)
                    .field("endpoint", endpoint)
                    .field("address", address)
                    .field("mtu", mtu)
                    .field("persistent_keepalive", persistent_keepalive)
                    .field("dns", dns)
                    .field("udp", udp)
                    .finish()
            }
            Self::Direct { tag } => f.debug_struct("Direct").field("tag", tag).finish(),
            Self::Block { tag } => f.debug_struct("Block").field("tag", tag).finish(),
            Self::Urltest { tag, outbounds, filter, url, interval, tolerance, test_type } => {
                f.debug_struct("Urltest")
                    .field("tag", tag)
                    .field("outbounds", outbounds)
                    .field("filter", filter)
                    .field("url", url)
                    .field("interval", interval)
                    .field("tolerance", tolerance)
                    .field("test_type", test_type)
                    .finish()
            }
            Self::Fallback { tag, outbounds, filter, url, interval } => {
                f.debug_struct("Fallback")
                    .field("tag", tag)
                    .field("outbounds", outbounds)
                    .field("filter", filter)
                    .field("url", url)
                    .field("interval", interval)
                    .finish()
            }
            Self::Selector { tag, outbounds, filter } => {
                f.debug_struct("Selector")
                    .field("tag", tag)
                    .field("outbounds", outbounds)
                    .field("filter", filter)
                    .finish()
            }
            Self::LoadBalance { tag, outbounds, filter, strategy, url, interval } => {
                f.debug_struct("LoadBalance")
                    .field("tag", tag)
                    .field("outbounds", outbounds)
                    .field("filter", filter)
                    .field("strategy", strategy)
                    .field("url", url)
                    .field("interval", interval)
                    .finish()
            }
        }
    }
}

fn default_probe_url() -> String {
    "http://www.gstatic.com/generate_204".to_string()
}

fn default_lb_strategy() -> String {
    "round-robin".to_string()
}

#[derive(Debug, Deserialize, Clone, Default)]
struct RawRoutingConfig {
    #[serde(default)]
    pub default_outbound: Option<String>,
    #[serde(default)]
    pub geo_alias: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub profiles: std::collections::HashMap<String, Vec<RuleConfig>>,
    #[serde(default)]
    pub device_profiles: Vec<DeviceProfile>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RoutingConfig {
    #[serde(default = "default_direct_str")]
    pub default_outbound: String,
    #[serde(default)]
    pub geo_alias: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    /// 命名策略 (「不同用户匹配不同规则」): profile 名 → 一组规则 (各规则不写 source_ip_cidr,
    /// 由分配到该 profile 的设备网段注入)。见 device_profiles。build 时展开成扁平 source_ip_cidr
    /// 规则前插 (设备规则首命中优先于全局 rules)。
    #[serde(default)]
    pub profiles: std::collections::HashMap<String, Vec<RuleConfig>>,
    /// 设备 (源网段) → profile 分配。命中的连接先走该 profile 的规则, 未命中再落全局 rules → default。
    #[serde(default)]
    pub device_profiles: Vec<DeviceProfile>,
}

/// 解析默认出站 tag (支持类型化的 OutboundConfig 列表):
/// 1. 若 routing.default_outbound 显式写了，原样取其值 (写成空串也保留, 交给 check 报"不存在",
///    不静默换成第一条出站 —— 防写错被掩盖)；
/// 2. 否则取 outbounds 数组第一条的 tag；
/// 3. 若 outbounds 缺省或为空，取 "direct"。
pub fn resolve_default_outbound(explicit: Option<&str>, outbounds: &[OutboundConfig]) -> String {
    if let Some(explicit) = explicit {
        return explicit.to_string();
    }
    if let Some(first) = outbounds.first() {
        return first.tag().to_string();
    }
    "direct".to_string()
}

/// 解析默认出站 tag (支持 serde_json::Value), 规则同 `resolve_default_outbound`:
/// 1. 若 routing.default_outbound 显式写了，原样取其值；
/// 2. 否则取 outbounds 数组第一条的 tag；
/// 3. 若 outbounds 缺省或为空，取 "direct"。
pub fn resolve_default_outbound_from_value(root: &serde_json::Value) -> &str {
    if let Some(d) = root
        .get("routing")
        .and_then(|r| r.get("default_outbound"))
        .and_then(|d| d.as_str())
    {
        return d;
    }
    if let Some(first_tag) = root
        .get("outbounds")
        .and_then(|o| o.as_array())
        .and_then(|arr| arr.first())
        .and_then(|ob| ob.get("tag"))
        .and_then(|t| t.as_str())
    {
        // 与类型化版 resolve_default_outbound 同口径: 原样取第一条的 tag
        return first_tag;
    }
    "direct"
}

fn default_direct_str() -> String {
    "direct".to_string()
}

fn default_outbounds() -> Vec<OutboundConfig> {
    vec![OutboundConfig::Direct {
        tag: "direct".to_string(),
    }]
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            default_outbound: default_direct_str(),
            geo_alias: std::collections::HashMap::new(),
            rules: Vec::new(),
            profiles: std::collections::HashMap::new(),
            device_profiles: Vec::new(),
        }
    }
}

/// 把一组设备/源网段绑定到某命名 profile。
#[derive(Debug, Deserialize, Default, Clone)]
pub struct DeviceProfile {
    /// 该 profile 作用的源网段 (设备)。支持单值或数组; 裸 IP 自动补 /32 (v4) / /128 (v6)。
    #[serde(default, deserialize_with = "one_or_many")]
    pub source_ip_cidr: Vec<String>,
    /// 引用 routing.profiles 里的 profile 名。
    pub profile: String,
    /// 可选设备别名 (WebUI 展示; 不影响路由)。
    #[serde(default)]
    pub name: Option<String>,
    /// 可选带宽上限 (kbps, 1 kbps = 1000 bit/s)。设了则对该设备/源网段的 TCP relay 字节流做
    /// 用户态 token bucket 整形 (上/下行各独立此上限, 按源 IP 聚合、跨该 IP 全部连接共享)。
    /// 客户端侧 = 按 LAN 设备限速; 服务端侧 = 按连接的客户端 IP 限速 (device_profiles 同一套配置,
    /// 服务端的"设备"= 连来的客户端)。None/0 = 不限速。仅 TCP (UDP 后续)。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit_kbps: Option<u64>,
}

/// 规则内**多类条件**的组合方式。
/// - `or` (默认): 命中任一类条件即算命中。
/// - `and`: 域名类 (domain_*/geosite) 与 IP 类 (ip_cidr/geoip) 必须**都**命中;
///   同类内部仍是"任一命中"，跨类之间才是"且"。见 router 匹配逻辑。
///
/// 旧版此处是自由字符串 (拼错静默当 or, 会把 and 悄悄放宽); 现为枚举, 拼错在解析期即
/// 报错 (`unknown variant`), 不再静默误路由。
#[derive(Debug, Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    And,
    Or,
}

#[derive(Debug, Deserialize, Default, Clone)]
pub struct RuleConfig {
    #[serde(default)]
    pub mode: Option<RuleMode>,
    pub outbound: String,
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain_suffix: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain_keyword: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain_regex: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub geosite: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub ip_cidr: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub geoip: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub source_ip_cidr: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub source_mac: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub protocol: Vec<String>,
    #[serde(default, deserialize_with = "one_or_many")]
    pub port: Vec<u16>,
    /// 按**入站 tag** 匹配 —— 只对从这些入站进来的连接生效。
    ///
    /// 多入站部署才有意义, 例如给家人开一个 socks 入站走固定落地、自己那个走另一条。
    /// 不写 = 不限入站 (所有入站都可能命中), 与原行为一致。
    #[serde(default, deserialize_with = "one_or_many")]
    pub inbound: Vec<String>,
    /// 按**进程名**精确匹配 —— 只对本机指定程序发起的连接生效 (如 "Telegram 走代理、微信直连")。
    /// 名字 = 可执行文件 basename (`/proc/PID/exe`, 与 clash/sing-box 一致; 取不到回落 comm)。
    /// **仅本机 loopback socks/mixed 入站可判定**: 透明/LAN 转发的连接进程在别的机器上,
    /// 无从取, 带此条件的规则对它们不命中。不写 = 不限进程。
    #[serde(default, deserialize_with = "one_or_many")]
    pub process_name: Vec<String>,
    /// 按**用户名**精确匹配 —— 服务端多用户模式下认出认证的用户名 (单用户为 "default")。
    /// 客户端侧没有用户信息时带 `user` 条件的规则一律不匹配 (同 `inbound` 语义)。
    #[serde(default, deserialize_with = "one_or_many")]
    pub user: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdvancedDnsConfig {

    /// 国内/直连域名的上游 DNS 列表 (tag=cn/direct 的 resolver 全部收集), 带每个上游的
    /// 传输协议。UDP 上游走 udp_query (并行发 + 重传, 任一先回即用); TCP 上游走 tcp_query。
    /// 空则用默认双公共 DNS (UDP) 兜底。地址无端口时默认 53 (见 parse_dns_upstream)。
    #[serde(skip)]
    pub cached_cn_dns: Vec<(std::net::SocketAddr, DnsProtocol)>,
    #[serde(skip)]
    pub cached_remote_host: Option<String>,
    #[serde(skip)]
    pub cached_remote_port: Option<u16>,
    /// 全部 remote/proxy resolver (host, port), 供隧道-DNS **故障转移** (按序试, 失败换下一个)。
    /// cached_remote_host/port = 其首个 (兼容 + 附带用途)。多 remote 只做 failover 不并发 race
    /// (隧道路径 racing 每个各耗一条 WarmPool 隧道, 太贵)。
    #[serde(skip)]
    pub cached_remote_servers: Vec<(String, u16)>,
    /// 静态 DNS 解析 (类 dnsmasq `address=/domain/ip`): 域名 → 一个或多个 IP。
    /// 命中即直接回 A/AAAA, **绕过 fake-IP / 路由 / 上游** —— 该域名完全由本地接管。
    /// 匹配语义: 精确 + 子域 (`test.local` 同时命中 `api.test.local`), 最长键优先。
    /// 值可写单个 IP 字符串或数组 (混 v4/v6)。本地测试环境把测试域名钉到本机/内网 IP。
    #[serde(default, rename = "static")]
    pub static_hosts: std::collections::HashMap<String, StaticValue>,
    /// static_hosts 预处理结果: (小写域名, IP 列表), 按域名长度降序 (最长/最具体优先)。
    #[serde(skip)]
    pub cached_static: Vec<(String, Vec<std::net::IpAddr>)>,
    /// DNS 规则层 (有序首匹配): 按域名 (DomainRuleSet) 选 DNS 出口 (resolve cn/remote) /
    /// 返静态 IP (host) / 空答复 (reject)。在 static_hosts 之后、fakeip.exclude/routing 之前。
    /// **与 fake-ip 无关**: fakeip 关时也生效 (纯 DNS 选路/答复)。不匹配则落回现有逻辑。
    #[serde(default)]
    pub rules: Vec<DnsRuleConfig>,
    /// rules 预编译结果 (matcher + action + server + host_ips)。
    #[serde(skip)]
    pub cached_dns_rules: Vec<CompiledDnsRule>,
    /// DNS 应答 IP 版本策略 (见 IpStrategy)。默认 dual (A/AAAA 都应答)。
    #[serde(default)]
    pub ip_strategy: IpStrategy,
    pub default: Option<String>,
    #[serde(default)]
    pub resolvers: Vec<DnsResolver>,
    pub fakeip: Option<FakeIpConfig>,
    pub cache: Option<DnsCacheConfig>,
    pub xdp_interface: Option<String>,
    /// 未命中任何显式 routing 规则的域名 (本会走 default) 的**自适应分类**: 先用国内 DNS
    /// 解析, 首个 A 记录经 GeoIP 判 —— 属 CN 则直连返回国内结果, 属海外则改 fake-IP 代理并把
    /// 该域名按 TTL 学习标记为海外 (后续直接 fake-IP)。国内 DNS 是最终回落。不配 = 关闭
    /// (未命中规则照旧走 default_outbound)。
    pub auto_classify: Option<AutoClassifyConfig>,
}

/// 见 AdvancedDnsConfig::auto_classify。
#[derive(Debug, Deserialize, Clone)]
pub struct AutoClassifyConfig {
    pub enabled: bool,
    /// 学习到的"海外"标记存活秒数 (防 CDN geo-DNS 抖动把域名永钉在代理)。默认 3600。
    #[serde(default = "default_auto_classify_ttl")]
    pub ttl: u64,
    /// 学习缓存容量上限 (纯内存, LRU 淘汰)。默认 8192。
    #[serde(default = "default_auto_classify_cap")]
    pub max_entries: usize,
    /// 国内解析出 CN IP 时是否**交叉校验** (防少数 CN 段污染被误判直连)。默认 off。
    /// `async`: 立即返回国内答复 (零延迟), 后台经隧道可信解析校验 —— 若可信结果是海外则把
    /// 域名标记海外, **下次**走 fakeip (本次连接不受保护, 这是非阻塞的固有取舍)。
    #[serde(default)]
    pub verify_cn: VerifyCn,
}

/// auto_classify 对"国内解析出 CN IP"结果的交叉校验方式。
#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum VerifyCn {
    /// 不校验 (默认): 信国内的 CN 结果直连。CN 段污染有窄漏洞, 但罕见。
    #[default]
    Off,
    /// 非阻塞: 立即返回, 后台隧道校验, 污染则标记海外供下次。零延迟, 首连不保护。
    Async,
}

fn default_auto_classify_ttl() -> u64 {
    3600
}
fn default_auto_classify_cap() -> usize {
    8192
}

/// DNS 应答的 IP 版本策略。纯 DNS 服务器按记录类型分别应答, 无法在单查询里"优先",
/// 服务端能做的只有**抑制某一族**(回 NODATA 逼客户端用另一族)。
/// - `Dual` (默认): A/AAAA 都正常应答。
/// - `Ipv4Only` / `Ipv6Only`: 硬抑制 AAAA / A (处处生效: static + direct)。
/// - `PreferIpv4` / `PreferIpv6`: 软优先, **仅 static 完全生效** —— 该名字有首选族地址时
///   抑制另一族; direct/上游无法探测另一族是否存在, 降级为 Dual (不抑制)。
///
/// 均不影响 proxied (Mirage/fake-IP) 路径 —— 那条按设计恒为 v4-fakeIP + AAAA 抑制。
#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum IpStrategy {
    #[default]
    Dual,
    Ipv4Only,
    Ipv6Only,
    PreferIpv4,
    PreferIpv6,
}

/// 静态解析值: 单个 IP 字符串或字符串数组 (与 rule 字段的 one_or_many 同理念, 但这里
/// 是 HashMap 的值, 用 untagged enum 就地接受两种写法)。IP 合法性在 config_watcher 解析。
#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum StaticValue {
    One(String),
    Many(Vec<String>),
}

impl StaticValue {
    pub fn as_slice(&self) -> &[String] {
        match self {
            StaticValue::One(s) => std::slice::from_ref(s),
            StaticValue::Many(v) => v,
        }
    }
}

/// 把原始 static_hosts (域名 → 字符串IP) 归一化成 (小写无尾点域名, IP 列表), 按域名长度
/// 降序 (最长/最具体优先, 供 process_query 取首个匹配)。规则:
/// - 域名剥尾点 + 小写 (查询域名从不带尾点/大写, 不归一则永不命中)。
/// - 非法 IP 跳过并告警; 归一化后无合法 IP 的条目丢弃。
/// - **确定性去重**: 先按原始 key 排序再插入, 归一化撞车 (仅大小写/尾点不同的重复键) 时
///   首个原始 key 胜出, 不依赖 HashMap 随机迭代序 (否则胜者跨重启抖动)。
pub fn normalize_static_hosts(
    hosts: &std::collections::HashMap<String, StaticValue>,
) -> Vec<(String, Vec<std::net::IpAddr>)> {
    let mut raw: Vec<(&String, &StaticValue)> = hosts.iter().collect();
    raw.sort_by(|a, b| a.0.cmp(b.0)); // 按原始 key 定序 → 去重确定性
    let mut out: Vec<(String, Vec<std::net::IpAddr>)> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for (domain, val) in raw {
        let norm = domain.trim_end_matches('.').to_lowercase();
        if norm.is_empty() {
            tracing::warn!("advanced_dns.static: domain `{}` is empty after normalization, skipped", domain);
            continue;
        }
        let ips: Vec<std::net::IpAddr> = val
            .as_slice()
            .iter()
            .filter_map(|s| match s.parse::<std::net::IpAddr>() {
                Ok(ip) => Some(ip),
                Err(_) => {
                    tracing::warn!("advanced_dns.static: address `{}` for domain `{}` is not a valid IP, skipped", s, domain);
                    None
                }
            })
            .collect();
        if ips.is_empty() {
            continue;
        }
        if !seen.insert(norm.clone()) {
            tracing::warn!("advanced_dns.static: domain `{}` duplicates existing entry after normalization (`{}`), ignored", domain, norm);
            continue;
        }
        out.push((norm, ips));
    }
    out.sort_by_key(|x| std::cmp::Reverse(x.0.len()));
    out
}

/// DNS 上游的传输协议。默认 UDP (DNS 常规); TCP 用于 UDP/53 被封或投毒的网络,
/// 或需要可靠传输 (大响应/EDNS) 的场景。仅作用于 direct/cn 上游 —— remote(境外) 上游
/// 恒经隧道 TCP 查, 不受此字段影响。
#[derive(Debug, Deserialize, Clone, Copy, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsProtocol {
    #[default]
    Udp,
    Tcp,
}

#[derive(Debug, Deserialize)]
pub struct DnsResolver {
    pub tag: String,
    pub address: String,
    pub via: Option<String>,
    /// 该上游的传输协议 (udp 默认 / tcp)。仅对 direct/cn 上游有意义。
    #[serde(default)]
    pub protocol: DnsProtocol,
}

/// 剥掉 resolver 地址可选的 `tcp://` / `udp://` 前缀, 返回 (剥后地址, 该前缀指定的协议)。
/// 无前缀 → (原地址, None)。让模板/用户既能写 `tcp://8.8.8.8:53` 也能写裸 `8.8.8.8:53` + protocol 字段。
pub fn strip_dns_scheme(addr: &str) -> (&str, Option<DnsProtocol>) {
    if let Some(rest) = addr.strip_prefix("tcp://") {
        (rest, Some(DnsProtocol::Tcp))
    } else if let Some(rest) = addr.strip_prefix("udp://") {
        (rest, Some(DnsProtocol::Udp))
    } else {
        (addr, None)
    }
}

/// 解析 DNS 上游地址: `ip:port` 或 `ip` (无端口默认 53)。裸 IPv6 (无方括号) 也支持:
/// `2001:4860:4860::8888` → :53; 带端口须用方括号 `[2001:...]:53`。非法返回 None。
pub fn parse_dns_upstream(s: &str) -> Option<std::net::SocketAddr> {
    use std::net::{IpAddr, SocketAddr};
    // 先试完整 socket 地址 (含 ip:port / [v6]:port)。
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(sa);
    }
    // 再试裸 IP (v4 或无方括号 v6), 默认端口 53。
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(SocketAddr::new(ip, 53));
    }
    None
}


#[derive(Debug, Deserialize)]
pub struct FakeIpConfig {
    pub enabled: bool,
    pub inet4_range: String,
    /// 可选: fake-IP 映射持久化文件路径。设了则启动加载 + 周期/退出落盘, 网关重启后
    /// 客户端仍揣着的旧 fake-IP (≤300s TTL) 还能反查到域名, 避免重启后代理连接断一段。
    /// 不设 = 纯内存 (向后兼容)。install.sh 网关模式默认填 /var/lib/mirage-rs/fakeip.cache。
    #[serde(default)]
    pub persist_path: Option<String>,
    /// fake-ip 排除域名规则。fake-ip 开启后默认接管全部代理域名解析; 命中的域名**不分配 fake-IP**,
    /// DNS 改走真实解析 (cn/direct resolver) → 客户端直连真实 IP, 绕过代理隧道。用于把某些域名/服务
    /// 排除在代理之外 (如内网服务、想直连的 CDN、fake-IP 下行为异常的站点)。
    ///
    /// 结构化格式, 字段命名对齐 `routing.rules` (见 [`DomainRuleSet`]):
    /// `domain` (精确) / `domain_suffix` (根域+子域) / `domain_keyword` (子串) / `domain_regex` (正则)。
    #[serde(default)]
    pub exclude: DomainRuleSet,
}

/// DNS 规则动作 (advanced_dns.rules)。
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DnsRuleAction {
    /// 选 DNS 出口解析 (真实 IP): 由 `server` 决定本地 cn 还是远端隧道。与 fake-ip 无关。
    Resolve,
    /// host 模式: 直接返回 `ip` 里的静态 IP (per-rule, 类 static_hosts 但走有序规则)。
    Host,
    /// 空答复 NODATA (广告拦截式, 不返 IP 也不报错)。
    Reject,
}

/// DNS 解析出口选择 (advanced_dns.rules 的 `server`)。
#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum DnsServer {
    /// 本地 cn/direct 上游 (114/223 等), 明文直查。
    #[default]
    Cn,
    /// 远端 DNS 经隧道查 (default 出站的 Mirage 池, 防污染)。
    Remote,
}

/// 一条 DNS 规则 (config `advanced_dns.rules[]`)。域名维度 flatten 复用 [`DomainRuleSet`]
/// (与 routing.rules 同字段: domain/domain_suffix/domain_keyword/domain_regex)。
#[derive(Debug, Deserialize)]
pub struct DnsRuleConfig {
    #[serde(flatten)]
    pub domains: DomainRuleSet,
    pub action: DnsRuleAction,
    /// action=resolve 时选出口 (默认 cn)。
    #[serde(default)]
    pub server: DnsServer,
    /// action=host 时返回的静态 IP (单值或数组, 混 v4/v6)。
    #[serde(default, deserialize_with = "one_or_many")]
    pub ip: Vec<String>,
}

/// rules 预编译结果 (运行时)。
#[derive(Debug)]
pub struct CompiledDnsRule {
    pub matcher: crate::dns::domain_match::DomainMatcher,
    pub action: DnsRuleAction,
    pub server: DnsServer,
    pub host_ips: Vec<std::net::IpAddr>,
}

/// 一组域名匹配规则 (结构化)。字段命名对齐 `routing.rules` 的域名维度, `domain` 取 sing-box 风格
/// 精确整域 (非其他工具少见的 `domain_full`)。运行时编成 [`crate::dns::domain_match::DomainMatcher`]。
#[derive(Debug, Deserialize, Default, Clone)]
pub struct DomainRuleSet {
    /// 精确整域 (如 `router.lan` 只匹配 `router.lan`, 不含子域)。单值或数组。
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain: Vec<String>,
    /// 后缀: 根域 + 子域 (如 `apple.com` 匹配 `apple.com` 与 `*.apple.com`)。
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain_suffix: Vec<String>,
    /// 子串包含 (域名任意位置含该关键字)。
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain_keyword: Vec<String>,
    /// 正则整串匹配 (忽略大小写; 非法项跳过并 WARN)。
    #[serde(default, deserialize_with = "one_or_many")]
    pub domain_regex: Vec<String>,
}

impl DomainRuleSet {
    pub fn is_empty(&self) -> bool {
        self.domain.is_empty()
            && self.domain_suffix.is_empty()
            && self.domain_keyword.is_empty()
            && self.domain_regex.is_empty()
    }
    /// 规则总条数 (供日志)。
    pub fn len(&self) -> usize {
        self.domain.len() + self.domain_suffix.len() + self.domain_keyword.len() + self.domain_regex.len()
    }
}

#[derive(Debug, Deserialize)]
pub struct DnsCacheConfig {
    pub enabled: bool,
    #[serde(default = "default_dns_cache_size")]
    pub max_entries: usize,
}

#[derive(Debug, Deserialize)]
pub struct TuningConfig {
    pub geodata_dir: Option<String>,
    // decision_cache_max_entries + tcp_keepalive 在 alpha.18 删除: 定义但从
    // 未在任何代码路径引用, 保留只会误导用户以为配置生效. serde 遇未知字段
    // 默认忽略, 不会 break 已部署 config 文件.
    /// eBPF 加载策略. 默认 Auto (根据 CLI 子命令决定):
    /// - `auto` (默认): client 模式启用, server 模式跳过. 服务端 BPF 全部子系统
    ///   都没价值 — sockmap splice 要明文流 (服务端入站是加密的, 必须 userspace
    ///   解密), sockops RTT 数据没人消费, XDP DNS 只对本地应用有意义, sk_lookup
    ///   透明代理只劫持本地流量.
    /// - `force`: 不论 client/server 都强制加载 (调试用).
    /// - `off`: 不论 client/server 都跳过.
    #[serde(default)]
    pub ebpf_mode: Option<EbpfMode>,

    /// 多源 Geo 数据下载. 每个 source 独立指定 URL + via (direct/proxy).
    /// 下载后保存为 `<name>.dat`. 路由规则引用形如 `geosite: ["loyalsoldier.dat:cn"]`
    /// 或借助 `routing.geo_alias` 起短名 (例如 `{"ls": "loyalsoldier.dat"}`,
    /// 之后规则写 `geosite: ["ls:cn"]`).
    ///
    /// v0.4.3 起替代旧的 `geosite_url` + `geoip_url` 单 URL 字段.
    #[serde(default)]
    pub geo_sources: Vec<GeoSource>,

    /// Geo 文件更新检查间隔 (天). 默认 7.
    pub geo_update_days: Option<u32>,

    /// **服务端**最大并发连接数 (含未认证与已认证)。默认 8192。`0` = 用默认。
    ///
    /// 为什么必须有上限: 认证前的连接窗口由 `client_hello_guard.hard_deadline_ms` 限住 (默认 5s),
    /// 但**没有全局并发上限时** flood 仍可持有 `速率 × 5s` 个任务与 socket ⇒ 内存/任务表被打满
    /// (见 `docs/codebase-audit-2026-10.md` A5)。超限的连接**直接关闭** (与真站过载行为一致)
    /// 并计数告警。作用域 = **全进程** (多个 mirage_server 入站共享同一上限)。
    /// 注意: 重载配置不会改变已建的信号量 ⇒ **重启生效**。
    #[serde(default)]
    pub max_connections: Option<usize>,

    /// **服务端** per-credential 已认证并发连接上限 (M-6)。认证成功、归还单来源
    /// 未认证名额后, 按凭据 (用户名) 计数; 超限直接安全关连接 + 限频 warn。
    /// 防单一用户吃满全局名额导致其他用户被拒。不设 = 默认 512; `0` = 不限制
    /// (大并发单用户压测/可信内网用)。作用域 = **全进程** (多个 mirage_server 入站
    /// 共享同一计数表)。**重启生效** (启动时一次设进全局)。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_connections_per_user: Option<usize>,

    /// DNS-over-TCP 解析上游 (如 `1.1.1.1` 或 `1.1.1.1:53`)。设了则**本进程所有域名解析
    /// 走它、经 TCP:53 查**, 不再用系统 getaddrinfo (glibc 默认 UDP)。
    /// 用途: **出向 UDP 被封的 VPS 做服务端** —— 否则 getaddrinfo 用 UDP 查 DNS 会失败,
    /// 代理目标域名解析不了。地址无端口默认 53 (见 parse_dns_upstream)。不设 = 系统解析器。
    #[serde(default)]
    pub dns_tcp_resolver: Option<String>,
    /// **服务端** cipher agility 开关 (默认 false)。开了则服务端在 TIME_SYNC 广播 `proto_ver=0x02`,
    /// 与客户端在加密信道内协商 AEAD —— 两端都有硬件 AES 加速时切 AES-256-GCM (大流量 ~2x),
    /// 否则维持 ChaCha20-Poly1305。**仅在所有客户端都已升到支持 agility 的版本时开** (老客户端
    /// 严格只认 proto_ver=0x01, 收到 0x02 会丢时间同步)。ClientHello 一字不改, 指纹不受影响。
    #[serde(default)]
    pub cipher_agility: bool,
    /// TLS record padding 开关 (默认 false)。开了则本端对握手后前几条加密记录追加 TLS 1.3
    /// 原生零填充, 抹掉"包长序列"指纹 (抗 GFW 对握手后前几包长度的 ML 识别)。收端**恒剥零**
    /// 不受此开关控制。**仅在两端都已升到支持剥零的版本时开** (老对端不剥零, 会把填充零当
    /// content_type 解析失败断连) —— 与 cipher_agility 同类约束。ClientHello 不受影响。
    #[serde(default)]
    pub tls_padding: bool,
    /// 可选自定义填充整形方案 (仅在 `tls_padding` 开启时生效)。格式: `;` 分隔的 `lo-hi` 区间, 每项
    /// 对应握手后第 i 条记录的目标 plaintext 大小 (含 content_type + 零填充), 如 `64-256;256-800;100-1400`。
    /// 不设 = 内置默认方案。改它 + 热重载即可**换填充特征而不重编** (当默认方案被指纹化时); 两端各自
    /// 从 config 读, 发端-only 生效、无需协议协商。非法/越界项整串忽略并回落默认 (仅 WARN)。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_padding_scheme: Option<String>,
    /// 客户端版本识别 (默认 false)。两端同开时, 客户端在握手后于加密信道内上报自身版本, 服务端
    /// WebUI「连接的客户端」显示各客户端版本 (便于运维知道谁该升级)。**两端必须同开** —— 与
    /// cipher_agility/tls_padding 同类约束 (单边开会多发/漏读一帧致该连接失败)。ClientHello 一字
    /// 不改, 帧在加密信道内, 零指纹影响。
    #[serde(default)]
    pub client_info: bool,
    /// **服务端** Class 1 统一能力协商灰度开关 (默认 false, Phase 1)。开了则服务端在
    /// TIME_SYNC 广播 `proto_ver=0x03`, 客户端在加密信道内走单轮 CAP_REQ/CAP_ACK 协商
    /// (AES-256-GCM rekey / tls_padding 动态开启 / 空闲 reap 对齐, 取代旧 CIPHER_NEGO 与
    /// CLIENT_INFO 帧)。ClientHello 一字不改, 协商全在 AEAD 信道内 (R1)。**仅在所有客户端
    /// 都已升到支持 cap 协商的版本时开** —— 老客户端 (v0.15–v0.18.0) 严格只认 0x01|0x02,
    /// 收到 0x03 会 fail-closed 拒连。服务端收首帧仍按首字节分派 (0xFE 进 CAP_REQ、
    /// 0xFF 进旧 CIPHER_NEGO、0x00..=0x02 直进业务), probe.rs 等跳过协商的路径无缝通过。
    #[serde(default)]
    pub cap_negotiation: bool,
    /// **服务端** 空闲 reap 上限 (秒, 默认 None → 300)。CAP_IDLE_HINT 命中时服务端把客户端
    /// 期望值钳制在 `60..=本值` 并回传生效值, 同时刷新 first_chunk deadline。运行期钳制
    /// `60..=300` (越界配置按边界钳制, 不拒绝启动)。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_idle_reap_secs: Option<u16>,
    /// **客户端** UDP 多路复用开关 (默认 false)。开了则透明 UDP 的 Mirage 流不再一流一隧道,
    /// 而是按 flowkey 散列到少量 (udp_mux_tunnels) 长命共享隧道复用, 拿掉"并发 UDP 流 ≤ pool_size"
    /// 的带机量硬伤。**仅在服务端也已升到支持 mux 的版本时开** (老服务端不认 0x01 sentinel, 那些
    /// UDP 流会失败 → 客户端回落 TCP)。代价: 同隧道内跨流队头阻塞 (一流 TCP 丢包连累同隧道其他
    /// 复用流), 靠 udp_mux_tunnels 路数分摊; 实时 UDP 建议走 WG 上游 (原生承载无 TCP HoL)。
    #[serde(default)]
    pub udp_mux: bool,
    /// UDP mux 共享隧道条数 K (默认 4)。越大 HoL 连累面越小但占越多池位。仅 udp_mux 开时生效。
    #[serde(default = "default_udp_mux_tunnels")]
    pub udp_mux_tunnels: usize,
    /// **服务端** ClientHello 计时与判定参数（对齐 / 容错分离）。详见
    /// `docs/client-hello-timing-design.md`: `preconnect_*` 决定"何时推测性预连伪装站"（对齐真站
    /// 空闲计时起点）, `judge_silence_ms` 决定"静默多久判为探测"（丢包容忍）, `hard_deadline_ms`
    /// 是 slowloris 总兜底。不设 = `2×RTT` (clamp 100~500ms) / 1000ms / 5000ms。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_hello_guard: Option<ClientHelloGuardConfig>,
    /// **服务端** SSRF 硬化开关 (默认 false)。开启后出站除默认拒绝回环/链路本地/组播/
    /// 本机地址外, 额外封禁私网段: RFC1918 (10/8, 172.16/12, 192.168/16)、CGNAT
    /// (100.64.0.0/10) 与 IPv6 ULA (fc00::/7)。**多用户公网 VPS 服务端应设为 true** ——
    /// 防认证客户端借机跳向内网 (LAN 设备 / 云内网 / k8s 控制面)。默认 false 保留局域网
    /// 访问 (向后兼容)。入站 allow_local_targets=true 时不生效 (回环等已放开)。
    #[serde(default)]
    pub block_private_targets: bool,
    /// selector 手动选择持久化文件路径。
    /// 未配时默认: 若配了 gui.stats_persist_path (如 stats_client.json) 则为其同目录下按同名区分的
    /// selector_state_client.json (同机服务端 / 客户端不共用一个文件);
    /// 否则默认为 "/var/lib/mirage-rs/selector_state.json"。
    #[serde(default)]
    pub selector_persist_path: Option<String>,
    /// 低内存模式 (N-1, 默认 false = 原行为)。开启后:
    /// - relay 缓冲上限锁 16KB (阶梯扩容到 64KB 关闭, 见 proxy/relay_buf.rs);
    /// - 每凭据重放缓存容量收紧 (hello_auth, fail-closed 语义不变);
    /// - WireGuard 隧道内 socket 上限收紧到 256 (wg/tunnel)。
    ///
    /// 适合小内存 VPS / 嵌入式设备, 代价是大传输吞吐与并发上限略降。
    #[serde(default)]
    pub low_memory: bool,
    /// 低端设备预设 (N-1, 默认 false = 原行为)。开启后 WarmPool:
    /// - 缩容 floor 恒为 2 (不再保持 10 条常温隧道);
    /// - 空闲隧道 max_age 放宽到 120..240s —— 无流量时不再周期性重建隧道
    ///   (消除周期性 fake-TLS 握手指纹 + 降低低性能 CPU 消耗)。
    ///
    /// 代价: 服务端 60s 会 reap 空闲暖池隧道, 长时间空闲后的首条连接会经
    /// stale 探测丢弃死隧道并按需重建 (多一次握手延迟, 换无流量零握手)。
    #[serde(default)]
    pub low_end: bool,
}

/// 解析 selector 选择状态的持久化文件路径
pub fn resolve_selector_persist_path(config: &Config) -> String {
    if let Some(tuning) = &config.tuning {
        if let Some(ref p) = tuning.selector_persist_path {
            let trimmed = p.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Some(gui) = &config.gui {
        if let Some(ref sp) = gui.stats_persist_path {
            let trimmed = sp.trim();
            if !trimmed.is_empty() {
                let p = std::path::Path::new(trimmed);
                if let Some(parent) = p.parent() {
                    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
                    let suffix = if stem == "stats" { "" } else { stem.strip_prefix("stats_").unwrap_or(stem) };
                    let name = if suffix.is_empty() {
                        "selector_state.json".to_string()
                    } else {
                        format!("selector_state_{suffix}.json")
                    };
                    return parent.join(name).to_string_lossy().into_owned();
                }
            }
        }
    }
    "/var/lib/mirage-rs/selector_state.json".to_string()
}

/// 见 `TuningConfig::client_hello_guard` 与 `docs/client-hello-timing-design.md`。
///
/// 环境变量覆盖 (优先于 config, 供真机 A/B 调参): `MIRAGE_CH_PRECONNECT_MULT` /
/// `MIRAGE_CH_PRECONNECT_MIN_MS` / `MIRAGE_CH_PRECONNECT_MAX_MS` / `MIRAGE_CH_JUDGE_MS` /
/// `MIRAGE_CH_HARD_MS` / `MIRAGE_CH_AUTH_MULT_X10` / `MIRAGE_CH_AUTH_OFFSET_MS`。
#[derive(Debug, Clone, Deserialize)]
pub struct ClientHelloGuardConfig {
    /// 预连触发 = `preconnect_mult × 客户端 RTT`。默认 1 (Tier B)。
    /// (ClientHello ~1786B 分 2 段背靠背发出、正常间隔 ≈ 0; 乘法只为高 RTT 链路留余量。)
    #[serde(default = "default_preconnect_mult")]
    pub preconnect_mult: u32,
    /// 预连触发下限 (ms)。默认 50 (Tier B)。决定探测者看到的关闭偏差量级。
    #[serde(default = "default_preconnect_min_ms")]
    pub preconnect_min_ms: u64,
    /// 预连触发上限 (ms)。默认 200 (Tier B)。
    #[serde(default = "default_preconnect_max_ms")]
    pub preconnect_max_ms: u64,
    /// 静默判定期限 (ms)。默认 1000。**必须大于 TCP 重传 TLP/RTO** (≥200ms, 退避可达 800ms+),
    /// 否则丢包的合法客户端会被判成探测。
    #[serde(default = "default_judge_silence_ms")]
    pub judge_silence_ms: u64,
    /// 未认证连接总时限 (ms)。默认 5000。防滴发 slowloris。
    #[serde(default = "default_hard_deadline_ms")]
    pub hard_deadline_ms: u64,
    /// auth-succ 时序注入倍率 (**×10**, 默认 20 = `2.0 × cam_RTT`)。与 `auth_succ_offset_ms`
    /// 合起来决定 [auth-succ 相对 auth-fail 的时延对齐](#)。
    #[serde(default = "default_auth_succ_mult_x10")]
    pub auth_succ_mult_x10: u32,
    /// auth-succ 时序注入的**固定偏置** (ms, 默认 0)。
    ///
    /// **实测依据** (见 Phase-6 验证与 `docs/plan-phase6-dns-optimization.md`):
    /// 早期曾测得 auth-fail 比纯倍率多约 100ms，后经 Phase-5/6 诊断证实该 100ms 实质为
    /// **DNS 关键路径解析阻塞** (S1 解析耗时 153ms) 污染所致。
    /// 在伪装站 DNS 常青保活 (`keep_warm_dns`) 且排除解析耗时后，真实边缘处理时延
    /// `P_edge = F - cam_rtt ≈ 1~4ms` (S1 4.2ms, S3 1.4ms)。若叠加 +100ms offset 会导致
    /// auth-succ 比真实失败路径虚高 ~99ms (造成可区分正偏)。
    /// 因此默认翻转为 0，保留 2.0× 纯倍率 (`2×cam_rtt ≈ 5~6ms` vs 真实 `F ≈ 7.5ms`，
    /// 残差仅 ~1.5ms，完全落入网络抖动安全区间)。
    ///
    /// **仅当 `auto_calibrate = false` 时生效**。auto 开时: 有 F 样本用实测 F;
    /// 冷启动时直接用纯倍率 (不加 offset)。
    #[serde(default = "default_auth_succ_offset_ms")]
    pub auth_succ_offset_ms: u64,
    /// 自校准: 用实测的 auth-fail 全程耗时 F 的 EWMA 作为 auth-succ 注入基准（取代静态
    /// `mult×cam_RTT + offset`）。默认 true。
    #[serde(default = "default_auto_calibrate")]
    pub auto_calibrate: bool,
}

pub(crate) fn default_auto_calibrate() -> bool {
    true
}

pub(crate) fn default_auth_succ_mult_x10() -> u32 {
    20
}
pub(crate) fn default_auth_succ_offset_ms() -> u64 {
    0
}

pub(crate) fn default_preconnect_mult() -> u32 {
    1
}
pub(crate) fn default_preconnect_min_ms() -> u64 {
    50
}
pub(crate) fn default_preconnect_max_ms() -> u64 {
    200
}
fn default_judge_silence_ms() -> u64 {
    1000
}
fn default_hard_deadline_ms() -> u64 {
    5000
}

fn default_udp_mux_tunnels() -> usize {
    4
}

// ── 低内存 / 低端设备档位 (N-1; tuning.low_memory / tuning.low_end 的运行期全局) ──
//
// 冷启动由 startup.rs 的 scan_runtime_config 设置, 热重载由 config_watcher 同口径更新。
// 消费方都是运行期按需读 (每连接建 relay 缓冲 / 每 5s pool 决策 / 每次认证 / 每次建 WG
// socket), 故热重载自然生效。默认 false = 原行为, 未配/旧配置完全向后兼容。

static LOW_MEMORY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static LOW_END: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// 设置低内存模式 (relay 缓冲封顶 16KB / 重放缓存收紧 / WG socket 上限收紧)。
pub fn set_low_memory(on: bool) {
    LOW_MEMORY.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// 低内存模式是否开启。
pub fn low_memory() -> bool {
    LOW_MEMORY.load(std::sync::atomic::Ordering::Relaxed)
}

/// 设置低端设备预设 (WarmPool floor 恒 2 + 空闲隧道 max_age 放宽)。
pub fn set_low_end(on: bool) {
    LOW_END.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// 低端设备预设是否开启。
pub fn low_end() -> bool {
    LOW_END.load(std::sync::atomic::Ordering::Relaxed)
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum EbpfMode {
    Auto,
    Force,
    Off,
}

/// `geo_sources.name` 会拼进文件路径, 只允许不含路径分隔符与 ".." 的非空名字。
pub fn geo_source_name_ok(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains('\\') && !name.contains("..")
}

/// 判断 (已转小写的) URL 是否为回环地址的 http:// 源 —— 与 geo_updater 的
/// validate_download_url 同口径: 127.0.0.1 / localhost / [::1]。
/// 拒绝 userinfo (`@`) 与 `[::1]` 后非端口尾缀, 防 `http://[::1]@evil.example/...` 绕过。
fn is_loopback_http_url(lower: &str) -> bool {
    let Some(rest) = lower.strip_prefix("http://") else { return false };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else { return false };
        let h = &authority[..=close_idx + 1];
        let trailing = &after_open[close_idx + 1..];
        let port = if trailing.is_empty() {
            None
        } else if let Some(p) = trailing.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (h, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if let Some(p) = port_opt {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    host == "127.0.0.1" || host == "localhost" || host == "[::1]"
}

/// 低熵口令检测 (审计 P1-09): 全同字符重复 / 不同字符种类过少 / 常见弱口令片段。
/// 只补 "字符数" 检查的盲区 —— 已被字符数检查拦下的口令不会重复报 (每口令至多 1 条)。
fn is_low_entropy_password(pw: &str) -> bool {
    let chars: Vec<char> = pw.chars().collect();
    let n = chars.len();
    if n == 0 {
        return false;
    }
    // 全同字符重复 ("aaaaaaaa")
    if n >= 4 && chars.iter().all(|c| *c == chars[0]) {
        return true;
    }
    // 不同字符种类过少 ("abcdabcdabcd", "passwordpassword" 类重复模式)
    if n >= 8 {
        let uniq: std::collections::HashSet<char> = chars.iter().copied().collect();
        if uniq.len() <= 4 {
            return true;
        }
    }
    // 常见弱口令片段 (小写包含匹配)
    let lower = pw.to_lowercase();
    const WEAK: [&str; 8] = [
        "password", "qwerty", "letmein", "welcome", "admin123", "abc123", "123123", "654321",
    ];
    WEAK.iter().any(|w| lower.contains(w))
}

#[derive(Debug, Deserialize, Clone)]
pub struct GeoSource {
    /// 文件名 (不含 .dat 后缀, 自动加). 必须在 geo_sources 内唯一.
    pub name: String,
    /// 数据类型: geosite (域名规则) 或 geoip (IP CIDR 规则).
    pub kind: GeoKind,
    /// 下载 URL (通常是 GitHub release)。
    ///
    /// 可以写**单个字符串**, 也可以写**数组**当镜像列表 —— 逐个试, 第一个成功即止。
    /// GitHub 在部分网络下时通时不通, 多给一两个镜像能显著提高拿到规则的概率。
    #[serde(deserialize_with = "one_or_many")]
    pub url: Vec<String>,
    /// 下载通道: direct (默认, 直连) 或 proxy (走客户端本地 socks/mixed inbound).
    /// 国内服务器拉 GitHub 可设 proxy, 客户端通常 direct 即可 (除非 GitHub 被屏).
    #[serde(default)]
    pub via: GeoVia,
    /// 期望的 .dat 文件 SHA-256 摘要 (64 个 hex 字符)。配置后**落地前强制校验**,
    /// 不匹配则保留旧文件, 防止被篡改/投毒的规则覆盖生效。
    #[serde(default)]
    pub sha256: Option<String>,
    /// 可选的 `.sha256sum` 文件 URL (标准 `sha256sum` 输出, 取第一个 64-hex token
    /// 作为期望摘要)。与 `sha256` 同时存在时以 `sha256` 为准。
    #[serde(default)]
    pub sha256_url: Option<String>,
    /// 允许 `http://` 下载源 (默认 false: 仅 https; 回环地址 127.0.0.1/[::1]/localhost
    /// 始终放行, 便于本地测试)。
    #[serde(default)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum GeoKind {
    Geosite,
    Geoip,
}

#[derive(Debug, Deserialize, Clone, Copy, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum GeoVia {
    #[default]
    Direct,
    Proxy,
}

fn default_schema_version() -> u32 {
    1
}

fn default_urltest_interval() -> u64 {
    60
}

fn default_urltest_tolerance() -> u64 {
    50
}

fn default_dns_cache_size() -> usize {
    10000
}

fn default_test_type() -> String {
    "ping".to_string()
}

fn default_log_level() -> String {
    "info".to_string()
}

fn default_wg_mtu() -> usize {
    1420
}

fn default_pool_size() -> usize {
    16
}

fn default_auth_ts_tolerance() -> u64 {
    crate::crypto::hello_auth::DEFAULT_AUTH_TS_TOLERANCE_SECS
}

/// 配置诊断提示 (双语): `zh` 给命令行 / 控制台, `en` 给运行时日志 (仅 ASCII)。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issue {
    pub zh: String,
    pub en: String,
}

impl Issue {
    pub fn new(zh: impl Into<String>, en: impl Into<String>) -> Self {
        Self {
            zh: zh.into(),
            en: en.into(),
        }
    }
}

impl std::fmt::Display for Issue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.zh)
    }
}

impl std::ops::Deref for Issue {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.zh
    }
}

impl AsRef<str> for Issue {
    fn as_ref(&self) -> &str {
        &self.zh
    }
}

impl std::borrow::Borrow<str> for Issue {
    fn borrow(&self) -> &str {
        &self.zh
    }
}

impl serde::Serialize for Issue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&self.zh)
    }
}

impl Config {
    /// Loads configuration from a JSON file.
    pub fn load_from_file(path: &str) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read config file: {path}"))?;
        let config: Config = serde_json::from_str(&content)
            .with_context(|| format!("failed to parse config JSON: {path}"))?;
        Ok(config)
    }

    /// 解析配置并**同时**收集校验问题。
    ///
    /// 刻意**不把问题当致命错误**: 配置里多一个字段就让网关起不来, 代价远大于收益
    /// (升级二进制时尤其危险)。校验的价值是"让你看见", 不是"拦住你" —— 与
    /// `api.secret` 那次"保留字段 + WARN"的处理一致。调用方负责把返回的问题打成 WARN。
    ///
    /// 覆盖两类:
    /// 1. **未知字段** —— 拼错的键此前被 serde 静默忽略, 用户永远不知道自己配了个寂寞;
    /// 2. **语义问题** —— 语法合法但逻辑不成立 (引用了不存在的 outbound、tag 重复等)。
    pub fn parse_with_diagnostics(content: &str) -> anyhow::Result<(Self, Vec<Issue>)> {
        let mut issues = Vec::new();
        let de = &mut serde_json::Deserializer::from_str(content);
        let config: Config = serde_ignored::deserialize(de, |path| {
            issues.push(Issue::new(
                format!("未知字段 `{}` (拼写错误? 已被忽略, 不会生效)", path),
                format!("unknown field `{}` (misspelled? ignored, will not take effect)", path),
            ));
        })?;
        let mut sem_issues = config.semantic_issues();
        if let Ok(raw) = serde_json::from_str::<serde_json::Value>(content) {
            Self::check_group_unknown_fields(&raw, &config, &mut sem_issues);
            Self::check_variant_unknown_fields(&raw, &mut sem_issues);
        }
        issues.extend(sem_issues);
        Ok((config, issues))
    }

/// 检查出站组是否有未知字段 (例如将 `outbounds` 误写为 `outbound`)。
/// 仅针对成员为空的组附加提示, 避免在合法带额外字段的组上产生误报。
fn check_group_unknown_fields(
    raw: &serde_json::Value,
    config: &Config,
    sem_issues: &mut Vec<Issue>,
) {
    let Some(outbounds_arr) = raw.get("outbounds").and_then(|v| v.as_array()) else {
        return;
    };

    for ob_val in outbounds_arr {
        let Some(ob_obj) = ob_val.as_object() else {
            continue;
        };
        let Some(tag) = ob_obj.get("tag").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(typ) = ob_obj.get("type").and_then(|v| v.as_str()) else {
            continue;
        };

        let known_fields: &[&str] = match typ {
            "urltest" => &["type", "tag", "outbounds", "filter", "url", "interval", "tolerance", "test_type"],
            "fallback" => &["type", "tag", "outbounds", "filter", "url", "interval"],
            "selector" => &["type", "tag", "outbounds", "filter"],
            "load_balance" => &["type", "tag", "outbounds", "filter", "strategy", "url", "interval"],
            _ => continue,
        };

        let Some(ob_cfg) = config.outbounds.iter().find(|o| o.tag() == tag) else {
            continue;
        };
        let is_empty = match ob_cfg.group_members(&config.outbounds) {
            Ok(members) => members.is_empty(),
            Err(_) => false,
        };

        if !is_empty {
            continue;
        }

        let mut unknown_keys: Vec<&str> = ob_obj
            .keys()
            .map(|s| s.as_str())
            .filter(|k| !known_fields.contains(k))
            .collect();
        unknown_keys.sort();

        if unknown_keys.is_empty() {
            continue;
        }

        let hints_zh: Vec<String> = unknown_keys
            .iter()
            .map(|&k| {
                if k == "outbound" {
                    "发现未知字段 `outbound` (是否想写 `outbounds`?)".to_string()
                } else {
                    format!("发现未知字段 `{k}`")
                }
            })
            .collect();
        let hint_str_zh = hints_zh.join(", ");

        let hints_en: Vec<String> = unknown_keys
            .iter()
            .map(|&k| {
                if k == "outbound" {
                    "unknown field `outbound` found (did you mean `outbounds`?)".to_string()
                } else {
                    format!("unknown field `{k}` found")
                }
            })
            .collect();
        let hint_str_en = hints_en.join(", ");

        let mut attached = false;
        for issue in sem_issues.iter_mut() {
            if issue.zh.contains(&format!("`{tag}` 的 outbounds 为空")) {
                issue.zh.push_str(&format!("; {hint_str_zh}"));
                issue.en.push_str(&format!("; {hint_str_en}"));
                attached = true;
                break;
            }
        }
        if !attached {
            sem_issues.push(Issue::new(
                format!("组 `{tag}` 没有成员; {hint_str_zh}"),
                format!("group `{tag}` has no members; {hint_str_en}"),
            ));
        }
    }
}

    /// 内部标签枚举里的未知字段检测 (审计 P1-09): `#[serde(tag = "type")]` 枚举的
    /// variant 对象内拼错的键会被 serde 吞掉 (serde_ignored 也不覆盖该场景), 用户永远
    /// 不知道自己配了个寂寞。这里拿原始 JSON 逐键对照每个 variant 的允许字段表,
    /// 报告拼错的键 (如 `pfss`、把 `quic_pin` 放在 shadowsocks 出站上等)。只产告警
    /// 不报错 (与 parse_with_diagnostics 的整体语义一致)。
    fn check_variant_unknown_fields(raw: &serde_json::Value, issues: &mut Vec<Issue>) {
        fn inbound_allowed(t: &str) -> Option<&'static [&'static str]> {
            Some(match t {
                "socks" => &["type", "tag", "listen", "port", "auth"],
                "shadowsocks" => &["type", "tag", "listen", "port", "method", "password"],
                "dns" => &["type", "tag", "listen", "port"],
                "mirage_server" => &[
                    "type", "tag", "listen", "port", "password", "users", "camouflage_host",
                    "brutal_rate_mbps", "auth_ts_tolerance_secs", "upstream", "pfs", "transport",
                    "quic_window_mb", "quic_erasure_cc", "quic_obfs", "quic_key_path",
                    "quic_cert_path", "allow_local_targets",
                ],
                "mixed" => &["type", "tag", "listen", "port", "auth"],
                "transparent" => &[
                    "type", "tag", "listen", "port", "interface", "proxy_local", "dns_hijack",
                    "ipv6_fail_closed",
                ],
                _ => return None,
            })
        }

        fn outbound_allowed(t: &str) -> Option<&'static [&'static str]> {
            Some(match t {
                "mirage" | "pyreality" => &[
                    "type", "tag", "server", "server_port", "password", "camouflage_host",
                    "pool_size", "brutal_rate_mbps", "brutal_base_rtt_ms", "underlying", "pfs",
                    "transport", "quic_window_mb", "quic_erasure_cc", "quic_sni",
                    "quic_low_src_port", "quic_pre_packet", "quic_obfs", "quic_pin",
                ],
                "shadowsocks" => &[
                    "type", "tag", "server", "server_port", "method", "password", "underlying", "udp",
                ],
                "wireguard" => &[
                    "type", "tag", "private_key", "peer_public_key", "preshared_key", "endpoint",
                    "address", "mtu", "persistent_keepalive", "dns", "udp",
                ],
                "direct" | "block" => &["type", "tag"],
                "urltest" => &["type", "tag", "outbounds", "filter", "url", "interval", "tolerance", "test_type"],
                "fallback" => &["type", "tag", "outbounds", "filter", "url", "interval"],
                "selector" => &["type", "tag", "outbounds", "filter"],
                "load_balance" => &["type", "tag", "outbounds", "filter", "strategy", "url", "interval"],
                _ => return None,
            })
        }

        fn upstream_allowed(t: &str) -> Option<&'static [&'static str]> {
            Some(match t {
                "shadowsocks" => &["type", "server", "server_port", "password", "method", "udp"],
                "wireguard" => &[
                    "type", "private_key", "peer_public_key", "preshared_key", "endpoint",
                    "address", "mtu", "persistent_keepalive", "dns", "udp",
                ],
                _ => return None,
            })
        }

        const USER_ALLOWED: &[&str] = &["name", "password", "rate_limit_kbps", "quota_gb", "quota_reset_day"];
        const AUTH_ALLOWED: &[&str] = &["username", "password"];

        fn report(
            where_: &str,
            typ: &str,
            obj: &serde_json::Map<String, serde_json::Value>,
            allowed: &[&str],
            issues: &mut Vec<Issue>,
        ) {
            let mut unknown: Vec<&str> = obj
                .keys()
                .map(|s| s.as_str())
                .filter(|k| !allowed.contains(k))
                .collect();
            unknown.sort();
            for k in unknown {
                issues.push(Issue::new(
                    format!("{where_} (type=`{typ}`) 含未知字段 `{k}` (拼写错误? 已被忽略, 不会生效)"),
                    format!("{where_} (type=`{typ}`) has unknown field `{k}` (misspelled? ignored, will not take effect)"),
                ));
            }
        }

        if let Some(arr) = raw.get("inbounds").and_then(|v| v.as_array()) {
            for (i, ib) in arr.iter().enumerate() {
                let Some(obj) = ib.as_object() else { continue };
                let Some(typ) = obj.get("type").and_then(|v| v.as_str()) else { continue };
                let Some(allowed) = inbound_allowed(typ) else { continue };
                let where_zh = format!("inbounds[{i}]");
                report(&where_zh, typ, obj, allowed, issues);
                if typ == "mirage_server" {
                    if let Some(up) = obj.get("upstream").and_then(|v| v.as_object()) {
                        let ut = up.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if let Some(ua) = upstream_allowed(ut) {
                            report(&format!("{where_zh}.upstream"), ut, up, ua, issues);
                        }
                    }
                    if let Some(users) = obj.get("users").and_then(|v| v.as_array()) {
                        for (j, u) in users.iter().enumerate() {
                            if let Some(uo) = u.as_object() {
                                report(&format!("{where_zh}.users[{j}]"), "user", uo, USER_ALLOWED, issues);
                            }
                        }
                    }
                }
                if let Some(auth) = obj.get("auth").and_then(|v| v.as_object()) {
                    report(&format!("{where_zh}.auth"), "auth", auth, AUTH_ALLOWED, issues);
                }
            }
        }

        if let Some(arr) = raw.get("outbounds").and_then(|v| v.as_array()) {
            for (i, ob) in arr.iter().enumerate() {
                let Some(obj) = ob.as_object() else { continue };
                let Some(typ) = obj.get("type").and_then(|v| v.as_str()) else { continue };
                let Some(allowed) = outbound_allowed(typ) else { continue };
                report(&format!("outbounds[{i}]"), typ, obj, allowed, issues);
            }
        }
    }

    /// 校验用户硬错误 (空名、重名/撞保留名 default、空口令、重复口令)。
    /// 仅返回必须拒写的硬错误, 不包含跨入站限额不一致等普通 issue。
    pub fn user_hard_errors(&self) -> Vec<Issue> {
        let mut issues = Vec::new();
        for ib in &self.inbounds {
            if let InboundConfig::MirageServer { tag, password, users, .. } = ib {
                let mut seen_names = std::collections::HashSet::new();
                seen_names.insert("default".to_string());
                let mut seen_passwords: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
                if !password.is_empty() {
                    seen_passwords.insert(password.as_str(), "default");
                }
                for u in users {
                    if u.name.trim().is_empty() {
                        issues.push(Issue::new(
                            format!("mirage_server 入站 `{tag}` 有 user 的 name 为空"),
                            format!("mirage_server inbound `{tag}` has a user with empty name"),
                        ));
                    } else if !seen_names.insert(u.name.clone()) {
                        issues.push(Issue::new(
                            format!("mirage_server 入站 `{tag}` 的 user name `{}` 重复 (或撞保留名 default)", u.name),
                            format!("mirage_server inbound `{tag}` user name `{}` is duplicated (or conflicts with reserved name default)", u.name),
                        ));
                    }
                    if u.password.is_empty() {
                        issues.push(Issue::new(
                            format!("mirage_server 入站 `{tag}` 的 user `{}` password 为空", u.name),
                            format!("mirage_server inbound `{tag}` user `{}` has empty password", u.name),
                        ));
                    } else if let Some(prev) = seen_passwords.get(u.password.as_str()) {
                        issues.push(Issue::new(
                            format!(
                                "mirage_server 入站 `{tag}` 的 user `{}` password 与 `{prev}` 重复 (口令相同会导致鉴权串号)",
                                u.name
                            ),
                            format!(
                                "mirage_server inbound `{tag}` user `{}` password duplicates `{prev}` (identical passwords cause authentication crosstalk)",
                                u.name
                            ),
                        ));
                    } else {
                        seen_passwords.insert(u.password.as_str(), u.name.as_str());
                    }
                }
            }
        }
        issues
    }

    /// 短口令提示 (只打日志, 不进 [`Self::semantic_issues`] —— 后者会让 `mirage-rs config` 拒绝写回)。
    ///
    /// ClientHello 里的 token 可被被动观察者拿去离线逐个试口令 (单次快速哈希), 非 PFS 下猜中口令还能
    /// 解开录下的会话; 改 KDF 要动线上协议, 所以只能靠口令本身足够长。内置生成器 (install.sh /
    /// `mirage-rs config`) 都是 128 位随机口令, 这里只拦手填的短口令。按字符数计 (多字节字符口令按
    /// 字节数会放过很短的口令)。
    pub fn weak_password_warnings(&self) -> Vec<Issue> {
        const MIN_PASSWORD_CHARS: usize = 16;
        let mut out = Vec::new();
        for ib in &self.inbounds {
            if let InboundConfig::MirageServer { tag, password, users, .. } = ib {
                let named = std::iter::once(("default", password.as_str()))
                    .chain(users.iter().map(|u| (u.name.as_str(), u.password.as_str())));
                for (name, pw) in named {
                    if pw.is_empty() {
                        continue;
                    }
                    if pw.chars().count() < MIN_PASSWORD_CHARS {
                        out.push(Issue::new(
                            format!(
                                "mirage_server 入站 `{tag}` 的口令 ({name}) 少于 {MIN_PASSWORD_CHARS} 个字符, \
                                 可被抓包后离线猜解; 建议换成随机长口令 (如 `openssl rand -hex 16`)"
                            ),
                            format!(
                                "mirage_server inbound `{tag}` password ({name}) is shorter than {MIN_PASSWORD_CHARS} characters, \
                                 vulnerable to offline cracking; consider using a long random password (e.g. `openssl rand -hex 16`)"
                            ),
                        ));
                        continue; // 每口令至多 1 条, 避免字符数+低熵双重告警
                    }
                    // 审计 P1-09: 长度够但低熵 (重复字符/弱模式) 的口令同样可被字典猜解。
                    if is_low_entropy_password(pw) {
                        out.push(Issue::new(
                            format!(
                                "mirage_server 入站 `{tag}` 的口令 ({name}) 熵过低 (重复字符/弱口令模式), \
                                 可被字典攻击猜解; 建议换成随机长口令 (如 `openssl rand -hex 16`)"
                            ),
                            format!(
                                "mirage_server inbound `{tag}` password ({name}) has low entropy (repeated characters or weak patterns), \
                                 vulnerable to dictionary attacks; consider using a long random password (e.g. `openssl rand -hex 16`)"
                            ),
                        ));
                    }
                }
            }
        }
        out
    }

    /// 服务端配置的提示类问题 (QUIC 入站路由至上游、服务端不生效的字段): 只打告警, 不进
    /// [`Self::semantic_issues`] —— 后者会让 `check` 失败、`mirage-rs config` 拒绝写回。
    pub fn server_routing_warnings(&self) -> Vec<Issue> {
        let mut warnings = Vec::new();
        let quic_inbounds: Vec<&str> = self
            .inbounds
            .iter()
            .filter_map(|ib| {
                if let InboundConfig::MirageServer { tag, transport, .. } = ib {
                    if *transport == Transport::Quic {
                        return Some(tag.as_str());
                    }
                }
                None
            })
            .collect();

        // 纯服务端配置里 SS 出站的 underlying 不生效 (服务端直接拨 SS 服务器)。只提示: 无害, 而进
        // semantic_issues 会让 check 失败、install.sh 菜单的任何改动都被拒。
        let server_only = !self.inbounds.is_empty()
            && self.inbounds.iter().all(|ib| matches!(ib, InboundConfig::MirageServer { .. }));
        if server_only {
            for ob in &self.outbounds {
                if let OutboundConfig::Shadowsocks { tag, underlying: Some(_), .. } = ob {
                    warnings.push(Issue::new(
                        format!(
                            "shadowsocks 出站 `{tag}` 的 underlying 在服务端不生效 (服务端直接拨 SS 服务器), 可删除该字段"
                        ),
                        format!(
                            "shadowsocks outbound `{tag}` underlying does not take effect on server (server connects directly to SS server), you can remove this field"
                        ),
                    ));
                }
            }
        }

        if quic_inbounds.is_empty() {
            return warnings;
        }

        // 只有真正的上游出口 (shadowsocks / wireguard) 才是"QUIC 不支持"; block 在 QUIC 上照常拒绝,
        // mirage / urltest 等服务端本就不可用, 另有 issue 报。
        let is_non_direct = |tag: &str| -> bool {
            self.outbounds.iter().any(|ob| match ob {
                OutboundConfig::Shadowsocks { tag: t, .. } | OutboundConfig::Wireguard { tag: t, .. } => t == tag,
                _ => false,
            })
        };

        for q_tag in &quic_inbounds {
            if is_non_direct(&self.routing.default_outbound) {
                warnings.push(Issue::new(
                    format!(
                        "入站 `{q_tag}` 采用 QUIC 传输, 但 default_outbound `{}` 为非 direct 出站: QUIC 传输暂不支持上游出口 (运行时将拒绝该流)",
                        self.routing.default_outbound
                    ),
                    format!(
                        "inbound `{q_tag}` uses QUIC transport, but default_outbound `{}` is non-direct: QUIC transport does not support upstream egress yet (stream will be rejected at runtime)",
                        self.routing.default_outbound
                    ),
                ));
            }
            for (i, rule) in self.routing.rules.iter().enumerate() {
                if is_non_direct(&rule.outbound)
                    && (rule.inbound.is_empty() || rule.inbound.iter().any(|ib| ib == *q_tag))
                {
                    warnings.push(Issue::new(
                        format!(
                            "入站 `{q_tag}` 采用 QUIC 传输, 规则[{i}]将其导向非 direct 出站 `{}`: QUIC 传输暂不支持上游出口 (运行时将拒绝该流)",
                            rule.outbound
                        ),
                        format!(
                            "inbound `{q_tag}` uses QUIC transport, rule[{i}] routes it to non-direct outbound `{}`: QUIC transport does not support upstream egress yet (stream will be rejected at runtime)",
                            rule.outbound
                        ),
                    ));
                }
            }
        }
        warnings
    }

    /// 安全姿态告警 (审计 P1-09): 开放代理 / 无鉴权 GUI 等部署级风险 —— 只告警,
    /// 不进 [`Self::semantic_issues`] (后者会让 `mirage-rs config` 拒绝写回, 而这些
    /// 组合在知情后可合法存在, 如纯可信 LAN)。
    pub fn security_warnings(&self) -> Vec<Issue> {
        let mut out = Vec::new();
        let is_loopback_host = |host: &str| {
            let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
            if clean.eq_ignore_ascii_case("localhost") {
                return true;
            }
            clean
                .parse::<std::net::IpAddr>()
                .map(|ip| match ip {
                    std::net::IpAddr::V6(v6) => {
                        v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(std::net::IpAddr::V6(v6))
                    }
                    v4 => v4,
                })
                .is_ok_and(|ip| ip.is_loopback())
        };
        for ib in &self.inbounds {
            let (tag, listen, has_auth) = match ib {
                InboundConfig::Socks { tag, listen, auth, .. } => (tag, listen, auth.is_some()),
                InboundConfig::Mixed { tag, listen, auth, .. } => (tag, listen, auth.is_some()),
                _ => continue,
            };
            // listen 是纯地址 (端口在 port 字段), 直接判回环。
            if !has_auth && !is_loopback_host(listen) {
                out.push(Issue::new(
                    format!(
                        "socks/mixed 入站 `{tag}` 监听非回环地址 {listen} 且未设认证 = 开放代理 \
                         (任何能连到的人都能借你的隧道出网, 出口 IP 会被滥用/拉黑); \
                         建议设 auth 或改监听 127.0.0.1"
                    ),
                    format!(
                        "socks/mixed inbound `{tag}` listens on non-loopback {listen} without auth = open proxy; \
                         set auth or listen on 127.0.0.1 instead"
                    ),
                ));
            }
        }
        if let Some(gui) = &self.gui {
            if gui.enabled {
                let no_token = gui.token.as_ref().map(|t| t.trim().is_empty()).unwrap_or(true);
                let host = gui.listen.rsplit_once(':').map(|(h, _)| h).unwrap_or(gui.listen.as_str());
                if no_token && !is_loopback_host(host) {
                    out.push(Issue::new(
                        format!(
                            "Web GUI 监听非回环地址 {} 且未设 API token: 任何可达者可读日志/配置并改路由规则; \
                             强烈建议设随机 token (如 `openssl rand -hex 16`)",
                            gui.listen
                        ),
                        format!(
                            "Web GUI listens on non-loopback {} without an API token: any reachable client can read logs/config and modify rules; set a random token (e.g. `openssl rand -hex 16`)",
                            gui.listen
                        ),
                    ));
                }
                if no_token && gui.cors_origins.iter().any(|o| o == "*") {
                    out.push(Issue::new(
                        "Web GUI 未设 token 且 cors_origins 为 [\"*\"]: 任意站点都能跨源调你的 API; \
                         请设 token 或收紧 cors_origins",
                        "Web GUI has no token and cors_origins is [\"*\"]: any website can call your API cross-origin; set a token or narrow cors_origins",
                    ));
                }
            }
        }
        out
    }

    /// 语义校验: 语法没问题但逻辑不成立的配置。
    pub fn semantic_issues(&self) -> Vec<Issue> {
        let mut issues = Vec::new();
        issues.extend(self.user_hard_errors());

        // 收集全部 outbound tag, 顺带查重
        let mut tags: Vec<&str> = Vec::new();
        for ob in &self.outbounds {
            let tag = match ob {
                OutboundConfig::Mirage { tag, .. }
                | OutboundConfig::Wireguard { tag, .. }
                | OutboundConfig::Direct { tag }
                | OutboundConfig::Block { tag }
                | OutboundConfig::Shadowsocks { tag, .. }
                | OutboundConfig::Urltest { tag, .. }
                | OutboundConfig::Fallback { tag, .. }
                | OutboundConfig::Selector { tag, .. }
                | OutboundConfig::LoadBalance { tag, .. } => tag.as_str(),
            };
            if tags.contains(&tag) {
                issues.push(Issue::new(
                    format!("outbound tag `{tag}` 重复定义 (后者覆盖前者, 行为不确定)"),
                    format!("outbound tag `{tag}` duplicate definition (later overwrites earlier, behavior undefined)"),
                ));
            }
            tags.push(tag);
        }

        // WireGuard 出站: 密钥/地址/endpoint 在这里就验死。
        //
        // 这些错配的共同特征是**不会让进程起不来, 而是让每条连接静默失败** —— 服务看着健康,
        // 却什么都代理不了, 错误信息也指不到根因。所以必须在 check/启动阶段变成明确报错。
        for ob in &self.outbounds {
            // pool_size=0 → 暖池永不建货, pool.get() 恒 10s 超时, 每条连接静默失败 (服务看着在跑, 全连不上)。
            if let OutboundConfig::Mirage { tag, pool_size, .. } = ob {
                if *pool_size == 0 {
                    issues.push(Issue::new(
                        format!("outbound `{tag}`: pool_size 不能为 0 (暖池会永远建不出连接, 全部代理静默超时)"),
                        format!("outbound `{tag}`: pool_size cannot be 0 (warm pool will never establish connections, all proxy traffic will silently time out)"),
                    ));
                }
            }
            if let OutboundConfig::Wireguard {
                tag, private_key, peer_public_key, preshared_key, endpoint, address, mtu, dns, ..
            } = ob
            {
                // dns 配了就必须是合法 IP —— 否则静默走本机解析 (拿本地 geo/CDN, WG 出口白配)。
                // 这正是"配了但不生效"的静默失败类, 必须 check 阶段拦。
                if let Some(d) = dns {
                    if d.parse::<std::net::IpAddr>().is_err() {
                        issues.push(Issue::new(
                            format!(
                                "outbound `{tag}`: dns `{d}` 不是合法 IP (隧道内 DNS 服务器地址, 如 10.0.0.1)"
                            ),
                            format!(
                                "outbound `{tag}`: dns `{d}` is not a valid IP (in-tunnel DNS server address, e.g. 10.0.0.1)"
                            ),
                        ));
                    }
                }
                for (val, what) in [
                    (private_key, "private_key"),
                    (peer_public_key, "peer_public_key"),
                ] {
                    if let Err(e) = crate::proxy::wg::decode_wg_key(val, what) {
                        issues.push(Issue::new(
                            format!("outbound `{tag}`: {e}"),
                            format!("outbound `{tag}`: {e}"),
                        ));
                    }
                }
                if let Some(psk) = preshared_key {
                    if let Err(e) = crate::proxy::wg::decode_wg_key(psk, "preshared_key") {
                        issues.push(Issue::new(
                            format!("outbound `{tag}`: {e}"),
                            format!("outbound `{tag}`: {e}"),
                        ));
                    }
                }
                if address.parse::<std::net::IpAddr>().is_err() {
                    issues.push(Issue::new(
                        format!(
                            "outbound `{tag}`: address `{address}` 不是合法 IP \
                             (应是隧道内本端地址, 如 10.0.0.2, 不带掩码)"
                        ),
                        format!(
                            "outbound `{tag}`: address `{address}` is not a valid IP \
                             (should be in-tunnel local address, e.g. 10.0.0.2, without subnet mask)"
                        ),
                    ));
                }
                // endpoint 必须带端口 —— 少写端口是最常见的手抄错误
                if endpoint.rsplit(':').next().is_none_or(|p| p.parse::<u16>().is_err()) {
                    issues.push(Issue::new(
                        format!(
                            "outbound `{tag}`: endpoint `{endpoint}` 缺少端口 (应形如 host:51820)"
                        ),
                        format!(
                            "outbound `{tag}`: endpoint `{endpoint}` is missing port (should be host:51820)"
                        ),
                    ));
                }
                if *mtu == 0 || *mtu > 65503 {
                    issues.push(Issue::new(
                        format!(
                            "outbound `{tag}`: mtu {mtu} 非法 (须 1..=65503, 常用 1420)"
                        ),
                        format!(
                            "outbound `{tag}`: mtu {mtu} invalid (must be 1..=65503, commonly 1420)"
                        ),
                    ));
                }
            }
        }
        let known = |t: &str| tags.contains(&t);

        // 路由默认出站必须存在 —— 不存在则所有未命中规则的流量无处可去
        if !known(&self.routing.default_outbound) {
            issues.push(Issue::new(
                format!(
                    "routing.default_outbound = `{}` 不存在于 outbounds (未命中任何规则的流量将无法路由)",
                    self.routing.default_outbound
                ),
                format!(
                    "routing.default_outbound = `{}` does not exist in outbounds (traffic not matching any rule cannot be routed)",
                    self.routing.default_outbound
                ),
            ));
        }

        // 纯服务端配置 (只有 mirage_server 入站): 服务端只能走 direct / block / shadowsocks /
        // wireguard 出站, 路由引用 mirage / urltest 等客户端出站时运行期只能拒绝, 这里提前报出。
        let server_only = !self.inbounds.is_empty()
            && self.inbounds.iter().all(|ib| matches!(ib, InboundConfig::MirageServer { .. }));
        if server_only {
            let server_usable = |t: &str| {
                self.outbounds.iter().any(|ob| match ob {
                    OutboundConfig::Direct { tag }
                    | OutboundConfig::Block { tag }
                    | OutboundConfig::Shadowsocks { tag, .. }
                    | OutboundConfig::Wireguard { tag, .. } => tag == t,
                    _ => false,
                })
            };
            let mut refs: Vec<(String, &str)> = vec![("routing.default_outbound".into(), self.routing.default_outbound.as_str())];
            for (i, rule) in self.routing.rules.iter().enumerate() {
                refs.push((format!("routing.rules[{i}].outbound"), rule.outbound.as_str()));
            }
            for (field, t) in refs {
                if known(t) && !server_usable(t) {
                    issues.push(Issue::new(
                        format!(
                            "{field} = `{t}`: 服务端只支持 direct / block / shadowsocks / wireguard 出站"
                        ),
                        format!(
                            "{field} = `{t}`: server only supports direct / block / shadowsocks / wireguard outbound"
                        ),
                    ));
                }
            }
        }

        // 规则里的 ip_cidr / source_ip_cidr 必须是合法 CIDR 或 IP —— 否则该项被丢弃, 只剩这一个条件
        // 的规则会退化成匹配所有流量。
        for (i, rule) in self.routing.rules.iter().enumerate() {
            for (field, list) in [("ip_cidr", &rule.ip_cidr), ("source_ip_cidr", &rule.source_ip_cidr)] {
                if let Err(bad) = crate::router::parse_ip_nets(list) {
                    issues.push(Issue::new(
                        format!("routing.rules[{i}].{field} 含非法项 `{bad}` (应为 CIDR 或 IP)"),
                        format!("routing.rules[{i}].{field} contains invalid entry `{bad}` (must be CIDR or IP)"),
                    ));
                }
            }
        }

        // 每条规则引用的出站必须存在 —— 否则该规则形同虚设, 且是静默的
        let mut inbound_tags: Vec<&str> = self
            .inbounds
            .iter()
            .map(|ib| match ib {
                InboundConfig::Socks { tag, .. }
                | InboundConfig::Dns { tag, .. }
                | InboundConfig::MirageServer { tag, .. }
                | InboundConfig::Mixed { tag, .. }
                | InboundConfig::Shadowsocks { tag, .. }
                | InboundConfig::Transparent { tag, .. } => tag.as_str(),
            })
            .collect();
        // DNS 劫持产生的解析走合成 tag `dns-hijack` (见 DNS_HIJACK_INBOUND_TAG):
        // 有 transparent 开启 dns_hijack 时登记为已知入站, 否则 `inbound:["dns-hijack"]`
        // 规则会被误判"永不命中"。
        if self.inbounds.iter().any(|ib| matches!(ib, InboundConfig::Transparent { dns_hijack: true, .. })) {
            inbound_tags.push(DNS_HIJACK_INBOUND_TAG);
        }
        for (i, rule) in self.routing.rules.iter().enumerate() {
            if !known(&rule.outbound) {
                issues.push(Issue::new(
                    format!(
                        "routing.rules[{i}].outbound = `{}` 不存在于 outbounds (该规则永远不会正确生效)",
                        rule.outbound
                    ),
                    format!(
                        "routing.rules[{i}].outbound = `{}` does not exist in outbounds (this rule will never take effect properly)",
                        rule.outbound
                    ),
                ));
            }
            // mode 非法值现由 RuleMode 枚举在解析期直接拒 (unknown variant), 无需软校验。
            // 同理: 引用了不存在的入站 tag, 该规则**永远不会命中**且毫无提示。
            // 拼错入站名是很容易犯的错, 而症状是"规则写了不生效", 极难自查。
            for t in &rule.inbound {
                if !inbound_tags.contains(&t.as_str()) {
                    issues.push(Issue::new(
                        format!(
                            "routing.rules[{i}].inbound = `{t}` 不存在于 inbounds (该规则永远不会命中)"
                        ),
                        format!(
                            "routing.rules[{i}].inbound = `{t}` does not exist in inbounds (this rule will never match)"
                        ),
                    ));
                }
            }
        }

        // 命名 profile ("不同用户匹配不同规则"): 每条 profile 规则的出站必须存在。
        for (pname, prules) in &self.routing.profiles {
            for (i, rule) in prules.iter().enumerate() {
                if !known(&rule.outbound) {
                    issues.push(Issue::new(
                        format!(
                            "routing.profiles[{pname}][{i}].outbound = `{}` 不存在于 outbounds (该规则永远不会正确生效)",
                            rule.outbound
                        ),
                        format!(
                            "routing.profiles[{pname}][{i}].outbound = `{}` does not exist in outbounds (this rule will never take effect properly)",
                            rule.outbound
                        ),
                    ));
                }
                // 审计 P1-09: profile 规则里的 CIDR 同样必须合法 —— 非法项在 build_state
                // 会令整次重载被拒 (fail closed), 提前在 check 阶段报清楚。
                for (field, list) in [("ip_cidr", &rule.ip_cidr), ("source_ip_cidr", &rule.source_ip_cidr)] {
                    if let Err(bad) = crate::router::parse_ip_nets(list) {
                        issues.push(Issue::new(
                            format!("routing.profiles[{pname}][{i}].{field} 含非法项 `{bad}` (应为 CIDR 或 IP)"),
                            format!("routing.profiles[{pname}][{i}].{field} contains invalid entry `{bad}` (must be CIDR or IP)"),
                        ));
                    }
                }
            }
        }
        // 设备分配引用的 profile 必须存在, 否则该设备的分配形同虚设 (静默不生效)。
        for (i, dp) in self.routing.device_profiles.iter().enumerate() {
            if !self.routing.profiles.contains_key(&dp.profile) {
                issues.push(Issue::new(
                    format!(
                        "routing.device_profiles[{i}].profile = `{}` 不存在于 routing.profiles (该设备分配不生效)",
                        dp.profile
                    ),
                    format!(
                        "routing.device_profiles[{i}].profile = `{}` does not exist in routing.profiles (this device assignment will not take effect)",
                        dp.profile
                    ),
                ));
            }
            // 审计 P1-09: source_ip_cidr 必须非空且合法 —— 空源网段会让 profile 规则
            // 退化成全局匹配 (所有源都命中), 静默破坏"不同设备不同规则"语义。
            if dp.source_ip_cidr.is_empty() {
                issues.push(Issue::new(
                    format!(
                        "routing.device_profiles[{i}].source_ip_cidr 为空 (会把 profile `{}` 的规则退化成全局匹配)",
                        dp.profile
                    ),
                    format!(
                        "routing.device_profiles[{i}].source_ip_cidr is empty (profile `{}` rules would degrade to a global match)",
                        dp.profile
                    ),
                ));
            } else if let Err(bad) = crate::router::parse_ip_nets(&dp.source_ip_cidr) {
                issues.push(Issue::new(
                    format!("routing.device_profiles[{i}].source_ip_cidr 含非法项 `{bad}` (应为 CIDR 或 IP)"),
                    format!("routing.device_profiles[{i}].source_ip_cidr contains invalid entry `{bad}` (must be CIDR or IP)"),
                ));
            }
        }

        // gui.trusted_proxies (可信反向代理名单) 同样必须全部合法: 非法项在运行期只能
        // 整段跳过 (fail-closed, 见 lib.rs), 静默削弱 X-Forwarded-* 信任语义 —— 必须在
        // check/写回阶段拦死, 与 routing 的 ip_cidr 校验同款。
        if let Some(gui) = &self.gui {
            if let Err(bad) = crate::router::parse_ip_nets(&gui.trusted_proxies) {
                issues.push(Issue::new(
                    format!(
                        "gui.trusted_proxies 含非法项 `{bad}` (应为 CIDR 或 IP, 如 10.0.0.0/8、2001:db8::/32)"
                    ),
                    format!(
                        "gui.trusted_proxies contains invalid entry `{bad}` (must be CIDR or IP, e.g. 10.0.0.0/8, 2001:db8::/32)"
                    ),
                ));
            }
        }

        // 出站组的成员必须存在, 且组不能为空
        for ob in &self.outbounds {
            let (tag, kind) = match ob {
                OutboundConfig::Urltest { tag, .. } => (tag.as_str(), "urltest"),
                OutboundConfig::Fallback { tag, .. } => (tag.as_str(), "fallback"),
                OutboundConfig::Selector { tag, .. } => (tag.as_str(), "selector"),
                OutboundConfig::LoadBalance { tag, strategy, .. } => {
                    // v1 只支持 round-robin, 别的策略明确报错 (不静默降级)。
                    if strategy != "round-robin" {
                        issues.push(Issue::new(
                            format!(
                                "load_balance `{tag}` 的 strategy `{strategy}` 暂不支持 (v1 仅 round-robin)"
                            ),
                            format!(
                                "load_balance `{tag}` strategy `{strategy}` is not supported yet (v1 supports only round-robin)"
                            ),
                        ));
                    }
                    (tag.as_str(), "load_balance")
                }
                _ => continue,
            };
            match ob.group_members(&self.outbounds) {
                Ok(children) => {
                    if children.is_empty() {
                        if ob.filter().is_some() {
                            issues.push(Issue::new(
                                format!("{kind} `{tag}` 的 outbounds 为空 (该组不可用) (filter 未匹配到任何节点)"),
                                format!("{kind} `{tag}` outbounds is empty (group unusable) (filter matched no nodes)"),
                            ));
                        } else {
                            issues.push(Issue::new(
                                format!("{kind} `{tag}` 的 outbounds 为空 (该组不可用)"),
                                format!("{kind} `{tag}` outbounds is empty (group unusable)"),
                            ));
                        }
                    }
                    for child in &children {
                        if !known(child) {
                            issues.push(Issue::new(
                                format!("{kind} `{tag}` 引用了不存在的成员 `{child}`"),
                                format!("{kind} `{tag}` references nonexistent member `{child}`"),
                            ));
                        }
                    }
                    if children.iter().any(|c| c == tag) {
                        issues.push(Issue::new(
                            format!("{kind} `{tag}` 把自己列为成员 (自引用)"),
                            format!("{kind} `{tag}` lists itself as a member (self-reference)"),
                        ));
                    }
                }
                Err(err) => {
                    let err_str = err.to_string();
                    issues.push(Issue::new(err_str.clone(), err_str));
                }
            }
        }

        // Mirage 出站的必填项非空
        for ob in &self.outbounds {
            if let OutboundConfig::Mirage { tag, server, server_port, password, underlying, transport, quic_window_mb, quic_pin, .. } = ob {
                if server.trim().is_empty() {
                    issues.push(Issue::new(
                        format!("mirage 出站 `{tag}` 的 server 为空"),
                        format!("mirage outbound `{tag}` server is empty"),
                    ));
                }
                // transport=quic fail-fast: 没编 quic 特性 → check 阶段就拦, 别等运行时每连接报错。
                #[cfg(not(feature = "quic"))]
                if *transport == Transport::Quic {
                    issues.push(Issue::new(
                        format!("mirage 出站 `{tag}` 配了 transport=quic, 但本二进制未以 `--features quic` 编译"),
                        format!("mirage outbound `{tag}` configured transport=quic, but this binary was compiled without `--features quic`"),
                    ));
                }
                if *transport == Transport::Quic {
                    match quic_pin {
                        None => issues.push(Issue::new(
                            format!("mirage 出站 `{tag}` 配了 transport=quic 但未配置 quic_pin (服务端证书 SPKI 指纹, 必填)"),
                            format!("mirage outbound `{tag}` configured transport=quic but missing quic_pin (server certificate SPKI pin, required)"),
                        )),
                        Some(pin) if !is_valid_quic_pin(pin) => issues.push(Issue::new(
                            format!(
                                "mirage 出站 `{tag}` 的 quic_pin `{pin}` 格式非法 (须为 43 字符 base64url SHA-256 SPKI 指纹)"
                            ),
                            format!(
                                "mirage outbound `{tag}` quic_pin `{pin}` format is invalid (must be 43-character base64url SHA-256 SPKI pin)"
                            ),
                        )),
                        _ => {}
                    }
                    if let Some(mb) = quic_window_mb {
                        if *mb == 0 || *mb > 256 {
                            issues.push(Issue::new(
                                format!("mirage 出站 `{tag}` 的 quic_window_mb={mb} 不合理 (荐 2~64; 重排序线路用 2, 干净长肥用 16-64)"),
                                format!("mirage outbound `{tag}` quic_window_mb={mb} is unreasonable (recommended 2~64; 2 for reordering paths, 16-64 for clean BDP)"),
                            ));
                        }
                    }
                }
                if *server_port == 0 {
                    issues.push(Issue::new(
                        format!("mirage 出站 `{tag}` 的 server_port 为 0"),
                        format!("mirage outbound `{tag}` server_port is 0"),
                    ));
                }
                if password.is_empty() {
                    issues.push(Issue::new(
                        format!("mirage 出站 `{tag}` 的 password 为空 (服务端会认证失败)"),
                        format!("mirage outbound `{tag}` password is empty (server authentication will fail)"),
                    ));
                }
                // 链式代理 underlying: 引用的出站必须存在且不能自引用 (环由启动构建的拓扑排序拦)。
                if let Some(u) = underlying {
                    if u == tag {
                        issues.push(Issue::new(
                            format!("mirage 出站 `{tag}` 的 underlying 自引用 (会形成环)"),
                            format!("mirage outbound `{tag}` underlying self-reference (creates a cycle)"),
                        ));
                    } else if !tags.contains(&u.as_str()) {
                        issues.push(Issue::new(
                            format!("mirage 出站 `{tag}` 的 underlying `{u}` 不存在于 outbounds"),
                            format!("mirage outbound `{tag}` underlying `{u}` does not exist in outbounds"),
                        ));
                    }
                }
            }
            // Shadowsocks 出站: method 合法性 + underlying 存在/非自引用 + udp 策略。
            if let OutboundConfig::Shadowsocks {
                tag,
                server,
                server_port,
                password,
                method,
                underlying,
                udp,
            } = ob
            {
                if server.trim().is_empty() {
                    issues.push(Issue::new(
                        format!("shadowsocks 出站 `{tag}` 的 server 为空"),
                        format!("shadowsocks outbound `{tag}` server is empty"),
                    ));
                }
                if *server_port == 0 {
                    issues.push(Issue::new(
                        format!("shadowsocks 出站 `{tag}` 的 server_port 为 0"),
                        format!("shadowsocks outbound `{tag}` server_port is 0"),
                    ));
                }
                if password.is_empty() {
                    issues.push(Issue::new(
                        format!("shadowsocks 出站 `{tag}` 的 password 为空"),
                        format!("shadowsocks outbound `{tag}` password is empty"),
                    ));
                }
                match crate::proxy::shadowsocks::Method::parse(method) {
                    Ok(m) => {
                        if m.is_2022() {
                            if let Err(e) = crate::proxy::shadowsocks::decode_ss2022_psk(password, m.key_len()) {
                                issues.push(Issue::new(
                                    format!("shadowsocks 出站 `{tag}` 的 password 非法: {e}"),
                                    format!("shadowsocks outbound `{tag}` password is invalid: {e}"),
                                ));
                            }
                        }
                    }
                    Err(e) => {
                        issues.push(Issue::new(
                            format!("shadowsocks 出站 `{tag}` 的 method 非法: {e}"),
                            format!("shadowsocks outbound `{tag}` method is invalid: {e}"),
                        ));
                    }
                }
                if let Some(policy) = udp {
                    if matches!(policy, UdpPolicy::Tunnel) {
                        issues.push(Issue::new(
                            format!("shadowsocks 出站 `{tag}` 的 udp 策略仅支持 block 或 direct (不支持 tunnel)"),
                            format!("shadowsocks outbound `{tag}` udp policy only supports block or direct (tunnel is not supported)"),
                        ));
                    }
                }
                if let Some(u) = underlying {
                    if u == tag {
                        issues.push(Issue::new(
                            format!("shadowsocks 出站 `{tag}` 的 underlying 自引用 (会形成环)"),
                            format!("shadowsocks outbound `{tag}` underlying self-reference (creates a cycle)"),
                        ));
                    } else if !tags.contains(&u.as_str()) {
                        issues.push(Issue::new(
                            format!("shadowsocks 出站 `{tag}` 的 underlying `{u}` 不存在于 outbounds"),
                            format!("shadowsocks outbound `{tag}` underlying `{u}` does not exist in outbounds"),
                        ));
                    }
                }
            }
        }

        // 出站引用环检测: 叶子 (Mirage / Shadowsocks) -> 其 underlying;
        // 出站组 (Urltest / Fallback / Selector / LoadBalance) -> 其全部实际成员 (显式 + filter)。
        // 忽略自引用 (自身自环已在上面单独提示)。
        {
            let mut adj: std::collections::HashMap<&str, Vec<&str>> = std::collections::HashMap::new();
            let mut filter_edges: std::collections::HashSet<(&str, &str)> = std::collections::HashSet::new();

            for ob in &self.outbounds {
                let tag = ob.tag();
                match ob {
                    OutboundConfig::Mirage { underlying: Some(u), .. }
                    | OutboundConfig::Shadowsocks { underlying: Some(u), .. } => {
                        if let Some(&canonical_u) = tags.iter().find(|&&t| t == u.as_str()) {
                            if canonical_u != tag {
                                let edges = adj.entry(tag).or_default();
                                if !edges.contains(&canonical_u) {
                                    edges.push(canonical_u);
                                }
                            }
                        }
                    }
                    OutboundConfig::Urltest { .. }
                    | OutboundConfig::Fallback { .. }
                    | OutboundConfig::Selector { .. }
                    | OutboundConfig::LoadBalance { .. } => {
                        if let Ok(members) = ob.group_members(&self.outbounds) {
                            let explicit = ob.explicit_outbounds();
                            for m in &members {
                                if let Some(&canonical_m) = tags.iter().find(|&&t| t == m.as_str()) {
                                    if canonical_m != tag {
                                        let edges = adj.entry(tag).or_default();
                                        if !edges.contains(&canonical_m) {
                                            edges.push(canonical_m);
                                        }
                                        if ob.filter().is_some() && !explicit.iter().any(|e| e == m) {
                                            filter_edges.insert((tag, canonical_m));
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }

            #[derive(Copy, Clone, PartialEq, Eq)]
            enum Color {
                White,
                Gray,
                Black,
            }

            let mut colors: std::collections::HashMap<&str, Color> = std::collections::HashMap::new();
            let mut path: Vec<&str> = Vec::new();
            let mut reported_cycles: std::collections::HashSet<Vec<String>> = std::collections::HashSet::new();

            fn dfs<'a>(
                u: &'a str,
                adj: &std::collections::HashMap<&'a str, Vec<&'a str>>,
                filter_edges: &std::collections::HashSet<(&'a str, &'a str)>,
                colors: &mut std::collections::HashMap<&'a str, Color>,
                path: &mut Vec<&'a str>,
                reported_cycles: &mut std::collections::HashSet<Vec<String>>,
                issues: &mut Vec<Issue>,
            ) {
                colors.insert(u, Color::Gray);
                path.push(u);

                if let Some(neighbors) = adj.get(u) {
                    for &v in neighbors {
                        match colors.get(v).copied().unwrap_or(Color::White) {
                            Color::Gray => {
                                if let Some(pos) = path.iter().position(|&node| node == v) {
                                    let cycle_nodes = &path[pos..];
                                    let min_idx = cycle_nodes
                                        .iter()
                                        .enumerate()
                                        .min_by_key(|(_, &name)| name)
                                        .map(|(i, _)| i)
                                        .unwrap_or(0);
                                    let mut norm: Vec<String> = cycle_nodes[min_idx..]
                                        .iter()
                                        .map(|&s| s.to_string())
                                        .collect();
                                    norm.extend(cycle_nodes[..min_idx].iter().map(|&s| s.to_string()));

                                    if reported_cycles.insert(norm) {
                                        let mut full_path: Vec<&str> = cycle_nodes.to_vec();
                                        full_path.push(v);
                                        let path_str_zh = full_path.join(" → ");
                                        let path_str_en = full_path.join(" -> ");

                                        let mut filter_notes_zh = Vec::new();
                                        let mut filter_notes_en = Vec::new();
                                        for w in full_path.windows(2) {
                                             let (src, dst) = (w[0], w[1]);
                                             if filter_edges.contains(&(src, dst)) {
                                                 filter_notes_zh.push(format!("{src} 的 filter 匹配到 {dst}"));
                                                 filter_notes_en.push(format!("{src} filter matched {dst}"));
                                             }
                                        }

                                        let zh = if filter_notes_zh.is_empty() {
                                            format!("出站存在循环引用: {path_str_zh}")
                                        } else {
                                            format!("出站存在循环引用: {path_str_zh} ({})", filter_notes_zh.join(", "))
                                        };
                                        let en = if filter_notes_en.is_empty() {
                                            format!("cyclic reference found in outbounds: {path_str_en}")
                                        } else {
                                            format!("cyclic reference found in outbounds: {path_str_en} ({})", filter_notes_en.join(", "))
                                        };
                                        issues.push(Issue::new(zh, en));
                                    }
                                }
                            }
                            Color::White => {
                                dfs(v, adj, filter_edges, colors, path, reported_cycles, issues);
                            }
                            Color::Black => {}
                        }
                    }
                }

                path.pop();
                colors.insert(u, Color::Black);
            }

            for ob in &self.outbounds {
                let tag = ob.tag();
                if colors.get(tag).copied().unwrap_or(Color::White) == Color::White {
                    dfs(tag, &adj, &filter_edges, &mut colors, &mut path, &mut reported_cycles, &mut issues);
                }
            }
        }

        // 入站 tag 查重 + 端口 0 + 监听冲突 + 服务端空密码
        let mut in_tags: Vec<&str> = Vec::new();
        let mut in_binds: Vec<(InboundProto, &str, u16)> = Vec::new();
        for ib in &self.inbounds {
            let (tag, listen, port) = match ib {
                InboundConfig::Socks { tag, listen, port, .. }
                | InboundConfig::Dns { tag, listen, port, .. }
                | InboundConfig::MirageServer { tag, listen, port, .. }
                | InboundConfig::Mixed { tag, listen, port, .. }
                | InboundConfig::Shadowsocks { tag, listen, port, .. }
                | InboundConfig::Transparent { tag, listen, port, .. } => {
                    (tag.as_str(), listen.as_str(), *port)
                }
            };
            if in_tags.contains(&tag) {
                issues.push(Issue::new(
                    format!("inbound tag `{tag}` 重复定义"),
                    format!("inbound tag `{tag}` duplicate definition"),
                ));
            }
            in_tags.push(tag);
            if port == 0 {
                issues.push(Issue::new(
                    format!("inbound `{tag}` 的 port 为 0"),
                    format!("inbound `{tag}` port is 0"),
                ));
            }
            // 监听地址:端口冲突 —— 两入站绑同一 (协议, listen:port), 启动时第二个 bind 会
            // "address already in use", 而配置层此前零提示。TCP 与 UDP 监听同端口不冲突
            // (内核允许分别 bind)。精确匹配 (0.0.0.0 与 127.0.0.1 的通配重叠不在此拦,
            // 那要按接口判, 非本 check 目标)。
            if port != 0 {
                for &proto in ib.bound_protocols() {
                    if in_binds.contains(&(proto, listen, port)) {
                        issues.push(Issue::new(
                            format!(
                                "inbound `{tag}` 的监听 `{proto} {listen}:{port}` 与前一个入站冲突 \
                                 (启动时会 bind 失败: address already in use)"
                            ),
                            format!(
                                "inbound `{tag}` listening on `{proto} {listen}:{port}` conflicts with an earlier inbound \
                                 (startup will fail to bind: address already in use)"
                            ),
                        ));
                    }
                    in_binds.push((proto, listen, port));
                }
            }
            if let InboundConfig::Shadowsocks { tag, method, password, .. } = ib {
                if password.is_empty() {
                    issues.push(Issue::new(
                        format!("shadowsocks 入站 `{tag}` 的 password 为空"),
                        format!("shadowsocks inbound `{tag}` password is empty"),
                    ));
                }
                match crate::proxy::shadowsocks::Method::parse(method) {
                    Ok(m) if m.is_2022() => issues.push(Issue::new(
                        format!(
                            "shadowsocks 入站 `{tag}` 的 method `{method}` 是 SIP022, 入站暂不支持 \
                             (仅 SIP004: aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305)"
                        ),
                        format!(
                            "shadowsocks inbound `{tag}` method `{method}` is SIP022, inbound does not support it yet \
                             (only SIP004: aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305)"
                        ),
                    )),
                    Ok(_) => {}
                    Err(e) => issues.push(Issue::new(
                        format!("shadowsocks 入站 `{tag}` 的 method 非法: {e}"),
                        format!("shadowsocks inbound `{tag}` method is invalid: {e}"),
                    )),
                }
            }
            if let InboundConfig::MirageServer { tag, password, users, upstream, transport, auth_ts_tolerance_secs, .. } = ib {
                if password.is_empty() {
                    issues.push(Issue::new(
                        format!("mirage_server 入站 `{tag}` 的 password 为空 (任何人都能连)"),
                        format!("mirage_server inbound `{tag}` password is empty (anyone can connect)"),
                    ));
                }
                for u in users {
                    if let Some(kbps) = u.rate_limit_kbps {
                        if kbps == 0 {
                            issues.push(Issue::new(
                                format!("mirage_server 入站 `{tag}` 的 user `{}` rate_limit_kbps 必须大于 0", u.name),
                                format!("mirage_server inbound `{tag}` user `{}` rate_limit_kbps must be greater than 0", u.name),
                            ));
                        }
                    }
                    if let Some(quota) = u.quota_gb {
                        if !quota.is_finite() || quota <= 0.0 {
                            issues.push(Issue::new(
                                format!("mirage_server 入站 `{tag}` 的 user `{}` quota_gb 必须为有效正数 (>0)", u.name),
                                format!("mirage_server inbound `{tag}` user `{}` quota_gb must be a positive number (>0)", u.name),
                            ));
                        }
                    }
                    if let Some(day) = u.quota_reset_day {
                        if !(1..=28).contains(&day) {
                            issues.push(Issue::new(
                                format!("mirage_server 入站 `{tag}` 的 user `{}` quota_reset_day 必须在 1..=28 范围内", u.name),
                                format!("mirage_server inbound `{tag}` user `{}` quota_reset_day must be within 1..=28", u.name),
                            ));
                        }
                    }
                }
                // 容忍窗口直接推导 replay 去重桶数, 极大值会放大内存。审计 P1-09 收紧到
                // 10..=300: 小于 10s 盖不住未同步时钟的首次 TIME_SYNC bootstrap (会锁死),
                // 大于 300s 纯内存放大 —— 更大偏差应靠 NTP 压住, 不靠拉宽窗口。
                if *auth_ts_tolerance_secs < 10 || *auth_ts_tolerance_secs > 300 {
                    issues.push(Issue::new(
                        format!("mirage_server 入站 `{tag}` 的 auth_ts_tolerance_secs={auth_ts_tolerance_secs} 超出安全范围 (须为 10..=300; 过小盖不住首次握手时钟 bootstrap, 过大放大 replay 去重桶内存)"),
                        format!("mirage_server inbound `{tag}` auth_ts_tolerance_secs={auth_ts_tolerance_secs} is out of safe range (must be 10..=300; too small breaks TIME_SYNC bootstrap on unsynced clocks, too large amplifies replay cache memory)"),
                    ));
                }
                #[cfg(not(feature = "quic"))]
                if *transport == Transport::Quic {
                    issues.push(Issue::new(
                        format!("mirage_server 入站 `{tag}` 配了 transport=quic, 但本二进制未以 `--features quic` 编译"),
                        format!("mirage_server inbound `{tag}` configured transport=quic, but this binary was compiled without `--features quic`"),
                    ));
                }
                // Model X 精简路 (quic) 只支持直连出口; 配了 SS/WG 上游会被拒 → check 阶段就提示。
                if *transport == Transport::Quic && upstream.is_some() {
                    issues.push(Issue::new(
                        format!("mirage_server 入站 `{tag}` transport=quic 暂不支持 upstream 中继 (SS/WG); 用 transport=tcp 或去掉 upstream"),
                        format!("mirage_server inbound `{tag}` transport=quic does not support upstream relay (SS/WG) yet; use transport=tcp or remove upstream"),
                    ));
                }
                // 上游出口配错会让服务端**拒绝启动**, 必须在 check 阶段就拦住 ——
                // 否则 `check && systemctl restart` 这个闸门对这条路径形同虚设。
                if let Some(UpstreamConfig::Wireguard {
                    private_key, peer_public_key, preshared_key, endpoint, address, mtu, dns, ..
                }) = upstream
                {
                    if let Some(d) = dns {
                        if d.parse::<std::net::IpAddr>().is_err() {
                            issues.push(Issue::new(
                                format!(
                                    "mirage_server 入站 `{tag}` 的 upstream.dns `{d}` 不是合法 IP (隧道内 DNS 地址)"
                                ),
                                format!(
                                    "mirage_server inbound `{tag}` upstream.dns `{d}` is not a valid IP (in-tunnel DNS address)"
                                ),
                            ));
                        }
                    }
                    for (val, what) in [
                        (private_key, "private_key"),
                        (peer_public_key, "peer_public_key"),
                    ] {
                        if let Err(e) = crate::proxy::wg::decode_wg_key(val, what) {
                            issues.push(Issue::new(
                                format!("mirage_server 入站 `{tag}` 的 upstream: {e}"),
                                format!("mirage_server inbound `{tag}` upstream: {e}"),
                            ));
                        }
                    }
                    if let Some(psk) = preshared_key {
                        if let Err(e) = crate::proxy::wg::decode_wg_key(psk, "preshared_key") {
                            issues.push(Issue::new(
                                format!("mirage_server 入站 `{tag}` 的 upstream: {e}"),
                                format!("mirage_server inbound `{tag}` upstream: {e}"),
                            ));
                        }
                    }
                    if address.parse::<std::net::IpAddr>().is_err() {
                        issues.push(Issue::new(
                            format!(
                                "mirage_server 入站 `{tag}` 的 upstream.address `{address}` 不是合法 IP (不带掩码)"
                            ),
                            format!(
                                "mirage_server inbound `{tag}` upstream.address `{address}` is not a valid IP (without subnet mask)"
                            ),
                        ));
                    }
                    if endpoint.rsplit(':').next().is_none_or(|p| p.parse::<u16>().is_err()) {
                        issues.push(Issue::new(
                            format!(
                                "mirage_server 入站 `{tag}` 的 upstream.endpoint `{endpoint}` 缺少端口"
                            ),
                            format!(
                                "mirage_server inbound `{tag}` upstream.endpoint `{endpoint}` is missing port"
                            ),
                        ));
                    }
                    if *mtu == 0 || *mtu > 65503 {
                        issues.push(Issue::new(
                            format!("mirage_server 入站 `{tag}` 的 upstream.mtu {mtu} 非法"),
                            format!("mirage_server inbound `{tag}` upstream.mtu {mtu} is invalid"),
                        ));
                    }
                }
                if let Some(UpstreamConfig::Shadowsocks { udp, .. }) = upstream {
                    if matches!(udp, UdpPolicy::Tunnel) {
                        issues.push(Issue::new(
                            format!(
                                "mirage_server 入站 `{tag}` 的 upstream.udp 不能是 `tunnel`: \
                                 SS 的 UDP 是另一套包格式, 尚未实现。用 `block`(默认) 或 `direct`。"
                            ),
                            format!(
                                "mirage_server inbound `{tag}` upstream.udp cannot be `tunnel`: \
                                 SS UDP packet format is not implemented yet. Use `block` (default) or `direct`."
                            ),
                        ));
                    }
                }
                if let Some(UpstreamConfig::Shadowsocks {
                    server, server_port, password: ss_pw, method, ..
                }) = upstream
                {
                    match crate::proxy::shadowsocks::Method::parse(method) {
                        Err(e) => issues.push(Issue::new(
                            format!("mirage_server 入站 `{tag}` 的 upstream: {e}"),
                            format!("mirage_server inbound `{tag}` upstream: {e}"),
                        )),
                        Ok(m) if m.is_2022() => {
                            // SIP022 的 password 是 base64 密钥且长度固定。写错不会让服务端
                            // 起不来, 而是**每条连接都静默失败** —— 服务看着健康却什么都代理
                            // 不了, 比起不来更难查。必须在这里拦住。
                            if let Err(e) =
                                crate::proxy::shadowsocks::decode_ss2022_psk(ss_pw, m.key_len())
                            {
                                issues.push(Issue::new(
                                    format!("mirage_server 入站 `{tag}` 的 upstream: {e}"),
                                    format!("mirage_server inbound `{tag}` upstream: {e}"),
                                ));
                            }
                        }
                        Ok(_) => {}
                    }
                    if server.trim().is_empty() {
                        issues.push(Issue::new(
                            format!("mirage_server 入站 `{tag}` 的 upstream.server 为空"),
                            format!("mirage_server inbound `{tag}` upstream.server is empty"),
                        ));
                    }
                    if *server_port == 0 {
                        issues.push(Issue::new(
                            format!("mirage_server 入站 `{tag}` 的 upstream.server_port 为 0"),
                            format!("mirage_server inbound `{tag}` upstream.server_port is 0"),
                        ));
                    }
                    if ss_pw.is_empty() {
                        issues.push(Issue::new(
                            format!("mirage_server 入站 `{tag}` 的 upstream.password 为空"),
                            format!("mirage_server inbound `{tag}` upstream.password is empty"),
                        ));
                    }
                }
            }
        }

        // 跨入站同名用户限额一致性: collect_users 跨入站同名用户以先出现者为准,
        // 后续入站对同名用户配置的不同限额会被静默忽略。在此检查并提示。
        let mut global_users: std::collections::HashMap<&str, (&str, &MirageUser)> = std::collections::HashMap::new();
        for ib in &self.inbounds {
            if let InboundConfig::MirageServer { tag, users, .. } = ib {
                for u in users {
                    if let Some((prev_tag, prev_u)) = global_users.get(u.name.as_str()) {
                        let diff_kbps = prev_u.rate_limit_kbps != u.rate_limit_kbps;
                        let diff_reset = prev_u.quota_reset_day != u.quota_reset_day;
                        let diff_quota = match (prev_u.quota_gb, u.quota_gb) {
                            (Some(a), Some(b)) => (a - b).abs() > f64::EPSILON,
                            (None, None) => false,
                            _ => true,
                        };
                        if diff_kbps || diff_reset || diff_quota {
                            issues.push(Issue::new(
                                format!(
                                    "mirage_server 入站 `{tag}` 的 user `{}` 限额配置与入站 `{prev_tag}` 不一致 (全局注册表以先出现者为准, 后续配置被忽略)",
                                    u.name
                                ),
                                format!(
                                    "mirage_server inbound `{tag}` user `{}` quota config is inconsistent with inbound `{prev_tag}` (global registry uses first occurrence, subsequent config ignored)",
                                    u.name
                                ),
                            ));
                        }
                    } else {
                        global_users.insert(u.name.as_str(), (tag.as_str(), u));
                    }
                }
            }
        }

        // DNS 上游地址校验: 直连/国内上游 (tag=direct/cn) 运行时要求解析成 IP —— 解不出会被
        // **静默跳过**回落公共 DNS。把这个运行期沉默失败前移到 check, 明确报错而非默默 fallback。
        // 支持 tcp://|udp:// 前缀 (剥后再验)。remote/proxy/default 上游允许域名, 不在此严格验 IP。
        if let Some(adv) = &self.advanced_dns {
            for r in &adv.resolvers {
                if r.tag == "direct" || r.tag == "cn" {
                    let (raw, _) = strip_dns_scheme(&r.address);
                    if parse_dns_upstream(raw).is_none() {
                        issues.push(Issue::new(
                            format!(
                                "advanced_dns.resolvers: 直连上游 `{}` 的 address `{}` 解析不出 IP (需 ip / ip:port, 可带 tcp://|udp:// 前缀) —— 运行时会被静默跳过并回落公共 DNS",
                                r.tag, r.address
                            ),
                            format!(
                                "advanced_dns.resolvers: direct upstream `{}` address `{}` cannot be resolved to IP (requires ip or ip:port, optional tcp:// or udp:// prefix) - will be silently skipped and fall back to public DNS at runtime",
                                r.tag, r.address
                            ),
                        ));
                    }
                }
            }
        }

        // tuning.client_hello_guard (ClientHello 计时/判定): 参数反转或过小会让它失效。
        if let Some(t) = self.tuning.as_ref() {
            if let Some(n) = t.max_connections {
                if n > 0 && n < 16 {
                    issues.push(Issue::new(
                        format!(
                            "tuning.max_connections={n} 过小 (<16): 正常浏览器就有 6~8 条并发, 会被大量误拒"
                        ),
                        format!(
                            "tuning.max_connections={n} is too small (<16): a normal browser opens 6~8 concurrent streams and will be falsely rejected"
                        ),
                    ));
                }
                if n > 1_000_000 {
                    issues.push(Issue::new(
                        format!("tuning.max_connections={n} 过大 (>1e6): 上限失去意义"),
                        format!("tuning.max_connections={n} is too large (>1e6): limit becomes meaningless"),
                    ));
                }
            }
            for (si, s) in t.geo_sources.iter().enumerate() {
                if !geo_source_name_ok(&s.name) {
                    issues.push(Issue::new(
                        format!(
                            "tuning.geo_sources.name `{}` 非法: 不得为空、含路径分隔符或 \"..\" (会写出 geodata_dir 之外)",
                            s.name
                        ),
                        format!(
                            "tuning.geo_sources.name `{}` is invalid: must not be empty or contain path separators or \"..\" (could escape geodata_dir)",
                            s.name
                        ),
                    ));
                }
                // 审计 P1-09: URL 必须 https (与 geo_updater 的 validate_download_url 同口径);
                // http 仅回环地址或显式 allow_insecure_http 放行 —— 明文 http 下载 geo 规则
                // 等于把"规则被篡改/投毒"的口子直接敞开。
                for url in &s.url {
                    let lower = url.to_ascii_lowercase();
                    let ok = lower.starts_with("https://")
                        || (s.allow_insecure_http && lower.starts_with("http://"))
                        || is_loopback_http_url(&lower);
                    if !ok {
                        issues.push(Issue::new(
                            format!(
                                "tuning.geo_sources[{si}] (`{}`) 的 URL `{url}` 非 https: 明文 http 可被篡改/投毒; 请用 https://, 仅本地测试才设 allow_insecure_http=true",
                                s.name
                            ),
                            format!(
                                "tuning.geo_sources[{si}] (`{}`) URL `{url}` is not https: insecure http can be tampered with; use https://, or set allow_insecure_http=true for local testing only",
                                s.name
                            ),
                        ));
                    }
                }
            }
            // 审计 P1-09: 填充整形方案校验 —— 格式错误运行时只回落默认 (仅 WARN),
            // 但"区间覆盖 target=2"是协议级冲突 (1 字节 UDP/MUX 哨兵帧会被整形
            // 撑大误判), 必须在 check 阶段拦下。(1,1) 空填充不在冲突范围, 仍允许。
            // 注: parse_padding_scheme (cipher 层, 审计 P2) 现在对覆盖 target=2 的区间
            // 直接整串拒绝, 故"覆盖 target=2"的精确提示需先经宽松预扫描单独识别,
            // 不能依赖解析器返回值。
            if let Some(scheme_str) = &t.tls_padding_scheme {
                let mut covers_target_two = false;
                for part in scheme_str.split(';').map(str::trim).filter(|p| !p.is_empty()) {
                    if let Some((lo_s, hi_s)) = part.split_once('-') {
                        let (Ok(lo), Ok(hi)) = (
                            lo_s.trim().parse::<usize>(),
                            hi_s.trim().parse::<usize>(),
                        ) else {
                            continue;
                        };
                        if lo <= 2 && hi >= 2 {
                            covers_target_two = true;
                            issues.push(Issue::new(
                                format!("tuning.tls_padding_scheme 区间 {lo}-{hi} 覆盖 target=2: 与 1 字节 UDP/MUX 哨兵帧冲突 (哨兵帧会被填充撑大误判); (1,1) 空填充允许"),
                                format!("tuning.tls_padding_scheme range {lo}-{hi} covers target=2: collides with the 1-byte UDP/MUX sentinel frame; (1,1) empty padding is allowed"),
                            ));
                        }
                    }
                }
                if !covers_target_two
                    && crate::crypto::cipher::parse_padding_scheme(scheme_str).is_none()
                {
                    issues.push(Issue::new(
                        format!("tuning.tls_padding_scheme `{scheme_str}` 格式非法 (格式 `lo-hi;lo-hi;...`, 1<=lo<=hi<=16384)"),
                        format!("tuning.tls_padding_scheme `{scheme_str}` is invalid (format `lo-hi;lo-hi;...`, 1<=lo<=hi<=16384)"),
                    ));
                }
            }
        }
        if let Some(q) = self.tuning.as_ref().and_then(|t| t.client_hello_guard.as_ref()) {
            if q.preconnect_mult == 0 {
                issues.push(Issue::new(
                    "tuning.client_hello_guard.preconnect_mult 不能为 0 (触发 = mult × RTT)".to_string(),
                    "tuning.client_hello_guard.preconnect_mult cannot be 0 (trigger = mult * RTT)".to_string(),
                ));
            }
            if q.preconnect_min_ms == 0 || q.preconnect_min_ms > q.preconnect_max_ms {
                issues.push(Issue::new(
                    format!(
                        "tuning.client_hello_guard 的 preconnect_min_ms={} / preconnect_max_ms={} 非法 (需 0 < min <= max)",
                        q.preconnect_min_ms, q.preconnect_max_ms
                    ),
                    format!(
                        "tuning.client_hello_guard preconnect_min_ms={} / preconnect_max_ms={} invalid (requires 0 < min <= max)",
                        q.preconnect_min_ms, q.preconnect_max_ms
                    ),
                ));
            }
            if q.preconnect_max_ms > 5_000 {
                issues.push(Issue::new(
                    format!(
                        "tuning.client_hello_guard.preconnect_max_ms={} 过大 (>5000): 探测偏差会随之放大",
                        q.preconnect_max_ms
                    ),
                    format!(
                        "tuning.client_hello_guard.preconnect_max_ms={} is too large (>5000): probe variance will be amplified",
                        q.preconnect_max_ms
                    ),
                ));
            }
            if q.judge_silence_ms < 200 {
                issues.push(Issue::new(
                    format!(
                        "tuning.client_hello_guard.judge_silence_ms={} 过小 (<200ms): 小于 TCP 最小 RTO, \
                         丢包重传的合法客户端会被判成探测 (静默窗口不必再为对齐让步, 建议 >=1000)",
                        q.judge_silence_ms
                    ),
                    format!(
                        "tuning.client_hello_guard.judge_silence_ms={} is too small (<200ms): smaller than TCP min RTO, \
                         legitimate clients retransmitting will be judged as probes (recommend >=1000)",
                        q.judge_silence_ms
                    ),
                ));
            }
            if q.hard_deadline_ms < q.judge_silence_ms {
                issues.push(Issue::new(
                    format!(
                        "tuning.client_hello_guard 的 hard_deadline_ms={} < judge_silence_ms={} (总时限不能短于静默期限)",
                        q.hard_deadline_ms, q.judge_silence_ms
                    ),
                    format!(
                        "tuning.client_hello_guard hard_deadline_ms={} < judge_silence_ms={} (total deadline cannot be shorter than silence window)",
                        q.hard_deadline_ms, q.judge_silence_ms
                    ),
                ));
            }
            if q.hard_deadline_ms > 60_000 {
                issues.push(Issue::new(
                    format!(
                        "tuning.client_hello_guard.hard_deadline_ms={} 过大 (>60000): 未认证连接可被拖很久",
                        q.hard_deadline_ms
                    ),
                    format!(
                        "tuning.client_hello_guard.hard_deadline_ms={} is too large (>60000): unauthenticated connections can hang for too long",
                        q.hard_deadline_ms
                    ),
                ));
            }
            // auth-succ 时序注入: 倍率 0 或过大都无意义; 偏置过大则每条合法握手都被拖慢。
            if q.auth_succ_mult_x10 == 0 || q.auth_succ_mult_x10 > 100 {
                issues.push(Issue::new(
                    format!(
                        "tuning.client_hello_guard.auth_succ_mult_x10={} 非法 (需 1..=100, 即 0.1×~10× cam_RTT)",
                        q.auth_succ_mult_x10
                    ),
                    format!(
                        "tuning.client_hello_guard.auth_succ_mult_x10={} invalid (requires 1..=100, i.e. 0.1x~10x cam_RTT)",
                        q.auth_succ_mult_x10
                    ),
                ));
            }
            if q.auth_succ_offset_ms > 2_000 {
                issues.push(Issue::new(
                    format!(
                        "tuning.client_hello_guard.auth_succ_offset_ms={} 过大 (>2000): 每条合法握手都会被拖慢",
                        q.auth_succ_offset_ms
                    ),
                    format!(
                        "tuning.client_hello_guard.auth_succ_offset_ms={} is too large (>2000): every legitimate handshake will be delayed",
                        q.auth_succ_offset_ms
                    ),
                ));
            }
        }

        issues
    }
}

/// QUIC 流控窗口默认值 (MB, 未配 `quic_window_mb` 时)。丢包时需 ≈2.5×BDP 才不被队头阻塞卡住
/// (100Mbps/180ms ≈ 6-8MB); 下载方向起作用的是客户端的接收窗口, 故两端统一 8MB。依赖 third_party/quinn-proto
/// 的 MAX_CHUNKS 补丁 (上游 1024 时大窗口丢包即断连)。见 docs/quic-transport-design.md §5.9。
pub const DEFAULT_QUIC_WINDOW_MB: u64 = 8;

/// 校验 quic_pin 是否为合法的 43 位 base64url (无填充) SHA-256 SPKI 指纹
pub fn is_valid_quic_pin(pin: &str) -> bool {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    if pin.len() != 43 {
        return false;
    }
    match URL_SAFE_NO_PAD.decode(pin.as_bytes()) {
        Ok(bytes) => bytes.len() == 32,
        Err(_) => false,
    }
}

#[cfg(test)]
mod static_hosts_tests {
    use super::*;
    use std::collections::HashMap;

    fn hosts(pairs: &[(&str, &[&str])]) -> HashMap<String, StaticValue> {
        pairs.iter().map(|(d, ips)| {
            (d.to_string(), StaticValue::Many(ips.iter().map(|s| s.to_string()).collect()))
        }).collect()
    }

    #[test]
    fn strip_dns_scheme_and_parse() {
        // 模板写 tcp://8.8.8.8:53 / udp://223.5.5.5:53: 剥前缀后能正确解出协议 + SocketAddr。
        let (a, p) = strip_dns_scheme("tcp://8.8.8.8:53");
        assert_eq!(a, "8.8.8.8:53");
        assert_eq!(p, Some(DnsProtocol::Tcp));
        assert_eq!(parse_dns_upstream(a).map(|s| s.to_string()).as_deref(), Some("8.8.8.8:53"));

        let (a, p) = strip_dns_scheme("udp://223.5.5.5:53");
        assert_eq!((a, p), ("223.5.5.5:53", Some(DnsProtocol::Udp)));

        // 无前缀: 原样 + None (协议由 protocol 字段决定)
        assert_eq!(strip_dns_scheme("1.1.1.1").0, "1.1.1.1");
        assert_eq!(strip_dns_scheme("1.1.1.1").1, None);
    }

    #[test]
    fn normalizes_trailing_dot_and_case() {
        // 尾点 + 大写都应归一化, 使查询域名 (无尾点/小写) 能命中
        let out = normalize_static_hosts(&hosts(&[("Test.Local.", &["10.0.0.1"])]));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "test.local", "剥尾点 + 小写");
    }

    #[test]
    fn dedup_case_collision_is_deterministic() {
        // Test.Local 与 test.local 归一化撞车: 按原始 key 排序, 首个 (大写 T < 小写 t,
        // ASCII 'T'=84 < 't'=116) 胜出。多次运行结果必须一致 (不受 HashMap 随机序影响)。
        for _ in 0..20 {
            let out = normalize_static_hosts(&hosts(&[
                ("test.local", &["10.0.0.2"]),
                ("Test.Local", &["10.0.0.1"]),
            ]));
            assert_eq!(out.len(), 1, "撞车去重成一条");
            assert_eq!(out[0].1, vec!["10.0.0.1".parse::<std::net::IpAddr>().unwrap()],
                "首个原始 key (Test.Local) 胜出, 确定");
        }
    }

    #[test]
    fn longest_key_first() {
        let out = normalize_static_hosts(&hosts(&[
            ("test.local", &["10.0.0.1"]),
            ("api.test.local", &["10.0.0.2"]),
        ]));
        assert_eq!(out[0].0, "api.test.local", "最长域名排最前");
        assert_eq!(out[1].0, "test.local");
    }

    #[test]
    fn skips_invalid_ip_and_empty_entries() {
        // 非法 IP 跳过; 全非法 → 条目丢弃; 纯尾点域名归一化为空 → 丢弃
        let out = normalize_static_hosts(&hosts(&[
            ("a.local", &["nonsense", "10.0.0.5"]), // 保留合法的
            ("b.local", &["bad"]),                   // 全非法 → 丢
            (".", &["10.0.0.9"]),                    // 归一化空 → 丢
        ]));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].0, "a.local");
        assert_eq!(out[0].1, vec!["10.0.0.5".parse::<std::net::IpAddr>().unwrap()]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_json_config() {
        let json = r#"{
            "log_level": "debug",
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
                    "type": "mirage",
                    "tag": "proxy",
                    "server": "1.2.3.4",
                    "server_port": 443,
                    "password": "pass",
                    "camouflage_host": "apple.com"
                },
                {
                    "type": "direct",
                    "tag": "direct"
                }
            ],
            "routing": {
                "default_outbound": "proxy",
                "rules": [
                    {
                        "outbound": "direct",
                        "geosite": ["cn"]
                    }
                ]
            }
        }"#;

        let config: Config = serde_json::from_str(json).unwrap();
        assert_eq!(config.log_level, "debug");
        assert_eq!(config.inbounds.len(), 1);
        
        match &config.inbounds[0] {
            InboundConfig::Socks { port, .. } => assert_eq!(*port, 1080),
            _ => panic!("wrong inbound type"),
        }

        assert_eq!(config.outbounds.len(), 2);
        match &config.outbounds[0] {
            OutboundConfig::Mirage { tag, pool_size, .. } => {
                assert_eq!(tag, "proxy");
                assert_eq!(*pool_size, 16); // default pool size applied!
            }
            _ => panic!("wrong outbound type"),
        }

        assert_eq!(config.routing.default_outbound, "proxy");
        assert_eq!(config.routing.rules[0].geosite[0], "cn");
        assert!(config.routing.rules[0].domain_suffix.is_empty()); // default empty vec applied!
    }
}

#[cfg(test)]
mod validation_tests {
    use super::{Config, InboundConfig, OutboundConfig, RuleConfig, Issue};

    /// 一份最小可用配置; 各用例在其上做局部破坏。
    fn base() -> serde_json::Value {
        serde_json::json!({
            "log_level": "info",
            "inbounds": [
                { "type": "mixed", "tag": "in", "listen": "127.0.0.1", "port": 1080 }
            ],
            "outbounds": [
                { "type": "direct", "tag": "direct" },
                { "type": "block",  "tag": "block"  }
            ],
            "routing": { "default_outbound": "direct", "rules": [] }
        })
    }

    fn issues_of(v: &serde_json::Value) -> Vec<Issue> {
        let (_, issues) = Config::parse_with_diagnostics(&v.to_string()).expect("应能解析");
        issues
    }

    fn has(issues: &[Issue], needle: &str) -> bool {
        issues.iter().any(|i| i.contains(needle))
    }

    #[test]
    fn rule_port_accepts_scalar_and_array() {
        // 用户反馈: 单端口不该强制写数组 (sing-box/Clash 都允许标量)。
        // 关键是"单值被解成 [值]"而非丢失 —— check 通过只说明能解析, 这里验语义。
        let rule: RuleConfig = serde_json::from_str(
            r#"{"outbound":"direct","port":443}"#).unwrap();
        assert_eq!(rule.port, vec![443], "单端口标量应解成 [443]");

        let rule: RuleConfig = serde_json::from_str(
            r#"{"outbound":"direct","port":[80,443]}"#).unwrap();
        assert_eq!(rule.port, vec![80, 443], "数组应原样");

        // 缺省仍是空
        let rule: RuleConfig = serde_json::from_str(r#"{"outbound":"direct"}"#).unwrap();
        assert!(rule.port.is_empty());
    }

    #[test]
    fn rule_all_list_fields_accept_scalar() {
        // 全部 10 个列表字段都应支持标量, 不只是 port。
        let rule: RuleConfig = serde_json::from_str(r#"{
            "outbound":"direct",
            "domain_suffix":"cn", "domain_keyword":"ads", "domain_regex":"^x$",
            "geosite":"geosite.dat:cn", "ip_cidr":"10.0.0.0/8", "geoip":"geoip.dat:cn",
            "source_ip_cidr":"192.168.1.0/24", "source_mac":"aa:bb:cc:dd:ee:ff",
            "protocol":"tcp", "port":443
        }"#).unwrap();
        assert_eq!(rule.domain_suffix, vec!["cn"]);
        assert_eq!(rule.domain_keyword, vec!["ads"]);
        assert_eq!(rule.domain_regex, vec!["^x$"]);
        assert_eq!(rule.geosite, vec!["geosite.dat:cn"]);
        assert_eq!(rule.ip_cidr, vec!["10.0.0.0/8"]);
        assert_eq!(rule.geoip, vec!["geoip.dat:cn"]);
        assert_eq!(rule.source_ip_cidr, vec!["192.168.1.0/24"]);
        assert_eq!(rule.source_mac, vec!["aa:bb:cc:dd:ee:ff"]);
        assert_eq!(rule.protocol, vec!["tcp"]);
        assert_eq!(rule.port, vec![443]);
    }

    #[test]
    fn clean_config_has_no_issues() {
        assert!(issues_of(&base()).is_empty(), "干净配置不该报问题");
    }

    #[test]
    fn unknown_field_is_reported() {
        let mut v = base();
        // 拼错: log_levle
        v["log_levle"] = serde_json::json!("debug");
        let is = issues_of(&v);
        assert!(has(&is, "log_levle"), "应指出未知字段, 实际: {is:?}");
        assert!(has(&is, "未知字段"));
    }

    #[test]
    fn unknown_nested_field_reports_path() {
        let mut v = base();
        v["routing"]["defalut_outbound"] = serde_json::json!("direct"); // 拼错
        let is = issues_of(&v);
        assert!(has(&is, "routing.defalut_outbound"), "应带嵌套路径, 实际: {is:?}");
    }

    // ── 审计 P1-09: 标签枚举 variant 内未知字段检测 ──────────────────────────

    /// `#[serde(tag="type")]` 枚举的 variant 对象内拼错的键会被 serde 静默吞掉
    /// (serde_ignored 也不下钻内部标签枚举), 用户永远不知道自己配了个寂寞。
    /// check_variant_unknown_fields 拿原始 JSON 逐键对照允许字段表报告拼错的键。
    #[test]
    fn variant_unknown_field_inside_tagged_enum_is_reported() {
        // inbound variant: pfss (应为 pfs)
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "socks", "tag": "in", "listen": "127.0.0.1", "port": 1080, "pfss": true }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "pfss") && has(&is, "含未知字段"), "inbound variant 内拼错字段应被报: {is:?}");

        // outbound variant: quic_pinn (应为 quic_pin)
        v["inbounds"] = serde_json::json!([
            { "type": "socks", "tag": "in", "listen": "127.0.0.1", "port": 1080 }
        ]);
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "direct" },
            { "type": "mirage", "tag": "proxy", "server": "203.0.113.10", "server_port": 443,
              "password": "pw", "camouflage_host": "www.example.com", "quic_pinn": "x" }
        ]);
        v["routing"]["default_outbound"] = serde_json::json!("direct");
        let is = issues_of(&v);
        assert!(has(&is, "quic_pinn"), "outbound variant 内拼错字段应被报: {is:?}");

        // upstream variant: udp_polocy (应为 udp)
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "direct" }
        ]);
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "pw",
              "upstream": { "type": "shadowsocks", "server": "203.0.113.11", "server_port": 8388,
                            "method": "aes-256-gcm", "password": "up", "udp_polocy": "block" } }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "udp_polocy") && has(&is, "upstream"), "upstream 内拼错字段应被报: {is:?}");
    }

    /// 允许字段表必须与 serde 结构体字段同步: 覆盖全部变体的合法全字段配置
    /// 不得产生任何 "未知字段" 误报 (防 false positive 撞合法存量配置)。
    #[test]
    fn variant_check_no_false_positive_on_valid_full_config() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "port": 1080,
              "auth": { "username": "u1", "password": "p1" } },
            { "type": "shadowsocks", "tag": "ss-in", "listen": "127.0.0.1", "port": 1081,
              "method": "aes-256-gcm", "password": "pw" },
            { "type": "dns", "tag": "dns-in", "listen": "127.0.0.1", "port": 5353 },
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "pw", "camouflage_host": "www.example.com",
              "users": [{ "name": "alice", "password": "apw", "rate_limit_kbps": 1000,
                          "quota_gb": 100.0, "quota_reset_day": 1 }],
              "brutal_rate_mbps": 100, "auth_ts_tolerance_secs": 60, "pfs": true,
              "upstream": { "type": "shadowsocks", "server": "203.0.113.11", "server_port": 8388,
                            "method": "aes-256-gcm", "password": "up", "udp": "block" },
              "transport": "tcp", "quic_window_mb": 8, "quic_erasure_cc": true,
              "quic_obfs": "obfs-key", "quic_key_path": "/etc/mirage/quic_key.pem",
              "allow_local_targets": false },
            { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "port": 1082,
              "auth": { "username": "u2", "password": "p2" } },
            { "type": "transparent", "tag": "tr-in", "listen": "0.0.0.0", "port": 12345,
              "interface": "eth0", "proxy_local": false, "dns_hijack": false }
        ]);
        v["outbounds"] = serde_json::json!([
            { "type": "mirage", "tag": "proxy", "server": "203.0.113.10", "server_port": 443,
              "password": "pw", "camouflage_host": "www.example.com", "pool_size": 8,
              "brutal_rate_mbps": 50, "brutal_base_rtt_ms": 80, "pfs": true,
              "transport": "tcp", "quic_window_mb": 8, "quic_erasure_cc": true,
              "quic_sni": "www.example.com", "quic_low_src_port": true,
              "quic_pre_packet": true, "quic_obfs": "obfs-key", "quic_pin": "pin" },
            { "type": "shadowsocks", "tag": "ss-out", "server": "203.0.113.12", "server_port": 8388,
              "method": "aes-256-gcm", "password": "pw", "udp": "block" },
            { "type": "wireguard", "tag": "wg-out",
              "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
              "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
              "endpoint": "203.0.113.13:51820", "address": "10.0.0.2", "mtu": 1420,
              "persistent_keepalive": 25, "dns": "10.0.0.1", "udp": "tunnel" },
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" },
            { "type": "urltest", "tag": "auto", "outbounds": ["proxy", "ss-out"],
              "url": "http://www.msftconnecttest.com/connecttest.txt", "interval": 300,
              "tolerance": 50, "test_type": "handshake" },
            { "type": "selector", "tag": "sel", "outbounds": ["proxy", "direct"] },
            { "type": "fallback", "tag": "fb", "outbounds": ["proxy"], "interval": 300 },
            { "type": "load_balance", "tag": "lb", "outbounds": ["proxy", "ss-out"],
              "strategy": "round-robin", "interval": 300 }
        ]);
        v["routing"]["default_outbound"] = serde_json::json!("direct");
        let is = issues_of(&v);
        assert!(
            !is.iter().any(|i| i.contains("未知字段")),
            "合法全字段配置不得报未知字段 (允许表与 serde 字段失配?): {is:?}"
        );
    }

    /// 审计 P1-09 收紧: auth_ts_tolerance_secs 须在 10..=300 —— 小于 10s 盖不住
    /// 未同步时钟的首次 TIME_SYNC bootstrap (会锁死), 大于 300s 纯 replay 去重桶内存放大。
    #[test]
    fn auth_ts_tolerance_secs_range_is_10_to_300() {
        let srv = |tol: u64| {
            let mut v = base();
            v["inbounds"] = serde_json::json!([
                { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0",
                  "port": 443, "password": "pw", "auth_ts_tolerance_secs": tol }
            ]);
            v
        };
        for bad in [5u64, 9, 301, 3600, 99999] {
            assert!(
                has(&issues_of(&srv(bad)), "auth_ts_tolerance_secs"),
                "{bad} 超出 10..=300 应被拒"
            );
        }
        for ok in [10u64, 60, 300] {
            assert!(
                !has(&issues_of(&srv(ok)), "auth_ts_tolerance_secs"),
                "{ok} 在 10..=300 内不该被拒"
            );
        }
    }

    /// 审计 P1-09: tls_padding_scheme 区间覆盖 target=2 与 1 字节 UDP/MUX 哨兵帧冲突,
    /// 必须 check 阶段拦下; (1,1) 空填充与正常区间放行; 格式错误单独报。
    #[test]
    fn tls_padding_scheme_target_two_rejected_valid_ranges_ok() {
        let scheme = |s: &str| {
            let mut v = base();
            v["tuning"] = serde_json::json!({ "tls_padding_scheme": s });
            issues_of(&v)
        };
        for bad in ["2-4", "1-3", "2-2", "64-256;1-2"] {
            assert!(has(&scheme(bad), "覆盖 target=2"), "`{bad}` 覆盖 target=2 应被拒");
        }
        for ok in ["1-1", "64-256", "1-1;64-256"] {
            assert!(!has(&scheme(ok), "覆盖 target=2"), "`{ok}` 不该被拒");
        }
        assert!(has(&scheme("not-a-scheme"), "格式非法"), "格式非法应报");
    }

    /// 审计 P1-09: geo_sources 的 URL 必须 https —— 明文 http 下载 geo 规则等于把
    /// "规则被篡改/投毒"的口子直接敞开; 仅 allow_insecure_http=true 或回环地址放行。
    #[test]
    fn geo_source_non_https_rejected_unless_allowed_or_loopback() {
        let geo = |url: serde_json::Value, allow_insecure_http: bool| {
            let mut v = base();
            v["tuning"] = serde_json::json!({
                "geo_sources": [{
                    "name": "geoip", "kind": "geoip", "url": url,
                    "allow_insecure_http": allow_insecure_http
                }]
            });
            issues_of(&v)
        };
        // 公网地址 (RFC 5737 文档段) 明文 http: 默认拒
        let is = geo(serde_json::json!("http://203.0.113.10/geoip.dat"), false);
        assert!(has(&is, "非 https"), "http 源默认应被拒: {is:?}");
        // allow_insecure_http=true: 放行
        assert!(
            !has(&geo(serde_json::json!("http://203.0.113.10/geoip.dat"), true), "非 https"),
            "allow_insecure_http=true 应放行"
        );
        // 回环 http: 始终放行 (本地测试)
        assert!(
            !has(&geo(serde_json::json!("http://127.0.0.1/geoip.dat"), false), "非 https"),
            "回环 http 应放行"
        );
        assert!(
            !has(&geo(serde_json::json!("http://localhost/geoip.dat"), false), "非 https"),
            "localhost http 应放行"
        );
        // https: 放行
        assert!(
            !has(&geo(serde_json::json!("https://203.0.113.10/geoip.dat"), false), "非 https"),
            "https 应放行"
        );
    }

    /// 审计 P1-09: 长度够但低熵 (重复字符/弱口令模式) 的口令同样可被字典猜解。
    /// weak_password_warnings 须报 "熵过低", 且与字符数检查不重复 (每口令至多 1 条)。
    #[test]
    fn low_entropy_password_warning_fires_on_weak_patterns() {
        // 单元级判定
        assert!(super::is_low_entropy_password("aaaaaaaa"), "全同字符重复");
        assert!(super::is_low_entropy_password("password123"), "含弱口令片段");
        assert!(super::is_low_entropy_password("QWERTYUIOP"), "片段匹配应不区分大小写");
        assert!(super::is_low_entropy_password("abcdabcd"), "8 字符仅 4 种字符");
        assert!(!super::is_low_entropy_password(""), "空口令由字符数检查负责, 不在此重复报");
        assert!(!super::is_low_entropy_password("aaa"), "3 个同字符不触发 (>=4 才算)");
        assert!(!super::is_low_entropy_password("0123456789abcdef"), "16 字符 16 种字符不算低熵");
        assert!(!super::is_low_entropy_password("correct-horse-battery-staple"), "正常长口令不算低熵");

        // 集成级: 长但低熵的主口令 → 恰好 1 条 "熵过低" 告警
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "passwordpasswordpassword" }
        ]);
        let cfg: Config = serde_json::from_value(v).unwrap();
        let w = cfg.weak_password_warnings();
        assert_eq!(w.len(), 1, "24 字符但含 password 片段的口令应恰报 1 条: {w:?}");
        assert!(w[0].contains("熵过低"), "应报低熵而非字符数: {:?}", w[0]);

        // 16 字符仅 4 种字符: 字符数过关但低熵 → 同样报
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "abcdabcdabcdabcd" }
        ]);
        let cfg: Config = serde_json::from_value(v).unwrap();
        let w = cfg.weak_password_warnings();
        assert_eq!(w.len(), 1, "16 字符 4 种字符的口令应报 1 条低熵: {w:?}");
        assert!(w[0].contains("熵过低"));
    }

    #[test]
    fn rule_referencing_missing_outbound() {
        let mut v = base();
        v["routing"]["rules"] = serde_json::json!([
            { "outbound": "proxy", "domain_suffix": ["example.com"] }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "rules[0]") && has(&is, "proxy"), "实际: {is:?}");
    }

    #[test]
    fn missing_default_outbound() {
        let mut v = base();
        v["routing"]["default_outbound"] = serde_json::json!("nope");
        assert!(has(&issues_of(&v), "default_outbound"));
    }

    #[test]
    fn principle1_default_outbound_inferred_from_first_outbound() {
        // 未显式写 routing.default_outbound 时，自动取 outbounds 数组第一项的 tag
        let mut v = base();
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "my-first-outbound" },
            { "type": "block", "tag": "block" }
        ]);
        v["routing"].as_object_mut().unwrap().remove("default_outbound");

        let (cfg, issues) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        assert_eq!(cfg.routing.default_outbound, "my-first-outbound");
        assert!(issues.is_empty(), "推导出的默认出站存在，不应有语义告警: {issues:?}");

        // routing 整段缺失时，同样取第一项
        v.as_object_mut().unwrap().remove("routing");
        let (cfg2, issues2) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        assert_eq!(cfg2.routing.default_outbound, "my-first-outbound");
        assert!(issues2.is_empty(), "routing 缺失时推导出首项，不应有告警: {issues2:?}");
    }

    #[test]
    fn principle1_default_outbound_explicit_precedence() {
        // 显式指定 default_outbound 时以显式为准
        let mut v = base();
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "first" },
            { "type": "block", "tag": "second" }
        ]);
        v["routing"]["default_outbound"] = serde_json::json!("second");

        let (cfg, issues) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        assert_eq!(cfg.routing.default_outbound, "second");
        assert!(issues.is_empty());
    }

    #[test]
    fn principle1_default_outbound_fallback_to_direct_when_outbounds_empty() {
        // outbounds 缺省时默认 [direct]，推导结果为 direct
        let v = serde_json::json!({
            "inbounds": [{ "type": "mixed", "tag": "in", "listen": "127.0.0.1", "port": 1080 }]
        });
        let (cfg, issues) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        assert_eq!(cfg.routing.default_outbound, "direct");
        assert!(issues.is_empty());

        // outbounds 为显式空数组 [] 时，默认出站仍为 direct，且校验报错
        let v_empty = serde_json::json!({
            "inbounds": [{ "type": "mixed", "tag": "in", "listen": "127.0.0.1", "port": 1080 }],
            "outbounds": []
        });
        let (cfg_empty, issues_empty) = Config::parse_with_diagnostics(&v_empty.to_string()).unwrap();
        assert_eq!(cfg_empty.routing.default_outbound, "direct");
        assert!(has(&issues_empty, "routing.default_outbound = `direct` 不存在于 outbounds"));
    }

    #[test]
    fn principle1_resolve_default_outbound_from_value() {
        use super::resolve_default_outbound_from_value;

        // 1. 显式 routing.default_outbound
        let v1 = serde_json::json!({
            "outbounds": [{ "tag": "first" }],
            "routing": { "default_outbound": "custom" }
        });
        assert_eq!(resolve_default_outbound_from_value(&v1), "custom");

        // 2. 未写 default_outbound，取 outbounds[0]
        let v2 = serde_json::json!({
            "outbounds": [{ "tag": "first" }, { "tag": "second" }],
            "routing": { "rules": [] }
        });
        assert_eq!(resolve_default_outbound_from_value(&v2), "first");

        // 3. routing 整段缺失，取 outbounds[0]
        let v3 = serde_json::json!({
            "outbounds": [{ "tag": "first" }]
        });
        assert_eq!(resolve_default_outbound_from_value(&v3), "first");

        // 4. 全部缺失，回落 direct
        let v4 = serde_json::json!({});
        assert_eq!(resolve_default_outbound_from_value(&v4), "direct");

        // 5. 显式空串原样保留 (不静默换成第一条)
        let v5 = serde_json::json!({
            "outbounds": [{ "tag": "first" }],
            "routing": { "default_outbound": "" }
        });
        assert_eq!(resolve_default_outbound_from_value(&v5), "");
    }

    #[test]
    fn principle1_explicit_empty_default_outbound_still_reported() {
        // 显式写成空串是写错, 照旧由 check 报"不存在", 不被第一条出站掩盖
        let mut v = base();
        v["routing"]["default_outbound"] = serde_json::json!("");
        let (cfg, issues) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        assert_eq!(cfg.routing.default_outbound, "");
        assert!(has(&issues, "default_outbound"), "空串应报: {issues:?}");
    }

    #[test]
    fn invalid_rule_mode_rejected_at_parse() {
        // mode 现为 RuleMode 枚举: 拼错 (如 "adn") 在解析期直接失败 (unknown variant),
        // 而非旧的软报告后静默当 or —— 防 and 规则被悄悄放宽成 or 致误路由。
        let mut v = base();
        v["routing"]["rules"] = serde_json::json!([
            { "outbound": "direct", "mode": "adn", "domain_suffix": ["example.com"] } // 拼错 and
        ]);
        assert!(
            Config::parse_with_diagnostics(&v.to_string()).is_err(),
            "非法 mode 应在解析期被枚举拒绝"
        );
        // 合法 mode 正常解析
        v["routing"]["rules"][0]["mode"] = serde_json::json!("and");
        assert!(
            Config::parse_with_diagnostics(&v.to_string()).is_ok(),
            "合法 and 应能解析"
        );
    }

    #[test]
    fn ss_inbound_sip022_rejected_sip004_ok() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            {"type":"shadowsocks","tag":"ss","listen":"0.0.0.0","port":8388,
             "method":"2022-blake3-chacha20-poly1305","password":"x"}
        ]);
        assert!(has(&issues_of(&v), "SIP022"), "SS 入站配 SIP022 应报, 实际: {:?}", issues_of(&v));
        // SIP004 合法方式不报
        v["inbounds"][0]["method"] = serde_json::json!("aes-256-gcm");
        v["inbounds"][0]["password"] = serde_json::json!("pw");
        assert!(!has(&issues_of(&v), "SIP022"), "SIP004 不该报 SIP022");
    }

    #[test]
    fn bad_direct_dns_upstream_reported_at_check() {
        // 直连上游地址解不出 IP → check 明确报错 (而非运行期静默跳过回落公共 DNS)。
        let mut v = base();
        v["advanced_dns"] = serde_json::json!({
            "resolvers": [{ "tag": "direct", "address": "not-an-ip" }]
        });
        assert!(has(&issues_of(&v), "静默跳过"), "坏直连 DNS 上游应报, 实际: {:?}", issues_of(&v));
        // 合法 IP + tcp:// 前缀不报
        v["advanced_dns"]["resolvers"][0]["address"] = serde_json::json!("tcp://8.8.8.8:53");
        assert!(!has(&issues_of(&v), "静默跳过"), "合法上游不该报");
    }

    #[test]
    fn dns_hijack_synthetic_inbound_tag_gated_on_enable() {
        // 规则引用合成 tag `dns-hijack`。仅当有 transparent 入站开启 dns_hijack 时
        // 才算已知; 否则应报"永远不会命中"(防拼写误配)。
        let rule = serde_json::json!([
            { "outbound": "direct", "inbound": ["dns-hijack"], "domain_suffix": ["cn"] }
        ]);
        let transparent = |hijack: bool| serde_json::json!({
            "type": "transparent", "tag": "tp", "listen": "0.0.0.0", "port": 12345,
            "interface": "eth0", "proxy_local": false, "dns_hijack": hijack
        });

        // 关闭 (默认): dns-hijack 未登记 → 报未知入站
        let mut off = base();
        off["inbounds"] = serde_json::json!([transparent(false)]);
        off["routing"]["rules"] = rule.clone();
        assert!(has(&issues_of(&off), "dns-hijack"), "关闭时应报未知入站, 实际: {:?}", issues_of(&off));

        // 开启: dns-hijack 登记为已知 → 该规则不再报未知入站
        let mut on = base();
        on["inbounds"] = serde_json::json!([transparent(true)]);
        on["routing"]["rules"] = rule;
        assert!(!has(&issues_of(&on), "dns-hijack"), "开启时不该报未知入站, 实际: {:?}", issues_of(&on));
    }

    #[test]
    fn duplicate_outbound_tag() {
        let mut v = base();
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "dup" },
            { "type": "block",  "tag": "dup" }
        ]);
        v["routing"]["default_outbound"] = serde_json::json!("dup");
        assert!(has(&issues_of(&v), "重复定义"));
    }

    #[test]
    fn duplicate_listen_bind_caught() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mixed",  "tag": "a", "listen": "0.0.0.0", "port": 1080 },
            { "type": "socks",  "tag": "b", "listen": "0.0.0.0", "port": 1080 }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "0.0.0.0:1080"), "同 listen:port 应报冲突, 实际: {is:?}");
        assert!(has(&is, "bind 失败"), "应点明 bind 失败, 实际: {is:?}");
    }

    #[test]
    fn distinct_listen_bind_ok() {
        // 同端口不同 listen 地址 (精确匹配, 不误报) —— 通配重叠不在此 check 范围。
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mixed", "tag": "a", "listen": "127.0.0.1", "port": 1080 },
            { "type": "socks", "tag": "b", "listen": "192.168.1.1", "port": 1080 }
        ]);
        assert!(!has(&issues_of(&v), "冲突"), "不同 listen 地址不该报冲突: {:?}", issues_of(&v));
    }

    #[test]
    fn group_member_and_self_reference() {
        let mut v = base();
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "direct" },
            { "type": "selector", "tag": "sel", "outbounds": ["ghost", "sel"] }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "ghost"), "应指出不存在的成员, 实际: {is:?}");
        assert!(has(&is, "自引用"), "应指出自引用, 实际: {is:?}");
    }

    #[test]
    fn empty_group_reported() {
        let mut v = base();
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "direct" },
            { "type": "urltest", "tag": "ut", "outbounds": [] }
        ]);
        assert!(has(&issues_of(&v), "为空"));
    }

    #[test]
    fn mirage_outbound_required_fields() {
        let mut v = base();
        v["outbounds"] = serde_json::json!([
            { "type": "mirage", "tag": "m", "server": "", "server_port": 0,
              "password": "", "camouflage_host": "x.com" }
        ]);
        v["routing"]["default_outbound"] = serde_json::json!("m");
        let is = issues_of(&v);
        assert!(has(&is, "server 为空") && has(&is, "server_port 为 0") && has(&is, "password 为空"),
                "实际: {is:?}");
    }

    #[test]
    fn ss_upstream_bad_method_is_caught() {
        // 回归: 加密方式写错会让服务端**拒绝启动**, check 必须拦住 ——
        // 否则 `check && systemctl restart` 这个闸门形同虚设。
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "pw", "camouflage_host": "x.com",
              "upstream": { "type": "shadowsocks", "server": "1.2.3.4", "server_port": 8388,
                            "password": "sspw", "method": "aes-256-cfb" } }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "aes-256-cfb"), "应指出不支持的加密方式, 实际: {is:?}");
    }

    #[test]
    fn ss2022_psk_length_is_validated() {
        // 回归: SIP022 密钥长度错**不会**让服务端起不来, 而是每条连接都静默失败 ——
        // 服务看着健康却什么都代理不了。check 必须在重启前就拦住。
        use base64::Engine;
        let short = base64::engine::general_purpose::STANDARD.encode([0u8; 16]);
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "pw", "camouflage_host": "x.com",
              "upstream": { "type": "shadowsocks", "server": "1.2.3.4", "server_port": 8388,
                            "password": short, "method": "2022-blake3-aes-256-gcm" } }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "16 bytes") && has(&is, "32 bytes"), "实际: {is:?}");

        // 长度正确则放行
        let good = base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
        v["inbounds"][0]["upstream"]["password"] = serde_json::json!(good);
        assert!(issues_of(&v).is_empty(), "合法 PSK 不该报问题: {:?}", issues_of(&v));

        // 非 base64 也要拦
        v["inbounds"][0]["upstream"]["password"] = serde_json::json!("不是base64!!!");
        assert!(has(&issues_of(&v), "base64"), "非 base64 的 PSK 应被拦住");
    }

    #[test]
    fn ss_upstream_empty_fields_are_caught() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "pw", "camouflage_host": "x.com",
              "upstream": { "type": "shadowsocks", "server": "", "server_port": 0,
                            "password": "", "method": "aes-256-gcm" } }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "upstream.server 为空"), "实际: {is:?}");
        assert!(has(&is, "upstream.server_port 为 0"), "实际: {is:?}");
        assert!(has(&is, "upstream.password 为空"), "实际: {is:?}");
    }

    #[test]
    fn ss_upstream_valid_passes() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "pw", "camouflage_host": "x.com",
              "upstream": { "type": "shadowsocks", "server": "1.2.3.4", "server_port": 8388,
                            "password": "sspw", "method": "chacha20-ietf-poly1305" } }
        ]);
        assert!(issues_of(&v).is_empty(), "合法上游配置不该报问题: {:?}", issues_of(&v));
    }

    #[test]
    fn gui_config_debug_redacts_token() {
        let g: crate::config::GuiConfig =
            serde_json::from_str(r#"{"enabled":true,"listen":"127.0.0.1:9090","token":"s3cret-token-value"}"#).unwrap();
        let dbg = format!("{g:?}");
        assert!(!dbg.contains("s3cret-token-value"), "Debug 不得输出 token 明文: {dbg}");
        assert!(dbg.contains("[REDACTED]"));
    }

    #[test]
    fn gui_trusted_proxies_defaults_and_cidr_validation() {
        // 缺省: 不写 = 空列表 (不信任任何 X-Forwarded-* header)。
        let mut v = base();
        v["gui"] = serde_json::json!({ "enabled": true, "listen": "127.0.0.1:9090" });
        let (cfg, issues) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        let gui = cfg.gui.expect("gui 应存在");
        assert!(gui.trusted_proxies.is_empty(), "缺省应为空列表");
        assert!(!has(&issues, "trusted_proxies"), "合法配置不该报: {issues:?}");

        // 合法 CIDR 与裸 IP (裸 IP 按 /32、/128, 与 parse_ip_nets 同语义): 无 issue + 字段真解析到。
        v["gui"] = serde_json::json!({
            "enabled": true, "listen": "127.0.0.1:9090",
            "trusted_proxies": ["10.0.0.1", "10.0.0.0/8", "2001:db8::/32"]
        });
        let (cfg, issues) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        let gui = cfg.gui.unwrap();
        assert_eq!(gui.trusted_proxies, vec!["10.0.0.1", "10.0.0.0/8", "2001:db8::/32"]);
        assert!(!has(&issues, "trusted_proxies"), "合法 IP/CIDR 不该报: {issues:?}");

        // 非法 CIDR: 应被 semantic_issues 拦 (check 失败, config 写回被拒)。
        for bad in ["10.0.0.0/999", "not-an-ip", "300.0.0.1/8"] {
            v["gui"] = serde_json::json!({
                "enabled": true, "listen": "127.0.0.1:9090",
                "trusted_proxies": ["10.0.0.0/8", bad]
            });
            let issues = issues_of(&v);
            assert!(has(&issues, "trusted_proxies"), "非法项 `{bad}` 应被拦: {issues:?}");
        }
    }

    #[test]
    fn geo_source_name_rejects_path_traversal() {
        assert!(crate::config::geo_source_name_ok("geoip"));
        assert!(crate::config::geo_source_name_ok("geosite-cn"));
        for bad in ["", "../evil", "a/b", "a\\b", "..", "x..y"] {
            assert!(!crate::config::geo_source_name_ok(bad), "应拒绝 `{bad}`");
        }
    }

    #[test]
    fn client_hello_guard_params_validated() {
        // 不写该字段: 无 issue。
        let mut v = base();
        v["tuning"] = serde_json::json!({});
        assert!(!has(&issues_of(&v), "client_hello_guard"), "不写不该报: {:?}", issues_of(&v));

        // 合法值: 无 issue + 字段真解析到 (防漂移)。
        v["tuning"] = serde_json::json!({
            "client_hello_guard": {
                "preconnect_mult": 3, "preconnect_min_ms": 50, "preconnect_max_ms": 2000,
                "judge_silence_ms": 1500, "hard_deadline_ms": 6000,
                "auth_succ_mult_x10": 25, "auth_succ_offset_ms": 100
            }
        });
        let (cfg, issues) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        let q = cfg.tuning.unwrap().client_hello_guard.expect("字段应真解析到 (防漂移)");
        assert_eq!(
            (q.preconnect_mult, q.preconnect_min_ms, q.preconnect_max_ms, q.judge_silence_ms, q.hard_deadline_ms),
            (3, 50, 2000, 1500, 6000)
        );
        assert_eq!((q.auth_succ_mult_x10, q.auth_succ_offset_ms), (25, 100));
        assert!(q.auto_calibrate);
        assert!(!has(&issues, "client_hello_guard"), "合法值不该报: {issues:?}");

        // 不写新字段时用实测默认 (2.0× + 100ms, Tier B: 1× 50~200ms, auto_calibrate=true)。
        v["tuning"] = serde_json::json!({ "client_hello_guard": {} });
        let (cfg, _) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        let q = cfg.tuning.unwrap().client_hello_guard.unwrap();
        assert_eq!(
            (q.preconnect_mult, q.preconnect_min_ms, q.preconnect_max_ms),
            (1, 50, 200),
            "默认应为 Tier B: 1×, 50~200ms"
        );
        assert_eq!((q.auth_succ_mult_x10, q.auth_succ_offset_ms), (20, 0), "默认应为 2.0× + 0ms");
        assert!(q.auto_calibrate, "默认应为 true");

        // 显式关闭 auto_calibrate: false
        v["tuning"] = serde_json::json!({ "client_hello_guard": { "auto_calibrate": false } });
        let (cfg, issues) = Config::parse_with_diagnostics(&v.to_string()).unwrap();
        let q = cfg.tuning.unwrap().client_hello_guard.unwrap();
        assert!(!q.auto_calibrate);
        assert!(!has(&issues, "client_hello_guard"), "auto_calibrate=false 不应报错误: {issues:?}");

        // 非法值 → 均报。
        for bad in [
            serde_json::json!({ "preconnect_mult": 0 }),
            serde_json::json!({ "preconnect_min_ms": 0 }),
            serde_json::json!({ "preconnect_min_ms": 800, "preconnect_max_ms": 100 }),
            serde_json::json!({ "preconnect_max_ms": 9000 }),
            serde_json::json!({ "judge_silence_ms": 100 }),
            serde_json::json!({ "judge_silence_ms": 3000, "hard_deadline_ms": 1000 }),
            serde_json::json!({ "hard_deadline_ms": 90_000 }),
            serde_json::json!({ "auth_succ_mult_x10": 0 }),
            serde_json::json!({ "auth_succ_mult_x10": 101 }),
            serde_json::json!({ "auth_succ_offset_ms": 5000 }),
        ] {
            v["tuning"] = serde_json::json!({ "client_hello_guard": bad });
            assert!(has(&issues_of(&v), "client_hello_guard"), "非法 {bad} 应报: {:?}", issues_of(&v));
        }
    }

    #[test]
    fn server_inbound_empty_password() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0",
              "port": 443, "password": "" }
        ]);
        assert!(has(&issues_of(&v), "任何人都能连"));
    }

    #[test]
    fn weak_password_warnings_count_chars_and_skip_semantic_issues() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "0123456789abcdef",
              "users": [ { "name": "alice", "password": "short" },
                         { "name": "bob", "password": "口令口令口令口令口令口令" } ] }
        ]);
        let cfg: Config = serde_json::from_value(v.clone()).unwrap();
        let w = cfg.weak_password_warnings();
        assert_eq!(w.len(), 2, "16 字符主口令不报, alice 与 12 个汉字 (36 字节) 的 bob 都报: {w:?}");
        assert!(w.iter().any(|m| m.contains("alice")) && w.iter().any(|m| m.contains("bob")));
        assert!(!has(&issues_of(&v), "离线猜解"), "不得进 semantic_issues (会让 config 编辑器拒绝写回)");
    }

    #[test]
    fn server_routing_unknown_outbound_and_default_caught() {
        let mut v = base();
        v["routing"]["default_outbound"] = serde_json::json!("nonexistent-outbound");
        v["routing"]["rules"] = serde_json::json!([
            { "domain_suffix": ["example.com"], "outbound": "unknown-tag" }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "routing.default_outbound = `nonexistent-outbound` 不存在于 outbounds"));
        assert!(has(&is, "routing.rules[0].outbound = `unknown-tag` 不存在于 outbounds"));
    }

    #[test]
    fn server_routing_rejects_client_only_outbound_types() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0", "port": 443,
              "password": "test_password_placeholder" }
        ]);
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "reject" },
            { "type": "mirage", "tag": "m", "server": "192.0.2.1", "server_port": 443, "password": "p", "camouflage_host": "example.com" }
        ]);
        v["routing"]["default_outbound"] = serde_json::json!("direct");
        v["routing"]["rules"] = serde_json::json!([
            { "domain_suffix": ["a.example"], "outbound": "m" },
            { "domain_suffix": ["b.example"], "outbound": "reject" }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "routing.rules[0].outbound = `m`: 服务端只支持"), "实际: {is:?}");
        assert!(!has(&is, "routing.rules[1].outbound = `reject`: 服务端只支持"), "block 是服务端可用出站: {is:?}");
    }

    #[test]
    fn ss_outbound_udp_policy_validation() {
        let mut v = base();
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "direct" },
            { "type": "shadowsocks", "tag": "ss-tunnel", "server": "192.0.2.1", "server_port": 8388,
              "password": "sspassword12345", "method": "aes-128-gcm", "udp": "tunnel" }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "udp 策略仅支持 block 或 direct"), "实际: {is:?}");

        // block 或 direct 合法
        v["outbounds"][1]["udp"] = serde_json::json!("block");
        assert!(issues_of(&v).is_empty(), "block 应合法: {:?}", issues_of(&v));

        v["outbounds"][1]["udp"] = serde_json::json!("direct");
        assert!(issues_of(&v).is_empty(), "direct 应合法: {:?}", issues_of(&v));
    }

    #[test]
    fn server_routing_warnings_skip_semantic_issues() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mirage_server", "tag": "srv_quic", "listen": "0.0.0.0", "port": 443,
              "password": "test_password_placeholder", "transport": "quic" }
        ]);
        v["outbounds"] = serde_json::json!([
            { "type": "direct", "tag": "direct" },
            { "type": "shadowsocks", "tag": "ss-up", "server": "192.0.2.1", "server_port": 8388,
              "password": "sspassword12345", "method": "aes-128-gcm" }
        ]);
        v["routing"]["default_outbound"] = serde_json::json!("ss-up");
        let cfg: Config = serde_json::from_value(v.clone()).unwrap();
        let w = cfg.server_routing_warnings();
        assert!(!w.is_empty(), "QUIC 入站配非 direct default 应出告警");
        assert!(w[0].contains("QUIC 传输暂不支持上游出口"));
        assert!(!has(&issues_of(&v), "QUIC 传输暂不支持上游出口"), "不得进 semantic_issues (告警类不阻断 config 写回)");
        // block 出站不是"上游", 不应报 QUIC 不支持 (对照: 指向 ss-up 时会报)
        v["outbounds"].as_array_mut().unwrap().push(serde_json::json!({ "type": "block", "tag": "block" }));
        v["routing"]["default_outbound"] = serde_json::json!("direct");
        v["routing"]["rules"] = serde_json::json!([{ "domain_suffix": ["x.example"], "outbound": "block" }]);
        let cfg: Config = serde_json::from_value(v).unwrap();
        assert!(cfg.server_routing_warnings().is_empty(), "block 不应被报成 QUIC 不支持上游");
    }

    #[test]
    fn duplicate_inbound_tag_and_zero_port() {
        let mut v = base();
        v["inbounds"] = serde_json::json!([
            { "type": "mixed", "tag": "in", "listen": "127.0.0.1", "port": 1080 },
            { "type": "socks", "tag": "in", "listen": "127.0.0.1", "port": 0 }
        ]);
        let is = issues_of(&v);
        assert!(has(&is, "inbound tag `in` 重复定义"), "实际: {is:?}");
        assert!(has(&is, "port 为 0"), "实际: {is:?}");
    }

    #[test]
    fn inbound_listener_conflict_distinguishes_tcp_and_udp() {
        // ① TCP mirage_server 443 + QUIC mirage_server 443 同 listen → 无冲突
        let mut v1 = base();
        v1["inbounds"] = serde_json::json!([
            {
                "type": "mirage_server",
                "tag": "srv_tcp",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "test_password_placeholder",
                "transport": "tcp"
            },
            {
                "type": "mirage_server",
                "tag": "srv_quic",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "test_password_placeholder",
                "transport": "quic"
            }
        ]);
        let is1 = issues_of(&v1);
        assert!(!has(&is1, "与前一个入站冲突"), "TCP 443 与 QUIC 443 协议不同不应报冲突, 实际: {is1:?}");

        // ② 两个 TCP mirage_server 同 listen:port → 仍报冲突
        let mut v2 = base();
        v2["inbounds"] = serde_json::json!([
            {
                "type": "mirage_server",
                "tag": "srv_tcp_1",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "test_password_placeholder",
                "transport": "tcp"
            },
            {
                "type": "mirage_server",
                "tag": "srv_tcp_2",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "test_password_placeholder",
                "transport": "tcp"
            }
        ]);
        let is2 = issues_of(&v2);
        assert!(has(&is2, "inbound `srv_tcp_2` 的监听 `tcp 0.0.0.0:443` 与前一个入站冲突"), "同端口两 TCP 入站必须报冲突, 实际: {is2:?}");

        // ③ 两个 QUIC mirage_server 同 listen:port → 报冲突
        let mut v3 = base();
        v3["inbounds"] = serde_json::json!([
            {
                "type": "mirage_server",
                "tag": "srv_quic_1",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "test_password_placeholder",
                "transport": "quic"
            },
            {
                "type": "mirage_server",
                "tag": "srv_quic_2",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "test_password_placeholder",
                "transport": "quic"
            }
        ]);
        let is3 = issues_of(&v3);
        assert!(has(&is3, "inbound `srv_quic_2` 的监听 `udp 0.0.0.0:443` 与前一个入站冲突"), "同端口两 QUIC 入站必须报冲突, 实际: {is3:?}");

        // ④ 若某类入站同时绑 TCP+UDP (Transparent), 与同端口的 QUIC 入站 → 报冲突
        let mut v4 = base();
        v4["inbounds"] = serde_json::json!([
            {
                "type": "transparent",
                "tag": "trans",
                "listen": "0.0.0.0",
                "port": 443
            },
            {
                "type": "mirage_server",
                "tag": "srv_quic_t",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "test_password_placeholder",
                "transport": "quic"
            }
        ]);
        let is4 = issues_of(&v4);
        assert!(has(&is4, "inbound `srv_quic_t` 的监听 `udp 0.0.0.0:443` 与前一个入站冲突"), "Transparent (TCP+UDP) 与 QUIC (UDP) 必须报冲突, 实际: {is4:?}");
    }

    /// 外部审计 #7 —— config 模板防漂移: install.sh 生成的**全字段**配置必须逐个字段**真正
    /// 生效**, 而非被静默吞。
    ///
    /// 为什么不靠"未知字段"检测: serde_ignored **不下钻** `#[serde(tag="type")]` 内部标签枚举
    /// (inbound/outbound), 里面拼错/改名的字段会被静默忽略、回落默认值, unknown-field 诊断看不到。
    /// 故这里改成**断言解析后的字段值 == 模板设定值**: 若 Rust struct 字段被改名, 模板里那把 key
    /// 就会被 serde 忽略 → 字段回落默认 → 断言失败, 挡住"结构改了但 install.sh 模板没跟上"的漂移。
    #[test]
    fn install_sh_config_templates_fields_take_effect() {
        // 完整服务端 (config_server.json 全字段形态)。
        let server_json = serde_json::json!({
            "schema_version": 1,
            "log_level": "info",
            "log_file": "/var/log/mirage/server.log",
            "inbounds": [{
                "type": "mirage_server", "tag": "mirage-in",
                "listen": "0.0.0.0", "port": 8443,
                "password": "pw", "camouflage_host": "www.apple.com",
                "brutal_rate_mbps": 100, "auth_ts_tolerance_secs": 42, "pfs": true,
                "upstream": {
                    "type": "shadowsocks", "server": "1.2.3.4", "server_port": 8388,
                    "method": "aes-256-gcm", "password": "up", "udp": "block"
                }
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "routing": {"default_outbound": "direct", "rules": []}
        });
        let (server, _) = Config::parse_with_diagnostics(&server_json.to_string()).expect("服务端应解析");
        let InboundConfig::MirageServer {
            camouflage_host, brutal_rate_mbps, auth_ts_tolerance_secs, upstream, pfs, ..
        } = &server.inbounds[0] else { panic!("首入站应为 mirage_server") };
        // 每个字段的模板值都必须真正落到 struct 上 (改名/删字段则回落默认 → 此处失配)。
        assert_eq!(camouflage_host.as_deref(), Some("www.apple.com"), "camouflage_host 漂移");
        assert_eq!(*brutal_rate_mbps, Some(100), "brutal_rate_mbps 漂移");
        assert_eq!(*auth_ts_tolerance_secs, 42, "auth_ts_tolerance_secs 漂移");
        assert!(*pfs, "pfs 漂移 (模板设 true 却没生效 → 字段可能被改名)");
        assert!(upstream.is_some(), "upstream 漂移");

        // 完整客户端 (config_client.json 全字段形态)。
        let client_json = serde_json::json!({
            "schema_version": 1,
            "log_level": "info",
            "log_file": "/var/log/mirage/client.log",
            "log_rotate_mb": 7, "log_keep_archives": 3,
            "inbounds": [{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "port": 1080}],
            "outbounds": [
                {"type": "mirage", "tag": "proxy", "server": "1.2.3.4", "server_port": 8443,
                 "password": "pw", "camouflage_host": "www.apple.com", "pool_size": 9, "pfs": true},
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"}
            ],
            "routing": {"default_outbound": "proxy", "rules": []}
        });
        let (client, _) = Config::parse_with_diagnostics(&client_json.to_string()).expect("客户端应解析");
        // 顶层字段 (serde_ignored 能看到, 但顺带断值更稳)。
        assert_eq!(client.log_rotate_mb, Some(7), "log_rotate_mb 漂移");
        assert_eq!(client.log_keep_archives, Some(3), "log_keep_archives 漂移");
        let OutboundConfig::Mirage { camouflage_host, pool_size, pfs, .. } = &client.outbounds[0]
        else { panic!("首出站应为 mirage") };
        assert_eq!(camouflage_host, "www.apple.com", "客户端 camouflage_host 漂移");
        assert_eq!(*pool_size, 9, "pool_size 漂移");
        assert!(*pfs, "客户端 pfs 漂移 (模板设 true 却没生效)");
    }
}

#[cfg(test)]
mod wg_upstream_tests {
    use super::*;

    const PRIV: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
    const PUB: &str = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";

    fn cfg_with_upstream(up: &str) -> Config {
        let s = format!(r#"{{
          "inbounds": [{{ "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0",
                          "port": 443, "password": "pw", "upstream": {up} }}],
          "outbounds": [{{ "type": "direct", "tag": "direct" }}],
          "routing": {{ "default_outbound": "direct", "rules": [] }}
        }}"#);
        serde_json::from_str(&s).expect("配置应能解析")
    }

    /// 配了 WireGuard 上游必须真的建出 WG 出口。
    ///
    /// 这是回归测试: 加 WG 变体时 `build_ss_upstream` 原先的
    /// `let Some(Shadowsocks{..}) = cfg else { return Ok(None) }` 会让 WG 上游**静默
    /// 变成"没配上游"= 直连** —— 用户以为流量从落地机出去, 实际从本服务端 IP 裸奔出去,
    /// 且毫无提示。必须锁死。
    #[test]
    fn wireguard_upstream_is_not_silently_ignored() {
        let cfg = cfg_with_upstream(&format!(
            r#"{{ "type": "wireguard", "private_key": "{PRIV}", "peer_public_key": "{PUB}",
                  "endpoint": "1.2.3.4:51820", "address": "10.0.0.2" }}"#
        ));
        assert!(cfg.semantic_issues().is_empty(), "合法配置不该报错: {:?}", cfg.semantic_issues());

        let InboundConfig::MirageServer { upstream, .. } = &cfg.inbounds[0] else {
            panic!("应是 mirage_server 入站")
        };
        let outlet = crate::build_upstream(upstream.as_ref())
            .expect("构建上游应成功")
            .expect("配了 WG 上游却得到 None —— 会静默走直连, 流量从本机 IP 裸奔出去");
        assert!(
            matches!(&*outlet, crate::proxy::upstream::UpstreamOutlet::Wireguard(_)),
            "应是 WireGuard 出口"
        );
        // WG 上游的 UDP 默认走隧道 —— 与 SS 上游默认 block 不同, 因为 block 的理由
        // (UDP 从本机 IP 出去、与 TCP 出口不一致) 在 WG 上不成立: 隧道能承载 UDP。
        assert_eq!(
            outlet.udp_policy(),
            UdpPolicy::Tunnel,
            "WG 上游的 UDP 默认应为 tunnel (与 TCP 同出口)"
        );
        assert!(!outlet.block_udp(), "默认不该拒绝 UDP");
    }

    /// SS 上游不能配 `udp: "tunnel"` —— SS 的 UDP 是另一套包格式, 尚未实现。
    /// 必须在 check 阶段报错, 而不是静默按某个默认行为跑。
    #[test]
    fn shadowsocks_upstream_rejects_tunnel_udp() {
        let cfg = cfg_with_upstream(
            r#"{ "type": "shadowsocks", "server": "h", "server_port": 8388,
                 "password": "p", "method": "aes-256-gcm", "udp": "tunnel" }"#,
        );
        let issues = cfg.semantic_issues();
        assert!(
            issues.iter().any(|i| i.contains("tunnel")),
            "SS 上游配 udp=tunnel 应被拦下: {issues:?}"
        );
    }

    /// mirage 出站 pool_size=0 必须 check 阶段拦下: 否则暖池永不建货, 每条连接静默 10s 超时。
    #[test]
    fn mirage_outbound_pool_size_zero_is_caught() {
        let s = r#"{
          "inbounds": [{ "type": "socks", "tag": "in", "listen": "127.0.0.1", "port": 1080 }],
          "outbounds": [{ "type": "mirage", "tag": "proxy", "server": "h", "server_port": 443,
                          "password": "pw", "camouflage_host": "www.apple.com", "pool_size": 0 }],
          "routing": { "default_outbound": "proxy", "rules": [] }
        }"#;
        let cfg: Config = serde_json::from_str(s).expect("配置应能解析");
        let issues = cfg.semantic_issues();
        assert!(
            issues.iter().any(|i| i.contains("pool_size")),
            "pool_size=0 应被拦下: {issues:?}"
        );
    }

    /// auth_ts_tolerance_secs 过大 (推导 replay 去重桶数) 必须 check 阶段拦下, 防内存放大。
    #[test]
    fn auth_ts_tolerance_over_cap_is_caught() {
        let s = r#"{
          "inbounds": [{ "type": "mirage_server", "tag": "srv", "listen": "0.0.0.0",
                          "port": 443, "password": "pw", "auth_ts_tolerance_secs": 99999 }],
          "outbounds": [{ "type": "direct", "tag": "direct" }],
          "routing": { "default_outbound": "direct", "rules": [] }
        }"#;
        let cfg: Config = serde_json::from_str(s).expect("配置应能解析");
        assert!(
            cfg.semantic_issues().iter().any(|i| i.contains("auth_ts_tolerance_secs")),
            "auth_ts_tolerance_secs 过大应被拦: {:?}", cfg.semantic_issues()
        );
    }

    /// 上游 WG 配错必须在 check 阶段就拦下 (而非留到每条连接静默失败)。
    #[test]
    fn wireguard_upstream_bad_config_is_caught() {
        let cases = [
            (format!(r#"{{ "type": "wireguard", "private_key": "AAAA", "peer_public_key": "{PUB}",
                "endpoint": "1.2.3.4:51820", "address": "10.0.0.2" }}"#), "private_key"),
            (format!(r#"{{ "type": "wireguard", "private_key": "{PRIV}", "peer_public_key": "{PUB}",
                "endpoint": "1.2.3.4", "address": "10.0.0.2" }}"#), "endpoint"),
            (format!(r#"{{ "type": "wireguard", "private_key": "{PRIV}", "peer_public_key": "{PUB}",
                "endpoint": "1.2.3.4:51820", "address": "not-an-ip" }}"#), "address"),
        ];
        for (up, want) in cases {
            let issues = cfg_with_upstream(&up).semantic_issues();
            assert!(
                issues.iter().any(|i| i.contains(want)),
                "含 {want} 错误却没被拦下: {issues:?}"
            );
        }
    }
}

#[cfg(test)]
mod inbound_rule_tests {
    use super::*;

    fn cfg(rule_inbound: &str) -> Config {
        let s = format!(r#"{{
          "inbounds": [{{ "type": "socks", "tag": "in-a", "listen": "127.0.0.1", "port": 1080 }}],
          "outbounds": [{{ "type": "direct", "tag": "direct" }}],
          "routing": {{ "default_outbound": "direct",
            "rules": [{{ "domain_suffix": "x.com", "outbound": "direct", "inbound": {rule_inbound} }}] }}
        }}"#);
        serde_json::from_str(&s).expect("配置应能解析")
    }

    /// 引用了不存在的入站 tag 必须在 check 阶段拦下 —— 拼错入站名很常见,
    /// 而症状是"规则写了不生效", 没有这条提示极难自查。
    #[test]
    fn unknown_inbound_tag_is_caught() {
        let issues = cfg(r#""in-typo""#).semantic_issues();
        assert!(
            issues.iter().any(|i| i.contains("in-typo") && i.contains("inbound")),
            "拼错的入站 tag 未被拦下: {issues:?}"
        );
    }

    /// 存在的 tag 不该报错; 单值与数组都要能写。
    #[test]
    fn known_inbound_tag_passes_single_or_array() {
        assert!(cfg(r#""in-a""#).semantic_issues().is_empty(), "单值应通过");
        assert!(cfg(r#"["in-a"]"#).semantic_issues().is_empty(), "数组应通过");
    }
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    fn cfg(profiles: &str, device_profiles: &str) -> Config {
        let s = format!(r#"{{
          "inbounds": [{{ "type": "socks", "tag": "in", "listen": "127.0.0.1", "port": 1080 }}],
          "outbounds": [{{ "type": "direct", "tag": "direct" }}, {{ "type": "block", "tag": "block" }}],
          "routing": {{ "default_outbound": "direct", "rules": [],
            "profiles": {profiles}, "device_profiles": {device_profiles} }}
        }}"#);
        serde_json::from_str(&s).expect("配置应能解析")
    }

    /// 合法 profile + 设备分配: 无 issue。
    #[test]
    fn valid_profile_passes() {
        let c = cfg(
            r#"{ "kids": [{ "domain_suffix": "ads.com", "outbound": "block" }] }"#,
            r#"[{ "source_ip_cidr": "192.168.1.20/32", "profile": "kids", "name": "iPad" }]"#,
        );
        assert!(c.semantic_issues().is_empty(), "合法 profile 不该报错: {:?}", c.semantic_issues());
    }

    /// 设备分配引用不存在的 profile → 拦下。
    #[test]
    fn unknown_profile_ref_is_caught() {
        let c = cfg(r#"{}"#, r#"[{ "source_ip_cidr": "10.0.0.5/32", "profile": "ghost" }]"#);
        assert!(
            c.semantic_issues().iter().any(|i| i.contains("ghost") && i.contains("profiles")),
            "未知 profile 引用未被拦: {:?}", c.semantic_issues()
        );
    }

    /// profile 规则引用不存在的出站 → 拦下。
    #[test]
    fn profile_rule_unknown_outbound_is_caught() {
        let c = cfg(
            r#"{ "kids": [{ "domain_suffix": "x.com", "outbound": "nope" }] }"#,
            r#"[]"#,
        );
        assert!(
            c.semantic_issues().iter().any(|i| i.contains("nope") && i.contains("profiles")),
            "profile 规则未知出站未被拦: {:?}", c.semantic_issues()
        );
    }

    /// 审计 P1-09: profile 规则与 device_profiles 里的 CIDR 必须合法 ——
    /// 非法项在 build_state 会令整次重载被拒 (fail closed), 提前在 check 阶段报清楚。
    #[test]
    fn invalid_cidr_in_profiles_and_device_profiles_is_caught() {
        // profile 规则的 ip_cidr 非法
        let c = cfg(
            r#"{ "kids": [{ "outbound": "block", "ip_cidr": ["not-a-cidr"] }] }"#,
            r#"[]"#,
        );
        assert!(
            c.semantic_issues()
                .iter()
                .any(|i| i.contains("profiles") && i.contains("ip_cidr") && i.contains("not-a-cidr")),
            "profile 规则非法 ip_cidr 未被拦: {:?}", c.semantic_issues()
        );
        // device_profiles 的 source_ip_cidr 非法 (v4 前缀长度越界)
        let c2 = cfg(
            r#"{ "kids": [{ "outbound": "block" }] }"#,
            r#"[{ "source_ip_cidr": "10.0.0.0/33", "profile": "kids" }]"#,
        );
        assert!(
            c2.semantic_issues()
                .iter()
                .any(|i| i.contains("device_profiles") && i.contains("source_ip_cidr") && i.contains("10.0.0.0/33")),
            "device_profiles 非法 source_ip_cidr 未被拦: {:?}", c2.semantic_issues()
        );
        // 合法 CIDR / 裸 IP: 不误报
        let ok = cfg(
            r#"{ "kids": [{ "outbound": "block", "ip_cidr": ["203.0.113.0/24", "198.51.100.7"] }] }"#,
            r#"[{ "source_ip_cidr": "192.0.2.20/32", "profile": "kids" }]"#,
        );
        assert!(
            !ok.semantic_issues().iter().any(|i| i.contains("非法项")),
            "合法 CIDR/裸 IP 不该误报: {:?}", ok.semantic_issues()
        );
    }

    // 多用户凭据 (P1) 校验。
    fn srv_with_users(users_json: &str) -> super::Config {
        let s = format!(r#"{{
            "schema_version":1,
            "inbounds":[{{"type":"mirage_server","tag":"in","listen":"0.0.0.0","port":443,"password":"mainpw","users":{users_json}}}],
            "outbounds":[{{"type":"direct","tag":"direct"}}],
            "routing":{{"default_outbound":"direct","rules":[]}}
        }}"#);
        super::Config::parse_with_diagnostics(&s).expect("应解析").0
    }

    #[test]
    fn users_valid_parses_no_issue() {
        let c = srv_with_users(r#"[{"name":"alice","password":"a"},{"name":"bob","password":"b"}]"#);
        assert!(!c.semantic_issues().iter().any(|i| i.contains("user")), "合法 users 不该报: {:?}", c.semantic_issues());
    }

    #[test]
    fn users_empty_name_dup_and_empty_pw_caught() {
        // 空名
        assert!(srv_with_users(r#"[{"name":"","password":"x"}]"#).semantic_issues().iter().any(|i| i.contains("name 为空")), "空名未拦");
        // 重名
        assert!(srv_with_users(r#"[{"name":"u","password":"x"},{"name":"u","password":"y"}]"#).semantic_issues().iter().any(|i| i.contains("重复")), "重名未拦");
        // 撞保留名 default
        assert!(srv_with_users(r#"[{"name":"default","password":"x"}]"#).semantic_issues().iter().any(|i| i.contains("重复")), "撞 default 未拦");
        // 空密码
        assert!(srv_with_users(r#"[{"name":"u","password":""}]"#).semantic_issues().iter().any(|i| i.contains("password 为空")), "空密码未拦");
    }

    #[test]
    fn users_duplicate_password_caught() {
        // 与 default 主口令重复
        let dup_default = srv_with_users(r#"[{"name":"u","password":"mainpw"}]"#);
        let issues_default = dup_default.semantic_issues();
        assert!(
            issues_default.iter().any(|i| i.contains("user") && i.contains("password 与 `default` 重复")),
            "撞 default 口令未拦: {:?}",
            issues_default
        );

        // 两个用户之间口令重复
        let dup_users = srv_with_users(r#"[{"name":"u1","password":"same"},{"name":"u2","password":"same"}]"#);
        let issues_users = dup_users.semantic_issues();
        assert!(
            issues_users.iter().any(|i| i.contains("user") && i.contains("password 与 `u1` 重复")),
            "多用户重口令未拦: {:?}",
            issues_users
        );
    }

    #[test]
    fn users_limits_and_quota_validation() {
        // 合法限速与配额
        let valid = srv_with_users(r#"[{"name":"alice","password":"p","rate_limit_kbps":1000,"quota_gb":10.5,"quota_reset_day":15}]"#);
        assert!(!valid.semantic_issues().iter().any(|i| i.contains("user")), "合法配额不该报错: {:?}", valid.semantic_issues());

        // kbps == 0
        let zero_kbps = srv_with_users(r#"[{"name":"alice","password":"p","rate_limit_kbps":0}]"#);
        assert!(zero_kbps.semantic_issues().iter().any(|i| i.contains("rate_limit_kbps 必须大于 0")));

        // quota_gb <= 0
        let zero_quota = srv_with_users(r#"[{"name":"alice","password":"p","quota_gb":0.0}]"#);
        assert!(zero_quota.semantic_issues().iter().any(|i| i.contains("quota_gb 必须为有效正数")));
        let neg_quota = srv_with_users(r#"[{"name":"alice","password":"p","quota_gb":-5.0}]"#);
        assert!(neg_quota.semantic_issues().iter().any(|i| i.contains("quota_gb 必须为有效正数")));

        // quota_reset_day 越界
        let day_0 = srv_with_users(r#"[{"name":"alice","password":"p","quota_reset_day":0}]"#);
        assert!(day_0.semantic_issues().iter().any(|i| i.contains("quota_reset_day 必须在 1..=28")));
        let day_29 = srv_with_users(r#"[{"name":"alice","password":"p","quota_reset_day":29}]"#);
        assert!(day_29.semantic_issues().iter().any(|i| i.contains("quota_reset_day 必须在 1..=28")));
    }

    #[test]
    fn users_cross_inbound_limit_inconsistency_caught() {
        let json = r#"{
            "inbounds": [
                {"type": "mirage_server", "tag": "in1", "listen": "0.0.0.0", "port": 443, "password": "p1",
                 "users": [{"name": "alice", "password": "pa", "rate_limit_kbps": 1000}]},
                {"type": "mirage_server", "tag": "in2", "listen": "0.0.0.0", "port": 8443, "password": "p2",
                 "users": [{"name": "alice", "password": "pa", "rate_limit_kbps": 2000}]}
            ],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "routing": {"default_outbound": "direct", "rules": []}
        }"#;
        let (cfg, _) = Config::parse_with_diagnostics(json).unwrap();
        let issues = cfg.semantic_issues();
        assert!(
            issues.iter().any(|i| i.contains("alice") && i.contains("限额配置与入站 `in1` 不一致")),
            "跨入站同名用户限额不一致应被提示: {issues:?}"
        );
    }

    #[test]
    fn test_group_members_filter_and_explicit() {
        let mirage_node = |tag: &str| -> OutboundConfig {
            serde_json::from_value(serde_json::json!({
                "type": "mirage",
                "tag": tag,
                "server": "203.0.113.10",
                "server_port": 443,
                "password": "testpassword",
                "camouflage_host": "example.com"
            })).unwrap()
        };
        let ss_node = |tag: &str| -> OutboundConfig {
            serde_json::from_value(serde_json::json!({
                "type": "shadowsocks",
                "tag": tag,
                "server": "203.0.113.11",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "testpassword"
            })).unwrap()
        };
        let wg_node = |tag: &str| -> OutboundConfig {
            serde_json::from_value(serde_json::json!({
                "type": "wireguard",
                "tag": tag,
                "private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                "endpoint": "203.0.113.12:51820",
                "address": "10.0.0.2"
            })).unwrap()
        };

        let all = vec![
            OutboundConfig::Direct { tag: "direct".into() },
            OutboundConfig::Block { tag: "block".into() },
            mirage_node("explicit_node"),
            mirage_node("jp_tokyo_01"),
            ss_node("JP_osaka_02"),
            wg_node("jp_fukuoka_03"),
            mirage_node("us_losangeles_01"),
            OutboundConfig::Selector { tag: "other_group".into(), outbounds: vec![], filter: None },
            mirage_node("my_group"),
        ];

        // 1. 显式 + filter 合并保序去重; 只匹配 Mirage/WG/SS 不匹配 Direct/Block/组; 不包含自己; (?i) 生效
        let group = OutboundConfig::Urltest {
            tag: "my_group".into(),
            outbounds: vec!["explicit_node".into(), "jp_tokyo_01".into()],
            filter: Some("(?i)jp".into()),
            url: "http://example.com/generate_204".into(),
            interval: 60,
            tolerance: 50,
            test_type: "ping".into(),
        };

        let members = group.group_members(&all).unwrap();
        assert_eq!(
            members,
            vec!["explicit_node", "jp_tokyo_01", "JP_osaka_02", "jp_fukuoka_03"]
        );

        // 2. 非组变体返回空 Vec
        let direct = OutboundConfig::Direct { tag: "direct".into() };
        assert!(direct.group_members(&all).unwrap().is_empty());

        // 3. 非法正则返回 Err 带组 tag 和正则原文
        let bad_group = OutboundConfig::Selector {
            tag: "bad_grp".into(),
            outbounds: vec![],
            filter: Some("[unclosed".into()),
        };
        let err = bad_group.group_members(&all).unwrap_err().to_string();
        assert!(err.contains("bad_grp"), "err should contain tag: {err}");
        assert!(err.contains("[unclosed"), "err should contain regex: {err}");

        // 4. 只有 filter 无 outbounds 的 JSON 能正常反序列化
        let json_filter_only = r#"{
            "type": "urltest",
            "tag": "auto_jp",
            "filter": "(?i)jp"
        }"#;
        let parsed: OutboundConfig = serde_json::from_str(json_filter_only).expect("仅含 filter 应反序列化成功");
        assert_eq!(parsed.tag(), "auto_jp");
        assert_eq!(parsed.filter(), Some("(?i)jp"));
        assert!(parsed.explicit_outbounds().is_empty());
        let auto_members = parsed.group_members(&all).unwrap();
        assert_eq!(auto_members, vec!["jp_tokyo_01", "JP_osaka_02", "jp_fukuoka_03"]);
    }

    #[test]
    fn test_semantic_issues_with_group_filter() {
        // 1. 非法正则报 issue
        let bad_regex_cfg = r#"{
            "inbounds": [],
            "outbounds": [
                { "type": "mirage", "tag": "jp-1", "server": "203.0.113.10", "server_port": 443, "password": "pass", "camouflage_host": "example.com" },
                { "type": "urltest", "tag": "auto", "filter": "[abc" }
            ],
            "routing": { "default_outbound": "auto", "rules": [] }
        }"#;
        let (_, issues) = Config::parse_with_diagnostics(bad_regex_cfg).unwrap();
        assert!(
            issues.iter().any(|i| i.contains("urltest `auto` filter `[abc` is not a valid regex")),
            "应报非法正则 issue: {issues:?}"
        );

        // 2. filter 无匹配且显式成员为空报 "为空 (filter 未匹配到任何节点)"
        let no_match_cfg = r#"{
            "inbounds": [],
            "outbounds": [
                { "type": "mirage", "tag": "us-1", "server": "203.0.113.10", "server_port": 443, "password": "pass", "camouflage_host": "example.com" },
                { "type": "urltest", "tag": "auto", "filter": "jp.*" }
            ],
            "routing": { "default_outbound": "auto", "rules": [] }
        }"#;
        let (_, issues) = Config::parse_with_diagnostics(no_match_cfg).unwrap();
        assert!(
            issues.iter().any(|i| i.contains("urltest `auto` 的 outbounds 为空 (该组不可用) (filter 未匹配到任何节点)")),
            "应报无匹配且为空 issue: {issues:?}"
        );

        // 3. filter 匹配到的成员不再误报 "不存在"
        let valid_filter_cfg = r#"{
            "inbounds": [],
            "outbounds": [
                { "type": "mirage", "tag": "jp-1", "server": "203.0.113.10", "server_port": 443, "password": "pass", "camouflage_host": "example.com" },
                { "type": "urltest", "tag": "auto", "filter": "jp.*" }
            ],
            "routing": { "default_outbound": "auto", "rules": [] }
        }"#;
        let (cfg_valid, issues_valid) = Config::parse_with_diagnostics(valid_filter_cfg).unwrap();
        assert!(
            issues_valid.is_empty(),
            "合法 filter 匹配不应有任何 issue: {issues_valid:?}"
        );
        let members = cfg_valid.outbounds[1].group_members(&cfg_valid.outbounds).unwrap();
        assert_eq!(members, vec!["jp-1"]);
    }

    #[test]
    fn test_cycle_detection_filter_implicit_cycle() {
        let cfg_json = r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "type": "mirage",
                    "tag": "hk-landing",
                    "server": "203.0.113.10",
                    "server_port": 443,
                    "password": "pass",
                    "camouflage_host": "example.com",
                    "underlying": "auto-hk"
                },
                {
                    "type": "urltest",
                    "tag": "auto-hk",
                    "filter": "hk"
                }
            ],
            "routing": { "default_outbound": "auto-hk", "rules": [] }
        }"#;
        let (_, issues) = Config::parse_with_diagnostics(cfg_json).unwrap();
        assert!(
            issues.iter().any(|i| i.contains("出站存在循环引用")
                && i.contains("hk-landing")
                && i.contains("auto-hk")
                && i.contains("auto-hk 的 filter 匹配到 hk-landing")),
            "filter 隐式环未被识别或诊断信息不全: {issues:?}"
        );
    }

    #[test]
    fn test_cycle_detection_explicit_member_cycle() {
        let cfg_json = r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "type": "mirage",
                    "tag": "node-a",
                    "server": "203.0.113.20",
                    "server_port": 443,
                    "password": "pass",
                    "camouflage_host": "example.com",
                    "underlying": "grp-a"
                },
                {
                    "type": "urltest",
                    "tag": "grp-a",
                    "outbounds": ["node-a"]
                }
            ],
            "routing": { "default_outbound": "grp-a", "rules": [] }
        }"#;
        let (_, issues) = Config::parse_with_diagnostics(cfg_json).unwrap();
        assert!(
            issues.iter().any(|i| i.contains("出站存在循环引用")
                && i.contains("node-a → grp-a → node-a")),
            "显式成员环未被正确识别: {issues:?}"
        );
    }

    #[test]
    fn test_cycle_detection_multi_hop_cycle() {
        let cfg_json = r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "type": "mirage",
                    "tag": "node-a",
                    "server": "203.0.113.30",
                    "server_port": 443,
                    "password": "pass",
                    "camouflage_host": "example.com",
                    "underlying": "grp-1"
                },
                {
                    "type": "urltest",
                    "tag": "grp-1",
                    "outbounds": ["node-b"]
                },
                {
                    "type": "shadowsocks",
                    "tag": "node-b",
                    "server": "203.0.113.31",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": "pass",
                    "underlying": "grp-2"
                },
                {
                    "type": "urltest",
                    "tag": "grp-2",
                    "outbounds": ["node-a"]
                }
            ],
            "routing": { "default_outbound": "grp-1", "rules": [] }
        }"#;
        let (_, issues) = Config::parse_with_diagnostics(cfg_json).unwrap();
        assert!(
            issues.iter().any(|i| i.contains("出站存在循环引用")
                && i.contains("node-a")
                && i.contains("grp-1")
                && i.contains("node-b")
                && i.contains("grp-2")),
            "多跳环未被正确识别: {issues:?}"
        );
    }

    #[test]
    fn test_cycle_detection_normal_chain_no_cycle() {
        let cfg_json = r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "type": "mirage",
                    "tag": "m-1",
                    "server": "203.0.113.40",
                    "server_port": 443,
                    "password": "pass",
                    "camouflage_host": "example.com"
                },
                {
                    "type": "mirage",
                    "tag": "m-2",
                    "server": "203.0.113.41",
                    "server_port": 443,
                    "password": "pass",
                    "camouflage_host": "example.com"
                },
                {
                    "type": "urltest",
                    "tag": "auto",
                    "filter": "m-.*"
                },
                {
                    "type": "shadowsocks",
                    "tag": "ss-out",
                    "server": "203.0.113.42",
                    "server_port": 8388,
                    "method": "aes-256-gcm",
                    "password": "pass",
                    "underlying": "auto"
                }
            ],
            "routing": { "default_outbound": "auto", "rules": [] }
        }"#;
        let (_, issues) = Config::parse_with_diagnostics(cfg_json).unwrap();
        let cycle_issues: Vec<_> = issues.iter().filter(|i| i.contains("循环引用")).collect();
        assert!(
            cycle_issues.is_empty(),
            "正常链式代理不应报错循环引用: {cycle_issues:?}"
        );
    }
}

#[cfg(test)]
mod prop_tests {
    //! 模糊/属性测试: 任意字符串喂给 config 反序列化, **绝不 panic** (serde 只应返回 Ok/Err)。
    use super::Config;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn config_deserialize_never_panics(s in ".*") {
            let _ = serde_json::from_str::<Config>(&s);
        }

        // 结构化 JSON (随机键值对象) 更可能钻进 serde 的字段解析路径。
        #[test]
        fn config_deserialize_random_json_never_panics(
            keys in prop::collection::vec("[a-z_]{1,12}", 0..8),
            vals in prop::collection::vec(any::<i64>(), 0..8),
        ) {
            let mut obj = String::from("{");
            for (i, k) in keys.iter().enumerate() {
                if i > 0 { obj.push(','); }
                let v = vals.get(i).copied().unwrap_or(0);
                obj.push_str(&format!("\"{k}\":{v}"));
            }
            obj.push('}');
            let _ = serde_json::from_str::<Config>(&obj);
        }
    }
}

#[cfg(test)]
mod secret_debug_tests {
    use super::*;

    #[test]
    fn test_mirage_user_debug_redacts_password() {
        let user = MirageUser {
            name: "alice".to_string(),
            password: "super_secret_password_123".to_string(),
            rate_limit_kbps: Some(1000),
            quota_gb: Some(10.0),
            quota_reset_day: Some(1),
        };
        let debug_str = format!("{:?}", user);
        assert!(!debug_str.contains("super_secret_password_123"));
        assert!(debug_str.contains("[REDACTED]"));
        assert!(debug_str.contains("alice"));

        // 验证 serde round-trip
        let json = serde_json::to_string(&user).unwrap();
        assert!(json.contains("super_secret_password_123"));
        let deserialized: MirageUser = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.name, user.name);
        assert_eq!(deserialized.password, user.password);
    }

    #[test]
    fn test_inbound_auth_debug_redacts_password() {
        let auth = InboundAuth {
            username: "bob".to_string(),
            password: "auth_secret_password_456".to_string(),
        };
        let debug_str = format!("{:?}", auth);
        assert!(!debug_str.contains("auth_secret_password_456"));
        assert!(debug_str.contains("[REDACTED]"));
        assert!(debug_str.contains("bob"));
    }

    #[test]
    fn test_inbound_config_debug_redacts_secrets() {
        let ms_json = r#"{
            "type": "mirage_server",
            "tag": "in_ms",
            "listen": "0.0.0.0",
            "port": 443,
            "password": "server_main_password_789",
            "quic_obfs": "quic_obfs_secret_abc",
            "users": [{"name": "carol", "password": "carol_user_password_xyz"}]
        }"#;
        let ib_ms: InboundConfig = serde_json::from_str(ms_json).unwrap();
        let debug_ms = format!("{:?}", ib_ms);
        assert!(!debug_ms.contains("server_main_password_789"));
        assert!(!debug_ms.contains("quic_obfs_secret_abc"));
        assert!(!debug_ms.contains("carol_user_password_xyz"));
        assert!(debug_ms.contains("[REDACTED]"));

        let ss_json = r#"{
            "type": "shadowsocks",
            "tag": "in_ss",
            "listen": "0.0.0.0",
            "port": 8388,
            "method": "aes-256-gcm",
            "password": "ss_inbound_password_def"
        }"#;
        let ib_ss: InboundConfig = serde_json::from_str(ss_json).unwrap();
        let debug_ss = format!("{:?}", ib_ss);
        assert!(!debug_ss.contains("ss_inbound_password_def"));
        assert!(debug_ss.contains("[REDACTED]"));
    }

    #[test]
    fn test_outbound_config_debug_redacts_secrets() {
        let mirage_json = r#"{
            "type": "mirage",
            "tag": "out_m",
            "server": "1.2.3.4",
            "server_port": 443,
            "password": "client_mirage_password_111",
            "camouflage_host": "example.com",
            "quic_obfs": "client_quic_obfs_222"
        }"#;
        let ob_m: OutboundConfig = serde_json::from_str(mirage_json).unwrap();
        let debug_m = format!("{:?}", ob_m);
        assert!(!debug_m.contains("client_mirage_password_111"));
        assert!(!debug_m.contains("client_quic_obfs_222"));
        assert!(debug_m.contains("[REDACTED]"));

        let ss_json = r#"{
            "type": "shadowsocks",
            "tag": "out_ss",
            "server": "1.2.3.4",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "client_ss_password_333"
        }"#;
        let ob_ss: OutboundConfig = serde_json::from_str(ss_json).unwrap();
        let debug_ss = format!("{:?}", ob_ss);
        assert!(!debug_ss.contains("client_ss_password_333"));
        assert!(debug_ss.contains("[REDACTED]"));

        let wg_json = r#"{
            "type": "wireguard",
            "tag": "out_wg",
            "private_key": "private_key_secret_444",
            "peer_public_key": "public_key_open_555",
            "preshared_key": "preshared_key_secret_666",
            "endpoint": "1.2.3.4:51820",
            "address": "10.0.0.2"
        }"#;
        let ob_wg: OutboundConfig = serde_json::from_str(wg_json).unwrap();
        let debug_wg = format!("{:?}", ob_wg);
        assert!(!debug_wg.contains("private_key_secret_444"));
        assert!(!debug_wg.contains("preshared_key_secret_666"));
        assert!(debug_wg.contains("public_key_open_555"));
        assert!(debug_wg.contains("[REDACTED]"));
    }

    #[test]
    fn test_upstream_config_debug_redacts_secrets() {
        let ss_json = r#"{
            "type": "shadowsocks",
            "server": "1.2.3.4",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "upstream_ss_password_777"
        }"#;
        let up_ss: UpstreamConfig = serde_json::from_str(ss_json).unwrap();
        let debug_ss = format!("{:?}", up_ss);
        assert!(!debug_ss.contains("upstream_ss_password_777"));
        assert!(debug_ss.contains("[REDACTED]"));

        let wg_json = r#"{
            "type": "wireguard",
            "private_key": "upstream_wg_priv_888",
            "peer_public_key": "upstream_wg_pub_999",
            "preshared_key": "upstream_wg_psk_000",
            "endpoint": "1.2.3.4:51820",
            "address": "10.0.0.2"
        }"#;
        let up_wg: UpstreamConfig = serde_json::from_str(wg_json).unwrap();
        let debug_wg = format!("{:?}", up_wg);
        assert!(!debug_wg.contains("upstream_wg_priv_888"));
        assert!(!debug_wg.contains("upstream_wg_psk_000"));
        assert!(debug_wg.contains("upstream_wg_pub_999"));
        assert!(debug_wg.contains("[REDACTED]"));
    }

    #[test]
    fn test_group_outbound_typo_reports_hint() {
        let typo_cfg = serde_json::json!({
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "auto",
                    "outbound": ["direct"]
                },
                {
                    "type": "direct",
                    "tag": "direct"
                }
            ]
        });
        let (_, issues) = Config::parse_with_diagnostics(&typo_cfg.to_string()).unwrap();
        let typo_issue = issues
            .iter()
            .find(|i| i.contains("auto") && i.contains("outbound") && i.contains("outbounds"))
            .expect("写成 outbound 的组应包含 outbound 和 outbounds 提示");
        assert!(typo_issue.contains("发现未知字段 `outbound` (是否想写 `outbounds`?)"));

        // 正常组不报 typo issue
        let normal_cfg = serde_json::json!({
            "outbounds": [
                {
                    "type": "selector",
                    "tag": "auto",
                    "outbounds": ["direct"]
                },
                {
                    "type": "direct",
                    "tag": "direct"
                }
            ]
        });
        let (_, normal_issues) = Config::parse_with_diagnostics(&normal_cfg.to_string()).unwrap();
        assert!(
            !normal_issues.iter().any(|i| i.contains("outbound") || i.contains("未知字段")),
            "正常组不应报错: {normal_issues:?}"
        );
    }

    #[test]
    fn test_bilingual_diagnostics() {
        // 1. 未知字段双语检查 (en 纯 ASCII, 包含字段名)
        let unknown_field_cfg = r#"{
            "unknown_foo": 123,
            "inbounds": [],
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "routing": { "default_outbound": "direct", "rules": [] }
        }"#;
        let (_, issues) = Config::parse_with_diagnostics(unknown_field_cfg).unwrap();
        let unk = issues.iter().find(|i| i.zh.contains("unknown_foo")).expect("应捕获未知字段");
        assert!(unk.zh.contains("未知字段 `unknown_foo`"));
        assert!(unk.en.contains("unknown field `unknown_foo` (misspelled? ignored, will not take effect)"));
        assert!(unk.en.is_ascii(), "en 必须是纯 ASCII: {}", unk.en);

        // 2. 出站组 typo 字段提示双语检查
        let typo_cfg = serde_json::json!({
            "outbounds": [
                {
                    "type": "urltest",
                    "tag": "auto",
                    "outbound": ["direct"]
                },
                { "type": "direct", "tag": "direct" }
            ],
            "routing": { "default_outbound": "auto", "rules": [] }
        });
        let (_, issues) = Config::parse_with_diagnostics(&typo_cfg.to_string()).unwrap();
        let typo_iss = issues.iter().find(|i| i.zh.contains("outbound")).expect("应捕获组未知字段");
        assert!(typo_iss.zh.contains("发现未知字段 `outbound` (是否想写 `outbounds`?)"));
        assert!(typo_iss.en.contains("unknown field `outbound` found (did you mean `outbounds`?)"));
        assert!(typo_iss.en.is_ascii(), "en 必须是纯 ASCII: {}", typo_iss.en);

        // 3. 弱口令提示双语检查
        let srv_cfg: Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{
                "type": "mirage_server",
                "tag": "srv",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "short"
            }],
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "routing": { "default_outbound": "direct", "rules": [] }
        })).unwrap();
        let weak_warnings = srv_cfg.weak_password_warnings();
        assert_eq!(weak_warnings.len(), 1);
        assert!(weak_warnings[0].zh.contains("少于 16 个字符"));
        assert!(weak_warnings[0].en.contains("shorter than 16 characters"));
        assert!(weak_warnings[0].en.contains("offline cracking"));
        assert!(weak_warnings[0].en.is_ascii(), "en 必须是纯 ASCII: {}", weak_warnings[0].en);

        // 4. 重复口令硬错误双语检查
        let dup_cfg: Config = serde_json::from_value(serde_json::json!({
            "inbounds": [{
                "type": "mirage_server",
                "tag": "srv",
                "listen": "0.0.0.0",
                "port": 443,
                "password": "samepassword123456",
                "users": [{ "name": "alice", "password": "samepassword123456" }]
            }],
            "outbounds": [{ "type": "direct", "tag": "direct" }],
            "routing": { "default_outbound": "direct", "rules": [] }
        })).unwrap();
        let hard_errs = dup_cfg.user_hard_errors();
        assert_eq!(hard_errs.len(), 1);
        assert!(hard_errs[0].zh.contains("password 与 `default` 重复"));
        assert!(hard_errs[0].en.contains("password duplicates `default`"));
        assert!(hard_errs[0].en.contains("authentication crosstalk"));
        assert!(hard_errs[0].en.is_ascii(), "en 必须是纯 ASCII: {}", hard_errs[0].en);

        // 5. 循环引用双语检查
        let cycle_cfg = r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "type": "mirage",
                    "tag": "node-a",
                    "server": "203.0.113.20",
                    "server_port": 443,
                    "password": "pass",
                    "camouflage_host": "example.com",
                    "underlying": "grp-a"
                },
                {
                    "type": "urltest",
                    "tag": "grp-a",
                    "outbounds": ["node-a"]
                }
            ],
            "routing": { "default_outbound": "grp-a", "rules": [] }
        }"#;
        let (_, cycle_issues) = Config::parse_with_diagnostics(cycle_cfg).unwrap();
        let cyc = cycle_issues.iter().find(|i| i.zh.contains("循环引用")).expect("应检测出环");
        assert!(cyc.zh.contains("node-a → grp-a → node-a"));
        assert!(cyc.en.contains("cyclic reference found in outbounds: node-a -> grp-a -> node-a"));
        assert!(cyc.en.is_ascii(), "en 必须是纯 ASCII: {}", cyc.en);

        // 6. Issue trait 行为验证: Display 与 Deref 为 zh, JSON 序列化为中文字符串
        let test_issue = Issue::new("中文提示", "english hint");
        assert_eq!(test_issue.to_string(), "中文提示");
        assert_eq!(&*test_issue, "中文提示");
        assert!(test_issue.contains("中文"));
        let json_val = serde_json::to_value(&test_issue).unwrap();
        assert_eq!(json_val, serde_json::json!("中文提示"));

        // 7. 静态校验: 校验本文件源码中所有 Issue::new 的第二个参数 (en) 均为纯 ASCII
        let src_code = include_str!("config.rs");
        let mut idx = 0;
        let mut count = 0;
        while let Some(pos) = src_code[idx..].find("Issue::new(") {
            let start = idx + pos + "Issue::new(".len();
            let mut depth = 0;
            let mut in_quote = false;
            let mut escape = false;
            let mut end = None;
            for (i, ch) in src_code[start..].char_indices() {
                if escape {
                    escape = false;
                    continue;
                }
                if ch == '\\' {
                    escape = true;
                    continue;
                }
                if ch == '"' {
                    in_quote = !in_quote;
                    continue;
                }
                if !in_quote {
                    if ch == '(' {
                        depth += 1;
                    } else if ch == ')' {
                        if depth == 0 {
                            end = Some(start + i);
                            break;
                        } else {
                            depth -= 1;
                        }
                    }
                }
            }
            if let Some(e) = end {
                let args = &src_code[start..e];
                let mut d = 0;
                let mut q = false;
                let mut esc = false;
                let mut comma = None;
                for (i, ch) in args.char_indices() {
                    if esc {
                        esc = false;
                        continue;
                    }
                    if ch == '\\' {
                        esc = true;
                        continue;
                    }
                    if ch == '"' {
                        q = !q;
                        continue;
                    }
                    if !q {
                        if ch == '(' {
                            d += 1;
                        } else if ch == ')' {
                            d -= 1;
                        } else if ch == ',' && d == 0 {
                            comma = Some(i);
                            break;
                        }
                    }
                }
                if let Some(c) = comma {
                    let en_arg = args[c + 1..].trim();
                    assert!(
                        en_arg.is_ascii(),
                        "Issue::new 的 en 参数必须纯 ASCII: {en_arg}"
                    );
                    count += 1;
                }
                idx = e + 1;
            } else {
                break;
            }
        }
        assert!(count >= 80, "应检测到至少 80 处 Issue::new, 实际: {count}");
    }
}
