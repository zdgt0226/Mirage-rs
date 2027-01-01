//! `mirage init`: 由二进制自身用 serde 构建并校验初始配置 (取代 install.sh 里 bash 拼 JSON)。
//!
//! 设计要点:
//! - 所有字符串经 `serde_json` 序列化, 天然免疫引号/换行/反斜杠导致的 JSON 破损与注入;
//! - 口令/token/入站认证只经环境变量传入 (`MIRAGE_INIT_PASSWORD` / `MIRAGE_INIT_GUI_TOKEN` /
//!   `MIRAGE_INIT_INBOUND_AUTH=user:pass`), 不进 argv, `ps` 不可见;
//! - 出站 / 规则 / 上游等复杂片段经 JSON 文件传入, 逐项校验 tag 唯一与类型;
//! - 写盘前走与 `mirage check` 同一套 `Config::parse_with_diagnostics` 闸门, 有问题拒绝落盘;
//! - 落盘恒 0600 + 原子 rename, 已存在文件须 `--force` 并自动备份 `.bak`;
//! - 新装服务端默认开启 `tuning.cap_negotiation` (Class 1 能力协商, tls_padding / AES-256-GCM /
//!   空闲 reap 对齐均在加密信道内自动协商, 无需写静态 `tls_padding`), 小内存机型自动套 `low_*` 档位。

use clap::{ArgAction, Args};
use serde_json::{json, Map, Value};
use std::path::Path;

#[derive(Args, Debug, Clone)]
pub struct InitArgs {
    /// 生成角色
    #[arg(long, value_parser = ["server", "client", "lite-server", "lite-client"])]
    pub role: String,
    /// 输出路径 (缺省写 stdout)
    #[arg(short, long)]
    pub output: Option<String>,
    /// 目标已存在时覆盖 (自动备份为 `<path>.bak`)
    #[arg(long)]
    pub force: bool,
    /// 跳过写盘前的 `check` 闸门 (不推荐)
    #[arg(long)]
    pub skip_check: bool,
    /// 机型档位: auto 按内存探测 (<=256MiB 自动套 low_memory+low_end)
    #[arg(long, default_value = "auto", value_parser = ["auto", "standard", "low-end"])]
    pub profile: String,
    #[arg(long, default_value = "info", value_parser = ["trace", "debug", "info", "warn", "error"])]
    pub log_level: String,
    #[arg(long, default_value = "/etc/mirage-rs")]
    pub etc_dir: String,
    #[arg(long, default_value = "/var/lib/mirage-rs")]
    pub state_dir: String,
    #[arg(long, default_value = "/var/log/mirage-rs")]
    pub log_dir: String,

    /// 监听地址 (server / lite-server / lite-client 本地入站)
    #[arg(long)]
    pub listen: Option<String>,
    /// 监听端口 (server / lite-server / lite-client 本地入站)
    #[arg(long)]
    pub port: Option<u16>,
    /// 伪装域名 (SNI / camouflage_host)
    #[arg(long)]
    pub camouflage_host: Option<String>,
    /// 开启前向保密 PFS (两端必须一致)
    #[arg(long)]
    pub pfs: bool,
    #[arg(long)]
    pub brutal_rate_mbps: Option<u64>,
    /// 服务端 Class 1 能力协商 (默认开; 关闭则回落 proto_ver 0x01)
    #[arg(long, default_value_t = true, action = ArgAction::Set)]
    pub cap_negotiation: bool,
    #[arg(long)]
    pub max_connections_per_user: Option<usize>,

    /// 启用 Web 看板
    #[arg(long)]
    pub gui: bool,
    #[arg(long, default_value = "127.0.0.1:9090")]
    pub gui_listen: String,

    /// 默认出站 tag (server 默认 direct; client custom 路由默认 proxy)
    #[arg(long)]
    pub default_outbound: Option<String>,
    /// 额外出站 JSON 数组文件 (server: 上游出站, 须含唯一 tag)
    #[arg(long)]
    pub outbounds_file: Option<String>,
    /// 分流规则 JSON 数组文件 (server / client custom)
    #[arg(long)]
    pub rules_file: Option<String>,
    /// lite-server 上游 JSON 对象文件
    #[arg(long)]
    pub upstream_file: Option<String>,

    /// 客户端: 服务端地址
    #[arg(long)]
    pub server: Option<String>,
    #[arg(long)]
    pub server_port: Option<u16>,
    #[arg(long)]
    pub pool_size: Option<usize>,
    /// 客户端: 路由预设
    #[arg(long, default_value = "cn", value_parser = ["cn", "global", "none", "custom"])]
    pub routing: String,
    #[arg(long)]
    pub udp_mux: bool,
    /// 客户端: 透明网关模式 (transparent + dns + fake-IP)
    #[arg(long)]
    pub gateway: bool,
    #[arg(long, default_value_t = 12345)]
    pub transparent_port: u16,
    #[arg(long)]
    pub lan_iface: Option<String>,
    #[arg(long)]
    pub proxy_local: bool,
    #[arg(long)]
    pub dns_hijack: bool,
    #[arg(long, default_value = "0.0.0.0")]
    pub dns_listen: String,
    #[arg(long, default_value_t = 53)]
    pub dns_port: u16,
    #[arg(long, default_value = "198.18.0.0/15")]
    pub fakeip_range: String,
    /// 直连(国内) DNS, 可重复; 缺省 223.5.5.5 + 114.114.114.114
    #[arg(long, action = ArgAction::Append)]
    pub direct_dns: Vec<String>,
    #[arg(long, default_value = "8.8.8.8")]
    pub remote_dns: String,
    #[arg(long)]
    pub client_hello_template: Option<String>,
    #[arg(long)]
    pub log_rotate_mb: Option<u64>,
    #[arg(long)]
    pub log_keep_archives: Option<usize>,
}

/// 经环境变量传入的机密项。
#[derive(Debug, Clone, Default)]
pub struct Secrets {
    pub password: Option<String>,
    pub gui_token: Option<String>,
    /// `user:pass`
    pub inbound_auth: Option<String>,
}

impl Secrets {
    pub fn from_env() -> Self {
        let get = |k: &str| std::env::var(k).ok().filter(|v| !v.is_empty());
        Secrets {
            password: get("MIRAGE_INIT_PASSWORD"),
            gui_token: get("MIRAGE_INIT_GUI_TOKEN"),
            inbound_auth: get("MIRAGE_INIT_INBOUND_AUTH"),
        }
    }
}

/// 文件载入的复杂片段。
#[derive(Debug, Clone, Default)]
pub struct Extras {
    pub outbounds: Vec<Value>,
    pub rules: Vec<Value>,
    pub upstream: Option<Value>,
}

fn load_json_file(path: &str, what: &str) -> Result<Value, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("读取 {what} 文件 {path} 失败: {e}"))?;
    serde_json::from_str(&raw).map_err(|e| format!("{what} 文件 {path} 不是合法 JSON: {e}"))
}

fn load_array(path: &Option<String>, what: &str) -> Result<Vec<Value>, String> {
    match path {
        None => Ok(Vec::new()),
        Some(p) => match load_json_file(p, what)? {
            Value::Array(a) => Ok(a),
            _ => Err(format!("{what} 文件 {p} 顶层必须是 JSON 数组")),
        },
    }
}

fn load_extras(a: &InitArgs) -> Result<Extras, String> {
    let upstream = match &a.upstream_file {
        None => None,
        Some(p) => match load_json_file(p, "upstream")? {
            v @ Value::Object(_) => Some(v),
            _ => return Err(format!("upstream 文件 {p} 顶层必须是 JSON 对象")),
        },
    };
    Ok(Extras {
        outbounds: load_array(&a.outbounds_file, "outbounds")?,
        rules: load_array(&a.rules_file, "rules")?,
        upstream,
    })
}

/// 小内存机型判定: MemTotal <= 256MiB。
pub fn is_low_mem_kib(mem_total_kib: u64) -> bool {
    mem_total_kib > 0 && mem_total_kib <= 256 * 1024
}

fn detect_mem_kib() -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/meminfo").ok()?;
    raw.lines()
        .find_map(|l| l.strip_prefix("MemTotal:"))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|n| n.parse().ok())
}

fn low_end_selected(a: &InitArgs, mem_kib: Option<u64>) -> bool {
    match a.profile.as_str() {
        "low-end" => true,
        "standard" => false,
        _ => mem_kib.is_some_and(is_low_mem_kib),
    }
}

fn is_ip_literal(s: &str) -> bool {
    s.parse::<std::net::IpAddr>().is_ok()
}

fn need<'a, T>(v: &'a Option<T>, flag: &str) -> Result<&'a T, String> {
    v.as_ref().ok_or_else(|| format!("缺少必需参数 {flag}"))
}

fn need_password(s: &Secrets) -> Result<&str, String> {
    s.password
        .as_deref()
        .ok_or_else(|| "缺少环境变量 MIRAGE_INIT_PASSWORD (口令不经命令行传入)".to_string())
}

fn gui_obj(a: &InitArgs, s: &Secrets, stats_file: &str) -> Value {
    let mut g = Map::new();
    g.insert("enabled".into(), json!(a.gui));
    g.insert("listen".into(), json!(a.gui_listen));
    if let Some(t) = &s.gui_token {
        g.insert("token".into(), json!(t));
    }
    g.insert("stats_persist_path".into(), json!(format!("{}/{}", a.state_dir, stats_file)));
    Value::Object(g)
}

fn check_outbound_tags(extra: &[Value], reserved: &[&str]) -> Result<(), String> {
    let mut seen: Vec<String> = reserved.iter().map(|s| s.to_string()).collect();
    for (i, ob) in extra.iter().enumerate() {
        let tag = ob
            .get("tag")
            .and_then(|t| t.as_str())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| format!("outbounds[{i}] 缺少非空字符串 tag"))?;
        if seen.iter().any(|x| x == tag) {
            return Err(format!("出站 tag `{tag}` 重复或与内置 tag 冲突"));
        }
        seen.push(tag.to_string());
    }
    Ok(())
}

fn apply_profile_tuning(tuning: &mut Map<String, Value>, low: bool) {
    if low {
        tuning.insert("low_memory".into(), json!(true));
        tuning.insert("low_end".into(), json!(true));
    }
}

pub fn build_server(a: &InitArgs, s: &Secrets, x: &Extras, mem_kib: Option<u64>) -> Result<Value, String> {
    let pwd = need_password(s)?;
    let sni = need(&a.camouflage_host, "--camouflage-host")?;
    check_outbound_tags(&x.outbounds, &["direct"])?;

    let mut inbound = Map::new();
    inbound.insert("type".into(), json!("mirage_server"));
    inbound.insert("tag".into(), json!("mirage-in"));
    inbound.insert("listen".into(), json!(a.listen.as_deref().unwrap_or("0.0.0.0")));
    inbound.insert("port".into(), json!(a.port.unwrap_or(443)));
    inbound.insert("password".into(), json!(pwd));
    inbound.insert("camouflage_host".into(), json!(sni));
    if let Some(r) = a.brutal_rate_mbps.filter(|r| *r > 0) {
        inbound.insert("brutal_rate_mbps".into(), json!(r));
    }
    if a.pfs {
        inbound.insert("pfs".into(), json!(true));
    }

    let mut outbounds = vec![json!({ "type": "direct", "tag": "direct" })];
    outbounds.extend(x.outbounds.iter().cloned());

    let mut tuning = Map::new();
    tuning.insert("geodata_dir".into(), json!(format!("{}/geosite", a.etc_dir)));
    // 审计 P1: 多用户公网服务端默认封私网目标, 防认证客户端借机跳向内网。
    tuning.insert("block_private_targets".into(), json!(true));
    if a.cap_negotiation {
        tuning.insert("cap_negotiation".into(), json!(true));
    }
    if let Some(n) = a.max_connections_per_user {
        tuning.insert("max_connections_per_user".into(), json!(n));
    }
    apply_profile_tuning(&mut tuning, low_end_selected(a, mem_kib));

    Ok(json!({
        "schema_version": 1,
        "log_level": a.log_level,
        "log_file": a.log_file_for("server"),
        "inbounds": [Value::Object(inbound)],
        "outbounds": outbounds,
        "gui": gui_obj(a, s, "stats_server.json"),
        "routing": {
            "default_outbound": a.default_outbound.as_deref().unwrap_or("direct"),
            "rules": x.rules,
        },
        "tuning": Value::Object(tuning),
    }))
}

fn routing_for_client(a: &InitArgs, x: &Extras) -> Result<Value, String> {
    let lan = json!({
        "outbound": "direct",
        "ip_cidr": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"],
    });
    Ok(match a.routing.as_str() {
        "cn" => json!({
            "default_outbound": "proxy",
            "rules": [
                lan,
                { "outbound": "direct", "geosite": ["cn", "apple-cn", "google-cn", "microsoft-cn"] },
                { "outbound": "direct", "geoip": ["cn"] },
            ],
        }),
        "global" => json!({ "default_outbound": "proxy", "rules": [lan] }),
        "none" => json!({ "default_outbound": "proxy", "rules": [] }),
        "custom" => {
            if x.rules.is_empty() {
                return Err("--routing custom 需要 --rules-file 提供至少一条规则".into());
            }
            json!({
                "default_outbound": a.default_outbound.as_deref().unwrap_or("proxy"),
                "rules": x.rules,
            })
        }
        other => return Err(format!("未知路由预设 {other}")),
    })
}

pub fn build_client(a: &InitArgs, s: &Secrets, x: &Extras, mem_kib: Option<u64>) -> Result<Value, String> {
    let pwd = need_password(s)?;
    let server = need(&a.server, "--server")?;
    let sport = *need(&a.server_port, "--server-port")?;
    let sni = need(&a.camouflage_host, "--camouflage-host")?;
    let listen = a.listen.as_deref().unwrap_or("127.0.0.1");
    let port = a.port.unwrap_or(1080);

    let mut mixed = Map::new();
    mixed.insert("type".into(), json!("mixed"));
    mixed.insert("tag".into(), json!("mixed-in"));
    mixed.insert("listen".into(), json!(listen));
    mixed.insert("port".into(), json!(port));
    if let Some(auth) = &s.inbound_auth {
        let (u, p) = auth
            .split_once(':')
            .filter(|(u, p)| !u.is_empty() && !p.is_empty())
            .ok_or("MIRAGE_INIT_INBOUND_AUTH 格式应为 user:pass")?;
        mixed.insert("auth".into(), json!({ "username": u, "password": p }));
    }
    let mut inbounds = vec![Value::Object(mixed)];

    let mut proxy = Map::new();
    proxy.insert("type".into(), json!("mirage"));
    proxy.insert("tag".into(), json!("proxy"));
    proxy.insert("server".into(), json!(server));
    proxy.insert("server_port".into(), json!(sport));
    proxy.insert("password".into(), json!(pwd));
    proxy.insert("camouflage_host".into(), json!(sni));
    proxy.insert("pool_size".into(), json!(a.pool_size.unwrap_or(50)));
    if a.pfs {
        proxy.insert("pfs".into(), json!(true));
    }

    let mut root = Map::new();
    root.insert("schema_version".into(), json!(1));
    root.insert("log_level".into(), json!(a.log_level));
    root.insert("log_file".into(), json!(a.log_file_for("client")));
    if let Some(mb) = a.log_rotate_mb {
        root.insert("log_rotate_mb".into(), json!(mb));
    }
    if let Some(n) = a.log_keep_archives {
        root.insert("log_keep_archives".into(), json!(n));
    }
    if let Some(t) = &a.client_hello_template {
        root.insert("client_hello_template".into(), json!(t));
    }

    let mut advanced_dns = None;
    if a.gateway {
        let iface = need(&a.lan_iface, "--lan-iface")?;
        inbounds.push(json!({
            "type": "transparent", "tag": "transparent-in", "listen": "0.0.0.0",
            "port": a.transparent_port, "interface": iface,
            "proxy_local": a.proxy_local, "dns_hijack": a.dns_hijack,
        }));
        inbounds.push(json!({
            "type": "dns", "tag": "dns-in", "listen": a.dns_listen, "port": a.dns_port,
        }));
        let directs: Vec<String> = if a.direct_dns.is_empty() {
            vec!["223.5.5.5".into(), "114.114.114.114".into()]
        } else {
            a.direct_dns.clone()
        };
        let mut resolvers: Vec<Value> = directs
            .iter()
            .map(|d| json!({ "tag": "direct", "address": d }))
            .collect();
        resolvers.push(json!({ "tag": "remote", "address": a.remote_dns, "via": "proxy" }));
        let mut fakeip = Map::new();
        fakeip.insert("enabled".into(), json!(true));
        fakeip.insert("inet4_range".into(), json!(a.fakeip_range));
        fakeip.insert("persist_path".into(), json!(format!("{}/fakeip.cache", a.state_dir)));
        // 网关本机流量走代理且服务端是域名: 排除其 fake-IP, 防 DNS 自环死锁 (审计 P1)。
        if a.proxy_local && !is_ip_literal(server) {
            fakeip.insert("exclude".into(), json!({ "domain_suffix": [server] }));
        }
        advanced_dns = Some(json!({
            "resolvers": resolvers,
            "fakeip": Value::Object(fakeip),
            "auto_classify": { "enabled": true },
            "cache": { "enabled": true, "max_entries": 10000 },
        }));
    }
    root.insert("inbounds".into(), Value::Array(inbounds));
    root.insert(
        "outbounds".into(),
        json!([
            Value::Object(proxy),
            { "type": "direct", "tag": "direct" },
            { "type": "block", "tag": "block" },
        ]),
    );
    root.insert("gui".into(), gui_obj(a, s, "stats_client.json"));
    root.insert("routing".into(), routing_for_client(a, x)?);
    if let Some(d) = advanced_dns {
        root.insert("advanced_dns".into(), d);
    }

    let mut tuning = Map::new();
    tuning.insert("ebpf_mode".into(), json!("auto"));
    tuning.insert("udp_mux".into(), json!(a.udp_mux));
    tuning.insert("geodata_dir".into(), json!(format!("{}/geosite", a.etc_dir)));
    tuning.insert(
        "geo_sources".into(),
        json!([
            { "name": "geosite", "kind": "geosite", "via": "proxy",
              "url": "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat" },
            { "name": "geoip", "kind": "geoip", "via": "proxy",
              "url": "https://github.com/v2fly/geoip/releases/latest/download/geoip.dat" },
        ]),
    );
    apply_profile_tuning(&mut tuning, low_end_selected(a, mem_kib));
    root.insert("tuning".into(), Value::Object(tuning));
    Ok(Value::Object(root))
}

pub fn build_lite_server(a: &InitArgs, s: &Secrets, x: &Extras) -> Result<Value, String> {
    let pwd = need_password(s)?;
    let sni = need(&a.camouflage_host, "--camouflage-host")?;
    let mut m = Map::new();
    m.insert("listen".into(), json!(a.listen.as_deref().unwrap_or("0.0.0.0")));
    m.insert("port".into(), json!(a.port.unwrap_or(443)));
    m.insert("password".into(), json!(pwd));
    m.insert("sni".into(), json!(sni));
    m.insert("auth_ts_tolerance_secs".into(), json!(60));
    m.insert("log_level".into(), json!(a.log_level));
    if let Some(u) = &x.upstream {
        m.insert("upstream".into(), u.clone());
    }
    if let Some(r) = a.brutal_rate_mbps.filter(|r| *r > 0) {
        m.insert("brutal_rate_mbps".into(), json!(r));
    }
    if a.pfs {
        m.insert("pfs".into(), json!(true));
    }
    Ok(Value::Object(m))
}

pub fn build_lite_client(a: &InitArgs, s: &Secrets) -> Result<Value, String> {
    let pwd = need_password(s)?;
    let server = need(&a.server, "--server")?;
    let sport = *need(&a.server_port, "--server-port")?;
    let sni = need(&a.camouflage_host, "--camouflage-host")?;
    let mut m = Map::new();
    m.insert("listen".into(), json!(a.listen.as_deref().unwrap_or("127.0.0.1")));
    m.insert("port".into(), json!(a.port.unwrap_or(1080)));
    m.insert("server".into(), json!(server));
    m.insert("server_port".into(), json!(sport));
    m.insert("password".into(), json!(pwd));
    m.insert("sni".into(), json!(sni));
    m.insert("pool_size".into(), json!(a.pool_size.unwrap_or(4)));
    m.insert("log_level".into(), json!(a.log_level));
    if let Some(auth) = &s.inbound_auth {
        let (u, p) = auth
            .split_once(':')
            .filter(|(u, p)| !u.is_empty() && !p.is_empty())
            .ok_or("MIRAGE_INIT_INBOUND_AUTH 格式应为 user:pass")?;
        m.insert("auth".into(), json!({ "username": u, "password": p }));
    }
    if a.pfs {
        m.insert("pfs".into(), json!(true));
    }
    Ok(Value::Object(m))
}

impl InitArgs {
    fn log_file_for(&self, role: &str) -> String {
        format!("{}/{}.log", self.log_dir, role)
    }
}

/// 构建 + 校验 (纯函数, 便于单测)。返回 (渲染文本, 警告列表)。
pub fn build_and_validate(
    a: &InitArgs,
    s: &Secrets,
    x: &Extras,
    mem_kib: Option<u64>,
) -> Result<(String, Vec<String>), String> {
    let value = match a.role.as_str() {
        "server" => build_server(a, s, x, mem_kib)?,
        "client" => build_client(a, s, x, mem_kib)?,
        "lite-server" => build_lite_server(a, s, x)?,
        "lite-client" => build_lite_client(a, s)?,
        other => return Err(format!("未知角色 {other}")),
    };
    let rendered = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())? + "\n";

    let mut warnings = Vec::new();
    if !a.skip_check {
        match a.role.as_str() {
            "server" | "client" => {
                let (cfg, issues) = mirage_rs::config::Config::parse_with_diagnostics(&rendered)
                    .map_err(|e| format!("生成的配置未通过解析 (内部错误, 请反馈): {e}"))?;
                if !issues.is_empty() {
                    let list: Vec<String> = issues.iter().map(|i| format!("  · {i}")).collect();
                    return Err(format!("生成的配置存在 {} 个问题, 拒绝落盘:\n{}", issues.len(), list.join("\n")));
                }
                warnings.extend(cfg.weak_password_warnings().into_iter().map(|w| w.to_string()));
                warnings.extend(cfg.server_routing_warnings().into_iter().map(|w| w.to_string()));
            }
            "lite-server" => {
                serde_json::from_value::<mirage_rs::lite::LiteServerConfig>(value.clone())
                    .map_err(|e| format!("lite-server 配置校验失败: {e}"))?;
            }
            _ => {
                serde_json::from_value::<mirage_rs::lite::LiteClientConfig>(value.clone())
                    .map_err(|e| format!("lite-client 配置校验失败: {e}"))?;
            }
        }
    }
    Ok((rendered, warnings))
}

fn write_new_0600(path: &Path, content: &str) -> Result<(), String> {
    use std::io::Write;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建目录 {} 失败: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp).map_err(|e| format!("写临时文件 {} 失败: {e}", tmp.display()))?;
    f.write_all(content.as_bytes()).and_then(|_| f.sync_all()).map_err(|e| format!("写入失败: {e}"))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        format!("重命名到 {} 失败: {e}", path.display())
    })
}

pub fn run(a: &InitArgs) -> i32 {
    let secrets = Secrets::from_env();
    let extras = match load_extras(a) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };
    let mem = detect_mem_kib();
    let (rendered, warnings) = match build_and_validate(a, &secrets, &extras, mem) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };
    for w in &warnings {
        eprintln!("  ⚠️  {w}");
    }

    let Some(out) = &a.output else {
        print!("{rendered}");
        return 0;
    };
    let path = Path::new(out);
    if path.exists() {
        if !a.force {
            eprintln!("✗ {out} 已存在 (加 --force 覆盖, 原文件会备份为 {out}.bak)");
            return 1;
        }
        let original = std::fs::read_to_string(path).unwrap_or_default();
        if let Err(e) = super::atomic_write_config(out, &original, &rendered) {
            eprintln!("✗ {e}");
            return 1;
        }
    } else if let Err(e) = write_new_0600(path, &rendered) {
        eprintln!("✗ {e}");
        return 1;
    }
    let low = matches!(a.role.as_str(), "server" | "client") && low_end_selected(a, mem);
    eprintln!(
        "✓ 已生成 {} 配置: {out} (0600{})",
        a.role,
        if low { ", 已按小内存机型套用 low_memory + low_end" } else { "" }
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser, Debug)]
    struct Wrap {
        #[command(flatten)]
        a: InitArgs,
    }

    fn args(extra: &[&str]) -> InitArgs {
        let mut v = vec!["init"];
        v.extend_from_slice(extra);
        Wrap::parse_from(v).a
    }

    fn secrets() -> Secrets {
        Secrets { password: Some("p@ss\"word\\with\nspecial-chars-0123".into()), ..Default::default() }
    }

    fn tuning(v: &Value) -> &Value {
        &v["tuning"]
    }

    #[test]
    fn server_defaults_pass_check_and_enable_cap_negotiation() {
        let a = args(&["--role", "server", "--camouflage-host", "www.example.com"]);
        let (txt, _) = build_and_validate(&a, &secrets(), &Extras::default(), Some(2_000_000)).unwrap();
        let v: Value = serde_json::from_str(&txt).unwrap();
        assert_eq!(tuning(&v)["cap_negotiation"], json!(true));
        assert_eq!(tuning(&v)["block_private_targets"], json!(true));
        assert!(tuning(&v).get("tls_padding").is_none(), "padding 由能力协商动态开启, 不写静态开关");
        assert!(tuning(&v).get("low_end").is_none());
        // 特殊字符口令完整往返
        assert_eq!(v["inbounds"][0]["password"], json!("p@ss\"word\\with\nspecial-chars-0123"));
    }

    #[test]
    fn server_cap_negotiation_can_be_disabled_and_low_mem_auto() {
        let a = args(&["--role", "server", "--camouflage-host", "www.example.com", "--cap-negotiation", "false"]);
        let (txt, _) = build_and_validate(&a, &secrets(), &Extras::default(), Some(128 * 1024)).unwrap();
        let v: Value = serde_json::from_str(&txt).unwrap();
        assert!(tuning(&v).get("cap_negotiation").is_none());
        assert_eq!(tuning(&v)["low_memory"], json!(true));
        assert_eq!(tuning(&v)["low_end"], json!(true));
    }

    #[test]
    fn server_extras_tags_checked() {
        let a = args(&["--role", "server", "--camouflage-host", "www.example.com"]);
        let dup = Extras { outbounds: vec![json!({"type":"direct","tag":"direct"})], ..Default::default() };
        assert!(build_and_validate(&a, &secrets(), &dup, None).is_err());
        let notag = Extras { outbounds: vec![json!({"type":"block"})], ..Default::default() };
        assert!(build_and_validate(&a, &secrets(), &notag, None).is_err());
    }

    #[test]
    fn missing_password_is_rejected() {
        let a = args(&["--role", "server", "--camouflage-host", "www.example.com"]);
        assert!(build_and_validate(&a, &Secrets::default(), &Extras::default(), None).is_err());
    }

    #[test]
    fn client_presets_and_gateway_pass_check() {
        for preset in ["cn", "global", "none"] {
            let a = args(&[
                "--role", "client", "--server", "203.0.113.10", "--server-port", "443",
                "--camouflage-host", "www.example.com", "--routing", preset, "--udp-mux",
            ]);
            build_and_validate(&a, &secrets(), &Extras::default(), None).unwrap();
        }
        let a = args(&[
            "--role", "client", "--server", "vpn.example.com", "--server-port", "443",
            "--camouflage-host", "www.example.com", "--gateway", "--lan-iface", "eth0", "--proxy-local",
        ]);
        let (txt, _) = build_and_validate(&a, &secrets(), &Extras::default(), None).unwrap();
        let v: Value = serde_json::from_str(&txt).unwrap();
        assert_eq!(v["inbounds"].as_array().unwrap().len(), 3);
        assert_eq!(v["advanced_dns"]["fakeip"]["exclude"]["domain_suffix"][0], json!("vpn.example.com"));
    }

    #[test]
    fn client_custom_requires_rules_and_inbound_auth_parsed() {
        let a = args(&[
            "--role", "client", "--server", "203.0.113.10", "--server-port", "443",
            "--camouflage-host", "www.example.com", "--routing", "custom", "--listen", "0.0.0.0",
        ]);
        assert!(build_and_validate(&a, &secrets(), &Extras::default(), None).is_err());
        let x = Extras { rules: vec![json!({"outbound":"direct","geoip":["cn"]})], ..Default::default() };
        let mut s = secrets();
        s.inbound_auth = Some("mirage:pa:ss".into());
        let (txt, _) = build_and_validate(&a, &s, &x, None).unwrap();
        let v: Value = serde_json::from_str(&txt).unwrap();
        assert_eq!(v["inbounds"][0]["auth"]["password"], json!("pa:ss"));
        s.inbound_auth = Some("nocolon".into());
        assert!(build_and_validate(&a, &s, &x, None).is_err());
    }

    #[test]
    fn lite_roles_validate() {
        let a = args(&["--role", "lite-server", "--camouflage-host", "www.example.com", "--pfs"]);
        build_and_validate(&a, &secrets(), &Extras::default(), None).unwrap();
        let a = args(&[
            "--role", "lite-client", "--server", "203.0.113.10", "--server-port", "443",
            "--camouflage-host", "www.example.com",
        ]);
        build_and_validate(&a, &secrets(), &Extras::default(), None).unwrap();
    }

    #[test]
    fn low_mem_threshold() {
        assert!(is_low_mem_kib(256 * 1024));
        assert!(!is_low_mem_kib(256 * 1024 + 1));
        assert!(!is_low_mem_kib(0));
    }
}
