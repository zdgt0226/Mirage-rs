#![cfg_attr(not(target_os = "linux"), allow(dead_code))]
//! 内置系统服务管理 (`mirage service`): 统一支持 systemd / OpenRC / init.d。
//!
//! 设计目标:
//! - 零新增第三方依赖 (纯 `std::process::Command` + `std::fs`, 不增大 headless 体积);
//! - 严格防注入: 所有外部命令仅通过 argv 数组传参 (禁用 `sh -c`), 严格校验服务名与路径;
//! - 与 `install.sh` 的服务命名、日志目录 (`/var/log/mirage-rs`)、PID 文件与 unit/脚本约定对齐;
//! - 提供启停、开机自启、状态总览、日志追踪、**启动错误检索与根因诊断**、服务安装/卸载。

use clap::Subcommand;
use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader};
#[cfg(target_os = "linux")]
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};
#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
const DEFAULT_LOG_DIR: &str = "/var/log/mirage-rs";
#[cfg(target_os = "linux")]
const DEFAULT_STATE_DIR: &str = "/etc/mirage-rs";
#[cfg(target_os = "linux")]
const SYSTEMD_UNIT_DIR: &str = "/etc/systemd/system";
#[cfg(target_os = "linux")]
const INITD_DIR: &str = "/etc/init.d";

/// 与 `install.sh` 对齐的默认服务候选名（按常见优先级排序）。
#[cfg(target_os = "linux")]
const KNOWN_SERVICES: &[&str] = &[
    "mirage-rs-server",
    "mirage-rs-client",
    "mirage-rs-lite-server",
    "mirage-rs-lite-client",
    "mirage-rs-server-v15",
    "mirage-server",
    "mirage-client",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitSystem {
    Systemd,
    OpenRc,
    Initd,
}

impl InitSystem {
    pub fn as_str(self) -> &'static str {
        match self {
            InitSystem::Systemd => "systemd",
            InitSystem::OpenRc => "openrc",
            InitSystem::Initd => "initd",
        }
    }

    pub fn from_arg(s: &str) -> Result<Option<Self>, String> {
        match s {
            "auto" => Ok(None),
            "systemd" => Ok(Some(InitSystem::Systemd)),
            "openrc" => Ok(Some(InitSystem::OpenRc)),
            "initd" => Ok(Some(InitSystem::Initd)),
            other => Err(format!("不支持的 init 类型: {other} (可选: auto/systemd/openrc/initd)")),
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum ServiceAction {
    /// 查询服务状态 (未指定 --name 时列出全部已发现的 mirage 服务)
    Status,
    /// 启动服务 (若启动失败自动检索启动错误并输出排障建议)
    Start,
    /// 停止服务
    Stop,
    /// 重启服务 (若重启失败自动检索启动错误并输出排障建议)
    Restart,
    /// 启用开机自启
    Enable,
    /// 取消开机自启
    Disable,
    /// 查看服务运行日志
    Logs {
        /// 显示最近 N 行日志
        #[arg(short = 'l', long, default_value_t = 50)]
        lines: usize,
        /// 持续跟踪实时日志输出
        #[arg(short = 'f', long)]
        follow: bool,
    },
    /// 检索启动失败原因、退出状态、错误日志并输出排障建议
    Errors {
        /// 向上扫描最近 N 行日志
        #[arg(short = 'l', long, default_value_t = 200)]
        lines: usize,
    },
    /// 生成并安装 systemd / OpenRC / init.d 服务脚本
    Install {
        /// 服务角色: server / client / lite-server / lite-client
        #[arg(long, value_parser = ["server", "client", "lite-server", "lite-client"])]
        role: String,
        /// 配置文件路径
        #[arg(short = 'c', long)]
        config: String,
        /// mirage 二进制路径 (缺省取当前执行文件)
        #[arg(long)]
        bin: Option<String>,
        /// 工作目录 (缺省 /etc/mirage-rs)
        #[arg(long)]
        workdir: Option<String>,
        /// 安装后启用开机自启
        #[arg(long)]
        enable: bool,
        /// 安装后立即启动服务
        #[arg(long)]
        start: bool,
        /// 跳过安装前的配置文件内容校验
        #[arg(long)]
        skip_check: bool,
    },
    /// 停止、禁用并移除对应服务定义文件
    Uninstall,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunState {
    Running,
    Stopped,
    Failed,
    Unknown(String),
}

impl RunState {
    fn label(&self) -> String {
        match self {
            RunState::Running => "running".to_string(),
            RunState::Stopped => "stopped".to_string(),
            RunState::Failed => "failed".to_string(),
            RunState::Unknown(s) => s.clone(),
        }
    }

    fn icon(&self) -> &'static str {
        match self {
            RunState::Running => "●",
            RunState::Stopped => "○",
            RunState::Failed => "✗",
            RunState::Unknown(_) => "?",
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ServiceMeta {
    pub unit_path: Option<PathBuf>,
    pub config_path: Option<String>,
    pub log_path: Option<String>,
    pub role_hint: Option<String>,
}

#[derive(Debug, Clone)]
pub struct StatusSnapshot {
    pub name: String,
    pub state: RunState,
    pub sub_state: Option<String>,
    pub pid: Option<u32>,
    pub enabled: Option<bool>,
    pub exit_status: Option<String>,
    pub restarts: Option<String>,
    pub meta: ServiceMeta,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorReport {
    pub matched_lines: Vec<String>,
    pub hints: Vec<&'static str>,
}

/// 主入口：返回进程退出码。
pub fn run(init_arg: &str, name_arg: Option<&str>, action: &ServiceAction) -> i32 {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (init_arg, name_arg, action);
        eprintln!("✗ `mirage service` 面向 Linux init 系统 (systemd / OpenRC / init.d)，当前平台暂不支持。");
        return 1;
    }

    #[cfg(target_os = "linux")]
    {
        if let Some(n) = name_arg {
            if let Err(e) = validate_service_name(n) {
                eprintln!("✗ 非法服务名 `{n}`: {e}");
                return 1;
            }
        }

        let init = match resolve_init_system(init_arg) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("✗ {e}");
                return 1;
            }
        };

        match action {
            ServiceAction::Status => cmd_status(init, name_arg),
            ServiceAction::Start => cmd_lifecycle(init, name_arg, LifecycleOp::Start),
            ServiceAction::Stop => cmd_lifecycle(init, name_arg, LifecycleOp::Stop),
            ServiceAction::Restart => cmd_lifecycle(init, name_arg, LifecycleOp::Restart),
            ServiceAction::Enable => cmd_autostart(init, name_arg, true),
            ServiceAction::Disable => cmd_autostart(init, name_arg, false),
            ServiceAction::Logs { lines, follow } => cmd_logs(init, name_arg, *lines, *follow),
            ServiceAction::Errors { lines } => cmd_errors(init, name_arg, *lines),
            ServiceAction::Install {
                role,
                config,
                bin,
                workdir,
                enable,
                start,
                skip_check,
            } => cmd_install(
                init,
                name_arg,
                role,
                config,
                bin.as_deref(),
                workdir.as_deref(),
                *enable,
                *start,
                *skip_check,
            ),
            ServiceAction::Uninstall => cmd_uninstall(init, name_arg),
        }
    }
}

// ── 安全校验（纯函数） ────────────────────────────────────────────────────────

/// 严格校验服务名：仅允许 `[a-zA-Z0-9._-]`，长度 1..=64，禁止 `..` 与前导 `.`/`-`。
pub fn validate_service_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 64 {
        return Err("长度必须在 1..=64 之间");
    }
    if name.starts_with('-') || name.starts_with('.') || name.contains("..") {
        return Err("不能以 '-' 或 '.' 开头，且不能包含 '..'");
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("仅允许 ASCII 字母、数字及 '.', '_', '-'");
    }
    Ok(())
}

/// 校验写入 systemd unit / OpenRC / init.d 脚本的路径，阻断换行、控制字符与 shell 元字符注入。
pub fn validate_safe_path(path: &str) -> Result<(), &'static str> {
    if path.is_empty() || path.len() > 512 {
        return Err("路径长度必须在 1..=512 之间");
    }
    if path.bytes().any(|b| {
        b < 0x20
            || b == 0x7f
            || matches!(b, b'`' | b'$' | b'"' | b'\'' | b';' | b'|' | b'&' | b'\\' | b'<' | b'>' | b' ')
    }) {
        return Err("路径包含空白、控制字符或危险 shell 元字符");
    }
    Ok(())
}

// ── Init 系统探测 ─────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
fn resolve_init_system(init_arg: &str) -> Result<InitSystem, String> {
    if let Some(explicit) = InitSystem::from_arg(init_arg)? {
        return Ok(explicit);
    }
    detect_init_system().ok_or_else(|| {
        "未探测到支持的 init 系统 (systemd / OpenRC / init.d)；可用 --init 手动指定。".to_string()
    })
}

/// 探测当前宿主机 init 系统（优先级与 `install.sh` 一致: systemd > openrc > initd）。
#[cfg(target_os = "linux")]
pub fn detect_init_system() -> Option<InitSystem> {
    detect_init_with(
        Path::new("/run/systemd/system").is_dir(),
        command_exists("systemctl"),
        command_exists("rc-service")
            || command_exists("openrc-run")
            || Path::new("/sbin/openrc-run").exists(),
        Path::new(INITD_DIR).is_dir(),
    )
}

/// 纯函数探测规则，供单元测试覆盖全部分支。
pub fn detect_init_with(
    systemd_runtime_dir: bool,
    has_systemctl: bool,
    has_openrc: bool,
    has_initd_dir: bool,
) -> Option<InitSystem> {
    if systemd_runtime_dir && has_systemctl {
        Some(InitSystem::Systemd)
    } else if has_openrc {
        Some(InitSystem::OpenRc)
    } else if has_initd_dir {
        Some(InitSystem::Initd)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn command_exists(bin: &str) -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        let p = dir.join(bin);
        p.is_file() && is_executable(&p)
    })
}

#[cfg(target_os = "linux")]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(p)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

// ── 服务发现与 Unit/脚本解析 ──────────────────────────────────────────────────

#[cfg(target_os = "linux")]
fn unit_file_path(init: InitSystem, name: &str) -> PathBuf {
    match init {
        InitSystem::Systemd => PathBuf::from(SYSTEMD_UNIT_DIR).join(format!("{name}.service")),
        InitSystem::OpenRc | InitSystem::Initd => PathBuf::from(INITD_DIR).join(name),
    }
}

/// 扫描宿主机上已安装的 Mirage 服务（已知服务名优先 + 目录前缀 `mirage*` 自动发现）。
#[cfg(target_os = "linux")]
fn discover_services(init: InitSystem) -> Vec<String> {
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();

    for &cand in KNOWN_SERVICES {
        if unit_file_path(init, cand).exists() && seen.insert(cand.to_string()) {
            found.push(cand.to_string());
        }
    }

    let dir = match init {
        InitSystem::Systemd => Path::new(SYSTEMD_UNIT_DIR),
        InitSystem::OpenRc | InitSystem::Initd => Path::new(INITD_DIR),
    };
    if let Ok(entries) = fs::read_dir(dir) {
        let mut extras: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Some(s) = fname.to_str() else { continue };
            let name = match init {
                InitSystem::Systemd => s.strip_suffix(".service"),
                InitSystem::OpenRc | InitSystem::Initd => Some(s),
            };
            let Some(n) = name else { continue };
            if n.starts_with("mirage") && validate_service_name(n).is_ok() && !seen.contains(n) {
                extras.push(n.to_string());
            }
        }
        extras.sort();
        for e in extras {
            if seen.insert(e.clone()) {
                found.push(e);
            }
        }
    }

    found
}

/// 解析目标服务名：显式指定直接用；未指定时仅当恰好发现 1 个服务自动选中。
#[cfg(target_os = "linux")]
fn resolve_single_service(init: InitSystem, name_arg: Option<&str>) -> Result<String, String> {
    if let Some(n) = name_arg {
        return Ok(n.to_string());
    }
    let found = discover_services(init);
    match found.len() {
        0 => Err(format!(
            "在 {} 下未发现已安装的 mirage 服务。请使用 --name <服务名> 指定，或先执行 `mirage service install`。",
            init.as_str()
        )),
        1 => Ok(found.into_iter().next().unwrap()),
        _ => Err(format!(
            "检测到多个 mirage 服务 ({})，请用 --name <服务名> 指定操作对象。",
            found.join(", ")
        )),
    }
}

/// 从 systemd unit / OpenRC / init.d 文本中提取配置文件路径、日志文件路径与角色提示。
pub fn parse_service_meta(content: &str, unit_path: Option<PathBuf>) -> ServiceMeta {
    let mut meta = ServiceMeta {
        unit_path,
        ..Default::default()
    };
    let mut log_dir_var: Option<String> = None;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(v) = strip_kv(line, "LOG_DIR") {
            log_dir_var = Some(v);
        }
        if meta.log_path.is_none() {
            for key in ["output_log", "error_log", "LOGFILE"] {
                if let Some(mut v) = strip_kv(line, key) {
                    if let Some(ref ld) = log_dir_var {
                        v = v.replace("${LOG_DIR}", ld).replace("$LOG_DIR", ld);
                    }
                    if !v.contains('$') && !v.is_empty() {
                        meta.log_path = Some(v);
                        break;
                    }
                }
            }
        }
        for key in ["ExecStart", "command_args", "ARGS"] {
            if let Some(val) = strip_kv(line, key) {
                extract_args_meta(&val, &mut meta);
            }
        }
    }
    meta
}

fn strip_kv(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?;
    let rest = rest.trim_start();
    let val = rest.strip_prefix('=')?.trim();
    Some(val.trim_matches('"').trim_matches('\'').to_string())
}

fn extract_args_meta(args: &str, meta: &mut ServiceMeta) {
    let tokens: Vec<&str> = args.split_whitespace().collect();
    for (i, &tok) in tokens.iter().enumerate() {
        if meta.role_hint.is_none()
            && matches!(tok, "server" | "client" | "lite-server" | "lite-client")
        {
            meta.role_hint = Some(tok.to_string());
        }
        if meta.config_path.is_none() {
            if matches!(tok, "-c" | "--config") {
                if let Some(&next) = tokens.get(i + 1) {
                    meta.config_path = Some(next.trim_matches('"').trim_matches('\'').to_string());
                }
            } else if let Some(rest) = tok.strip_prefix("--config=") {
                meta.config_path = Some(rest.trim_matches('"').trim_matches('\'').to_string());
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn load_service_meta(init: InitSystem, name: &str) -> ServiceMeta {
    let path = unit_file_path(init, name);
    if let Ok(content) = fs::read_to_string(&path) {
        return parse_service_meta(&content, Some(path));
    }
    // systemd 兜底：部分系统将服务装在 /lib/systemd/system 或 /usr/lib/systemd/system
    if init == InitSystem::Systemd {
        for dir in ["/lib/systemd/system", "/usr/lib/systemd/system"] {
            let p = Path::new(dir).join(format!("{name}.service"));
            if let Ok(content) = fs::read_to_string(&p) {
                return parse_service_meta(&content, Some(p));
            }
        }
    }
    ServiceMeta::default()
}

/// 推算非 systemd 服务的日志路径：脚本声明 → 配置文件 `log_file` → `/var/log/mirage-rs/<role|name>.log`。
#[cfg(target_os = "linux")]
fn resolve_log_file_candidates(name: &str, meta: &ServiceMeta) -> Vec<PathBuf> {
    let mut cands = Vec::new();
    if let Some(ref lp) = meta.log_path {
        cands.push(PathBuf::from(lp));
    }
    if let Some(ref cfg_path) = meta.config_path {
        if let Ok(raw) = fs::read_to_string(cfg_path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                if let Some(lf) = v.get("log_file").and_then(|x| x.as_str()) {
                    let p = PathBuf::from(lf);
                    if !cands.contains(&p) {
                        cands.push(p);
                    }
                }
            }
        }
    }
    if let Some(ref role) = meta.role_hint {
        let base_role = role.strip_prefix("lite-").unwrap_or(role);
        for r in [role.as_str(), base_role] {
            let p = PathBuf::from(DEFAULT_LOG_DIR).join(format!("{r}.log"));
            if !cands.contains(&p) {
                cands.push(p);
            }
        }
    }
    let by_name = PathBuf::from(DEFAULT_LOG_DIR).join(format!("{name}.log"));
    if !cands.contains(&by_name) {
        cands.push(by_name);
    }
    cands
}

// ── Unit / Init 脚本模板生成（纯函数） ───────────────────────────────────────

pub fn default_service_name_for_role(role: &str) -> String {
    format!("mirage-rs-{role}")
}

pub fn render_systemd_unit(
    name: &str,
    role: &str,
    bin: &str,
    config: &str,
    workdir: &str,
) -> String {
    format!(
        "[Unit]\n\
         Description=Mirage-rs High-Performance Proxy ({role} / {name})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         WorkingDirectory={workdir}\n\
         ExecStart={bin} {role} -c {config}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         LimitNOFILE=1048576\n\
         LimitMEMLOCK=infinity\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n"
    )
}

pub fn render_openrc_script(
    name: &str,
    role: &str,
    bin: &str,
    config: &str,
    workdir: &str,
    log_file: &str,
) -> String {
    format!(
        "#!/sbin/openrc-run\n\
         \n\
         name=\"Mirage-rs ({role})\"\n\
         description=\"Mirage-rs High-Performance Proxy ({role})\"\n\
         \n\
         supervisor=supervise-daemon\n\
         command=\"{bin}\"\n\
         command_args=\"{role} -c {config}\"\n\
         directory=\"{workdir}\"\n\
         pidfile=\"/run/{name}.pid\"\n\
         respawn_delay=3\n\
         output_log=\"{log_file}\"\n\
         error_log=\"{log_file}\"\n\
         \n\
         rc_ulimit=\"-n 1048576 -l unlimited\"\n\
         \n\
         depend() {{\n\
             need net\n\
             after firewall\n\
         }}\n"
    )
}

pub fn render_initd_script(
    name: &str,
    role: &str,
    bin: &str,
    config: &str,
    workdir: &str,
    log_file: &str,
) -> String {
    format!(
        "#!/bin/sh\n\
         # chkconfig: 2345 20 80\n\
         # description: Mirage-rs High-Performance Proxy ({role})\n\
         ### BEGIN INIT INFO\n\
         # Provides:          {name}\n\
         # Required-Start:    $network $remote_fs\n\
         # Required-Stop:     $network $remote_fs\n\
         # Default-Start:     2 3 4 5\n\
         # Default-Stop:      0 1 6\n\
         # Short-Description: Mirage-rs High-Performance Proxy ({role})\n\
         ### END INIT INFO\n\
         \n\
         NAME=\"{name}\"\n\
         BIN=\"{bin}\"\n\
         ARGS=\"{role} -c {config}\"\n\
         PIDFILE=\"/var/run/{name}.pid\"\n\
         LOGFILE=\"{log_file}\"\n\
         WORKDIR=\"{workdir}\"\n\
         \n\
         is_running() {{\n\
             [ -f \"$PIDFILE\" ] && kill -0 \"$(cat \"$PIDFILE\" 2>/dev/null)\" 2>/dev/null\n\
         }}\n\
         \n\
         start() {{\n\
             if is_running; then echo \"$NAME already running (pid $(cat \"$PIDFILE\"))\"; return 0; fi\n\
             echo \"Starting $NAME...\"\n\
             mkdir -p \"$(dirname \"$LOGFILE\")\" 2>/dev/null || true\n\
             cd \"$WORKDIR\" 2>/dev/null || true\n\
             ulimit -n 1048576 2>/dev/null || true\n\
             ulimit -l unlimited 2>/dev/null || true\n\
             nohup \"$BIN\" $ARGS >> \"$LOGFILE\" 2>&1 &\n\
             echo $! > \"$PIDFILE\"\n\
             sleep 1\n\
             if is_running; then\n\
                 echo \"$NAME started (pid $(cat \"$PIDFILE\"))\"\n\
             else\n\
                 echo \"$NAME failed to start, see $LOGFILE\"\n\
                 rm -f \"$PIDFILE\"\n\
                 return 1\n\
             fi\n\
         }}\n\
         \n\
         stop() {{\n\
             if ! is_running; then echo \"$NAME not running\"; rm -f \"$PIDFILE\"; return 0; fi\n\
             echo \"Stopping $NAME...\"\n\
             kill \"$(cat \"$PIDFILE\")\" 2>/dev/null\n\
             i=0; while is_running && [ $i -lt 5 ]; do sleep 1; i=$((i+1)); done\n\
             is_running && kill -9 \"$(cat \"$PIDFILE\")\" 2>/dev/null\n\
             rm -f \"$PIDFILE\"\n\
             echo \"$NAME stopped\"\n\
         }}\n\
         \n\
         case \"$1\" in\n\
             start)   start ;;\n\
             stop)    stop ;;\n\
             restart) stop; start ;;\n\
             status)  if is_running; then echo \"$NAME running (pid $(cat \"$PIDFILE\"))\"; else echo \"$NAME stopped\"; exit 3; fi ;;\n\
             *)       echo \"Usage: $0 {{start|stop|restart|status}}\"; exit 1 ;;\n\
         esac\n"
    )
}

// ── 启动错误检索与根因分类（纯函数） ──────────────────────────────────────────

const ERROR_NEEDLES: &[&str] = &[
    " error ",
    " error:",
    "\terror\t",
    "error:",
    "fatal",
    "panic",
    "panicked at",
    "failed",
    "address already in use",
    "permission denied",
    "operation not permitted",
    "no such file or directory",
    "cannot bind",
    "unknown field",
    "invalid ",
    "status=1/failure",
    "status=203/exec",
    "status=217/user",
    "oom-kill",
    "out of memory",
    "killed",
    "exit-code",
];

/// 即使是 INFO/DEBUG/TRACE 级别日志也值得关注的强错误关键字 (其余关键字如 `unknown field` 会误伤
/// "configuration validation passed (no unknown fields...)" 这类正常信息行)。
const STRONG_NEEDLES: &[&str] = &[
    "panic",
    "fatal",
    "address already in use",
    "permission denied",
    "operation not permitted",
    "no such file or directory",
    "oom-kill",
    "out of memory",
    "status=",
];

fn is_low_severity_log(lower: &str) -> bool {
    [" info ", " debug ", " trace "].iter().any(|l| lower.contains(l))
}

/// 从原始日志中提取启动错误行（保留前 1 行上下文、去重、最多返回 40 行）并自动归类排障建议。
pub fn analyze_startup_errors(raw_log: &str) -> ErrorReport {
    let lines: Vec<&str> = raw_log.lines().collect();
    let mut selected_indices = BTreeSet::new();

    for (idx, line) in lines.iter().enumerate() {
        let lower = line.to_ascii_lowercase();
        let low_sev = is_low_severity_log(&lower);
        let hit = if low_sev {
            STRONG_NEEDLES.iter().any(|n| lower.contains(n))
        } else {
            ERROR_NEEDLES.iter().any(|n| lower.contains(n))
        };
        if hit {
            if idx > 0 {
                selected_indices.insert(idx - 1);
            }
            selected_indices.insert(idx);
        }
    }

    let mut matched_lines: Vec<String> = selected_indices
        .into_iter()
        .map(|i| lines[i].to_string())
        .collect();
    if matched_lines.len() > 40 {
        let keep_from = matched_lines.len() - 40;
        matched_lines = matched_lines.split_off(keep_from);
    }

    let joined_lower = matched_lines.join("\n").to_ascii_lowercase();
    let mut hints: Vec<&'static str> = Vec::new();

    if joined_lower.contains("address already in use") || joined_lower.contains("cannot bind") {
        hints.push("端口被占用：运行 `ss -tlnup` 查看冲突进程，或修改配置中的入站/API 监听端口。");
    }
    if joined_lower.contains("unknown field")
        || joined_lower.contains("expected ")
        || joined_lower.contains("parse")
        || joined_lower.contains("invalid")
        || joined_lower.contains("json")
    {
        hints.push("配置解析或校验异常：执行 `mirage check -c <配置文件>` 定位精确字段与行号。");
    }
    if joined_lower.contains("no such file") || joined_lower.contains("status=203/exec") {
        hints.push("二进制或配置文件路径不存在：检查服务文件中的 ExecStart/command 与 `-c` 路径及可执行权限 (`chmod +x`)。");
    }
    if joined_lower.contains("permission denied")
        || joined_lower.contains("operation not permitted")
        || joined_lower.contains("memlock")
    {
        hints.push("权限不足：监听 <1024 端口或启用 eBPF 需要 root / `CAP_NET_BIND_SERVICE` / `CAP_BPF` / `LimitMEMLOCK=infinity`。");
    }
    if joined_lower.contains("oom-kill")
        || joined_lower.contains("out of memory")
        || joined_lower.contains("signal=kill")
    {
        hints.push("内存不足 (OOM)：低内存设备建议在配置中开启 `tuning.low_memory: true` 与 `tuning.low_end: true`，并使用 `--no-default-features` headless 产物。");
    }
    if joined_lower.contains("panicked at") {
        hints.push("进程触发 panic：请保留上述堆栈上下文与 `mirage --version` 信息用于排障反馈。");
    }

    ErrorReport {
        matched_lines,
        hints,
    }
}

/// 纯 Rust 读取文件尾部 N 行（零外部 `tail` 依赖，兼容极简 BusyBox/Alpine）。
pub fn tail_file_lines(path: &Path, max_lines: usize) -> std::io::Result<Vec<String>> {
    if max_lines == 0 {
        return Ok(Vec::new());
    }
    let file = fs::File::open(path)?;
    let reader = BufReader::new(file);
    let mut ring = std::collections::VecDeque::with_capacity(max_lines.min(1024));
    for line in reader.lines() {
        let l = line?;
        if ring.len() == max_lines {
            ring.pop_front();
        }
        ring.push_back(l);
    }
    Ok(ring.into_iter().collect())
}

// ── Linux 实际执行层 ──────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
enum LifecycleOp {
    Start,
    Stop,
    Restart,
}

#[cfg(target_os = "linux")]
impl LifecycleOp {
    fn verb(self) -> &'static str {
        match self {
            LifecycleOp::Start => "start",
            LifecycleOp::Stop => "stop",
            LifecycleOp::Restart => "restart",
        }
    }

    fn cn(self) -> &'static str {
        match self {
            LifecycleOp::Start => "启动",
            LifecycleOp::Stop => "停止",
            LifecycleOp::Restart => "重启",
        }
    }
}

#[cfg(target_os = "linux")]
fn query_status(init: InitSystem, name: &str) -> StatusSnapshot {
    let meta = load_service_meta(init, name);
    match init {
        InitSystem::Systemd => query_status_systemd(name, meta),
        InitSystem::OpenRc => query_status_openrc(name, meta),
        InitSystem::Initd => query_status_initd(name, meta),
    }
}

#[cfg(target_os = "linux")]
fn query_status_systemd(name: &str, meta: ServiceMeta) -> StatusSnapshot {
    let out = Command::new("systemctl")
        .args([
            "show",
            "--no-pager",
            "-p",
            "ActiveState,SubState,MainPID,UnitFileState,Result,ExecMainStatus,NRestarts",
            name,
        ])
        .output();

    let mut active = String::new();
    let mut sub = None;
    let mut pid = None;
    let mut enabled = None;
    let mut result = None;
    let mut exec_status = None;
    let mut restarts = None;

    if let Ok(o) = out {
        let stdout = String::from_utf8_lossy(&o.stdout);
        for line in stdout.lines() {
            if let Some((k, v)) = line.split_once('=') {
                match k {
                    "ActiveState" => active = v.to_string(),
                    "SubState" if !v.is_empty() => sub = Some(v.to_string()),
                    "MainPID" => {
                        if let Ok(p) = v.parse::<u32>() {
                            if p > 0 {
                                pid = Some(p);
                            }
                        }
                    }
                    "UnitFileState" => {
                        enabled = match v {
                            "enabled" | "enabled-runtime" | "static" => Some(true),
                            "disabled" | "masked" => Some(false),
                            _ => None,
                        };
                    }
                    "Result" if !v.is_empty() && v != "success" => result = Some(v.to_string()),
                    "ExecMainStatus" if !v.is_empty() && v != "0" => {
                        exec_status = Some(v.to_string())
                    }
                    "NRestarts" if !v.is_empty() && v != "0" => restarts = Some(v.to_string()),
                    _ => {}
                }
            }
        }
    }

    let state = match active.as_str() {
        "active" | "reloading" => RunState::Running,
        "failed" => RunState::Failed,
        "inactive" | "deactivating" => RunState::Stopped,
        "" => RunState::Unknown("unknown".to_string()),
        other => RunState::Unknown(other.to_string()),
    };

    let exit_status = match (result, exec_status) {
        (Some(r), Some(c)) => Some(format!("{r} (code={c})")),
        (Some(r), None) => Some(r),
        (None, Some(c)) => Some(format!("code={c}")),
        (None, None) => None,
    };

    StatusSnapshot {
        name: name.to_string(),
        state,
        sub_state: sub,
        pid,
        enabled,
        exit_status,
        restarts,
        meta,
    }
}

#[cfg(target_os = "linux")]
fn query_status_openrc(name: &str, meta: ServiceMeta) -> StatusSnapshot {
    let out = Command::new("rc-service").args([name, "status"]).output();
    let (state, sub) = match out {
        Ok(o) => {
            let text = format!(
                "{}{}",
                String::from_utf8_lossy(&o.stdout),
                String::from_utf8_lossy(&o.stderr)
            );
            let lower = text.to_ascii_lowercase();
            let st = if o.status.success() || lower.contains("started") {
                RunState::Running
            } else if lower.contains("crashed") || lower.contains("failed") {
                RunState::Failed
            } else {
                RunState::Stopped
            };
            (st, Some(text.trim().to_string()))
        }
        Err(e) => (RunState::Unknown(format!("rc-service error: {e}")), None),
    };
    let pid = read_pidfile(&format!("/run/{name}.pid"))
        .or_else(|| read_pidfile(&format!("/var/run/{name}.pid")));
    let enabled = check_openrc_enabled(name);
    StatusSnapshot {
        name: name.to_string(),
        state,
        sub_state: sub,
        pid,
        enabled,
        exit_status: None,
        restarts: None,
        meta,
    }
}

#[cfg(target_os = "linux")]
fn check_openrc_enabled(name: &str) -> Option<bool> {
    let out = Command::new("rc-update").args(["show", "default"]).output().ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    Some(txt.lines().any(|l| l.split_whitespace().next() == Some(name)))
}

#[cfg(target_os = "linux")]
fn query_status_initd(name: &str, meta: ServiceMeta) -> StatusSnapshot {
    let script = unit_file_path(InitSystem::Initd, name);
    let pid = read_pidfile(&format!("/var/run/{name}.pid"))
        .or_else(|| read_pidfile(&format!("/run/{name}.pid")));
    let (state, sub) = if script.exists() {
        match Command::new(&script).arg("status").output() {
            Ok(o) => {
                let text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                );
                let st = if o.status.success() {
                    RunState::Running
                } else if o.status.code() == Some(3) {
                    RunState::Stopped
                } else {
                    RunState::Failed
                };
                (st, Some(text.trim().to_string()))
            }
            Err(e) => (RunState::Unknown(format!("exec error: {e}")), None),
        }
    } else {
        (RunState::Unknown("init script not found".to_string()), None)
    };
    let enabled = check_initd_enabled(name);
    StatusSnapshot {
        name: name.to_string(),
        state,
        sub_state: sub,
        pid,
        enabled,
        exit_status: None,
        restarts: None,
        meta,
    }
}

#[cfg(target_os = "linux")]
fn check_initd_enabled(name: &str) -> Option<bool> {
    // 检查常见 SysV / OpenWrt 启动链接目录
    for dir in ["/etc/rc2.d", "/etc/rc3.d", "/etc/rc.d"] {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                if let Some(s) = e.file_name().to_str() {
                    if s.starts_with('S') && s.ends_with(name) {
                        return Some(true);
                    }
                }
            }
        }
    }
    Some(false)
}

#[cfg(target_os = "linux")]
fn read_pidfile(path: &str) -> Option<u32> {
    let raw = fs::read_to_string(path).ok()?;
    let pid: u32 = raw.trim().parse().ok()?;
    if Path::new(&format!("/proc/{pid}")).exists() {
        Some(pid)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
fn cmd_status(init: InitSystem, name_arg: Option<&str>) -> i32 {
    let names = match name_arg {
        Some(n) => vec![n.to_string()],
        None => discover_services(init),
    };
    println!("Init 系统: {}", init.as_str());
    if names.is_empty() {
        println!("未发现已安装的 mirage 服务。");
        println!("提示: 可使用 `mirage service install --role server -c /etc/mirage-rs/config_server.json --enable --start` 注册服务。");
        return 0;
    }

    let mut any_failed = false;
    for name in &names {
        let st = query_status(init, name);
        if matches!(st.state, RunState::Failed) {
            any_failed = true;
        }
        let pid_s = st.pid.map(|p| format!("pid={p}")).unwrap_or_else(|| "pid=-".to_string());
        let en_s = match st.enabled {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        };
        let sub_s = st
            .sub_state
            .as_deref()
            .filter(|s| !s.is_empty() && *s != st.state.label())
            .map(|s| format!(" ({s})"))
            .unwrap_or_default();

        println!(
            "  {} {:<24} {:<8}{}  {:<10}  autostart={}",
            st.state.icon(),
            st.name,
            st.state.label(),
            sub_s,
            pid_s,
            en_s
        );
        if let Some(ref p) = st.meta.unit_path {
            println!("      定义: {}", p.display());
        }
        if let Some(ref c) = st.meta.config_path {
            println!("      配置: {c}");
        }
        if let Some(ref ex) = st.exit_status {
            println!("      退出: {ex}");
        }
        if let Some(ref r) = st.restarts {
            println!("      重启次数: {r}");
        }
        if matches!(st.state, RunState::Failed) {
            if let Ok(raw) = fetch_raw_logs(init, name, &st.meta, 80) {
                let rep = analyze_startup_errors(&raw);
                if let Some(last_err) = rep.matched_lines.last() {
                    println!("      最近错误: {last_err}");
                }
            }
            println!("      排障: mirage service errors --name {name}");
        }
    }
    if any_failed { 1 } else { 0 }
}

#[cfg(target_os = "linux")]
fn cmd_lifecycle(init: InitSystem, name_arg: Option<&str>, op: LifecycleOp) -> i32 {
    let name = match resolve_single_service(init, name_arg) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };

    let status = match init {
        InitSystem::Systemd => Command::new("systemctl").args([op.verb(), &name]).status(),
        InitSystem::OpenRc => Command::new("rc-service").args([&name, op.verb()]).status(),
        InitSystem::Initd => {
            let script = unit_file_path(InitSystem::Initd, &name);
            if script.exists() {
                Command::new(&script).arg(op.verb()).status()
            } else if command_exists("service") {
                Command::new("service").args([&name, op.verb()]).status()
            } else {
                eprintln!("✗ 未找到服务脚本: {}", script.display());
                return 1;
            }
        }
    };

    let cmd_ok = match status {
        Ok(s) => s.success(),
        Err(e) => {
            eprintln!("✗ 执行 {} {} 失败: {e}", init.as_str(), op.verb());
            return 1;
        }
    };

    if matches!(op, LifecycleOp::Start | LifecycleOp::Restart) {
        // 给短暂窗口确认进程没有秒崩
        std::thread::sleep(Duration::from_millis(600));
        let snap = query_status(init, &name);
        if cmd_ok && snap.state == RunState::Running {
            let pid_s = snap.pid.map(|p| format!(" (pid={p})")).unwrap_or_default();
            println!("✓ 服务 `{name}` {}成功{pid_s}", op.cn());
            return 0;
        }
        eprintln!(
            "✗ 服务 `{name}` {}异常 (当前状态: {})，自动检索启动错误：",
            op.cn(),
            snap.state.label()
        );
        let _ = cmd_errors(init, Some(&name), 120);
        return 1;
    }

    if cmd_ok {
        println!("✓ 服务 `{name}` {}成功", op.cn());
        0
    } else {
        eprintln!("✗ 服务 `{name}` {}失败", op.cn());
        1
    }
}

#[cfg(target_os = "linux")]
fn cmd_autostart(init: InitSystem, name_arg: Option<&str>, enable: bool) -> i32 {
    let name = match resolve_single_service(init, name_arg) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };
    let label = if enable { "启用开机自启" } else { "取消开机自启" };

    let res = match init {
        InitSystem::Systemd => {
            let sub = if enable { "enable" } else { "disable" };
            Command::new("systemctl").args([sub, &name]).status()
        }
        InitSystem::OpenRc => {
            let sub = if enable { "add" } else { "del" };
            Command::new("rc-update").args([sub, &name, "default"]).status()
        }
        InitSystem::Initd => {
            if command_exists("update-rc.d") {
                if enable {
                    Command::new("update-rc.d").args([&name, "defaults"]).status()
                } else {
                    Command::new("update-rc.d").args(["-f", &name, "remove"]).status()
                }
            } else if command_exists("chkconfig") {
                let flag = if enable { "on" } else { "off" };
                Command::new("chkconfig").args([&name, flag]).status()
            } else {
                // OpenWrt procd / 自定义 init.d 支持 enable/disable 参数
                let script = unit_file_path(InitSystem::Initd, &name);
                let sub = if enable { "enable" } else { "disable" };
                Command::new(&script).arg(sub).status()
            }
        }
    };

    match res {
        Ok(s) if s.success() => {
            println!("✓ 服务 `{name}` 已{label}");
            0
        }
        Ok(s) => {
            eprintln!("✗ 服务 `{name}` {label}失败 (exit={:?})", s.code());
            1
        }
        Err(e) => {
            eprintln!("✗ {label}命令执行失败: {e}");
            1
        }
    }
}

#[cfg(target_os = "linux")]
fn fetch_raw_logs(
    init: InitSystem,
    name: &str,
    meta: &ServiceMeta,
    lines: usize,
) -> Result<String, String> {
    match init {
        InitSystem::Systemd => {
            let out = Command::new("journalctl")
                .args([
                    "-u",
                    name,
                    "-n",
                    &lines.to_string(),
                    "--no-pager",
                    "--output=short-iso",
                ])
                .output()
                .map_err(|e| format!("无法执行 journalctl: {e}"))?;
            let text = String::from_utf8_lossy(&out.stdout).to_string();
            if text.trim().is_empty() && !out.stderr.is_empty() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(text)
        }
        InitSystem::OpenRc | InitSystem::Initd => {
            let cands = resolve_log_file_candidates(name, meta);
            for p in &cands {
                if p.is_file() {
                    let tail = tail_file_lines(p, lines)
                        .map_err(|e| format!("读取日志 {} 失败: {e}", p.display()))?;
                    return Ok(tail.join("\n"));
                }
            }
            let tried: Vec<String> = cands.iter().map(|p| p.display().to_string()).collect();
            Err(format!("未找到日志文件 (已检查: {})", tried.join(", ")))
        }
    }
}

#[cfg(target_os = "linux")]
fn cmd_logs(init: InitSystem, name_arg: Option<&str>, lines: usize, follow: bool) -> i32 {
    let name = match resolve_single_service(init, name_arg) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };
    let meta = load_service_meta(init, &name);

    match init {
        InitSystem::Systemd => {
            let mut cmd = Command::new("journalctl");
            cmd.args(["-u", &name, "-n", &lines.to_string()]);
            if follow {
                cmd.arg("-f");
            } else {
                cmd.arg("--no-pager");
            }
            match cmd.stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status() {
                Ok(s) if s.success() => 0,
                Ok(s) => s.code().unwrap_or(1),
                Err(e) => {
                    eprintln!("✗ 无法执行 journalctl: {e}");
                    1
                }
            }
        }
        InitSystem::OpenRc | InitSystem::Initd => {
            let cands = resolve_log_file_candidates(&name, &meta);
            let Some(log_path) = cands.into_iter().find(|p| p.is_file()) else {
                eprintln!("✗ 未找到 `{name}` 对应的日志文件 (默认目录 {DEFAULT_LOG_DIR})");
                return 1;
            };
            match tail_file_lines(&log_path, lines) {
                Ok(ls) => {
                    for l in ls {
                        println!("{l}");
                    }
                }
                Err(e) => {
                    eprintln!("✗ 读取 {} 失败: {e}", log_path.display());
                    return 1;
                }
            }
            if !follow {
                return 0;
            }
            follow_log_file(&log_path)
        }
    }
}

#[cfg(target_os = "linux")]
fn follow_log_file(path: &Path) -> i32 {
    let Ok(mut file) = fs::File::open(path) else {
        eprintln!("✗ 无法打开日志文件: {}", path.display());
        return 1;
    };
    let mut pos = file.seek(SeekFrom::End(0)).unwrap_or(0);
    let mut reader = BufReader::new(file);
    let mut buf = String::new();
    loop {
        if let Ok(meta) = fs::metadata(path) {
            if meta.len() < pos {
                // 日志被轮转/截断，重新打开从头跟踪
                if let Ok(f) = fs::File::open(path) {
                    reader = BufReader::new(f);
                    pos = 0;
                }
            }
        }
        buf.clear();
        match reader.read_line(&mut buf) {
            Ok(0) => std::thread::sleep(Duration::from_millis(250)),
            Ok(n) => {
                pos += n as u64;
                print!("{buf}");
            }
            Err(_) => std::thread::sleep(Duration::from_millis(500)),
        }
    }
}

#[cfg(target_os = "linux")]
fn cmd_errors(init: InitSystem, name_arg: Option<&str>, lines: usize) -> i32 {
    let name = match resolve_single_service(init, name_arg) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };
    let snap = query_status(init, &name);
    println!("=== 启动错误检索: {name} ({}) ===", init.as_str());
    println!(
        "状态: {} {}  pid={}{}{}",
        snap.state.icon(),
        snap.state.label(),
        snap.pid.map(|p| p.to_string()).unwrap_or_else(|| "-".to_string()),
        snap.exit_status
            .as_deref()
            .map(|e| format!("  退出={e}"))
            .unwrap_or_default(),
        snap.restarts
            .as_deref()
            .map(|r| format!("  重启={r}"))
            .unwrap_or_default()
    );

    // 1. 内联配置静态预检（即使日志被清空也能揪出配置问题）
    let mut config_has_err = false;
    if let Some(ref cfg_path) = snap.meta.config_path {
        let is_lite = snap
            .meta
            .role_hint
            .as_deref()
            .is_some_and(|r| r.starts_with("lite-"));
        if !Path::new(cfg_path).is_file() {
            println!("✗ 配置文件不存在: {cfg_path}");
            config_has_err = true;
        } else if !is_lite {
            match fs::read_to_string(cfg_path) {
                Ok(raw) => match mirage_rs::config::Config::parse_with_diagnostics(&raw) {
                    Err(e) => {
                        println!("✗ 配置文件解析失败 ({cfg_path}): {e}");
                        config_has_err = true;
                    }
                    Ok((_, issues)) if !issues.is_empty() => {
                        println!("✗ 配置文件存在 {} 个校验问题 ({cfg_path}):", issues.len());
                        for iss in &issues {
                            println!("    · {iss}");
                        }
                        config_has_err = true;
                    }
                    Ok(_) => println!("✓ 配置文件校验通过: {cfg_path}"),
                },
                Err(e) => {
                    println!("✗ 无法读取配置文件 ({cfg_path}): {e}");
                    config_has_err = true;
                }
            }
        }
    }

    // 2. 日志错误检索与根因归类
    let mut found_log_errors = false;
    match fetch_raw_logs(init, &name, &snap.meta, lines) {
        Ok(raw) => {
            let report = analyze_startup_errors(&raw);
            if report.matched_lines.is_empty() {
                println!("✓ 最近 {lines} 行日志中未检索到明显启动错误/崩溃记录。");
            } else {
                found_log_errors = true;
                println!("--- 检索到 {} 行错误/上下文 ---", report.matched_lines.len());
                for l in &report.matched_lines {
                    println!("  {l}");
                }
                if !report.hints.is_empty() {
                    println!("--- 排障建议 ---");
                    for h in &report.hints {
                        println!("  • {h}");
                    }
                }
            }
        }
        Err(e) => {
            println!("⚠️  无法读取日志: {e}");
        }
    }

    if config_has_err || found_log_errors || matches!(snap.state, RunState::Failed) {
        1
    } else {
        0
    }
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
fn cmd_install(
    init: InitSystem,
    name_arg: Option<&str>,
    role: &str,
    config: &str,
    bin_arg: Option<&str>,
    workdir_arg: Option<&str>,
    enable: bool,
    start: bool,
    skip_check: bool,
) -> i32 {
    let name = name_arg
        .map(str::to_string)
        .unwrap_or_else(|| default_service_name_for_role(role));
    if let Err(e) = validate_service_name(&name) {
        eprintln!("✗ 非法服务名 `{name}`: {e}");
        return 1;
    }

    let bin_path = match bin_arg {
        Some(b) => b.to_string(),
        None => match std::env::current_exe() {
            Ok(p) => p.to_string_lossy().to_string(),
            Err(e) => {
                eprintln!("✗ 无法解析当前可执行文件路径，请通过 --bin 显式指定: {e}");
                return 1;
            }
        },
    };
    let abs_config = match fs::canonicalize(config) {
        Ok(p) => p.to_string_lossy().to_string(),
        Err(_) => config.to_string(),
    };
    let workdir = workdir_arg.unwrap_or(DEFAULT_STATE_DIR);

    for (label, val) in [("bin", bin_path.as_str()), ("config", abs_config.as_str()), ("workdir", workdir)] {
        if let Err(e) = validate_safe_path(val) {
            eprintln!("✗ 非法 {label} 路径 `{val}`: {e}");
            return 1;
        }
    }

    if !Path::new(&bin_path).is_file() {
        eprintln!("✗ 二进制文件不存在: {bin_path}");
        return 1;
    }
    if !Path::new(&abs_config).is_file() {
        eprintln!("✗ 配置文件不存在: {abs_config}");
        return 1;
    }
    if !skip_check && !role.starts_with("lite-") {
        match fs::read_to_string(&abs_config)
            .map_err(|e| e.to_string())
            .and_then(|c| {
                mirage_rs::config::Config::parse_with_diagnostics(&c)
                    .map_err(|e| e.to_string())
            }) {
            Ok((_, issues)) if issues.is_empty() => {}
            Ok((_, issues)) => {
                eprintln!("✗ 配置文件存在 {} 个问题，已拒绝安装（加 --skip-check 可跳过）:", issues.len());
                for i in issues {
                    eprintln!("  · {i}");
                }
                return 1;
            }
            Err(e) => {
                eprintln!("✗ 配置文件校验失败: {e}（加 --skip-check 可跳过）");
                return 1;
            }
        }
    }

    let log_file = format!("{DEFAULT_LOG_DIR}/{role}.log");
    let target = unit_file_path(init, &name);
    let content = match init {
        InitSystem::Systemd => render_systemd_unit(&name, role, &bin_path, &abs_config, workdir),
        InitSystem::OpenRc => {
            render_openrc_script(&name, role, &bin_path, &abs_config, workdir, &log_file)
        }
        InitSystem::Initd => {
            render_initd_script(&name, role, &bin_path, &abs_config, workdir, &log_file)
        }
    };

    if let Some(parent) = target.parent() {
        if let Err(e) = fs::create_dir_all(parent) {
            eprintln!("✗ 创建目录 {} 失败 (需要 root 权限?): {e}", parent.display());
            return 1;
        }
    }
    let _ = fs::create_dir_all(DEFAULT_LOG_DIR);
    if let Err(e) = fs::write(&target, content.as_bytes()) {
        eprintln!("✗ 写入 {} 失败 (需要 root 权限?): {e}", target.display());
        return 1;
    }

    use std::os::unix::fs::PermissionsExt;
    let mode = match init {
        InitSystem::Systemd => 0o644,
        InitSystem::OpenRc | InitSystem::Initd => 0o755,
    };
    if let Err(e) = fs::set_permissions(&target, fs::Permissions::from_mode(mode)) {
        eprintln!("✗ 设置权限 {:o} 失败: {e}", mode);
        return 1;
    }

    if init == InitSystem::Systemd {
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }
    println!("✓ 已安装 {} 服务 `{name}` → {}", init.as_str(), target.display());

    if enable && cmd_autostart(init, Some(&name), true) != 0 {
        return 1;
    }
    if start && cmd_lifecycle(init, Some(&name), LifecycleOp::Start) != 0 {
        return 1;
    }
    0
}

#[cfg(target_os = "linux")]
fn cmd_uninstall(init: InitSystem, name_arg: Option<&str>) -> i32 {
    let name = match resolve_single_service(init, name_arg) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("✗ {e}");
            return 1;
        }
    };
    let target = unit_file_path(init, &name);
    if !target.exists() {
        eprintln!("✗ 服务定义文件不存在: {}", target.display());
        return 1;
    }

    let _ = cmd_lifecycle(init, Some(&name), LifecycleOp::Stop);
    let _ = cmd_autostart(init, Some(&name), false);

    if let Err(e) = fs::remove_file(&target) {
        eprintln!("✗ 删除 {} 失败 (需要 root 权限?): {e}", target.display());
        return 1;
    }
    if init == InitSystem::Systemd {
        let _ = Command::new("systemctl").arg("daemon-reload").status();
    }
    println!("✓ 已卸载 {} 服务 `{name}` ({})", init.as_str(), target.display());
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_name_validation_blocks_injection() {
        assert!(validate_service_name("mirage-rs-server").is_ok());
        assert!(validate_service_name("mirage_custom.1").is_ok());
        for bad in ["", "../etc/passwd", "a/b", "-flag", ".hidden", "a b", "a;rm", "a$x"] {
            assert!(validate_service_name(bad).is_err(), "应拒绝 `{bad}`");
        }
    }

    #[test]
    fn safe_path_validation_blocks_shell_metachars() {
        assert!(validate_safe_path("/etc/mirage-rs/config_server.json").is_ok());
        for bad in [
            "",
            "/tmp/a\nb",
            "/tmp/a b",
            "/tmp/$(id)",
            "/tmp/`id`",
            "/tmp/a;b",
            "/tmp/a\"b",
            "/tmp/a'b",
        ] {
            assert!(validate_safe_path(bad).is_err(), "应拒绝 `{bad}`");
        }
    }

    #[test]
    fn init_detection_priority() {
        assert_eq!(detect_init_with(true, true, true, true), Some(InitSystem::Systemd));
        assert_eq!(detect_init_with(false, true, true, true), Some(InitSystem::OpenRc));
        assert_eq!(detect_init_with(false, false, false, true), Some(InitSystem::Initd));
        assert_eq!(detect_init_with(false, false, false, false), None);
    }

    #[test]
    fn render_and_parse_all_three_init_templates() {
        let bin = "/usr/local/bin/mirage";
        let cfg = "/etc/mirage-rs/config_server.json";
        let wd = "/etc/mirage-rs";
        let log = "/var/log/mirage-rs/server.log";

        let sd = render_systemd_unit("mirage-rs-server", "server", bin, cfg, wd);
        assert!(sd.contains("ExecStart=/usr/local/bin/mirage server -c /etc/mirage-rs/config_server.json"));
        assert!(sd.contains("LimitNOFILE=1048576"));
        let sd_meta = parse_service_meta(&sd, None);
        assert_eq!(sd_meta.config_path.as_deref(), Some(cfg));
        assert_eq!(sd_meta.role_hint.as_deref(), Some("server"));

        let rc = render_openrc_script("mirage-rs-server", "server", bin, cfg, wd, log);
        assert!(rc.starts_with("#!/sbin/openrc-run"));
        assert!(rc.contains("supervisor=supervise-daemon"));
        assert!(rc.contains("rc_ulimit=\"-n 1048576 -l unlimited\""));
        let rc_meta = parse_service_meta(&rc, None);
        assert_eq!(rc_meta.config_path.as_deref(), Some(cfg));
        assert_eq!(rc_meta.log_path.as_deref(), Some(log));
        assert_eq!(rc_meta.role_hint.as_deref(), Some("server"));

        let sysv = render_initd_script("mirage-rs-lite-client", "lite-client", bin, "/etc/mirage-rs/lite.json", wd, "/var/log/mirage-rs/lite-client.log");
        assert!(sysv.starts_with("#!/bin/sh"));
        assert!(sysv.contains("PIDFILE=\"/var/run/mirage-rs-lite-client.pid\""));
        assert!(sysv.contains("ARGS=\"lite-client -c /etc/mirage-rs/lite.json\""));
        let sysv_meta = parse_service_meta(&sysv, None);
        assert_eq!(sysv_meta.config_path.as_deref(), Some("/etc/mirage-rs/lite.json"));
        assert_eq!(sysv_meta.log_path.as_deref(), Some("/var/log/mirage-rs/lite-client.log"));
        assert_eq!(sysv_meta.role_hint.as_deref(), Some("lite-client"));
    }

    #[test]
    fn startup_error_analyzer_extracts_and_classifies() {
        let log_port = "2026-12-31 INFO starting mirage\n2026-12-31 ERROR failed to bind 0.0.0.0:443: Address already in use\n";
        let r = analyze_startup_errors(log_port);
        assert_eq!(r.matched_lines.len(), 2);
        assert!(r.hints.iter().any(|h| h.contains("端口被占用")));

        let log_cfg = "Error: unknown field `bad_key`, expected one of `inbounds`\n";
        let r = analyze_startup_errors(log_cfg);
        assert!(!r.matched_lines.is_empty());
        assert!(r.hints.iter().any(|h| h.contains("mirage check")));

        let log_perm = "ERROR eBPF load failed: Operation not permitted (memlock)\n";
        let r = analyze_startup_errors(log_perm);
        assert!(r.hints.iter().any(|h| h.contains("权限不足")));

        let log_oom = "systemd: mirage-rs-server.service: A process of this unit has been killed by the OOM-killer (oom-kill).\n";
        let r = analyze_startup_errors(log_oom);
        assert!(r.hints.iter().any(|h| h.contains("low_memory")));

        let log_panic = "thread 'main' panicked at src/main.rs:10:5: boom\n";
        let r = analyze_startup_errors(log_panic);
        assert!(r.hints.iter().any(|h| h.contains("panic")));

        let clean = "2026-12-31 INFO Mirage Server listening on [::]:443\n2026-12-31 INFO ready\n";
        let r = analyze_startup_errors(clean);
        assert!(r.matched_lines.is_empty());
        assert!(r.hints.is_empty());

        // 回归: INFO 级别的 "no unknown fields" 正常信息行不应误报
        let info_ok = "x INFO mirage_rs::startup: configuration validation passed (no unknown fields, references intact)\n";
        let r = analyze_startup_errors(info_ok);
        assert!(r.matched_lines.is_empty(), "INFO 正常信息行误报: {:?}", r.matched_lines);
        assert!(r.hints.is_empty());
        // INFO 级别但含强错误关键字仍应命中
        let info_bad = "x INFO bind: Address already in use\n";
        assert!(!analyze_startup_errors(info_bad).matched_lines.is_empty());
    }

    #[test]
    fn tail_file_lines_handles_empty_short_and_long() {
        let dir = std::env::temp_dir().join(format!("mirage-svc-test-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("test.log");

        fs::write(&p, "").unwrap();
        assert!(tail_file_lines(&p, 5).unwrap().is_empty());

        fs::write(&p, "a\nb\n").unwrap();
        assert_eq!(tail_file_lines(&p, 5).unwrap(), vec!["a", "b"]);

        fs::write(&p, "1\n2\n3\n4\n5\n").unwrap();
        assert_eq!(tail_file_lines(&p, 2).unwrap(), vec!["4", "5"]);

        let _ = fs::remove_dir_all(&dir);
    }
}
