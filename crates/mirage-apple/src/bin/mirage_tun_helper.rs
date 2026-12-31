//! Lightweight privileged TUN helper daemon (`mirage-tun-helper`) for macOS 13+.
//!
//! Binds a `0660` Unix Domain Socket (default `/var/run/mirage-tun-helper.sock`),
//! validates a per-session auth token on every JSON command (`status`, `start_tun`,
//! `stop_tun`), manages native Darwin `utun` + split routes (`0.0.0.0/1` & `128.0.0.0/1`
//! with gateway/server bypass), and guarantees route rollback on stop, signal, or Drop.

use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};

// NOTE: `compute_split_route_plan` / `open_macos_utun` are intentionally NOT imported yet:
// the StartTun path is fail-closed until the SCM_RIGHTS utun FD handoff + packet pump data
// plane is wired (see HelperState::handle_request). Re-add them in that milestone.
use mirage_apple::tun_backend::{
    validate_helper_token, HelperRequest, HelperResponse, SplitRoutePlan,
    DEFAULT_HELPER_SOCKET_PATH,
};

/// Hard cap on a single pre-auth IPC request line (pre-auth OOM DoS defence).
const MAX_IPC_LINE_BYTES: u64 = 64 * 1024;

/// Hard cap on concurrently served client connections. Each handler can hold a
/// slot for up to the 5s read timeout (0-byte slow-client DoS); without a cap
/// the single-threaded accept loop would be stalled by every such client.
const MAX_CONCURRENT_CLIENTS: usize = 16;

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

/// Counting semaphore bounding the number of concurrently served client
/// connections (`accept_loop` acquires one slot per connection, handlers
/// release theirs on exit).
struct ConcurrencyGate {
    max: usize,
    active: Mutex<usize>,
    slot_free: Condvar,
}

/// RAII guard for a `ConcurrencyGate` slot: always releases on drop (including panic).
struct GateGuard {
    gate: Arc<ConcurrencyGate>,
}

impl Drop for GateGuard {
    fn drop(&mut self) {
        self.gate.release();
    }
}

impl ConcurrencyGate {
    fn new(max: usize) -> Self {
        Self {
            max,
            active: Mutex::new(0),
            slot_free: Condvar::new(),
        }
    }

    /// Blocks until a slot is free, then reserves it.
    #[cfg(test)]
    fn acquire(&self) {
        let mut n = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *n >= self.max {
            n = self.slot_free.wait(n).unwrap_or_else(|e| e.into_inner());
        }
        *n += 1;
    }

    /// Waits for a free slot while checking `shutdown` periodically so SIGTERM
    /// cannot be blocked indefinitely by `max` stalled clients.
    fn acquire_guard(self: &Arc<Self>, shutdown: &AtomicBool) -> Option<GateGuard> {
        let mut n = self.active.lock().unwrap_or_else(|e| e.into_inner());
        while *n >= self.max {
            if shutdown.load(Ordering::Relaxed) {
                return None;
            }
            let (guard, _) = self
                .slot_free
                .wait_timeout(n, std::time::Duration::from_millis(50))
                .unwrap_or_else(|e| e.into_inner());
            n = guard;
        }
        *n += 1;
        Some(GateGuard { gate: self.clone() })
    }

    fn release(&self) {
        let mut n = self.active.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
        self.slot_free.notify_one();
    }

    #[cfg(test)]
    fn active(&self) -> usize {
        *self.active.lock().unwrap_or_else(|e| e.into_inner())
    }
}

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

/// Active utun + routes bookkeeping. Kept (with `dead_code` tolerance) so the future
/// macOS milestone can wire `SCM_RIGHTS` utun FD handoff + packet pump without churn.
#[allow(dead_code)]
struct ActiveTunGuard {
    fd: i32,
    iface: String,
    plan: SplitRoutePlan,
}

impl ActiveTunGuard {
    fn teardown(&mut self) {
        #[cfg(target_os = "macos")]
        {
            for r in &self.plan.tun_routes {
                let _ = Command::new("/sbin/route")
                    .args([
                        "-n",
                        "delete",
                        "-net",
                        &r.destination.to_string(),
                        "-interface",
                        &r.interface,
                    ])
                    .status();
            }
            for r in &self.plan.bypass_routes {
                let flag = if r.destination.net().addr().is_ipv6() {
                    "-inet6"
                } else {
                    "-net"
                };
                let _ = Command::new("/sbin/route")
                    .args([
                        "-n",
                        "delete",
                        flag,
                        &r.destination.to_string(),
                        &r.gateway.to_string(),
                    ])
                    .status();
            }
        }
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
    }
}

impl Drop for ActiveTunGuard {
    fn drop(&mut self) {
        self.teardown();
    }
}

struct HelperState {
    token: String,
    active: Mutex<Option<ActiveTunGuard>>,
}

impl HelperState {
    fn handle_request(&self, req: HelperRequest) -> HelperResponse {
        if !validate_helper_token(&self.token, req.token()) {
            return HelperResponse {
                ok: false,
                running: false,
                active_interface: None,
                routes_installed: 0,
                message: "unauthorized helper token".to_string(),
            };
        }

        let mut guard = self.active.lock().unwrap_or_else(|e| e.into_inner());
        match req {
            HelperRequest::Status { .. } => match guard.as_ref() {
                Some(active) => HelperResponse {
                    ok: true,
                    running: true,
                    active_interface: Some(active.iface.clone()),
                    routes_installed: active.plan.tun_routes.len()
                        + active.plan.bypass_routes.len(),
                    message: format!("active on {}", active.iface),
                },
                None => HelperResponse {
                    ok: true,
                    running: false,
                    active_interface: None,
                    routes_installed: 0,
                    message: "helper daemon idle".to_string(),
                },
            },
            HelperRequest::StartTun { .. } => {
                if let Some(existing) = guard.as_ref() {
                    return HelperResponse {
                        ok: true,
                        running: true,
                        active_interface: Some(existing.iface.clone()),
                        routes_installed: existing.plan.tun_routes.len()
                            + existing.plan.bypass_routes.len(),
                        message: format!("already active on {}", existing.iface),
                    };
                }

                // Fail-closed: the SCM_RIGHTS utun FD handoff + packet pump data plane is
                // not wired yet. Opening utun and installing host routes now would
                // blackhole every matched packet (nothing reads/writes the tunnel FD), so
                // refuse and leave host routes untouched until that milestone lands.
                HelperResponse {
                    ok: false,
                    running: false,
                    active_interface: None,
                    routes_installed: 0,
                    message: "TUN data plane (SCM_RIGHTS utun FD handoff + packet pump) is not wired yet; refusing to install host routes to prevent blackholing traffic".to_string(),
                }
            }
            HelperRequest::StopTun { .. } => {
                if let Some(mut active) = guard.take() {
                    let iface = active.iface.clone();
                    active.teardown();
                    HelperResponse {
                        ok: true,
                        running: false,
                        active_interface: None,
                        routes_installed: 0,
                        message: format!("stopped {iface} and restored routes"),
                    }
                } else {
                    HelperResponse {
                        ok: true,
                        running: false,
                        active_interface: None,
                        routes_installed: 0,
                        message: "already stopped".to_string(),
                    }
                }
            }
        }
    }
}

// `dead_code` tolerated on purpose: retained for the future macOS milestone that wires
// SCM_RIGHTS utun FD handoff + packet pump (see StartTun fail-closed above).
#[allow(dead_code)]
#[cfg(target_os = "macos")]
fn configure_utun_and_routes(iface: &str, mtu: u16, plan: &SplitRoutePlan) -> std::io::Result<()> {
    let mtu_str = mtu.to_string();
    let status = Command::new("/sbin/ifconfig")
        .args([
            iface,
            "inet",
            "198.18.0.1",
            "198.18.0.2",
            "mtu",
            &mtu_str,
            "up",
        ])
        .status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!(
            "ifconfig failed for {iface}"
        )));
    }
    for r in &plan.bypass_routes {
        let flag = if r.destination.net().addr().is_ipv6() {
            "-inet6"
        } else {
            "-net"
        };
        let _ = Command::new("/sbin/route")
            .args([
                "-n",
                "add",
                flag,
                &r.destination.to_string(),
                &r.gateway.to_string(),
            ])
            .status();
    }
    for r in &plan.tun_routes {
        let status = Command::new("/sbin/route")
            .args([
                "-n",
                "add",
                "-net",
                &r.destination.to_string(),
                "-interface",
                &r.interface,
            ])
            .status()?;
        if !status.success() {
            return Err(std::io::Error::other(format!(
                "route add {} failed",
                r.destination
            )));
        }
    }
    Ok(())
}

#[allow(dead_code)]
#[cfg(not(target_os = "macos"))]
fn configure_utun_and_routes(
    _iface: &str,
    _mtu: u16,
    _plan: &SplitRoutePlan,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "route configuration only supported on macOS",
    ))
}

/// Read 32 random bytes from `path` and hex-encode them as the session token.
/// **Fail-closed**: any read failure propagates as `Err` — there is deliberately NO
/// timestamp/weak-entropy fallback (a predictable token would let anyone able to
/// reach the UDS impersonate the control side).
fn generate_session_token_from(path: &Path) -> std::io::Result<String> {
    let mut bytes = [0u8; 32];
    let mut f = fs::File::open(path)?;
    f.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn generate_session_token() -> std::io::Result<String> {
    generate_session_token_from(Path::new("/dev/urandom"))
}

/// Read one length-bounded line: `take(max_bytes + 1)` first, so a malicious/buggy
/// pre-auth client cannot make the helper allocate unbounded memory with a giant line
/// (pre-auth OOM DoS defence).
fn read_bounded_line<R: Read>(reader: R, max_bytes: u64) -> Result<String, &'static str> {
    let mut line = String::new();
    let mut reader = BufReader::new(reader.take(max_bytes + 1));
    reader
        .read_line(&mut line)
        .map_err(|_| "failed to read request line")?;
    // Oversized: either we read the full max_bytes+1 window, or we hit the cap
    // exactly without a newline (still not at end-of-line).
    if line.len() as u64 > max_bytes || (!line.ends_with('\n') && line.len() as u64 >= max_bytes) {
        return Err("request line exceeds maximum size");
    }
    if line.trim().is_empty() {
        return Err("empty request");
    }
    Ok(line)
}

/// Write the session token atomically and safely:
/// - the parent directory must be a real directory (never a symlink) and, when
///   running as root (the LaunchDaemon case), must be root-owned — otherwise an
///   attacker-writable directory could plant/redirect the token file;
/// - the final path must not itself be a symlink;
/// - the token goes to a unique temp file in the same directory created with
///   `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0o640`, is `sync_all()`ed, then
///   atomically renamed into place.
///
/// Mode stays `0o640` (NOT `0o600`): the helper runs as `root:wheel`
/// LaunchDaemon while `Mirage.app` runs as the unprivileged desktop user, which
/// must still be able to read the token through the file's group.
fn write_token_file(path: &Path, token: &str) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;

    let parent_md = fs::symlink_metadata(parent)?;
    if parent_md.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!(
                "token parent directory must not be a symlink: {}",
                parent.display()
            ),
        ));
    }
    if unsafe { libc::geteuid() } == 0 {
        if parent_md.uid() != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "token parent directory must be root-owned when running as root: {}",
                    parent.display()
                ),
            ));
        }
        if (parent_md.mode() & 0o022) != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "token parent directory must not be group/world-writable when running as root: {}",
                    parent.display()
                ),
            ));
        }
    }

    // Reject a symlink at the final path outright (defence in depth: `rename`
    // would replace the link itself, but an explicit refusal is clearer and
    // keeps an attacker-planted link from ever being silently absorbed).
    if let Ok(target_md) = fs::symlink_metadata(path) {
        if target_md.file_type().is_symlink() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("token file must not be a symlink: {}", path.display()),
            ));
        }
    }

    // Unique temp name in the same directory: pid + clock + per-process sequence.
    static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let file_name = path
        .file_name()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "token path has no file name",
            )
        })?
        .to_string_lossy();
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{nonce}.{seq}",
        std::process::id()
    ));

    let mut file = match fs::OpenOptions::new()
        .write(true)
        .create_new(true) // O_CREAT | O_EXCL
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp_path)
    {
        Ok(f) => f,
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
    };
    // Pin the mode explicitly: the create-time `mode()` is still narrowed by
    // the process umask, `set_permissions` (fchmod) is not.
    if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o640)) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = file
        .write_all(token.as_bytes())
        .and_then(|_| file.sync_all())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

fn handle_client(mut stream: UnixStream, state: &HelperState) {
    // BSD/macOS inherits O_NONBLOCK from the listening UnixListener onto accepted
    // sockets (unlike Linux). Switch back to blocking so read_timeout / write_timeout
    // govern I/O instead of immediate EWOULDBLOCK on slow clients.
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    let clone = match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let line = match read_bounded_line(clone, MAX_IPC_LINE_BYTES) {
        Ok(line) => line,
        Err(msg) => {
            // Pre-auth read failure still gets a structured reply (client can tell
            // "protocol error" from "connection dropped"), then close the stream.
            let resp = HelperResponse {
                ok: false,
                running: false,
                active_interface: None,
                routes_installed: 0,
                message: msg.to_string(),
            };
            if let Ok(mut out) = serde_json::to_string(&resp) {
                out.push('\n');
                let _ = stream.write_all(out.as_bytes());
                let _ = stream.flush();
            }
            return;
        }
    };
    let resp = match serde_json::from_str::<HelperRequest>(line.trim()) {
        Ok(req) => state.handle_request(req),
        Err(e) => HelperResponse {
            ok: false,
            running: false,
            active_interface: None,
            routes_installed: 0,
            message: format!("invalid request JSON: {e}"),
        },
    };
    if let Ok(mut out) = serde_json::to_string(&resp) {
        out.push('\n');
        let _ = stream.write_all(out.as_bytes());
        let _ = stream.flush();
    }
}

/// Accept loop with bounded concurrency: each connection is handed to a worker
/// thread only after a `ConcurrencyGate` slot is acquired, so up to
/// `MAX_CONCURRENT_CLIENTS` slow/0-byte clients can be in flight at once — a
/// stalled client can no longer block the whole helper for its 5s read timeout.
fn accept_loop(
    listener: &UnixListener,
    state: &Arc<HelperState>,
    gate: &Arc<ConcurrencyGate>,
    shutdown: &AtomicBool,
) {
    while !shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let Some(slot_guard) = gate.acquire_guard(shutdown) else {
                    break;
                };
                let state = state.clone();
                std::thread::spawn(move || {
                    let _slot = slot_guard;
                    handle_client(stream, &state);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => {
                eprintln!("[mirage-tun-helper] accept error: {e}");
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

fn main() {
    let mut socket_path = PathBuf::from(DEFAULT_HELPER_SOCKET_PATH);
    let mut token_file: Option<PathBuf> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => {
                if let Some(val) = args.next() {
                    socket_path = PathBuf::from(val);
                }
            }
            "--token-file" => {
                if let Some(val) = args.next() {
                    token_file = Some(PathBuf::from(val));
                }
            }
            "--version" => {
                println!("mirage-tun-helper {}", env!("CARGO_PKG_VERSION"));
                return;
            }
            _ => {}
        }
    }

    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }

    let token = match generate_session_token() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("[mirage-tun-helper] failed to read /dev/urandom for session token: {e}");
            std::process::exit(1);
        }
    };
    let resolved_token_file = token_file.unwrap_or_else(|| {
        let mut p = socket_path.as_os_str().to_os_string();
        p.push(".token");
        PathBuf::from(p)
    });
    if let Err(e) = write_token_file(&resolved_token_file, &token) {
        eprintln!(
            "[mirage-tun-helper] failed to write token file {}: {e}",
            resolved_token_file.display()
        );
        std::process::exit(1);
    }

    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    // Close the bind→chmod permission window: create the socket under a
    // 0o077 umask (born 0600, owner-only), then widen to 0660 via chmod below.
    let prev_umask = unsafe { libc::umask(0o077) };
    let listener = match UnixListener::bind(&socket_path) {
        Ok(l) => l,
        Err(e) => {
            unsafe { libc::umask(prev_umask) };
            eprintln!(
                "[mirage-tun-helper] failed to bind UDS {}: {e}",
                socket_path.display()
            );
            std::process::exit(1);
        }
    };
    unsafe { libc::umask(prev_umask) };

    if let Ok(c_path) = CString::new(socket_path.to_string_lossy().as_bytes()) {
        unsafe {
            libc::chmod(c_path.as_ptr(), 0o660);
        }
    }
    let _ = listener.set_nonblocking(true);

    let state = Arc::new(HelperState {
        token,
        active: Mutex::new(None),
    });
    let gate = Arc::new(ConcurrencyGate::new(MAX_CONCURRENT_CLIENTS));

    eprintln!("[mirage-tun-helper] listening on {}", socket_path.display());

    accept_loop(&listener, &state, &gate, &SHUTDOWN_FLAG);

    // Explicit cleanup before exit so Drop tears down any active utun + routes.
    if let Some(mut active) = state
        .active
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        active.teardown();
    }
    let _ = fs::remove_file(&socket_path);
    let _ = fs::remove_file(&resolved_token_file);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn read_bounded_line_rejects_oversized_lines() {
        // 1 MiB 超长行、64 KiB 上限: 必须被拒 (take(max+1) 保证最多只读 max+1 字节,
        // 不会把整行灌进内存)。
        let big = "x".repeat(1024 * 1024);
        let err = read_bounded_line(big.as_bytes(), MAX_IPC_LINE_BYTES).unwrap_err();
        assert_eq!(err, "request line exceeds maximum size");

        // 恰好顶到上限且以换行结束: 合法。
        let exact = format!("{}\n", "y".repeat((MAX_IPC_LINE_BYTES - 1) as usize));
        assert!(
            read_bounded_line(exact.as_bytes(), MAX_IPC_LINE_BYTES).is_ok(),
            "恰好 max_bytes 且带换行应放行"
        );

        // 超上限 1 字节 (仍带换行): 非法。
        let over = format!("{}\n", "z".repeat(MAX_IPC_LINE_BYTES as usize));
        assert!(read_bounded_line(over.as_bytes(), MAX_IPC_LINE_BYTES).is_err());

        // 顶到上限但没有换行 (EOF): 同样按超限拒绝。
        let no_nl = "w".repeat(MAX_IPC_LINE_BYTES as usize);
        assert!(read_bounded_line(no_nl.as_bytes(), MAX_IPC_LINE_BYTES).is_err());
    }

    #[test]
    fn read_bounded_line_rejects_empty_and_accepts_normal() {
        assert_eq!(
            read_bounded_line("\n".as_bytes(), MAX_IPC_LINE_BYTES).unwrap_err(),
            "empty request"
        );
        assert_eq!(
            read_bounded_line("   \n".as_bytes(), MAX_IPC_LINE_BYTES).unwrap_err(),
            "empty request"
        );
        assert!(read_bounded_line("".as_bytes(), MAX_IPC_LINE_BYTES).is_err());

        let ok =
            read_bounded_line("{\"cmd\":\"status\"}\n".as_bytes(), MAX_IPC_LINE_BYTES).unwrap();
        assert_eq!(ok.trim(), "{\"cmd\":\"status\"}");
    }

    #[test]
    fn session_token_from_urandom_is_64_hex() {
        let tok =
            generate_session_token_from(Path::new("/dev/urandom")).expect("/dev/urandom 应可读");
        assert_eq!(tok.len(), 64, "32 字节 → 64 个 hex 字符");
        assert!(tok.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[test]
    fn session_token_fails_closed_without_urandom() {
        // 不存在的路径 → Err。**绝不**回退到时间戳等弱熵 token (fail-closed)。
        let missing = std::env::temp_dir().join("mirage-tun-helper-no-such-urandom");
        let _ = std::fs::remove_file(&missing);
        assert!(generate_session_token_from(&missing).is_err());
    }

    #[test]
    fn start_tun_is_fail_closed_until_data_plane_wired() {
        let state = HelperState {
            token: "test-token".to_string(),
            active: Mutex::new(None),
        };
        let resp = state.handle_request(HelperRequest::StartTun {
            token: "test-token".to_string(),
            mtu: 1500,
            proxy_server_ip: None,
            physical_gateway: None,
            bypass_cidrs: vec![],
        });
        assert!(!resp.ok);
        assert!(!resp.running);
        assert_eq!(resp.routes_installed, 0, "绝不能安装任何主机路由");
        assert!(resp.active_interface.is_none());
        assert!(resp.message.contains("not wired yet"));
        // 主机路由未被触碰: active guard 仍为空。
        assert!(state.active.lock().unwrap().is_none());
    }

    #[test]
    fn start_tun_rejects_bad_token_before_fail_closed() {
        let state = HelperState {
            token: "test-token".to_string(),
            active: Mutex::new(None),
        };
        let resp = state.handle_request(HelperRequest::StartTun {
            token: "wrong".to_string(),
            mtu: 1500,
            proxy_server_ip: None,
            physical_gateway: None,
            bypass_cidrs: vec![],
        });
        assert!(!resp.ok);
        assert_eq!(resp.message, "unauthorized helper token");
    }

    fn unique_test_dir(name: &str) -> PathBuf {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "mirage-tun-helper-test-{}-{}-{n}",
            std::process::id(),
            name
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create test dir");
        // 容器/沙盒中 umask 可能为 0000 (新建目录 0777), 显式收紧为 0755 模拟正常 root 目录。
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("chmod test dir");
        dir
    }

    #[test]
    fn write_token_file_sets_0640_mode_and_no_temp_leftovers() {
        let dir = unique_test_dir("token-mode");
        let path = dir.join("tok.token");
        write_token_file(&path, "secret-token").expect("write token");

        // 模式必须是 0o640（不是 0o600）：Mirage.app 以非特权桌面用户运行，
        // 需要经组权限读到 token；helper 以 root:wheel LaunchDaemon 运行。
        let md = fs::metadata(&path).expect("stat token");
        assert_eq!(md.mode() & 0o777, 0o640);
        assert_eq!(fs::read_to_string(&path).unwrap(), "secret-token");

        // 原子 rename 后不得留下任何临时文件。
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(leftovers, vec![std::ffi::OsString::from("tok.token")]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_token_file_refuses_symlink_target() {
        let dir = unique_test_dir("token-symlink");
        let real = dir.join("real");
        fs::write(&real, "orig").unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        // 目标路径是符号链接 → 必须拒绝，且链接目标文件不被触碰。
        let err = write_token_file(&link, "evil").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(fs::read_to_string(&real).unwrap(), "orig");
        assert!(fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_token_file_refuses_symlinked_parent_dir() {
        let dir = unique_test_dir("token-parent-symlink");
        let real_dir = dir.join("real");
        fs::create_dir(&real_dir).unwrap();
        let link_dir = dir.join("link-dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();

        let err = write_token_file(&link_dir.join("tok"), "secret").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(!real_dir.join("tok").exists(), "不得经符号链接父目录落盘");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_token_file_refuses_non_root_owned_parent_when_running_as_root() {
        // 仅 root（LaunchDaemon 场景）强制父目录属主；非 root 环境跳过。
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = unique_test_dir("token-parent-owner");
        if let Err(e) = std::os::unix::fs::chown(&dir, Some(65534), Some(65534)) {
            if e.kind() == std::io::ErrorKind::InvalidInput
                || e.kind() == std::io::ErrorKind::PermissionDenied
            {
                let _ = fs::remove_dir_all(&dir);
                return; // rootless userns 无映射 uid 65534 时跳过
            }
            panic!("chown failed unexpectedly: {e}");
        }
        let path = dir.join("tok");
        let err = write_token_file(&path, "secret").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // 恢复 root 属主后应重新可写。
        std::os::unix::fs::chown(&dir, Some(0), Some(0)).unwrap();
        write_token_file(&path, "secret").expect("root-owned parent accepted");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_token_file_refuses_writable_parent_when_running_as_root() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = unique_test_dir("token-parent-writable");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).unwrap();
        let err = write_token_file(&dir.join("tok"), "secret").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrency_gate_blocks_beyond_capacity_and_unblocks_on_release() {
        let gate = Arc::new(ConcurrencyGate::new(2));
        gate.acquire();
        gate.acquire();
        assert_eq!(gate.active(), 2);

        let (tx, rx) = std::sync::mpsc::channel();
        let g = gate.clone();
        std::thread::spawn(move || {
            g.acquire();
            tx.send(()).unwrap();
        });
        // 满槽时第 3 个 acquire 必须阻塞。
        assert!(
            rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "capacity exhausted → acquire must block"
        );
        gate.release();
        assert!(
            rx.recv_timeout(Duration::from_secs(2)).is_ok(),
            "release must unblock queued acquire"
        );
    }

    #[test]
    fn accept_loop_bounds_concurrent_slow_clients() {
        // 16 个“0 字节慢客户端”占满槽位后，第 17 个客户端的请求在槽位释放前
        // 绝不会被处理（旧同步 accept 循环会被拖满 5s/连接）。
        let dir = unique_test_dir("accept-loop");
        let sock = dir.join("s.sock");
        let state = Arc::new(HelperState {
            token: "test-token".to_string(),
            active: Mutex::new(None),
        });
        let gate = Arc::new(ConcurrencyGate::new(MAX_CONCURRENT_CLIENTS));
        let shutdown = Arc::new(AtomicBool::new(false));

        let (sock2, state2, gate2, shutdown2) =
            (sock.clone(), state.clone(), gate.clone(), shutdown.clone());
        let server = std::thread::spawn(move || {
            let listener = UnixListener::bind(&sock2).expect("bind test socket");
            listener.set_nonblocking(true).unwrap();
            accept_loop(&listener, &state2, &gate2, &shutdown2);
        });

        // 等待 socket 文件出现（最多 2s）。
        for _ in 0..200 {
            if sock.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(sock.exists(), "test socket should be bound");

        let mut slow: Vec<UnixStream> = Vec::new();
        for _ in 0..MAX_CONCURRENT_CLIENTS {
            slow.push(UnixStream::connect(&sock).expect("connect slow client"));
        }
        // 给 accept 循环时间把 16 个连接都收下（每个 handler 阻塞在读上）。
        std::thread::sleep(Duration::from_millis(300));

        // 第 17 个客户端发送合法请求：槽位满 → 不得有响应（1s 内超时）。
        let mut busy = UnixStream::connect(&sock).expect("connect 17th client");
        busy.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        busy.write_all(b"{\"cmd\":\"status\",\"token\":\"test-token\"}\n")
            .unwrap();
        let mut probe = BufReader::new(busy.try_clone().unwrap());
        let mut line = String::new();
        let timed_out = probe.read_line(&mut line).is_err();
        assert!(
            timed_out,
            "17th client must not be served while all slots are busy"
        );

        // 释放全部慢客户端：handler 读到 EOF 退出并归还槽位。
        drop(slow);

        // 槽位归还后第 17 个客户端的请求应被正常处理。
        busy.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut buf = [0u8; 512];
        let n = busy
            .read(&mut buf)
            .expect("17th client served after release");
        let resp: serde_json::Value =
            serde_json::from_slice(&buf[..n]).expect("valid helper response JSON");
        assert_eq!(resp["ok"], serde_json::json!(true));

        let _ = fs::remove_dir_all(&dir);
        shutdown.store(true, Ordering::Relaxed);
        server.join().expect("accept loop thread");
    }
}
