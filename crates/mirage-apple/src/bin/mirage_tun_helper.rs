//! Lightweight privileged TUN helper daemon (`mirage-tun-helper`) for macOS 13+.
//!
//! Binds a `0660` Unix Domain Socket (default `/var/run/mirage-tun-helper.sock`),
//! validates a per-session auth token on every JSON command (`status`, `start_tun`,
//! `stop_tun`), manages native Darwin `utun` + split routes (`0.0.0.0/1` & `128.0.0.0/1`
//! with gateway/server bypass), and guarantees route rollback on stop, signal, or Drop.

use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

// NOTE: `compute_split_route_plan` / `open_macos_utun` are intentionally NOT imported yet:
// the StartTun path is fail-closed until the SCM_RIGHTS utun FD handoff + packet pump data
// plane is wired (see HelperState::handle_request). Re-add them in that milestone.
use mirage_apple::tun_backend::{
    validate_helper_token, HelperRequest, HelperResponse, SplitRoutePlan,
    DEFAULT_HELPER_SOCKET_PATH,
};

/// Hard cap on a single pre-auth IPC request line (pre-auth OOM DoS defence).
const MAX_IPC_LINE_BYTES: u64 = 64 * 1024;

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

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
                    .args(["-n", "delete", "-net", &r.destination, "-interface", &r.via])
                    .status();
            }
            for r in &self.plan.bypass_routes {
                let flag = if r.destination.contains(':') {
                    "-inet6"
                } else {
                    "-net"
                };
                let _ = Command::new("/sbin/route")
                    .args(["-n", "delete", flag, &r.destination, &r.via])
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
        let flag = if r.destination.contains(':') {
            "-inet6"
        } else {
            "-net"
        };
        let _ = Command::new("/sbin/route")
            .args(["-n", "add", flag, &r.destination, &r.via])
            .status();
    }
    for r in &plan.tun_routes {
        let status = Command::new("/sbin/route")
            .args(["-n", "add", "-net", &r.destination, "-interface", &r.via])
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
    if line.len() as u64 > max_bytes
        || (!line.ends_with('\n') && line.len() as u64 >= max_bytes)
    {
        return Err("request line exceeds maximum size");
    }
    if line.trim().is_empty() {
        return Err("empty request");
    }
    Ok(line)
}

fn write_token_file(path: &Path, token: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o640)
        .open(path)?;
    file.write_all(token.as_bytes())?;
    file.flush()
}

fn handle_client(mut stream: UnixStream, state: &HelperState) {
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
            eprintln!(
                "[mirage-tun-helper] failed to read /dev/urandom for session token: {e}"
            );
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
    let listener = match UnixListener::bind(&socket_path) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "[mirage-tun-helper] failed to bind UDS {}: {e}",
                socket_path.display()
            );
            std::process::exit(1);
        }
    };

    if let Ok(c_path) = CString::new(socket_path.to_string_lossy().as_bytes()) {
        unsafe {
            libc::chmod(c_path.as_ptr(), 0o660);
        }
    }
    let _ = listener.set_nonblocking(true);

    let state = HelperState {
        token,
        active: Mutex::new(None),
    };

    eprintln!("[mirage-tun-helper] listening on {}", socket_path.display());

    while !SHUTDOWN_FLAG.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                handle_client(stream, &state);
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

        let ok = read_bounded_line("{\"cmd\":\"status\"}\n".as_bytes(), MAX_IPC_LINE_BYTES).unwrap();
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
}
