//! Lightweight privileged TUN helper daemon (`mirage-tun-helper`) for macOS 13+.
//!
//! Binds a `0660` Unix Domain Socket (default `/var/run/mirage-tun-helper.sock`),
//! validates a per-session auth token on every JSON command (`status`, `start_tun`,
//! `stop_tun`), manages native Darwin `utun` + split routes (`0.0.0.0/1` & `128.0.0.0/1`
//! with gateway/server bypass), and guarantees route rollback on stop, signal, or Drop.

use std::ffi::CString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use mirage_apple::tun_backend::{
    compute_split_route_plan, open_macos_utun, validate_helper_token, HelperRequest,
    HelperResponse, SplitRoutePlan, DEFAULT_HELPER_SOCKET_PATH,
};

static SHUTDOWN_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN_FLAG.store(true, Ordering::SeqCst);
}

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
            HelperRequest::StartTun {
                mtu,
                proxy_server_ip,
                physical_gateway,
                bypass_cidrs,
                ..
            } => {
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

                let (fd, iface) = match open_macos_utun() {
                    Ok(v) => v,
                    Err(e) => {
                        return HelperResponse {
                            ok: false,
                            running: false,
                            active_interface: None,
                            routes_installed: 0,
                            message: format!("failed to open utun: {e}"),
                        };
                    }
                };

                let gw = physical_gateway
                    .as_deref()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok());
                let server = proxy_server_ip
                    .as_deref()
                    .and_then(|s| s.trim().parse::<IpAddr>().ok());
                let plan = compute_split_route_plan(&iface, gw, server, &bypass_cidrs);

                if let Err(e) = configure_utun_and_routes(&iface, mtu.clamp(1280, 9000), &plan) {
                    let mut rollback = ActiveTunGuard { fd, iface, plan };
                    rollback.teardown();
                    return HelperResponse {
                        ok: false,
                        running: false,
                        active_interface: None,
                        routes_installed: 0,
                        message: format!("failed to configure utun routes: {e}"),
                    };
                }

                let route_count = plan.tun_routes.len() + plan.bypass_routes.len();
                let iface_name = iface.clone();
                *guard = Some(ActiveTunGuard { fd, iface, plan });
                HelperResponse {
                    ok: true,
                    running: true,
                    active_interface: Some(iface_name.clone()),
                    routes_installed: route_count,
                    message: format!("utun {iface_name} active ({route_count} routes)"),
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

fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        if f.read_exact(&mut bytes).is_ok() {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("mirage-tun-{nanos:032x}")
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
    let mut line = String::new();
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
        return;
    }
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

    let token = generate_session_token();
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
