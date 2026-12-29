//! Platform-agnostic TUN backend abstraction for macOS / Apple clients.
//!
//! - Phase 1/2 (v0.1): SystemProxyOnly (Mixed HTTP/SOCKS5 inbound, zero root / zero NE cert).
//! - Phase 3 (v0.2): Zero-account privileged `mirage-tun-helper` LaunchDaemon creating native
//!   Darwin `utun` + split routes (`0.0.0.0/1`, `128.0.0.0/1`) with gateway/server bypass.
//! - Future (Apple Developer account / iOS): `PacketChannelBackend` bridged to
//!   `NEPacketTunnelProvider.packetFlow` without changing core routing/tunnel code.

use std::collections::VecDeque;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// Darwin/macOS `AF_INET` (2) and `AF_INET6` (30) values used in the 4-byte `utun` header.
pub const DARWIN_AF_INET: u32 = 2;
pub const DARWIN_AF_INET6: u32 = 30;

/// Default Unix Domain Socket path used by `mirage-tun-helper`.
pub const DEFAULT_HELPER_SOCKET_PATH: &str = "/var/run/mirage-tun-helper.sock";

/// Active packet-capture mode of the Apple client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunMode {
    SystemProxyOnly,
    UtunFd { fd: i32, mtu: u16 },
    PacketSource { mtu: u16 },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TunStats {
    pub packets_in: u64,
    pub packets_out: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
}

/// Platform-neutral IP packet transport interface.
pub trait TunBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn mtu(&self) -> u16;
    fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn write_packet(&self, pkt: &[u8]) -> io::Result<usize>;
    fn shutdown(&self);
    fn is_shutdown(&self) -> bool;
}

// ============================================================================
// Darwin 4-byte `utun` AF_INET / AF_INET6 packet framing
// ============================================================================

/// Prepends the 4-byte big-endian Darwin address family header (`AF_INET=2` or `AF_INET6=30`)
/// required when writing raw IP packets to a macOS `utun` socket.
pub fn frame_utun_packet(ip_packet: &[u8]) -> io::Result<Vec<u8>> {
    if ip_packet.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cannot frame empty IP packet",
        ));
    }
    let version = ip_packet[0] >> 4;
    let family = match version {
        4 => DARWIN_AF_INET,
        6 => DARWIN_AF_INET6,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported IP version nibble: {version}"),
            ));
        }
    };
    let mut framed = Vec::with_capacity(4 + ip_packet.len());
    framed.extend_from_slice(&family.to_be_bytes());
    framed.extend_from_slice(ip_packet);
    Ok(framed)
}

/// Strips and validates the 4-byte big-endian Darwin `utun` header, returning `(af, ip_payload)`.
pub fn unframe_utun_packet(utun_frame: &[u8]) -> io::Result<(u32, &[u8])> {
    if utun_frame.len() < 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "utun frame shorter than 5 bytes",
        ));
    }
    let family = u32::from_be_bytes([utun_frame[0], utun_frame[1], utun_frame[2], utun_frame[3]]);
    let payload = &utun_frame[4..];
    let version = payload[0] >> 4;
    match (family, version) {
        (DARWIN_AF_INET, 4) | (DARWIN_AF_INET6, 6) => Ok((family, payload)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("utun header family {family} mismatches IP version {version}"),
        )),
    }
}

// ============================================================================
// Split-Route Plan Calculator (Zero Routing Loops)
// ============================================================================

/// A strictly-parsed route destination. Can only be constructed from canonical
/// CIDR / IP text via [`RouteDestination::parse`], `FromStr`, or serde
/// deserialization — all of which go through `IpNet`'s strict parser. Strings
/// containing shell metacharacters, whitespace, or leading `-` (flag injection
/// into `/sbin/route` argv) can never enter the plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteDestination(IpNet);

impl RouteDestination {
    /// Strict parse: rejects anything neither `IpNet` (CIDR) nor `IpAddr`
    /// (bare host address) can parse — flags, whitespace, shell
    /// metacharacters, out-of-range prefixes, … Bare IPs canonicalize to
    /// `/32` or `/128` host routes.
    pub fn parse(raw: &str) -> Result<Self, ipnet::AddrParseError> {
        match raw.parse::<IpNet>() {
            Ok(net) => Ok(RouteDestination(net)),
            Err(net_err) => Ok(RouteDestination(IpNet::from(
                raw.parse::<IpAddr>().map_err(|_| net_err)?,
            ))),
        }
    }

    /// Wrap an already-parsed network (e.g. produced from a plain `IpAddr`).
    pub fn from_net(net: IpNet) -> Self {
        RouteDestination(net)
    }

    pub fn net(&self) -> &IpNet {
        &self.0
    }

    pub fn into_inner(self) -> IpNet {
        self.0
    }
}

impl std::str::FromStr for RouteDestination {
    type Err = ipnet::AddrParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl std::fmt::Display for RouteDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0.to_string())
    }
}

impl Serialize for RouteDestination {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0.to_string())
    }
}

impl<'de> Deserialize<'de> for RouteDestination {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(|e| {
            serde::de::Error::custom(format!("invalid route destination {raw:?}: {e}"))
        })
    }
}

/// A catch-all route steering matched traffic into the utun device, installed
/// as `/sbin/route -n add -net <destination> -interface <interface>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunRoute {
    pub destination: RouteDestination,
    /// Kernel-assigned interface name (e.g. `utun5`).
    pub interface: String,
}

/// A bypass route keeping traffic off the tunnel, installed as
/// `/sbin/route -n add <-net|-inet6> <destination> <gateway>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BypassRoute {
    pub destination: RouteDestination,
    pub gateway: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitRoutePlan {
    pub tun_routes: Vec<TunRoute>,
    pub bypass_routes: Vec<BypassRoute>,
}

/// Computes a split-tunnel routing plan for macOS `utun`:
/// - Installs `0.0.0.0/1` and `128.0.0.0/1` via `tun_iface` (outranking `0.0.0.0/0` without
///   deleting the system's underlying physical default route).
/// - Adds explicit host bypass route for `proxy_server_ip` via `physical_gateway` so Mirage
///   tunnel traffic never loops back into `utun`.
/// - Adds deduplicated extra bypass CIDRs matching `physical_gateway`'s address family.
pub fn compute_split_route_plan(
    tun_iface: &str,
    physical_gateway: Option<IpAddr>,
    proxy_server_ip: Option<IpAddr>,
    extra_bypass_cidrs: &[String],
) -> SplitRoutePlan {
    // The two catch-all /1 routes are static literals; parsing them here (and
    // only here) keeps the typed `RouteDestination` as the single source of
    // truth for anything handed to `/sbin/route`.
    let tun_routes = vec![
        TunRoute {
            destination: RouteDestination::parse("0.0.0.0/1").expect("static 0.0.0.0/1 must parse"),
            interface: tun_iface.to_string(),
        },
        TunRoute {
            destination: RouteDestination::parse("128.0.0.0/1")
                .expect("static 128.0.0.0/1 must parse"),
            interface: tun_iface.to_string(),
        },
    ];

    let mut bypass_routes: Vec<BypassRoute> = Vec::new();
    let mut push_unique = |dest: RouteDestination, gw: IpAddr| {
        if !bypass_routes
            .iter()
            .any(|r| r.destination == dest && r.gateway == gw)
        {
            bypass_routes.push(BypassRoute {
                destination: dest,
                gateway: gw,
            });
        }
    };

    if let Some(gw) = physical_gateway {
        if let Some(server_ip) = proxy_server_ip {
            let same_family = matches!(
                (gw, server_ip),
                (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
            );
            if same_family && !server_ip.is_loopback() && !server_ip.is_unspecified() {
                push_unique(RouteDestination::from_net(IpNet::from(server_ip)), gw);
            }
        }

        for raw in extra_bypass_cidrs {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed = trimmed
                .parse::<IpNet>()
                .ok()
                .or_else(|| trimmed.parse::<IpAddr>().ok().map(IpNet::from));
            let Some(net) = parsed else { continue };
            let same_family = matches!(
                (gw, net),
                (IpAddr::V4(_), IpNet::V4(_)) | (IpAddr::V6(_), IpNet::V6(_))
            );
            if same_family {
                push_unique(RouteDestination::from_net(net), gw);
            }
        }
    }

    SplitRoutePlan {
        tun_routes,
        bypass_routes,
    }
}

// ============================================================================
// UDS Helper Control Protocol & Status Snapshot
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperRequest {
    Status {
        token: String,
    },
    StartTun {
        token: String,
        #[serde(default = "default_tun_mtu")]
        mtu: u16,
        #[serde(default)]
        proxy_server_ip: Option<String>,
        #[serde(default)]
        physical_gateway: Option<String>,
        #[serde(default)]
        bypass_cidrs: Vec<String>,
    },
    StopTun {
        token: String,
    },
}

fn default_tun_mtu() -> u16 {
    1500
}

impl HelperRequest {
    pub fn token(&self) -> &str {
        match self {
            Self::Status { token } | Self::StartTun { token, .. } | Self::StopTun { token } => {
                token
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperResponse {
    pub ok: bool,
    pub running: bool,
    pub active_interface: Option<String>,
    pub routes_installed: usize,
    pub message: String,
}

/// JSON snapshot returned by `mirage_apple_tun_status_json()` (matches Swift `TunHelperStatus`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunStatusSnapshot {
    pub installed: bool,
    pub running: bool,
    pub active_interface: Option<String>,
    pub message: String,
}

/// Constant-time helper session token validator (rejects empty tokens).
pub fn validate_helper_token(expected: &str, provided: &str) -> bool {
    let eb = expected.as_bytes();
    let pb = provided.as_bytes();
    if eb.is_empty() || eb.len() != pb.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (a, b) in eb.iter().zip(pb.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

// ============================================================================
// Native macOS Darwin `utun` Socket Creator (`com.apple.net.utun_control`)
// ============================================================================

#[cfg(target_os = "macos")]
pub fn open_macos_utun() -> io::Result<(i32, String)> {
    use std::ffi::CStr;
    use std::mem;

    const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
    const UTUN_OPT_IFNAME: libc::c_int = 2;

    let fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut info: libc::ctl_info = unsafe { mem::zeroed() };
    for (dst, &src) in info.ctl_name.iter_mut().zip(UTUN_CONTROL_NAME.iter()) {
        *dst = src as libc::c_char;
    }

    if unsafe { libc::ioctl(fd, libc::CTLIOCGINFO, &mut info) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    let addr = libc::sockaddr_ctl {
        sc_len: mem::size_of::<libc::sockaddr_ctl>() as u8,
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: info.ctl_id,
        sc_unit: 0, // Auto-assign next available utunN
        sc_reserved: [0; 5],
    };

    let rc = unsafe {
        libc::connect(
            fd,
            (&addr as *const libc::sockaddr_ctl).cast::<libc::sockaddr>(),
            mem::size_of::<libc::sockaddr_ctl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    let mut ifname_buf = [0 as libc::c_char; libc::IFNAMSIZ];
    let mut ifname_len = ifname_buf.len() as libc::socklen_t;
    let opt_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            ifname_buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut ifname_len,
        )
    };
    if opt_rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }

    let ifname = unsafe { CStr::from_ptr(ifname_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    Ok((fd, ifname))
}

#[cfg(not(target_os = "macos"))]
pub fn open_macos_utun() -> io::Result<(i32, String)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native Darwin utun creation is only available on macOS",
    ))
}

// ============================================================================
// Concrete Backends
// ============================================================================

/// Handle for a macOS `utun` file descriptor handed over by `mirage-tun-helper`.
pub struct UtunFdBackend {
    fd: i32,
    mtu: u16,
    closed: AtomicBool,
}

impl UtunFdBackend {
    pub fn new(fd: i32, mtu: u16) -> io::Result<Self> {
        if fd < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "utun fd must be non-negative",
            ));
        }
        Ok(Self {
            fd,
            mtu: mtu.clamp(1280, 9000),
            closed: AtomicBool::new(false),
        })
    }

    pub fn raw_fd(&self) -> i32 {
        self.fd
    }
}

impl TunBackend for UtunFdBackend {
    fn name(&self) -> &'static str {
        "utun-fd"
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        if self.is_shutdown() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "utun backend is shut down",
            ));
        }
        let mut framed = vec![0u8; buf.len() + 4];
        let n = unsafe {
            libc::read(
                self.fd,
                framed.as_mut_ptr().cast::<libc::c_void>(),
                framed.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let (_, payload) = unframe_utun_packet(&framed[..n as usize])?;
        if payload.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "utun packet exceeds buffer",
            ));
        }
        buf[..payload.len()].copy_from_slice(payload);
        Ok(payload.len())
    }

    fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        if self.is_shutdown() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "utun backend is shut down",
            ));
        }
        let framed = frame_utun_packet(pkt)?;
        let n = unsafe {
            libc::write(
                self.fd,
                framed.as_ptr().cast::<libc::c_void>(),
                framed.len(),
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((n as usize).saturating_sub(4))
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn is_shutdown(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

/// In-memory bounded packet queue backend ready for `NEPacketTunnelProvider`
/// (`packetFlow.readPackets` / `writePackets`) and deterministic unit tests.
pub struct PacketChannelBackend {
    mtu: u16,
    capacity: usize,
    inbound: Mutex<VecDeque<Vec<u8>>>,
    outbound: Mutex<VecDeque<Vec<u8>>>,
    closed: AtomicBool,
    packets_in: AtomicU64,
    packets_out: AtomicU64,
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

impl PacketChannelBackend {
    pub fn new(mtu: u16, capacity: usize) -> Self {
        Self {
            mtu: mtu.clamp(1280, 9000),
            capacity: capacity.max(16),
            inbound: Mutex::new(VecDeque::new()),
            outbound: Mutex::new(VecDeque::new()),
            closed: AtomicBool::new(false),
            packets_in: AtomicU64::new(0),
            packets_out: AtomicU64::new(0),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
        }
    }

    /// Host side pushes an IP packet captured from `NEPacketTunnelProvider`.
    pub fn push_inbound(&self, pkt: Vec<u8>) -> io::Result<()> {
        if self.is_shutdown() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "backend closed"));
        }
        let mut q = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= self.capacity {
            q.pop_front();
        }
        let len = pkt.len() as u64;
        q.push_back(pkt);
        self.packets_in.fetch_add(1, Ordering::Relaxed);
        self.bytes_in.fetch_add(len, Ordering::Relaxed);
        Ok(())
    }

    /// Host side drains an IP packet produced by the Rust engine to deliver to OS.
    pub fn pop_outbound(&self) -> Option<Vec<u8>> {
        let mut q = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
        q.pop_front()
    }

    pub fn stats(&self) -> TunStats {
        TunStats {
            packets_in: self.packets_in.load(Ordering::Relaxed),
            packets_out: self.packets_out.load(Ordering::Relaxed),
            bytes_in: self.bytes_in.load(Ordering::Relaxed),
            bytes_out: self.bytes_out.load(Ordering::Relaxed),
        }
    }
}

impl TunBackend for PacketChannelBackend {
    fn name(&self) -> &'static str {
        "packet-channel"
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        if self.is_shutdown() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "backend closed"));
        }
        let mut q = self.inbound.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pkt) = q.pop_front() else {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no packet queued",
            ));
        };
        if pkt.len() > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "packet exceeds receive buffer",
            ));
        }
        buf[..pkt.len()].copy_from_slice(&pkt);
        Ok(pkt.len())
    }

    fn write_packet(&self, pkt: &[u8]) -> io::Result<usize> {
        if self.is_shutdown() {
            return Err(io::Error::new(io::ErrorKind::BrokenPipe, "backend closed"));
        }
        let mut q = self.outbound.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= self.capacity {
            q.pop_front();
        }
        q.push_back(pkt.to_vec());
        self.packets_out.fetch_add(1, Ordering::Relaxed);
        self.bytes_out
            .fetch_add(pkt.len() as u64, Ordering::Relaxed);
        Ok(pkt.len())
    }

    fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
    }

    fn is_shutdown(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_destination_accepts_only_strict_cidr_or_ip() {
        let ok = ["203.0.113.0/24", "2001:db8::/32", "192.0.2.1", "0.0.0.0/1"];
        for good in ok {
            let d = RouteDestination::parse(good)
                .unwrap_or_else(|e| panic!("{good:?} should parse: {e}"));
            assert!(!d.to_string().is_empty());
        }
        // Bare IP canonicalizes to a host route (matches /sbin/route -host form).
        assert_eq!(
            RouteDestination::parse("192.0.2.1").unwrap().to_string(),
            "192.0.2.1/32"
        );
    }

    #[test]
    fn route_destination_rejects_shell_and_flag_injection() {
        // 任何无法被 IpNet 严格解析的字符串（含 flag 注入、shell 元字符、空白、
        // 前导 `-`）都必须被拒 —— `/sbin/route` argv 永远拿不到这类字符串。
        let bad = [
            "-inet6",
            "-interface utun5",
            "--",
            "0.0.0.0/1; rm -rf /",
            "0.0.0.0/1 && curl example.com",
            "0.0.0.0/1\n10.0.0.0/8",
            "10.0.0.0/8 192.0.2.1",
            "$(id)",
            "`id`",
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "999.999.999.999/24",
            "",
            "   ",
            "example.com/24",
        ];
        for raw in bad {
            assert!(
                RouteDestination::parse(raw).is_err(),
                "must reject injection string {raw:?}"
            );
        }
    }

    #[test]
    fn route_destination_serde_rejects_injection() {
        let d: RouteDestination =
            serde_json::from_str("\"198.51.100.0/24\"").expect("valid CIDR deserializes");
        assert_eq!(d.to_string(), "198.51.100.0/24");
        assert!(serde_json::from_str::<RouteDestination>("\"-net 0.0.0.0/0\"").is_err());
        assert!(serde_json::from_str::<RouteDestination>("\"x; touch /tmp/pwned\"").is_err());
        // Round-trip through JSON keeps the canonical typed form.
        let plan = compute_split_route_plan(
            "utun5",
            Some("192.168.1.1".parse().unwrap()),
            Some("203.0.113.42".parse().unwrap()),
            &["198.51.100.0/24".to_string()],
        );
        let json = serde_json::to_string(&plan).expect("serialize plan");
        let back: SplitRoutePlan = serde_json::from_str(&json).expect("deserialize plan");
        assert_eq!(plan, back);
    }

    #[test]
    fn split_route_plan_is_strongly_typed() {
        let plan = compute_split_route_plan(
            "utun7",
            Some("2001:db8::1".parse().unwrap()),
            Some("2001:db8::abcd".parse().unwrap()),
            &["2001:db8:1::/48".to_string(), "not-a-cidr".to_string()],
        );
        assert_eq!(plan.tun_routes.len(), 2);
        assert_eq!(plan.tun_routes[0].destination.to_string(), "0.0.0.0/1");
        assert_eq!(plan.tun_routes[1].destination.to_string(), "128.0.0.0/1");
        assert_eq!(plan.tun_routes[0].interface, "utun7");
        // IPv6 gateway: server /128 + matching-family extra CIDR; unparseable junk skipped.
        assert_eq!(plan.bypass_routes.len(), 2);
        assert_eq!(
            plan.bypass_routes[0].destination.to_string(),
            "2001:db8::abcd/128"
        );
        assert_eq!(
            plan.bypass_routes[0].gateway,
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(
            plan.bypass_routes[1].destination.to_string(),
            "2001:db8:1::/48"
        );
    }
}
