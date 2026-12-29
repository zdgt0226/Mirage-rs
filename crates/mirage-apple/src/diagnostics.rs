//! Node latency probe, 4-step connectivity check, and credential-redacted log export.

use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use mirage_rs::node_uri::NodeUri;
use mirage_rs::proxy::probe::{probe_mirage, ProbeOutcome};
use serde::Serialize;

/// Upstream Mirage-rs protocol baseline version (single source of truth).
pub const UPSTREAM_PROTOCOL_VERSION: &str = "0.17.13";

#[derive(Debug, Clone, Serialize)]
pub struct NodeTestResult {
    pub ok: bool,
    pub tcp_ms: Option<u64>,
    pub handshake_ms: Option<u64>,
    pub unconfirmed: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticStep {
    pub id: &'static str,
    pub status: &'static str, // "ok" | "warn" | "fail"
    pub rtt_ms: Option<u64>,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectivityReport {
    pub version: String,
    pub upstream_protocol_version: &'static str,
    pub steps: Vec<DiagnosticStep>,
}

/// Redacts password credentials from a single `mirage://` URI (never exposes password).
pub fn redact_uri(uri: &str) -> String {
    let trimmed = uri.trim();
    const SCHEME: &str = "mirage://";
    if let Some(rest) = trimmed.strip_prefix(SCHEME) {
        if let Some((_, host_and_rest)) = rest.rsplit_once('@') {
            return format!("{SCHEME}***@{host_and_rest}");
        }
        return format!("{SCHEME}***");
    }
    trimmed.to_string()
}

/// Redacts any embedded `mirage://<secret>@...` credentials in an arbitrary log line.
pub fn redact_log_line(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find("mirage://") {
        out.push_str(&rest[..pos]);
        let after_scheme = &rest[pos + "mirage://".len()..];
        let token_end = after_scheme
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')' | ','))
            .unwrap_or(after_scheme.len());
        let token = &after_scheme[..token_end];
        if let Some((_, host_part)) = token.rsplit_once('@') {
            out.push_str("mirage://***@");
            out.push_str(host_part);
        } else {
            out.push_str("mirage://***");
        }
        rest = &after_scheme[token_end..];
    }
    out.push_str(rest);
    out
}

/// Returns recent logs from `mirage_rs::monitor::GLOBAL_LOGGER` with all `mirage://`
/// credentials redacted, serialized as a JSON array of strings.
pub fn recent_logs_json(limit: usize) -> String {
    let cap = if limit == 0 { 300 } else { limit.min(2000) };
    let all = mirage_rs::monitor::GLOBAL_LOGGER.get_logs();
    let start = all.len().saturating_sub(cap);
    let redacted: Vec<String> = all[start..]
        .iter()
        .map(|line| redact_log_line(line.trim_end_matches(['\r', '\n'])))
        .collect();
    serde_json::to_string(&redacted).unwrap_or_else(|_| "[]".to_string())
}

/// Runs a full Mirage TLS camouflage handshake + auth probe for `uri`.
pub fn test_node_uri(rt: &tokio::runtime::Runtime, uri: &str, timeout_ms: u64) -> NodeTestResult {
    let parsed = match NodeUri::parse(uri) {
        Ok(p) => p,
        Err(e) => {
            return NodeTestResult {
                ok: false,
                tcp_ms: None,
                handshake_ms: None,
                unconfirmed: false,
                error: Some(format!("invalid node URI: {e}")),
            };
        }
    };
    let timeout_secs = timeout_ms.max(1000).div_ceil(1000);
    let outcome = rt.block_on(probe_mirage(
        &parsed.host,
        parsed.port,
        &parsed.password,
        &parsed.sni,
        parsed.pfs.unwrap_or(false),
        timeout_secs,
        None,
    ));
    match outcome {
        ProbeOutcome::Ok {
            tcp_ms,
            handshake_ms,
            ..
        } => NodeTestResult {
            ok: true,
            tcp_ms: Some(tcp_ms),
            handshake_ms: Some(handshake_ms),
            unconfirmed: false,
            error: None,
        },
        ProbeOutcome::Unconfirmed { tcp_ms, note } => NodeTestResult {
            ok: false,
            tcp_ms: Some(tcp_ms),
            handshake_ms: None,
            unconfirmed: true,
            error: Some(note),
        },
        ProbeOutcome::Fail(err) => NodeTestResult {
            ok: false,
            tcp_ms: None,
            handshake_ms: None,
            unconfirmed: false,
            error: Some(redact_log_line(&err)),
        },
    }
}

/// Queries the OS routing table via a connected UDP socket (sends zero packets)
/// to determine whether a non-loopback local network interface is available.
fn check_local_interface() -> DiagnosticStep {
    // RFC 5737 TEST-NET-3 address: UDP connect() only inspects the kernel route table
    // and selects a local source IP; zero datagrams are transmitted.
    let probe_v4 = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("203.0.113.1:53")?;
            s.local_addr()
        })
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified());

    if let Some(ip) = probe_v4 {
        return DiagnosticStep {
            id: "network",
            status: "ok",
            rtt_ms: None,
            detail: format!("local interface ready ({ip})"),
        };
    }

    let probe_v6 = UdpSocket::bind("[::]:0")
        .and_then(|s| {
            s.connect("[2001:db8::1]:53")?;
            s.local_addr()
        })
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_loopback() && !ip.is_unspecified());

    if let Some(ip) = probe_v6 {
        return DiagnosticStep {
            id: "network",
            status: "ok",
            rtt_ms: None,
            detail: format!("local IPv6 interface ready ({ip})"),
        };
    }

    DiagnosticStep {
        id: "network",
        status: "fail",
        rtt_ms: None,
        detail: "no active non-loopback network route detected".to_string(),
    }
}

/// Sends a standard RFC 1035 UDP DNS A query for `example.com` to `direct_dns:53`
/// using an address-family-matched socket (`0.0.0.0:0` for IPv4, `[::]:0` for IPv6).
pub fn probe_direct_dns(direct_dns: &str, timeout: Duration) -> Result<u64, String> {
    let server_ip: IpAddr = direct_dns
        .trim()
        .parse()
        .map_err(|_| format!("invalid DNS IP literal: {}", direct_dns.trim()))?;
    let bind_addr: SocketAddr = match server_ip {
        IpAddr::V4(_) => SocketAddr::from(([0, 0, 0, 0], 0)),
        IpAddr::V6(_) => SocketAddr::from(([0u16; 8], 0)),
    };
    let target = SocketAddr::new(server_ip, 53);

    let sock = UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind failed: {e}"))?;
    sock.set_read_timeout(Some(timeout))
        .map_err(|e| format!("set read timeout failed: {e}"))?;
    sock.set_write_timeout(Some(timeout))
        .map_err(|e| format!("set write timeout failed: {e}"))?;

    let tx_id: u16 = ((std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0x1234))
        & 0xFFFF) as u16;
    let query: [u8; 29] = [
        (tx_id >> 8) as u8,
        (tx_id & 0xFF) as u8,
        0x01,
        0x00, // Standard query, RD=1
        0x00,
        0x01, // QDCOUNT=1
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        7,
        b'e',
        b'x',
        b'a',
        b'm',
        b'p',
        b'l',
        b'e',
        3,
        b'c',
        b'o',
        b'm',
        0x00,
        0x00,
        0x01, // QTYPE=A
        0x00,
        0x01, // QCLASS=IN
    ];

    let start = Instant::now();
    sock.send_to(&query, target)
        .map_err(|e| format!("UDP send failed: {e}"))?;
    let mut resp = [0u8; 512];
    let (n, _) = sock
        .recv_from(&mut resp)
        .map_err(|e| format!("DNS response timed out or failed: {e}"))?;
    let rtt_ms = (start.elapsed().as_millis() as u64).max(1);
    if n < 12 || resp[0] != query[0] || resp[1] != query[1] || (resp[2] & 0x80) == 0 {
        return Err("invalid DNS response header".to_string());
    }
    Ok(rtt_ms)
}

/// Runs the 4-step connectivity diagnostic matching Mirage-Android & macOS Design Manual:
/// 1. Local network interface check
/// 2. Direct UDP DNS probe (`example.com`)
/// 3. Active node handshake RTT (if configured)
/// 4. Embedded core version info
pub fn run_connectivity_check(
    rt: &tokio::runtime::Runtime,
    direct_dns: &str,
    active_node_uri: Option<&str>,
    active_node_name: Option<&str>,
) -> ConnectivityReport {
    let step1 = check_local_interface();

    let dns_ip = direct_dns.trim();
    let step2 = match probe_direct_dns(dns_ip, Duration::from_secs(3)) {
        Ok(rtt) => DiagnosticStep {
            id: "direct_dns",
            status: "ok",
            rtt_ms: Some(rtt),
            detail: format!("{dns_ip} responded in {rtt}ms"),
        },
        Err(e) => DiagnosticStep {
            id: "direct_dns",
            status: "fail",
            rtt_ms: None,
            detail: format!("{dns_ip}: {e}"),
        },
    };

    let step3 = match active_node_uri.map(str::trim).filter(|s| !s.is_empty()) {
        Some(uri) => {
            let label = active_node_name
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| {
                    NodeUri::parse(uri)
                        .map(|n| format!("{}:{}", n.host, n.port))
                        .unwrap_or_else(|_| "unknown".to_string())
                });
            let res = test_node_uri(rt, uri, 5000);
            if res.ok {
                let rtt = res.handshake_ms.or(res.tcp_ms);
                DiagnosticStep {
                    id: "active_node",
                    status: "ok",
                    rtt_ms: rtt,
                    detail: format!("{label} handshake {}ms", rtt.unwrap_or(0)),
                }
            } else {
                DiagnosticStep {
                    id: "active_node",
                    status: "fail",
                    rtt_ms: res.tcp_ms,
                    detail: format!(
                        "{label}: {}",
                        res.error.unwrap_or_else(|| "unreachable".to_string())
                    ),
                }
            }
        }
        None => DiagnosticStep {
            id: "active_node",
            status: "warn",
            rtt_ms: None,
            detail: "no active node configured".to_string(),
        },
    };

    let version_str = format!(
        "mirage-apple {} (mirage-rs {})",
        env!("CARGO_PKG_VERSION"),
        UPSTREAM_PROTOCOL_VERSION
    );
    let step4 = DiagnosticStep {
        id: "core_info",
        status: "ok",
        rtt_ms: None,
        detail: version_str.clone(),
    };

    ConnectivityReport {
        version: version_str,
        upstream_protocol_version: UPSTREAM_PROTOCOL_VERSION,
        steps: vec![step1, step2, step3, step4],
    }
}
