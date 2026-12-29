//! `mirage-apple`: Embedded Rust static library (`libmirage_apple.a`) + C ABI for macOS / Apple clients.
//!
//! Reuses `mirage-rs` (`default-features = false`) directly so protocol, encryption,
//! routing, connection tracking, and diagnostics stay 100% aligned with upstream.

pub mod backup_v3;
pub mod connections;
pub mod diagnostics;
pub mod ffi;
pub mod tun_backend;

use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use mirage_rs::config::Config;
use mirage_rs::config_watcher::CoreState;
use mirage_rs::node_uri::NodeUri;
use mirage_rs::proxy::outbound::OutboundManager;
use mirage_rs::proxy::rate_limit::RateLimiter;
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tracing::{error, info, Level};

use crate::backup_v3::{compile_router, CompositeRule, OutboundMode, RuleAction};
use crate::diagnostics::{
    run_connectivity_check, test_node_uri, ConnectivityReport, NodeTestResult,
    UPSTREAM_PROTOCOL_VERSION,
};

const PROXY_OUTBOUND_TAG: &str = "proxy";
const MIXED_INBOUND_TAG: &str = "mixed-apple";

static TRACING_INIT: Once = Once::new();

fn init_tracing_once(level_str: Option<&str>) {
    TRACING_INIT.call_once(|| {
        let max_level = match level_str
            .unwrap_or("info")
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "trace" => Level::TRACE,
            "debug" => Level::DEBUG,
            "warn" => Level::WARN,
            "error" => Level::ERROR,
            _ => Level::INFO,
        };
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(max_level)
            .with_ansi(false)
            .with_writer(|| mirage_rs::monitor::GLOBAL_LOGGER.clone())
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
    });
}

fn default_listen_host() -> String {
    "127.0.0.1".to_string()
}

fn default_listen_port() -> u16 {
    7890
}

fn default_pool_size() -> usize {
    8
}

fn default_geodata_dir() -> String {
    ".geosite".to_string()
}

fn default_direct_dns() -> String {
    "223.5.5.5".to_string()
}

fn default_remote_dns() -> String {
    "1.1.1.1".to_string()
}

fn default_tun_mtu() -> u16 {
    1500
}

/// JSON startup configuration accepted by [`MirageAppleEngine::start`] and `mirage_apple_start`.
#[derive(Debug, Clone, Deserialize)]
pub struct AppleStartConfig {
    #[serde(default = "default_listen_host")]
    pub listen_host: String,
    #[serde(default = "default_listen_port")]
    pub listen_port: u16,
    #[serde(default)]
    pub node_uri: Option<String>,
    #[serde(default)]
    pub node_name: Option<String>,
    #[serde(default = "default_pool_size")]
    pub pool_size: usize,
    #[serde(default)]
    pub pfs: bool,
    #[serde(default)]
    pub outbound_mode: OutboundMode,
    #[serde(default)]
    pub rules: Vec<CompositeRule>,
    #[serde(default)]
    pub default_action: RuleAction,
    #[serde(default = "default_geodata_dir")]
    pub geodata_dir: String,
    #[serde(default = "default_direct_dns")]
    pub direct_dns: String,
    #[serde(default = "default_remote_dns")]
    pub remote_dns: String,
    #[serde(default)]
    pub log_level: Option<String>,
    #[serde(default)]
    pub enable_tun: bool,
    #[serde(default)]
    pub tun_helper_socket: Option<String>,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: u16,
    #[serde(default)]
    pub enable_quic_transport: bool,
    #[serde(default)]
    pub brutal_rate_mbps: Option<u64>,
}

struct RunningSession {
    runtime: tokio::runtime::Runtime,
    shutdown_tx: watch::Sender<bool>,
    core_state: Arc<ArcSwap<CoreState>>,
    listen_port: u16,
    active_node_label: Option<String>,
    active_node_uri: Option<String>,
    direct_dns: String,
    geodata_dir: String,
    outbound_mode: OutboundMode,
    rules: Vec<CompositeRule>,
    default_action: RuleAction,
    tun_enabled: bool,
    tun_helper_socket: String,
    tun_mtu: u16,
}

/// Embedded Mirage engine with safe repeatable `start()` / `stop()` lifecycle,
/// live `ArcSwap` rule/mode hot-reload, and owned Tokio runtime.
pub struct MirageAppleEngine {
    session: Mutex<Option<RunningSession>>,
}

impl Default for MirageAppleEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MirageAppleEngine {
    pub fn new() -> Self {
        Self {
            session: Mutex::new(None),
        }
    }

    pub fn version_string() -> String {
        format!(
            "mirage-apple {} (mirage-rs {})",
            env!("CARGO_PKG_VERSION"),
            UPSTREAM_PROTOCOL_VERSION
        )
    }

    pub fn is_running(&self) -> bool {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some()
    }

    /// Returns the actual bound Mixed inbound port when running (supports `listen_port == 0`).
    pub fn listen_port(&self) -> Option<u16> {
        self.session
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|s| s.listen_port)
    }

    /// Starts the embedded Mixed (HTTP + SOCKS5) inbound, Mirage outbound pool, and Router.
    /// Never calls `std::process::exit` or installs process-wide signal handlers.
    pub fn start(&self, config_json: &str) -> Result<()> {
        let cfg: AppleStartConfig =
            serde_json::from_str(config_json).context("failed to parse AppleStartConfig JSON")?;
        init_tracing_once(cfg.log_level.as_deref());

        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_some() {
            return Err(anyhow!("mirage-apple engine is already running"));
        }

        let (mirage_cfg, active_node_label, active_node_uri) = build_mirage_config(&cfg)?;

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("mirage-apple")
            .enable_all()
            .build()
            .context("failed to build Tokio runtime")?;

        // Construct OutboundManager inside the runtime context so WarmPool background
        // tasks spawn cleanly on our owned runtime (not an external global one).
        let outbounds = runtime.block_on(async { OutboundManager::new(&mirage_cfg) })?;
        let router = compile_router(
            &cfg.rules,
            cfg.default_action,
            cfg.outbound_mode,
            PROXY_OUTBOUND_TAG,
            &cfg.geodata_dir,
        )?;

        let core_state = Arc::new(ArcSwap::from_pointee(CoreState {
            router: Arc::new(router),
            outbounds: Arc::new(outbounds),
            advanced_dns: None,
            auto_classify: None,
            rate_limiter: Arc::new(RateLimiter::from_device_profiles(&[])),
        }));

        let bind_addr = mirage_rs::net_util::join_host_port(&cfg.listen_host, cfg.listen_port);
        let (listener, actual_port) = runtime.block_on(async {
            let l = TcpListener::bind(&bind_addr)
                .await
                .with_context(|| format!("failed to bind Mixed inbound on {bind_addr}"))?;
            let port = l.local_addr()?.port();
            Ok::<_, anyhow::Error>((l, port))
        })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let accept_state = core_state.clone();
        let inbound_tag: Arc<str> = Arc::from(MIXED_INBOUND_TAG);

        runtime.spawn(async move {
            info!(
                "[mirage-apple] Mixed (HTTP+SOCKS5) inbound listening on {}:{}",
                cfg.listen_host, actual_port
            );
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            info!("[mirage-apple] Mixed inbound shutting down");
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _peer)) => {
                                let st = accept_state.clone();
                                let tag = inbound_tag.clone();
                                tokio::spawn(async move {
                                    mirage_rs::proxy::mixed::handle_client(
                                        stream,
                                        st,
                                        None,
                                        None,
                                        None,
                                        Some(tag),
                                    )
                                    .await;
                                });
                            }
                            Err(e) => {
                                error!("[mirage-apple] Mixed accept error: {e}");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });

        let tun_helper_socket = cfg
            .tun_helper_socket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::tun_backend::DEFAULT_HELPER_SOCKET_PATH)
            .to_string();
        let tun_mtu = cfg.tun_mtu.clamp(1280, 9000);

        *guard = Some(RunningSession {
            runtime,
            shutdown_tx,
            core_state,
            listen_port: actual_port,
            active_node_label,
            active_node_uri,
            direct_dns: cfg.direct_dns,
            geodata_dir: cfg.geodata_dir,
            outbound_mode: cfg.outbound_mode,
            rules: cfg.rules,
            default_action: cfg.default_action,
            tun_enabled: cfg.enable_tun,
            tun_helper_socket,
            tun_mtu,
        });

        Ok(())
    }

    /// Cleanly stops the Mixed listener, cancels active connections, and shuts down
    /// the owned Tokio runtime with a bounded timeout. Idempotent when already stopped.
    pub fn stop(&self) {
        let session = {
            let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        if let Some(s) = session {
            let _ = s.shutdown_tx.send(true);
            let cancelled = crate::connections::cancel_all();
            info!(
                "[mirage-apple] stopping engine (cancelled {} active connections)",
                cancelled
            );
            s.runtime.shutdown_timeout(Duration::from_secs(2));
        }
    }

    /// Atomically hot-reloads composite rules and default action via `ArcSwap`
    /// without disrupting `OutboundManager` or unrelated active connections.
    pub fn reload_rules(&self, rules_json: &str, default_action_str: Option<&str>) -> Result<()> {
        let new_rules: Vec<CompositeRule> =
            serde_json::from_str(rules_json).context("failed to parse composite rules JSON")?;

        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let session = guard
            .as_mut()
            .ok_or_else(|| anyhow!("mirage-apple engine is not running"))?;

        let new_default = match default_action_str.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                RuleAction::parse(raw).ok_or_else(|| anyhow!("invalid default_action: {raw}"))?
            }
            None => session.default_action,
        };

        let new_router = compile_router(
            &new_rules,
            new_default,
            session.outbound_mode,
            PROXY_OUTBOUND_TAG,
            &session.geodata_dir,
        )?;
        swap_router(&session.core_state, new_router);
        session.rules = new_rules;
        session.default_action = new_default;
        info!(
            "[mirage-apple] hot-reloaded {} rules (default={:?}, mode={})",
            session.rules.len(),
            session.default_action,
            session.outbound_mode.as_str()
        );
        Ok(())
    }

    /// Atomically switches outbound mode (`rule` / `global` / `direct`) via `ArcSwap`
    /// without restarting the listener or tearing down unrelated connections.
    pub fn set_outbound_mode(&self, mode: OutboundMode) -> Result<()> {
        let mut guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let session = guard
            .as_mut()
            .ok_or_else(|| anyhow!("mirage-apple engine is not running"))?;

        let new_router = compile_router(
            &session.rules,
            session.default_action,
            mode,
            PROXY_OUTBOUND_TAG,
            &session.geodata_dir,
        )?;
        swap_router(&session.core_state, new_router);
        session.outbound_mode = mode;
        info!("[mirage-apple] switched outbound mode to {}", mode.as_str());
        Ok(())
    }

    /// Exports the live + recent closed connections snapshot JSON.
    pub fn connections_json(&self) -> String {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        match guard.as_ref() {
            Some(s) => crate::connections::connections_snapshot_json(
                true,
                s.active_node_label.clone(),
                s.outbound_mode,
            ),
            None => crate::connections::connections_snapshot_json(false, None, OutboundMode::Rule),
        }
    }

    /// Exports the Enhanced TUN helper status JSON (matching Swift `TunHelperStatus`).
    pub fn tun_status_json(&self) -> String {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let (tun_enabled, sock_path, mtu) = match guard.as_ref() {
            Some(s) => (s.tun_enabled, s.tun_helper_socket.as_str(), s.tun_mtu),
            None => (false, crate::tun_backend::DEFAULT_HELPER_SOCKET_PATH, 1500),
        };
        let sock_exists = std::path::Path::new(sock_path).exists();
        let snap = crate::tun_backend::TunStatusSnapshot {
            installed: sock_exists,
            running: tun_enabled && sock_exists,
            active_interface: None,
            message: if tun_enabled && sock_exists {
                format!("TUN helper ready on {sock_path} (MTU {mtu})")
            } else if tun_enabled {
                format!("TUN enabled (MTU {mtu}), waiting for helper socket {sock_path}")
            } else if sock_exists {
                "Helper socket available (TUN disabled)".to_string()
            } else {
                "TUN helper not installed".to_string()
            },
        };
        serde_json::to_string(&snap).unwrap_or_else(|_| "{}".to_string())
    }

    /// Tests a `mirage://` node URI (works whether the engine is running or stopped).
    pub fn test_node(&self, uri: &str, timeout_ms: u64) -> NodeTestResult {
        // Use an ephemeral current-thread runtime so probing never blocks engine lock
        // and works cleanly even before `start()` is called.
        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => test_node_uri(&rt, uri, timeout_ms),
            Err(e) => NodeTestResult {
                ok: false,
                tcp_ms: None,
                handshake_ms: None,
                unconfirmed: false,
                error: Some(format!("failed to create probe runtime: {e}")),
            },
        }
    }

    /// Runs the 4-step connectivity self-check. Falls back to the running session's
    /// configured `direct_dns` and active node if overrides are not passed.
    pub fn connectivity_check(
        &self,
        direct_dns_override: Option<&str>,
        node_uri_override: Option<&str>,
        node_name_override: Option<&str>,
    ) -> ConnectivityReport {
        let (fallback_dns, fallback_uri, fallback_name) = {
            let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(s) => (
                    s.direct_dns.clone(),
                    s.active_node_uri.clone(),
                    s.active_node_label.clone(),
                ),
                None => (default_direct_dns(), None, None),
            }
        };

        let dns = direct_dns_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&fallback_dns);
        let uri = node_uri_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(fallback_uri.as_deref());
        let name = node_name_override
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(fallback_name.as_deref());

        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => run_connectivity_check(&rt, dns, uri, name),
            Err(e) => ConnectivityReport {
                version: Self::version_string(),
                upstream_protocol_version: UPSTREAM_PROTOCOL_VERSION,
                steps: vec![crate::diagnostics::DiagnosticStep {
                    id: "core_info",
                    status: "fail",
                    rtt_ms: None,
                    detail: format!("failed to create diagnostic runtime: {e}"),
                }],
            },
        }
    }

    /// Helper used by tests to inspect current routing decision on the live `CoreState`.
    #[cfg(test)]
    pub(crate) fn debug_route_domain(&self, domain: &str, port: u16) -> Option<String> {
        let guard = self.session.lock().unwrap_or_else(|e| e.into_inner());
        let s = guard.as_ref()?;
        let state = s.core_state.load();
        let req = mirage_rs::router::RoutingRequest {
            domain: Some(domain),
            ip: None,
            port,
            protocol: "tcp",
            source_ip: None,
            source_mac: None,
            inbound: Some(MIXED_INBOUND_TAG),
            process_name: None,
            user: None,
        };
        Some(state.router.route(req))
    }
}

fn swap_router(core_state: &Arc<ArcSwap<CoreState>>, new_router: mirage_rs::router::RouterEngine) {
    let prev = core_state.load();
    let updated = CoreState {
        router: Arc::new(new_router),
        outbounds: prev.outbounds.clone(),
        advanced_dns: None,
        auto_classify: None,
        rate_limiter: prev.rate_limiter.clone(),
    };
    core_state.store(Arc::new(updated));
}

fn build_mirage_config(cfg: &AppleStartConfig) -> Result<(Config, Option<String>, Option<String>)> {
    let mut outbounds = Vec::new();
    let mut active_label = None;
    let mut active_uri = None;

    if let Some(raw_uri) = cfg
        .node_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed = NodeUri::parse(raw_uri).context("invalid mirage:// node_uri")?;
        let display_name = cfg
            .node_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| format!("{}:{}", parsed.host, parsed.port));
        active_label = Some(display_name);
        active_uri = Some(raw_uri.to_string());

        let mut mirage_ob = json!({
            "type": "mirage",
            "tag": PROXY_OUTBOUND_TAG,
            "server": parsed.host,
            "server_port": parsed.port,
            "password": parsed.password,
            "camouflage_host": parsed.sni,
            "pool_size": cfg.pool_size.clamp(1, 64),
            "pfs": cfg.pfs,
        });
        if let Some(mbps) = cfg.brutal_rate_mbps.filter(|&m| m > 0) {
            mirage_ob["brutal_rate_mbps"] = json!(mbps);
        }
        if cfg.enable_quic_transport {
            tracing::warn!(
                "[mirage-apple] enable_quic_transport requested; built without mirage-rs `quic` feature, using TCP fake-TLS transport"
            );
        }
        outbounds.push(mirage_ob);
    } else {
        // Fail-closed: if no proxy node is configured, route "proxy" to block rather
        // than silently leaking traffic via direct.
        outbounds.push(json!({
            "type": "block",
            "tag": PROXY_OUTBOUND_TAG,
        }));
    }

    outbounds.push(json!({ "type": "direct", "tag": "direct" }));
    outbounds.push(json!({ "type": "block", "tag": "block" }));

    let root = json!({
        "log_level": cfg.log_level.as_deref().unwrap_or("info"),
        "inbounds": [],
        "outbounds": outbounds,
        "routing": {
            "default_outbound": "direct",
            "rules": [],
        }
    });

    let mirage_cfg: Config =
        serde_json::from_value(root).context("failed to build mirage-rs Config")?;
    Ok((mirage_cfg, active_label, active_uri))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup_v3::{
        convert_composite_rules, parse_backup_v3, suggest_conditions_for_connection,
        upsert_rule_from_connection, ClickToRuleStrategy, RuleCondition, RuleLogic,
    };
    use crate::diagnostics::{redact_log_line, redact_uri};
    use crate::tun_backend::{PacketChannelBackend, TunBackend, UtunFdBackend};
    use mirage_rs::router::RoutingRequest;
    use std::ffi::{CStr, CString};

    #[test]
    fn repeatable_start_stop_and_live_hot_reload() {
        let engine = MirageAppleEngine::new();
        assert!(!engine.is_running());

        let start_cfg = json!({
            "listen_host": "127.0.0.1",
            "listen_port": 0,
            "outbound_mode": "rule",
            "default_action": "direct",
            "rules": [
                {
                    "id": "r1",
                    "name": "Example Proxy",
                    "enabled": true,
                    "logic": "OR",
                    "conditions": [{ "type": "domain_suffix", "pattern": "example.com" }],
                    "action": "proxy"
                }
            ]
        })
        .to_string();

        // Cycle 1
        engine.start(&start_cfg).expect("cycle 1 start");
        assert!(engine.is_running());
        let port1 = engine.listen_port().expect("ephemeral port 1");
        assert!(port1 > 0);
        assert_eq!(
            engine.debug_route_domain("api.example.com", 443).as_deref(),
            Some("proxy")
        );
        assert_eq!(
            engine
                .debug_route_domain("other.example.test", 443)
                .as_deref(),
            Some("direct")
        );

        // Live hot-reload rules without restarting listener
        let new_rules = json!([
            {
                "id": "r2",
                "name": "Block Example",
                "enabled": true,
                "logic": "OR",
                "conditions": [{ "type": "domain_exact", "pattern": "ads.example.com" }],
                "action": "reject"
            }
        ])
        .to_string();
        engine
            .reload_rules(&new_rules, Some("proxy"))
            .expect("hot-reload rules");
        assert_eq!(
            engine.debug_route_domain("ads.example.com", 443).as_deref(),
            Some("block")
        );
        assert_eq!(
            engine
                .debug_route_domain("sub.ads.example.com", 443)
                .as_deref(),
            Some("proxy")
        );

        // Live outbound mode switch
        engine
            .set_outbound_mode(OutboundMode::Direct)
            .expect("switch to direct");
        assert_eq!(
            engine.debug_route_domain("ads.example.com", 443).as_deref(),
            Some("direct")
        );
        engine
            .set_outbound_mode(OutboundMode::Global)
            .expect("switch to global");
        assert_eq!(
            engine
                .debug_route_domain("anything.example.test", 443)
                .as_deref(),
            Some("proxy")
        );
        assert_eq!(engine.listen_port(), Some(port1));

        // Clean stop (and idempotent second stop)
        engine.stop();
        assert!(!engine.is_running());
        engine.stop();
        assert!(!engine.is_running());

        // Cycle 2: repeatable start in the same process
        engine.start(&start_cfg).expect("cycle 2 start");
        assert!(engine.is_running());
        assert!(engine.listen_port().unwrap_or(0) > 0);
        engine.stop();
        assert!(!engine.is_running());
    }

    #[test]
    fn backup_v3_composite_and_v2_legacy_conversion() {
        let json = r#"{
            "version": 3,
            "nodes": [
                {"uri": "mirage://demo-pass@203.0.113.10:443?sni=cdn.example.com", "name": "Demo-1"},
                {"uri": "http://bad.example.com", "name": "Rejected"}
            ],
            "direct_dns": "223.5.5.5",
            "remote_dns": "not-an-ip.example.com",
            "geosite_url": "http://insecure.example.com/geosite.dat",
            "geoip_url": "https://mirror.example.com/geoip.dat",
            "outbound_mode": 0,
            "default_action": "proxy",
            "rules": [
                {
                    "id": "comp-1",
                    "name": "Safari HTTPS Direct",
                    "enabled": true,
                    "logic": "AND",
                    "conditions": [
                        {"type": "domain_suffix", "pattern": ".example.com"},
                        {"type": "port", "pattern": "443"},
                        {"type": "process_name", "pattern": "Safari"}
                    ],
                    "action": "direct"
                },
                {
                    "id": "disabled-1",
                    "name": "Disabled",
                    "enabled": false,
                    "logic": "OR",
                    "conditions": [{"type": "domain_keyword", "pattern": "skip"}],
                    "action": "reject"
                },
                {
                    "id": "legacy-v2",
                    "name": "Legacy CIDR",
                    "type": "ip_cidr",
                    "pattern": "198.51.100.0/24",
                    "action": "reject"
                }
            ]
        }"#;

        let parsed = parse_backup_v3(json).expect("parse backup v3");
        assert_eq!(parsed.nodes.len(), 1);
        assert_eq!(parsed.direct_dns.as_deref(), Some("223.5.5.5"));
        assert_eq!(parsed.remote_dns, None);
        assert_eq!(parsed.geosite_url, None);
        assert_eq!(
            parsed.geoip_url.as_deref(),
            Some("https://mirror.example.com/geoip.dat")
        );

        let converted = convert_composite_rules(&parsed.rules, PROXY_OUTBOUND_TAG);
        assert_eq!(converted.len(), 2, "disabled rule must be skipped");
        assert_eq!(converted[0].mode, "and");
        assert_eq!(converted[0].outbound, "direct");
        assert_eq!(converted[0].domain_suffix, vec!["example.com"]);
        assert_eq!(converted[0].port, vec![443]);
        assert_eq!(converted[0].process_name, vec!["Safari"]);
        assert_eq!(converted[1].outbound, "block");
        assert_eq!(converted[1].ip_cidr.len(), 1);

        let router = compile_router(
            &parsed.rules,
            RuleAction::Proxy,
            OutboundMode::Rule,
            PROXY_OUTBOUND_TAG,
            ".geosite",
        )
        .expect("compile router");

        // Matching domain + port + process_name -> direct
        assert_eq!(
            router.route(RoutingRequest {
                domain: Some("www.example.com"),
                ip: None,
                port: 443,
                protocol: "tcp",
                source_ip: None,
                source_mac: None,
                inbound: None,
                process_name: Some("Safari"),
                user: None,
            }),
            "direct"
        );
        // Different process -> falls through to default proxy
        assert_eq!(
            router.route(RoutingRequest {
                domain: Some("www.example.com"),
                ip: None,
                port: 443,
                protocol: "tcp",
                source_ip: None,
                source_mac: None,
                inbound: None,
                process_name: Some("curl"),
                user: None,
            }),
            "proxy"
        );
        // Legacy v2 CIDR -> block
        assert_eq!(
            router.route(RoutingRequest {
                domain: None,
                ip: Some("198.51.100.42".parse().unwrap()),
                port: 443,
                protocol: "tcp",
                source_ip: None,
                source_mac: None,
                inbound: None,
                process_name: None,
                user: None,
            }),
            "block"
        );
    }

    #[test]
    fn click_to_rule_insert_before_matched_and_edit_existing() {
        let make_rule = |id: &str, suffix: &str, action: RuleAction| CompositeRule {
            id: id.to_string(),
            name: format!("Rule {id}"),
            enabled: true,
            logic: RuleLogic::Or,
            conditions: vec![RuleCondition {
                cond_type: "domain_suffix".to_string(),
                pattern: suffix.to_string(),
            }],
            action,
            legacy_type: None,
            kind: None,
            pattern: None,
        };

        let existing = vec![
            make_rule("r-lan", "local", RuleAction::Direct),
            make_rule("r-broad", "example.com", RuleAction::Proxy),
            make_rule("r-tail", "example.test", RuleAction::Direct),
        ];

        // 1. Insert override immediately BEFORE matched rule ("r-broad" at index 1)
        let override_rule = CompositeRule {
            id: "r-override".to_string(),
            name: "Direct API".to_string(),
            enabled: true,
            logic: RuleLogic::Or,
            conditions: vec![RuleCondition {
                cond_type: "domain_exact".to_string(),
                pattern: "api.example.com".to_string(),
            }],
            action: RuleAction::Direct,
            legacy_type: None,
            kind: None,
            pattern: None,
        };
        let inserted = upsert_rule_from_connection(
            &existing,
            Some("r-broad"),
            override_rule.clone(),
            ClickToRuleStrategy::InsertBeforeMatched,
        );
        assert!(!inserted.edited_existing);
        assert_eq!(inserted.affected_index, 1);
        assert_eq!(
            inserted
                .rules
                .iter()
                .map(|r| r.id.as_str())
                .collect::<Vec<_>>(),
            vec!["r-lan", "r-override", "r-broad", "r-tail"]
        );

        // 2. Edit existing matched rule by "#1" ordinal
        let edited_rule = make_rule("", "example.com", RuleAction::Reject);
        let edited = upsert_rule_from_connection(
            &existing,
            Some("#1"),
            edited_rule,
            ClickToRuleStrategy::EditExisting,
        );
        assert!(edited.edited_existing);
        assert_eq!(edited.affected_index, 1);
        assert_eq!(edited.rules[1].id, "r-broad");
        assert_eq!(edited.rules[1].action, RuleAction::Reject);

        // 3. Default / unmatched falls back to top insert
        let top = upsert_rule_from_connection(
            &existing,
            Some("default"),
            override_rule,
            ClickToRuleStrategy::InsertBeforeMatched,
        );
        assert!(!top.edited_existing);
        assert_eq!(top.affected_index, 0);
        assert_eq!(top.rules[0].id, "r-override");

        // 4. Smart condition suggestions
        let chips = suggest_conditions_for_connection("api.cdn.example.com:443", Some("Safari"));
        assert!(chips.contains(&RuleCondition {
            cond_type: "domain_suffix".to_string(),
            pattern: "example.com".to_string(),
        }));
        assert!(chips.contains(&RuleCondition {
            cond_type: "domain_exact".to_string(),
            pattern: "api.cdn.example.com".to_string(),
        }));
        assert!(chips.contains(&RuleCondition {
            cond_type: "port".to_string(),
            pattern: "443".to_string(),
        }));
        assert!(chips.contains(&RuleCondition {
            cond_type: "process_name".to_string(),
            pattern: "Safari".to_string(),
        }));
    }

    #[test]
    fn log_and_uri_redaction_strips_passwords() {
        let uri = "mirage://super-secret-pass@203.0.113.5:443?sni=edge.example.com";
        let redacted = redact_uri(uri);
        assert_eq!(
            redacted,
            "mirage://***@203.0.113.5:443?sni=edge.example.com"
        );
        assert!(!redacted.contains("super-secret-pass"));

        let line = format!("connecting to {uri}, fallback mirage://secondpass@[2001:db8::1]:443?sni=v6.example.test done");
        let cleaned = redact_log_line(&line);
        assert!(!cleaned.contains("super-secret-pass"));
        assert!(!cleaned.contains("secondpass"));
        assert!(cleaned.contains("mirage://***@203.0.113.5:443?sni=edge.example.com"));
        assert!(cleaned.contains("mirage://***@[2001:db8::1]:443?sni=v6.example.test"));
    }

    #[test]
    fn ffi_null_and_utf8_safety() {
        unsafe {
            // Freeing null must never crash
            ffi::mirage_apple_string_free(std::ptr::null_mut());

            // Version string non-null and valid UTF-8
            let ver_ptr = ffi::mirage_apple_version();
            assert!(!ver_ptr.is_null());
            let ver = CStr::from_ptr(ver_ptr).to_str().unwrap().to_string();
            assert!(ver.contains(UPSTREAM_PROTOCOL_VERSION));
            ffi::mirage_apple_string_free(ver_ptr);

            // Null pointer inputs return negative error codes instead of crashing
            assert!(ffi::mirage_apple_start(std::ptr::null()) < 0);
            assert!(ffi::mirage_apple_reload_rules(std::ptr::null(), std::ptr::null()) < 0);
            assert!(ffi::mirage_apple_set_outbound_mode(std::ptr::null()) < 0);
            assert!(ffi::mirage_apple_cancel_target(std::ptr::null()) < 0);

            // Invalid UTF-8 bytes rejected safely
            let bad_utf8: [u8; 3] = [0xFF, 0xFE, 0x00];
            assert!(ffi::mirage_apple_set_outbound_mode(bad_utf8.as_ptr().cast()) < 0);

            // Connections & logs JSON return valid JSON strings even when stopped
            let conns_ptr = ffi::mirage_apple_connections_json();
            assert!(!conns_ptr.is_null());
            let conns_str = CStr::from_ptr(conns_ptr).to_str().unwrap();
            let v: serde_json::Value =
                serde_json::from_str(conns_str).expect("valid connections json");
            assert!(v.get("live").is_some());
            assert!(v.get("closed").is_some());
            ffi::mirage_apple_string_free(conns_ptr);

            let logs_ptr = ffi::mirage_apple_recent_logs_json(50);
            assert!(!logs_ptr.is_null());
            let logs_str = CStr::from_ptr(logs_ptr).to_str().unwrap();
            let _: Vec<String> = serde_json::from_str(logs_str).expect("valid logs json");
            ffi::mirage_apple_string_free(logs_ptr);

            // Invalid node URI probe via FFI returns structured JSON error (never null / never leaks password)
            let bad_uri = CString::new("mirage://mysecret@badhost.example").unwrap();
            let probe_ptr = ffi::mirage_apple_test_node(bad_uri.as_ptr(), 1000);
            assert!(!probe_ptr.is_null());
            let probe_str = CStr::from_ptr(probe_ptr).to_str().unwrap();
            assert!(!probe_str.contains("mysecret"));
            let pv: serde_json::Value = serde_json::from_str(probe_str).expect("valid probe json");
            assert_eq!(pv["ok"], false);
            ffi::mirage_apple_string_free(probe_ptr);
        }
    }

    #[test]
    fn tun_backend_channel_and_utun_validation() {
        assert!(UtunFdBackend::new(-1, 1400).is_err());
        let utun = UtunFdBackend::new(7, 900).expect("clamped mtu");
        assert_eq!(utun.raw_fd(), 7);
        assert_eq!(utun.mtu(), 1280);
        assert!(!utun.is_shutdown());
        utun.shutdown();
        assert!(utun.is_shutdown());

        let ch = PacketChannelBackend::new(1400, 32);
        ch.push_inbound(vec![0x45, 0x00, 0x00, 0x14]).unwrap();
        let mut buf = [0u8; 64];
        let n = ch.read_packet(&mut buf).unwrap();
        assert_eq!(n, 4);
        assert_eq!(&buf[..4], &[0x45, 0x00, 0x00, 0x14]);

        ch.write_packet(&[0x60, 0x00]).unwrap();
        assert_eq!(ch.pop_outbound(), Some(vec![0x60, 0x00]));
        let st = ch.stats();
        assert_eq!(st.packets_in, 1);
        assert_eq!(st.packets_out, 1);
    }

    #[test]
    fn connections_snapshot_and_ffi_cancellation() {
        let g1 = mirage_rs::monitor::register_with_rule(
            "api.example.com:443".to_string(),
            "mixed-apple".to_string(),
            "proxy".to_string(),
            "tcp",
            Some("Safari".to_string()),
            None,
            None,
            Some("rule#0".to_string()),
        );
        let g2 = mirage_rs::monitor::register_with_rule(
            "cdn.example.test:443".to_string(),
            "mixed-apple".to_string(),
            "direct".to_string(),
            "tcp",
            Some("curl".to_string()),
            None,
            None,
            Some("default".to_string()),
        );

        let snap_ptr = ffi::mirage_apple_connections_json();
        assert!(!snap_ptr.is_null());
        let snap_str = unsafe { CStr::from_ptr(snap_ptr) }.to_str().unwrap();
        let snap: serde_json::Value = serde_json::from_str(snap_str).unwrap();
        let live = snap["live"].as_array().unwrap();
        let entry1 = live
            .iter()
            .find(|c| c["id"].as_u64() == Some(g1.id()))
            .unwrap();
        assert_eq!(entry1["matched_rule"].as_str(), Some("rule#0"));
        assert_eq!(entry1["process"].as_str(), Some("Safari"));
        unsafe { ffi::mirage_apple_string_free(snap_ptr) };

        assert_eq!(ffi::mirage_apple_cancel_connection(g1.id()), 1);
        assert!(g1.is_cancelled());
        assert!(!g2.is_cancelled());

        let target = CString::new("CDN.EXAMPLE.TEST").unwrap();
        assert!(unsafe { ffi::mirage_apple_cancel_target(target.as_ptr()) } >= 1);
        assert!(g2.is_cancelled());

        drop(g1);
        drop(g2);
    }

    #[test]
    fn click_to_rule_skips_unparseable_enabled_rules_when_resolving_rule_ordinal() {
        let unparseable = CompositeRule {
            id: "bad-cidr".to_string(),
            name: "Unparseable".to_string(),
            enabled: true,
            logic: RuleLogic::Or,
            conditions: vec![RuleCondition {
                cond_type: "ip_cidr".to_string(),
                pattern: "not-a-cidr".to_string(),
            }],
            action: RuleAction::Reject,
            legacy_type: None,
            kind: None,
            pattern: None,
        };
        let valid = CompositeRule {
            id: "real-0".to_string(),
            name: "Example Proxy".to_string(),
            enabled: true,
            logic: RuleLogic::Or,
            conditions: vec![RuleCondition {
                cond_type: "domain_suffix".to_string(),
                pattern: "example.com".to_string(),
            }],
            action: RuleAction::Proxy,
            legacy_type: None,
            kind: None,
            pattern: None,
        };
        let override_rule = CompositeRule {
            id: "ovr".to_string(),
            name: "Override".to_string(),
            enabled: true,
            logic: RuleLogic::Or,
            conditions: vec![RuleCondition {
                cond_type: "domain_exact".to_string(),
                pattern: "api.example.com".to_string(),
            }],
            action: RuleAction::Direct,
            legacy_type: None,
            kind: None,
            pattern: None,
        };

        // In RouterEngine, `unparseable` is skipped so `valid` compiles as `rule#0`.
        let compiled =
            convert_composite_rules(&[unparseable.clone(), valid.clone()], PROXY_OUTBOUND_TAG);
        assert_eq!(compiled.len(), 1);
        assert_eq!(compiled[0].domain_suffix, vec!["example.com"]);

        let res = upsert_rule_from_connection(
            &[unparseable, valid],
            Some("rule#0"),
            override_rule,
            ClickToRuleStrategy::InsertBeforeMatched,
        );
        assert_eq!(res.affected_index, 1);
        assert_eq!(
            res.rules.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["bad-cidr", "ovr", "real-0"]
        );
    }

    #[test]
    fn darwin_utun_framing_split_routes_and_helper_protocol() {
        use crate::tun_backend::{
            compute_split_route_plan, frame_utun_packet, unframe_utun_packet,
            validate_helper_token, HelperRequest, DARWIN_AF_INET, DARWIN_AF_INET6,
        };

        // IPv4 packet framing
        let ipv4_pkt = [0x45u8, 0x00, 0x00, 0x14, 0x01, 0x02];
        let framed4 = frame_utun_packet(&ipv4_pkt).expect("frame ipv4");
        assert_eq!(&framed4[..4], &DARWIN_AF_INET.to_be_bytes());
        let (af4, payload4) = unframe_utun_packet(&framed4).expect("unframe ipv4");
        assert_eq!(af4, DARWIN_AF_INET);
        assert_eq!(payload4, &ipv4_pkt);

        // IPv6 packet framing (Darwin AF_INET6 == 30)
        let ipv6_pkt = [0x60u8, 0x00, 0x00, 0x00, 0x00, 0x08];
        let framed6 = frame_utun_packet(&ipv6_pkt).expect("frame ipv6");
        assert_eq!(&framed6[..4], &DARWIN_AF_INET6.to_be_bytes());
        let (af6, payload6) = unframe_utun_packet(&framed6).expect("unframe ipv6");
        assert_eq!(af6, DARWIN_AF_INET6);
        assert_eq!(payload6, &ipv6_pkt);

        // Reject mismatched header/version and short/empty packets
        let mut bad_frame = framed4.clone();
        bad_frame[3] = DARWIN_AF_INET6 as u8;
        assert!(unframe_utun_packet(&bad_frame).is_err());
        assert!(frame_utun_packet(&[]).is_err());
        assert!(unframe_utun_packet(&[0, 0, 0, 2]).is_err());

        // Split-route plan with gateway + proxy server IP bypass (RFC 5737)
        let plan = compute_split_route_plan(
            "utun5",
            Some("192.168.1.1".parse().unwrap()),
            Some("203.0.113.42".parse().unwrap()),
            &[
                "198.51.100.0/24".to_string(),
                "198.51.100.0/24".to_string(), // duplicate should be deduped
                "2001:db8::/32".to_string(),   // IPv6 skipped for IPv4 gateway
            ],
        );
        assert_eq!(plan.tun_routes.len(), 2);
        assert_eq!(plan.tun_routes[0].destination.to_string(), "0.0.0.0/1");
        assert_eq!(plan.tun_routes[1].destination.to_string(), "128.0.0.0/1");
        assert_eq!(plan.bypass_routes.len(), 2);
        assert_eq!(
            plan.bypass_routes[0].destination.to_string(),
            "203.0.113.42/32"
        );
        assert_eq!(plan.bypass_routes[0].gateway.to_string(), "192.168.1.1");
        assert_eq!(
            plan.bypass_routes[1].destination.to_string(),
            "198.51.100.0/24"
        );

        // Constant-time helper token check & JSON request parse
        assert!(validate_helper_token(
            "session-token-abc",
            "session-token-abc"
        ));
        assert!(!validate_helper_token(
            "session-token-abc",
            "session-token-abd"
        ));
        assert!(!validate_helper_token("", ""));
        let req: HelperRequest = serde_json::from_str(
            r#"{"cmd":"start_tun","token":"t1","mtu":1500,"proxy_server_ip":"203.0.113.42"}"#,
        )
        .expect("parse helper request");
        assert_eq!(req.token(), "t1");
    }

    #[test]
    fn phase3_start_config_and_tun_status_ffi() {
        let raw = json!({
            "listen_host": "127.0.0.1",
            "listen_port": 0,
            "enable_tun": true,
            "tun_helper_socket": "/tmp/nonexistent-mirage-tun-test.sock",
            "tun_mtu": 1480,
            "enable_quic_transport": true,
            "brutal_rate_mbps": 200
        })
        .to_string();
        let cfg: AppleStartConfig = serde_json::from_str(&raw).expect("parse phase3 start config");
        assert!(cfg.enable_tun);
        assert_eq!(cfg.tun_mtu, 1480);
        assert!(cfg.enable_quic_transport);
        assert_eq!(cfg.brutal_rate_mbps, Some(200));

        let ptr = ffi::mirage_apple_tun_status_json();
        assert!(!ptr.is_null());
        let txt = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap();
        let v: serde_json::Value = serde_json::from_str(txt).expect("valid tun status json");
        assert!(v.get("installed").is_some());
        assert!(v.get("running").is_some());
        assert!(v.get("message").is_some());
        unsafe { ffi::mirage_apple_string_free(ptr) };
    }
}
