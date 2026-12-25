//! Real-time connection snapshot export and per-connection / per-target / global cancellation.

use std::sync::atomic::Ordering;

use mirage_rs::monitor::{self, ConnSnapshot, GLOBAL_DOWN, GLOBAL_UP};
use serde::Serialize;

use crate::backup_v3::OutboundMode;
use crate::diagnostics::UPSTREAM_PROTOCOL_VERSION;

#[derive(Clone, Serialize)]
pub struct ConnectionsPayload {
    pub version: String,
    pub upstream_protocol_version: &'static str,
    pub running: bool,
    pub active_node: Option<String>,
    pub outbound_mode: &'static str,
    pub global_up: u64,
    pub global_down: u64,
    pub live_count: usize,
    pub live: Vec<ConnSnapshot>,
    pub closed: Vec<ConnSnapshot>,
}

/// Builds a full JSON snapshot of live + recent closed connections, traffic counters,
/// active node display label (never raw password), outbound mode, and version metadata.
pub fn connections_snapshot_json(
    running: bool,
    active_node: Option<String>,
    outbound_mode: OutboundMode,
) -> String {
    let (live, closed) = monitor::conn_snapshots();
    let payload = ConnectionsPayload {
        version: env!("CARGO_PKG_VERSION").to_string(),
        upstream_protocol_version: UPSTREAM_PROTOCOL_VERSION,
        running,
        active_node,
        outbound_mode: outbound_mode.as_str(),
        global_up: GLOBAL_UP.load(Ordering::Relaxed),
        global_down: GLOBAL_DOWN.load(Ordering::Relaxed),
        live_count: live.len(),
        live,
        closed,
    };
    serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
}

/// Cancels a single live connection by its `monitor::ConnInfo.id`.
pub fn cancel_connection(id: u64) -> bool {
    monitor::cancel_connection(id)
}

/// Cancels all live connections targeting `host` (case-insensitive, port/brackets normalized).
pub fn cancel_target(host: &str) -> usize {
    monitor::cancel_connections_by_target(host)
}

/// Cancels all currently active connections.
pub fn cancel_all() -> usize {
    monitor::cancel_all_connections()
}
