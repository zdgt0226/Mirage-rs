//! Pure-Rust parser, converter, and Click-to-Rule editor for Mirage Backup v3
//! composite rules (100% interoperable with Mirage-Android ConfigBackup v3 and
//! backward-compatible with legacy v2 single-condition rules).

use std::collections::HashMap;
use std::net::IpAddr;

use anyhow::Result;
use ipnet::IpNet;
use mirage_rs::router::{RouterEngine, Rule};
use serde::{Deserialize, Deserializer, Serialize};

pub const BACKUP_VERSION: u32 = 3;

/// High-level outbound routing mode shared between Android and macOS clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundMode {
    #[default]
    Rule,
    Global,
    Direct,
}

impl OutboundMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }

    pub fn from_str_or_int(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "0" | "rule" => Some(Self::Rule),
            "1" | "global" => Some(Self::Global),
            "2" | "direct" => Some(Self::Direct),
            _ => None,
        }
    }

    pub fn from_int(v: i64) -> Option<Self> {
        match v {
            0 => Some(Self::Rule),
            1 => Some(Self::Global),
            2 => Some(Self::Direct),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for OutboundMode {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum RawMode {
            Str(String),
            Num(i64),
        }
        match RawMode::deserialize(deserializer)? {
            RawMode::Str(s) => Self::from_str_or_int(&s).ok_or_else(|| {
                serde::de::Error::custom(format!("invalid outbound_mode string: {s}"))
            }),
            RawMode::Num(n) => Self::from_int(n)
                .ok_or_else(|| serde::de::Error::custom(format!("invalid outbound_mode int: {n}"))),
        }
    }
}

/// Action taken when a rule matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Proxy,
    Direct,
    Reject,
}

impl RuleAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "proxy" => Some(Self::Proxy),
            "direct" => Some(Self::Direct),
            "block" | "reject" => Some(Self::Reject),
            _ => None,
        }
    }

    pub fn to_outbound_tag(self, proxy_tag: &str) -> String {
        match self {
            Self::Proxy => proxy_tag.to_string(),
            Self::Direct => "direct".to_string(),
            Self::Reject => "block".to_string(),
        }
    }
}

impl<'de> Deserialize<'de> for RuleAction {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        Ok(Self::parse(&s).unwrap_or(Self::Proxy))
    }
}

/// Multi-condition combination logic within a composite rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum RuleLogic {
    #[default]
    Or,
    And,
}

impl RuleLogic {
    pub fn as_router_mode(self) -> &'static str {
        match self {
            Self::And => "and",
            Self::Or => "or",
        }
    }
}

impl<'de> Deserialize<'de> for RuleLogic {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let s = String::deserialize(deserializer)?;
        match s.trim().to_ascii_lowercase().as_str() {
            "and" => Ok(Self::And),
            _ => Ok(Self::Or),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleCondition {
    #[serde(rename = "type")]
    pub cond_type: String,
    pub pattern: String,
}

fn default_true() -> bool {
    true
}

/// Backup v3 composite rule (also accepts legacy v2 single-condition fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompositeRule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub logic: RuleLogic,
    #[serde(default)]
    pub conditions: Vec<RuleCondition>,
    #[serde(default)]
    pub action: RuleAction,
    // Legacy v2 single-condition fallback fields (omitted on v3 export).
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub legacy_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
}

impl CompositeRule {
    /// Returns the effective conditions list, falling back to legacy v2 fields
    /// when `conditions` is empty.
    pub fn effective_conditions(&self) -> Vec<RuleCondition> {
        if !self.conditions.is_empty() {
            return self
                .conditions
                .iter()
                .filter(|c| !c.pattern.trim().is_empty())
                .cloned()
                .collect();
        }
        let Some(pat) = self
            .pattern
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Vec::new();
        };
        let legacy_t = self
            .legacy_type
            .as_deref()
            .unwrap_or("domain")
            .trim()
            .to_ascii_lowercase();
        let legacy_k = self
            .kind
            .as_deref()
            .unwrap_or("suffix")
            .trim()
            .to_ascii_lowercase();
        let mapped = match (legacy_t.as_str(), legacy_k.as_str()) {
            ("domain", "exact" | "full") => "domain_exact",
            ("domain", "keyword") => "domain_keyword",
            ("domain", "regex") => "domain_regex",
            ("domain", _) => "domain_suffix",
            ("ip" | "ip_cidr", _) => "ip_cidr",
            ("geosite", _) => "geosite",
            ("geoip", _) => "geoip",
            ("port", _) => "port",
            ("protocol", _) => "protocol",
            ("process" | "process_name", _) => "process_name",
            _ => "domain_suffix",
        };
        vec![RuleCondition {
            cond_type: mapped.to_string(),
            pattern: pat.to_string(),
        }]
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupV3Node {
    pub uri: String,
    #[serde(default)]
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct BackupV3Config {
    #[serde(default)]
    pub nodes: Vec<BackupV3Node>,
    #[serde(default)]
    pub selected_index: Option<i64>,
    #[serde(default)]
    pub rules: Vec<CompositeRule>,
    #[serde(default)]
    pub default_action: Option<RuleAction>,
    #[serde(default)]
    pub direct_dns: Option<String>,
    #[serde(default)]
    pub remote_dns: Option<String>,
    #[serde(default)]
    pub geosite_url: Option<String>,
    #[serde(default)]
    pub geoip_url: Option<String>,
    #[serde(default)]
    pub outbound_mode: Option<OutboundMode>,
    #[serde(default)]
    pub enable_ipv6: Option<bool>,
    #[serde(default)]
    pub bypass_lan: Option<bool>,
    #[serde(default)]
    pub mtu: Option<u16>,
    #[serde(default)]
    pub tcp_idle_timeout_sec: Option<u32>,
    #[serde(default)]
    pub batch_size: Option<u32>,
    #[serde(default)]
    pub block_quic: Option<bool>,
    #[serde(default)]
    pub udp_mux: Option<bool>,
    #[serde(default)]
    pub auto_reconnect: Option<bool>,
    #[serde(default)]
    pub failover_mode: Option<String>,
    #[serde(default)]
    pub test_method: Option<String>,
    #[serde(default)]
    pub pool_size: Option<usize>,
    #[serde(default)]
    pub version: Option<u32>,
}

/// Parses a Backup v2/v3 JSON document and enforces scheme/range safety checks.
pub fn parse_backup_v3(json: &str) -> Result<BackupV3Config> {
    let mut cfg: BackupV3Config = serde_json::from_str(json)?;
    // Enforce mirage:// scheme on imported nodes.
    cfg.nodes.retain(|n| n.uri.trim().starts_with("mirage://"));
    // Enforce https:// scheme on geo update URLs.
    if !cfg
        .geosite_url
        .as_deref()
        .is_some_and(|u| u.starts_with("https://"))
    {
        cfg.geosite_url = None;
    }
    if !cfg
        .geoip_url
        .as_deref()
        .is_some_and(|u| u.starts_with("https://"))
    {
        cfg.geoip_url = None;
    }
    // Validate numeric DNS literals only (never accept arbitrary hostnames).
    if cfg
        .direct_dns
        .as_deref()
        .is_none_or(|ip| ip.trim().parse::<IpAddr>().is_err())
    {
        cfg.direct_dns = None;
    }
    if cfg
        .remote_dns
        .as_deref()
        .is_none_or(|ip| ip.trim().parse::<IpAddr>().is_err())
    {
        cfg.remote_dns = None;
    }
    // Validate numeric bounds.
    if let Some(m) = cfg.mtu {
        if !(1280..=1500).contains(&m) {
            cfg.mtu = None;
        }
    }
    if let Some(p) = cfg.pool_size {
        if !(1..=64).contains(&p) {
            cfg.pool_size = None;
        }
    }
    Ok(cfg)
}

/// Escapes regex metacharacters so an exact domain can be compiled as `^...$`.
fn escape_regex_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$' => {
                out.push('\\');
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Parses `"443"`, `"80,443"`, or `"8000-8010"` (capped at 256 ports per range
/// to prevent accidental memory amplification).
fn parse_port_spec(spec: &str, out: &mut Vec<u16>) {
    const MAX_RANGE_EXPANSION: u16 = 256;
    for part in spec.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = part.split_once('-') {
            if let (Ok(start), Ok(end)) =
                (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>())
            {
                if start > 0 && start <= end && end.saturating_sub(start) <= MAX_RANGE_EXPANSION {
                    for p in start..=end {
                        if !out.contains(&p) {
                            out.push(p);
                        }
                    }
                }
            }
        } else if let Ok(p) = part.parse::<u16>() {
            if p > 0 && !out.contains(&p) {
                out.push(p);
            }
        }
    }
}

/// Compiles a single enabled [`CompositeRule`] into an upstream [`Rule`], returning
/// `None` if the rule is disabled or contains no parseable/valid conditions.
/// Shared by [`convert_composite_rules`] and [`find_matched_rule_index`] so `"rule#N"`
/// ordinals match the compiled router table 1:1.
fn compile_single_rule(cr: &CompositeRule, id: usize, proxy_tag: &str) -> Option<Rule> {
    if !cr.enabled {
        return None;
    }
    let conds = cr.effective_conditions();
    if conds.is_empty() {
        return None;
    }

    let mut domain_suffix = Vec::new();
    let mut domain_keyword = Vec::new();
    let mut domain_regex = Vec::new();
    let mut geosite = Vec::new();
    let mut ip_cidr = Vec::new();
    let mut geoip = Vec::new();
    let mut protocol = Vec::new();
    let mut port = Vec::new();
    let mut process_name = Vec::new();

    for cond in conds {
        let pat = cond.pattern.trim();
        if pat.is_empty() {
            continue;
        }
        match cond.cond_type.trim().to_ascii_lowercase().as_str() {
            "domain" | "domain_exact" | "domain_full" => {
                let norm = pat.trim_end_matches('.').to_ascii_lowercase();
                domain_regex.push(format!("^{}$", escape_regex_literal(&norm)));
            }
            "domain_suffix" => {
                let norm = pat.trim_start_matches('.').trim_end_matches('.');
                if !norm.is_empty() {
                    domain_suffix.push(norm.to_string());
                }
            }
            "domain_keyword" => {
                domain_keyword.push(pat.to_string());
            }
            "domain_regex" => {
                domain_regex.push(pat.to_string());
            }
            "geosite" => {
                geosite.push(pat.to_string());
            }
            "ip_cidr" | "ip" => {
                if let Ok(net) = pat.parse::<IpNet>() {
                    ip_cidr.push(net);
                } else if let Ok(ip) = pat.parse::<IpAddr>() {
                    ip_cidr.push(IpNet::from(ip));
                }
            }
            "geoip" => {
                geoip.push(pat.to_string());
            }
            "port" => {
                parse_port_spec(pat, &mut port);
            }
            "protocol" => {
                let p = pat.to_ascii_lowercase();
                if p == "tcp" || p == "udp" {
                    protocol.push(p);
                }
            }
            "process_name" | "process" => {
                process_name.push(pat.to_string());
            }
            _ => {}
        }
    }

    let has_any = !domain_suffix.is_empty()
        || !domain_keyword.is_empty()
        || !domain_regex.is_empty()
        || !geosite.is_empty()
        || !ip_cidr.is_empty()
        || !geoip.is_empty()
        || !protocol.is_empty()
        || !port.is_empty()
        || !process_name.is_empty();
    if !has_any {
        return None;
    }

    Some(Rule {
        id,
        mode: cr.logic.as_router_mode().to_string(),
        outbound: cr.action.to_outbound_tag(proxy_tag),
        domain_suffix,
        domain_keyword,
        domain_regex,
        geosite,
        ip_cidr,
        geoip,
        source_ip_cidr: Vec::new(),
        source_mac: Vec::new(),
        protocol,
        port,
        inbound: Vec::new(),
        process_name,
        user: Vec::new(),
    })
}

/// Converts a slice of Backup v3 [`CompositeRule`] entries into upstream
/// [`mirage_rs::router::Rule`] structs (skipping disabled, empty, or unparseable rules).
pub fn convert_composite_rules(rules: &[CompositeRule], proxy_tag: &str) -> Vec<Rule> {
    let mut out = Vec::new();
    for cr in rules {
        let id = out.len();
        if let Some(compiled) = compile_single_rule(cr, id, proxy_tag) {
            out.push(compiled);
        }
    }
    out
}

/// Compiles composite rules + outbound mode into an immutable `RouterEngine`
/// suitable for atomic `ArcSwap` replacement on `CoreState`.
pub fn compile_router(
    rules: &[CompositeRule],
    default_action: RuleAction,
    outbound_mode: OutboundMode,
    proxy_tag: &str,
    geodata_dir: &str,
) -> Result<RouterEngine> {
    let empty_alias = HashMap::new();
    match outbound_mode {
        OutboundMode::Global => {
            RouterEngine::new(Vec::new(), proxy_tag.to_string(), geodata_dir, &empty_alias)
        }
        OutboundMode::Direct => {
            RouterEngine::new(Vec::new(), "direct".to_string(), geodata_dir, &empty_alias)
        }
        OutboundMode::Rule => {
            let converted = convert_composite_rules(rules, proxy_tag);
            let default_outbound = default_action.to_outbound_tag(proxy_tag);
            RouterEngine::new(converted, default_outbound, geodata_dir, &empty_alias)
        }
    }
}

/// Strategy for macOS Click-to-Rule when a user clicks an active connection
/// and chooses how to persist the new/edited rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClickToRuleStrategy {
    /// Edit the matched rule in place (falls back to top insert if unmatched).
    EditExisting,
    /// Insert a new higher-priority override rule immediately BEFORE the matched
    /// rule so the old rule cannot shadow it (falls back to top insert if unmatched).
    InsertBeforeMatched,
    /// Always insert at index 0 (highest priority).
    InsertTop,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClickToRuleOutcome {
    pub rules: Vec<CompositeRule>,
    pub affected_index: usize,
    pub edited_existing: bool,
}

/// Resolves a `matched_rule` identifier (either exact `rule.id`, `rule.name`,
/// or `"#N"` / `"rule#N"` index into enabled rules) to an index in `rules`.
fn find_matched_rule_index(rules: &[CompositeRule], matched_rule: Option<&str>) -> Option<usize> {
    let key = matched_rule?.trim();
    if key.is_empty() || key.eq_ignore_ascii_case("default") {
        return None;
    }
    if let Some(idx) = rules.iter().position(|r| !r.id.is_empty() && r.id == key) {
        return Some(idx);
    }
    if let Some(idx) = rules
        .iter()
        .position(|r| !r.name.is_empty() && r.name == key)
    {
        return Some(idx);
    }
    let idx_str = key.strip_prefix("rule#").or_else(|| key.strip_prefix('#'));
    if let Some(s) = idx_str {
        if let Ok(compiled_ordinal) = s.parse::<usize>() {
            return rules
                .iter()
                .enumerate()
                .filter(|(_, r)| compile_single_rule(r, 0, "proxy").is_some())
                .nth(compiled_ordinal)
                .map(|(i, _)| i);
        }
    }
    None
}

/// Pure Click-to-Rule updater: edits an existing matched rule in place or
/// inserts a higher-priority override rule immediately before the matched rule.
pub fn upsert_rule_from_connection(
    existing_rules: &[CompositeRule],
    matched_rule: Option<&str>,
    mut new_rule: CompositeRule,
    strategy: ClickToRuleStrategy,
) -> ClickToRuleOutcome {
    let mut rules = existing_rules.to_vec();
    let matched_idx = find_matched_rule_index(&rules, matched_rule);

    match strategy {
        ClickToRuleStrategy::EditExisting => {
            if let Some(idx) = matched_idx {
                if new_rule.id.is_empty() {
                    new_rule.id = rules[idx].id.clone();
                }
                rules[idx] = new_rule;
                ClickToRuleOutcome {
                    rules,
                    affected_index: idx,
                    edited_existing: true,
                }
            } else {
                rules.insert(0, new_rule);
                ClickToRuleOutcome {
                    rules,
                    affected_index: 0,
                    edited_existing: false,
                }
            }
        }
        ClickToRuleStrategy::InsertBeforeMatched => {
            let insert_idx = matched_idx.unwrap_or(0);
            rules.insert(insert_idx, new_rule);
            ClickToRuleOutcome {
                rules,
                affected_index: insert_idx,
                edited_existing: false,
            }
        }
        ClickToRuleStrategy::InsertTop => {
            rules.insert(0, new_rule);
            ClickToRuleOutcome {
                rules,
                affected_index: 0,
                edited_existing: false,
            }
        }
    }
}

/// Extracts smart pre-filled condition chips from a connection's `target`
/// (`host:port` / `[ipv6]:port`) and optional local `process` name.
pub fn suggest_conditions_for_connection(
    target: &str,
    process: Option<&str>,
) -> Vec<RuleCondition> {
    let mut out = Vec::new();
    let (host, port) = split_target_host_port(target);

    if let Ok(ip) = host.parse::<IpAddr>() {
        let cidr = match ip {
            IpAddr::V4(_) => format!("{ip}/32"),
            IpAddr::V6(_) => format!("{ip}/128"),
        };
        out.push(RuleCondition {
            cond_type: "ip_cidr".to_string(),
            pattern: cidr,
        });
    } else if !host.is_empty() {
        let domain = host.trim_end_matches('.').to_ascii_lowercase();
        let parts: Vec<&str> = domain.split('.').collect();
        if parts.len() >= 2 {
            let root = format!("{}.{}", parts[parts.len() - 2], parts[parts.len() - 1]);
            out.push(RuleCondition {
                cond_type: "domain_suffix".to_string(),
                pattern: root.clone(),
            });
            if domain != root {
                out.push(RuleCondition {
                    cond_type: "domain_exact".to_string(),
                    pattern: domain,
                });
            }
        } else {
            out.push(RuleCondition {
                cond_type: "domain_exact".to_string(),
                pattern: domain,
            });
        }
    }

    if let Some(p) = port {
        out.push(RuleCondition {
            cond_type: "port".to_string(),
            pattern: p.to_string(),
        });
    }

    if let Some(proc_name) = process.map(str::trim).filter(|s| !s.is_empty()) {
        out.push(RuleCondition {
            cond_type: "process_name".to_string(),
            pattern: proc_name.to_string(),
        });
    }

    out
}

pub(crate) fn split_target_host_port(target: &str) -> (&str, Option<u16>) {
    let t = target.trim();
    if let Some(rest) = t.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host, port);
        }
    }
    if let Some((h, p)) = t.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (h, Some(port));
        }
    }
    (t, None)
}
