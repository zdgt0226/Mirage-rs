use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

use crate::proxy::pool::WarmPool;
use crate::proxy::outbound::OutboundNode;
use crate::router::RoutingRequest;

const TCP_TIMEOUT: Duration = Duration::from_secs(5);
/// DNS 上游查询重传轮数。每轮向所有上游各发一份, 无匹配响应则重传。
const DNS_QUERY_ROUNDS: u32 = 3;
/// 每轮等待上限。上游正常时响应几十毫秒即返回, 这只是丢包后重传前的最大等待。
/// 3 × 800ms = 2.4s 总上限, 远低于 Windows DNS 客户端 ~11s 重传超时。
const DNS_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(800);
/// TCP 上游查询超时: 既是单个 tcp_query_one 的上限, 也是 tcp_query 并行竞速的整体上限。
/// 3s 宽于正常 TCP DNS 往返; 并行竞速故总延迟与上游数无关 (不像顺序 failover 会堆叠)。
const DNS_TCP_TIMEOUT: Duration = Duration::from_secs(3);
// 隧道 DNS 响应重组的总时限: 逐帧各 TCP_TIMEOUT 时最坏 5s×64 帧, 恶意对端可拖住任务, 用整体封顶。
const DNS_TUNNEL_REASSEMBLE_TIMEOUT: Duration = Duration::from_secs(10);
// UDP DNS 缓冲: EDNS(0) 默认 4096, 旧 1500 会静默截断大响应 (DNSSEC/EDNS) 且不置 TC 位。
const DNS_UDP_BUF: usize = 4096;
// DNS 入站并发查询封顶: 每查询 spawn 一个任务且向上游多发+重传, 无封顶时 LAN 洪水/伪源可
// 无界 spawn + 放大上游流量。满了丢本查询 (客户端会重试)。
const DNS_MAX_CONCURRENT: usize = 256;
/// 单一来源 IP 的并发 DNS 查询封顶 (与全局 [`DNS_MAX_CONCURRENT`] 并存, P1-12):
/// 防单 IP 用海量并发占满全局名额, 饿死其他客户端。
const DNS_MAX_PER_IP: usize = 64;
/// 直连上游单飞 key: `(域名, qtype, DO, CD, size, 上游集合指纹)`。
type FlightKey = (String, u16, bool, bool, u32, u64);

/// 上游查询单飞表 (直连)。
static INFLIGHT_UPSTREAM: FlightTable<FlightKey> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// 隧道查询单飞表: 额外带隧道目标（不同目标可能给出不同答案）。
static INFLIGHT_TUNNEL: FlightTable<String> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// 回包/上游发包失败计数（B4）。之前这些是 `let _ =`，失败完全无声 ——
/// 典型场景是回程路由/防火墙丢弃 UDP，观感上就是“DNS 时好时坏”，却没有一行日志。
static DNS_REPLY_FAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static DNS_UPSTREAM_SEND_FAIL: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 采样告警：每 500 次失败打一条（避免被刷屏），并带累计值便于判断是否持续。
fn warn_sampled(counter: &std::sync::atomic::AtomicU64, msg: impl FnOnce(u64) -> String) {
    let n = counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
    if n % 500 == 1 {
        warn!("{}", msg(n));
    }
}

static DNS_INFLIGHT: std::sync::LazyLock<tokio::sync::Semaphore> =
    std::sync::LazyLock::new(|| tokio::sync::Semaphore::new(DNS_MAX_CONCURRENT));

/// 提取问题段域名。**严格模式** (P1-12): 压缩指针 (`n & 0xC0 != 0`)、label 截断、
/// 缺失根终结符 `0x00` 一律返回 None —— 绝不返回"看似域名"的截断前缀 (旧行为遇异常
/// `break` 后返回已收集前缀, 该前缀会进缓存/单飞 key, 给跨查询投毒可乘之机)。
fn extract_domain(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    let mut offset = 12;
    let mut labels = Vec::new();
    loop {
        let n = *data.get(offset)?;
        offset += 1;
        if n == 0 {
            break; // 根终结符: 问题名完整
        }
        if n & 0xC0 != 0 {
            return None; // 压缩指针不得出现在查询问题段
        }
        let end = offset.checked_add(n as usize)?;
        if end > data.len() {
            return None; // label 被截断
        }
        let label = std::str::from_utf8(&data[offset..end]).ok()?;
        if label.chars().any(|c| c.is_control()) {
            return None; // 拒绝含控制字符 (\r \n \0 等) 的畸形 label
        }
        labels.push(label.to_lowercase());
        offset = end;
    }
    if labels.is_empty() {
        None // 仅根 (空名) 不是有效查询
    } else {
        Some(labels.join("."))
    }
}

/// **查询**问题段的严格结束位置: QDCOUNT 必须为 1、无压缩指针、无截断、有根终结符,
/// 且 QTYPE+QCLASS 完整。畸形一律 None (与 [`extract_domain`] 同属 P1-12 严格校验)。
fn question_end_strict(data: &[u8]) -> Option<usize> {
    if data.len() < 12 || u16::from_be_bytes([data[4], data[5]]) != 1 {
        return None;
    }
    let mut pos = 12;
    loop {
        let n = *data.get(pos)?;
        pos += 1;
        if n == 0 {
            break;
        }
        if n & 0xC0 != 0 {
            return None;
        }
        pos = pos.checked_add(n as usize)?;
        if pos > data.len() {
            return None;
        }
    }
    if pos + 4 > data.len() {
        return None; // QTYPE + QCLASS 被截断
    }
    Some(pos + 4)
}

fn question_end(data: &[u8]) -> usize {
    if data.len() < 12 {
        return data.len();
    }
    let qdcount = u16::from_be_bytes([data[4], data[5]]) as usize;
    let mut pos = 12;
    for _ in 0..qdcount {
        while pos < data.len() {
            let n = data[pos] as usize;
            if n == 0 {
                pos += 1;
                break;
            }
            if n & 0xC0 != 0 {
                pos += 2;
                break;
            }
            pos += 1 + n;
        }
        pos += 4; // QTYPE + QCLASS
        if pos > data.len() {
            return data.len();
        }
    }
    pos
}

/// 从 DNS 响应里取**首个 A 记录**的 IPv4 (供 auto_classify 判归属)。无 A / 越界 → None。
fn first_a_record(resp: &[u8]) -> Option<std::net::Ipv4Addr> {
    if resp.len() < 12 {
        return None;
    }
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = question_end(resp);
    for _ in 0..ancount {
        // 跳过 answer 的 name (0xC0 压缩指针 2 字节, 或 label 序列到 0x00)
        while pos < resp.len() {
            let n = resp[pos] as usize;
            if n == 0 {
                pos += 1;
                break;
            }
            if n & 0xC0 == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + n;
        }
        if pos + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        let rdata = pos + 10;
        if rdata + rdlen > resp.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(std::net::Ipv4Addr::new(
                resp[rdata], resp[rdata + 1], resp[rdata + 2], resp[rdata + 3],
            ));
        }
        pos = rdata + rdlen;
    }
    None
}

/// 未分类域名的自适应分类状态: CN 段集 (判 IP 归属) + 学习到的"海外"域名 TTL 缓存。
/// 见 config::AutoClassifyConfig。构造经 `from_config` (geoip cn 段为空则返 None = 禁用)。
pub struct AutoClassify {
    ttl: std::time::Duration,
    cn_cidrs: Vec<ipnet::IpNet>,
    foreign: std::sync::Mutex<ForeignCache>,
    /// 学习为"应走 cn 解析"的域名 (带 TTL)。**P0-08 后禁用**: 显式 `server: remote`
    /// 规则不受 cn_learned 降级影响, 解析结果也不回填它 —— 保留数据结构与单测,
    /// 生产路径已无写入/消费方。
    #[allow(dead_code)]
    cn_learned: std::sync::Mutex<ForeignCache>,
    /// 国内判 CN 时后台隧道交叉校验 (非阻塞, 污染则标记海外供下次)。
    verify_async: bool,
}

struct ForeignCache {
    map: std::collections::HashMap<String, std::time::Instant>, // domain(小写) → 过期时刻
    cap: usize,
}

impl AutoClassify {
    /// 从配置构造。auto_classify.enabled 且 geoip.dat 的 cn 段非空才返 Some; 否则 None (禁用)。
    pub(crate) fn from_config(
        advanced_dns: Option<&crate::config::AdvancedDnsConfig>,
        tuning: Option<&crate::config::TuningConfig>,
        geodata_dir: &str,
    ) -> Option<std::sync::Arc<Self>> {
        let ac = advanced_dns?.auto_classify.as_ref()?;
        if !ac.enabled {
            return None;
        }
        // geoip.dat 路径: geodata_dir + geo_sources 里 kind=geoip 的 name (默认 geoip)
        let name = tuning
            .and_then(|t| t.geo_sources.iter().find(|s| s.kind == crate::config::GeoKind::Geoip))
            .map(|s| s.name.as_str())
            .unwrap_or("geoip");
        let path = std::path::Path::new(geodata_dir).join(format!("{name}.dat"));
        match crate::router::geo::load_geoip_dat(&path, "cn") {
            Ok(cn) if !cn.is_empty() => {
                info!(
                    "auto_classify enabled: loaded {} CN CIDRs (ttl {}s, cap {})",
                    cn.len(),
                    ac.ttl,
                    ac.max_entries
                );
                Some(std::sync::Arc::new(Self {
                    ttl: std::time::Duration::from_secs(ac.ttl),
                    cn_cidrs: cn,
                    foreign: std::sync::Mutex::new(ForeignCache {
                        map: std::collections::HashMap::new(),
                        cap: ac.max_entries.max(1),
                    }),
                    cn_learned: std::sync::Mutex::new(ForeignCache {
                        map: std::collections::HashMap::new(),
                        cap: ac.max_entries.max(1),
                    }),
                    verify_async: ac.verify_cn == crate::config::VerifyCn::Async,
                }))
            }
            Ok(_) => {
                warn!("auto_classify enabled but cn CIDRs in geoip.dat are empty ({}) - disabled", path.display());
                None
            }
            Err(e) => {
                warn!("auto_classify enabled but failed to read geoip cn CIDRs ({}): {} - disabled", path.display(), e);
                None
            }
        }
    }

    /// IP 是否属 CN (在 geoip cn 段内)。cn_cidrs 恒非空 (构造保证)。
    fn is_cn(&self, ip: std::net::IpAddr) -> bool {
        self.cn_cidrs.iter().any(|c| c.contains(&ip))
    }

    /// 域名是否已学习为海外且未过 TTL (过期条目顺手清掉)。
    fn is_foreign_cached(&self, domain: &str) -> bool {
        let mut g = self.foreign.lock().unwrap_or_else(|e| e.into_inner());
        match g.map.get(domain) {
            Some(&exp) if exp > std::time::Instant::now() => true,
            Some(_) => {
                g.map.remove(domain);
                false
            }
            None => false,
        }
    }

    /// 学习标记域名为海外 (带 TTL)。超容量先清过期, 仍满则移除任意一条 (软上限)。
    fn mark_foreign(&self, domain: &str) {
        let now = std::time::Instant::now();
        let mut g = self.foreign.lock().unwrap_or_else(|e| e.into_inner());
        if g.map.len() >= g.cap {
            g.map.retain(|_, exp| *exp > now);
            if g.map.len() >= g.cap {
                if let Some(k) = g.map.keys().next().cloned() {
                    g.map.remove(&k);
                }
            }
        }
        g.map.insert(domain.to_string(), now + self.ttl);
    }

    /// 域名是否已学习为"应走 cn 解析"且未过 TTL (过期顺手清)。与 is_foreign_cached 对称。
    /// P0-08 后生产路径无消费方 (显式 remote 规则不受 cn_learned 降级), 仅单测覆盖。
    #[allow(dead_code)]
    fn is_cn_learned(&self, domain: &str) -> bool {
        let mut g = self.cn_learned.lock().unwrap_or_else(|e| e.into_inner());
        match g.map.get(domain) {
            Some(&exp) if exp > std::time::Instant::now() => true,
            Some(_) => {
                g.map.remove(domain);
                false
            }
            None => false,
        }
    }

    /// 学习标记域名走 cn 解析 (带 TTL, 软上限同 foreign)。**P0-08 后禁用**: 显式 remote
    /// 规则结果不再回填此表, 仅单测覆盖。
    #[allow(dead_code)]
    fn mark_cn_learned(&self, domain: &str) {
        let now = std::time::Instant::now();
        let mut g = self.cn_learned.lock().unwrap_or_else(|e| e.into_inner());
        if g.map.len() >= g.cap {
            g.map.retain(|_, exp| *exp > now);
            if g.map.len() >= g.cap {
                if let Some(k) = g.map.keys().next().cloned() {
                    g.map.remove(&k);
                }
            }
        }
        g.map.insert(domain.to_string(), now + self.ttl);
    }
}

fn make_nxdomain(query: &[u8]) -> Vec<u8> {
    if query.len() < 12 {
        return query.to_vec();
    }
    let end = question_end(query);
    let mut header = query[..12].to_vec();
    header[2] = (header[2] & 0xF8) | 0x80; // QR=1, 清 AA/TC (合成响应非权威、未截断)
    header[3] = 0x80 | 0x03; // RA=1, RCODE=NXDOMAIN
    header[6] = 0;
    header[7] = 0; // ANCOUNT
    header[8] = 0;
    header[9] = 0; // NSCOUNT
    header[10] = 0;
    header[11] = 0; // ARCOUNT

    let mut result = header;
    result.extend_from_slice(&query[12..end]);
    result
}

/// 合成 SERVFAIL (RCODE=2): 上游不可达/隧道失败/规则 fail-closed 时返回。与 NXDOMAIN
/// (域名不存在, 仅 Block 出站使用) 语义严格区分 —— SERVFAIL 客户端会重试或换路径,
/// NXDOMAIN 会被按"不存在"负缓存。合成响应置 RA=1、清 AA/TC。
fn make_servfail(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let end = question_end(query);
    let mut header = query[..12].to_vec();
    header[2] = (header[2] & 0xF8) | 0x80; // QR=1, 清 AA/TC
    header[3] = 0x80 | 0x02; // RA=1, RCODE=SERVFAIL
    header[6] = 0;
    header[7] = 0; // ANCOUNT
    header[8] = 0;
    header[9] = 0; // NSCOUNT
    header[10] = 0;
    header[11] = 0; // ARCOUNT
    let mut result = header;
    result.extend_from_slice(&query[12..end]);
    Some(result)
}

/// 隧道目标头: [2B len][host:port 字符串]。必须与服务端 control.rs TCP 分派 / outbound.rs::connect
/// 解析一致。历史上此处曾发 SOCKS5 ATYP 头, 服务端把 ATYP 首字节当 target_len 高位 →
/// first_chunk too short 丢弃 → 隧道 DNS 全静默失败 (无测试覆盖)。本 helper + 单测锁死格式。
/// IPv6 字面量必须经 [`crate::net_util::join_host_port`] 加方括号 (P1-12: 裸 `::1:53`
/// 有歧义, 服务端解析失败); target 超 u16::MAX 会静默截断长度字段 → 拒绝。
fn tunnel_target_header(host: &str, port: u16) -> Option<Vec<u8>> {
    let target = crate::net_util::join_host_port(host, port);
    if target.len() > u16::MAX as usize {
        return None;
    }
    let mut buf = Vec::with_capacity(2 + target.len());
    buf.extend_from_slice(&(target.len() as u16).to_be_bytes());
    buf.extend_from_slice(target.as_bytes());
    Some(buf)
}

/// 隧道 DNS 响应重组状态: 从累积字节按 TCP-DNS 帧 `[2B len][报文体]` 判定。抽成纯函数便于
/// 单测覆盖各分支 (前缀单独成帧 / 跨帧大响应 / len 非法 / 超上限), 免逐帧逻辑只有代码审查兜底。
#[derive(Debug, PartialEq)]
enum Reassembled {
    Need,        // 还需更多帧
    Done(usize), // 报文体完整, 长度 = usize (报文体在 acc[2..2+len])
    Malformed,   // len 不合理 / 超上限
}

fn reassemble_tcp_dns(acc: &[u8]) -> Reassembled {
    if acc.len() < 2 {
        return Reassembled::Need;
    }
    let want = u16::from_be_bytes([acc[0], acc[1]]) as usize;
    if want < 12 {
        return Reassembled::Malformed; // DNS 报文至少 12B 报头, 更短不合理
    }
    if acc.len() >= 2 + want {
        return Reassembled::Done(want);
    }
    if acc.len() > 2 + u16::MAX as usize {
        return Reassembled::Malformed; // 理论不可达
    }
    Reassembled::Need
}

/// 问题段的 QCLASS (最后 2 字节)。缓存/单飞只服务 IN: key 不含 class, 其它 class (CH 等, 几乎只用于
/// 诊断) 直接透传上游, 免得与同名同型的 IN 查询合并。
fn get_qclass(data: &[u8]) -> Option<u16> {
    let end = question_end(data);
    if end > data.len() || end < 14 {
        return None;
    }
    Some(u16::from_be_bytes([data[end - 2], data[end - 1]]))
}

fn get_qtype(data: &[u8]) -> Option<u16> {
    let end = question_end(data);
    if end > data.len() || end < 4 {
        return None;
    }
    Some(u16::from_be_bytes([data[end - 4], data[end - 3]]))
}

fn make_fake_ip_response(query: &[u8], ip: std::net::Ipv4Addr) -> Option<Vec<u8>> {
    let end = question_end(query);
    // end<=12 = 没有真实问题段: 此时 0xC00C 压缩指针会指向 answer 自身 (自引用环)。
    // process_query 已在上游拦畸形查询, 这里是第二道防线 (也便于单测)。
    if end <= 12 || end > query.len() || query.len() < 12 { return None; }

    let mut header = query[..12].to_vec();
    header[2] = (header[2] & 0xF8) | 0x80; // QR=1, 清 AA/TC (合成响应非权威、未截断)
    header[3] = 0x80; // RA=1, RCODE=NOERROR
    
    // ANCOUNT = 1
    header[6] = 0;
    header[7] = 1;
    // NSCOUNT = 0
    header[8] = 0;
    header[9] = 0;
    // ARCOUNT = 0
    header[10] = 0;
    header[11] = 0;

    let mut result = header;
    result.extend_from_slice(&query[12..end]);
    
    // Answer: Name ptr(0xc00c) Type A(1) Class IN(1) TTL RDLength(4) RData(ip)。
    // TTL=60s: 与 ebpf-src/dns_xdp.c 的 Fake-IP TTL 对齐 (内核/用户态两条路径答案一致)。
    // 不用 1s —— 1s 让客户端几乎每个请求都重新查网关 DNS → 查询量放大数百倍 → DNS 被打爆
    // 偶发丢包 → Windows 重传 11s 卡顿; 60s 在降低查询频率与映射陈旧风险间取平衡。
    result.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04]);
    result.extend_from_slice(&ip.octets());
    
    Some(result)
}

/// 单条 AAAA 记录响应 (静态解析的 IPv6)。结构同 make_fake_ip_response, 仅 Type=AAAA(28)
/// + RDLENGTH=16 + 16B 地址。TTL=300s (静态映射稳定)。
fn make_aaaa_response(query: &[u8], ip: std::net::Ipv6Addr) -> Option<Vec<u8>> {
    let end = question_end(query);
    if end <= 12 || end > query.len() || query.len() < 12 { return None; }
    let mut header = query[..12].to_vec();
    header[2] = (header[2] & 0xF8) | 0x80; // QR=1, 清 AA/TC (合成响应非权威、未截断)
    header[3] = 0x80; // RA=1, RCODE=NOERROR
    header[6] = 0; header[7] = 1; // ANCOUNT=1
    header[8] = 0; header[9] = 0; // NSCOUNT=0
    header[10] = 0; header[11] = 0; // ARCOUNT=0
    let mut result = header;
    result.extend_from_slice(&query[12..end]);
    // Name ptr(0xC00C) Type AAAA(28) Class IN(1) TTL(300) RDLength(16) RData(ip)
    result.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x10]);
    result.extend_from_slice(&ip.octets());
    Some(result)
}

/// 静态解析域名匹配 (dnsmasq 语义): 精确相等, 或 dq 是 key 的子域 (dq 以 `.key` 结尾)。
/// 两侧均应已小写。`test.local` 命中 `test.local` / `api.test.local`, 不命中 `xtest.local`。
fn static_domain_matches(dq: &str, key: &str) -> bool {
    dq == key
        || (dq.len() > key.len() + 1
            && dq.ends_with(key)
            && dq.as_bytes()[dq.len() - key.len() - 1] == b'.')
}

/// IP 版本策略是否把该查询抑制成 NODATA。
/// - `Ipv4Only`: 抑制 AAAA(28)。 `Ipv6Only`: 抑制 A(1)。 (硬模式, 与 has_* 无关)
/// - `PreferIpv4`: 该名字**有 v4** 时抑制 AAAA (逼 v4)。 `PreferIpv6`: 有 v6 时抑制 A。
///
/// direct/上游无法探测另一族存在与否 → 传 has_v4=has_v6=false, 使 prefer 恒不抑制 (=Dual);
/// static 已知全部族 → 传真实值, prefer 完全生效。非 A/AAAA (其他 qtype) 一律不抑制。
fn ip_strategy_suppresses(strategy: crate::config::IpStrategy, qtype: u16, has_v4: bool, has_v6: bool) -> bool {
    use crate::config::IpStrategy::*;
    match (strategy, qtype) {
        (Ipv4Only, 28) => true,
        (Ipv6Only, 1) => true,
        (PreferIpv4, 28) => has_v4,
        (PreferIpv6, 1) => has_v6,
        _ => false,
    }
}

/// 静态命中后按查询类型 + IP 策略构造答复。A(1)/AAAA(28) 未被策略抑制且有对应家族 IP
/// 则回该记录; 该域名被静态接管, 被抑制 / 无对应家族 / 其他类型一律回 NODATA
/// (**不放行上游**, 防拿到真实记录泄漏)。
fn static_answer(req: &[u8], qtype: u16, ips: &[std::net::IpAddr], strategy: crate::config::IpStrategy) -> Option<Vec<u8>> {
    let nodata = || make_empty_response(req).or_else(|| make_servfail(req));
    let has_v4 = ips.iter().any(|ip| ip.is_ipv4());
    let has_v6 = ips.iter().any(|ip| ip.is_ipv6());
    if ip_strategy_suppresses(strategy, qtype, has_v4, has_v6) {
        return nodata();
    }
    match qtype {
        1 => ips.iter().find_map(|ip| match ip { IpAddr::V4(v4) => Some(*v4), _ => None })
            .and_then(|v4| make_fake_ip_response(req, v4))
            .or_else(nodata),
        28 => ips.iter().find_map(|ip| match ip { IpAddr::V6(v6) => Some(*v6), _ => None })
            .and_then(|v6| make_aaaa_response(req, v6))
            .or_else(nodata),
        _ => nodata(),
    }
}

fn make_empty_response(query: &[u8]) -> Option<Vec<u8>> {
    let end = question_end(query);
    if end > query.len() || query.len() < 12 { return None; }

    let mut header = query[..12].to_vec();
    header[2] = (header[2] & 0xF8) | 0x80; // QR=1, 清 AA/TC (合成响应非权威、未截断)
    header[3] = 0x80; // RA=1, RCODE=NOERROR

    header[6] = 0; header[7] = 0;   // ANCOUNT=0
    header[8] = 0; header[9] = 1;   // NSCOUNT=1 (authority 段带 SOA, 供负缓存)
    header[10] = 0; header[11] = 0; // ARCOUNT=0

    let mut result = header;
    result.extend_from_slice(&query[12..end]);

    // RFC 2308 负缓存: NODATA 空答复必须在 authority 段带一条 SOA, 否则 Windows 等
    // stub resolver 不缓存该 (qname, qtype) → getaddrinfo 每次都重查 AAAA/type65
    // → 自造查询风暴 + 偶发丢包致 11s 卡顿。合成一条最小 SOA, owner/MNAME/RNAME 均用
    // 压缩指针 0xC00C 指向问题名 (RFC 1035 §4.1.4 允许 SOA RDATA 压缩)。负缓存 TTL
    // = min(SOA.TTL, SOA.MINIMUM) = 300s。
    result.extend_from_slice(&[
        0xC0, 0x0C,             // Name → ptr 问题名
        0x00, 0x06,             // Type = SOA
        0x00, 0x01,             // Class = IN
        0x00, 0x00, 0x01, 0x2C, // TTL = 300
        0x00, 0x18,             // RDLENGTH = 24 (MNAME 2 + RNAME 2 + 5×u32 20)
        0xC0, 0x0C,             // MNAME → ptr 问题名
        0xC0, 0x0C,             // RNAME → ptr 问题名
        0x00, 0x00, 0x00, 0x01, // SERIAL  = 1
        0x00, 0x00, 0x0E, 0x10, // REFRESH = 3600
        0x00, 0x00, 0x02, 0x58, // RETRY   = 600
        0x00, 0x01, 0x51, 0x80, // EXPIRE  = 86400
        0x00, 0x00, 0x01, 0x2C, // MINIMUM = 300 (负缓存 TTL)
    ]);
    Some(result)
}

/// DNS 上游查询: 多上游并行 + 重传, 双栈 (按上游地址族按需 bind v4/v6 socket)。
///
/// 旧实现单上游单发不重传: 上游丢一个 UDP 包(114 等公共 DNS 高峰期偶发/限速)就返回
/// None → 网关不回包 → 客户端(Windows)靠自身重传累积 ~11s 才成功。这里每轮向**所有**
/// 上游各发一份, 等 DNS_RETRANSMIT_INTERVAL, 无匹配响应则重传, 最多 DNS_QUERY_ROUNDS 轮。
/// 任一上游先回且 tx_id 匹配即返回 —— 上游健康时几十毫秒返回(recv 一到就醒, 不等满
/// interval), 只有真丢包才触发重传/换上游。
///
/// 双栈: 旧实现硬绑 `0.0.0.0:0`, 对 IPv6 上游 (`[2606:4700:4700::1111]:53` / `[::1]:port`)
/// 发包必然失败 → v6-only DNS 配置 100% 解析失败。现在按需 bind: 有 v4 上游才 bind v4
/// socket, 有 v6 上游才 bind v6 socket; 单族 bind 失败 (v4-only/v6-only 容器) 仍用另一可用
/// 族继续, 两族都 bind 不上才返回 None。
async fn udp_query(req: &[u8], upstreams: &[SocketAddr]) -> Option<Vec<u8>> {
    if upstreams.is_empty() || req.len() < 2 {
        return None;
    }
    // 懒 bind: 只 bind 实际有上游的地址族 (纯 v4 配置不多绑 v6 socket)。
    let v4_sock = if upstreams.iter().any(|a| a.is_ipv4()) {
        UdpSocket::bind("0.0.0.0:0").await.ok()
    } else {
        None
    };
    let v6_sock = if upstreams.iter().any(|a| a.is_ipv6()) {
        UdpSocket::bind("[::]:0").await.ok()
    } else {
        None
    };
    if v4_sock.is_none() && v6_sock.is_none() {
        return None;
    }
    // 每族一个 buffer: select! 同时竞速两个 recv future, 共用一个 buf 会发生 borrow 冲突。
    let mut buf_v4 = vec![0u8; DNS_UDP_BUF];
    let mut buf_v6 = vec![0u8; DNS_UDP_BUF];

    for _round in 0..DNS_QUERY_ROUNDS {
        // 本轮向所有上游各发一份 (并行竞速 + 单上游丢包由其他上游兜底),
        // 经与目标地址族匹配的 socket 发出。
        for up in upstreams {
            let sock = if up.is_ipv4() { v4_sock.as_ref() } else { v6_sock.as_ref() };
            let Some(sock) = sock else { continue };
            if let Err(e) = sock.send_to(req, up).await {
                warn_sampled(&DNS_UPSTREAM_SEND_FAIL, |n| {
                    format!("DNS 上游发包失败 {up}: {e} (累计 {n}) —— 持续出现请检查出向 UDP/防火墙")
                });
            }
        }
        // 本轮内循环收包, 丢弃 tx_id 不匹配的串扰/迟到响应与**来源不匹配**的伪造包
        // (P0-08: 校验源 IP:port 必须是某个上游, 双栈 socket 收到的 v4-mapped v6 源先归一),
        // 直到匹配或本轮超时 (共享同一 deadline, 杂包只消耗不重置计时)。
        // 双栈竞速: 哪个已 bind 的 socket 先就绪先处理。
        let deadline = tokio::time::Instant::now() + DNS_RETRANSMIT_INTERVAL;
        loop {
            let recv = tokio::time::timeout_at(deadline, async {
                tokio::select! {
                    r = recv_family(v4_sock.as_ref(), &mut buf_v4) => r,
                    r = recv_family(v6_sock.as_ref(), &mut buf_v6) => r,
                }
            })
            .await;
            match recv {
                // 合法 DNS 响应: 源匹配上游 + ≥12B 头 + tx_id 与查询一致 + QR=1 + 问题段一致。
                Ok(Ok((size, from, buf))) if from_known_upstream(from, upstreams) && response_matches(req, &buf[..size]) => {
                    let resp = buf[..size].to_vec();
                    // TC=1 截断: UDP 装不下完整响应 → 回退 TCP 上游重取 (RFC 7766)。
                    // TCP 也失败才交回原截断响应 (客户端可自行重试/降级)。
                    if resp[2] & 0x02 != 0 {
                        for up in upstreams {
                            if let Some(tcp_resp) = tcp_query_one(req, *up).await {
                                return Some(tcp_resp);
                            }
                        }
                    }
                    return Some(resp);
                }
                Ok(Ok(_)) => continue, // 来源不匹配/tx_id 不符/畸形: 本轮继续等 (共享 deadline)
                _ => break,            // 本轮超时或 socket 错 → 下一轮重传
            }
        }
    }
    None
}

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) → IPv4: 双栈 `[::]:0` socket 上 v4 包的源会以
/// mapped 形式出现, 与 v4 上游直接比较会永远不匹配 (P0-08 源校验的归一化)。
fn normalize_source_addr(addr: SocketAddr) -> SocketAddr {
    match addr.ip() {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), addr.port()),
            None => addr,
        },
        IpAddr::V4(_) => addr,
    }
}

/// 响应源是否匹配任一上游 (IP:port, v4-mapped v6 归一后比较)。不匹配 = 伪造/串扰包,
/// 调用方必须丢弃而不得交给客户端或入缓存。
fn from_known_upstream(from: SocketAddr, upstreams: &[SocketAddr]) -> bool {
    let from = normalize_source_addr(from);
    upstreams.iter().any(|u| normalize_source_addr(*u) == from)
}

/// 双栈竞速收包: 该族 socket 存在则 `recv_from` (返回源 `SocketAddr` 供上游校验);
/// 不存在 (无该族上游) 时永远 pending, 不参与竞速。
async fn recv_family<'a>(
    sock: Option<&'a UdpSocket>,
    buf: &'a mut Vec<u8>,
) -> std::io::Result<(usize, SocketAddr, &'a mut Vec<u8>)> {
    match sock {
        Some(s) => s.recv_from(buf).await.map(|(n, from)| (n, from, buf)),
        None => std::future::pending::<std::io::Result<(usize, SocketAddr, &'a mut Vec<u8>)>>().await,
    }
}

/// 直连上游解析: 按每个上游的传输协议分派。UDP 上游走 udp_query (并行 + 重传), TCP 上游
/// 走 tcp_query (顺序 failover)。两者都配则并发跑、取先返回的正响应 (混配少见但支持)。
///
/// **单飞 (single-flight)**: 同一 `(域名, qtype, DO, CD)` 的并发 miss 只打**一次**上游
/// (`udp_query` 还会向所有上游各发一份) —— 冷启动 / 热点域名下这是主要的放大源。
/// 等到的结果按自己 query 的 tx_id + question 重新 patch（否则 tx_id 对不上会被客户端丢弃）。
/// 单飞单元: 首个调用者执行初始化 (打上游), 其余等待同一结果。
type FlightCell = std::sync::Arc<tokio::sync::OnceCell<Option<Vec<u8>>>>;
type FlightTable<K> = std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<K, FlightCell>>>;

/// 通用单飞: 同 key 的并发调用只执行一次 `f`; 完成后从表里摘掉（只服务“同一瞬间的并发”）。
/// 拿到的是**别的 query 的**响应字节, 调用方必须用 `patch_for_query` 换成自己的 tx_id/question。
async fn singleflight<K, F, Fut>(table: &FlightTable<K>, key: K, f: F) -> Option<Vec<u8>>
where
    K: std::hash::Hash + Eq + Clone,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Option<Vec<u8>>>,
{
    let cell = {
        let mut g = table.lock().unwrap_or_else(|e| e.into_inner());
        g.entry(key.clone()).or_insert_with(|| std::sync::Arc::new(tokio::sync::OnceCell::new())).clone()
    };
    // 摘除放在 drop 守卫里 (同步锁, 无 await): 结果已出但调用方恰在摘除前被取消时, 已完成的
    // cell 不会永久留在表里被后来者当成"结果"拿走。cell 未初始化且仍有其他等待者时不摘 (它们
    // 会接替执行 —— 不会卡死); 没人等了 (只剩表与本守卫两份引用) 也摘, 免得取消的查询留空条目。
    // 克隆 cell 也在这把锁内, 引用计数在持锁时是准的。
    struct Remove<'a, K: std::hash::Hash + Eq> {
        table: &'a FlightTable<K>,
        key: K,
        cell: FlightCell,
    }
    impl<K: std::hash::Hash + Eq> Drop for Remove<'_, K> {
        fn drop(&mut self) {
            let mut g = self.table.lock().unwrap_or_else(|e| e.into_inner());
            let idle = self.cell.initialized() || std::sync::Arc::strong_count(&self.cell) == 2;
            if idle && g.get(&self.key).is_some_and(|cur| std::sync::Arc::ptr_eq(cur, &self.cell)) {
                g.remove(&self.key);
            }
        }
    }
    let guard = Remove { table, key, cell };
    guard.cell.get_or_init(f).await.clone()
}

async fn direct_query(req: &[u8], upstreams: &[(SocketAddr, crate::config::DnsProtocol)]) -> Option<Vec<u8>> {
    let Some((domain, qtype, do_bit, cd_bit, size)) = singleflight_key(req) else {
        return direct_query_once(req, upstreams).await;
    };
    // key 必须包含**上游集合**的指纹: 同一域名经 CN 解析器与境外解析器会拿到不同答案
    // (分流/就近调度的前提), 把它们合并就是错答案。
    let key: FlightKey = (domain, qtype, do_bit, cd_bit, size, upstream_sig(upstreams));
    let resp = singleflight(&INFLIGHT_UPSTREAM, key, || direct_query_once(req, upstreams)).await;
    resp.map(|r| patch_for_query(r, req))
}

/// 上游集合指纹（地址 + 协议）—— 防止不同解析器集合的查询被单飞合并。
fn upstream_sig(upstreams: &[(SocketAddr, crate::config::DnsProtocol)]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for (addr, proto) in upstreams {
        addr.hash(&mut h);
        matches!(proto, crate::config::DnsProtocol::Tcp).hash(&mut h);
    }
    h.finish()
}

/// 按客户端 EDNS 缓冲大小分档: <=512 → 0, <=1232 → 1, 否则 2。
fn udp_bucket(max_udp: usize) -> u8 {
    if max_udp <= 512 {
        0
    } else if max_udp <= 1232 {
        1
    } else {
        2
    }
}

/// 单飞 key: `(小写域名, qtype, DO, CD, size)`。取不到域名/问题段 → None (不合并)。
///
/// `size` 用**精确**的客户端 UDP 上限 (无 OPT 为 0), 不用缓存的分档: 单飞拿到的是 leader 的响应,
/// 同档内声明更小的等待者 (如 4096 档里的 1500) 会收到超过自己上限的包; 缓存有 `get` 的长度守卫,
/// 单飞没有。合并的是"同一瞬间的并发", 精确值几乎不损失合并率。
fn singleflight_key(req: &[u8]) -> Option<(String, u16, bool, bool, u32)> {
    let domain = extract_domain(req)?;
    if domain.is_empty() {
        return None;
    }
    let qtype = get_qtype(req)?;
    if get_qclass(req) != Some(1) {
        return None;
    }
    let e = edns_info(req);
    if e.has_options {
        return None;
    }
    let size = if e.has_opt { e.max_udp as u32 } else { 0 };
    Some((domain.to_lowercase(), qtype, e.do_bit, e.cd_bit, size))
}

/// 把 `resp` 的 tx_id 与 question 段换成 `req` 的（0x20 大小写随机 + 客户端自己的 id）。
/// 单飞/缓存共用：两者拿到的响应都属于“别的 query”，必须换头才能交给本客户端。
fn patch_for_query(mut resp: Vec<u8>, req: &[u8]) -> Vec<u8> {
    if resp.len() < 12 || req.len() < 12 {
        return resp;
    }
    resp[0] = req[0];
    resp[1] = req[1];
    // 不回显 question 的错误响应 (QDCOUNT=0, 见 `response_matches`) 只换 tx_id。
    let q_end = question_end(req);
    if resp[4..6] != [0, 0] && q_end > 12 && resp.len() >= q_end && req.len() >= q_end {
        resp[12..q_end].copy_from_slice(&req[12..q_end]);
    }
    resp
}

/// 实际的上游查询（不合并）。
async fn direct_query_once(
    req: &[u8],
    upstreams: &[(SocketAddr, crate::config::DnsProtocol)],
) -> Option<Vec<u8>> {
    use crate::config::DnsProtocol::{Tcp, Udp};
    let udp: Vec<SocketAddr> = upstreams.iter().filter(|(_, p)| *p == Udp).map(|(a, _)| *a).collect();
    let tcp: Vec<SocketAddr> = upstreams.iter().filter(|(_, p)| *p == Tcp).map(|(a, _)| *a).collect();
    match (udp.is_empty(), tcp.is_empty()) {
        (false, true) => udp_query(req, &udp).await,
        (true, false) => tcp_query(req, &tcp).await,
        (true, true) => None,
        (false, false) => {
            // 并发竞速: 先返回 Some 者胜; 若先完成的是 None 则 await 另一个 (pin 复用, 不重跑)。
            let u = udp_query(req, &udp);
            let t = tcp_query(req, &tcp);
            tokio::pin!(u);
            tokio::pin!(t);
            tokio::select! {
                r = &mut u => if r.is_some() { r } else { t.await },
                r = &mut t => if r.is_some() { r } else { u.await },
            }
        }
    }
}

/// TCP 上游解析: **并行竞速**所有上游, 首个成功即返回。整体 DNS_TCP_TIMEOUT 封顶。
/// 不用顺序 failover: 一个 SYN 被黑洞 (非 RST) 的上游会占满自身 3s 超时, 顺序试 N 个
/// 就堆到 3s×N, 远超 UDP 路径固定 2.4s。并行则总延迟 = min(最快成功, 3s), 与上游数无关。
async fn tcp_query(req: &[u8], upstreams: &[SocketAddr]) -> Option<Vec<u8>> {
    if upstreams.is_empty() {
        return None;
    }
    let mut set = tokio::task::JoinSet::new();
    for up in upstreams {
        let up = *up;
        let req = req.to_vec(); // 'static: 每个任务拿一份查询字节
        set.spawn(async move { tcp_query_one(&req, up).await });
    }
    // 首个 Some 即返回 (JoinSet drop 时中止其余任务, 关掉悬挂连接)。
    let race = async {
        while let Some(res) = set.join_next().await {
            if let Ok(Some(resp)) = res {
                return Some(resp);
            }
        }
        None
    };
    tokio::time::timeout(DNS_TCP_TIMEOUT, race).await.ok().flatten()
}

/// 单个 TCP 上游一次查询: 连接 → 写 [2B 长度][报文] → 读 [2B 长度][响应] (RFC 7766),
/// 校验 tx_id + QR。整体 DNS_TCP_TIMEOUT 超时。任何一步失败/超时 → None (交上层 failover)。
async fn tcp_query_one(req: &[u8], up: SocketAddr) -> Option<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let attempt = async {
        let mut s = tokio::net::TcpStream::connect(up).await.ok()?;
        let mut framed = Vec::with_capacity(2 + req.len());
        framed.extend_from_slice(&(req.len() as u16).to_be_bytes());
        framed.extend_from_slice(req);
        s.write_all(&framed).await.ok()?;
        let mut len_buf = [0u8; 2];
        s.read_exact(&mut len_buf).await.ok()?;
        let n = u16::from_be_bytes(len_buf) as usize;
        if n < 12 {
            return None;
        }
        let mut buf = vec![0u8; n];
        s.read_exact(&mut buf).await.ok()?;
        // 合法响应: tx_id + QR + question 段一致 (防构造/串扰响应被缓存)。
        if response_matches(req, &buf) {
            Some(buf)
        } else {
            None
        }
    };
    tokio::time::timeout(DNS_TCP_TIMEOUT, attempt).await.ok().flatten()
}

// ── DNS 响应缓存 (honoring TTL) ──────────────────────────────────────────────
// 接上 advanced_dns.cache (原为 stub 未实现)。缓存直连(udp_query)+ 隧道(tcp_over_tunnel)
// 的上游响应, 按 answer 段最小 TTL 过期。价值: 直连域名不再每查打 114/223; **非 fake-IP /
// 罕见 qtype 的隧道-DNS 不再每次消耗一条 WarmPool 隧道**。fake-IP 路径本地无需缓存。

const STALE_WINDOW: Duration = Duration::from_secs(3600);
const STALE_TTL: u32 = 30;
const STALE_ANSWER_DELAY: Duration = Duration::from_millis(1800);
const FAILURE_RECHECK: Duration = Duration::from_secs(30);

struct CacheEntry {
    response: Vec<u8>,
    expiry: std::time::Instant,
    ttl: Duration,
    negative: bool,
    failed_at: Option<std::time::Instant>,
    prefetching: bool,
}

/// 客户端的 EDNS 语义: `(DO, CD, 声明的 UDP payload 上限)`。
///
/// **为什么缓存要区分这三个**: 响应内容随它们变化 ——
/// - `DO=1` 会让上游附带 RRSIG（响应大很多，且含 DNSSEC 语义）；把 DO=0 的响应给
///   DO=1 的客户端 → 客户端认为"无签名"（降级/校验失败）。
/// - `CD=1` 表示客户端愿自行校验（上游可能返回**未验证**数据）：把这种结果给 CD=0 的
///   客户端就是绕过校验（安全风险）。
/// - `bufsize` 决定客户端能收多大的 UDP 响应；把 4096 字节的条目给一个只说 512 的客户端
///   （无 EDNS / 旧 resolver）会越过协议上限。
#[derive(Clone, Copy, PartialEq, Eq)]
struct EdnsInfo {
    do_bit: bool,
    cd_bit: bool,
    /// 客户端声明的 UDP payload 上限（无 OPT 时为 512）。
    max_udp: usize,
    /// 请求是否带 OPT。RFC 6891: 请求无 OPT 时响应不得带 OPT —— 带 OPT 的请求换来的响应
    /// 不能给无 OPT 的客户端, 即使双方上限都是 512。
    has_opt: bool,
    /// OPT 是否带选项 (DNS Cookie / ECS 等, RDLEN>0)。这些选项的回显是按客户端的 (client cookie、
    /// ECS 子网), 单飞把 leader 的响应交给别的客户端会让严格校验 cookie 的解析器丢包 —— 这类请求不合并。
    has_options: bool,
}

impl EdnsInfo {
    /// 缓存分档: 无 OPT → 3, 其余按 [`udp_bucket`]。
    fn bucket(&self) -> u8 {
        if self.has_opt {
            udp_bucket(self.max_udp)
        } else {
            3
        }
    }
}

/// 答案来自哪条解析路径。同一域名经国内 DNS 与经隧道解析的答案 (含负缓存 / 过期兜底) 不得互相命中。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ResolvePath {
    /// 本地 cn/direct 上游 (`direct_query(cn_dns)`)
    Cn,
    /// 经隧道的远端上游 (`dns_over_tunnel_ha`)
    Remote,
}

type CacheKey = (ResolvePath, String, u16, bool, bool, u8); // (解析路径, 小写域名, qtype, DO, CD, bucket)

/// 从附加段找 OPT(type=41)：`CLASS` = 客户端 UDP payload 大小，`TTL` 的 bit15 = DO。
/// 无 OPT / 畸形 → 退回 RFC 1035 语义 (`DO=false, max_udp=512`)。
/// 全程边界安全（任何截断都返回默认值，不 panic）。
fn edns_info(req: &[u8]) -> EdnsInfo {
    let cd_bit = req.get(3).is_some_and(|b| b & 0x10 != 0);
    parse_opt(req).unwrap_or(EdnsInfo { do_bit: false, cd_bit, max_udp: 512, has_opt: false, has_options: false })
}

fn parse_opt(req: &[u8]) -> Option<EdnsInfo> {
    let cd_bit = req.get(3).is_some_and(|b| b & 0x10 != 0);
    if req.len() < 12 {
        return None;
    }
    let (qd, an, ns, ar) = (
        u16::from_be_bytes([req[4], req[5]]) as usize,
        u16::from_be_bytes([req[6], req[7]]) as usize,
        u16::from_be_bytes([req[8], req[9]]) as usize,
        u16::from_be_bytes([req[10], req[11]]) as usize,
    );
    let mut pos = 12usize;
    // 跳过 question + answer + authority，落到 additional。
    for _ in 0..qd {
        pos = skip_name(req, pos)?.checked_add(4)?;
    }
    for _ in 0..(an + ns) {
        pos = skip_rr(req, pos)?;
    }
    for _ in 0..ar {
        let rrtype_at = skip_name(req, pos)?;
        let rrtype = u16::from_be_bytes([*req.get(rrtype_at)?, *req.get(rrtype_at + 1)?]);
        let class = u16::from_be_bytes([*req.get(rrtype_at + 2)?, *req.get(rrtype_at + 3)?]);
        let ttl = u32::from_be_bytes([
            *req.get(rrtype_at + 4)?,
            *req.get(rrtype_at + 5)?,
            *req.get(rrtype_at + 6)?,
            *req.get(rrtype_at + 7)?,
        ]);
        if rrtype == 41 {
            let max = (class as usize).clamp(512, DNS_UDP_BUF);
            let rdlen = u16::from_be_bytes([*req.get(rrtype_at + 8)?, *req.get(rrtype_at + 9)?]);
            return Some(EdnsInfo {
                do_bit: ttl & 0x8000 != 0,
                cd_bit,
                max_udp: max,
                has_opt: true,
                has_options: rdlen > 0,
            });
        }
        pos = skip_rr(req, pos)?;
    }
    None
}

fn skip_rr(data: &[u8], pos: usize) -> Option<usize> {
    let after_name = skip_name(data, pos)?;
    let rdlen_at = after_name.checked_add(8)?; // type2 + class2 + ttl4
    let rdlen = u16::from_be_bytes([*data.get(rdlen_at)?, *data.get(rdlen_at + 1)?]) as usize;
    rdlen_at.checked_add(2)?.checked_add(rdlen)
}

/// TTL-aware DNS 响应缓存。key=(小写域名, qtype), 只缓存有 answer 的正响应。
pub(crate) struct DnsCache {
    map: std::sync::Mutex<std::collections::HashMap<CacheKey, CacheEntry>>,
    max_entries: usize,
}

/// 存活 DNS 缓存注册表 (每个启用缓存的 DnsForwarder 一个), 供配置热重载时
/// 全量清空 (见 [`clear_all_dns_caches`])。Weak 引用: forwarder 被 drop 后条目
/// 自动失效, 下次 clear 时顺带清理。
static DNS_CACHE_REGISTRY: OnceLock<Arc<std::sync::Mutex<Vec<Weak<DnsCache>>>>> = OnceLock::new();

fn dns_cache_registry() -> Arc<std::sync::Mutex<Vec<Weak<DnsCache>>>> {
    DNS_CACHE_REGISTRY
        .get_or_init(|| Arc::new(std::sync::Mutex::new(Vec::new())))
        .clone()
}

/// 登记一个存活缓存 (DnsForwarder 构造时调用)。
fn register_dns_cache(cache: &Arc<DnsCache>) {
    dns_cache_registry()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(Arc::downgrade(cache));
}

/// 清空所有存活 DnsForwarder 的 DNS 缓存 (lib.rs 配置热重载 hook 调用):
/// 防止热重载后旧上游/旧规则组合的陈旧答案继续存活。
pub fn clear_all_dns_caches() {
    let reg = dns_cache_registry();
    let mut reg = reg.lock().unwrap_or_else(|e| e.into_inner());
    reg.retain(|w| w.upgrade().is_some());
    for w in reg.iter() {
        if let Some(c) = w.upgrade() {
            c.clear();
        }
    }
}

impl DnsCache {
    pub(crate) fn new(max_entries: usize) -> Self {
        Self {
            map: std::sync::Mutex::new(std::collections::HashMap::new()),
            max_entries: max_entries.max(1),
        }
    }

    /// 清空全部缓存条目 (配置热重载时调用, 防旧上游/规则的陈旧答案存活)。
    pub(crate) fn clear(&self) {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    /// 同 `get`, 另返回是否需要预刷新。
    ///
    /// 预刷新条件: 正条目, 原始 TTL ≥ 10s, 剩余时间 ≤ 原始 TTL 的 10%, 且 `prefetching == false`。
    /// 满足时置 `prefetching = true`。负条目不预刷新。
    fn get_with_prefetch(
        &self,
        path: ResolvePath,
        domain: &str,
        qtype: u16,
        query: &[u8],
    ) -> Option<(Vec<u8>, bool)> {
        let edns = edns_info(query);
        // 非 IN / 带 EDNS 选项 (Cookie/ECS 的回显按客户端) 的查询不读写缓存, 与单飞同规则。
        if get_qclass(query) != Some(1) || edns.has_options {
            return None;
        }
        let bucket = edns.bucket();
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let key = (path, domain.to_string(), qtype, edns.do_bit, edns.cd_bit, bucket);
        let e = m.get_mut(&key)?;
        let now = std::time::Instant::now();
        if e.expiry <= now {
            return None;
        }
        if e.response.len() > edns.max_udp {
            return None; // 超客户端上限: 不截断 (无 TCP 可退)，现查
        }
        let should_prefetch = if !e.negative
            && e.ttl >= Duration::from_secs(10)
            && !e.prefetching
        {
            let remaining = e.expiry.saturating_duration_since(now);
            if remaining <= e.ttl / 10 {
                e.prefetching = true;
                true
            } else {
                false
            }
        } else {
            false
        };
        Some((patch_for_query(e.response.clone(), query), should_prefetch))
    }

    /// 命中且未过期 → 返回按当前 query patch 好的响应 (tx_id + question 段, 兼容 0x20 大小写
    /// 随机 + id; 保留响应头/flags/答案不变)。
    ///
    /// key 含 `(DO, CD, bucket)`；另若条目超出**当前客户端**声明的 UDP 上限 → 视为 miss（让调用方
    /// 现查一次，拿适合该客户端大小的响应）。本服务只监听 UDP，所以不能靠置 `TC=1` 让客户端
    /// 改走 TCP（它会重试 UDP 仍失败）——宁可多一次上游查询。
    pub(crate) fn get(&self, path: ResolvePath, domain: &str, qtype: u16, query: &[u8]) -> Option<Vec<u8>> {
        let edns = edns_info(query);
        // 非 IN / 带 EDNS 选项 (Cookie/ECS 的回显按客户端) 的查询不读写缓存, 与单飞同规则。
        if get_qclass(query) != Some(1) || edns.has_options {
            return None;
        }
        let bucket = edns.bucket();
        let m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let key = (path, domain.to_string(), qtype, edns.do_bit, edns.cd_bit, bucket);
        let e = m.get(&key)?;
        if e.expiry <= std::time::Instant::now() {
            return None;
        }
        if e.response.len() > edns.max_udp {
            return None; // 超客户端上限: 不截断 (无 TCP 可退)，现查
        }
        Some(patch_for_query(e.response.clone(), query))
    }

    /// 过期兜底读取 (RFC 8767 serve-stale):
    /// 条目已过期但在 `STALE_WINDOW` 内 → 返回 (patch_for_query 后的响应, 最近 30s 内是否失败过)。
    /// 并将 answer 段 TTL 改为 `STALE_TTL`。
    /// 超出窗口的删除并返回 None。负缓存条目不参与 stale 兜底, 返回 None。
    fn get_stale_with_recheck(
        &self,
        path: ResolvePath,
        domain: &str,
        qtype: u16,
        query: &[u8],
    ) -> Option<(Vec<u8>, bool)> {
        let edns = edns_info(query);
        if get_qclass(query) != Some(1) || edns.has_options {
            return None;
        }
        let bucket = edns.bucket();
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let key = (path, domain.to_string(), qtype, edns.do_bit, edns.cd_bit, bucket);
        let e = m.get(&key)?;
        if e.negative {
            return None;
        }
        let now = std::time::Instant::now();
        if now < e.expiry {
            return None;
        }
        if now.saturating_duration_since(e.expiry) >= STALE_WINDOW {
            m.remove(&key);
            return None;
        }
        if e.response.len() > edns.max_udp {
            return None;
        }
        let failed_recently = e
            .failed_at
            .is_some_and(|t| now.saturating_duration_since(t) < FAILURE_RECHECK);
        let mut patched = patch_for_query(e.response.clone(), query);
        set_answer_ttls(&mut patched, STALE_TTL);
        Some((patched, failed_recently))
    }

    /// 过期兜底读取 (RFC 8767 serve-stale):
    /// 条目已过期但在 `STALE_WINDOW` 内 → 返回 patch_for_query 后的响应, 并将 answer 段 TTL 改为 `STALE_TTL`。
    /// 超出窗口的删除并返回 None。负缓存条目不参与 stale 兜底, 返回 None。
    fn get_stale(&self, path: ResolvePath, domain: &str, qtype: u16, query: &[u8]) -> Option<Vec<u8>> {
        self.get_stale_with_recheck(path, domain, qtype, query).map(|(resp, _)| resp)
    }

    /// 记录上游失败时间戳 (RFC 8767 failure recheck timer), 并在条目存在时复位 prefetching。
    fn mark_failed(&self, path: ResolvePath, domain: &str, qtype: u16, query: &[u8]) {
        let edns = edns_info(query);
        if get_qclass(query) != Some(1) || edns.has_options {
            return;
        }
        let bucket = edns.bucket();
        let key = (path, domain.to_string(), qtype, edns.do_bit, edns.cd_bit, bucket);
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = m.get_mut(&key) {
            entry.failed_at = Some(std::time::Instant::now());
            entry.prefetching = false;
        }
    }

    /// 复位预刷新标志 (例如后台刷新无论何种原因未插入新缓存时)。
    fn clear_prefetching(&self, path: ResolvePath, domain: &str, qtype: u16, query: &[u8]) {
        let edns = edns_info(query);
        if get_qclass(query) != Some(1) || edns.has_options {
            return;
        }
        let bucket = edns.bucket();
        let key = (path, domain.to_string(), qtype, edns.do_bit, edns.cd_bit, bucket);
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = m.get_mut(&key) {
            entry.prefetching = false;
        }
    }

    /// 存入响应缓存:
    /// - 正响应 (RCODE=0 且 ancount>0): TTL 为 answer 段最小 TTL clamp(1, 3600);
    /// - 负响应 (RFC 2308: RCODE=3 NXDOMAIN 或 RCODE=0 ancount=0 NODATA): 且 authority 段含 SOA 记录,
    ///   TTL 为 min(SOA RR TTL, SOA MINIMUM) clamp(1, 300);
    /// - 其它 RCODE (如 SERVFAIL) 或无 SOA 的负响应不缓存; TC=1 截断响应不缓存。
    pub(crate) fn put(&self, path: ResolvePath, domain: &str, qtype: u16, query: &[u8], response: &[u8]) {
        let edns = edns_info(query);
        if get_qclass(query) != Some(1) || edns.has_options {
            return;
        }
        if response.len() < 12 {
            return;
        }
        if response[2] & 0x02 != 0 {
            return;
        }
        let rcode = response[3] & 0x0F;
        let ancount = u16::from_be_bytes([response[6], response[7]]);
        let (ttl, negative) = if rcode == 0 && ancount > 0 {
            let t = match min_answer_ttl(response) {
                Some(t) => t.clamp(1, 3600),
                None => return,
            };
            (t, false)
        } else if rcode == 3 || (rcode == 0 && ancount == 0) {
            let t = match negative_ttl(response) {
                Some(t) => t,
                None => return,
            };
            (t, true)
        } else {
            return;
        };

        let bucket = edns.bucket();
        let key = (path, domain.to_string(), qtype, edns.do_bit, edns.cd_bit, bucket);
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= self.max_entries && !m.contains_key(&key) {
            let now = std::time::Instant::now();
            m.retain(|_, e| now.saturating_duration_since(e.expiry) < STALE_WINDOW);
            if m.len() >= self.max_entries {
                let victim = m
                    .iter()
                    .find(|(_, e)| e.expiry <= now)
                    .map(|(k, _)| k.clone())
                    .or_else(|| m.keys().next().cloned());
                if let Some(k) = victim {
                    m.remove(&k);
                }
            }
        }
        m.insert(
            key,
            CacheEntry {
                response: response.to_vec(),
                expiry: std::time::Instant::now() + Duration::from_secs(ttl as u64),
                ttl: Duration::from_secs(ttl as u64),
                negative,
                failed_at: None,
                prefetching: false,
            },
        );
    }
}

/// 响应是否**确实对应当前查询**: tx_id + QR + question 段(名/型/类)逐字节(ASCII 大小写无关)一致。
///
/// 只校验 tx_id 是 Kaminsky 式投毒的薄弱点 —— 16bit 猜中即可让攻击响应被接受, 并随后被
/// `DnsCache` 缓存一整个 TTL。每个查询虽用独立临时端口(源端口随机)提高了时序难度, 但
/// **question 比对是免费的**, 应当做。同时要求响应 QDCOUNT=1, 防止构造型响应。
///
/// 例外: RFC 1035 允许错误响应 (FORMERR/NOTIMP/REFUSED 等) 不回显 question —— QDCOUNT=0、
/// RCODE≠0 且无答案的响应按 tx_id + QR 接受并透传。它不含任何记录, `DnsCache::put` 也不会缓存它,
/// 投毒价值为零; 拒收它反而让客户端等满超时后拿到合成 NXDOMAIN (还会被负缓存)。
fn response_matches(req: &[u8], resp: &[u8]) -> bool {
    if req.len() < 12 || resp.len() < 12 {
        return false;
    }
    if resp[0] != req[0] || resp[1] != req[1] || (resp[2] & 0x80) == 0 {
        return false;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]);
    let an = u16::from_be_bytes([resp[6], resp[7]]);
    if qd == 0 && an == 0 && (resp[3] & 0x0F) != 0 {
        return true;
    }
    if qd != 1 {
        return false;
    }
    let q_end = question_end(req);
    // 0x20 大小写随机在服务端侧: 只有问句长度一致才能比 (同一域名必一致)。
    q_end > 12
        && resp.len() >= q_end
        && u16::from_be_bytes([resp[4], resp[5]]) == u16::from_be_bytes([req[4], req[5]])
        && req[12..q_end].eq_ignore_ascii_case(&resp[12..q_end])
}

/// 查询是否恰有一个完整合法的问题段 (P1-12 严格校验)。
///
/// - QR=1 / Opcode≠0: 响应或非标准查询不得进解析路径 (防响应重放注入)。
/// - QDCOUNT≠1: 见 [`question_end_strict`] (QDCOUNT=0 会让 extract_domain 读到报头字节,
///   make_fake_ip_response 生成自引用 0xC00C 环; QDCOUNT>1 会让缓存/单飞 key 与答案段错位)。
/// - 压缩指针/截断/缺根终结符/QTYPE+QCLASS 不完整: [`question_end_strict`] 拒。
fn is_wellformed_query(req: &[u8]) -> bool {
    if req.len() < 12 {
        return false;
    }
    if req[2] & 0x80 != 0 {
        return false; // QR=1: 这是响应, 不是查询
    }
    if req[2] & 0x78 != 0 {
        return false; // Opcode != 0: 只接受标准查询 (QUERY)
    }
    question_end_strict(req).is_some()
}

/// 跳过一个 DNS 域名 (处理压缩指针), 返回其后偏移。
fn skip_name(data: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *data.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2); // 压缩指针 (2B, name 到此为止)
        }
        if len & 0xC0 != 0 {
            return None; // 非法长度字节
        }
        pos += 1 + len as usize;
    }
}

/// 从响应 answer 段取最小 TTL (缓存过期用)。无 answer 返回 None (不缓存)。
fn min_answer_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < 12 {
        return None;
    }
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    if ancount == 0 {
        return None;
    }
    let mut pos = question_end(resp);
    let mut min: Option<u32> = None;
    for _ in 0..ancount {
        pos = skip_name(resp, pos)?;
        if pos + 10 > resp.len() {
            break;
        }
        let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        min = Some(min.map_or(ttl, |m| m.min(ttl)));
        pos += 10 + rdlen;
    }
    min
}

/// 把 answer 段所有 RR 的 TTL 改写为指定 `ttl` (过期兜底 serve-stale 用)。越界安全停止。
fn set_answer_ttls(resp: &mut [u8], ttl: u32) {
    if resp.len() < 12 {
        return;
    }
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    if ancount == 0 {
        return;
    }
    let mut pos = question_end(resp);
    let ttl_bytes = ttl.to_be_bytes();
    for _ in 0..ancount {
        let Some(after_name) = skip_name(resp, pos) else {
            return;
        };
        let Some(rdlen_at) = after_name.checked_add(8) else {
            return;
        };
        if rdlen_at + 2 > resp.len() {
            return;
        }
        resp[after_name + 4..after_name + 8].copy_from_slice(&ttl_bytes);
        let rdlen = u16::from_be_bytes([resp[rdlen_at], resp[rdlen_at + 1]]) as usize;
        let Some(next_pos) = (rdlen_at + 2).checked_add(rdlen) else {
            return;
        };
        if next_pos > resp.len() {
            return;
        }
        pos = next_pos;
    }
}

/// 从 authority 段取 SOA 记录的负缓存 TTL (RFC 2308)。
///
/// 跳过 question 与 answer 段, 遍历 authority 段 (nscount) 找 type 6 (SOA);
/// MINIMUM 是 rdata 的最后 4 字节 (rdata 内含两个可能压缩的域名, 用 rdata 结尾往前取 4 字节, 并校验 rdlen >= 22)。
/// TTL = min(SOA RR 的 TTL, SOA 的 MINIMUM 字段), 上限 300s, 下限 1s。
/// 越界、无 SOA、畸形一律返回 None。
fn negative_ttl(resp: &[u8]) -> Option<u32> {
    if resp.len() < 12 {
        return None;
    }
    let ancount = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let nscount = u16::from_be_bytes([resp[8], resp[9]]) as usize;
    if nscount == 0 {
        return None;
    }
    let mut pos = question_end(resp);
    if pos > resp.len() {
        return None;
    }
    for _ in 0..ancount {
        pos = skip_rr(resp, pos)?;
    }
    for _ in 0..nscount {
        let after_name = skip_name(resp, pos)?;
        let rdlen_at = after_name.checked_add(8)?;
        if rdlen_at + 2 > resp.len() {
            return None;
        }
        let rrtype = u16::from_be_bytes([resp[after_name], resp[after_name + 1]]);
        let ttl = u32::from_be_bytes([
            resp[after_name + 4],
            resp[after_name + 5],
            resp[after_name + 6],
            resp[after_name + 7],
        ]);
        let rdlen = u16::from_be_bytes([resp[rdlen_at], resp[rdlen_at + 1]]) as usize;
        let rdata_start = rdlen_at + 2;
        let rdata_end = rdata_start.checked_add(rdlen)?;
        if rdata_end > resp.len() {
            return None;
        }
        if rrtype == 6 {
            if rdlen < 22 {
                return None;
            }
            let minimum = u32::from_be_bytes([
                resp[rdata_end - 4],
                resp[rdata_end - 3],
                resp[rdata_end - 2],
                resp[rdata_end - 1],
            ]);
            return Some(ttl.min(minimum).clamp(1, 300));
        }
        pos = rdata_end;
    }
    None
}

/// DNS 规则层命中结果 (advanced_dns.rules 首匹配)。
enum DnsRuleHit {
    Reject,
    Host(Vec<std::net::IpAddr>),
    ResolveCn,
    ResolveRemote(Arc<WarmPool>),
    /// `server: remote` 但 default 出站解析出的叶子不是 Mirage 隧道 → fail-closed (P0-08):
    /// 调用方必须回 SERVFAIL, **绝不**静默降级 ResolveCn (明文 DNS 泄露)。
    RemoteUnavailable,
}

/// 编译 DNS 规则层命中 (有序首匹配)。`server: remote` 要求 default 出站是 Mirage 隧道:
/// 否则返 `RemoteUnavailable` 并 warn! (P0-08 fail-closed, 绝不静默降级 cn)。
fn dns_rule_hit(st: &crate::config_watcher::CoreState, domain: &str) -> Option<DnsRuleHit> {
    let adv = st.advanced_dns.as_ref()?;
    let r = adv.cached_dns_rules.iter().find(|r| r.matcher.matches(domain))?;
    use crate::config::{DnsRuleAction, DnsServer};
    Some(match r.action {
        DnsRuleAction::Reject => DnsRuleHit::Reject,
        DnsRuleAction::Host => DnsRuleHit::Host(r.host_ips.clone()),
        DnsRuleAction::Resolve => match r.server {
            DnsServer::Cn => DnsRuleHit::ResolveCn,
            // remote: 用 default 出站的 Mirage 池经隧道查; default 非 Mirage 则 fail-closed。
            DnsServer::Remote => {
                match st.outbounds.get(st.router.default_outbound()).map(|n| n.resolve_leaf_active()) {
                    Some(n) => match &*n {
                        OutboundNode::Mirage { pool, .. } => DnsRuleHit::ResolveRemote(pool.clone()),
                        other => {
                            warn!(
                                "[DNS] rule remote: default outbound `{}` 解析为非 Mirage 叶子 ({}), fail-closed SERVFAIL —— 绝不静默降级 CN DNS (P0-08)",
                                st.router.default_outbound(),
                                other.tag()
                            );
                            DnsRuleHit::RemoteUnavailable
                        }
                    },
                    None => {
                        warn!(
                            "[DNS] rule remote: default outbound `{}` 不存在, fail-closed SERVFAIL —— 绝不静默降级 CN DNS (P0-08)",
                            st.router.default_outbound()
                        );
                        DnsRuleHit::RemoteUnavailable
                    }
                }
            }
        },
    })
}

pub struct DnsForwarder {
    /// 监听 socket: 仅 `start` 路径 (专用 DNS 入站) 持有; `for_hijack` 路径复用透明代理
    /// 的收发, **不再绑占位 socket** (P1-12: 占位 bind 既无用途又浪费 fd/端口)。
    socket: Option<Arc<UdpSocket>>,
    state: Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>>,
    fake_ip_mapper: Option<Arc<crate::dns::fake_ip::FakeIpMapper>>,
    xdp_engine: Option<Arc<crate::ebpf::XdpEngine>>,
    cache: Option<Arc<DnsCache>>,
    /// 本 DNS 入站的 tag, 供路由的 `inbound` 条件用。
    ///
    /// ⚠️ 语义要看清: DNS 查询是从 **dns 入站**进来的, 所以这里带的是 dns 的 tag。
    /// 一条 `{"inbound": "tproxy", ...}` 的规则**不会**影响 DNS/fake-IP 决策 ——
    /// 那条查询并非来自 tproxy。这不是遗漏, 是"决策发生在另一个入站上"的固有结果。
    inbound_tag: Arc<str>,
}

/// 主共享 DNS 缓存 (单例): dns 入站 (`start`) 与 DNS 劫持 (`for_hijack`) 两个 forwarder
/// 共用同一实例 (P1-12) —— 否则同一域名在两条路径各解析/各缓存一份, 上游负载翻倍且
/// 两份缓存可能给出不一致答案。缓存未启用时返 None。
static MAIN_DNS_CACHE: OnceLock<Arc<DnsCache>> = OnceLock::new();

fn shared_dns_cache(state: &Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>>) -> Option<Arc<DnsCache>> {
    let st = state.load(); // 持 guard 到函数结束 (cfg 借自它)
    let cfg = st.advanced_dns.as_ref().and_then(|adv| adv.cache.as_ref())?;
    if !cfg.enabled {
        return None;
    }
    let cache = MAIN_DNS_CACHE.get_or_init(|| {
        let c = Arc::new(DnsCache::new(cfg.max_entries));
        register_dns_cache(&c);
        c
    });
    Some(cache.clone())
}

impl DnsForwarder {
    /// 构造一个**只处理查询、不 serve** 的实例, 供透明代理的 DNS 劫持复用。
    ///
    /// 与 `start` 的区别: 不绑监听 socket、不起收发 loop —— 劫持路径的收发由 transparent_udp
    /// 的透明 socket 负责, 这里只借 `process_query` 的 fake-IP 分配 + 上游解析能力。
    /// 共用同一个 `fake_ip_mapper`, 所以劫持路径分配的 fake-IP 与 dns 入站完全一致;
    /// 缓存也与 dns 入站共享同一主实例 (P1-12, 见 [`shared_dns_cache`])。
    pub async fn for_hijack(
        state: Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>>,
        fake_ip_mapper: Option<Arc<crate::dns::fake_ip::FakeIpMapper>>,
        xdp_engine: Option<Arc<crate::ebpf::XdpEngine>>,
    ) -> anyhow::Result<Arc<Self>> {
        // P1-12: 不再 bind 占位 socket (serve loop 仅由 `start` 启动, 本实例无 socket)。
        let cache = shared_dns_cache(&state);
        Ok(Arc::new(Self {
            socket: None,
            state,
            fake_ip_mapper,
            xdp_engine,
            cache,
            inbound_tag: crate::config::DNS_HIJACK_INBOUND_TAG.into(),
        }))
    }

    /// 处理一个 DNS 查询字节, 返回应答字节 (供 DNS 劫持路径调用)。None = 无法应答, 应放行。
    ///
    /// P1-12: 与 `run_loop` 共用全局并发闸门 [`DNS_INFLIGHT`] —— 劫持路径不再绕过闸门
    /// 无界并发向上游放大。满了丢弃 (客户端会重试)。
    pub async fn resolve_query(&self, req: &[u8]) -> Option<Vec<u8>> {
        let Ok(_permit) = DNS_INFLIGHT.try_acquire() else {
            return None;
        };
        self.process_query(req).await
    }

    /// 清空本 forwarder 的 DNS 缓存 (配置热重载路径直接调用; 全量清空所有存活
    /// forwarder 见 [`clear_all_dns_caches`])。
    pub fn clear_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }

    /// 返回 fakeip 应答 (auto_classify 判为海外时用): A → fake-IP, AAAA/HTTPS → 空答复。
    /// 未配 fakeip mapper 则退空答复 (auto_classify 无法代理, 但也不泄露真实 IP)。
    fn answer_fakeip(&self, req: &[u8], domain: &str, qtype: u16) -> Option<Vec<u8>> {
        if let Some(mapper) = &self.fake_ip_mapper {
            if qtype == 1 {
                let (fake_ip, evicted) = mapper.lookup_or_assign_with_eviction(domain);
                if fake_ip.is_unspecified() {
                    return make_servfail(req);
                }
                if let Some(engine) = &self.xdp_engine {
                    if let Some(old) = evicted {
                        let _ = engine.remove_dns_cache(&old);
                    }
                    let _ = engine.update_dns_cache(domain, fake_ip);
                }
                return make_fake_ip_response(req, fake_ip);
            }
            if qtype == 28 || qtype == 65 {
                return make_empty_response(req);
            }
        }
        make_empty_response(req).or_else(|| make_servfail(req))
    }

    /// fake-IP 合成 (Mirage 与 WG/SS 等代理隧道共用, P0-08): A → Fake-IP,
    /// AAAA/HTTPS(65) → NODATA 空答复; 其他 qtype 或未配 fake-ip → None (调用方自行处置:
    /// Mirage 继续隧道解析, 其他隧道 fail-closed SERVFAIL)。
    ///
    /// fake-IP 模式下非 A 记录无需真解析: 客户端用 A 的 fake-IP 连接、代理按域名建连。
    /// 尤其 type 65 (HTTPS RR) 现代浏览器对每个域名都发, 若逐个走隧道 DNS 会各消耗一条
    /// 预热隧道 → 开页面 20-30 域名瞬间打空 WarmPool。
    fn fake_ip_synthesis(&self, req: &[u8], domain: &str, qtype: u16) -> Option<Vec<u8>> {
        let mapper = self.fake_ip_mapper.as_ref()?;
        if qtype == 1 { // A
            let (fake_ip, evicted) = mapper.lookup_or_assign_with_eviction(domain);
            if fake_ip.is_unspecified() {
                return make_servfail(req);
            }
            debug!("[DNS] proxy   [{}] -> fake-IP {} (A)", domain, fake_ip);
            if let Some(engine) = &self.xdp_engine {
                if let Some(old) = evicted {
                    let _ = engine.remove_dns_cache(&old);
                }
                let _ = engine.update_dns_cache(domain, fake_ip);
            }
            return make_fake_ip_response(req, fake_ip);
        }
        if qtype == 28 || qtype == 65 { // AAAA / HTTPS(SVCB, type 65)
            debug!("[DNS] proxy   [{}] -> qtype {} empty response (fake-IP skips tunnel)", domain, qtype);
            return make_empty_response(req);
        }
        None
    }

    /// 上游失败时用过期缓存兜底 (RFC 8767 serve-stale):
    /// 失败定义: resp 为 None 或 RCODE == 2 (SERVFAIL)。
    /// 失败时若 cache 中存在 STALE_WINDOW 内的过期正条目, 则改写 TTL=30 返回; 否则返回原 resp。
    /// cache 未开启时直接返回原 resp。
    fn stale_fallback(
        &self,
        path: ResolvePath,
        domain: &str,
        qtype: u16,
        req: &[u8],
        resp: Option<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        let is_failure = match &resp {
            None => true,
            Some(r) => r.len() < 12 || (r[3] & 0x0F) == 2,
        };
        if !is_failure {
            return resp;
        }
        if let Some(cache) = &self.cache {
            if let Some(stale) = cache.get_stale(path, domain, qtype, req) {
                debug!("[DNS] stale   [{}] -> serve-stale fallback (qtype {})", domain, qtype);
                return Some(stale);
            }
        }
        resp
    }

    /// 统一的缓存与上游解析入口:
    /// 1. 缓存命中:
    ///    - 若条目临期 (正条目, 原始 TTL ≥ 10s 且剩余时间 ≤ 10%), 后台异步触发预刷新 (`tokio::spawn(make_fut())`),
    ///      刷新成功写入缓存并复位 prefetching, 失败复位 prefetching 并记录失败记忆 (`mark_failed`);
    ///    - 立即向客户端返回命中答案。
    /// 2. 缓存未命中:
    ///    - 若存在 1 小时内的可用过期答案且在 30s 内曾发生上游失败 (`FAILURE_RECHECK = 30s`):
    ///      立即返回过期旧答案, 不向不可用上游发请求, 不 spawn 任务 (RFC 8767 failure recheck timer);
    ///    - 若存在 1 小时内可用过期答案但未处于失败记忆窗口:
    ///      通过 `tokio::spawn` 启动后台任务查询上游并等待最长 `STALE_ANSWER_DELAY` (1.8s), 超时先行返回旧答案;
    ///    - 若无可用过期答案: 同步 await 查询上游并写缓存, 失败回退 `stale_fallback`。
    /// 3. 上游失败 (None 或 SERVFAIL) 时统一调用 `cache.mark_failed`。
    /// 4. 缓存未开启时行为完全不变 (直接 await `make_fut()`)。
    async fn resolve_cached<M, F>(
        &self,
        path: ResolvePath,
        dk: &str,
        qtype: u16,
        req: &[u8],
        make_fut: M,
    ) -> Option<Vec<u8>>
    where
        M: FnOnce() -> F,
        F: std::future::Future<Output = Option<Vec<u8>>> + Send + 'static,
    {
        let Some(cache) = self.cache.as_ref().cloned() else {
            return make_fut().await;
        };

        if let Some((hit, should_prefetch)) = cache.get_with_prefetch(path, dk, qtype, req) {
            debug!("[DNS] cache hit [{}] ({:?}, qtype {})", dk, path, qtype);
            if should_prefetch {
                debug!("[DNS] prefetch  [{}] -> prefetch near expiry (qtype {})", dk, qtype);
                let cache = cache.clone();
                let dk_string = dk.to_string();
                let req_vec = req.to_vec();
                let fut = make_fut();
                tokio::spawn(async move {
                    let resp = fut.await;
                    let is_failure = match &resp {
                        None => true,
                        Some(r) => r.len() < 12 || (r[3] & 0x0F) == 2,
                    };
                    if is_failure {
                        cache.mark_failed(path, &dk_string, qtype, &req_vec);
                    } else if let Some(r) = &resp {
                        cache.put(path, &dk_string, qtype, &req_vec, r);
                        cache.clear_prefetching(path, &dk_string, qtype, &req_vec);
                    } else {
                        cache.clear_prefetching(path, &dk_string, qtype, &req_vec);
                    }
                });
            }
            return Some(hit);
        }

        let stale = cache.get_stale_with_recheck(path, dk, qtype, req);
        let Some((stale_resp, failed_recently)) = stale else {
            let fut = make_fut();
            let resp = fut.await;
            let is_failure = match &resp {
                None => true,
                Some(r) => r.len() < 12 || (r[3] & 0x0F) == 2,
            };
            if is_failure {
                cache.mark_failed(path, dk, qtype, req);
            } else if let Some(r) = &resp {
                cache.put(path, dk, qtype, req, r);
            }
            return self.stale_fallback(path, dk, qtype, req, resp);
        };

        if failed_recently {
            debug!("[DNS] stale-recheck [{}] -> failed in last 30s, returning stale answer directly (qtype {})", dk, qtype);
            return Some(stale_resp);
        }

        let dk_string = dk.to_string();
        let req_vec = req.to_vec();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let fut = make_fut();

        tokio::spawn(async move {
            let resp = fut.await;
            let is_failure = match &resp {
                None => true,
                Some(r) => r.len() < 12 || (r[3] & 0x0F) == 2,
            };
            if is_failure {
                cache.mark_failed(path, &dk_string, qtype, &req_vec);
            } else if let Some(r) = &resp {
                cache.put(path, &dk_string, qtype, &req_vec, r);
            }
            let _ = tx.send(resp);
        });

        match tokio::time::timeout(STALE_ANSWER_DELAY, rx).await {
            Ok(Ok(resp)) => self.stale_fallback(path, dk, qtype, req, resp),
            Ok(Err(_)) | Err(_) => {
                debug!("[DNS] stale-early [{}] -> timeout early return stale answer (qtype {})", dk, qtype);
                Some(stale_resp)
            }
        }
    }

    /// 本地 cn/direct resolver 真实解析: 不给 fake-IP → 客户端拿真实 IP。尊重 IP 策略硬抑制 + DNS 缓存。
    /// fakeip.exclude 与 rules 的 `resolve: cn` 共用。
    async fn resolve_cn(
        &self,
        req: &[u8],
        domain: &str,
        qtype: u16,
        ip_strategy: crate::config::IpStrategy,
        cn_dns: &[(SocketAddr, crate::config::DnsProtocol)],
    ) -> Option<Vec<u8>> {
        if ip_strategy_suppresses(ip_strategy, qtype, false, false) {
            return make_empty_response(req).or_else(|| make_servfail(req));
        }
        let dk = domain.to_lowercase();
        let req_vec = req.to_vec();
        let cn_dns_vec = cn_dns.to_vec();
        let resp = self
            .resolve_cached(
                ResolvePath::Cn,
                &dk,
                qtype,
                req,
                move || async move { direct_query(&req_vec, &cn_dns_vec).await },
            )
            .await;
        // 上游失败 → SERVFAIL (非 NXDOMAIN: "解析不了" ≠ "域名不存在", 后者会被负缓存)。
        resp.or_else(|| make_servfail(req))
    }

    /// 后台 (非阻塞) 交叉校验: 经隧道可信解析 `query` 的域名; 若首个 A 判为**海外** (即国内那次
    /// 判 CN 是污染) → `mark_foreign`, 下次该域名走 fakeip。leaf 非 Mirage / 隧道失败 → 静默不动。
    fn spawn_cn_verify(
        leaf: Arc<crate::proxy::outbound::OutboundNode>,
        ac: Arc<AutoClassify>,
        domain: String,
        query: Vec<u8>,
        host: String,
        port: u16,
    ) {
        tokio::spawn(async move {
            if let crate::proxy::outbound::OutboundNode::Mirage { pool, .. } = &*leaf {
                if let Some(resp) = Self::dns_over_tunnel(&query, pool, &host, port).await {
                    if let Some(ip) = first_a_record(&resp) {
                        if !ac.is_cn(ip.into()) {
                            debug!("[DNS] auto-verify [{}] domestic classified as CN but trusted foreign {} -> suspected pollution, marked foreign", domain, ip);
                            ac.mark_foreign(&domain);
                        }
                    }
                }
            }
        });
    }

    pub async fn start(
        inbound_tag: Arc<str>,
        listen_addr: SocketAddr,
        state: Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>>,
        fake_ip_mapper: Option<Arc<crate::dns::fake_ip::FakeIpMapper>>,
        xdp_engine: Option<Arc<crate::ebpf::XdpEngine>>,
    ) -> anyhow::Result<Arc<Self>> {
        let socket = Arc::new(UdpSocket::bind(listen_addr).await?);

        // 接上 advanced_dns.cache (enabled + max_entries)。与 DNS 劫持 forwarder
        // (`for_hijack`) 共享同一主缓存实例 (P1-12, 见 [`shared_dns_cache`])。
        let cache = shared_dns_cache(&state);

        info!(
            "DNS Forwarder listening on {} (dynamic upstream, fake-ip: {}, cache: {})",
            listen_addr,
            fake_ip_mapper.is_some(),
            if cache.is_some() { "on" } else { "off" }
        );

        let forwarder = Arc::new(Self {
            socket: Some(socket),
            state,
            fake_ip_mapper,
            xdp_engine,
            cache,
            inbound_tag,
        });

        // Start worker task
        let f = forwarder.clone();
        tokio::spawn(async move {
            f.run_loop().await;
        });

        Ok(forwarder)
    }

    async fn run_loop(self: Arc<Self>) {
        // serve loop 仅由 `start` 启动 (已绑监听 socket); `for_hijack` 实例无 socket (P1-12)。
        let Some(socket) = self.socket.clone() else {
            return;
        };
        // per-IP 并发上限 (与全局 DNS_INFLIGHT 并存, P1-12): 防单一来源用海量并发查询
        // 占满全部全局名额。计数语义复用在入连接限流器 (v4-mapped 归一 + /64 分组)。
        let ip_limiter = crate::InboundConnLimiter::with_limits(DNS_MAX_CONCURRENT, DNS_MAX_PER_IP);
        let mut buf = vec![0u8; DNS_UDP_BUF];
        loop {
            match socket.recv_from(&mut buf).await {
                Ok((size, addr)) => {
                    // 并发封顶: 满了丢本查询 (客户端会重试), 防无界 spawn + 上游放大。
                    let Ok(permit) = DNS_INFLIGHT.try_acquire() else { continue };
                    // per-IP 封顶: 同一来源并发查询过多时丢弃 (客户端会重试)。
                    let Some(ip_guard) = ip_limiter.try_acquire(addr.ip()) else {
                        continue;
                    };
                    let req = buf[..size].to_vec();
                    let f = self.clone();
                    let sock = socket.clone();
                    tokio::spawn(async move {
                        let _permit = permit; // 持到查询结束再释放名额
                        let _ip_guard = ip_guard; // per-IP 名额持到查询结束
                        if let Some(resp) = f.process_query(&req).await {
                            if let Err(e) = sock.send_to(&resp, addr).await {
                                warn_sampled(&DNS_REPLY_FAIL, |n| {
                                    format!(
                                        "DNS 回包失败 {addr}: {e} (累计 {n}) —— 客户端会重试; 持续出现请查回程路由/防火墙"
                                    )
                                });
                            }
                        }
                    });
                }
                Err(e) => {
                    error!("DNS server recv error: {}", e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    async fn process_query(&self, req: &[u8]) -> Option<Vec<u8>> {
        if !is_wellformed_query(req) {
            return None;
        }
        let domain = extract_domain(req)?;
        let qtype = get_qtype(req).unwrap_or(0);
        let _req_port = 53; // DNS
        let st = self.state.load();
        // IP 版本策略 (Copy, 在 drop(st) 前取出供后续 direct 分支用)。缺省 Dual。
        let ip_strategy = st.advanced_dns.as_ref().map(|a| a.ip_strategy).unwrap_or_default();

        // 静态解析优先 (最高优先级): 命中即直接回 A/AAAA, 绕过 fake-IP / 路由 / 上游 ——
        // 该域名完全由本地接管。最长键优先 (cached_static 已按域名长度降序)。命中但查询
        // 类型无对应 IP 家族 (如只配 v4 却查 AAAA) → NODATA 空答复: 该域名既然被静态接管,
        // 就**不**放行到上游, 否则会拿到真实 AAAA 泄漏。非 A/AAAA 查询同理回 NODATA。
        if let Some(adv) = &st.advanced_dns {
            if !adv.cached_static.is_empty() {
                let dq = domain.to_lowercase();
                if let Some((key, ips)) = adv.cached_static.iter().find(|(k, _)| static_domain_matches(&dq, k)) {
                    debug!("[DNS] static  [{}] -> matched `{}` {:?} (qtype {}, strategy {:?})", domain, key, ips, qtype, ip_strategy);
                    return static_answer(req, qtype, ips, ip_strategy);
                }
            }
        }
        // 用户配了 cn/direct resolver 就用其全部 (尊重配置, 不掺公共 DNS 免污染内网视图);
        // 没配则默认双公共 DNS 兜底 (114 电信/联通 + 223 阿里)。
        let mut cn_dns: Vec<(SocketAddr, crate::config::DnsProtocol)> = Vec::new();
        let mut remote_dns_host = "8.8.8.8".to_string();
        let mut remote_dns_port = 53;

        if let Some(adv) = &st.advanced_dns {
            if !adv.cached_cn_dns.is_empty() { cn_dns = adv.cached_cn_dns.clone(); }
            if let Some(cached) = &adv.cached_remote_host { remote_dns_host = cached.clone(); }
            if let Some(cached) = &adv.cached_remote_port { remote_dns_port = *cached; }
        }
        if cn_dns.is_empty() {
            use crate::config::DnsProtocol::Udp;
            cn_dns = vec![
                ("114.114.114.114:53".parse().unwrap(), Udp),
                ("223.5.5.5:53".parse().unwrap(), Udp),
            ];
        }

        // DNS 规则层 (advanced_dns.rules, 有序首匹配, 与 fake-ip 无关): 选路 (cn/remote) / host / reject。
        // 在 static_hosts 之后、fakeip.exclude/routing 之前。命中即返回, 不落入路由。
        let rule_hit = dns_rule_hit(&st, &domain);
        // remote 多 server (failover) 列表 —— drop(st) 前取出。
        let remote_servers = st.advanced_dns.as_ref().map(|a| a.cached_remote_servers.clone()).unwrap_or_default();
        if let Some(hit) = rule_hit {
            drop(st); // 已取出所需 (clone), 释放 guard 再 await
            match hit {
                DnsRuleHit::Reject => {
                    debug!("[DNS] rule    [{}] -> reject (NODATA)", domain);
                    return make_empty_response(req).or_else(|| make_servfail(req));
                }
                DnsRuleHit::Host(ips) => {
                    debug!("[DNS] rule    [{}] -> host {:?}", domain, ips);
                    return static_answer(req, qtype, &ips, ip_strategy).or_else(|| make_servfail(req));
                }
                DnsRuleHit::ResolveCn => {
                    debug!("[DNS] rule    [{}] -> resolve cn via {:?}", domain, cn_dns);
                    return self.resolve_cn(req, &domain, qtype, ip_strategy, &cn_dns).await;
                }
                DnsRuleHit::ResolveRemote(pool) => {
                    // P0-08: 显式 `server: remote` 规则**不受** cn_learned 降级影响, 解析结果
                    // 也**不**回填 cn_learned —— 显式规则优先于自动学习。上游失败 → SERVFAIL。
                    let dk = domain.to_lowercase();
                    debug!("[DNS] rule    [{}] -> resolve remote (tunnel failover, {} upstreams)", domain, remote_servers.len().max(1));
                    let req_vec = req.to_vec();
                    let pool = pool.clone();
                    let remote_servers = remote_servers.clone();
                    let remote_dns_host = remote_dns_host.clone();
                    let resp = self
                        .resolve_cached(
                            ResolvePath::Remote,
                            &dk,
                            qtype,
                            req,
                            move || async move {
                                Self::dns_over_tunnel_ha(&req_vec, &pool, &remote_servers, &remote_dns_host, remote_dns_port).await
                            },
                        )
                        .await;
                    return resp.or_else(|| make_servfail(req));
                }
                DnsRuleHit::RemoteUnavailable => {
                    // warn! 已在 dns_rule_hit 记录: fail-closed, 绝不静默降级 cn (明文泄露)。
                    return make_servfail(req);
                }
            }
        }

        // fake-ip 排除名单 (config `fakeip.exclude`): 命中即真实解析 (等价一条 resolve:cn 规则, 保留兼容)。
        // 覆盖所有会给 fake-IP 的分支 (Mirage/auto_classify), 在路由前统一拦。
        if self.fake_ip_mapper.as_ref().is_some_and(|m| m.is_excluded(&domain)) {
            debug!("[DNS] fakeip-excl [{}] -> real resolve (excluded list)", domain);
            return self.resolve_cn(req, &domain, qtype, ip_strategy, &cn_dns).await;
        }

        let routing_req = RoutingRequest {
            domain: Some(&domain),
            ip: None,
            port: remote_dns_port,
            protocol: "udp",
            // 故意 None: 按**源设备/网段分流 DNS 查询** (每主机 DNS 策略) 尚未实现, 非疏漏。
            // 要做时把 run_loop `recv_from` 拿到的 `from` 一路传进 process_query 填这里即可
            // (成本极低)。填了会让 source_ip_cidr 规则开始作用于 DNS 解析路由 —— 属行为新增,
            // 需明确是想要的产品行为再开。见 [[source-ip-routing]]。
            source_ip: None,
            source_mac: None,
            inbound: Some(&self.inbound_tag),
            process_name: None, // DNS 查询: 无本机进程名维度
            user: None,
        };

        let matched = st.router.route_matched(&routing_req);

        // 未命中任何显式规则 + auto_classify 开 → 按解析 IP 归属自适应分类 (见 AutoClassify)。
        if matched.is_none() {
            if let Some(ac) = st.auto_classify.clone() {
                // 后台交叉校验 (verify_async) 需一条隧道: 抓 default 出站解析出的叶子 (drop(st) 前)。
                let verify_leaf = if ac.verify_async {
                    st.outbounds.get(st.router.default_outbound()).map(|n| n.resolve_leaf_active())
                } else {
                    None
                };
                drop(st);
                let dk = domain.to_lowercase();
                let known_foreign = ac.is_foreign_cached(&dk);
                if !known_foreign && qtype == 1 {
                    // A 查询: 国内解析探首个 A 归属 (先查 DNS cache 省一次上游)
                    if let Some(cache) = &self.cache {
                        if let Some(hit) = cache.get(ResolvePath::Cn, &dk, qtype, req) {
                            debug!("[DNS] auto    [{}] -> cache hit", domain);
                            return Some(hit);
                        }
                    }
                    let probe = direct_query(req, &cn_dns).await;
                    match probe.as_deref().and_then(first_a_record) {
                        Some(ip) if ac.is_cn(ip.into()) => {
                            debug!("[DNS] auto    [{}] -> first A {} is CN -> direct return", domain, ip);
                            if let (Some(cache), Some(r)) = (&self.cache, &probe) {
                                cache.put(ResolvePath::Cn, &dk, qtype, req, r);
                            }
                            // 非阻塞交叉校验: 国内判 CN, 后台经隧道可信解析确认; 可信判海外 → 疑污染,
                            // 标记海外供**下次** (本次已返回, 不受保护 —— 非阻塞的固有取舍)。
                            // 仅 DNS cache 开时才校验: cache 开则同域名每 TTL 只探测一次 (spawn 天然
                            // 有界); cache 关会每次查询都重探测, 再逐次 spawn 隧道会刷爆 WarmPool。
                            if let (Some(leaf), true) = (verify_leaf, self.cache.is_some()) {
                                Self::spawn_cn_verify(
                                    leaf, ac.clone(), dk.clone(), req.to_vec(),
                                    remote_dns_host.clone(), remote_dns_port,
                                    );
                            }
                            return probe;
                        }
                        Some(ip) => {
                            debug!("[DNS] auto    [{}] -> first A {} is foreign -> learned mark + fakeip", domain, ip);
                            ac.mark_foreign(&dk);
                            return self.answer_fakeip(req, &domain, qtype);
                        }
                        None => {
                            debug!("[DNS] auto    [{}] -> no A/resolve failed -> domestic fallback", domain);
                            if let (Some(cache), Some(r)) = (&self.cache, &probe) {
                                cache.put(ResolvePath::Cn, &dk, qtype, req, r);
                            }
                            let probe = self.stale_fallback(ResolvePath::Cn, &dk, qtype, req, probe);
                            return probe.or_else(|| make_servfail(req));
                        }
                    }
                }
                // 已学习海外 (任意 qtype) → fakeip
                if known_foreign {
                    return self.answer_fakeip(req, &domain, qtype);
                }
                // 未分类的非 A 查询: 还没探测。AAAA/HTTPS 回空答复逼客户端用 A (与 fakeip v4-only 一致);
                // 其它类型 (MX/TXT…) 走国内解析兜底。
                if qtype == 28 || qtype == 65 {
                    return make_empty_response(req);
                }
                return direct_query(req, &cn_dns).await.or_else(|| make_servfail(req));
            }
        }

        // 命中规则用其出站; 未命中且 auto_classify 关 → 回落 default_outbound (原行为)。
        let action = matched.unwrap_or_else(|| st.router.default_outbound().to_string());
        let node = st.outbounds.get(action.as_str()).map(|n| n.resolve_leaf_active());
        drop(st);

        if let Some(n) = node {
            match &*n {
                OutboundNode::Block { .. } => {
                    debug!("[DNS] block   [{}] -> NXDOMAIN", domain);
                    Some(make_nxdomain(req))
                }
                OutboundNode::Direct { .. } => {
                    // IP 策略 (direct 只做硬抑制: prefer 无法探测另一族, 降为 Dual)。
                    // has_v4/has_v6 传 false → ip_strategy_suppresses 里 prefer 分支恒不抑制。
                    if ip_strategy_suppresses(ip_strategy, qtype, false, false) {
                        debug!("[DNS] direct  [{}] -> qtype {} suppressed by IP strategy {:?} (NODATA)", domain, qtype, ip_strategy);
                        return make_empty_response(req).or_else(|| make_servfail(req));
                    }
                    let dk = domain.to_lowercase();
                    debug!("[DNS] direct  [{}] -> real resolve via {:?}", domain, cn_dns);
                    let req_vec = req.to_vec();
                    let cn_dns = cn_dns.clone();
                    self.resolve_cached(
                        ResolvePath::Cn,
                        &dk,
                        qtype,
                        req,
                        move || async move { direct_query(&req_vec, &cn_dns).await },
                    )
                    .await
                }
                OutboundNode::Mirage { pool, .. } => {
                    // fake-IP 模式: A → Fake-IP, AAAA/HTTPS → NODATA (无需真解析, 见
                    // [`fake_ip_synthesis`]); 其余 qtype 或没配 fake-IP → 继续走隧道-DNS。
                    if let Some(resp) = self.fake_ip_synthesis(req, &domain, qtype) {
                        return Some(resp);
                    }
                    // 隧道-DNS 是最贵的路径 (每查耗一条 WarmPool 隧道), 缓存收益最大。
                    let dk = domain.to_lowercase();
                    debug!("[DNS] proxy   [{}] -> tunnel query (failover {} upstreams) via {}", domain, remote_servers.len().max(1), n.tag());
                    let req_vec = req.to_vec();
                    let pool = pool.clone();
                    let remote_servers = remote_servers.clone();
                    let remote_dns_host = remote_dns_host.clone();
                    let resp = self
                        .resolve_cached(
                            ResolvePath::Remote,
                            &dk,
                            qtype,
                            req,
                            move || async move {
                                Self::dns_over_tunnel_ha(&req_vec, &pool, &remote_servers, &remote_dns_host, remote_dns_port).await
                            },
                        )
                        .await;
                    resp.or_else(|| make_servfail(req))
                }
                other => {
                    // 死掉的出站组必须直接 fail-closed 回 SERVFAIL, 不得发 Fake-IP
                    if other.is_group() {
                        debug!("[DNS] outbound group `{}` has no available member (all dead), returning SERVFAIL", other.tag());
                        return make_servfail(req);
                    }
                    // P0-08: Wireguard/Shadowsocks 等非 Mirage 隧道没有隧道-DNS 能力:
                    // fake-ip 开启时与 Mirage 同样合成答复 (A → Fake-IP, AAAA/HTTPS → NODATA);
                    // 否则 fail-closed 回 SERVFAIL。
                    if let Some(resp) = self.fake_ip_synthesis(req, &domain, qtype) {
                        return Some(resp);
                    }
                    make_servfail(req)
                }
            }
        } else {
            make_servfail(req)
        }
    }

    /// 经隧道向服务端上游 DNS 发一次查询取应答 (不依赖 self, 供 auto_classify 后台校验复用)。
    /// 多 remote 上游**故障转移**隧道-DNS: 按序试每个, 首个成功即返 (非并发 race —— 隧道路径
    /// racing 每个各耗一条 WarmPool 隧道, 太贵)。servers 空则退回单个 fallback host/port。
    async fn dns_over_tunnel_ha(
        req: &[u8],
        pool: &WarmPool,
        servers: &[(String, u16)],
        fb_host: &str,
        fb_port: u16,
    ) -> Option<Vec<u8>> {
        if servers.is_empty() {
            return Self::dns_over_tunnel(req, pool, fb_host, fb_port).await;
        }
        for (h, p) in servers {
            if let Some(r) = Self::dns_over_tunnel(req, pool, h, *p).await {
                return Some(r);
            }
        }
        None
    }

    /// 隧道查询入口（带单飞）。隧道查询比直连贵得多 —— 每次 miss 会从 `WarmPool` 取一条隧道，
    /// 同名并发 miss 不合并就是成倍的隧道消耗。key 额外带隧道目标（不同目标答案可能不同）。
    pub(crate) async fn dns_over_tunnel(
        req: &[u8],
        pool: &WarmPool,
        remote_host: &str,
        remote_port: u16,
    ) -> Option<Vec<u8>> {
        let Some((domain, qtype, do_bit, cd_bit, size)) = singleflight_key(req) else {
            return Self::dns_over_tunnel_once(req, pool, remote_host, remote_port).await;
        };
        let key = format!("{domain}|{qtype}|{}|{}|{size}|{remote_host}|{remote_port}|{:p}", do_bit as u8, cd_bit as u8, pool);
        let resp = singleflight(&INFLIGHT_TUNNEL, key, || {
            Self::dns_over_tunnel_once(req, pool, remote_host, remote_port)
        })
        .await;
        resp.map(|r| patch_for_query(r, req))
    }

    async fn dns_over_tunnel_once(req: &[u8], pool: &WarmPool, remote_host: &str, remote_port: u16) -> Option<Vec<u8>> {
        #[cfg(feature = "quic")]
        if pool.is_quic() {
            // P1-12: IPv6 字面量加方括号 (join_host_port); target/query 长度超 u16::MAX
            // 会在 `as u16` 处静默截断 → 拒绝。
            let target = crate::net_util::join_host_port(remote_host, remote_port);
            if target.len() > u16::MAX as usize || req.len() > u16::MAX as usize {
                tracing::debug!("DNS over QUIC tunnel: target/query too long for u16 length prefix");
                return None;
            }
            let mut stream = match pool.open_quic_lean(&target).await {
                Ok(s) => s,
                Err(e) => {
                    tracing::debug!("DNS over QUIC tunnel open failed for {}: {}", target, e);
                    return None;
                }
            };
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut query = Vec::with_capacity(2 + req.len());
            query.extend_from_slice(&(req.len() as u16).to_be_bytes());
            query.extend_from_slice(req);
            if let Err(e) = stream.write_all(&query).await {
                tracing::debug!("DNS over QUIC tunnel write failed for {}: {}", target, e);
                return None;
            }

            let deadline = std::time::Instant::now() + DNS_TUNNEL_REASSEMBLE_TIMEOUT;
            let mut acc = Vec::new();
            let mut buf = [0u8; 4096];
            let mut frames = 0u32;
            let dns_len = loop {
                let remaining = deadline.saturating_duration_since(std::time::Instant::now());
                if remaining.is_zero() {
                    tracing::debug!("DNS over QUIC tunnel timeout for {}", target);
                    return None;
                }
                let chunk = match timeout(remaining.min(TCP_TIMEOUT), stream.read(&mut buf)).await {
                    Ok(Ok(n)) if n > 0 => &buf[..n],
                    _ => {
                        tracing::debug!("DNS over QUIC tunnel read failed or EOF for {}", target);
                        return None;
                    }
                };
                frames += 1;
                if frames > 64 {
                    tracing::debug!("DNS over QUIC tunnel exceeded frame limit for {}", target);
                    return None;
                }
                acc.extend_from_slice(chunk);
                match reassemble_tcp_dns(&acc) {
                    Reassembled::Done(len) => break len,
                    Reassembled::Malformed => {
                        tracing::debug!("DNS over QUIC tunnel malformed response for {}", target);
                        return None;
                    }
                    Reassembled::Need => {}
                }
            };

            let mut resp_buf = acc[2..2 + dns_len].to_vec();

            // P0-08: 必须先过 response_matches (tx_id + 问题段一致) 再返回/入缓存 ——
            // 旧行为无条件用请求 tx_id 覆写 resp_buf[0..2], 等于伪造接受任何隧道对端响应
            // (缓存投毒面)。校验通过后再覆写 tx_id (此时应为 no-op, 仅防御)。
            if resp_buf.len() < 12 || !response_matches(req, &resp_buf) {
                tracing::debug!("DNS over QUIC tunnel: response failed validation (tx_id/question mismatch) for {}, dropped", target);
                return None;
            }

            // Override tx_id just in case
            if req.len() >= 2 {
                resp_buf[0] = req[0];
                resp_buf[1] = req[1];
            }

            return Some(resp_buf);
        }

        let mut tunnel = match pool.get().await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("DNS over tunnel: pool unavailable for {}:{} ({}). Query will fail.", remote_host, remote_port, e);
                return None;
            }
        };

        // u16 长度守卫 (对齐 outbound.rs): target (含 IPv6 方括号) 或 query 长度超 u16::MAX
        // 会静默截断长度字段。DNS 上游主机名/查询远短于此, 实际不可达, 仅防配置怪值。
        // P1-12: target 统一经 join_host_port 拼接 (IPv6 加方括号)。
        let mut payload = match tunnel_target_header(remote_host, remote_port) {
            Some(p) => p,
            None => {
                tracing::debug!("DNS over tunnel: target for {remote_host}:{remote_port} too long for u16 length prefix");
                return None;
            }
        };
        if req.len() > u16::MAX as usize {
            tracing::debug!("DNS over tunnel: query ({} bytes) too long for u16 length prefix", req.len());
            return None;
        }
        payload.extend_from_slice(&(req.len() as u16).to_be_bytes());
        payload.extend_from_slice(req);

        tunnel.writer.send_data(&payload).await.ok()?;

        // TCP-DNS 响应 = [2B len][报文体]。服务端逐 read 逐帧转发, 上游可能把长度前缀与体分成
        // 两个 TCP 段 → 客户端收到两条加密帧。必须循环 recv_data 重组到 2+len 字节, 别只读一帧:
        // 只读一帧时首帧可能仅含 2B 前缀 → resp[2..] 空 → 空响应; 大响应 (DNSSEC/EDNS) 跨帧同理。
        let deadline = std::time::Instant::now() + DNS_TUNNEL_REASSEMBLE_TIMEOUT;
        let mut acc = Vec::new();
        let mut frames = 0u32;
        let dns_len = loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() { return None; } // 总时限到, 别再逐帧等
            let chunk = timeout(remaining.min(TCP_TIMEOUT), tunnel.reader.recv_data()).await.ok()?.ok()?;
            frames += 1;
            if frames > 64 { return None; } // 防碎片流跑飞
            acc.extend_from_slice(&chunk);
            match reassemble_tcp_dns(&acc) {
                Reassembled::Done(len) => break len,
                Reassembled::Malformed => return None,
                Reassembled::Need => {}
            }
        };

        let mut resp_buf = acc[2..2 + dns_len].to_vec();

        // P0-08: 必须先过 response_matches (tx_id + 问题段一致) 再返回/入缓存 ——
        // 旧行为无条件用请求 tx_id 覆写 resp_buf[0..2], 等于伪造接受任何隧道对端响应
        // (缓存投毒面)。校验通过后再覆写 tx_id (此时应为 no-op, 仅防御)。
        if resp_buf.len() < 12 || !response_matches(req, &resp_buf) {
            tracing::debug!("DNS over tunnel: response failed validation (tx_id/question mismatch) for {}:{}, dropped", remote_host, remote_port);
            // 正常结束先发 close_notify: 服务端只在收到它时对上游 FIN, 否则按截断 RST 上游。
            let _ = tunnel.writer.send_close_notify().await;
            return None;
        }

        // Override tx_id just in case
        if req.len() >= 2 {
            resp_buf[0] = req[0];
            resp_buf[1] = req[1];
        }

        // 正常结束先发 close_notify: 服务端只在收到它时对上游 FIN, 否则按截断 RST 上游。
        let _ = tunnel.writer.send_close_notify().await;
        
        Some(resp_buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    // 构造 "x.com" AAAA 查询: header(12) + name(3"x"..1"com"..0) + QTYPE(28) + QCLASS(1)
    fn aaaa_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.push(1); q.push(b'x');
        q.push(3); q.extend_from_slice(b"com");
        q.push(0);
        q.extend_from_slice(&[0x00, 0x1C]); // QTYPE = AAAA(28)
        q.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
        q
    }

    // 回归: 客户端隧道目标头必须能被服务端**真解析函数**认出 (直接调 control::parse_tcp_target,
    // 非内联复述 —— 改了分派逻辑这测试才会跟着红)。曾用 SOCKS5 ATYP → 服务端把首字节当 target_len
    // 高位 → 丢弃 → 隧道 DNS 全失败。
    #[test]
    fn tunnel_target_header_matches_server_parse() {
        use crate::proxy::mirage_server::parse_tcp_target;
        for (host, port, want) in [
            ("8.8.8.8", 53u16, "8.8.8.8:53"),
            ("dns.google", 53, "dns.google:53"),
        ] {
            let mut hdr = tunnel_target_header(host, port).expect("target 长度合法");
            // 追加一段假 piggyback body, 验证服务端 target/payload 切分也对
            hdr.extend_from_slice(&[0xAB, 0xCD]);
            let (target, payload) = parse_tcp_target(&hdr).expect("服务端应能解析客户端目标头");
            assert_eq!(target, want);
            assert_eq!(payload.as_deref(), Some(&[0xAB, 0xCD][..]), "piggyback payload 切分错");
            // ATYP 回归护栏: 首字节不得是 SOCKS5 ATYP IPv4(0x01) 被误当长度高位
            assert_ne!(hdr[0], 0x01, "首字节像 SOCKS5 ATYP IPv4 = 回归");
        }
    }

    #[cfg(feature = "quic")]
    #[tokio::test]
    async fn test_dns_over_quic_tunnel_e2e() {
        // 1. 本地 TCP DNS 回显桩: 接收 [2B len][q], 置 QR=1 后回复 [2B len][q]
        //    (P0-08 后客户端隧道 DNS 强制 response_matches 校验, 回显桩必须模拟
        //    合法响应头 —— 真实 DNS 服务器必置 QR=1, 否则被当伪造包丢弃)
        let dns_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = dns_listener.local_addr().unwrap();
        let dns_stub = tokio::spawn(async move {
            while let Ok((mut sock, _)) = dns_listener.accept().await {
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut len_buf = [0u8; 2];
                    if sock.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut q = vec![0u8; len];
                    if sock.read_exact(&mut q).await.is_err() {
                        return;
                    }
                    q[2] |= 0x80; // QR=1: 查询 → 响应
                    let _ = sock.write_all(&len_buf).await;
                    let _ = sock.write_all(&q).await;
                });
            }
        });

        // 2. 本地 QUIC mirage 服务端
        let temp_dir = std::env::temp_dir().join(format!("mirage_quic_dns_test_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&temp_dir);
        let key_path = temp_dir.join("quic_key.pem");
        let key_path_str = key_path.to_str().unwrap();

        let quic_port = {
            let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            u.local_addr().unwrap().port()
        };
        let quic_listen = format!("127.0.0.1:{quic_port}");

        let server_key = crate::proxy::quic::load_or_generate_key(&key_path).unwrap();
        let correct_pin = crate::proxy::quic::spki_pin(&server_key.public_key_der());

        let creds_vec = crate::proxy::mirage_server::build_creds("quic_dns_test_pw", &[]);
        let creds = crate::proxy::mirage_server::register_creds("test_quic_dns_srv", creds_vec);

        let srv_listen = quic_listen.clone();
        let srv_key_path = key_path_str.to_string();
        let srv_handle = tokio::spawn(async move {
            crate::proxy::mirage_server::start_quic_server(
                &srv_listen,
                creds,
                "example.com",
                60,
                None,
                false,
                2,
                crate::proxy::quic::QuicCc::Stock,
                None,
                Some(&srv_key_path),
                None, // quic_cert_path: 用默认自签证书
                true, // 允许回环目标直连 (SSRF 白名单放开本地测试 DNS 桩)
                None,
            ).await;
        });

        // 稍微等待服务端就绪
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        // 3. 构造客户端 Outbound 配置与 WarmPool
        let cfg_json = format!(r#"{{
            "inbounds": [],
            "outbounds": [
                {{
                    "type": "mirage",
                    "tag": "quic-out",
                    "server": "127.0.0.1",
                    "server_port": {quic_port},
                    "password": "quic_dns_test_pw",
                    "camouflage_host": "example.com",
                    "transport": "quic",
                    "quic_pin": "{correct_pin}"
                }}
            ],
            "routing": {{ "default_outbound": "quic-out", "rules": [] }}
        }}"#);
        let cfg: crate::config::Config = serde_json::from_str(&cfg_json).unwrap();
        let mgr = crate::proxy::outbound::OutboundManager::new(&cfg).unwrap();
        let node = mgr.outbounds.get("quic-out").unwrap();
        let pool = match &**node {
            crate::proxy::outbound::OutboundNode::Mirage { pool, .. } => pool.clone(),
            _ => unreachable!(),
        };

        // 4. 经 dns_over_tunnel 发送查询
        let query = aaaa_query();
        let resp = DnsForwarder::dns_over_tunnel(&query, &pool, "127.0.0.1", dns_addr.port()).await;
        assert!(resp.is_some(), "dns_over_tunnel 经 QUIC 应答不应为 None");
        // 回显应答 = 查询报文 + QR=1 (桩回显, 仅置响应位)
        let mut want = query.clone();
        want[2] |= 0x80;
        assert_eq!(resp.unwrap(), want, "回显应答报文应与查询一致 (仅 QR 位置位)");

        srv_handle.abort();
        dns_stub.abort();
        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    // 隧道 DNS 响应重组: 覆盖前缀单独成帧 / 跨帧大响应 / len 非法 / 多余尾字节。
    #[test]
    fn reassemble_tcp_dns_states() {
        // 不足 2B 前缀 → Need
        assert_eq!(reassemble_tcp_dns(&[]), Reassembled::Need);
        assert_eq!(reassemble_tcp_dns(&[0x00]), Reassembled::Need);
        // len<12 → Malformed (DNS 报文至少 12B 报头)
        assert_eq!(reassemble_tcp_dns(&[0x00, 0x00]), Reassembled::Malformed);
        assert_eq!(reassemble_tcp_dns(&[0x00, 0x0B]), Reassembled::Malformed);
        // 前缀单独成帧 (want=12, 体未到) → Need
        assert_eq!(reassemble_tcp_dns(&[0x00, 0x0C]), Reassembled::Need);
        // 跨帧: 前缀 + 部分体 → Need; 补齐 → Done(12)
        let mut acc = vec![0x00, 0x0C];
        acc.extend_from_slice(&[0u8; 5]);
        assert_eq!(reassemble_tcp_dns(&acc), Reassembled::Need);
        acc.extend_from_slice(&[0u8; 7]);
        assert_eq!(reassemble_tcp_dns(&acc), Reassembled::Done(12));
        // 一帧到齐 + 多余尾字节 → Done(12) 精确, 尾字节不计入
        let mut one = vec![0x00, 0x0C];
        one.extend_from_slice(&[0xAA; 12]);
        one.extend_from_slice(&[0xFF, 0xFF]);
        assert_eq!(reassemble_tcp_dns(&one), Reassembled::Done(12));
    }

    #[test]
    fn fake_ip_rejects_malformed_no_question() {
        let ip = "198.18.0.5".parse().unwrap();
        // 纯 12B 报头, QDCOUNT=0 → 无问题段, question_end=12 → 必须拒 (否则 0xC00C 自引用)。
        let hdr_only = vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(make_fake_ip_response(&hdr_only, ip).is_none(), "纯报头应拒");
        // 构造包: QDCOUNT=0 但 offset 12 塞 label 字节 (骗过 extract_domain), NSCOUNT=0x0001
        // (让 get_qtype 误读成 qtype=1)。question_end 仍=12 (QDCOUNT=0) → 必须拒。
        let mut crafted = vec![0x12, 0x34, 0x01, 0x00, 0, 0, 0, 0, 0, 1, 0, 0];
        crafted.push(1); crafted.push(b'a'); // 伪 label
        assert_eq!(question_end(&crafted), 12, "QDCOUNT=0 → question_end 停在 12");
        assert!(make_fake_ip_response(&crafted, ip).is_none(), "构造的空问询包应拒, 不生成自引用 0xC00C");
        // 正常查询仍应正常出响应。
        assert!(make_fake_ip_response(&aaaa_query(), ip).is_some(), "合法查询正常");
    }

    #[test]
    fn query_must_have_exactly_one_question() {
        let q = cache_a_query([1, 2]);
        assert!(is_wellformed_query(&q), "单问题查询合法");
        assert!(!is_wellformed_query(&q[..11]), "不足 12B 报头");
        let mut zero = q.clone();
        zero[5] = 0;
        assert!(!is_wellformed_query(&zero), "QDCOUNT=0 拒");
        // QDCOUNT=2: 两个问题 (x.com A + x.com AAAA)
        let mut two = q.clone();
        two[5] = 2;
        two.extend_from_slice(&q[12..]);
        let n = two.len();
        two[n - 3] = 28;
        assert!(!is_wellformed_query(&two), "QDCOUNT=2 拒");
    }

    #[test]
    fn static_domain_matching_semantics() {
        // 精确
        assert!(static_domain_matches("test.local", "test.local"));
        // 子域 (任意深度)
        assert!(static_domain_matches("api.test.local", "test.local"));
        assert!(static_domain_matches("a.b.test.local", "test.local"));
        // 不是子域: 前缀粘连 (xtest.local) 不该命中
        assert!(!static_domain_matches("xtest.local", "test.local"));
        // 不同域不命中
        assert!(!static_domain_matches("test.example", "test.local"));
        // key 比 dq 长不命中
        assert!(!static_domain_matches("local", "test.local"));
    }

    #[test]
    fn make_aaaa_response_structure() {
        let ip: std::net::Ipv6Addr = "fd00::1".parse().unwrap();
        let resp = make_aaaa_response(&aaaa_query(), ip).unwrap();
        assert_eq!(resp[2] & 0x80, 0x80, "QR");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1, "ANCOUNT=1");
        let ans = &resp[question_end(&aaaa_query())..];
        assert_eq!([ans[0], ans[1]], [0xC0, 0x0C], "name ptr");
        assert_eq!(u16::from_be_bytes([ans[2], ans[3]]), 28, "TYPE=AAAA");
        assert_eq!(u16::from_be_bytes([ans[10], ans[11]]), 16, "RDLENGTH=16");
        assert_eq!(&ans[12..28], &ip.octets(), "RDATA=IPv6");
    }

    #[test]
    fn static_answer_family_selection() {
        use crate::config::IpStrategy::Dual;
        let v4: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let v6: std::net::IpAddr = "fd00::1".parse().unwrap();

        // A 查询 + 有 v4 → A 记录 (ANCOUNT=1, TYPE=A, 正确 IP)
        let r = static_answer(&a_query(), 1, &[v4], Dual).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "A: ANCOUNT=1");
        let ans = &r[question_end(&a_query())..];
        assert_eq!(u16::from_be_bytes([ans[2], ans[3]]), 1, "TYPE=A");
        assert_eq!(&ans[12..16], &[10, 0, 0, 5]);

        // A 查询但只配了 v6 → NODATA (ANCOUNT=0 + SOA), 绝不放行上游
        let r = static_answer(&a_query(), 1, &[v6], Dual).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0, "只 v6 时 A 查询应 NODATA");
        assert_eq!(u16::from_be_bytes([r[8], r[9]]), 1, "NODATA 带 SOA");

        // AAAA 查询 + 有 v6 → AAAA 记录
        let r = static_answer(&aaaa_query(), 28, &[v6], Dual).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "AAAA: ANCOUNT=1");
        let ans = &r[question_end(&aaaa_query())..];
        assert_eq!(u16::from_be_bytes([ans[2], ans[3]]), 28, "TYPE=AAAA");

        // AAAA 查询但只配 v4 → NODATA
        let r = static_answer(&aaaa_query(), 28, &[v4], Dual).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0, "只 v4 时 AAAA 查询应 NODATA");

        // 其他类型 (MX=15) → NODATA (静态只服务 A/AAAA, 但仍接管该域名)
        let r = static_answer(&a_query(), 15, &[v4, v6], Dual).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0, "非 A/AAAA 应 NODATA");
    }

    #[test]
    fn ip_strategy_suppression_matrix() {
        use crate::config::IpStrategy::*;
        // A=1, AAAA=28。has_v4/has_v6 只在 prefer 分支起作用。
        // Dual: 都不抑制
        assert!(!ip_strategy_suppresses(Dual, 1, true, true));
        assert!(!ip_strategy_suppresses(Dual, 28, true, true));
        // Ipv4Only: 抑制 AAAA, 不抑制 A (与 has_* 无关)
        assert!(ip_strategy_suppresses(Ipv4Only, 28, false, false));
        assert!(!ip_strategy_suppresses(Ipv4Only, 1, false, false));
        // Ipv6Only: 抑制 A, 不抑制 AAAA
        assert!(ip_strategy_suppresses(Ipv6Only, 1, false, false));
        assert!(!ip_strategy_suppresses(Ipv6Only, 28, false, false));
        // PreferIpv4: 有 v4 才抑制 AAAA; 无 v4 不抑制 (让 v6 通过)
        assert!(ip_strategy_suppresses(PreferIpv4, 28, true, true));
        assert!(!ip_strategy_suppresses(PreferIpv4, 28, false, true));
        assert!(!ip_strategy_suppresses(PreferIpv4, 1, true, true), "prefer_ipv4 绝不抑制 A");
        // PreferIpv6: 有 v6 才抑制 A
        assert!(ip_strategy_suppresses(PreferIpv6, 1, true, true));
        assert!(!ip_strategy_suppresses(PreferIpv6, 1, true, false));
        assert!(!ip_strategy_suppresses(PreferIpv6, 28, true, true), "prefer_ipv6 绝不抑制 AAAA");
        // direct 语义: has_v4=has_v6=false → prefer 恒不抑制 (降为 Dual), only 仍生效
        assert!(!ip_strategy_suppresses(PreferIpv4, 28, false, false), "direct: prefer 降 Dual");
        assert!(ip_strategy_suppresses(Ipv6Only, 1, false, false), "direct: only 仍生效");
    }

    #[test]
    fn static_answer_honors_prefer_and_only() {
        use crate::config::IpStrategy::*;
        let v4: std::net::IpAddr = "10.0.0.5".parse().unwrap();
        let v6: std::net::IpAddr = "fd00::1".parse().unwrap();
        let both = [v4, v6];

        // prefer_ipv4 + 双族: A 查询正常回 v4, AAAA 查询被抑制 (NODATA)
        let r = static_answer(&a_query(), 1, &both, PreferIpv4).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "prefer_ipv4: A 正常");
        let r = static_answer(&aaaa_query(), 28, &both, PreferIpv4).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0, "prefer_ipv4: AAAA 抑制");

        // prefer_ipv4 但条目只有 v6: AAAA 不抑制 (无 v4 可逼), 正常回 v6
        let r = static_answer(&aaaa_query(), 28, &[v6], PreferIpv4).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "prefer_ipv4 但只有 v6: AAAA 放行");

        // ipv6_only + 双族: A 查询被硬抑制
        let r = static_answer(&a_query(), 1, &both, Ipv6Only).unwrap();
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0, "ipv6_only: A 抑制");
    }

    #[test]
    fn empty_response_carries_soa_for_negative_caching() {
        let resp = make_empty_response(&aaaa_query()).unwrap();
        // header: QR=1, RCODE=0, ANCOUNT=0, NSCOUNT=1, ARCOUNT=0
        assert_eq!(resp[2] & 0x80, 0x80, "QR bit");
        assert_eq!(resp[3] & 0x0F, 0, "RCODE=NOERROR (NODATA, 非 NXDOMAIN)");
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0, "ANCOUNT=0");
        assert_eq!(u16::from_be_bytes([resp[8], resp[9]]), 1, "NSCOUNT=1 (SOA)");
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 0, "ARCOUNT=0");

        // authority 段: 紧跟问题之后。定位 SOA RR。
        let soa = &resp[question_end(&aaaa_query())..];
        assert_eq!([soa[0], soa[1]], [0xC0, 0x0C], "owner = ptr 问题名");
        assert_eq!(u16::from_be_bytes([soa[2], soa[3]]), 6, "TYPE=SOA");
        let ttl = u32::from_be_bytes([soa[6], soa[7], soa[8], soa[9]]);
        assert_eq!(ttl, 300, "SOA TTL=300");
        let rdlen = u16::from_be_bytes([soa[10], soa[11]]) as usize;
        assert_eq!(rdlen, 24, "RDLENGTH=24");
        // RDATA 末 4 字节 = MINIMUM (负缓存 TTL)
        let rdata = &soa[12..12 + rdlen];
        let minimum = u32::from_be_bytes([rdata[20], rdata[21], rdata[22], rdata[23]]);
        assert_eq!(minimum, 300, "SOA MINIMUM=300 (负缓存 TTL)");
        // 整包长度精确 = header + question + SOA RR
        assert_eq!(resp.len(), question_end(&aaaa_query()) + 12 + rdlen, "无多余/截断字节");
    }

    // 最小 A 查询 (tx_id=0x1234)
    fn a_query() -> Vec<u8> {
        let mut q = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.push(1); q.push(b'x');
        q.push(3); q.extend_from_slice(b"com");
        q.push(0);
        q.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        q
    }

    /// 起一个假上游: `respond_from` 之前的包全丢, 之后的回一个合法响应 (QR=1, tx_id 回显)。
    /// 返回其地址。用于验证重传。
    async fn fake_upstream(respond_from: usize) -> SocketAddr {
        let up = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = up.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            let mut count = 0usize;
            loop {
                let (n, from) = match up.recv_from(&mut b).await { Ok(v) => v, Err(_) => break };
                count += 1;
                if count < respond_from { continue; } // 丢前 N 个
                let mut resp = b[..n].to_vec();
                resp[2] |= 0x80; // QR=1
                let _ = up.send_to(&resp, from).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn udp_query_happy_path() {
        let up = fake_upstream(1).await; // 第 1 个包就回
        let resp = udp_query(&a_query(), &[up]).await.expect("应得到响应");
        assert_eq!(&resp[0..2], &[0x12, 0x34], "tx_id 回显");
        assert_eq!(resp[2] & 0x80, 0x80, "QR=1");
    }

    #[tokio::test]
    async fn udp_query_retransmits_after_loss() {
        // 上游丢掉第 1 个包, 第 2 个 (重传) 才回 → 单发不重传会失败, 重传应成功。
        let up = fake_upstream(2).await;
        let resp = udp_query(&a_query(), &[up]).await;
        assert!(resp.is_some(), "丢首包后应靠重传拿到响应");
    }

    #[tokio::test]
    async fn udp_query_second_upstream_failover() {
        // 上游 A 永不回 (127.0.0.1:1 通常无监听/被拒), 上游 B 立即回 → 并行发应从 B 拿到。
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let alive = fake_upstream(1).await;
        let resp = udp_query(&a_query(), &[dead, alive]).await;
        assert!(resp.is_some(), "首上游死时应由第二上游兜底");
    }

    #[tokio::test]
    async fn udp_query_all_dead_returns_none() {
        // 所有上游都不回 → 3 轮重传后返回 None (不挂死)。
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let resp = udp_query(&a_query(), &[dead]).await;
        assert!(resp.is_none(), "全上游无响应应返回 None");
    }

    #[tokio::test]
    async fn udp_query_empty_upstreams_none() {
        assert!(udp_query(&a_query(), &[]).await.is_none());
    }

    /// 同 `fake_upstream`, 但监听 IPv6 loopback。宿主机无 IPv6 栈 (bind 失败) 时返回
    /// None, 调用方测试优雅跳过。
    async fn fake_upstream_v6(respond_from: usize) -> Option<SocketAddr> {
        let up = UdpSocket::bind("[::1]:0").await.ok()?;
        let addr = up.local_addr().ok()?;
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            let mut count = 0usize;
            loop {
                let (n, from) = match up.recv_from(&mut b).await { Ok(v) => v, Err(_) => break };
                count += 1;
                if count < respond_from { continue; } // 丢前 N 个
                let mut resp = b[..n].to_vec();
                resp[2] |= 0x80; // QR=1
                let _ = up.send_to(&resp, from).await;
            }
        });
        Some(addr)
    }

    #[tokio::test]
    async fn udp_query_ipv6_upstream() {
        // IPv6 上游: 旧实现硬绑 0.0.0.0:0, 对 [::1] 发包必然失败; 双栈实现应 bind
        // [::]:0 并正常拿到响应。
        let Some(up) = fake_upstream_v6(1).await else {
            eprintln!("skip: no IPv6 loopback on this host");
            return;
        };
        let resp = udp_query(&a_query(), &[up]).await.expect("IPv6 上游应得到响应");
        assert_eq!(&resp[0..2], &[0x12, 0x34], "tx_id 回显");
        assert_eq!(resp[2] & 0x80, 0x80, "QR=1");
    }

    #[test]
    fn parse_dns_upstream_defaults_port_53() {
        use crate::config::parse_dns_upstream as p;
        // 裸 IPv4 → :53
        assert_eq!(p("223.5.5.5").unwrap(), "223.5.5.5:53".parse().unwrap());
        // 显式端口保留
        assert_eq!(p("223.5.5.5:5353").unwrap(), "223.5.5.5:5353".parse().unwrap());
        // 裸 IPv6 → :53
        assert_eq!(p("2001:4860:4860::8888").unwrap(),
                   "[2001:4860:4860::8888]:53".parse().unwrap());
        // 带方括号+端口的 IPv6
        assert_eq!(p("[2001:4860:4860::8888]:53").unwrap(),
                   "[2001:4860:4860::8888]:53".parse().unwrap());
        // 非法
        assert!(p("not-an-ip").is_none());
        assert!(p("").is_none());
    }

    /// 假 TCP DNS 上游: accept 一条, 读 [2B 长度][查询], 回 [2B 长度][查询+QR置位]。
    async fn fake_tcp_upstream() -> SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = l.accept().await {
                let mut lb = [0u8; 2];
                if s.read_exact(&mut lb).await.is_err() { return; }
                let n = u16::from_be_bytes(lb) as usize;
                let mut q = vec![0u8; n];
                if s.read_exact(&mut q).await.is_err() { return; }
                q[2] |= 0x80; // QR=1
                let mut out = (q.len() as u16).to_be_bytes().to_vec();
                out.extend_from_slice(&q);
                let _ = s.write_all(&out).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn tcp_query_one_happy_path() {
        let up = fake_tcp_upstream().await;
        let resp = tcp_query_one(&a_query(), up).await.expect("TCP 上游应返回响应");
        assert_eq!([resp[0], resp[1]], [a_query()[0], a_query()[1]], "tx_id 回显");
        assert_eq!(resp[2] & 0x80, 0x80, "QR=1");
    }

    #[tokio::test]
    async fn tcp_query_races_dead_and_live() {
        // 并行竞速: 死端口任务返回 None, 活上游返回 Some → 整体 Some (不被死上游拖住)
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let good = fake_tcp_upstream().await;
        let resp = tcp_query(&a_query(), &[dead, good]).await;
        assert!(resp.is_some(), "死+活上游并行竞速应取活的");
    }

    #[tokio::test]
    async fn direct_query_dispatches_by_protocol() {
        use crate::config::DnsProtocol::{Tcp, Udp};
        // 只配 TCP 上游 → 走 tcp 路径
        let tcp_up = fake_tcp_upstream().await;
        assert!(direct_query(&a_query(), &[(tcp_up, Tcp)]).await.is_some(), "纯 TCP 上游");
        // 混配: 死 UDP + 活 TCP → 竞速取活的 (UDP 3 轮 2.4s 内 TCP 先回)
        let dead_udp: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let tcp_up2 = fake_tcp_upstream().await;
        assert!(direct_query(&a_query(), &[(dead_udp, Udp), (tcp_up2, Tcp)]).await.is_some(), "混配竞速");
        // 空 → None
        assert!(direct_query(&a_query(), &[]).await.is_none());
    }

    // ── DNS 响应缓存测试 ──
    // x.com A 响应: header(QR=1,an=1) + question + answer(ptr, A, IN, ttl, rdlen=4, ip)
    fn cache_a_response(tx: [u8; 2], ttl: u32) -> Vec<u8> {
        let mut r = vec![tx[0], tx[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        r.push(1); r.push(b'x');
        r.push(3); r.extend_from_slice(b"com");
        r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]); // A IN
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]); // ptr, A, IN
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[0, 4, 1, 2, 3, 4]); // rdlen=4, 1.2.3.4
        r
    }
    fn cache_a_query(tx: [u8; 2]) -> Vec<u8> {
        let mut q = vec![tx[0], tx[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        q.push(1); q.push(b'x');
        q.push(3); q.extend_from_slice(b"com");
        q.push(0);
        q.extend_from_slice(&[0, 1, 0, 1]);
        q
    }

    #[test]
    fn min_ttl_reads_answer() {
        assert_eq!(min_answer_ttl(&cache_a_response([0x12, 0x34], 120)), Some(120));
        // ancount=0 → None
        let mut r = cache_a_response([0, 0], 100);
        r[6] = 0; r[7] = 0;
        assert_eq!(min_answer_ttl(&r), None);
    }

    #[test]
    fn response_matches_requires_question_equality() {
        let q = cache_a_query([0x12, 0x34]);
        let r = cache_a_response([0x12, 0x34], 300);
        assert!(response_matches(&q, &r), "同 txid + 同 question 应接受");

        // ① txid 不同 → 拒
        let mut bad_txid = r.clone();
        bad_txid[0] = 0x99;
        assert!(!response_matches(&q, &bad_txid));

        // ② txid 相同但 question 名字不同 → 拒 (Kaminsky 式投毒的关键一步)
        let q2 = { let mut v = q.clone(); v[13] = b'y'; v };
        assert!(!response_matches(&q2, &r), "txid 对但 qname 不同必须拒");

        // ③ txid 相同但 qtype 不同 → 拒 (qtype 在 question 末 4B 的前 2B)
        let mut bad_type = r.clone();
        let qt = question_end(&q) - 4;
        bad_type[qt] = 0;
        bad_type[qt + 1] = 28; // AAAA
        assert!(!response_matches(&q, &bad_type));

        // ④ QR=0 (把响应当查询) → 拒
        let mut bad_qr = r.clone();
        bad_qr[2] &= 0x7F;
        assert!(!response_matches(&q, &bad_qr));

        // ⑤ 0x20 大小写随机不破匹配 (服务端侧大小写可能不同)
        let mut upper = r.clone();
        upper[13] = upper[13].to_ascii_uppercase();
        assert!(response_matches(&q, &upper));

        // ⑥ QDCOUNT != 1 → 拒
        let mut qd2 = r.clone();
        qd2[4] = 0; qd2[5] = 2;
        assert!(!response_matches(&q, &qd2));

        // ⑦ 截断响应 → 拒
        assert!(!response_matches(&q, &r[..q.len() - 1]));
        // ⑧ 只有 question 段、无 answer 的响应仍应接受 (question 已完整可比)
        assert!(response_matches(&q, &r[..question_end(&q)]));
    }

    /// 不回显 question 的错误响应 (QDCOUNT=0, RCODE≠0) 按 tx_id + QR 透传; RCODE=0 时仍拒。
    #[test]
    fn response_matches_accepts_questionless_error_response() {
        let q = cache_a_query([0x12, 0x34]);
        let formerr = vec![0x12, 0x34, 0x81, 0x81, 0, 0, 0, 0, 0, 0, 0, 0]; // QR=1, RCODE=1
        assert!(response_matches(&q, &formerr), "QDCOUNT=0 的 FORMERR 应透传");

        let mut noerr = formerr.clone();
        noerr[3] &= 0xF0; // RCODE=0
        assert!(!response_matches(&q, &noerr), "QDCOUNT=0 且 RCODE=0 仍应拒");

        let mut with_answer = formerr.clone();
        with_answer[7] = 1; // ANCOUNT=1
        assert!(!response_matches(&q, &with_answer), "带答案的无问句响应应拒");

        let mut bad_txid = formerr.clone();
        bad_txid[0] = 0x99;
        assert!(!response_matches(&q, &bad_txid), "tx_id 仍须一致");

        // 单飞等待者拿到它: 只换 tx_id, 不往 12 字节头后写 question
        let patched = patch_for_query(formerr.clone(), &cache_a_query([0x56, 0x78]));
        assert_eq!(&patched[0..2], &[0x56, 0x78]);
        assert_eq!(&patched[2..], &formerr[2..]);
    }

    /// 带 OPT 的查询: `(bufsize, do_bit)`；`ar=1`。
    fn query_with_opt(tx: [u8; 2], bufsize: u16, do_bit: bool) -> Vec<u8> {
        let mut q = cache_a_query(tx);
        q[10] = 0; q[11] = 1; // ARCOUNT = 1
        q.push(0); // OPT 的根名
        q.extend_from_slice(&[0, 41]); // TYPE = OPT
        q.extend_from_slice(&bufsize.to_be_bytes()); // CLASS = 客户端 UDP payload
        let ttl: u32 = if do_bit { 0x8000 } else { 0 };
        q.extend_from_slice(&ttl.to_be_bytes()); // TTL: bit15 = DO
        q.extend_from_slice(&[0, 0]); // RDLEN = 0
        q
    }

    /// 大于 512 字节的响应 (rdata 500B) —— 用于验证"非 EDNS 客户端不会拿到大缓存条目"。
    fn big_a_response(tx: [u8; 2]) -> Vec<u8> {
        let mut r = vec![tx[0], tx[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        r.push(1); r.push(b'x');
        r.push(3); r.extend_from_slice(b"com");
        r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]); // A IN
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]); // ptr, A, IN
        r.extend_from_slice(&300u32.to_be_bytes());
        r.extend_from_slice(&500u16.to_be_bytes()); // rdlen = 500
        r.extend(std::iter::repeat_n(0xABu8, 500));
        r
    }

    #[test]
    fn edns_info_parses_do_and_bufsize() {
        // 无 OPT → RFC 1035 语义
        let plain = edns_info(&cache_a_query([1, 2]));
        assert!(!plain.do_bit && plain.max_udp == 512, "无 OPT 应用 512 上限");

        let opt = edns_info(&query_with_opt([1, 2], 1232, true));
        assert!(opt.do_bit, "OPT TTL bit15 = DO");
        assert_eq!(opt.max_udp, 1232);

        // 低于 512 的声明被抬到 512 (协议下限), 高于缓冲上限被夹到 DNS_UDP_BUF
        assert_eq!(edns_info(&query_with_opt([1, 2], 100, false)).max_udp, 512);
        assert_eq!(edns_info(&query_with_opt([1, 2], 65535, false)).max_udp, DNS_UDP_BUF);

        // CD 位在 header byte3 的 0x10
        let mut cd = query_with_opt([1, 2], 1232, false);
        cd[3] |= 0x10;
        assert!(edns_info(&cd).cd_bit);

        // 畸形/截断 → 安全回退, 不 panic
        assert_eq!(edns_info(&[0u8; 5]).max_udp, 512);
        let mut trunc = query_with_opt([1, 2], 4096, true);
        trunc.truncate(trunc.len() - 3);
        assert!(!edns_info(&trunc).do_bit, "截断的 OPT 不应被当成 DO=1");
    }

    #[test]
    fn cache_separates_do_and_cd() {
        let cache = DnsCache::new(10);
        let plain = cache_a_query([9, 9]);
        cache.put(ResolvePath::Cn, "x.com", 1, &plain, &cache_a_response([9, 9], 300));

        // DO=1 的客户端不能拿 DO=0 的条目 (缺 RRSIG)
        let do_q = query_with_opt([9, 9], 4096, true);
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &do_q).is_none(), "DO 不同必须 miss");
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &plain).is_some(), "同 DO 命中");

        // CD=1 的条目 (可能未验证) 不能给 CD=0 的客户端
        let mut cd_q = query_with_opt([9, 9], 4096, false);
        cd_q[3] |= 0x10;
        cache.put(ResolvePath::Cn, "x.com", 1, &cd_q, &cache_a_response([9, 9], 300));
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &cd_q).is_some(), "CD=1 自命中");
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &plain).is_some(), "CD=0 仍只看到自己那份");
        assert_eq!(cache.get(ResolvePath::Cn, "x.com", 1, &cd_q).map(|r| r.len()), Some(cache_a_response([9, 9], 300).len()));
    }

    #[test]
    fn cache_rejects_entry_larger_than_client_budget() {
        let cache = DnsCache::new(10);
        let big_q = query_with_opt([7, 7], 4096, false);
        cache.put(ResolvePath::Cn, "x.com", 1, &big_q, &big_a_response([7, 7]));

        // 同一客户端 (4096) 命中
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &big_q).is_some(), "4096 客户端应命中");
        // 非 EDNS (512) 客户端 → miss (本服务只监听 UDP, 不能靠 TC 让客户端改走 TCP)
        assert!(
            cache.get(ResolvePath::Cn, "x.com", 1, &cache_a_query([7, 7])).is_none(),
            "超过客户端声明大小的条目必须 miss 而不是越界下发"
        );
        // 2048 与 4096 同属 bucket 2 且响应 535B < 2048 → 应命中
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &query_with_opt([7, 7], 2048, false)).is_some());
    }

    /// RFC 6891: 带 OPT 的请求换来的响应 (含 OPT RR) 不能给无 OPT 的客户端, 即使上限同为 512。
    #[test]
    fn cache_separates_no_opt_from_opt_512() {
        let cache = DnsCache::new(10);
        let opt512 = query_with_opt([3, 3], 512, false);
        cache.put(ResolvePath::Cn, "x.com", 1, &opt512, &cache_a_response([3, 3], 300));
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &opt512).is_some(), "同为 OPT 512 命中");
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &cache_a_query([3, 3])).is_none(), "无 OPT 客户端不得命中");
    }

    /// 单飞 key 用精确上限: 同一缓存分档 (1233..) 里的 1500 与 4096 不合并, 带不带 OPT 也不合并。
    #[test]
    fn singleflight_key_uses_exact_udp_size() {
        let k = |q: &[u8]| singleflight_key(q).unwrap().4;
        assert_ne!(k(&query_with_opt([1, 1], 1500, false)), k(&query_with_opt([1, 1], 4096, false)));
        assert_ne!(k(&cache_a_query([1, 1])), k(&query_with_opt([1, 1], 512, false)));
        assert_eq!(k(&query_with_opt([1, 1], 4096, false)), k(&query_with_opt([2, 2], 4096, false)));

        // 非 IN class / 带 EDNS 选项 (cookie 等) → 不合并
        let mut ch = cache_a_query([1, 1]);
        let n = ch.len();
        ch[n - 1] = 3; // QCLASS = CH
        assert!(singleflight_key(&ch).is_none(), "CH 查询不进单飞");
        let mut cookie = query_with_opt([1, 1], 4096, false);
        let n = cookie.len();
        cookie[n - 1] = 12; // RDLEN = 12
        cookie.extend_from_slice(&[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]); // COOKIE, client cookie 8B
        assert!(edns_info(&cookie).has_options);
        assert!(singleflight_key(&cookie).is_none(), "带 cookie 的查询不进单飞");
        assert!(!edns_info(&query_with_opt([1, 1], 4096, false)).has_options);
    }

    #[test]
    fn cache_ignores_non_in_class() {
        let cache = DnsCache::new(10);
        let mut ch = cache_a_query([5, 5]);
        let n = ch.len();
        ch[n - 1] = 3; // CH
        cache.put(ResolvePath::Cn, "x.com", 1, &ch, &cache_a_response([5, 5], 300));
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &cache_a_query([5, 5])).is_none(), "CH 响应不得给 IN 查询");
        cache.put(ResolvePath::Cn, "x.com", 1, &cache_a_query([5, 5]), &cache_a_response([5, 5], 300));
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &ch).is_none(), "CH 查询不读缓存");
    }

    #[test]
    fn cache_ignores_queries_with_edns_options() {
        let cache = DnsCache::new(10);
        let mut cookie = query_with_opt([6, 6], 4096, false);
        let n = cookie.len();
        cookie[n - 1] = 12; // RDLEN = 12
        cookie.extend_from_slice(&[0, 10, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]); // COOKIE
        cache.put(ResolvePath::Cn, "x.com", 1, &cookie, &cache_a_response([6, 6], 300));
        let plain = query_with_opt([6, 6], 4096, false);
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &plain).is_none(), "带 cookie 的响应不得入缓存");
        cache.put(ResolvePath::Cn, "x.com", 1, &plain, &cache_a_response([6, 6], 300));
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &cookie).is_none(), "带 cookie 的查询不读缓存");
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &plain).is_some());
    }

    /// 单飞完成后条目被摘除; leader 中途被取消时留下的未完成 cell 由下一个调用者重新执行。
    #[tokio::test]
    async fn singleflight_entry_removed_and_cancel_safe() {
        static T: FlightTable<u32> = std::sync::LazyLock::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));
        let len = || T.lock().unwrap().len();

        assert_eq!(singleflight(&T, 1, || async { Some(vec![1]) }).await, Some(vec![1]));
        assert_eq!(len(), 0, "完成后应摘除");

        // leader 卡住后被取消: cell 未初始化, 不能被当成结果
        let leader = tokio::spawn(singleflight(&T, 2, || async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Some(vec![0])
        }));
        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();
        let _ = leader.await;
        assert_eq!(len(), 0, "无人等待的未完成条目也应摘除");
        assert_eq!(singleflight(&T, 2, || async { Some(vec![2]) }).await, Some(vec![2]), "后来者重新执行");
        assert_eq!(len(), 0);

        // leader 取消时仍有等待者: 条目保留, 等待者接替执行
        let leader = tokio::spawn(singleflight(&T, 3, || async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Some(vec![0])
        }));
        tokio::time::sleep(Duration::from_millis(20)).await;
        let waiter = tokio::spawn(singleflight(&T, 3, || async { Some(vec![3]) }));
        tokio::time::sleep(Duration::from_millis(20)).await;
        leader.abort();
        let _ = leader.await;
        assert_eq!(waiter.await.unwrap(), Some(vec![3]), "等待者接替");
        assert_eq!(len(), 0);
    }

    #[test]
    fn cache_skips_truncated_tc_response() {
        let cache = DnsCache::new(10);
        let q = cache_a_query([1, 1]);
        let mut tc_resp = cache_a_response([1, 1], 300);
        tc_resp[2] |= 0x02; // TC=1 (truncated)
        cache.put(ResolvePath::Cn, "x.com", 1, &q, &tc_resp);
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &q).is_none(), "TC=1 响应绝不能入缓存");
    }

    #[test]
    fn cache_isolates_512_and_4096_clients() {
        let cache = DnsCache::new(10);
        let q512 = cache_a_query([1, 2]); // 无 OPT, max_udp=512, bucket=3
        let q4096 = query_with_opt([1, 2], 4096, false); // max_udp=4096, bucket=2

        let r512 = cache_a_response([1, 2], 300);
        let r4096 = cache_a_response([1, 2], 600);

        // 存 512 客户端的响应
        cache.put(ResolvePath::Cn, "x.com", 1, &q512, &r512);
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &q512).is_some(), "512 客户端应命中自己的缓存");
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &q4096).is_none(), "4096 客户端不能命中 512 客户端的缓存");

        // 存 4096 客户端的响应
        cache.put(ResolvePath::Cn, "x.com", 1, &q4096, &r4096);
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &q4096).is_some(), "4096 客户端应命中自己的缓存");
    }

    #[test]
    fn cache_hit_patches_txid_and_question() {
        let cache = DnsCache::new(10);
        cache.put(ResolvePath::Cn, "x.com", 1, &cache_a_query([0xAA, 0xBB]), &cache_a_response([0xAA, 0xBB], 300));
        let q = cache_a_query([0x99, 0x88]);
        let hit = cache.get(ResolvePath::Cn, "x.com", 1, &q).expect("应命中");
        assert_eq!(&hit[0..2], &[0x99, 0x88], "tx_id 应 patch 成 query 的");
        assert_eq!(hit[2], 0x81, "响应 flags (QR=1) 保留");
        // answer 段仍在 (响应比查询长)
        assert!(hit.len() > q.len(), "命中响应应含 answer 段");
        // 不同 qtype / 域名 → miss
        assert!(cache.get(ResolvePath::Cn, "x.com", 28, &q).is_none(), "不同 qtype miss");
        assert!(cache.get(ResolvePath::Cn, "y.com", 1, &q).is_none(), "不同域名 miss");
    }

    /// 单飞: 5 个并发同域名查询 → 上游只被查 1 次, 每个响应用自己的 tx_id。
    #[tokio::test]
    async fn direct_query_singleflight_coalesces_concurrent_misses() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        // 假上游: 计数 + 延迟 120ms 回包 (远小于 800ms 重传间隔 → 不会误重传)
        let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = up.local_addr().unwrap();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            while let Ok((n, from)) = up.recv_from(&mut b).await {
                h.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(120)).await;
                let mut resp = b[..n].to_vec();
                resp[2] |= 0x80; // QR=1
                let _ = up.send_to(&resp, from).await;
            }
        });

        let ups = vec![(addr, crate::config::DnsProtocol::Udp)];
        let mut set = tokio::task::JoinSet::new();
        for i in 0..5u8 {
            let q = cache_a_query([0x40 + i, 0x10 + i]); // 同域名/qtype, 不同 tx_id
            let ups = ups.clone();
            set.spawn(async move {
                let tx = [q[0], q[1]];
                (tx, direct_query(&q, &ups).await)
            });
        }
        let mut n_ok = 0;
        while let Some(r) = set.join_next().await {
            let (tx, resp) = r.expect("任务不应 panic");
            let resp = resp.expect("应得到响应");
            assert_eq!(&resp[0..2], &tx, "每个等待者都要拿回自己的 tx_id");
            n_ok += 1;
        }
        assert_eq!(n_ok, 5);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "并发同 key 的 miss 只应打一次上游 (实际 {})",
            hits.load(Ordering::SeqCst)
        );
    }

    /// 不同上游集合**不**应被合并（CN 与境外解析器对同一域名给出不同答案）。
    #[tokio::test]
    async fn singleflight_does_not_merge_different_upstream_sets() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        async fn spawn_up(hits: std::sync::Arc<AtomicUsize>) -> SocketAddr {
            let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = up.local_addr().unwrap();
            tokio::spawn(async move {
                let mut b = vec![0u8; 1500];
                while let Ok((n, from)) = up.recv_from(&mut b).await {
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let mut resp = b[..n].to_vec();
                    resp[2] |= 0x80;
                    let _ = up.send_to(&resp, from).await;
                }
            });
            addr
        }
        let h1 = std::sync::Arc::new(AtomicUsize::new(0));
        let h2 = std::sync::Arc::new(AtomicUsize::new(0));
        let a1 = spawn_up(h1.clone()).await;
        let a2 = spawn_up(h2.clone()).await;

        let q1 = cache_a_query([0x11, 0x22]);
        let q2 = cache_a_query([0x33, 0x44]);
        let ups1 = vec![(a1, crate::config::DnsProtocol::Udp)];
        let ups2 = vec![(a2, crate::config::DnsProtocol::Udp)];
        let (r1, r2) = tokio::join!(
            direct_query(&q1, &ups1),
            direct_query(&q2, &ups2)
        );
        assert!(r1.is_some() && r2.is_some());
        assert_eq!(h1.load(Ordering::SeqCst), 1);
        assert_eq!(h2.load(Ordering::SeqCst), 1, "不同上游集合各自查一次, 不得合并");
    }

    /// 不同 bucket 的并发查询**不**应被单飞合并。
    #[tokio::test]
    async fn singleflight_does_not_merge_different_buckets() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let up = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = up.local_addr().unwrap();
        let hits = std::sync::Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        tokio::spawn(async move {
            let mut b = vec![0u8; 1500];
            while let Ok((n, from)) = up.recv_from(&mut b).await {
                h.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(120)).await;
                let mut resp = b[..n].to_vec();
                resp[2] |= 0x80;
                let _ = up.send_to(&resp, from).await;
            }
        });

        let ups = vec![(addr, crate::config::DnsProtocol::Udp)];
        let q1 = cache_a_query([0x55, 0x66]); // 无 OPT (size 0)
        let q2 = query_with_opt([0x77, 0x88], 4096, false); // size 4096
        let (r1, r2) = tokio::join!(
            direct_query(&q1, &ups),
            direct_query(&q2, &ups)
        );
        assert!(r1.is_some() && r2.is_some());
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "不同 bucket 的并发查询不得被单飞合并"
        );
    }

    #[test]
    fn cache_skips_no_answer_response() {
        let cache = DnsCache::new(10);
        let mut r = cache_a_response([0, 0], 100);
        r[6] = 0; r[7] = 0; // ancount=0 (NODATA/NXDOMAIN)
        cache.put(ResolvePath::Cn, "x.com", 1, &cache_a_query([0, 0]), &r);
        assert!(cache.get(ResolvePath::Cn, "x.com", 1, &cache_a_query([1, 2])).is_none(), "无 answer 不缓存");
    }

    #[test]
    fn first_a_record_extracts_first_ipv4() {
        let r = cache_a_response([0, 0], 100); // A 1.2.3.4
        assert_eq!(first_a_record(&r), Some(std::net::Ipv4Addr::new(1, 2, 3, 4)));
        let mut na = cache_a_response([0, 0], 100);
        na[6] = 0; na[7] = 0; // ancount=0
        assert_eq!(first_a_record(&na), None, "无 answer → None");
    }

    fn mk_auto(ttl_ms: u64, cap: usize, cn: &[&str]) -> AutoClassify {
        AutoClassify {
            ttl: std::time::Duration::from_millis(ttl_ms),
            cn_cidrs: cn.iter().map(|c| c.parse().unwrap()).collect(),
            foreign: std::sync::Mutex::new(ForeignCache {
                map: std::collections::HashMap::new(),
                cap,
            }),
            cn_learned: std::sync::Mutex::new(ForeignCache {
                map: std::collections::HashMap::new(),
                cap,
            }),
            verify_async: false,
        }
    }

    #[test]
    fn auto_classify_cn_learned_ttl_and_geoip() {
        let ac = mk_auto(60, 8, &["1.2.3.0/24"]);
        // geoip: is_cn 判 IP 归属
        assert!(ac.is_cn("1.2.3.4".parse().unwrap()));
        assert!(!ac.is_cn("8.8.8.8".parse().unwrap()));
        // cn_learned 学习 + TTL 失效 (与 foreign 对称, 互不干扰)
        assert!(!ac.is_cn_learned("y.com"));
        ac.mark_cn_learned("y.com");
        assert!(ac.is_cn_learned("y.com"), "刚学习应命中");
        assert!(!ac.is_foreign_cached("y.com"), "cn_learned 与 foreign 独立");
        std::thread::sleep(std::time::Duration::from_millis(90));
        assert!(!ac.is_cn_learned("y.com"), "过 TTL 应失效");
    }

    #[test]
    fn verify_cn_config_parses() {
        use crate::config::{AutoClassifyConfig, VerifyCn};
        let off: AutoClassifyConfig =
            serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert_eq!(off.verify_cn, VerifyCn::Off, "缺省 off");
        let a: AutoClassifyConfig =
            serde_json::from_str(r#"{"enabled":true,"verify_cn":"async"}"#).unwrap();
        assert_eq!(a.verify_cn, VerifyCn::Async);
        assert!(serde_json::from_str::<AutoClassifyConfig>(r#"{"enabled":true,"verify_cn":"bogus"}"#).is_err(), "非法值拒绝");
    }

    #[test]
    fn auto_classify_is_cn() {
        let ac = mk_auto(1000, 8, &["1.2.3.0/24"]);
        assert!(ac.is_cn("1.2.3.9".parse().unwrap()));
        assert!(!ac.is_cn("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn auto_classify_foreign_cache_ttl() {
        let ac = mk_auto(60, 8, &["1.2.3.0/24"]);
        assert!(!ac.is_foreign_cached("x.com"));
        ac.mark_foreign("x.com");
        assert!(ac.is_foreign_cached("x.com"), "刚标记应命中");
        std::thread::sleep(std::time::Duration::from_millis(90));
        assert!(!ac.is_foreign_cached("x.com"), "过 TTL 应失效");
    }

    #[test]
    fn auto_classify_cache_cap_bounded() {
        let ac = mk_auto(60_000, 3, &["1.0.0.0/8"]);
        for i in 0..20 {
            ac.mark_foreign(&format!("d{i}.com"));
        }
        assert!(ac.foreign.lock().unwrap().map.len() <= 3, "容量应封顶 (软上限)");
    }

    // ── 过期兜底与负缓存测试 ──

    fn test_a_query(domain: &str, tx: [u8; 2]) -> Vec<u8> {
        let mut q = vec![tx[0], tx[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in domain.split('.') {
            q.push(part.len() as u8);
            q.extend_from_slice(part.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&[0, 1, 0, 1]); // A IN
        q
    }

    fn test_a_response(domain: &str, tx: [u8; 2], ttl: u32, ip: [u8; 4]) -> Vec<u8> {
        let mut r = vec![tx[0], tx[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        for part in domain.split('.') {
            r.push(part.len() as u8);
            r.extend_from_slice(part.as_bytes());
        }
        r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]); // A IN
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]); // ptr to domain, A, IN
        r.extend_from_slice(&ttl.to_be_bytes());
        r.extend_from_slice(&[0, 4, ip[0], ip[1], ip[2], ip[3]]);
        r
    }

    fn test_multi_a_response(domain: &str, tx: [u8; 2], ttl1: u32, ip1: [u8; 4], ttl2: u32, ip2: [u8; 4]) -> Vec<u8> {
        let mut r = vec![tx[0], tx[1], 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        for part in domain.split('.') {
            r.push(part.len() as u8);
            r.extend_from_slice(part.as_bytes());
        }
        r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]); // A IN
        // RR 1
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        r.extend_from_slice(&ttl1.to_be_bytes());
        r.extend_from_slice(&[0, 4, ip1[0], ip1[1], ip1[2], ip1[3]]);
        // RR 2
        r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        r.extend_from_slice(&ttl2.to_be_bytes());
        r.extend_from_slice(&[0, 4, ip2[0], ip2[1], ip2[2], ip2[3]]);
        r
    }

    fn test_nxdomain_soa_response(domain: &str, tx: [u8; 2], soa_ttl: u32, minimum: u32) -> Vec<u8> {
        let mut r = vec![tx[0], tx[1], 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0];
        for part in domain.split('.') {
            r.push(part.len() as u8);
            r.extend_from_slice(part.as_bytes());
        }
        r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]); // A IN
        // Authority RR: SOA (type 6)
        r.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x06, 0x00, 0x01]);
        r.extend_from_slice(&soa_ttl.to_be_bytes());
        r.extend_from_slice(&22u16.to_be_bytes()); // rdlen = 22
        r.push(0); // mname = "."
        r.push(0); // rname = "."
        r.extend_from_slice(&1u32.to_be_bytes()); // serial
        r.extend_from_slice(&7200u32.to_be_bytes()); // refresh
        r.extend_from_slice(&3600u32.to_be_bytes()); // retry
        r.extend_from_slice(&1209600u32.to_be_bytes()); // expire
        r.extend_from_slice(&minimum.to_be_bytes()); // minimum
        r
    }

    fn test_nxdomain_no_soa(domain: &str, tx: [u8; 2]) -> Vec<u8> {
        let mut r = vec![tx[0], tx[1], 0x81, 0x83, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in domain.split('.') {
            r.push(part.len() as u8);
            r.extend_from_slice(part.as_bytes());
        }
        r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]);
        r
    }

    fn test_servfail_response(domain: &str, tx: [u8; 2]) -> Vec<u8> {
        let mut r = vec![tx[0], tx[1], 0x81, 0x82, 0, 1, 0, 0, 0, 0, 0, 0];
        for part in domain.split('.') {
            r.push(part.len() as u8);
            r.extend_from_slice(part.as_bytes());
        }
        r.push(0);
        r.extend_from_slice(&[0, 1, 0, 1]);
        r
    }

    #[test]
    fn test_serve_stale_fallback_and_expiry() {
        let cache = DnsCache::new(10);
        let q = test_a_query("example.com", [1, 1]);
        let resp = test_a_response("example.com", [1, 1], 1, [192, 0, 2, 1]);
        cache.put(ResolvePath::Cn, "example.com", 1, &q, &resp);

        let key = (ResolvePath::Cn, "example.com".to_string(), 1u16, false, false, 3u8);
        let now = Instant::now();

        // 1. 条目已过期 (设为 10 秒前)，但在 STALE_WINDOW (3600s) 内
        {
            let mut m = cache.map.lock().unwrap();
            let entry = m.get_mut(&key).expect("entry 必须存在");
            entry.expiry = now - Duration::from_secs(10);
        }

        // get() 为 None (过期条目在 get 时仅 miss，不删除)
        assert!(cache.get(ResolvePath::Cn, "example.com", 1, &q).is_none(), "过期条目 get 应返回 None");

        // get_stale() 有值且 answer TTL == 30
        let stale = cache.get_stale(ResolvePath::Cn, "example.com", 1, &q).expect("stale 应命中");
        assert_eq!(min_answer_ttl(&stale), Some(STALE_TTL));

        // 2. 超出 STALE_WINDOW (设为 3601 秒前)。Instant 基于开机时长, 刚开机的 CI 机器
        // 减不出 1 小时前 (会 panic), 此时跳过这一段。
        let Some(long_ago) = now.checked_sub(STALE_WINDOW + Duration::from_secs(1)) else {
            return;
        };
        {
            let mut m = cache.map.lock().unwrap();
            let entry = m.get_mut(&key).expect("entry 必须存在");
            entry.expiry = long_ago;
        }

        // 超出 STALE_WINDOW → get_stale 返回 None 且条目已删
        assert!(cache.get_stale(ResolvePath::Cn, "example.com", 1, &q).is_none(), "超窗 get_stale 应返回 None");
        {
            let m = cache.map.lock().unwrap();
            assert!(!m.contains_key(&key), "超窗条目应在 get_stale 时被删除");
        }
    }

    #[test]
    fn cache_isolated_by_resolve_path() {
        // 国内 DNS 的答案 (含负缓存 / 过期兜底) 不得给经隧道解析的查询用, 反之亦然
        let cache = DnsCache::new(10);
        let q = test_a_query("example.com", [1, 1]);
        cache.put(ResolvePath::Cn, "example.com", 1, &q, &test_a_response("example.com", [1, 1], 300, [192, 0, 2, 1]));
        assert!(cache.get(ResolvePath::Cn, "example.com", 1, &q).is_some());
        assert!(cache.get(ResolvePath::Remote, "example.com", 1, &q).is_none(), "cn 答案不得给 remote");

        let nx = test_nxdomain_soa_response("nx.example", [2, 2], 600, 120);
        let qn = test_a_query("nx.example", [2, 2]);
        cache.put(ResolvePath::Cn, "nx.example", 1, &qn, &nx);
        assert!(cache.get(ResolvePath::Remote, "nx.example", 1, &qn).is_none(), "cn 的 NXDOMAIN 不得给 remote");

        {
            let mut m = cache.map.lock().unwrap();
            let key = (ResolvePath::Cn, "example.com".to_string(), 1u16, false, false, 3u8);
            m.get_mut(&key).unwrap().expiry = Instant::now() - Duration::from_secs(10);
        }
        assert!(cache.get_stale(ResolvePath::Remote, "example.com", 1, &q).is_none(), "过期兜底也按路径隔离");
        assert!(cache.get_stale(ResolvePath::Cn, "example.com", 1, &q).is_some());
    }

    #[test]
    fn test_negative_caching() {
        let cache = DnsCache::new(10);
        let q = test_a_query("example.com", [2, 2]);

        // 构造带 SOA (TTL 600, MINIMUM 120) 的 NXDOMAIN → put 后 get 命中, 存的 TTL 是 120
        let nx_soa = test_nxdomain_soa_response("example.com", [2, 2], 600, 120);
        cache.put(ResolvePath::Cn, "example.com", 1, &q, &nx_soa);

        let key = (ResolvePath::Cn, "example.com".to_string(), 1u16, false, false, 3u8);
        {
            let m = cache.map.lock().unwrap();
            let e = m.get(&key).expect("负缓存条目应存在");
            assert!(e.negative, "必须标记为负缓存");
            let rem = e.expiry.saturating_duration_since(Instant::now()).as_secs();
            assert!((119..=120).contains(&rem), "TTL 存的应是 120s");
        }
        let hit = cache.get(ResolvePath::Cn, "example.com", 1, &q).expect("负缓存 get 应命中");
        assert_eq!(hit[3] & 0x0F, 3, "命中响应 RCODE 必须是 NXDOMAIN(3)");

        // MINIMUM 900 / SOA TTL 900 → 封顶 300
        let q_cap = test_a_query("capped.example", [3, 3]);
        let nx_cap = test_nxdomain_soa_response("capped.example", [3, 3], 900, 900);
        cache.put(ResolvePath::Cn, "capped.example", 1, &q_cap, &nx_cap);
        let key_cap = (ResolvePath::Cn, "capped.example".to_string(), 1u16, false, false, 3u8);
        {
            let m = cache.map.lock().unwrap();
            let e = m.get(&key_cap).expect("cap entry 应存在");
            let rem = e.expiry.saturating_duration_since(Instant::now()).as_secs();
            assert!((299..=300).contains(&rem), "TTL 封顶 300s");
        }

        // 无 SOA 的 NXDOMAIN 不缓存
        let q_nosoa = test_a_query("nosoa.example", [4, 4]);
        let nx_nosoa = test_nxdomain_no_soa("nosoa.example", [4, 4]);
        cache.put(ResolvePath::Cn, "nosoa.example", 1, &q_nosoa, &nx_nosoa);
        assert!(cache.get(ResolvePath::Cn, "nosoa.example", 1, &q_nosoa).is_none(), "无 SOA 的 NXDOMAIN 不缓存");

        // SERVFAIL 不缓存
        let q_sf = test_a_query("servfail.example", [5, 5]);
        let sf = test_servfail_response("servfail.example", [5, 5]);
        cache.put(ResolvePath::Cn, "servfail.example", 1, &q_sf, &sf);
        assert!(cache.get(ResolvePath::Cn, "servfail.example", 1, &q_sf).is_none(), "SERVFAIL 不缓存");

        // 负条目 get_stale 返回 None
        {
            let mut m = cache.map.lock().unwrap();
            let e = m.get_mut(&key).unwrap();
            e.expiry = Instant::now() - Duration::from_secs(10);
        }
        assert!(cache.get_stale(ResolvePath::Cn, "example.com", 1, &q).is_none(), "负条目 get_stale 必须返回 None");
    }

    #[test]
    fn test_negative_ttl_truncated_and_malformed() {
        assert_eq!(negative_ttl(&[]), None);
        assert_eq!(negative_ttl(&[0; 11]), None);
        // 头部宣称 nscount=1, 但无体
        assert_eq!(negative_ttl(&[0, 1, 0x81, 0x83, 0, 1, 0, 0, 0, 1, 0, 0]), None);

        let valid = test_nxdomain_soa_response("example.com", [1, 1], 600, 120);
        assert_eq!(negative_ttl(&valid), Some(120));

        // 截断报文逐字节切片
        for len in 12..valid.len() {
            assert_eq!(negative_ttl(&valid[..len]), None);
        }

        // SOA rdlen < 22
        let mut short_rdlen = valid.clone();
        // question len = 12 + 1 + 7 + 1 + 3 + 1 + 4 = 29
        // authority name is ptr at 29..31 (2B)
        // after_name = 31. rdlen_at = 31 + 8 = 39. rdlen bytes at 39, 40.
        short_rdlen[39] = 0;
        short_rdlen[40] = 21; // < 22
        assert_eq!(negative_ttl(&short_rdlen), None);

        // 畸形压缩指针标签 (0x40 保留)
        let mut bad_label = valid.clone();
        bad_label[29] = 0x40;
        assert_eq!(negative_ttl(&bad_label), None);
    }

    #[test]
    fn test_set_answer_ttls_multi_answers() {
        let mut resp = test_multi_a_response(
            "example.com",
            [0x12, 0x34],
            100,
            [192, 0, 2, 1],
            200,
            [192, 0, 2, 2],
        );
        assert_eq!(min_answer_ttl(&resp), Some(100));

        set_answer_ttls(&mut resp, 30);
        assert_eq!(min_answer_ttl(&resp), Some(30));

        // 验证两处 answer 的 TTL 均已改写为 30
        // Question: 12 + 13 + 4 = 29
        // Answer 1: ptr (2B) + type/class (4B) -> TTL at 35..39
        assert_eq!(&resp[35..39], &30u32.to_be_bytes());
        // rdlen=4 (2B) + rdata=4 (4B) -> Answer 1 ends at 35 + 4 + 2 + 4 = 45
        // Answer 2: ptr (2B) + type/class (4B) -> TTL at 51..55
        assert_eq!(&resp[51..55], &30u32.to_be_bytes());

        // 截断报文调用不会 panic
        let mut truncated = resp[..36].to_vec();
        set_answer_ttls(&mut truncated, 30);
    }

    #[test]
    fn test_cache_eviction_stale_window() {
        let cache = DnsCache::new(2);
        let q1 = test_a_query("a.example", [1, 1]);
        let r1 = test_a_response("a.example", [1, 1], 10, [192, 0, 2, 1]);
        let q2 = test_a_query("b.example", [2, 2]);
        let r2 = test_a_response("b.example", [2, 2], 300, [192, 0, 2, 2]);

        cache.put(ResolvePath::Cn, "a.example", 1, &q1, &r1);
        cache.put(ResolvePath::Cn, "b.example", 1, &q2, &r2);

        // a.example 过期 (10s 前, 在 STALE_WINDOW 内)
        let k1 = (ResolvePath::Cn, "a.example".to_string(), 1u16, false, false, 3u8);
        let k2 = (ResolvePath::Cn, "b.example".to_string(), 1u16, false, false, 3u8);
        {
            let mut m = cache.map.lock().unwrap();
            m.get_mut(&k1).unwrap().expiry = Instant::now() - Duration::from_secs(10);
        }

        // 插入第 3 个条目: 容量已满 (2), 但 a.example 仍在 STALE_WINDOW 内未被 retain 清理
        // 仍满时优先弹已过期的 a.example, 保留未过期的 b.example
        let q3 = test_a_query("c.example", [3, 3]);
        let r3 = test_a_response("c.example", [3, 3], 300, [192, 0, 2, 3]);
        cache.put(ResolvePath::Cn, "c.example", 1, &q3, &r3);

        let m = cache.map.lock().unwrap();
        assert_eq!(m.len(), 2);
        assert!(!m.contains_key(&k1), "已过期的 a.example 应被优先淘汰");
        assert!(m.contains_key(&k2), "未过期的 b.example 应保留");
    }

    #[tokio::test]
    async fn test_stale_fallback_helper() {
        let router = Arc::new(crate::router::RouterEngine::new(vec![], "direct".to_string(), "/nonexistent", &std::collections::HashMap::new()).unwrap());
        let cfg: crate::config::Config = serde_json::from_str(r#"{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"routing":{"default_outbound":"direct"}}"#).unwrap();
        let om = Arc::new(crate::proxy::outbound::OutboundManager::new(&cfg).unwrap());
        let state = Arc::new(arc_swap::ArcSwap::from_pointee(crate::config_watcher::CoreState {
            router,
            outbounds: om,
            advanced_dns: None,
            auto_classify: None,
            rate_limiter: Arc::new(crate::proxy::rate_limit::RateLimiter::from_device_profiles(&[])),
        }));
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let fwd = DnsForwarder {
            socket: Some(Arc::new(s)),
            state: state.clone(),
            fake_ip_mapper: None,
            xdp_engine: None,
            cache: Some(Arc::new(DnsCache::new(10))),
            inbound_tag: "dns".into(),
        };

        let q = test_a_query("example.com", [1, 1]);
        let resp = test_a_response("example.com", [1, 1], 1, [192, 0, 2, 1]);
        fwd.cache.as_ref().unwrap().put(ResolvePath::Cn, "example.com", 1, &q, &resp);

        // 1. 上游成功响应 → 原样返回
        let ok_resp = Some(resp.clone());
        let res = fwd.stale_fallback(ResolvePath::Cn, "example.com", 1, &q, ok_resp.clone());
        assert_eq!(res, ok_resp);

        // 2. 上游失败但条目未过期 (仍在正常 TTL 内) → get_stale 返回 None → 原样返回失败
        let sf_resp = Some(test_servfail_response("example.com", [1, 1]));
        let res = fwd.stale_fallback(ResolvePath::Cn, "example.com", 1, &q, sf_resp.clone());
        assert_eq!(res, sf_resp);

        // 3. 条目过期但处于 STALE_WINDOW 内:
        let key = (ResolvePath::Cn, "example.com".to_string(), 1u16, false, false, 3u8);
        {
            let mut m = fwd.cache.as_ref().unwrap().map.lock().unwrap();
            m.get_mut(&key).unwrap().expiry = Instant::now() - Duration::from_secs(10);
        }

        // 上游返回 None → 触发 stale 兜底
        let res = fwd.stale_fallback(ResolvePath::Cn, "example.com", 1, &q, None);
        assert!(res.is_some());
        assert_eq!(min_answer_ttl(res.as_ref().unwrap()), Some(STALE_TTL));

        // 上游返回 SERVFAIL → 触发 stale 兜底
        let res = fwd.stale_fallback(ResolvePath::Cn, "example.com", 1, &q, sf_resp);
        assert!(res.is_some());
        assert_eq!(min_answer_ttl(res.as_ref().unwrap()), Some(STALE_TTL));

        // 4. 当 cache 为 None 时:
        let fwd_no_cache = DnsForwarder {
            socket: fwd.socket.clone(),
            state: fwd.state.clone(),
            fake_ip_mapper: None,
            xdp_engine: None,
            cache: None,
            inbound_tag: "dns".into(),
        };
        assert_eq!(fwd_no_cache.stale_fallback(ResolvePath::Cn, "example.com", 1, &q, None), None);
    }

    async fn make_test_forwarder(cache: Option<Arc<DnsCache>>) -> Arc<DnsForwarder> {
        let router = Arc::new(crate::router::RouterEngine::new(vec![], "direct".to_string(), "/nonexistent", &std::collections::HashMap::new()).unwrap());
        let cfg: crate::config::Config = serde_json::from_str(r#"{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"routing":{"default_outbound":"direct"}}"#).unwrap();
        let om = Arc::new(crate::proxy::outbound::OutboundManager::new(&cfg).unwrap());
        let state = Arc::new(arc_swap::ArcSwap::from_pointee(crate::config_watcher::CoreState {
            router,
            outbounds: om,
            advanced_dns: None,
            auto_classify: None,
            rate_limiter: Arc::new(crate::proxy::rate_limit::RateLimiter::from_device_profiles(&[])),
        }));
        let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        Arc::new(DnsForwarder {
            socket: Some(Arc::new(s)),
            state,
            fake_ip_mapper: None,
            xdp_engine: None,
            cache,
            inbound_tag: "dns".into(),
        })
    }

    #[tokio::test]
    async fn test_query_upstream_stale_early_and_background_refresh() {
        tokio::time::pause();

        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let stale_resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);
        let fresh_resp = test_a_response("example.com", [1, 1], 300, [192, 0, 2, 2]);

        cache.put(ResolvePath::Cn, "example.com", 1, &q, &stale_resp);
        {
            let mut m = cache.map.lock().unwrap();
            for entry in m.values_mut() {
                entry.expiry = Instant::now() - Duration::from_secs(10);
            }
        }

        let fwd_cloned = fwd.clone();
        let q_cloned = q.clone();
        let fresh_cloned = fresh_resp.clone();
        let query_task = tokio::spawn(async move {
            fwd_cloned
                .resolve_cached(
                    ResolvePath::Cn,
                    "example.com",
                    1,
                    &q_cloned,
                    || async move {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                        Some(fresh_cloned)
                    },
                )
                .await
        });

        // 推进 STALE_ANSWER_DELAY (1800ms)
        tokio::time::advance(STALE_ANSWER_DELAY).await;

        // 任务应在约 1.8s 超时并返回 stale 答案 (TTL 改为 STALE_TTL=30, IP 为旧答案 [192, 0, 2, 1])
        let res = query_task.await.unwrap();
        assert!(res.is_some());
        let res_bytes = res.unwrap();
        assert_eq!(min_answer_ttl(&res_bytes), Some(STALE_TTL));
        assert_eq!(first_a_record(&res_bytes), Some(std::net::Ipv4Addr::new(192, 0, 2, 1)));

        // 推进剩余 4s 让后台任务完成
        tokio::time::advance(Duration::from_secs(4)).await;
        tokio::task::yield_now().await;

        // 断言缓存已被刷新, get 能命中新答案 (IP [192, 0, 2, 2])
        let hit = cache.get(ResolvePath::Cn, "example.com", 1, &q);
        assert!(hit.is_some());
        let hit_bytes = hit.unwrap();
        assert_eq!(first_a_record(&hit_bytes), Some(std::net::Ipv4Addr::new(192, 0, 2, 2)));
    }

    #[tokio::test]
    async fn test_query_upstream_stale_immediate_success() {
        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let stale_resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);
        let fresh_resp = test_a_response("example.com", [1, 1], 300, [192, 0, 2, 2]);

        cache.put(ResolvePath::Cn, "example.com", 1, &q, &stale_resp);
        {
            let mut m = cache.map.lock().unwrap();
            for entry in m.values_mut() {
                entry.expiry = Instant::now() - Duration::from_secs(10);
            }
        }

        let fresh_cloned = fresh_resp.clone();
        let res = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                || async move { Some(fresh_cloned) },
            )
            .await;

        assert_eq!(res, Some(fresh_resp.clone()));
        // 缓存也已被更新为新答案
        let hit = cache.get(ResolvePath::Cn, "example.com", 1, &q);
        assert_eq!(hit, Some(fresh_resp));
    }

    #[tokio::test]
    async fn test_query_upstream_stale_immediate_none() {
        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let stale_resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);

        cache.put(ResolvePath::Cn, "example.com", 1, &q, &stale_resp);
        {
            let mut m = cache.map.lock().unwrap();
            for entry in m.values_mut() {
                entry.expiry = Instant::now() - Duration::from_secs(10);
            }
        }

        let res = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                || async move { None },
            )
            .await;

        assert!(res.is_some());
        let res_bytes = res.unwrap();
        // 返回 stale 答案, TTL 改写为 STALE_TTL=30, IP 为旧答案 [192, 0, 2, 1]
        assert_eq!(min_answer_ttl(&res_bytes), Some(STALE_TTL));
        assert_eq!(first_a_record(&res_bytes), Some(std::net::Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[tokio::test]
    async fn test_query_upstream_no_stale_slow_waits() {
        tokio::time::pause();

        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let fresh_resp = test_a_response("example.com", [1, 1], 300, [192, 0, 2, 2]);

        let fwd_cloned = fwd.clone();
        let q_cloned = q.clone();
        let fresh_cloned = fresh_resp.clone();
        let query_task = tokio::spawn(async move {
            fwd_cloned
                .resolve_cached(
                    ResolvePath::Cn,
                    "example.com",
                    1,
                    &q_cloned,
                    || async move {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        Some(fresh_cloned)
                    },
                )
                .await
        });

        // 推进 1800ms
        tokio::time::advance(STALE_ANSWER_DELAY).await;

        // 无 stale 记录时，不会提前返回，query_task 仍在等待
        assert!(!query_task.is_finished());

        // 推进剩余时间让 fut 完成
        tokio::time::advance(Duration::from_millis(1500)).await;

        let res = query_task.await.unwrap();
        assert_eq!(res, Some(fresh_resp.clone()));

        // 缓存写入了新答案
        let hit = cache.get(ResolvePath::Cn, "example.com", 1, &q);
        assert_eq!(hit, Some(fresh_resp));
    }

    #[tokio::test]
    async fn test_query_upstream_cache_disabled() {
        let fwd = make_test_forwarder(None).await;
        let q = test_a_query("example.com", [1, 1]);
        let fresh_resp = test_a_response("example.com", [1, 1], 300, [192, 0, 2, 2]);

        let fresh_cloned = fresh_resp.clone();
        let res = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                || async move { Some(fresh_cloned) },
            )
            .await;
        assert_eq!(res, Some(fresh_resp));

        let res_none = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                || async move { None },
            )
            .await;
        assert_eq!(res_none, None);
    }

    // ── A. 上游失败短期记忆 (RFC 8767 failure recheck timer) 测试 ──

    #[tokio::test]
    async fn test_upstream_failure_recent_memory_skips_query() {
        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let stale_resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);

        cache.put(ResolvePath::Cn, "example.com", 1, &q, &stale_resp);
        let now = Instant::now();
        {
            let mut m = cache.map.lock().unwrap();
            for entry in m.values_mut() {
                entry.expiry = now - Duration::from_secs(10); // 过期 10s, 在 STALE_WINDOW 内
                entry.failed_at = Some(now - Duration::from_secs(5)); // 5s 前失败, 在 30s 内
            }
        }

        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_cloned = called.clone();

        let res = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                || {
                    called_cloned.store(true, std::sync::atomic::Ordering::SeqCst);
                    async move {
                        Some(test_a_response("example.com", [1, 1], 300, [192, 0, 2, 2]))
                    }
                },
            )
            .await;

        assert!(!called.load(std::sync::atomic::Ordering::SeqCst), "30s 内失败过, fut / make_fut 不得被调用");
        assert!(res.is_some());
        let res_bytes = res.unwrap();
        assert_eq!(min_answer_ttl(&res_bytes), Some(STALE_TTL));
        assert_eq!(first_a_record(&res_bytes), Some(std::net::Ipv4Addr::new(192, 0, 2, 1)));
    }

    #[tokio::test]
    async fn test_upstream_failure_expired_memory_queries_upstream() {
        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let stale_resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);
        let fresh_resp = test_a_response("example.com", [1, 1], 300, [192, 0, 2, 2]);

        cache.put(ResolvePath::Cn, "example.com", 1, &q, &stale_resp);
        let now = Instant::now();
        {
            let mut m = cache.map.lock().unwrap();
            for entry in m.values_mut() {
                entry.expiry = now - Duration::from_secs(10); // 过期 10s
                entry.failed_at = Some(now - Duration::from_secs(35)); // 35s 前失败, 超出 30s
            }
        }

        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_cloned = called.clone();
        let fresh_cloned = fresh_resp.clone();

        let res = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                || {
                    called_cloned.store(true, std::sync::atomic::Ordering::SeqCst);
                    let fresh = fresh_cloned.clone();
                    async move { Some(fresh) }
                },
            )
            .await;

        assert!(called.load(std::sync::atomic::Ordering::SeqCst), "超出 30s 必须正常查上游");
        assert_eq!(res, Some(fresh_resp.clone()));
        // 缓存也已被更新并清除了 failed_at
        let m = cache.map.lock().unwrap();
        let entry = m.values().next().unwrap();
        assert!(entry.failed_at.is_none());
    }

    #[tokio::test]
    async fn test_upstream_failure_marks_and_put_clears() {
        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let stale_resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);
        cache.put(ResolvePath::Cn, "example.com", 1, &q, &stale_resp);

        // 先确保初始 failed_at 为 None
        {
            let m = cache.map.lock().unwrap();
            assert!(m.values().next().unwrap().failed_at.is_none());
        }

        // 让条目过期
        {
            let mut m = cache.map.lock().unwrap();
            for entry in m.values_mut() {
                entry.expiry = Instant::now() - Duration::from_secs(10);
            }
        }

        // 查上游失败 (返回 None)
        let res = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                || async move { None },
            )
            .await;

        // 回退了 stale 兜底
        assert!(res.is_some());
        // 条目被标上了 failed_at
        {
            let m = cache.map.lock().unwrap();
            let entry = m.values().next().unwrap();
            assert!(entry.failed_at.is_some());
        }

        // 之后 put 新响应, 成功清除 failed_at
        let fresh_resp = test_a_response("example.com", [1, 1], 300, [192, 0, 2, 2]);
        cache.put(ResolvePath::Cn, "example.com", 1, &q, &fresh_resp);
        {
            let m = cache.map.lock().unwrap();
            let entry = m.values().next().unwrap();
            assert!(entry.failed_at.is_none());
        }
    }

    // ── B. 临期预刷新 (prefetch) 测试 ──

    #[tokio::test]
    async fn test_prefetch_near_expiry_triggers_background_refresh() {
        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let old_resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);
        let new_resp = test_a_response("example.com", [1, 1], 300, [192, 0, 2, 2]);

        cache.put(ResolvePath::Cn, "example.com", 1, &q, &old_resp);
        // 原始 TTL = 100s, 剩余 10s (<= 10%)
        let now = Instant::now();
        {
            let mut m = cache.map.lock().unwrap();
            let entry = m.values_mut().next().unwrap();
            entry.ttl = Duration::from_secs(100);
            entry.expiry = now + Duration::from_secs(10);
            assert!(!entry.prefetching);
        }

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let started_tx = Arc::new(std::sync::Mutex::new(Some(started_tx)));
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let release_rx = Arc::new(std::sync::Mutex::new(Some(release_rx)));

        let new_cloned = new_resp.clone();
        let call_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let call_count_cloned = call_count.clone();

        // 第一次命中: 触发预刷新
        let hit = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                move || {
                    call_count_cloned.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let started_tx = started_tx.clone();
                    let release_rx = release_rx.clone();
                    let new = new_cloned.clone();
                    async move {
                        if let Some(tx) = started_tx.lock().unwrap().take() {
                            let _ = tx.send(());
                        }
                        let rx = release_rx.lock().unwrap().take();
                        if let Some(rx) = rx {
                            let _ = rx.await;
                        }
                        Some(new)
                    }
                },
            )
            .await;

        // 立刻返回命中旧答案
        assert_eq!(hit, Some(old_resp.clone()));

        // 等待后台任务开始执行
        started_rx.await.unwrap();
        assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 验证处于 prefetching 状态
        {
            let m = cache.map.lock().unwrap();
            let entry = m.values().next().unwrap();
            assert!(entry.prefetching);
        }

        // 第二次查询: prefetching == true, 不应重复触发预刷新
        let hit2 = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                {
                    let count = call_count.clone();
                    move || {
                        count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        async move { None }
                    }
                },
            )
            .await;
        assert_eq!(hit2, Some(old_resp));
        assert_eq!(call_count.load(std::sync::atomic::Ordering::SeqCst), 1, "prefetching 中不得重复触发");

        // 释放后台任务继续执行并完成 put
        let _ = release_tx.send(());
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let m = cache.map.lock().unwrap();
            let entry = m.values().next().unwrap();
            if !entry.prefetching && entry.response == new_resp {
                break;
            }
        }

        {
            let m = cache.map.lock().unwrap();
            let entry = m.values().next().unwrap();
            assert!(!entry.prefetching, "完成后 prefetching 应复位为 false");
            assert_eq!(entry.response, new_resp, "缓存应更新为新答案");
        }
    }

    #[tokio::test]
    async fn test_prefetch_conditions_not_met() {
        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);

        // 1. 剩余 > 10%: TTL=100s, 剩余 50s
        cache.put(ResolvePath::Cn, "example.com", 1, &q, &resp);
        let now = Instant::now();
        {
            let mut m = cache.map.lock().unwrap();
            let entry = m.values_mut().next().unwrap();
            entry.ttl = Duration::from_secs(100);
            entry.expiry = now + Duration::from_secs(50);
        }
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_cloned = called.clone();
        let hit = fwd
            .resolve_cached(ResolvePath::Cn, "example.com", 1, &q, || {
                called_cloned.store(true, std::sync::atomic::Ordering::SeqCst);
                async move { None }
            })
            .await;
        assert_eq!(hit, Some(resp.clone()));
        assert!(!called.load(std::sync::atomic::Ordering::SeqCst), "剩余 > 10% 不得预刷新");

        // 2. 原始 TTL < 10s: TTL=9s, 剩余 0.5s (<= 10%)
        {
            let mut m = cache.map.lock().unwrap();
            let entry = m.values_mut().next().unwrap();
            entry.ttl = Duration::from_secs(9);
            entry.expiry = now + Duration::from_millis(500);
        }
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_cloned = called.clone();
        let hit = fwd
            .resolve_cached(ResolvePath::Cn, "example.com", 1, &q, || {
                called_cloned.store(true, std::sync::atomic::Ordering::SeqCst);
                async move { None }
            })
            .await;
        assert_eq!(hit, Some(resp.clone()));
        assert!(!called.load(std::sync::atomic::Ordering::SeqCst), "TTL < 10s 不得预刷新");

        // 3. 负条目不预刷新: 即使 TTL >= 10s 且剩余 <= 10%
        let q_neg = test_a_query("neg.example", [2, 2]);
        let neg_resp = test_nxdomain_soa_response("neg.example", [2, 2], 60, 60);
        cache.put(ResolvePath::Cn, "neg.example", 1, &q_neg, &neg_resp);
        {
            let mut m = cache.map.lock().unwrap();
            let key = (ResolvePath::Cn, "neg.example".to_string(), 1u16, false, false, 3u8);
            let entry = m.get_mut(&key).unwrap();
            assert!(entry.negative);
            entry.ttl = Duration::from_secs(60);
            entry.expiry = now + Duration::from_secs(5); // <= 10%
        }
        let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let called_cloned = called.clone();
        let hit = fwd
            .resolve_cached(ResolvePath::Cn, "neg.example", 1, &q_neg, || {
                called_cloned.store(true, std::sync::atomic::Ordering::SeqCst);
                async move { None }
            })
            .await;
        assert!(hit.is_some());
        assert!(!called.load(std::sync::atomic::Ordering::SeqCst), "负条目不得预刷新");
    }

    #[tokio::test]
    async fn test_prefetch_failure_resets_prefetching() {
        let cache = Arc::new(DnsCache::new(10));
        let fwd = make_test_forwarder(Some(cache.clone())).await;

        let q = test_a_query("example.com", [1, 1]);
        let old_resp = test_a_response("example.com", [1, 1], 100, [192, 0, 2, 1]);

        cache.put(ResolvePath::Cn, "example.com", 1, &q, &old_resp);
        let now = Instant::now();
        {
            let mut m = cache.map.lock().unwrap();
            let entry = m.values_mut().next().unwrap();
            entry.ttl = Duration::from_secs(100);
            entry.expiry = now + Duration::from_secs(10);
            assert!(!entry.prefetching);
        }

        // 后台任务返回 None (失败)
        let hit = fwd
            .resolve_cached(
                ResolvePath::Cn,
                "example.com",
                1,
                &q,
                || async move { None },
            )
            .await;
        assert_eq!(hit, Some(old_resp));

        // 等待后台任务失败完成 (复位 prefetching)
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(10)).await;
            let m = cache.map.lock().unwrap();
            let entry = m.values().next().unwrap();
            if !entry.prefetching && entry.failed_at.is_some() {
                break;
            }
        }
        {
            let m = cache.map.lock().unwrap();
            let entry = m.values().next().unwrap();
            assert!(!entry.prefetching, "失败后 prefetching 必须复位");
            assert!(entry.failed_at.is_some(), "失败后必须标上 failed_at");
        }
    }

    // ── P0-08 / P1-12 / P2 回归测试 ────────────────────────────────────────────

    /// 构造带指定 advanced_dns / auto_classify 的 CoreState (default 出站为 direct)。
    fn mk_dns_state(
        adv: Option<crate::config::AdvancedDnsConfig>,
        auto: Option<Arc<AutoClassify>>,
        default_outbound: &str,
    ) -> Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>> {
        let router = Arc::new(crate::router::RouterEngine::new(
            vec![],
            default_outbound.to_string(),
            "/nonexistent",
            &std::collections::HashMap::new(),
        ).unwrap());
        let cfg: crate::config::Config = serde_json::from_str(&format!(
            r#"{{"inbounds":[],"outbounds":[{{"type":"direct","tag":"direct"}}],"routing":{{"default_outbound":"{default_outbound}"}}}}"#
        ))
        .unwrap();
        let om = Arc::new(crate::proxy::outbound::OutboundManager::new(&cfg).unwrap());
        Arc::new(arc_swap::ArcSwap::from_pointee(crate::config_watcher::CoreState {
            router,
            outbounds: om,
            advanced_dns: adv,
            auto_classify: auto,
            rate_limiter: Arc::new(crate::proxy::rate_limit::RateLimiter::from_device_profiles(&[])),
        }))
    }

    /// 一条 `server: remote` 的 DNS 规则 (匹配 domain_suffix)。
    fn mk_remote_dns_rule(domain_suffix: &str) -> crate::config::CompiledDnsRule {
        crate::config::CompiledDnsRule {
            matcher: crate::dns::domain_match::DomainMatcher::from_ruleset(
                &crate::config::DomainRuleSet {
                    domain_suffix: vec![domain_suffix.to_string()],
                    ..Default::default()
                },
            ),
            action: crate::config::DnsRuleAction::Resolve,
            server: crate::config::DnsServer::Remote,
            host_ips: vec![],
        }
    }

    fn mk_test_forwarder_for_state(state: Arc<arc_swap::ArcSwap<crate::config_watcher::CoreState>>) -> Arc<DnsForwarder> {
        Arc::new(DnsForwarder {
            socket: None,
            state,
            fake_ip_mapper: None,
            xdp_engine: None,
            cache: None,
            inbound_tag: "dns".into(),
        })
    }

    #[tokio::test]
    async fn resolve_remote_rule_fail_closed_servfail_when_default_not_mirage() {
        // P0-08: default 出站是 direct (非 Mirage 隧道) → `server: remote` 规则必须
        // fail-closed 回 SERVFAIL, 绝不静默降级 cn 解析 (明文 DNS 泄露)。
        let mut adv: crate::config::AdvancedDnsConfig = serde_json::from_str(r#"{"rules":[]}"#).unwrap();
        adv.cached_dns_rules = vec![mk_remote_dns_rule("remote.test")];
        let state = mk_dns_state(Some(adv), None, "direct");
        let fwd = mk_test_forwarder_for_state(state);

        let q = test_a_query("app.remote.test", [7, 7]);
        let resp = fwd.process_query(&q).await.expect("fail-closed 也必须应答");
        assert_eq!(resp[2] & 0x80, 0x80, "QR=1");
        assert_eq!(resp[3] & 0x0F, 2, "必须 SERVFAIL(2), 不得 NXDOMAIN(3)/NOERROR(0)");
        assert_eq!(resp[3] & 0x80, 0x80, "RA=1");
    }

    #[tokio::test]
    async fn cn_learned_does_not_override_explicit_remote_rule() {
        // P0-08: 域名已被学习为 cn_learned, 但规则显式 `server: remote` → 不得降级
        // ResolveCn; default 非 Mirage 时仍 fail-closed SERVFAIL。
        let ac = Arc::new(mk_auto(3_600_000, 100, &["0.0.0.0/0"]));
        ac.mark_cn_learned("app.remote.test");
        assert!(ac.is_cn_learned("app.remote.test"), "前置: 域名应在 cn_learned 表中");

        let mut adv: crate::config::AdvancedDnsConfig = serde_json::from_str(r#"{"rules":[]}"#).unwrap();
        adv.cached_dns_rules = vec![mk_remote_dns_rule("remote.test")];
        let state = mk_dns_state(Some(adv), Some(ac), "direct");
        let fwd = mk_test_forwarder_for_state(state);

        let q = test_a_query("app.remote.test", [8, 8]);
        let resp = fwd.process_query(&q).await.expect("fail-closed 也必须应答");
        assert_eq!(resp[3] & 0x0F, 2, "显式 remote 规则不得被 cn_learned 降级 (应 SERVFAIL)");
    }

    #[test]
    fn extract_domain_rejects_truncated_and_compressed() {
        // P1-12: 正常查询 → Some
        let q = test_a_query("example.com", [1, 1]);
        assert_eq!(extract_domain(&q).as_deref(), Some("example.com"));

        // label 截断 (声称 3 字节只剩 2 字节) → None, 绝不返回截断前缀
        let mut trunc = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        trunc.push(7);
        trunc.extend_from_slice(b"example");
        trunc.push(3);
        trunc.extend_from_slice(b"co");
        assert_eq!(extract_domain(&trunc), None, "label 截断必须拒绝");

        // 缺失根终结符 0x00 (label 全完整但无终结) → None
        let mut no_root = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        no_root.push(7);
        no_root.extend_from_slice(b"example");
        no_root.push(3);
        no_root.extend_from_slice(b"com");
        assert_eq!(extract_domain(&no_root), None, "缺根终结符必须拒绝");

        // 问题段压缩指针 → None
        let mut comp = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        comp.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01]);
        assert_eq!(extract_domain(&comp), None, "压缩指针必须拒绝");

        // 仅根 (空名) → None
        let mut root_only = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        root_only.push(0);
        root_only.extend_from_slice(&[0, 1, 0, 1]);
        assert_eq!(extract_domain(&root_only), None, "空名必须拒绝");
    }

    #[test]
    fn wellformed_query_rejects_response_opcode_and_truncated() {
        // P1-12: QR=1 / Opcode≠0 / 截断 / QDCOUNT≠1 全部拒绝
        let q = test_a_query("example.com", [1, 1]);
        assert!(is_wellformed_query(&q), "正常查询应合法");

        let mut resp = q.clone();
        resp[2] |= 0x80; // QR=1
        assert!(!is_wellformed_query(&resp), "QR=1 响应不得进解析路径");

        let mut op = q.clone();
        op[2] |= 0x08; // Opcode=1 (status/非 QUERY)
        assert!(!is_wellformed_query(&op), "Opcode≠0 必须拒绝");

        let trunc = q[..q.len() - 4].to_vec(); // 切掉 QTYPE+QCLASS
        assert!(!is_wellformed_query(&trunc), "QTYPE/QCLASS 截断必须拒绝");

        assert!(!is_wellformed_query(&q[..11]), "不足 12B 报头必须拒绝");

        let mut zero = q.clone();
        zero[4] = 0;
        zero[5] = 0;
        assert!(!is_wellformed_query(&zero), "QDCOUNT=0 必须拒绝");

        let mut two = q.clone();
        two[4] = 0;
        two[5] = 2;
        assert!(!is_wellformed_query(&two), "QDCOUNT=2 必须拒绝");
    }

    #[test]
    fn tunnel_target_header_brackets_ipv6_and_guards_length() {
        // P1-12: IPv6 字面量必须加方括号 (join_host_port)
        let hdr = tunnel_target_header("::1", 53).expect("合法 target");
        let target = String::from_utf8(hdr[2..].to_vec()).unwrap();
        assert_eq!(target, "[::1]:53");
        assert_eq!(u16::from_be_bytes([hdr[0], hdr[1]]) as usize, target.len(), "长度前缀一致");

        let hdr = tunnel_target_header("2606:4700:4700::1111", 53).unwrap();
        assert_eq!(&hdr[2..], b"[2606:4700:4700::1111]:53");

        // v4/域名原样拼
        let hdr = tunnel_target_header("dns.google", 53).unwrap();
        assert_eq!(&hdr[2..], b"dns.google:53");
        let hdr = tunnel_target_header("203.0.113.53", 53).unwrap();
        assert_eq!(&hdr[2..], b"203.0.113.53:53");

        // target 超 u16::MAX → None (防静默截断)
        let long = "a".repeat(u16::MAX as usize);
        assert!(tunnel_target_header(&long, 53).is_none(), "超 u16::MAX 必须拒绝");
    }

    #[test]
    fn synthetic_responses_set_ra_and_clear_aa_tc() {
        // P2: 合成响应置 RA=1、清 AA/TC (即使查询头带 TC 也清)
        let q = test_a_query("example.com", [1, 1]);
        let mut q_tc = q.clone();
        q_tc[2] |= 0x02;
        for (name, resp) in [
            ("nxdomain", make_nxdomain(&q_tc)),
            ("fake_ip", make_fake_ip_response(&q_tc, [198, 51, 100, 1].into()).unwrap()),
            ("aaaa", make_aaaa_response(&q_tc, std::net::Ipv6Addr::LOCALHOST).unwrap()),
            ("empty", make_empty_response(&q_tc).unwrap()),
            ("servfail", make_servfail(&q_tc).unwrap()),
        ] {
            assert_eq!(resp[2] & 0x80, 0x80, "{name}: QR=1");
            assert_eq!(resp[2] & 0x0C, 0, "{name}: AA/TC 必须清零");
            assert_eq!(resp[3] & 0x80, 0x80, "{name}: RA=1");
        }
        assert_eq!(make_servfail(&q).unwrap()[3] & 0x0F, 2, "SERVFAIL rcode");
        assert_eq!(make_nxdomain(&q)[3] & 0x0F, 3, "NXDOMAIN rcode (仅 Block)");
        assert_eq!(make_fake_ip_response(&q, [198, 51, 100, 1].into()).unwrap()[3] & 0x0F, 0, "fake-IP NOERROR");
        assert!(make_servfail(&q[..11]).is_none(), "畸形查询不回 SERVFAIL");
    }

    #[test]
    fn fake_ip_ttl_aligned_to_60s() {
        // P2: Fake-IP TTL 对齐 60s (ebpf-src/dns_xdp.c 同值, 避免 1s 查询风暴)
        let q = test_a_query("example.com", [1, 1]);
        let r = make_fake_ip_response(&q, [198, 51, 100, 1].into()).unwrap();
        let ans = &r[question_end(&q)..];
        assert_eq!(&ans[0..2], &[0xC0, 0x0C], "owner = ptr 问题名");
        assert_eq!(u16::from_be_bytes([ans[2], ans[3]]), 1, "TYPE=A");
        let ttl = u32::from_be_bytes([ans[6], ans[7], ans[8], ans[9]]);
        assert_eq!(ttl, 60, "TTL=60s 与 XDP 对齐");
    }

    #[test]
    fn response_matches_rejects_txid_mismatch_and_non_response() {
        // P0-08: response_matches 是隧道/UDP 回包的统一验收门, 锁死其拒绝面
        let q = test_a_query("example.com", [1, 1]);
        let r = test_a_response("example.com", [1, 1], 300, [198, 51, 100, 1]);
        assert!(response_matches(&q, &r), "tx_id + 问题段匹配应接受");

        let mut bad_tx = r.clone();
        bad_tx[0] ^= 0xFF; // tx_id 不匹配
        assert!(!response_matches(&q, &bad_tx), "tx_id 不匹配必须拒");

        let mut not_resp = r.clone();
        not_resp[2] &= 0x7F; // QR=0: 不是响应
        assert!(!response_matches(&q, &not_resp), "QR=0 必须拒");

        assert!(!response_matches(&q, &r[..11]), "响应不足 12B 必须拒");
        assert!(!response_matches(&q[..11], &r), "请求不足 12B 必须拒");

        let other = test_a_response("other.test", [1, 1], 300, [198, 51, 100, 1]);
        assert!(!response_matches(&q, &other), "问题段不一致必须拒");
    }
}
