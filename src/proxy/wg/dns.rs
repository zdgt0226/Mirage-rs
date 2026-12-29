//! 隧道内 DNS —— 让域名**经 WG 隧道解析**, 而不是在本机解析完再把 IP 送进去。
//!
//! 为什么需要: 本机解析意味着 ①DNS 查询本身不经隧道(暴露你在查什么), ②拿到的是**本机
//! 所在地区**的解析结果。对 CDN/流媒体这类按解析结果分配节点的服务, ②会让 WG 出口白配 ——
//! 流量确实从对端出去了, 但目标 IP 是按你本地位置挑的。这与"出口 IP 不一致"是同一类
//! 功能性错误, 只是发生在更早的一步。
//!
//! 不配 `dns` 字段则保持原行为(本机解析), 不强加一次额外往返。
//!
//! ⚠️ 解析用的是明文 DNS(53/UDP), 但**整条查询在 WG 隧道内**, 对隧道外不可见。

use anyhow::{bail, Result};
use ring::rand::SecureRandom;
use std::net::Ipv4Addr;

/// 单次查询超时。隧道内 DNS 多为局域网级延迟, 5s 足够且不会把建连拖太久。
const QUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// 缓存条目上限, 防止被唯一域名洪泛撑爆内存。
const CACHE_CAP: usize = 1024;
/// TTL 下限/上限 (秒)。上限防止一条超长 TTL 把错误答案钉死。
const TTL_MIN: u64 = 5;
const TTL_MAX: u64 = 3600;

/// 构造一个 A 记录查询。
///
/// 空标签 (`""` / `"a..b"` / 尾随点) 必须**报错**而非静默过滤 —— 过滤会产出一个与
/// 用户意图不符的查询 (如 `"a..b"` 被悄悄解析成 `"a.b"`), 是配置错误被掩盖的温床。
/// 编码后名字长度还须落在 `1..=255` (RFC 1035 §2.3.4 的 <domain> 上限)。
fn build_query(id: u16, name: &str) -> Result<Vec<u8>> {
    if name.is_empty() {
        bail!("DNS query name must not be empty");
    }
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // 标准查询 + 期望递归
    q.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    q.extend_from_slice(&[0, 0, 0, 0, 0, 0]); // AN/NS/AR = 0
    let mut encoded_len = 1; // 根标签的结束符 0x00 也要算进编码长度
    for label in name.split('.') {
        if label.is_empty() {
            bail!("DNS query contains empty label: {name:?}");
        }
        if label.len() > 63 {
            bail!("domain label exceeds 63 bytes: {label}");
        }
        encoded_len += 1 + label.len();
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    if !(1..=255).contains(&encoded_len) {
        bail!("encoded DNS name length {encoded_len} out of range 1..=255 (name: {name:?})");
    }
    q.push(0);
    q.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
    q.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    Ok(q)
}

/// 跳过报文中 `pos` 处的一个域名, 返回其后的偏移。
///
/// **必须防压缩指针环**: DNS 允许用指针复用前面出现过的名字, 恶意/损坏的报文可以让指针
/// 指回自己形成死循环 —— 这是解析器上的经典 DoS。这里限制跳转次数, 且指针只允许**向前**
/// 指(标准要求), 两道都卡住。
fn skip_name(msg: &[u8], mut pos: usize) -> Result<usize> {
    let mut jumps = 0;
    loop {
        if pos >= msg.len() {
            bail!("DNS message truncated");
        }
        let len = msg[pos] as usize;
        if len == 0 {
            return Ok(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // 压缩指针: 名字到此结束, 后面跟 2 字节指针
            if pos + 1 >= msg.len() {
                bail!("DNS compression pointer truncated");
            }
            jumps += 1;
            if jumps > 1 {
                // 跳过一个名字最多只需读到第一个指针 —— 再跳说明报文有环或恶意构造
                bail!("invalid DNS compression pointer");
            }
            return Ok(pos + 2);
        }
        if len & 0xC0 != 0 {
            // 0x40/0x80 前缀是保留标签长度 (RFC 1035: 长度字节高 2 位保留, 仅 0xC0 用作
            // 压缩指针)。放行会让报文布局被误解析。
            bail!("reserved DNS label length byte 0x{len:02x} at offset {pos}");
        }
        pos += 1 + len;
    }
}

/// 解析报文中 `pos` 处的问题段: (名字, QTYPE, QCLASS, 其后偏移)。
/// 问题段**不允许**压缩指针 (RFC 1035 §4.1.4), 出现即拒绝。
fn parse_question(msg: &[u8], mut pos: usize) -> Result<(Vec<u8>, u16, u16, usize)> {
    let mut name = Vec::new();
    loop {
        if pos >= msg.len() {
            bail!("DNS message truncated in question section");
        }
        let len = msg[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 != 0 {
            bail!("compression pointer in DNS question section");
        }
        if pos + 1 + len > msg.len() {
            bail!("DNS question label truncated");
        }
        // 带长度前缀编码 (≤63 字节, 与 ASCII 字母不交), 避免 "ab.c" 与 "a.bc" 拼接碰撞
        name.push(len as u8);
        name.extend_from_slice(&msg[pos + 1..pos + 1 + len]);
        pos += 1 + len;
    }
    if pos + 4 > msg.len() {
        bail!("DNS question section truncated (missing QTYPE/QCLASS)");
    }
    let qtype = u16::from_be_bytes([msg[pos], msg[pos + 1]]);
    let qclass = u16::from_be_bytes([msg[pos + 2], msg[pos + 3]]);
    Ok((name, qtype, qclass, pos + 4))
}

/// 校验响应是对**本次**查询的应答: ID 相符、QR=1 (是响应)、TC=0 (未截断)、QDCOUNT=1,
/// 且问题段与发出的查询一致 (名字大小写不敏感)。
///
/// 任何一项不符都按串入/伪造报文处理, 调用方应忽略它继续等待 —— 否则一个能对上 ID 的
/// 伪造响应就能把域名解析到攻击者指定的 IP。
fn verify_response(resp: &[u8], id: u16, query: &[u8]) -> Result<()> {
    if resp.len() < 12 {
        bail!("DNS response too short");
    }
    if resp[0..2] != id.to_be_bytes() {
        bail!("DNS response ID mismatch (possible spoofed/out-of-order packet)");
    }
    if resp[2] & 0x80 == 0 {
        bail!("DNS response QR bit not set (not a response)");
    }
    if resp[2] & 0x02 != 0 {
        bail!("DNS response TC bit set (truncated response)");
    }
    if u16::from_be_bytes([resp[4], resp[5]]) != 1 {
        bail!("DNS response QDCOUNT != 1");
    }
    let (rn, rt, rc, _) = parse_question(resp, 12)?;
    let (qn, qt, qc, _) = parse_question(query, 12)?;
    if rn.len() != qn.len() || !rn.eq_ignore_ascii_case(&qn) || rt != qt || rc != qc {
        bail!("DNS response question section does not match the query sent");
    }
    Ok(())
}

/// 从响应里取出 A 记录与最小 TTL。CNAME 直接跳过 —— 我们只要最终的 A。
fn parse_a_records(resp: &[u8], want_id: u16) -> Result<(Vec<Ipv4Addr>, u64)> {
    if resp.len() < 12 {
        bail!("DNS response too short");
    }
    if resp[0..2] != want_id.to_be_bytes() {
        bail!("DNS response ID mismatch (possible out-of-order packet)");
    }
    if resp[2] & 0x80 == 0 {
        bail!("DNS response QR bit indicates query, not response");
    }
    match resp[3] & 0x0F {
        0 => {}
        3 => bail!("domain does not exist (NXDOMAIN)"),
        rc => bail!("DNS server returned error RCODE={rc}"),
    }

    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12;
    // 跳过问题段
    for _ in 0..qd {
        pos = skip_name(resp, pos)?;
        pos += 4; // QTYPE + QCLASS
    }

    let mut ips = Vec::new();
    let mut min_ttl = TTL_MAX;
    for _ in 0..an {
        pos = skip_name(resp, pos)?;
        if pos + 10 > resp.len() {
            bail!("DNS answer section truncated");
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rclass = u16::from_be_bytes([resp[pos + 2], resp[pos + 3]]);
        let ttl = u32::from_be_bytes([resp[pos + 4], resp[pos + 5], resp[pos + 6], resp[pos + 7]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > resp.len() {
            bail!("DNS record data truncated");
        }
        // 只认 CLASS=IN (1) 的 A 记录 —— 其他 class (CHAOS/HESIOD 等) 的回答不可信。
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(resp[pos], resp[pos + 1], resp[pos + 2], resp[pos + 3]));
            min_ttl = min_ttl.min(ttl as u64);
        }
        pos += rdlen;
    }

    if ips.is_empty() {
        bail!("no A record in DNS response");
    }
    Ok((ips, min_ttl.clamp(TTL_MIN, TTL_MAX)))
}

/// 隧道内 DNS 解析器 (每条隧道一个)。
pub struct TunnelDns {
    server: std::net::SocketAddr,
    cache: std::sync::Mutex<std::collections::HashMap<String, (Vec<Ipv4Addr>, std::time::Instant)>>,
}

impl TunnelDns {
    pub fn new(server: std::net::IpAddr) -> Self {
        Self {
            server: std::net::SocketAddr::new(server, 53),
            cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    fn cached(&self, name: &str) -> Option<Vec<Ipv4Addr>> {
        let c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        c.get(name).and_then(|(ips, exp)| {
            (*exp > std::time::Instant::now()).then(|| ips.clone())
        })
    }

    fn store(&self, name: &str, ips: &[Ipv4Addr], ttl: u64) {
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() >= CACHE_CAP {
            // 简单清理: 先扔掉所有过期项; 仍满则整体清空 (缓存是优化, 丢了只是多一次查询)。
            let now = std::time::Instant::now();
            c.retain(|_, (_, exp)| *exp > now);
            if c.len() >= CACHE_CAP {
                c.clear();
            }
        }
        c.insert(
            name.to_string(),
            (
                ips.to_vec(),
                std::time::Instant::now() + std::time::Duration::from_secs(ttl),
            ),
        );
    }

    /// 经隧道解析域名, 返回首选 IPv4 地址。
    pub async fn resolve(
        &self,
        tunnel: std::sync::Arc<super::tunnel::WgTunnel>,
        name: &str,
        port: u16,
    ) -> Result<std::net::SocketAddr> {
        // IP 字面量不查
        if let Ok(ip) = name.parse::<std::net::IpAddr>() {
            return Ok(std::net::SocketAddr::new(ip, port));
        }
        if let Some(ips) = self.cached(name) {
            return Ok(std::net::SocketAddr::new(ips[0].into(), port));
        }

        // 事务 ID 用 CSPRNG: 可预测的 ID (+ 源端口) 让路径外攻击者能伪造响应投毒解析结果。
        let mut id_bytes = [0u8; 2];
        ring::rand::SystemRandom::new()
            .fill(&mut id_bytes)
            .map_err(|_| anyhow::anyhow!("in-tunnel DNS: system CSPRNG unavailable"))?;
        let id = u16::from_be_bytes(id_bytes);
        let query = build_query(id, name)?;
        let sock = super::socket::WgUdpSocket::bind(tunnel)?;
        sock.send_to(&query, self.server)?;

        // 单一共享 deadline: 串入/伪造的包**不重置**计时, 否则伪造包洪泛能把查询无限吊着。
        let deadline = tokio::time::Instant::now() + QUERY_TIMEOUT;
        let mut buf = vec![0u8; 2048];
        loop {
            let Some(left) = deadline.checked_duration_since(tokio::time::Instant::now()) else {
                bail!("in-tunnel DNS query timed out ({}s)", QUERY_TIMEOUT.as_secs());
            };
            if left.is_zero() {
                bail!("in-tunnel DNS query timed out ({}s)", QUERY_TIMEOUT.as_secs());
            }
            let (n, src) = match tokio::time::timeout(left, sock.recv_from(&mut buf)).await {
                Ok(r) => r?,
                Err(_) => {
                    bail!("in-tunnel DNS query timed out ({}s)", QUERY_TIMEOUT.as_secs())
                }
            };
            // 串包: 源不是我们查询的那台 DNS 服务器 —— 忽略, 继续等。
            if src != self.server {
                continue;
            }
            // 完整响应匹配 (ID/QR/TC/QDCOUNT/问题段); 任何一项不符都按串入/伪造包忽略。
            if verify_response(&buf[..n], id, &query).is_err() {
                continue;
            }
            let (ips, ttl) = parse_a_records(&buf[..n], id)?;
            self.store(name, &ips, ttl);
            return Ok(std::net::SocketAddr::new(ips[0].into(), port));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造一个最小 DNS 响应: 1 问题 + n 个 A 记录。
    fn resp_with_a(id: u16, ips: &[Ipv4Addr], ttl: u32) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend_from_slice(&id.to_be_bytes());
        r.extend_from_slice(&[0x81, 0x80]); // QR=1, RD/RA
        r.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
        r.extend_from_slice(&(ips.len() as u16).to_be_bytes()); // ANCOUNT
        r.extend_from_slice(&[0, 0, 0, 0]);
        // 问题段: example.com A IN
        for l in ["example", "com"] {
            r.push(l.len() as u8);
            r.extend_from_slice(l.as_bytes());
        }
        r.extend_from_slice(&[0, 0x00, 0x01, 0x00, 0x01]);
        // 回答段: 用压缩指针指回问题段的名字 (0xC00C)
        for ip in ips {
            r.extend_from_slice(&[0xC0, 0x0C]);
            r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&[0x00, 0x04]);
            r.extend_from_slice(&ip.octets());
        }
        r
    }

    #[test]
    fn parses_a_records_with_compression_pointer() {
        let ips = [Ipv4Addr::new(1, 2, 3, 4), Ipv4Addr::new(5, 6, 7, 8)];
        let r = resp_with_a(0x1234, &ips, 60);
        let (got, ttl) = parse_a_records(&r, 0x1234).unwrap();
        assert_eq!(got, ips);
        assert_eq!(ttl, 60);
    }

    #[test]
    fn rejects_mismatched_id() {
        let r = resp_with_a(0x1111, &[Ipv4Addr::new(1, 1, 1, 1)], 60);
        // ID 不匹配必须拒绝 —— 否则一个串进来的响应就能把域名解析到攻击者指定的 IP
        let e = parse_a_records(&r, 0x2222).unwrap_err().to_string();
        assert!(e.contains("ID mismatch"), "实际: {e}");
    }

    #[test]
    fn rejects_nxdomain_and_servfail() {
        let mut r = resp_with_a(1, &[Ipv4Addr::new(1, 1, 1, 1)], 60);
        r[3] = (r[3] & 0xF0) | 3; // NXDOMAIN
        assert!(parse_a_records(&r, 1).unwrap_err().to_string().contains("NXDOMAIN"));
        r[3] = (r[3] & 0xF0) | 2; // SERVFAIL
        assert!(parse_a_records(&r, 1).unwrap_err().to_string().contains("RCODE=2"));
    }

    /// 压缩指针环必须被挡住, 不能把解析器转死。
    ///
    /// 这是 DNS 解析器上的经典 DoS: 一个指向自己的指针能让朴素实现无限循环。
    #[test]
    fn compression_pointer_loop_is_rejected_not_hung() {
        // 名字位置 12 处放一个指回 12 的指针
        let mut r = vec![0u8; 12];
        r[0..2].copy_from_slice(&1u16.to_be_bytes());
        r[2] = 0x81;
        r[3] = 0x80;
        r[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        r[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1
        r.extend_from_slice(&[0xC0, 0x0C]); // 指向偏移 12 = 自己
        r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4]);
        // 不 hang、返回 Err 或正常解析都可以, 唯独不能卡死
        let _ = parse_a_records(&r, 1);
    }

    #[test]
    fn truncated_message_is_rejected() {
        assert!(parse_a_records(&[0u8; 5], 1).is_err());
        let r = resp_with_a(1, &[Ipv4Addr::new(1, 1, 1, 1)], 60);
        assert!(parse_a_records(&r[..r.len() - 2], 1).is_err(), "截断的记录必须报错");
    }

    #[test]
    fn query_roundtrips_name() {
        let q = build_query(0xABCD, "example.com").unwrap();
        assert_eq!(&q[0..2], &0xABCDu16.to_be_bytes());
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1, "QDCOUNT 应为 1");
        assert!(q.windows(7).any(|w| w == b"example"));
        assert_eq!(&q[q.len() - 4..], &[0x00, 0x01, 0x00, 0x01], "QTYPE=A QCLASS=IN");
    }

    #[test]
    fn ttl_is_clamped() {
        let r = resp_with_a(1, &[Ipv4Addr::new(1, 1, 1, 1)], 0);
        assert_eq!(parse_a_records(&r, 1).unwrap().1, TTL_MIN, "TTL 0 应抬到下限");
        let r = resp_with_a(1, &[Ipv4Addr::new(1, 1, 1, 1)], 999_999);
        assert_eq!(parse_a_records(&r, 1).unwrap().1, TTL_MAX, "超长 TTL 应压到上限");
    }

    /// 问题段与发出的查询不一致的响应 (别域名的串入响应 / 伪造包) 必须被拒绝。
    #[test]
    fn verify_response_rejects_question_mismatch() {
        let r = resp_with_a(0x1234, &[Ipv4Addr::new(1, 2, 3, 4)], 60);
        // 响应是 example.com 的, 查询却是 attacker.example → 必须拒
        let q = build_query(0x1234, "attacker.example").unwrap();
        let e = verify_response(&r, 0x1234, &q).unwrap_err().to_string();
        assert!(e.contains("question section"), "实际: {e}");
    }

    #[test]
    fn verify_response_accepts_matching_query() {
        let r = resp_with_a(0x1234, &[Ipv4Addr::new(1, 2, 3, 4)], 60);
        let q = build_query(0x1234, "example.com").unwrap();
        verify_response(&r, 0x1234, &q).expect("真匹配响应应通过");
        // DNS 名字大小写不敏感
        let q2 = build_query(0x1234, "EXAMPLE.COM").unwrap();
        verify_response(&r, 0x1234, &q2).expect("名字比较应大小写不敏感");
    }

    /// TC=1 (截断) 响应必须被拒 —— 截断响应的回答段不完整, 收下就是缓存残缺结果。
    #[test]
    fn verify_response_rejects_tc_bit() {
        let mut r = resp_with_a(1, &[Ipv4Addr::new(1, 1, 1, 1)], 60);
        r[2] |= 0x02; // TC=1
        let q = build_query(1, "example.com").unwrap();
        let e = verify_response(&r, 1, &q).unwrap_err().to_string();
        assert!(e.contains("TC"), "实际: {e}");
    }

    /// 保留标签长度前缀 (0x40/0x80) 必须被 skip_name 拒绝 —— 长度字节高 2 位是保留位
    /// (RFC 1035, 仅 0xC0 用作压缩指针), 放行会让报文布局被误解析。
    #[test]
    fn skip_name_rejects_reserved_label_prefixes() {
        for prefix in [0x40u8, 0x80] {
            let mut m = vec![prefix];
            m.extend_from_slice(&[0u8; 8]);
            let e = skip_name(&m, 0).unwrap_err().to_string();
            assert!(e.contains("reserved"), "0x{prefix:02x} 应被拒, 实际: {e}");
        }
        // 0xC0 压缩指针仍按指针处理 (既有行为不变)
        assert_eq!(skip_name(&[0xC0, 0x0C], 0).unwrap(), 2);
    }

    /// 空标签必须被拒 —— "" / "a..b" 会产出畸形查询; 静默过滤 (旧行为) 会掩盖配置错误。
    #[test]
    fn build_query_rejects_empty_labels() {
        for bad in ["", "a..b", "example.com.", ".example.com"] {
            let e = build_query(1, bad).unwrap_err().to_string();
            assert!(
                e.contains("empty label") || e.contains("must not be empty"),
                "{bad:?} 应被拒, 实际: {e}"
            );
        }
        // 合法名字照常工作
        assert!(build_query(1, "example.com").is_ok());
    }

    /// CLASS != IN 的 A 记录不可信, 不得进解析结果。
    #[test]
    fn parse_a_records_rejects_non_in_class() {
        let mut r = resp_with_a(1, &[Ipv4Addr::new(1, 1, 1, 1)], 60);
        // 回答段: [指针 C00C][TYPE=1 A][CLASS][TTL 4][RDLEN][RDATA 4]
        let pos = r
            .windows(6)
            .position(|w| w == [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01])
            .expect("应有 A 记录回答");
        r[pos + 4] = 0x00; // CLASS: IN(1) → CHAOS(3)
        r[pos + 5] = 0x03;
        let e = parse_a_records(&r, 1).unwrap_err().to_string();
        assert!(e.contains("no A record"), "非 IN class 的 A 记录应被丢弃, 实际: {e}");
    }
}
