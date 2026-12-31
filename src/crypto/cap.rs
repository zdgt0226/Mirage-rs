//! Class 1 统一加密信道能力协商 (`proto_ver = 0x03`, Phase 1)。
//!
//! 规范见 `docs/PROTOCOL.md` §5.2: 单轮 `CAP_REQ` / `CAP_ACK` 在 **L4 Bootstrap ChaCha20
//! AEAD 加密信道内**交换 (R1 零明文指纹 —— ClientHello / ServerHello / fake_client_tail
//! 一字不改), 取代零散哨兵字节堆叠 (`0xFF` CIPHER_NEGO / `0xC1` CLIENT_INFO)。
//!
//! 精确线格式 (固定 8B 头 + 有界 TLV):
//! ```text
//! CAP_REQ (C -> S): [0xFE][ver=0x01][client_caps: u32 BE][tlv_len: u16 BE][TLVs...]
//! CAP_ACK (S -> C): [0xFD][ver=0x01][agreed_caps: u32 BE][tlv_len: u16 BE][TLVs...]
//! TLV item        : [1B type][2B len BE][value: len bytes]
//! ```
//!
//! 铁律: `agreed_caps = client_caps & server_caps`; 客户端强制校验
//! `(agreed_caps & !client_caps) == 0` (违者 fail-closed); 双方对未知能力位与未知
//! TLV type 静默跳过 (仍校验 TLV 边界); `tlv_len > 512` / 截断 / 错误哨兵或版本一律
//! 报错断连 (Fail-Closed)。

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// TIME_SYNC 第 2 字节 proto_ver: 0x03 = 服务端开 `cap_negotiation`, 客户端走统一能力协商。
/// (定义在本模块, `cipher.rs` 重导出保持协议常量集中。)
pub const PROTO_VER_CAP: u8 = 0x03;

/// C -> S `CAP_REQ` 帧首字节哨兵。0xFE 不与 UDP(0x00)/mux(0x01)/target_len 高字节 (目标短,
/// 高字节恒 0) / 旧 CIPHER_NEGO(0xFF) / CLIENT_INFO(0xC1) 冲突。
pub const CAP_REQ_SENTINEL: u8 = 0xFE;
/// S -> C `CAP_ACK` 帧首字节哨兵。
pub const CAP_ACK_SENTINEL: u8 = 0xFD;
/// 能力帧线格式版本 (未来格式演进才升, Phase 1 恒 0x01)。
pub const CAP_WIRE_VER: u8 = 0x01;
/// 固定头长度: [sentinel][ver][caps: u32 BE][tlv_len: u16 BE]。
pub const CAP_HEADER_LEN: usize = 8;
/// TLV 区总长硬上限 (超限 / 截断一律 fail-closed, 防超长 TLV 诱发巨量分配)。
pub const MAX_CAP_TLV_LEN: usize = 512;
/// CLIENT_VERSION TLV 值长度上限 (防异常客户端灌超长串; 超出截断)。
pub const MAX_CLIENT_VERSION_LEN: usize = 32;

// ── 能力位掩码 (u32; 子集铁律: agreed = client & server) ─────────────────────
/// Bit 0: 两端硬件 AES 加速时单向 rekey 至 AES-256-GCM (取代旧 CIPHER_NEGO)。
pub const CAP_AES256GCM: u32 = 1 << 0;
/// Bit 1: 双方自动对后续数据帧开启 TLS 1.3 原生尾零整形 (收端恒剥零)。
pub const CAP_TLS_PADDING: u32 = 1 << 1;
/// Bit 2: 协商暖池空闲 reap 时长, 对齐客户端 max_age 与服务端 first_chunk deadline。
pub const CAP_IDLE_HINT: u32 = 1 << 2;
/// Bit 3: 预留 —— 显式 2B UDP 控制帧头, 淘汰 0x00/0x01 单字节哨兵 (Phase 1 不开启)。
pub const CAP_UDP_FRAMED_V2: u32 = 1 << 3;

// ── TLV 类型分配 ─────────────────────────────────────────────────────────────
/// TLV 0x01: CLIENT_VERSION (C -> S, UTF-8 版本串 ≤ 32B, 替代独立 0xC1 帧)。
pub const TLV_CLIENT_VERSION: u8 = 0x01;
/// TLV 0x02: IDLE_REAP_SECS (2B u16 BE: C 报期望值, S 钳制后回传生效值)。
pub const TLV_IDLE_REAP_SECS: u8 = 0x02;
/// TLV 0x00: PADDING (任意长度真随机字节): 两端按预算追加到 `CAP_REQ` / `CAP_ACK`,
/// 随机散布控制帧密文长度, 消灭定长指纹; 收端按未知 TLV type 静默忽略 (仍校验边界),
/// 天然前向兼容所有 `0x03` 对端。
pub const TLV_PADDING: u8 = 0x00;

/// [`TLV_PADDING`] 值长度随机范围 (字节): 在此区间内随机散布, 抹掉 `CAP_REQ`/`CAP_ACK`
/// 密文定长特征 (OpenGFW v0.4.3 实测 `[80, 32, 44, 35]` 定长序列指纹)。
const PADDING_TLV_LEN_MIN: usize = 16;
const PADDING_TLV_LEN_MAX: usize = 128;

// ── 空闲 reap 钳制常量 ───────────────────────────────────────────────────────
/// 普通客户端期望值 (与服务端旧 60s deadline 对齐)。
pub const DEFAULT_IDLE_REAP_SECS: u16 = 60;
/// 服务端钳制下限 (不得小于客户端常规 max_age 上限, 防"服务端已 reap 客户端以为活着")。
pub const MIN_IDLE_REAP_SECS: u16 = 60;
/// 服务端钳制上限 (暖池隧道最长空闲寿命)。
pub const MAX_IDLE_REAP_SECS: u16 = 300;
/// low_end / low_memory 客户端期望值 (放宽空闲 reap, 消除冷重建)。
pub const LOW_END_DESIRED_REAP_SECS: u16 = 180;

/// `CAP_REQ` / `CAP_ACK` 解析出的已知 TLV (未知 type 已静默跳过)。
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ParsedTlvs {
    /// TLV_CLIENT_VERSION (UTF-8, 截断 ≤ 32B; 空 / 非法 UTF-8 忽略)。
    pub client_version: Option<String>,
    /// TLV_IDLE_REAP_SECS (2B u16 BE)。
    pub idle_reap_secs: Option<u16>,
}

/// 编码 `CAP_REQ`: `[0xFE][ver][client_caps][tlv_len][TLVs]`。TLV 总长超
/// [`MAX_CAP_TLV_LEN`] 或单值超 65535B → Err (fail-closed, 不静默截断)。
pub fn encode_cap_req(client_caps: u32, tlvs: &[(u8, Vec<u8>)]) -> anyhow::Result<Vec<u8>> {
    encode_cap_frame(CAP_REQ_SENTINEL, client_caps, tlvs)
}

/// 编码 `CAP_ACK`: `[0xFD][ver][agreed_caps][tlv_len][TLVs]` (校验同 [`encode_cap_req`])。
pub fn encode_cap_ack(agreed_caps: u32, tlvs: &[(u8, Vec<u8>)]) -> anyhow::Result<Vec<u8>> {
    encode_cap_frame(CAP_ACK_SENTINEL, agreed_caps, tlvs)
}

fn encode_cap_frame(sentinel: u8, caps: u32, tlvs: &[(u8, Vec<u8>)]) -> anyhow::Result<Vec<u8>> {
    let mut body: Vec<u8> = Vec::new();
    for (t, v) in tlvs {
        let len = u16::try_from(v.len())
            .map_err(|_| anyhow::anyhow!("cap frame TLV value too long for u16 len"))?;
        body.push(*t);
        body.extend_from_slice(&len.to_be_bytes());
        body.extend_from_slice(v);
        if body.len() > MAX_CAP_TLV_LEN {
            return Err(anyhow::anyhow!(
                "cap frame TLV total length {} exceeds {}",
                body.len(),
                MAX_CAP_TLV_LEN
            ));
        }
    }
    let mut out = Vec::with_capacity(CAP_HEADER_LEN + body.len());
    out.push(sentinel);
    out.push(CAP_WIRE_VER);
    out.extend_from_slice(&caps.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// TLV 区线总长 (每项 `[1B type][2B len BE][value]` = `3 + value.len()`), 供调用方计算
/// [`MAX_CAP_TLV_LEN`] 剩余预算 (如追加 [`TLV_PADDING`] 前)。
pub fn encoded_tlvs_len(tlvs: &[(u8, Vec<u8>)]) -> usize {
    tlvs.iter().map(|(_, v)| 3 + v.len()).sum()
}

/// 生成随机填充 TLV ([`TLV_PADDING`], 值为真随机字节), 随机散布 `CAP_REQ` / `CAP_ACK`
/// 密文长度, 消灭定长指纹:
/// - 值长度在 `PADDING_TLV_LEN_MIN..=PADDING_TLV_LEN_MAX` 内随机, 并受
///   `remaining_budget - 3` (3B = `[type][len: u16 BE]` 头) 钳制;
/// - 剩余预算不足 1 字节值 → `None` (调用方跳过, 不影响帧合法性);
/// - 预算仅容 `< PADDING_TLV_LEN_MIN` 字节值时生成可容纳的最大长度。
///
/// 收端按未知 TLV type 静默忽略 (仍校验边界), 前向兼容。
pub fn make_padding_tlv(remaining_budget: usize) -> Option<(u8, Vec<u8>)> {
    let max_value_len = remaining_budget.saturating_sub(3);
    if max_value_len == 0 {
        return None;
    }
    let hi = PADDING_TLV_LEN_MAX.min(max_value_len);
    let lo = PADDING_TLV_LEN_MIN.min(hi);
    let mut value = vec![0u8; fastrand::usize(lo..=hi)];
    rand::fill(&mut value);
    Some((TLV_PADDING, value))
}

/// 校验 8B 能力帧头: 哨兵 / `ver == CAP_WIRE_VER` / `tlv_len <= MAX_CAP_TLV_LEN`。
/// 任一不符 → Err (fail-closed)。成功返回 `(caps, tlv_len)`。
pub fn parse_cap_header(hdr: &[u8; CAP_HEADER_LEN], expected_sentinel: u8) -> anyhow::Result<(u32, usize)> {
    if hdr[0] != expected_sentinel {
        return Err(anyhow::anyhow!(
            "cap frame sentinel mismatch: got {:#04x}, expected {:#04x}",
            hdr[0],
            expected_sentinel
        ));
    }
    if hdr[1] != CAP_WIRE_VER {
        return Err(anyhow::anyhow!(
            "cap frame wire version mismatch: got {:#04x}, expected {:#04x}",
            hdr[1],
            CAP_WIRE_VER
        ));
    }
    let caps = u32::from_be_bytes(hdr[2..6].try_into().unwrap());
    let tlv_len = u16::from_be_bytes(hdr[6..8].try_into().unwrap()) as usize;
    if tlv_len > MAX_CAP_TLV_LEN {
        return Err(anyhow::anyhow!(
            "cap frame tlv_len {tlv_len} exceeds {}",
            MAX_CAP_TLV_LEN
        ));
    }
    Ok((caps, tlv_len))
}

/// 严格解析 TLV 区 (`checked_add` 边界检查, 禁止 panic / 截断放过):
/// - 头部 (`type` + 2B len) 或值越界 / 截断 → Err;
/// - 未知 TLV type 静默跳过 (仍校验边界);
/// - [`TLV_CLIENT_VERSION`]: UTF-8 解析, 空 / 非法忽略, > 32B 截断;
/// - [`TLV_IDLE_REAP_SECS`]: 必须恰 2B, 否则 Err (fail-closed)。
pub fn parse_cap_tlvs(body: &[u8]) -> anyhow::Result<ParsedTlvs> {
    let mut out = ParsedTlvs::default();
    let mut offset = 0usize;
    while offset < body.len() {
        // 头部 3B: [type][len: u16 BE]
        if offset.checked_add(3).is_none_or(|end| end > body.len()) {
            return Err(anyhow::anyhow!("cap frame TLV header truncated at offset {offset}"));
        }
        let ttype = body[offset];
        let len = u16::from_be_bytes([body[offset + 1], body[offset + 2]]) as usize;
        let val_start = offset + 3;
        let val_end = val_start
            .checked_add(len)
            .ok_or_else(|| anyhow::anyhow!("cap frame TLV length overflow"))?;
        if val_end > body.len() {
            return Err(anyhow::anyhow!(
                "cap frame TLV value truncated: type {ttype:#04x} len {len} at offset {offset}"
            ));
        }
        let val = &body[val_start..val_end];
        match ttype {
            TLV_CLIENT_VERSION if out.client_version.is_none() && !val.is_empty() => {
                if let Ok(s) = std::str::from_utf8(val) {
                    // 截断 ≤ 32B (按字符边界, 防切坏多字节字符)。
                    let mut truncated = String::new();
                    for ch in s.trim().chars() {
                        if truncated.len() + ch.len_utf8() > MAX_CLIENT_VERSION_LEN {
                            break;
                        }
                        truncated.push(ch);
                    }
                    if !truncated.is_empty() {
                        out.client_version = Some(truncated);
                    }
                }
                // 非法 UTF-8 → 忽略 (健壮, 不 fail-closed: 版本串仅排障展示用)。
            }
            TLV_IDLE_REAP_SECS => {
                if len != 2 {
                    return Err(anyhow::anyhow!(
                        "cap frame TLV_IDLE_REAP_SECS must be 2 bytes, got {len}"
                    ));
                }
                out.idle_reap_secs = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            _ => {} // 未知 TLV type 静默跳过 (前向兼容铁律)。
        }
        offset = val_end;
    }
    Ok(out)
}

/// 能力交集: `agreed = client & server` (未知 bit 自动被剔除)。
pub fn negotiate_caps(client_caps: u32, server_caps: u32) -> u32 {
    client_caps & server_caps
}

/// 客户端强制校验服务端回的 `agreed_caps` 是 `client_caps` 的子集。
/// `(agreed_caps & !client_caps) != 0` → Err (fail-closed, 防对端强塞未请求能力)。
pub fn validate_agreed_caps(client_caps: u32, agreed_caps: u32) -> anyhow::Result<()> {
    if agreed_caps & !client_caps != 0 {
        return Err(anyhow::anyhow!(
            "agreed_caps {agreed_caps:#010x} is not a subset of client_caps {client_caps:#010x}"
        ));
    }
    Ok(())
}

/// 服务端把客户端期望 reap 钳制在 `MIN..=server_max.clamp(MIN, MAX)`。
pub fn clamp_idle_reap_secs(desired: u16, server_max: u16) -> u16 {
    let hi = server_max.clamp(MIN_IDLE_REAP_SECS, MAX_IDLE_REAP_SECS);
    desired.clamp(MIN_IDLE_REAP_SECS, hi)
}

/// 客户端由生效 reap 计算带抖动且**严格小于** `effective_reap` 的 `max_age_sec`
/// (彻底消除"服务端已 reap 但客户端以为还活着"的 low_end 冷重建):
/// - `effective_reap <= 60`: `30 + rand(0..20)` (30..49, 至少留 11s 余量);
/// - `> 60`: `(effective_reap - 30) + rand(0..20)` (至少留 11s 安全余量)。
pub fn client_max_age_from_reap(effective_reap: u16) -> u64 {
    let r = u64::from(effective_reap);
    if r <= u64::from(MIN_IDLE_REAP_SECS) {
        30 + fastrand::u64(0..20)
    } else {
        (r - 30) + fastrand::u64(0..20)
    }
}

// ── 运行期全局门控 (冷启动 startup.rs / 热重载 config_watcher.rs 设置) ────────
//
// 与 config::low_memory / low_end / cipher::server_cipher_agility 同模式: 消费方运行期
// 按需读, 热重载自然生效。默认 false = 原行为, 旧配置 100% 向后兼容。

/// 服务端 `tuning.cap_negotiation` 灰度开关 (Phase 1 默认 false: TIME_SYNC 广播
/// `proto_ver=0x03`, 老客户端仅认 0x01|0x02 会 fail-closed 拒连, 故灰度控制)。
static CAP_NEGOTIATION: AtomicBool = AtomicBool::new(false);
/// 服务端 `tuning.max_idle_reap_secs` (None → 300; 存 u32 避免 AtomicU16 缺失)。
static MAX_IDLE_REAP_SECS_GLOBAL: AtomicU32 = AtomicU32::new(MAX_IDLE_REAP_SECS as u32);

pub fn set_cap_negotiation(on: bool) {
    CAP_NEGOTIATION.store(on, Ordering::Relaxed);
}
pub fn cap_negotiation() -> bool {
    CAP_NEGOTIATION.load(Ordering::Relaxed)
}

pub fn set_max_idle_reap_secs(secs: u16) {
    MAX_IDLE_REAP_SECS_GLOBAL.store(u32::from(secs), Ordering::Relaxed);
}
pub fn max_idle_reap_secs() -> u16 {
    MAX_IDLE_REAP_SECS_GLOBAL.load(Ordering::Relaxed) as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_req_ack_roundtrip() {
        let tlvs = vec![
            (TLV_CLIENT_VERSION, b"0.18.1-dev".to_vec()),
            (TLV_IDLE_REAP_SECS, 180u16.to_be_bytes().to_vec()),
        ];
        let req = encode_cap_req(CAP_AES256GCM | CAP_TLS_PADDING | CAP_IDLE_HINT, &tlvs).unwrap();
        assert_eq!(req[0], CAP_REQ_SENTINEL);
        assert_eq!(req[1], CAP_WIRE_VER);
        let (caps, tlv_len) = parse_cap_header(&req[..8].try_into().unwrap(), CAP_REQ_SENTINEL).unwrap();
        assert_eq!(caps, CAP_AES256GCM | CAP_TLS_PADDING | CAP_IDLE_HINT);
        assert_eq!(tlv_len, req.len() - 8);
        let parsed = parse_cap_tlvs(&req[8..]).unwrap();
        assert_eq!(parsed.client_version.as_deref(), Some("0.18.1-dev"));
        assert_eq!(parsed.idle_reap_secs, Some(180));

        // ACK 同构往返 (agreed 子集 + 生效 reap)。
        let ack_tlvs = vec![(TLV_IDLE_REAP_SECS, 120u16.to_be_bytes().to_vec())];
        let ack = encode_cap_ack(CAP_TLS_PADDING | CAP_IDLE_HINT, &ack_tlvs).unwrap();
        assert_eq!(ack[0], CAP_ACK_SENTINEL);
        let (acaps, alen) = parse_cap_header(&ack[..8].try_into().unwrap(), CAP_ACK_SENTINEL).unwrap();
        assert_eq!(acaps, CAP_TLS_PADDING | CAP_IDLE_HINT);
        assert_eq!(alen, ack.len() - 8);
        let parsed = parse_cap_tlvs(&ack[8..]).unwrap();
        assert_eq!(parsed.idle_reap_secs, Some(120));
        assert_eq!(parsed.client_version, None);
    }

    #[test]
    fn unknown_capability_bits_dropped_by_intersection() {
        // 客户端请求未知 bit (0x8000_0000), 服务端不支持 → 交集自动剔除。
        let client = CAP_AES256GCM | 1 << 31;
        let server = CAP_AES256GCM | CAP_TLS_PADDING;
        let agreed = negotiate_caps(client, server);
        assert_eq!(agreed, CAP_AES256GCM);
        assert!(validate_agreed_caps(client, agreed).is_ok());
    }

    #[test]
    fn unknown_tlv_types_silently_skipped() {
        // 混合未知与已知 TLV: 未知 (0x7E, 值非法长度也照跳) 不报错, 已知照常解析。
        let body = [
            0x7E, 0x00, 0x03, 0xFF, 0xFF, 0xFF, // 未知 type, 3B 值
            TLV_IDLE_REAP_SECS, 0x00, 0x02, 0x00, 0xB4, // 已知: 180
            0x7F, 0x00, 0x00, // 未知 type, 空值
        ];
        let parsed = parse_cap_tlvs(&body).unwrap();
        assert_eq!(parsed.idle_reap_secs, Some(180));
        assert_eq!(parsed.client_version, None);
    }

    #[test]
    fn client_version_truncated_and_invalid_ignored() {
        // > 32B → 截断到 32B。
        let long = "v".repeat(64);
        let body = vec![TLV_CLIENT_VERSION, 0x00, 0x40];
        let mut b = body.clone();
        b.extend_from_slice(long.as_bytes());
        let parsed = parse_cap_tlvs(&b).unwrap();
        assert_eq!(parsed.client_version.as_deref().map(str::len), Some(32));
        // 非法 UTF-8 / 空值 → 忽略 (不 fail-closed)。
        let mut bad = vec![TLV_CLIENT_VERSION, 0x00, 0x02, 0xFF, 0xFE];
        assert_eq!(parse_cap_tlvs(&bad).unwrap().client_version, None);
        bad = vec![TLV_CLIENT_VERSION, 0x00, 0x00];
        assert_eq!(parse_cap_tlvs(&bad).unwrap().client_version, None);
    }

    #[test]
    fn agreed_caps_superset_fails_closed() {
        let client = CAP_TLS_PADDING | CAP_IDLE_HINT;
        // 服务端强塞客户端没请求的 CAP_AES256GCM bit → 必须拒绝。
        let bad_agreed = client | CAP_AES256GCM;
        assert!(validate_agreed_caps(client, bad_agreed).is_err());
        // 合法子集 / 空集 / 全集 → 通过。
        assert!(validate_agreed_caps(client, 0).is_ok());
        assert!(validate_agreed_caps(client, client).is_ok());
        assert!(validate_agreed_caps(client, CAP_TLS_PADDING).is_ok());
    }

    #[test]
    fn malformed_headers_fail_closed() {
        let good = encode_cap_req(CAP_TLS_PADDING, &[]).unwrap();
        // 错误哨兵 (ACK 哨兵喂给 REQ 解析)。
        let mut h: [u8; 8] = good[..8].try_into().unwrap();
        h[0] = CAP_ACK_SENTINEL;
        assert!(parse_cap_header(&h, CAP_REQ_SENTINEL).is_err());
        // 错误 cap_wire_ver。
        let mut h: [u8; 8] = good[..8].try_into().unwrap();
        h[1] = 0x02;
        assert!(parse_cap_header(&h, CAP_REQ_SENTINEL).is_err());
        // tlv_len > MAX_CAP_TLV_LEN (513)。
        let mut h: [u8; 8] = good[..8].try_into().unwrap();
        h[6] = 0x02;
        h[7] = 0x01; // 513
        assert!(parse_cap_header(&h, CAP_REQ_SENTINEL).is_err());
        // 边界: tlv_len == 512 合法。
        let mut h: [u8; 8] = good[..8].try_into().unwrap();
        h[6] = 0x02;
        h[7] = 0x00; // 512
        assert!(parse_cap_header(&h, CAP_REQ_SENTINEL).is_ok());
    }

    #[test]
    fn encode_rejects_oversized_tlv_total() {
        // 单值 513B → 总长 516 > 512 → Err (不静默截断)。
        let big = vec![0u8; 513];
        assert!(encode_cap_req(CAP_TLS_PADDING, &[(TLV_CLIENT_VERSION, big)]).is_err());
        // 恰好 512 - 3 = 509B 值 → 总长恰 512 → 合法。
        let ok = vec![0u8; MAX_CAP_TLV_LEN - 3];
        assert!(encode_cap_req(CAP_TLS_PADDING, &[(TLV_CLIENT_VERSION, ok)]).is_ok());
    }

    #[test]
    fn truncated_and_invalid_tlvs_fail_closed() {
        // 头部截断: 只有 2B (缺 len 第 2 字节)。
        assert!(parse_cap_tlvs(&[TLV_IDLE_REAP_SECS, 0x00]).is_err());
        // 值截断: len=2 但只剩 1B。
        assert!(parse_cap_tlvs(&[TLV_IDLE_REAP_SECS, 0x00, 0x02, 0x00]).is_err());
        // TLV_IDLE_REAP_SECS 非 2B → Err。
        assert!(parse_cap_tlvs(&[TLV_IDLE_REAP_SECS, 0x00, 0x03, 0x00, 0xB4, 0x00]).is_err());
        assert!(parse_cap_tlvs(&[TLV_IDLE_REAP_SECS, 0x00, 0x01, 0x00]).is_err());
        // 空 body 合法 (无 TLV)。
        assert_eq!(parse_cap_tlvs(&[]).unwrap(), ParsedTlvs::default());
    }

    #[test]
    fn tlv_padding_encode_parse_silently_ignored() {
        // TLV 0x00 编解码: 收端静默忽略, 不影响已知 TLV 解析; encoded_tlvs_len 与线长一致。
        let tlvs = vec![
            (TLV_PADDING, vec![0xAA; 40]),
            (TLV_IDLE_REAP_SECS, 120u16.to_be_bytes().to_vec()),
            (TLV_PADDING, vec![0x01, 0x02]),
        ];
        assert_eq!(encoded_tlvs_len(&tlvs), (3 + 40) + (3 + 2) + (3 + 2));
        let req = encode_cap_req(CAP_TLS_PADDING, &tlvs).unwrap();
        let (caps, tlv_len) = parse_cap_header(&req[..8].try_into().unwrap(), CAP_REQ_SENTINEL).unwrap();
        assert_eq!(caps, CAP_TLS_PADDING);
        assert_eq!(tlv_len, encoded_tlvs_len(&tlvs));
        let parsed = parse_cap_tlvs(&req[8..]).unwrap();
        assert_eq!(parsed.idle_reap_secs, Some(120));
        assert_eq!(parsed.client_version, None);
    }

    #[test]
    fn make_padding_tlv_length_distribution_and_budget() {
        // 预算充足: type 恒 0x00, 长度随机落 16..=128, 追加后不超 MAX_CAP_TLV_LEN;
        // 多次调用产生不同长度 / 不同内容 (真随机散布)。
        let base = vec![(TLV_IDLE_REAP_SECS, 180u16.to_be_bytes().to_vec())];
        let budget = MAX_CAP_TLV_LEN - encoded_tlvs_len(&base);
        let mut lens = std::collections::HashSet::new();
        let mut contents = std::collections::HashSet::new();
        for _ in 0..64 {
            let (t, v) = make_padding_tlv(budget).unwrap();
            assert_eq!(t, TLV_PADDING);
            assert!((PADDING_TLV_LEN_MIN..=PADDING_TLV_LEN_MAX).contains(&v.len()));
            assert!(encoded_tlvs_len(&base) + 3 + v.len() <= MAX_CAP_TLV_LEN);
            lens.insert(v.len());
            contents.insert(v);
        }
        assert!(lens.len() >= 2, "多次调用应产生不同长度 (随机散布)");
        assert!(contents.len() >= 2, "多次调用应产生不同内容 (真随机)");

        // 预算钳制: 值长度不超 remaining_budget - 3; 预算 < 1 字节值 → None。
        for budget in [4, 10, 19, 64, 131, 512] {
            let (_, v) = make_padding_tlv(budget).unwrap();
            assert!(!v.is_empty());
            assert!(v.len() <= budget.saturating_sub(3));
        }
        assert!(make_padding_tlv(0).is_none());
        assert!(make_padding_tlv(1).is_none());
        assert!(make_padding_tlv(3).is_none()); // 3 - 3 = 0 字节值 → None
    }

    #[test]
    fn clamp_idle_reap_bounds() {
        // 常规: 60 期望保留 60; 180 期望在 server_max=300 下保留 180。
        assert_eq!(clamp_idle_reap_secs(60, 300), 60);
        assert_eq!(clamp_idle_reap_secs(180, 300), 180);
        // 低于下限 → 抬到 60; 高于 server_max → 钳到 server_max。
        assert_eq!(clamp_idle_reap_secs(10, 300), 60);
        assert_eq!(clamp_idle_reap_secs(600, 300), 300);
        // server_max 本身越界 → 先钳到 [60, 300] 再作为上限。
        assert_eq!(clamp_idle_reap_secs(180, 10), 60);
        assert_eq!(clamp_idle_reap_secs(180, 10_000), 180);
        assert_eq!(clamp_idle_reap_secs(600, 10_000), 300);
    }

    #[test]
    fn client_max_age_strictly_below_reap() {
        // 边界: reap=60 → 30..49 (< 60); reap=61 → 31..50 (< 61)。
        for reap in [60u16, 61, 100, 180, 300] {
            for _ in 0..64 {
                let age = client_max_age_from_reap(reap);
                assert!(age < u64::from(reap), "max_age {age} 必须严格小于 reap {reap}");
            }
        }
        // 抖动范围抽查: reap=180 → [150, 169]。
        for _ in 0..64 {
            let age = client_max_age_from_reap(180);
            assert!((150..=169).contains(&age));
        }
    }

    #[test]
    fn global_gates_roundtrip() {
        set_cap_negotiation(true);
        assert!(cap_negotiation());
        set_cap_negotiation(false);
        assert!(!cap_negotiation());
        set_max_idle_reap_secs(120);
        assert_eq!(max_idle_reap_secs(), 120);
        set_max_idle_reap_secs(MAX_IDLE_REAP_SECS);
        assert_eq!(max_idle_reap_secs(), MAX_IDLE_REAP_SECS);
    }
}