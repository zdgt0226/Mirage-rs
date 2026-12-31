//! TLS 指纹捕获: 抓本机真浏览器的 ClientHello 当 fake-TLS 指纹模板。**不 phone-home** ——
//! 用的是用户真浏览器经本代理 (SOCKS5/透明) 访问 HTTPS 时的实时握手, 非联网拉取。
//!
//! 两种触发 (不走 config):
//! - CLI `mirage tls-capture --listen --out`: 起一次性 SOCKS 抓取代理, 抓到即退 (`wait_captured`)。
//! - API `POST /api/v1/tls/capture`: 给已运行的透明网关免重启 arm; `GET` 取回模板 (base64)。
//!
//! 机制: relay 入口 (`handler.rs` SOCKS/mixed + `transparent.rs` 透明) 各调 `maybe_capture`; armed 时
//! peek 客户端首包, 是合法 TLS 1.3 ClientHello (带 32B session_id, Mirage 认证 token 塞此) 就抓一次。

use std::sync::{LazyLock, Mutex};
use tokio::sync::Notify;
use tracing::{info, warn};

use crate::crypto::{tls_parse, tls_raw};

#[derive(Default)]
struct State {
    armed: bool,
    out: Option<String>,
    last: Option<Captured>,
}

/// 抓取结果: 原始 ClientHello 字节 + 关键字段偏移 (供回放 B 替换 session_id/random/SNI)
/// + 元数据自检字段 (PC-009: 让用户一眼确认抓到了真 Chrome ML-KEM 指纹)。
#[derive(Clone)]
pub struct Captured {
    pub bytes: Vec<u8>,
    pub record_len: usize,
    pub sni_host: Option<String>,
    pub sni_host_offset: Option<usize>,
    pub sni_host_len: Option<usize>,
    /// JA4 指纹 (抓取时计算; 对照真 Chrome 应为 `t13d1516h2_...`)。
    pub ja4: String,
    /// key_share (0x0033) 预发曲线列表 (十六进制, 如 `["0x11ec", "0x001d"]`)。
    pub key_share_groups: Vec<String>,
}

static CAP: Mutex<State> = Mutex::new(State { armed: false, out: None, last: None });
static NOTIFY: LazyLock<Notify> = LazyLock::new(Notify::new);

fn lock() -> std::sync::MutexGuard<'static, State> {
    CAP.lock().unwrap_or_else(|e| e.into_inner())
}

/// arm 一次性抓取。`out`=Some 时抓到同时写该文件 (+ `.json`); None 时仅存内存供 API 取回。
pub fn arm(out: Option<String>) {
    let mut s = lock();
    s.armed = true;
    s.out = out;
    info!("[TLS-CAPTURE] Armed: next browser ClientHello passing through will be captured as fingerprint template");
}

/// 是否 armed (供 API status)。
pub fn is_armed() -> bool {
    lock().armed
}

/// 最近抓取结果 (供 API GET 取回)。
pub fn last() -> Option<Captured> {
    lock().last.clone()
}

/// 等待抓到一次 (CLI 用: 抓到即返回, 好退出)。
pub async fn wait_captured() {
    NOTIFY.notified().await;
}

/// relay 入口调用 (SOCKS5/mixed + 透明两路): armed 时 peek 客户端首包, 是 TLS 就抓。未 arm 立即
/// 返回 (不 peek, 零开销), 故不受路由是否需要 sniff 的影响 —— socks5h 送域名 / fake-IP 命中也能抓。
///
/// peek 缓冲 8192B + 拆包重 peek (PC-009): 现代 Chrome ML-KEM ClientHello 达 ~1786B, 跨
/// 2 个 TCP 分段 (如 1448B + 338B) 时单次 peek 可能只拿到前半 → `record_len > n` 静默失败。
/// 首次 peek 识别为 0x16 且 record 未收齐时, 在总 500ms 预算内 10ms 步进轮询重 peek。
pub async fn maybe_capture(stream: &tokio::net::TcpStream) {
    if !is_armed() {
        return;
    }
    const PEEK_BUF: usize = 8192;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(500);
    let mut buf = [0u8; PEEK_BUF];
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return;
        }
        let Ok(Ok(n)) = tokio::time::timeout(remain, stream.peek(&mut buf)).await else {
            return;
        };
        if n > 5 && buf[0] == 0x16 {
            let record_len = 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if record_len <= n {
                try_capture(&buf[..n]);
                return;
            }
            if record_len > PEEK_BUF {
                return; // 超长 record 永远收不齐, 放弃本连接
            }
            // record 跨 TCP 分段: 短暂等待后重 peek (总 500ms 预算内)。
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            continue;
        }
        return; // 非 TLS ClientHello 首包, 放弃本连接
    }
}

/// 校验+原子抓一次: 只有一个连接成功 take 掉 armed, 保证只抓一次。
fn try_capture(data: &[u8]) {
    let Some(cap) = parse_for_capture(data) else {
        return;
    };
    let out = {
        let mut s = lock();
        if !s.armed {
            return;
        }
        s.armed = false;
        s.last = Some(cap.clone());
        s.out.take()
    };
    if let Some(path) = &out {
        if let Err(e) = write_files(path, &cap) {
            warn!("[TLS-CAPTURE] Failed to write {}: {} - re-arming, can retry", path, e);
            let mut s = lock();
            s.armed = true;
            s.out = out;
            return;
        }
    }
    info!(
        "[TLS-CAPTURE] Captured ClientHello ({} bytes, SNI={}, JA4={}, key_share_groups={:?}){}",
        cap.record_len,
        cap.sni_host.as_deref().unwrap_or("?"),
        cap.ja4,
        cap.key_share_groups,
        out.as_ref().map(|p| format!(" -> {p} (+ .json)")).unwrap_or_default()
    );
    NOTIFY.notify_waiters();
}

/// 校验是否**完整合法**的 TLS 1.3 ClientHello (带 32B session_id) 并解析偏移。
///
/// 抓包门禁 (PC-009, 防止抓到含 PSK / 无 SNI 的废模板):
/// - 必须有合法 SNI (非空且 ≤255B) —— 无 SNI 模板无法替换 camouflage_host 回放;
/// - 含 `0x0029` (pre_shared_key) 或 `0x002a` (early_data) → 拒绝 (PSK 复用握手无法回放,
///   `build_from_template` 也会静默拒绝回落), 打 `info!` 提示并保持 `armed = true`
///   等待下一次完整新握手 (如无痕窗口或新域名);
/// - 回放试跑 `build_from_template(...).is_some()` —— 确保**只要抓成功就 100% 保证能被
///   回放引擎接受**。
///
/// 解析复用 [`tls_parse::parse_client_hello`] 与 [`tls_parse::walk_extensions`] 统一原语
/// (消除重复手写解析偏移)。
fn parse_for_capture(data: &[u8]) -> Option<Captured> {
    let ch = tls_parse::parse_client_hello(data)?;
    if ch.session_id.len() != 32 {
        return None; // Mirage token 必须占满 32B session_id
    }
    let mut sni_off = None;
    let mut sni_len = None;
    let mut psk_ext: Option<u16> = None;
    let mut ks_groups: Vec<u16> = Vec::new();
    let ok = tls_parse::walk_extensions(data, ch.extensions_start, ch.extensions_end, |ext| {
        match ext.ext_type {
            0x0029 | 0x002a => psk_ext = Some(ext.ext_type),
            0x0000 if sni_len.is_none() && ext.data.len() >= 5 && ext.data[0] == 0 => {
                // data: server_name_list(2) + name_type(1) + host_len(2) + host
                let hl = u16::from_be_bytes([ext.data[3], ext.data[4]]) as usize;
                if (1..=255).contains(&hl) && ext.data.len() == 5 + hl {
                    sni_off = Some(ext.data_offset + 5);
                    sni_len = Some(hl);
                }
            }
            0x0033 => {
                if let Some(gs) = tls_parse::parse_client_key_share_groups(ext.data) {
                    ks_groups.extend(gs);
                }
            }
            _ => {}
        }
    });
    if let Some(t) = psk_ext {
        info!(
            "[TLS-CAPTURE] Skipping PSK-resumption/early-data handshake (ext 0x{t:04x}) - \
             still armed, please use an incognito window or a brand-new domain for a full fresh handshake"
        );
        return None;
    }
    let (Some(sni_off), Some(sni_len)) = (sni_off, sni_len) else {
        info!("[TLS-CAPTURE] Skipping ClientHello without a valid SNI host_name (1..=255B)");
        return None;
    };
    if !ok {
        return None; // 扩展链畸形/越界
    }
    let record_len = 5 + ch.record_len;
    let bytes = data[..record_len].to_vec();
    // 回放试跑: 确保只要抓成功就 100% 保证能被回放引擎接受。
    if tls_raw::build_from_template(&bytes, b"example.com", &[1u8; 32], &[2u8; 32]).is_none() {
        warn!("[TLS-CAPTURE] Captured ClientHello failed replay dry-run - skipping (stays armed)");
        return None;
    }
    let sni_host = std::str::from_utf8(&data[sni_off..sni_off + sni_len])
        .ok()
        .map(str::to_string)?;
    let ja4 = tls_raw::ja4(&bytes);
    let key_share_groups = ks_groups.iter().map(|g| format!("0x{g:04x}")).collect();
    Some(Captured {
        bytes,
        record_len,
        sni_host: Some(sni_host),
        sni_host_offset: Some(sni_off),
        sni_host_len: Some(sni_len),
        ja4,
        key_share_groups,
    })
}

/// 原子写: <path> = 原始 ClientHello; <path>.json = 偏移 sidecar。
/// 两个文件均 `.tmp` + `0600` (Unix) + 原子 `rename` —— 模板含用户真实浏览器指纹,
/// 不得被其他用户读取; rename 避免半写文件被加载。
fn write_files(path: &str, cap: &Captured) -> std::io::Result<()> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    write_atomic(path, &cap.bytes)?;
    write_atomic(
        &format!("{path}.json"),
        &serde_json::to_vec_pretty(&sidecar(cap))?,
    )
}

fn write_atomic(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path)
}

/// 偏移 sidecar JSON (session_id/random 固定偏移; SNI 变长; 含 JA4/曲线列表自检元数据)。
pub fn sidecar(cap: &Captured) -> serde_json::Value {
    serde_json::json!({
        "note": "Mirage fake-TLS 指纹模板 (真浏览器 ClientHello). 回放时替换 session_id/random/SNI。",
        "record_len": cap.record_len,
        "session_id_offset": 44,
        "random_offset": 11,
        "sni_host": cap.sni_host,
        "sni_host_offset": cap.sni_host_offset,
        "sni_host_len": cap.sni_host_len,
        "ja4": cap.ja4,
        "key_share_groups": cap.key_share_groups,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn craft_ch() -> Vec<u8> {
        let host = b"ex.com";
        let mut sni = vec![0u8, 0];
        let inner = 2 + 1 + 2 + host.len();
        sni.extend_from_slice(&(inner as u16).to_be_bytes());
        sni.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
        sni.push(0);
        sni.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni.extend_from_slice(host);
        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]);
        body.push(32);
        body.extend_from_slice(&[0u8; 32]);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni);
        let mut hs = vec![0x01];
        hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    /// 在 CH 扩展区末尾追加一个扩展并修三层长度字段 (构造 PSK/key_share 测试模板用)。
    fn append_extension(ch: &[u8], etype: u16, data: &[u8]) -> Vec<u8> {
        let mut p = 44 + ch[43] as usize;
        let cs = u16::from_be_bytes([ch[p], ch[p + 1]]) as usize;
        p += 2 + cs;
        let comp = ch[p] as usize;
        p += 1 + comp;
        let ext_total_off = p;
        let ext_total = u16::from_be_bytes([ch[p], ch[p + 1]]) as usize;
        let insert_at = ext_total_off + 2 + ext_total;
        let mut out = ch.to_vec();
        let mut ext = etype.to_be_bytes().to_vec();
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(data);
        out.splice(insert_at..insert_at, ext);
        let delta = (4 + data.len()) as isize;
        for (off, width) in [(3usize, 2usize), (6, 3), (ext_total_off, 2)] {
            let cur = match width {
                2 => u16::from_be_bytes([out[off], out[off + 1]]) as isize,
                _ => {
                    ((out[off] as isize) << 16)
                        | ((out[off + 1] as isize) << 8)
                        | out[off + 2] as isize
                }
            };
            let v = (cur + delta) as usize;
            match width {
                2 => out[off..off + 2].copy_from_slice(&(v as u16).to_be_bytes()),
                _ => out[off..off + 3].copy_from_slice(&(v as u32).to_be_bytes()[1..]),
            }
        }
        out
    }

    #[test]
    fn parse_extracts_sni_and_offsets() {
        let ch = craft_ch();
        let c = parse_for_capture(&ch).expect("合法 ClientHello");
        assert_eq!(c.record_len, ch.len());
        assert_eq!(c.sni_host.as_deref(), Some("ex.com"));
        assert_eq!(c.sni_host_offset, Some(93));
        assert_eq!(c.sni_host_len, Some(6));
    }

    #[test]
    fn rejects_truncated_and_non_ch() {
        assert!(parse_for_capture(&[0x16, 0x03, 0x01]).is_none());
        let mut ch = craft_ch();
        ch.truncate(ch.len() - 3);
        assert!(parse_for_capture(&ch).is_none());
    }

    /// PC-009 门禁: 含 pre_shared_key (0x0029) / early_data (0x002a) 的 PSK 复用握手
    /// 必须被拒 (否则重启加载时才被 build_from_template 静默拒绝回落 = 白抓一场)。
    #[test]
    fn rejects_psk_and_early_data_ch() {
        let base = craft_ch();
        for etype in [0x0029u16, 0x002au16] {
            let bad = append_extension(&base, etype, &[0u8; 8]);
            assert!(
                parse_for_capture(&bad).is_none(),
                "含 0x{etype:04x} 的 CH 必须被拒"
            );
        }
    }

    /// PC-009 门禁: 无 SNI 扩展的 CH 必须被拒 (无法替换 camouflage_host 回放)。
    #[test]
    fn rejects_ch_without_sni() {
        // 把 SNI 扩展类型改写为另一个无害类型 (等效"无 SNI")。
        let mut ch = craft_ch();
        // SNI 扩展头位于 host 偏移 93 - 5 (name_type) - 2 (host_len) - 2 (ext_len) - 2 (ext_type) = 84
        let sni_ext_off = 84;
        assert_eq!(&ch[sni_ext_off..sni_ext_off + 2], &[0x00, 0x00]);
        ch[sni_ext_off] = 0x00;
        ch[sni_ext_off + 1] = 0x23; // session_ticket: 无害但非 SNI
        assert!(parse_for_capture(&ch).is_none());
    }

    /// PC-009 元数据: sidecar 含正确 ja4 与 key_share_groups (让用户一眼确认抓到真
    /// Chrome ML-KEM 指纹), 且 ja4 与 tls_raw::ja4 对模板的计算一致。
    #[test]
    fn sidecar_has_ja4_and_key_share_groups() {
        let base = craft_ch();
        // 追加 key_share (0x0033): 预发 [0x11ec, 0x001d] (真 Chrome ML-KEM 布局)。
        let mut list = Vec::new();
        for (g, klen) in [(0x11ecu16, 32usize), (0x001du16, 32)] {
            list.extend_from_slice(&g.to_be_bytes());
            list.extend_from_slice(&(klen as u16).to_be_bytes());
            list.extend_from_slice(&vec![0x11; klen]);
        }
        let mut ks = (list.len() as u16).to_be_bytes().to_vec();
        ks.extend_from_slice(&list);
        let ch = append_extension(&base, 0x0033, &ks);

        let cap = parse_for_capture(&ch).expect("合法 ClientHello (带 key_share)");
        let json = sidecar(&cap);
        assert_eq!(json["ja4"], tls_raw::ja4(&cap.bytes));
        assert!(json["ja4"].as_str().unwrap().starts_with('t'));
        assert_eq!(
            json["key_share_groups"],
            serde_json::json!(["0x11ec", "0x001d"])
        );
        assert_eq!(cap.key_share_groups, vec!["0x11ec", "0x001d"]);
    }

    /// PC-009: 回放试跑门禁 —— 抓到的模板必须 100% 能被 build_from_template 接受。
    #[test]
    fn captured_template_passes_replay_dry_run() {
        let ch = craft_ch();
        let cap = parse_for_capture(&ch).expect("合法 ClientHello");
        assert!(
            tls_raw::build_from_template(&cap.bytes, b"example.com", &[1u8; 32], &[2u8; 32]).is_some(),
            "parse_for_capture 成功的模板必须能被回放引擎接受"
        );
    }
}
