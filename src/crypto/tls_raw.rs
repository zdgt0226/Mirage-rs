//! TLS 1.3 ClientHello 构造 —— byte-exact 模拟真实 Chromium 150 (Chrome/Edge).
//!
//! v0.4.5-alpha.11: 彻底重写. 旧版三浏览器 (Chrome/FF/Safari) 是 2019 年老指纹
//! (缺 ChaCha, 有假 00ff cipher, 缺现代扩展), JA3/JA4 匹配不上任何真实浏览器,
//! 反而成为独有可识别特征. 现按真实抓包 (Edge 150.0.4078 / Chrome 150.0.7871,
//! 均 Chromium 150) 精确复刻:
//!   - 15 cipher (含 cca9/cca8 ChaCha), 无假 00ff
//!   - 后量子 key_share X25519MLKEM768 (0x11ec, 1216B) + X25519 —— 2024+ Chromium
//!     默认, 使 ClientHello 达 ~1786B (旧版才 ~550B, 光大小就能区分)
//!   - ECH GREASE (fe0d) / ALPS (44cd) / cert_compress brotli (001b) / SCT (0012)
//!   - 扩展每连接随机洗牌 (GREASE 首尾固定), 复刻 Chrome 110+ 行为
//!   - 动态字段: client_random / session_id (塞 Poly1305 token) / SNI /
//!     key_share 公钥 / ECH enc / 各槽 GREASE 值 每连接随机
//!
//! 验证: 生成的 ClientHello JA4 = t13d1516h2_8daaf6152771_806a8c22fdea, 跟真实
//! Chromium 150 完全一致 (见 tests / dump_tls).
//!
//! v0.6.0: 加 Firefox 152 + OkHttp (Android Conscrypt) profile (均从真实抓包字节精确复刻) +
//! 加权轮换 (Chrome 60% / Firefox 25% / OkHttp 15%), 稀释"单一出口指纹一模一样"这个行为特征。
//! OkHttp 无 MLKEM (仅 X25519/P256/P384) —— 为让 ServerHello 模板对它也自洽, 模板 fetch 改用
//! OkHttp CH (曲线 = 所有 profile 交集), 得 X25519 模板, 对 Chrome/FF/OkHttp 全部一致。

use arc_swap::ArcSwap;
use rand::RngExt;
use ring::agreement::{self, EphemeralPrivateKey};
use ring::rand::SystemRandom;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, OnceLock};
use tracing::warn;

use super::tls_parse;

/// 自定义 ClientHello 模板 (捕获的真实浏览器指纹, 见 `mirage tls-capture` / API)。
/// 启动时若配置 `client_hello_template` 则装入; 支持热重载原子换装/清空 (与
/// `cipher::PADDING_SCHEME` 同模式, 免重启)。之后 [`build_client_hello_with_random`]
/// 用它替代内置 Chrome/FF/OkHttp 轮换 (仍替换 random/session_id/SNI 三处动态字段)。
static CUSTOM_TEMPLATE: LazyLock<ArcSwap<Option<Vec<u8>>>> =
    LazyLock::new(|| ArcSwap::from_pointee(None));

/// 装入自定义模板 (原子热换装)。启动调一次; 配置热重载时可重复调用切换生效。
pub fn set_custom_template(bytes: Vec<u8>) {
    CUSTOM_TEMPLATE.store(Arc::new(Some(bytes)));
}

/// 清空自定义模板 → 回落内置指纹轮换 (配置移除 `client_hello_template` 热重载时调)。
pub fn clear_custom_template() {
    CUSTOM_TEMPLATE.store(Arc::new(None));
}

const GREASE_VALUES: &[u16] = &[
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
    0x8A8A, 0x9A9A, 0xAAAA, 0xBABA, 0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

fn get_grease() -> u16 {
    let mut rng = rand::rng();
    GREASE_VALUES[rng.random_range(0..GREASE_VALUES.len())]
}

// ── Chromium 150 固定参数 (从真实抓包提取) ──────────────────────────────────

/// 15 个 cipher suite (GREASE 在运行时前置). 顺序即真实 Chromium 广播顺序.
const CHROMIUM_CIPHERS: [u16; 15] = [
    0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8,
    0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
];

/// supported_groups (0x000a) GREASE 之后的曲线: X25519MLKEM768, X25519, P256, P384.
const CHROMIUM_GROUPS: [u16; 4] = [0x11EC, 0x001D, 0x0017, 0x0018];

/// signature_algorithms (0x000d) 完整内容 (含 2B 列表长度前缀), 11 个算法.
const SIGALGS: &[u8] = &[
    0x00, 0x16, 0x09, 0x04, 0x09, 0x05, 0x09, 0x06, 0x04, 0x03, 0x08, 0x04,
    0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06, 0x06, 0x01,
];

/// ALPN (0x0010): h2, http/1.1.
const ALPN: &[u8] = &[
    0x00, 0x0c, 0x02, b'h', b'2', 0x08, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1',
];

/// application_settings ALPS (0x44cd): h2.
const ALPS: &[u8] = &[0x00, 0x03, 0x02, b'h', b'2'];

/// compress_certificate (0x001b): brotli (0x0002).
const CERT_COMPRESS: &[u8] = &[0x02, 0x00, 0x02];

/// status_request (0x0005): OCSP, 空 responder/extensions.
const STATUS_REQUEST: &[u8] = &[0x01, 0x00, 0x00, 0x00, 0x00];

/// ec_point_formats (0x000b): uncompressed.
const EC_POINT_FORMATS: &[u8] = &[0x01, 0x00];

/// psk_key_exchange_modes (0x002d): psk_dhe_ke.
const PSK_MODES: &[u8] = &[0x01, 0x01];

/// X25519MLKEM768 (0x11ec) 混合 key_share 值长度 = ML-KEM-768 ek (1184) + X25519 (32).
pub(crate) const HYBRID_KEYSHARE_LEN: usize = 1216;
/// ML-KEM-768 encapsulation key 长度.
pub(crate) const MLKEM768_EK_LEN: usize = 1184;

/// 生成一个**结构合法**的 ML-KEM-768 encapsulation key (1184 字节).
///
/// 真实 TLS 服务器 (Chrome camouflage 转发的对端) 会对 ML-KEM ek 做 FIPS 203 §7.2
/// 模数校验: ByteDecode_12 对 12-bit 系数取 mod q (q=3329), 要求 ByteEncode_12∘
/// ByteDecode_12 幂等 —— 即所有系数必须 < q. 纯随机字节约 19%/系数 会 ≥ q 导致
/// round-trip 失败, 服务器回 illegal_parameter 拒绝整个 ClientHello.
///
/// 这里把 768 个系数取在 [0, q) 后按 Kyber 12-bit 小端打包 (2 系数 → 3 字节),
/// 得到通过模数校验的合法 ek. 因为 Mirage 只借 ServerHello 不做真密钥派生, ek
/// 无需对应真实私钥 —— 服务器 encapsulate against 它能成功即可. 每连接新生成
/// (复刻真实 Chrome 每连接新密钥, 避免固定 key 成为指纹).
pub(crate) fn mlkem768_valid_encap_key() -> [u8; MLKEM768_EK_LEN] {
    const Q: u16 = 3329;
    let mut ek = [0u8; MLKEM768_EK_LEN];
    let mut rng = rand::rng();
    // 3 个多项式 × 256 系数 = 768 系数, 12-bit 打包 = 1152 字节
    let mut o = 0;
    for _ in 0..384 {
        let c0 = rng.random_range(0u16..Q);
        let c1 = rng.random_range(0u16..Q);
        ek[o] = (c0 & 0xff) as u8;
        ek[o + 1] = (((c0 >> 8) & 0x0f) as u8) | (((c1 & 0x0f) as u8) << 4);
        ek[o + 2] = ((c1 >> 4) & 0xff) as u8;
        o += 3;
    }
    // 32 字节 rho (任意)
    rand::fill(&mut ek[1152..MLKEM768_EK_LEN]);
    ek
}

/// 生成一个**合法**的 X25519 公钥 (32B)。用 ring 的真临时密钥对 —— 旧版直接
/// `rand::fill` 纯随机字节: X25519 u 坐标最高位约 50% 为 1 且不满足曲线约束,
/// 单包即可被被动 DPI 识破 (P0-03)。
/// ring 生成实际不会失败; 万一失败退回随机 32B 且 MSB 置 0 (RFC 7748 结构不变量),
/// 保证构造 ClientHello 永不 panic。
fn x25519_public_key() -> [u8; 32] {
    let rng = SystemRandom::new();
    if let Ok(private) = EphemeralPrivateKey::generate(&agreement::X25519, &rng) {
        if let Ok(pk) = private.compute_public_key() {
            if pk.as_ref().len() == 32 {
                let mut out = [0u8; 32];
                out.copy_from_slice(pk.as_ref());
                return out;
            }
        }
    }
    let mut out = [0u8; 32];
    rand::fill(&mut out);
    out[31] &= 0x7f;
    out
}

/// 生成一个**合法**的 P-256 公钥 (65B 未压缩点 `0x04 || X || Y`, 在曲线上)。
/// 旧版 `rand::fill` + 前缀 0x04 的点不在曲线上, 被动 DPI 可单包识破 (P0-03)。
/// 同 [`x25519_public_key`]: ring 生成实际不会失败, 失败退回结构占位保不 panic。
fn p256_public_key() -> [u8; 65] {
    let rng = SystemRandom::new();
    if let Ok(private) = EphemeralPrivateKey::generate(&agreement::ECDH_P256, &rng) {
        if let Ok(pk) = private.compute_public_key() {
            if pk.as_ref().len() == 65 {
                let mut out = [0u8; 65];
                out.copy_from_slice(pk.as_ref());
                return out;
            }
        }
    }
    let mut out = [0u8; 65];
    rand::fill(&mut out);
    out[0] = 0x04;
    out
}

/// 生成一个**合法**的 P-384 公钥 (97B 未压缩点 `0x04 || X || Y`, 在曲线上)。
/// 供模板回放刷新 key_share P-384 (0x0018, 97B) 条目用 (未来 Chrome 演进可能预发)。
/// 同 [`p256_public_key`]: ring 生成实际不会失败, 失败退回结构占位保不 panic。
fn p384_public_key() -> [u8; 97] {
    let rng = SystemRandom::new();
    if let Ok(private) = EphemeralPrivateKey::generate(&agreement::ECDH_P384, &rng) {
        if let Ok(pk) = private.compute_public_key() {
            if pk.as_ref().len() == 97 {
                let mut out = [0u8; 97];
                out.copy_from_slice(pk.as_ref());
                return out;
            }
        }
    }
    let mut out = [0u8; 97];
    rand::fill(&mut out);
    out[0] = 0x04;
    out
}

// ── 通用序列化 helper ──────────────────────────────────────────────────────

fn ext(ext_type: u16, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + data.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

fn sni_ext(sni_bytes: &[u8]) -> Vec<u8> {
    // RFC 6066: host_name 上限 255 字节。调用方 (build_from_template) 已强制;
    // 这里再断言一次防新调用方绕过。
    debug_assert!(sni_bytes.len() <= 255, "SNI host_name must fit in 255 bytes");
    let mut entry = Vec::with_capacity(3 + sni_bytes.len());
    entry.push(0); // name_type = host_name
    entry.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
    entry.extend_from_slice(sni_bytes);

    let mut data = Vec::with_capacity(2 + entry.len());
    data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    data.extend_from_slice(&entry);

    ext(0x0000, &data)
}

// ── Chromium 150 专属扩展构造 ───────────────────────────────────────────────

/// supported_versions (0x002b): [len=6][GREASE][TLS1.3][TLS1.2].
fn supported_versions_ext(grease_val: u16) -> Vec<u8> {
    let mut d = Vec::with_capacity(7);
    d.push(6);
    d.extend_from_slice(&grease_val.to_be_bytes());
    d.extend_from_slice(&0x0304u16.to_be_bytes());
    d.extend_from_slice(&0x0303u16.to_be_bytes());
    ext(0x002b, &d)
}

/// supported_groups (0x000a): GREASE + X25519MLKEM768/X25519/P256/P384.
fn supported_groups_ext(grease_val: u16) -> Vec<u8> {
    let mut g = Vec::new();
    g.extend_from_slice(&grease_val.to_be_bytes());
    for &grp in &CHROMIUM_GROUPS {
        g.extend_from_slice(&grp.to_be_bytes());
    }
    let mut data = Vec::with_capacity(2 + g.len());
    data.extend_from_slice(&(g.len() as u16).to_be_bytes());
    data.extend_from_slice(&g);
    ext(0x000a, &data)
}

/// key_share (0x0033): GREASE(1B) + X25519MLKEM768(1216B 随机) + X25519(32B 随机).
/// 公钥随机 —— Mirage 不做真 TLS 密钥派生, camouflage 转发时对端也只看结构.
fn key_share_ext(grease_val: u16) -> Vec<u8> {
    let mut list = Vec::with_capacity(HYBRID_KEYSHARE_LEN + 64);
    // GREASE 曲线, 1 字节占位 key
    list.extend_from_slice(&grease_val.to_be_bytes());
    list.extend_from_slice(&1u16.to_be_bytes());
    list.push(0x00);
    // X25519MLKEM768 (0x11ec) 混合: ML-KEM-768 ek (1184 合法) || X25519 (32 随机)
    list.extend_from_slice(&0x11ECu16.to_be_bytes());
    list.extend_from_slice(&(HYBRID_KEYSHARE_LEN as u16).to_be_bytes());
    list.extend_from_slice(&mlkem768_valid_encap_key());
    // X25519 尾部: 真临时公钥 (非纯随机字节, 见 x25519_public_key)
    list.extend_from_slice(&x25519_public_key());
    // 纯 X25519 (0x001d)
    list.extend_from_slice(&0x001Du16.to_be_bytes());
    list.extend_from_slice(&32u16.to_be_bytes());
    list.extend_from_slice(&x25519_public_key());

    let mut data = Vec::with_capacity(2 + list.len());
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    ext(0x0033, &data)
}

/// encrypted_client_hello GREASE (0xfe0d): type=outer, HKDF-SHA256/AES-128-GCM,
/// 随机 config_id + 32B enc + 208B payload = 250B (匹配真实 Chromium). GREASE ECH
/// 是伪造的, censor 无法校验加密内容, 随机字节即可.
fn ech_grease_ext() -> Vec<u8> {
    let mut c = Vec::with_capacity(250);
    c.push(0x00); // ECHClientHelloType.outer
    c.extend_from_slice(&0x0001u16.to_be_bytes()); // kdf_id = HKDF-SHA256
    c.extend_from_slice(&0x0001u16.to_be_bytes()); // aead_id = AES-128-GCM
    let mut cid = [0u8; 1];
    rand::fill(&mut cid);
    c.push(cid[0]); // config_id 随机
    c.extend_from_slice(&32u16.to_be_bytes()); // enc_len
    let mut enc = [0u8; 32];
    rand::fill(&mut enc);
    c.extend_from_slice(&enc);
    const PAYLOAD_LEN: usize = 208;
    c.extend_from_slice(&(PAYLOAD_LEN as u16).to_be_bytes());
    let mut payload = [0u8; PAYLOAD_LEN];
    rand::fill(&mut payload[..]);
    c.extend_from_slice(&payload);
    ext(0xfe0d, &c)
}

fn assemble(session_id: &[u8], client_random: &[u8], cipher_suites: &[u8], extensions: &[u8]) -> Vec<u8> {
    let mut hello_body = Vec::new();
    hello_body.extend_from_slice(b"\x03\x03");
    hello_body.extend_from_slice(client_random);
    hello_body.push(session_id.len() as u8);
    hello_body.extend_from_slice(session_id);
    hello_body.extend_from_slice(&(cipher_suites.len() as u16).to_be_bytes());
    hello_body.extend_from_slice(cipher_suites);
    hello_body.extend_from_slice(b"\x01\x00"); // compression methods
    hello_body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    hello_body.extend_from_slice(extensions);

    let mut hs = Vec::new();
    hs.push(0x01); // HandshakeType.client_hello
    let body_len = hello_body.len() as u32;
    hs.extend_from_slice(&body_len.to_be_bytes()[1..]); // 24-bit length
    hs.extend_from_slice(&hello_body);

    let mut record = Vec::new();
    record.extend_from_slice(b"\x16\x03\x01"); // Handshake, TLS 1.0 (兼容)
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);
    record
}

/// 构造 Chromium 150 ClientHello. 扩展中段每连接随机洗牌 (GREASE 首尾固定),
/// 复刻真实 Chrome 110+ 的 per-connection 洗牌行为.
pub fn build_chromium(sni_bytes: &[u8], session_id: &[u8], client_random: &[u8]) -> Vec<u8> {
    // ciphers: GREASE + 15 固定
    let cipher_grease = get_grease();
    let mut ciphers = Vec::with_capacity(32);
    ciphers.extend_from_slice(&cipher_grease.to_be_bytes());
    for &c in &CHROMIUM_CIPHERS {
        ciphers.extend_from_slice(&c.to_be_bytes());
    }

    // 各槽独立随机 GREASE 值 (JA3/JA4 排除 GREASE, 值不影响指纹哈希, 只需合法)。
    // supported_groups 与 key_share **共用同一 GREASE 值** (真实 Chromium 在这两个
    // 槽复用同一值; 两处不一致是可识别细节, P0-03)。
    let g_sv = get_grease();
    let g_groups_ks = get_grease();

    // 16 个中段扩展 (JA4 计 16 个非 GREASE 扩展)
    let mut middle: Vec<Vec<u8>> = vec![
        supported_versions_ext(g_sv),
        ech_grease_ext(),
        ext(0x000b, EC_POINT_FORMATS),
        ext(0x0017, b""),                 // extended_master_secret
        supported_groups_ext(g_groups_ks),
        ext(0x002d, PSK_MODES),
        ext(0x0023, b""),                 // session_ticket
        ext(0xff01, b"\x00"),             // renegotiation_info
        ext(0x0010, ALPN),
        ext(0x0005, STATUS_REQUEST),
        ext(0x0012, b""),                 // signed_certificate_timestamp
        sni_ext(sni_bytes),
        ext(0x44cd, ALPS),
        ext(0x000d, SIGALGS),
        key_share_ext(g_groups_ks),
        ext(0x001b, CERT_COMPRESS),
    ];

    // Fisher-Yates 洗牌中段 (首尾 GREASE 扩展不参与, 保持 Chrome 的书挡结构)
    let mut rng = rand::rng();
    for i in (1..middle.len()).rev() {
        let j = rng.random_range(0..=i);
        middle.swap(i, j);
    }

    // 首尾 GREASE 扩展的 type 必须不同 —— 否则重复扩展类型, 真实 TLS 服务器会
    // 回 illegal_parameter 拒绝 (真实 Chrome 也用两个不同 GREASE 值做书挡).
    let g_first = get_grease();
    let mut g_last = get_grease();
    while g_last == g_first {
        g_last = get_grease();
    }
    let mut exts = Vec::new();
    exts.extend_from_slice(&ext(g_first, b"")); // 首 GREASE 扩展 (空)
    for m in &middle {
        exts.extend_from_slice(m);
    }
    exts.extend_from_slice(&ext(g_last, b"\x00")); // 尾 GREASE 扩展 (1B)

    assemble(session_id, client_random, &ciphers, &exts)
}

// ── Firefox 152 固定参数 (从真实抓包提取, 4 样本对齐) ───────────────────────
// 与 Chromium 的关键差异: ①cipher 无 GREASE; ②扩展顺序固定不洗牌、无 GREASE 书挡;
// ③有 record_size_limit(001c)/delegated_credentials(0022); ④真 ECH 281B; ⑤key_share
// 三份 (MLKEM768+X25519+P256)。groups 含 11ec(MLKEM) → ServerHello 模板对 FF/Chrome 同样自洽。
const FIREFOX_CIPHERS: [u16; 16] = [
    0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc013, 0xc014,
    0x009c, 0x009d, 0x002f, 0x0035,
];
const FIREFOX_GROUPS: [u16; 7] = [0x11ec, 0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101];
/// signature_algorithms (0x000d) 内容 (含 2B 列表长度前缀), 11 个算法, 与 Chrome 略不同顺序.
const FIREFOX_SIGALGS: &[u8] = &[
    0x00, 0x16, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x08, 0x04, 0x08, 0x05, 0x08, 0x06, 0x04, 0x01,
    0x05, 0x01, 0x06, 0x01, 0x02, 0x03, 0x02, 0x01,
];
/// delegated_credentials (0x0022) 内容: 内层 sigalgs 列表 [len=8][0403 0503 0603 0203].
const FIREFOX_DELEG_CREDS: &[u8] = &[0x00, 0x08, 0x04, 0x03, 0x05, 0x03, 0x06, 0x03, 0x02, 0x03];
/// compress_certificate (0x001b): [len=6][zlib(0001) brotli(0002) zstd(0003)].
const FIREFOX_CERT_COMPRESS: &[u8] = &[0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03];

/// supported_versions (0x002b) Firefox 版: [len=4][TLS1.3][TLS1.2] —— 无 GREASE.
fn ff_supported_versions_ext() -> Vec<u8> {
    ext(0x002b, &[0x04, 0x03, 0x04, 0x03, 0x03])
}

/// supported_groups (0x000a) Firefox 版: 7 曲线, 无 GREASE.
fn ff_supported_groups_ext() -> Vec<u8> {
    let mut g = Vec::new();
    for &grp in &FIREFOX_GROUPS {
        g.extend_from_slice(&grp.to_be_bytes());
    }
    let mut data = Vec::with_capacity(2 + g.len());
    data.extend_from_slice(&(g.len() as u16).to_be_bytes());
    data.extend_from_slice(&g);
    ext(0x000a, &data)
}

/// key_share (0x0033) Firefox 版: 三份 X25519MLKEM768(1216)+X25519(32)+secp256r1(65), 无 GREASE.
/// 公钥随机 (Mirage 不做真密钥派生); MLKEM ek 需 FIPS-203 合法 (对端会校验), 其余随机即可.
fn ff_key_share_ext() -> Vec<u8> {
    let mut list = Vec::with_capacity(HYBRID_KEYSHARE_LEN + 128);
    // ① X25519MLKEM768: ek(1184 合法) || X25519(32 随机) = 1216
    list.extend_from_slice(&0x11ECu16.to_be_bytes());
    list.extend_from_slice(&(HYBRID_KEYSHARE_LEN as u16).to_be_bytes());
    list.extend_from_slice(&mlkem768_valid_encap_key());
    // X25519 尾部: 真临时公钥
    list.extend_from_slice(&x25519_public_key());
    // ② 纯 X25519: 真临时公钥
    list.extend_from_slice(&0x001Du16.to_be_bytes());
    list.extend_from_slice(&32u16.to_be_bytes());
    list.extend_from_slice(&x25519_public_key());
    // ③ secp256r1: 真临时公钥 (65B 未压缩点, 在曲线上; 旧版随机字节不在曲线上可被识破)
    list.extend_from_slice(&0x0017u16.to_be_bytes());
    list.extend_from_slice(&65u16.to_be_bytes());
    list.extend_from_slice(&p256_public_key());

    let mut data = Vec::with_capacity(2 + list.len());
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    ext(0x0033, &data)
}

/// ECH (0xfe0d) Firefox 版: 281B (payload 239). kdf 固定 HKDF-SHA256, aead 随机(观测 0001/0003),
/// config_id/enc/payload 每连接随机 —— GREASE ECH, 内容不可校验.
fn ff_ech_ext() -> Vec<u8> {
    let mut c = Vec::with_capacity(281);
    c.push(0x00); // outer
    c.extend_from_slice(&0x0001u16.to_be_bytes()); // kdf HKDF-SHA256
    let aead = if rand::rng().random_bool(0.5) { 0x0001u16 } else { 0x0003u16 };
    c.extend_from_slice(&aead.to_be_bytes());
    let mut cid = [0u8; 1];
    rand::fill(&mut cid);
    c.push(cid[0]);
    c.extend_from_slice(&32u16.to_be_bytes());
    let mut enc = [0u8; 32];
    rand::fill(&mut enc);
    c.extend_from_slice(&enc);
    const PAYLOAD_LEN: usize = 239;
    c.extend_from_slice(&(PAYLOAD_LEN as u16).to_be_bytes());
    let mut payload = [0u8; PAYLOAD_LEN];
    rand::fill(&mut payload[..]);
    c.extend_from_slice(&payload);
    ext(0xfe0d, &c)
}

/// 构造 Firefox 152 ClientHello. 扩展顺序**固定不洗牌**、全程无 GREASE (Firefox 真实行为).
pub fn build_firefox(sni_bytes: &[u8], session_id: &[u8], client_random: &[u8]) -> Vec<u8> {
    let mut ciphers = Vec::with_capacity(32);
    for &c in &FIREFOX_CIPHERS {
        ciphers.extend_from_slice(&c.to_be_bytes());
    }

    // 17 个扩展, 固定顺序 (跨 4 样本一致)
    let exts_list: Vec<Vec<u8>> = vec![
        sni_ext(sni_bytes),
        ext(0x0017, b""),                    // extended_master_secret
        ext(0xff01, b"\x00"),                // renegotiation_info
        ff_supported_groups_ext(),
        ext(0x000b, EC_POINT_FORMATS),
        ext(0x0023, b""),                    // session_ticket
        ext(0x0010, ALPN),
        ext(0x0005, STATUS_REQUEST),
        ext(0x0022, FIREFOX_DELEG_CREDS),    // delegated_credentials
        ext(0x0012, b""),                    // signed_certificate_timestamp
        ff_key_share_ext(),
        ff_supported_versions_ext(),
        ext(0x000d, FIREFOX_SIGALGS),
        ext(0x002d, PSK_MODES),              // psk_key_exchange_modes
        ext(0x001c, b"\x40\x01"),            // record_size_limit
        ext(0x001b, FIREFOX_CERT_COMPRESS),  // compress_certificate
        ff_ech_ext(),
    ];
    let mut exts = Vec::new();
    for e in &exts_list {
        exts.extend_from_slice(e);
    }

    assemble(session_id, client_random, &ciphers, &exts)
}

// ── OkHttp (Android Conscrypt/BoringSSL) 固定参数 (真实抓包, 2 样本对齐) ──────
// 与 Chrome 差异: ①无 MLKEM (groups/key_share 仅 X25519/P256/P384); ②supported_versions
// 含 TLS 1.1/1.0 (四版本); ③8 个 sigalgs; ④无 ECH/ALPS; ⑤padding 扩展补到 512B 定长;
// ⑥固定扩展顺序 (不洗牌), 但保留 GREASE (cipher/书挡/groups/key_share/versions 各槽)。
/// signature_algorithms 内容: [len=16] + 8 个算法.
const OKHTTP_SIGALGS: &[u8] = &[
    0x00, 0x10, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01, 0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06,
    0x06, 0x01,
];
/// OkHttp CH padding 目标: 补到 record payload = 512 字节 (BoringSSL 256~511B 补齐行为)。
const OKHTTP_PAD_TARGET: usize = 512;

/// supported_groups (0x000a) OkHttp: GREASE + X25519/P256/P384 (无 MLKEM)。
fn ok_supported_groups_ext(grease: u16) -> Vec<u8> {
    let mut g = Vec::new();
    g.extend_from_slice(&grease.to_be_bytes());
    for &grp in &[0x001du16, 0x0017, 0x0018] {
        g.extend_from_slice(&grp.to_be_bytes());
    }
    let mut data = Vec::with_capacity(2 + g.len());
    data.extend_from_slice(&(g.len() as u16).to_be_bytes());
    data.extend_from_slice(&g);
    ext(0x000a, &data)
}

/// supported_versions (0x002b) OkHttp: GREASE + TLS1.3/1.2/1.1/1.0。
fn ok_supported_versions_ext(grease: u16) -> Vec<u8> {
    let mut d = Vec::with_capacity(11);
    d.push(10);
    d.extend_from_slice(&grease.to_be_bytes());
    for &v in &[0x0304u16, 0x0303, 0x0302, 0x0301] {
        d.extend_from_slice(&v.to_be_bytes());
    }
    ext(0x002b, &d)
}

/// key_share (0x0033) OkHttp: GREASE(1B 占位) + X25519(32 随机)。无 MLKEM。
fn ok_key_share_ext(grease: u16) -> Vec<u8> {
    let mut list = Vec::new();
    list.extend_from_slice(&grease.to_be_bytes());
    list.extend_from_slice(&1u16.to_be_bytes());
    list.push(0x00);
    list.extend_from_slice(&0x001Du16.to_be_bytes());
    list.extend_from_slice(&32u16.to_be_bytes());
    list.extend_from_slice(&x25519_public_key());
    let mut data = Vec::with_capacity(2 + list.len());
    data.extend_from_slice(&(list.len() as u16).to_be_bytes());
    data.extend_from_slice(&list);
    ext(0x0033, &data)
}

/// 构造 OkHttp ClientHello. 固定扩展顺序; GREASE 各槽随机 (书挡两值互异); padding 补到 512B。
pub fn build_okhttp(sni_bytes: &[u8], session_id: &[u8], client_random: &[u8]) -> Vec<u8> {
    // ciphers: GREASE + Chrome 的 15 (OkHttp 用同一套 cipher 列表)
    let mut ciphers = Vec::with_capacity(32);
    ciphers.extend_from_slice(&get_grease().to_be_bytes());
    for &c in &CHROMIUM_CIPHERS {
        ciphers.extend_from_slice(&c.to_be_bytes());
    }

    // 书挡 GREASE 两值必须互异 (否则重复扩展类型被拒)
    let g_first = get_grease();
    let mut g_last = get_grease();
    while g_last == g_first {
        g_last = get_grease();
    }
    // supported_groups 与 key_share 共用同一 GREASE 值 (与 build_chromium 一致, P0-03)
    let g_groups_ks = get_grease();

    // 固定顺序 16 个扩展 (padding 之外)
    let mut exts_bytes = Vec::new();
    for e in [
        ext(g_first, b""),
        sni_ext(sni_bytes),
        ext(0x0017, b""),
        ext(0xff01, b"\x00"),
        ok_supported_groups_ext(g_groups_ks),
        ext(0x000b, EC_POINT_FORMATS),
        ext(0x0023, b""),
        ext(0x0010, ALPN),
        ext(0x0005, STATUS_REQUEST),
        ext(0x000d, OKHTTP_SIGALGS),
        ext(0x0012, b""),
        ok_key_share_ext(g_groups_ks),
        ext(0x002d, PSK_MODES),
        ok_supported_versions_ext(get_grease()),
        ext(0x001b, CERT_COMPRESS),
        ext(g_last, b"\x00"),
    ] {
        exts_bytes.extend_from_slice(&e);
    }

    // padding (0x0015): 补到 record payload = OKHTTP_PAD_TARGET(512)。先试拼一次量长度。
    let trial = assemble(session_id, client_random, &ciphers, &exts_bytes);
    let payload = trial.len() - 5; // record payload = handshake message
    if payload + 4 < OKHTTP_PAD_TARGET {
        let pad_len = OKHTTP_PAD_TARGET - payload - 4;
        exts_bytes.extend_from_slice(&ext(0x0015, &vec![0u8; pad_len]));
    }
    assemble(session_id, client_random, &ciphers, &exts_bytes)
}

/// 客户端指纹 profile. 轮换以稀释"单一出口指纹一模一样"这个行为特征.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Chromium,
    Firefox,
    OkHttp,
}

/// 加权随机选一个 profile (贴近真实桌面浏览器份额, 大头仍是 Chrome).
///
/// **进程级固定** (首次调用抽取一次, `OnceLock` 缓存): 旧版每连接跨 OS 随机轮换,
/// 同一节点到同一伪装站的连接会在短时间窗口内混合出现 Chrome→FF→Chrome 的指纹
/// 跳变 —— 这本身就是主动探测可识别的行为特征 (P0-03)。固定后单进程/节点指纹
/// 一致, 多样性由跨进程/节点保证 (部署上已足够)。
fn pick_profile() -> Profile {
    static PINNED: OnceLock<Profile> = OnceLock::new();
    *PINNED.get_or_init(|| {
        let r: f64 = rand::rng().random_range(0.0..1.0);
        if r < 0.60 {
            Profile::Chromium
        } else if r < 0.85 {
            Profile::Firefox
        } else {
            Profile::OkHttp
        }
    })
}

/// 生成 ClientHello + client_random. session_id 携带 Mirage 的 Poly1305 认证 token
/// (Chromium/Firefox 都用 32B session_id, 完美契合)。profile 每次轮换。
pub fn build_client_hello(server_name: &str, session_id: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let mut client_random = [0u8; 32];
    rand::fill(&mut client_random);
    (build_client_hello_with_random(server_name, session_id, &client_random), client_random)
}

/// 同 [`build_client_hello`], 但 client_random 由调用方指定。
///
/// PFS 用: 传入客户端一次性 X25519 公钥当 ClientHello.random (见 crypto::pfs) —— 任意 32B
/// 都是合法 X25519 公钥且看起来均匀随机, 故指纹与随机 random 无异, 服务端读它做 ECDH。
pub fn build_client_hello_with_random(
    server_name: &str,
    session_id: &[u8; 32],
    client_random: &[u8; 32],
) -> Vec<u8> {
    // 配了自定义模板 -> 复刻真实抓包指纹 (替换 SNI/session_id/random)。模板异常时落回内置轮换保连通。
    if let Some(tpl) = CUSTOM_TEMPLATE.load().as_ref() {
        if let Some(ch) = build_from_template(tpl, server_name.as_bytes(), session_id, client_random) {
            return ch;
        }
    }
    match pick_profile() {
        Profile::Chromium => build_chromium(server_name.as_bytes(), session_id, client_random),
        Profile::Firefox => build_firefox(server_name.as_bytes(), session_id, client_random),
        Profile::OkHttp => build_okhttp(server_name.as_bytes(), session_id, client_random),
    }
}

#[cfg(test)]
fn u16be(b: &[u8], off: usize) -> Option<usize> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]) as usize)
}

/// 就地把 `off` 处大端 u16 长度字段加上 `delta` (SNI 变长后修外层长度用)。
fn patch_u16(b: &mut [u8], off: usize, delta: isize) {
    let v = (u16::from_be_bytes([b[off], b[off + 1]]) as isize + delta) as u16;
    b[off..off + 2].copy_from_slice(&v.to_be_bytes());
}

/// 同 [`patch_u16`] 但目标是 24-bit 长度 (handshake body len)。
fn patch_u24(b: &mut [u8], off: usize, delta: isize) {
    let cur = ((b[off] as isize) << 16) | ((b[off + 1] as isize) << 8) | b[off + 2] as isize;
    let v = (cur + delta) as u32;
    b[off] = (v >> 16) as u8;
    b[off + 1] = (v >> 8) as u8;
    b[off + 2] = v as u8;
}

/// 用捕获的真实 ClientHello 模板 `tpl` 构造出站握手, 只替换三处动态字段:
/// - random  (偏移 11, 32B) ← PFS 一次性 X25519 公钥 (`client_random`)
/// - session_id (偏移 44, 32B) ← Mirage Poly1305 认证 token (`session_id`)
/// - SNI ← `server_name` (camouflage_host; 变长 -> 重编 server_name 扩展 + 修 record/handshake/extensions 三层长度)
///
/// 另对模板做**动态字段刷新** (等长替换, 不动任何长度字段): GREASE 槽、key_share
/// 临时公钥、ECH 密文/payload —— 否则同一模板每连接重放同一份静态 key_share/ECH
/// = 被动可辨指纹 (P0-03)。
/// 模板非法 (非 TLS1.3 CH / session_id≠32 / 无 SNI 扩展 / 长度越界 / 含
/// pre_shared_key 或 early_data / SNI > 255B / record 超 16384B) 返 `None`,
/// 调用方落回内置轮换。
pub fn build_from_template(
    tpl: &[u8],
    server_name: &[u8],
    session_id: &[u8; 32],
    client_random: &[u8; 32],
) -> Option<Vec<u8>> {
    // RFC 6066: host_name 上限 255 字节。
    if server_name.is_empty() || server_name.len() > 255 {
        return None;
    }
    // 解析 CH 头: 0x16 record + 0x01 ClientHello + record/hs 边界 +
    // version/random/session_id/cipher_suites/compression (session_id_len 在偏移 43)。
    let ch = tls_parse::parse_client_hello(tpl)?;
    if ch.session_id.len() != 32 {
        return None; // Mirage token 必须占满 32B session_id
    }
    let ext_total_off = ch.extensions_len_offset?; // 无扩展长度字段 → 无法替换 SNI
    let ext_end = ch.extensions_end;
    if ext_end > tpl.len() {
        return None;
    }
    let cs_len = ch.cipher_suites.len();
    // 走扩展链找 server_name (0x0000); 同时拒绝含 pre_shared_key (0x0029) /
    // early_data (0x002a) 的模板 —— 重放它们会让真实服务器尝试 PSK/early-data
    // 恢复, 而 Mirage 没有对应会话状态, 握手必败且可识别 (P0-03)。
    let (mut sni_off, mut sni_total) = (0usize, 0usize);
    let mut rejected = false;
    // 最后一个完整解析扩展的末尾位置 (区分"扩展链越界"与"尾部残字节", 见下)。
    let mut exts_stop = ext_total_off + 2;
    let walk_ok = tls_parse::walk_extensions(tpl, ext_total_off + 2, ext_end, |ext| {
        exts_stop = ext.data_offset + ext.data.len();
        match ext.ext_type {
            0x0029 | 0x002a => rejected = true,
            0x0000 if sni_total == 0 => {
                sni_off = ext.offset;
                sni_total = 4 + ext.data.len();
            }
            _ => {}
        }
    });
    if rejected || sni_total == 0 || sni_off + sni_total > ext_end {
        return None; // 模板无 SNI 或越界, 无法替换
    }
    // walk_extensions 返回 false 有两种情形, 与原手写版对齐:
    // - 某扩展数据越过 ext_end (链越界) → 拒绝;
    // - 尾部残 1-3 字节 (不足一个扩展头) → 只要已找到 SNI 即容忍 (原版 while 循环同样静默退出)。
    if !walk_ok && ext_end - exts_stop >= 4 {
        return None; // 扩展链越界
    }

    // 拼接: [..sni_off] + 新 server_name 扩展 + [sni_off+sni_total..]
    let new_ext = sni_ext(server_name);
    let delta = new_ext.len() as isize - sni_total as isize;
    let mut out = Vec::with_capacity((tpl.len() as isize + delta).max(0) as usize);
    out.extend_from_slice(&tpl[..sni_off]);
    out.extend_from_slice(&new_ext);
    out.extend_from_slice(&tpl[sni_off + sni_total..]);

    // 覆写固定偏移动态字段 (均在 SNI 之前, 不受 delta 影响)
    out[11..43].copy_from_slice(client_random);
    out[44..76].copy_from_slice(session_id);

    // 修三层长度 (SNI 扩展在三者内部, 各加 delta); record 长度不得超 TLS 明文上限,
    // 且三层长度均不可下溢为负。
    let new_record_len = u16::from_be_bytes([out[3], out[4]]) as isize + delta;
    let new_hs_len = u32::from_be_bytes([0, out[6], out[7], out[8]]) as isize + delta;
    let new_ext_len = u16::from_be_bytes([out[ext_total_off], out[ext_total_off + 1]]) as isize + delta;
    if !(0..=16384).contains(&new_record_len)
        || !(0..=16384).contains(&new_hs_len)
        || !(0..=16384).contains(&new_ext_len)
    {
        return None;
    }
    patch_u16(&mut out, 3, delta); // record length
    patch_u24(&mut out, 6, delta); // handshake body length (uint24)
    patch_u16(&mut out, ext_total_off, delta); // extensions total length

    // 动态字段刷新 (等长替换, 不影响三层长度与 JA4): cipher 首槽 GREASE +
    // 扩展里的 GREASE 槽 / key_share 临时公钥 / ECH 密文与 payload。
    let new_ext_total = new_ext_len as usize;
    let new_ext_start = ext_total_off + 2;
    let new_ext_end = new_ext_start.checked_add(new_ext_total)?;
    if new_ext_end > out.len() {
        return None;
    }
    let cipher_grease_off = if cs_len >= 2 { Some(76 + 2) } else { None };
    // 扩展区每连接随机洗牌 (PC-009, 复刻 Chrome 110+ 每连接随机 JA3): 首尾 GREASE 书挡、
    // 0x0015 padding 与 0x0029 (入口已拦截) 保持原索引位, 其余普通扩展槽随机重排 ——
    // 否则捕获模板的扩展顺序跨连接恒定 = 易被识别为静态重放。
    shuffle_extension_slots(&mut out, new_ext_start, new_ext_end);
    refresh_dynamic_fields(&mut out, new_ext_start, new_ext_end, cipher_grease_off);
    Some(out)
}

/// 扩展槽每连接随机洗牌 (等长重排: 总长度、三层长度字段与 JA4 均不变; JA3 因扩展
/// 顺序变化而自然随机)。规则 (PC-009):
/// - 首/尾 GREASE 书挡扩展保持原索引位不动;
/// - `0x0015` (padding) 若存在保持原位 (原相对尾位) 不动;
/// - `0x0029` (pre_shared_key, 入口已拦截) 不动;
/// - 其余普通扩展槽随机重排, 使每次握手 JA3 自然随机变化、JA4 恒定 (JA4 按排序集计扩展)。
fn shuffle_extension_slots(out: &mut Vec<u8>, ext_start: usize, ext_end: usize) {
    let mut slots: Vec<(usize, usize)> = Vec::new(); // (起始偏移, 总长)
    if !tls_parse::walk_extensions(out, ext_start, ext_end, |ext| {
        slots.push((ext.offset, 4 + ext.data.len()));
    }) {
        return; // 扩展链畸形/不恰好走到 ext_end: 不洗 (安全退回)
    }
    let n = slots.len();
    if n < 2 {
        return;
    }
    let type_at = |i: usize| u16::from_be_bytes([out[slots[i].0], out[slots[i].0 + 1]]);
    let mut pinned = vec![false; n];
    if is_grease_val(type_at(0)) {
        pinned[0] = true; // 首 GREASE 书挡
    }
    if is_grease_val(type_at(n - 1)) {
        pinned[n - 1] = true; // 尾 GREASE 书挡
    }
    let types: Vec<u16> = (0..n).map(type_at).collect();
    for (i, &t) in types.iter().enumerate() {
        if t == 0x0015 || t == 0x0029 {
            pinned[i] = true; // padding 留尾 / PSK 已拦截, 均不动
        }
    }
    let mut movable: Vec<usize> = (0..n).filter(|i| !pinned[*i]).collect();
    if movable.len() < 2 {
        return;
    }
    let mut rng = rand::rng();
    for i in (1..movable.len()).rev() {
        movable.swap(i, rng.random_range(0..=i));
    }
    // 按新顺序重建扩展区 (槽多重集不变 → 总长不变, 三层长度字段无需再修)。
    let mut order = Vec::with_capacity(n);
    let mut mi = 0;
    for (i, &p) in pinned.iter().enumerate() {
        if p {
            order.push(i);
        } else {
            order.push(movable[mi]);
            mi += 1;
        }
    }
    let mut area = Vec::with_capacity(ext_end - ext_start);
    for &i in &order {
        let (off, len) = slots[i];
        area.extend_from_slice(&out[off..off + len]);
    }
    out.splice(ext_start..ext_end, area);
}

/// 就地刷新 ClientHello 模板里的"动态字段" (全部**等长**替换, 不动任何长度字段,
/// 故不影响 JA3/JA4 与三层长度):
/// - GREASE 槽: cipher 首槽 / 书挡扩展类型 / supported_versions、supported_groups、
///   key_share 首条目 —— 旧版原样重放抓包时的静态 GREASE 值 = 可识别细节。
///   书挡 (扩展类型位 GREASE) 的值互异 (重复扩展类型会被真实服务器拒)。
/// - key_share (0x0033): 每条目换全新合法临时公钥 (X25519 32B / P-256 65B /
///   X25519MLKEM768 1216B) —— 旧版重放同一份静态公钥 = 被动指纹。
/// - ECH (0xfe0d): 随机化 enc + payload (若存在)。
///
/// 畸形/截断结构直接停止刷新, 绝不 panic。
fn refresh_dynamic_fields(
    out: &mut [u8],
    ext_start: usize,
    ext_end: usize,
    cipher_grease_off: Option<usize>,
) {
    // 各槽取**独立随机** GREASE 值 (与真 BoringSSL/Chrome 一致): cipher 首槽 /
    // supported_versions / supported_groups+key_share 各自独立 (仅后者两者共享同一值,
    // 与 build_chromium/build_okhttp 的 groups==key_share 约束一致)。
    let g_cipher = get_grease();
    let g_sv = get_grease();
    let g_groups_ks = get_grease();

    // cipher 首槽 GREASE (偏移固定, 等长替换)
    if let Some(off) = cipher_grease_off {
        if off + 2 <= out.len() && is_grease_val(u16::from_be_bytes([out[off], out[off + 1]])) {
            out[off..off + 2].copy_from_slice(&g_cipher.to_be_bytes());
        }
    }

    // 先扫一遍收集扩展槽与 GREASE 书挡位置 (避免边遍历边改类型导致重解析错位)
    #[derive(Clone, Copy)]
    struct Slot {
        etype_off: usize,
        data_off: usize,
        data_len: usize,
        etype: u16,
    }
    let mut slots: Vec<Slot> = Vec::new();
    let _ = tls_parse::walk_extensions(out, ext_start, ext_end, |ext| {
        slots.push(Slot {
            etype_off: ext.offset,
            data_off: ext.data_offset,
            data_len: ext.data.len(),
            etype: ext.ext_type,
        });
    });

    // GREASE 书挡 (扩展类型位): 每槽换新值且互异。
    let grease_slots: Vec<usize> = slots
        .iter()
        .enumerate()
        .filter(|(_, s)| is_grease_val(s.etype))
        .map(|(i, _)| i)
        .collect();
    for (idx, &si) in grease_slots.iter().enumerate() {
        let v = if idx > 0 {
            // 与前一书挡值互异 (书挡只要求彼此不同)
            let prev = u16::from_be_bytes([
                out[slots[grease_slots[idx - 1]].etype_off],
                out[slots[grease_slots[idx - 1]].etype_off + 1],
            ]);
            let mut v = get_grease();
            while v == prev {
                v = get_grease();
            }
            v
        } else {
            get_grease()
        };
        let off = slots[si].etype_off;
        out[off..off + 2].copy_from_slice(&v.to_be_bytes());
    }

    for s in &slots {
        let d = s.data_off;
        let l = s.data_len;
        match s.etype {
            // key_share: 每条目换全新合法临时公钥 (等长替换)。
            0x0033 if d + l <= out.len() => {
                refresh_key_share_list(&mut out[d..d + l], g_groups_ks);
            }
            // supported_groups: data = [list_len 2][groups...], 首条目 (GREASE)
            // 在 d+2 —— 与 key_share 共用刷新值。
            0x000a if l >= 4 && is_grease_val(u16::from_be_bytes([out[d + 2], out[d + 3]])) => {
                out[d + 2..d + 4].copy_from_slice(&g_groups_ks.to_be_bytes());
            }
            // supported_versions 首条目 GREASE (data: [len][ver...]) —— 独立随机值。
            0x002b if l >= 3 && is_grease_val(u16::from_be_bytes([out[d + 1], out[d + 2]])) => {
                out[d + 1..d + 3].copy_from_slice(&g_sv.to_be_bytes());
            }
            // ECH: 随机化 enc + payload。
            0xfe0d if d + l <= out.len() => {
                refresh_ech_payload(&mut out[d..d + l]);
            }
            _ => {}
        }
    }
}

/// 把 key_share 扩展 data (list_len + 条目序列) 里的每个条目换成全新合法临时
/// 公钥 (等长替换)。GREASE 首条目换值; 不支持的 group/长度保持原样 (未知非 GREASE
/// 曲线一次性 warn, 防静默重放静态公钥)。
/// 未知非 GREASE 曲线仅告警一次 (进程级), 防模板回放热路径刷屏。
static UNKNOWN_KEY_SHARE_GROUP_WARNED: AtomicBool = AtomicBool::new(false);

fn refresh_key_share_list(data: &mut [u8], grease_shared: u16) {
    if data.len() < 2 {
        return;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if 2 + list_len > data.len() {
        return;
    }
    let end = 2 + list_len;
    let mut p = 2;
    while p + 4 <= end {
        let group = u16::from_be_bytes([data[p], data[p + 1]]);
        let klen = u16::from_be_bytes([data[p + 2], data[p + 3]]) as usize;
        if p + 4 + klen > end {
            break;
        }
        if is_grease_val(group) {
            data[p..p + 2].copy_from_slice(&grease_shared.to_be_bytes());
        }
        let key = &mut data[p + 4..p + 4 + klen];
        match (group, klen) {
            (0x001d, 32) => key.copy_from_slice(&x25519_public_key()),
            (0x0017, 65) => key.copy_from_slice(&p256_public_key()),
            (0x0018, 97) => key.copy_from_slice(&p384_public_key()),
            (0x11ec, HYBRID_KEYSHARE_LEN) => {
                key[..MLKEM768_EK_LEN].copy_from_slice(&mlkem768_valid_encap_key());
                key[MLKEM768_EK_LEN..].copy_from_slice(&x25519_public_key());
            }
            _ => {
                // 未知非 GREASE 曲线 (未来 Chrome 演进): 保持原字节但**一次性**告警 ——
                // 防静默跨连接重放未来新曲线的静态公钥 (被动指纹)。
                if !is_grease_val(group)
                    && !UNKNOWN_KEY_SHARE_GROUP_WARNED.swap(true, Ordering::Relaxed)
                {
                    warn!(
                        "tls_raw: template key_share has unknown non-GREASE group 0x{group:04x} (len {klen}); \
                         keeping its static key bytes - consider updating Mirage curve support"
                    );
                }
            }
        }
        p += 4 + klen;
    }
}

/// 随机化 ECH (0xfe0d) 的 config_id + enc + payload (等长)。结构:
/// `[type 1][kdf 2][aead 2][cid 1][enc_len 2][enc N][payload_len 2][payload M]`
/// (build_chromium/build_firefox 的 ECH 均此布局)。enc 为 32B 时用真 X25519
/// 公钥 (RFC 9180 DHKEM(X25519) 合法公钥, MSB 恒 0)。
fn refresh_ech_payload(data: &mut [u8]) {
    // 最小结构: 1+2+2+1+2+2 = 10B (enc_len=0, payload_len=0)
    if data.len() < 10 {
        return;
    }
    let enc_len = u16::from_be_bytes([data[6], data[7]]) as usize;
    let enc_start = 8;
    let payload_len_off = enc_start + enc_len;
    if payload_len_off + 2 > data.len() {
        return;
    }
    let payload_len = u16::from_be_bytes([data[payload_len_off], data[payload_len_off + 1]]) as usize;
    let payload_start = payload_len_off + 2;
    if payload_start + payload_len > data.len() {
        return;
    }
    // config_id (data[5], 1B) 每连接随机化。
    rand::fill(&mut data[5..6]);
    // enc: 32B 时用真 X25519 公钥 (RFC 9180 DHKEM(X25519) 合法公钥, MSB 恒 0 ——
    // 纯随机字节约 50% MSB=1, 单包即可被被动 DPI 识破); 其他长度保持随机。
    if enc_len == 32 {
        data[enc_start..payload_len_off].copy_from_slice(&x25519_public_key());
    } else {
        rand::fill(&mut data[enc_start..payload_len_off]);
    }
    rand::fill(&mut data[payload_start..payload_start + payload_len]);
}

/// 指定 profile 构造 (供 dump/测试用, 不轮换)。
pub fn build_with_profile(profile: Profile, server_name: &str, session_id: &[u8; 32]) -> (Vec<u8>, [u8; 32]) {
    let mut client_random = [0u8; 32];
    rand::fill(&mut client_random);
    let record = match profile {
        Profile::Chromium => build_chromium(server_name.as_bytes(), session_id, &client_random),
        Profile::Firefox => build_firefox(server_name.as_bytes(), session_id, &client_random),
        Profile::OkHttp => build_okhttp(server_name.as_bytes(), session_id, &client_random),
    };
    (record, client_random)
}

fn is_grease_val(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

/// 计算 ClientHello 的 **JA4** 指纹 (FoxIO spec)。对照 harness / 自诊断用: 生成的 CH 与真实
/// 抓包 JA4 一致, 才证明 mimicry 成立。GREASE 全程排除, 不受 SNI 内容/random/GREASE 值影响。
/// 格式: {a}_{b}_{c} —— a=元数据(版本/SNI/cipher数/扩展数/ALPN), b=cipher 集合哈希, c=扩展+sigalg 哈希。
pub fn ja4(ch: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let h12 = |s: &str| -> String { hex::encode(&Sha256::digest(s.as_bytes())[..6]) };

    // 解析 (带完整边界检查, 畸形或截断输入退化为已解析部分指纹, 永不 panic)
    let mut i = 5 + 4 + 2 + 32;
    let mut ciphers: Vec<u16> = Vec::new();
    let mut exts: Vec<u16> = Vec::new();
    let mut sni = false;
    let mut alpn: Option<String> = None;
    let mut sigalgs: Vec<u16> = Vec::new();
    let mut max_ver: u16 = 0x0303;

    'parse: {
        let Some(&sid_b) = ch.get(i) else { break 'parse };
        let sid = sid_b as usize;
        i += 1 + sid;
        if i + 2 > ch.len() {
            break 'parse;
        }
        let cl = u16::from_be_bytes([ch[i], ch[i + 1]]) as usize;
        i += 2;
        if i + cl > ch.len() {
            break 'parse;
        }
        ciphers = (0..cl)
            .step_by(2)
            .filter_map(|j| {
                if j + 1 < cl {
                    Some(u16::from_be_bytes([ch[i + j], ch[i + j + 1]]))
                } else {
                    None
                }
            })
            .filter(|c| !is_grease_val(*c))
            .collect();
        i += cl;
        let Some(&cm_b) = ch.get(i) else { break 'parse };
        let cm = cm_b as usize;
        i += 1 + cm;
        if i + 2 > ch.len() {
            break 'parse;
        }
        let el = u16::from_be_bytes([ch[i], ch[i + 1]]) as usize;
        i += 2;
        let end = (i + el).min(ch.len());

        while i + 4 <= end {
            let et = u16::from_be_bytes([ch[i], ch[i + 1]]);
            let le = u16::from_be_bytes([ch[i + 2], ch[i + 3]]) as usize;
            if i + 4 + le > end {
                break;
            }
            let data = &ch[i + 4..i + 4 + le];
            i += 4 + le;
            if is_grease_val(et) {
                continue;
            }
            exts.push(et);
            match et {
                0x0000 => sni = true,
                0x0010 if data.len() >= 3 => {
                    let pl = data[2] as usize;
                    if data.len() >= 3 + pl {
                        alpn = Some(String::from_utf8_lossy(&data[3..3 + pl]).to_string());
                    }
                }
                0x002b if !data.is_empty() => {
                    let vl = data[0] as usize;
                    let mut k = 1;
                    while k + 1 < 1 + vl && k + 1 < data.len() {
                        let v = u16::from_be_bytes([data[k], data[k + 1]]);
                        if !is_grease_val(v) && v > max_ver {
                            max_ver = v;
                        }
                        k += 2;
                    }
                }
                0x000d if data.len() >= 2 => {
                    let sl = u16::from_be_bytes([data[0], data[1]]) as usize;
                    let mut k = 2;
                    while k + 1 < 2 + sl && k + 1 < data.len() {
                        sigalgs.push(u16::from_be_bytes([data[k], data[k + 1]]));
                        k += 2;
                    }
                }
                _ => {}
            }
        }
    }

    // JA4_a
    let ver = match max_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let sni_c = if sni { "d" } else { "i" };
    let alpn_c = match &alpn {
        Some(a) if !a.is_empty() => {
            let b = a.as_bytes();
            format!("{}{}", b[0] as char, b[b.len() - 1] as char)
        }
        _ => "00".to_string(),
    };
    let a = format!(
        "t{}{}{:02}{:02}{}",
        ver,
        sni_c,
        ciphers.len().min(99),
        exts.len().min(99),
        alpn_c
    );

    // JA4_b: 排序 cipher (去 GREASE) 的哈希
    let mut cs = ciphers.clone();
    cs.sort();
    let cs_str = cs.iter().map(|c| format!("{:04x}", c)).collect::<Vec<_>>().join(",");
    let b = h12(&cs_str);

    // JA4_c: 排序扩展 (去 GREASE/SNI(0000)/ALPN(0010)) + "_" + sigalgs (原序) 的哈希
    let mut es: Vec<u16> = exts.iter().copied().filter(|e| *e != 0x0000 && *e != 0x0010).collect();
    es.sort();
    let es_str = es.iter().map(|e| format!("{:04x}", e)).collect::<Vec<_>>().join(",");
    let sa_str = sigalgs.iter().map(|s| format!("{:04x}", s)).collect::<Vec<_>>().join(",");
    let c = h12(&format!("{}_{}", es_str, sa_str));

    format!("{}_{}_{}", a, b, c)
}

pub fn build_fake_client_tail(cipher: u16) -> Vec<u8> {
    // 尾巴 body 随 ServerHello 协商套件变化:
    // - 0x1302 (TLS_AES_256_GCM_SHA384): 4B hs 头 + 48B SHA-384 verify_data + 1B 内容类型 + 16B tag = 69B 体
    // - 其它 (0x1301 TLS_AES_128_GCM_SHA256 / 0x1303 TLS_CHACHA20_POLY1305_SHA256):
    //   4B hs 头 + 32B SHA-256 verify_data + 1B 内容类型 + 16B tag = 53B 体
    let body_len = if cipher == 0x1302 { 69 } else { 53 };
    let ccs = b"\x14\x03\x03\x00\x01\x01";
    let mut finished_body = vec![0u8; body_len];
    rand::fill(&mut finished_body[..]);

    let mut record = Vec::with_capacity(ccs.len() + 5 + body_len);
    record.extend_from_slice(ccs);
    record.extend_from_slice(b"\x17\x03\x03");
    record.extend_from_slice(&(body_len as u16).to_be_bytes());
    record.extend_from_slice(&finished_body);
    record
}

#[cfg(test)]
mod template_tests {
    use super::*;

    /// 从 out 里解析 SNI host (走扩展链找 0x0000)。
    fn sni_of(ch: &[u8]) -> Option<String> {
        let mut p = 44 + ch[43] as usize;
        let cs = u16be(ch, p)?;
        p += 2 + cs;
        let comp = ch[p] as usize;
        p += 1 + comp;
        let total = u16be(ch, p)?;
        p += 2;
        let end = p + total;
        while p + 4 <= end {
            let t = u16be(ch, p)?;
            let l = u16be(ch, p + 2)?;
            if t == 0x0000 {
                // data: list_len(2) name_type(1) host_len(2) host
                let host_len = u16be(ch, p + 4 + 3)?;
                let s = p + 4 + 5;
                return Some(String::from_utf8_lossy(&ch[s..s + host_len]).into_owned());
            }
            p += 4 + l;
        }
        None
    }

    #[test]
    fn template_replay_preserves_ja4_and_swaps_dynamic_fields() {
        let sid0 = [0x11u8; 32];
        let rnd0 = [0x22u8; 32];
        // 用内置 Chromium CH 当"捕获模板" (真实结构, 含变长 SNI)
        let tpl = build_chromium(b"www.cloudflare.com", &sid0, &rnd0);

        let sid1 = [0xABu8; 32];
        let rnd1 = [0xCDu8; 32];
        let out = build_from_template(&tpl, b"apple.com", &sid1, &rnd1)
            .expect("template should replay");

        // 指纹不因 SNI/token/random 变化而变 (JA4 排除 SNI 内容/random)
        assert_eq!(ja4(&tpl), ja4(&out), "JA4 must survive substitution");
        // 动态字段替换到位
        assert_eq!(&out[11..43], &rnd1, "random swapped");
        assert_eq!(&out[44..76], &sid1, "session_id swapped");
        assert_eq!(sni_of(&out).as_deref(), Some("apple.com"), "SNI swapped");
        // 三层长度自洽 (SNI 从 18B 缩到 9B)
        assert_eq!(u16be(&out, 3).unwrap(), out.len() - 5, "record len");
        let hs = ((out[6] as usize) << 16) | ((out[7] as usize) << 8) | out[8] as usize;
        assert_eq!(hs, out.len() - 9, "handshake body len");
        assert!(out.len() < tpl.len(), "shorter SNI -> shorter record");
    }

    #[test]
    fn template_rejects_bad_input() {
        let sid = [0u8; 32];
        let rnd = [0u8; 32];
        assert!(build_from_template(b"\x16\x03\x01", b"x", &sid, &rnd).is_none()); // 截断
        assert!(build_from_template(&[0u8; 80], b"x", &sid, &rnd).is_none()); // 非 CH
        // session_id 非 32B: 造个短 sid 的合法头
        let mut bad = build_chromium(b"a.com", &sid, &rnd);
        bad[43] = 31;
        assert!(build_from_template(&bad, b"x", &sid, &rnd).is_none());
    }

    #[test]
    fn test_fake_client_tail_lengths() {
        // 0x1302: 6B CCS + 5B hdr + 69B body = 80B
        let tail_1302 = build_fake_client_tail(0x1302);
        assert_eq!(tail_1302.len(), 80);
        assert_eq!(&tail_1302[..6], b"\x14\x03\x03\x00\x01\x01");
        assert_eq!(&tail_1302[6..9], b"\x17\x03\x03");
        assert_eq!(u16::from_be_bytes([tail_1302[9], tail_1302[10]]), 69);

        // 0x1301: 6B CCS + 5B hdr + 53B body = 64B
        let tail_1301 = build_fake_client_tail(0x1301);
        assert_eq!(tail_1301.len(), 64);
        assert_eq!(&tail_1301[..6], b"\x14\x03\x03\x00\x01\x01");
        assert_eq!(&tail_1301[6..9], b"\x17\x03\x03");
        assert_eq!(u16::from_be_bytes([tail_1301[9], tail_1301[10]]), 53);

        // 0x1303: 6B CCS + 5B hdr + 53B body = 64B
        let tail_1303 = build_fake_client_tail(0x1303);
        assert_eq!(tail_1303.len(), 64);
        assert_eq!(&tail_1303[..6], b"\x14\x03\x03\x00\x01\x01");
        assert_eq!(&tail_1303[6..9], b"\x17\x03\x03");
        assert_eq!(u16::from_be_bytes([tail_1303[9], tail_1303[10]]), 53);
    }

    #[test]
    fn ja4_handles_truncated_and_malformed_inputs_without_panic() {
        let sid = [0x11u8; 32];
        let rnd = [0x22u8; 32];
        let full = build_chromium(b"example.com", &sid, &rnd);
        // 任意位置截断 (包括空切片、半截头部、半截扩展) 均不得 panic
        for cut in 0..=full.len() {
            let fp = ja4(&full[..cut]);
            assert!(fp.starts_with('t'));
        }
        // 全 0xFF 畸形长度字段亦不得 panic
        let malformed = [0xFFu8; 128];
        let fp = ja4(&malformed);
        assert!(fp.starts_with('t'));
    }

    // ── P0-03: 真临时公钥 / GREASE 对齐 / 模板刷新与拒绝 ────────────────────────

    /// 走扩展链收集全部 key_share (0x0033) 条目: Vec<(group, key 字节)> (保持列表顺序)。
    fn key_share_entries(ch: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut p = 44 + ch[43] as usize;
        let cs = u16be(ch, p).expect("cipher len");
        p += 2 + cs;
        let comp = ch[p] as usize;
        p += 1 + comp;
        let total = u16be(ch, p).expect("ext total");
        p += 2;
        let end = p + total;
        let mut out = Vec::new();
        while p + 4 <= end {
            let t = u16be(ch, p).expect("ext type");
            let l = u16be(ch, p + 2).expect("ext len");
            let d = p + 4;
            if d + l > ch.len() {
                break;
            }
            if t == 0x0033 && l >= 2 {
                // data: list_len(2) + 条目(group 2, klen 2, key klen)
                let list_len = u16be(ch, d).expect("ks list len");
                let qend = (d + 2 + list_len).min(d + l);
                let mut q = d + 2;
                while q + 4 <= qend {
                    let g = u16be(ch, q).expect("ks group") as u16;
                    let kl = u16be(ch, q + 2).expect("ks klen");
                    if q + 4 + kl > ch.len() {
                        break;
                    }
                    out.push((g, ch[q + 4..q + 4 + kl].to_vec()));
                    q += 4 + kl;
                }
            }
            p += 4 + l;
        }
        out
    }

    /// supported_groups (0x000a) 首条目的值 (Chromium/OkHttp 首槽为 GREASE)。
    fn first_group_value(ch: &[u8]) -> Option<u16> {
        let mut p = 44 + ch[43] as usize;
        let cs = u16be(ch, p)?;
        p += 2 + cs;
        let comp = *ch.get(p)? as usize;
        p += 1 + comp;
        let total = u16be(ch, p)?;
        p += 2;
        let end = p + total;
        while p + 4 <= end {
            let t = u16be(ch, p)?;
            let l = u16be(ch, p + 2)?;
            let d = p + 4;
            if d + l > ch.len() {
                break;
            }
            if t == 0x000a && l >= 4 {
                // data: list_len(2) + groups; 首条目 = list 首 2B
                return Some(u16::from_be_bytes([ch[d + 2], ch[d + 3]]));
            }
            p += 4 + l;
        }
        None
    }

    /// ECH (0xfe0d) 的 payload 字节 (结构: [type 1][kdf 2][aead 2][cid 1][enc_len 2][enc N][payload_len 2][payload M])。
    fn ech_payload_of(ch: &[u8]) -> Option<Vec<u8>> {
        let mut p = 44 + ch[43] as usize;
        let cs = u16be(ch, p)?;
        p += 2 + cs;
        let comp = *ch.get(p)? as usize;
        p += 1 + comp;
        let total = u16be(ch, p)?;
        p += 2;
        let end = p + total;
        while p + 4 <= end {
            let t = u16be(ch, p)?;
            let l = u16be(ch, p + 2)?;
            let d = p + 4;
            if d + l > ch.len() {
                break;
            }
            if t == 0xfe0d {
                if l < 10 {
                    return None;
                }
                let enc_len = u16be(ch, d + 6)?;
                let pl_off = d + 8 + enc_len;
                if pl_off + 2 > d + l {
                    return None;
                }
                let pl_len = u16be(ch, pl_off)?;
                if pl_off + 2 + pl_len > d + l {
                    return None;
                }
                return Some(ch[pl_off + 2..pl_off + 2 + pl_len].to_vec());
            }
            p += 4 + l;
        }
        None
    }

    #[test]
    fn chromium_key_share_uses_valid_ephemeral_x25519_keys() {
        let ch = build_chromium(b"example.com", &[0x11u8; 32], &[0x22u8; 32]);
        let entries = key_share_entries(&ch);
        // X25519MLKEM768 混合条目 (1216B) + 纯 X25519 (32B)
        assert!(entries.iter().any(|(g, k)| *g == 0x11ec && k.len() == 1216));
        let pure = entries.iter().find(|(g, _)| *g == 0x001d).expect("纯 X25519 条目");
        assert_eq!(pure.1.len(), 32);
        // 真临时公钥 (ring 生成): X25519 u 坐标最高位恒 0 —— 旧版 rand::fill 纯随机
        // 字节约 50% 为 1, 单包即可被被动 DPI 识破 (P0-03)。
        assert_eq!(pure.1[31] & 0x80, 0, "X25519 u 坐标最高位必须为 0");
        // 混合条目的 X25519 尾部 (偏移 1184) 同样合法。
        let hyb = entries.iter().find(|(g, _)| *g == 0x11ec).expect("MLKEM 混合条目");
        assert_eq!(hyb.1[1184 + 31] & 0x80, 0);
        // 两次构造公钥必须不同 (真临时密钥, 非固定值)
        let ch2 = build_chromium(b"example.com", &[0x11u8; 32], &[0x22u8; 32]);
        let pure2 = key_share_entries(&ch2)
            .into_iter()
            .find(|(g, _)| *g == 0x001d)
            .expect("纯 X25519 条目");
        assert_ne!(pure.1, pure2.1, "key_share 公钥必须每连接不同");
    }

    #[test]
    fn firefox_key_share_p256_point_passes_ring_curve_check() {
        let ch = build_firefox(b"example.com", &[0u8; 32], &[0u8; 32]);
        let entries = key_share_entries(&ch);
        let p = entries.iter().find(|(g, _)| *g == 0x0017).expect("P-256 条目");
        assert_eq!(p.1.len(), 65);
        assert_eq!(p.1[0], 0x04, "未压缩点前缀");
        // ring 曲线检查: agree_ephemeral 会校验 peer 公钥在曲线上且非无穷远点;
        // 旧版 rand::fill + 0x04 前缀的假点不在曲线上, 会被 ring 拒绝。
        let rng = ring::rand::SystemRandom::new();
        let priv_key =
            ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
        let unparsed = ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, &p.1);
        ring::agreement::agree_ephemeral(priv_key, &unparsed, |shared| shared.len())
            .expect("P-256 公钥必须在曲线上 (ring 检查)");
        // 负控: 随机 65B + 0x04 前缀 (旧版假点) 必须被 ring 拒绝 —— 证明上面的
        // 检查确实在做曲线校验而非恒真。
        let mut bogus = [0u8; 65];
        rand::fill(&mut bogus);
        bogus[0] = 0x04;
        let priv_key =
            ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng).unwrap();
        let unparsed = ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P256, &bogus);
        assert!(
            ring::agreement::agree_ephemeral(priv_key, &unparsed, |shared| shared.len()).is_err(),
            "不在曲线上的点必须被 ring 拒绝"
        );
    }

    #[test]
    fn grease_shared_between_supported_groups_and_key_share() {
        // Chromium & OkHttp: supported_groups 首条目 GREASE 必须 == key_share 首条目 GREASE
        // (真实浏览器在这两个槽复用同一值; 不一致是可识别细节, P0-03)。
        for ch in [
            build_chromium(b"example.com", &[0u8; 32], &[0u8; 32]),
            build_okhttp(b"example.com", &[0u8; 32], &[0u8; 32]),
        ] {
            let g = first_group_value(&ch).expect("supported_groups");
            assert!(is_grease_val(g), "首条目必须是 GREASE 值");
            let ks = key_share_entries(&ch);
            let ks_first = ks.first().expect("key_share 首条目 (GREASE 占位)");
            assert_eq!(g, ks_first.0, "supported_groups 与 key_share 必须共用同一 GREASE 值");
        }
    }

    /// 在扩展链末尾追加一个扩展并修三层长度字段 (构造测试模板用)。
    fn append_extension(ch: &[u8], etype: u16, data: &[u8]) -> Vec<u8> {
        let mut p = 44 + ch[43] as usize;
        let cs = u16be(ch, p).expect("cipher len");
        p += 2 + cs;
        let comp = ch[p] as usize;
        p += 1 + comp;
        let ext_total_off = p;
        let ext_total = u16be(ch, p).expect("ext total");
        let insert_at = ext_total_off + 2 + ext_total;
        let delta = (4 + data.len()) as isize;
        let mut out = ch.to_vec();
        let mut ext = etype.to_be_bytes().to_vec();
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(data);
        out.splice(insert_at..insert_at, ext);
        patch_u16(&mut out, 3, delta);
        patch_u24(&mut out, 6, delta);
        patch_u16(&mut out, ext_total_off, delta);
        out
    }

    #[test]
    fn build_from_template_rejects_psk_and_early_data() {
        let tpl = build_chromium(b"example.com", &[0x11u8; 32], &[0x22u8; 32]);
        let sid = [0x11u8; 32];
        let rnd = [0x22u8; 32];
        // pre_shared_key (0x0029) / early_data (0x002a): 重放它们会让真实服务器尝试
        // PSK/early-data 恢复, 而 Mirage 没有对应会话状态 (P0-03)。
        for etype in [0x0029u16, 0x002au16] {
            let bad = append_extension(&tpl, etype, &[0u8; 8]);
            assert!(
                build_from_template(&bad, b"apple.com", &sid, &rnd).is_none(),
                "含 0x{etype:04x} 的模板必须被拒"
            );
        }
    }

    #[test]
    fn build_from_template_refreshes_key_share_grease_and_ech() {
        let sid0 = [0x11u8; 32];
        let rnd0 = [0x22u8; 32];
        let tpl = build_chromium(b"example.com", &sid0, &rnd0);
        let sid1 = [0xABu8; 32];
        let rnd1 = [0xCDu8; 32];
        let out = build_from_template(&tpl, b"apple.com", &sid1, &rnd1).expect("replay");

        // key_share: 条目数/group/长度不变 (等长刷新, 不破坏结构), 但公钥已换血。
        let orig = key_share_entries(&tpl);
        let new = key_share_entries(&out);
        assert_eq!(orig.len(), new.len(), "key_share 条目数不变");
        for (o, n) in orig.iter().zip(&new) {
            if is_grease_val(o.0) {
                // GREASE 占位条目: group 值会被刷新, 但仍是合法 GREASE 值。
                assert!(is_grease_val(n.0), "GREASE 占位条目刷新后仍是 GREASE");
            } else {
                assert_eq!(o.0, n.0, "group 不变");
            }
            assert_eq!(o.1.len(), n.1.len(), "key 长度不变");
        }
        let x_o = orig.iter().find(|(g, _)| *g == 0x001d).unwrap();
        let x_n = new.iter().find(|(g, _)| *g == 0x001d).unwrap();
        assert_ne!(x_o.1, x_n.1, "key_share 公钥必须动态刷新 (不重放模板静态 key)");
        assert_eq!(x_n.1[31] & 0x80, 0, "刷新后的 X25519 公钥仍须合法 (MSB=0)");
        // ECH payload 已刷新
        let ech_o = ech_payload_of(&tpl).expect("tpl ECH");
        let ech_n = ech_payload_of(&out).expect("out ECH");
        assert_ne!(ech_o, ech_n, "ECH payload 必须动态刷新");
        // 刷新后 groups 与 key_share 仍共用同一 GREASE 值
        let g = first_group_value(&out).expect("supported_groups");
        assert_eq!(g, new[0].0, "刷新后 groups 与 key_share 仍共用同一 GREASE 值");

        // 长 SNI 拒绝 (RFC 6066: host_name 上限 255B)
        let long_sni = vec![b'a'; 256];
        assert!(build_from_template(&tpl, &long_sni, &sid1, &rnd1).is_none());
        // 255B 边界内仍可用
        let max_sni = vec![b'a'; 255];
        assert!(build_from_template(&tpl, &max_sni, &sid1, &rnd1).is_some());
    }

    // ── PC-009: 扩展洗牌 / 独立 GREASE / ECH 真 X25519 / P-384 / ArcSwap 热替换 ──────

    /// 收集扩展链上的全部扩展类型序列 (保持顺序)。
    fn ext_type_seq(ch: &[u8]) -> Vec<u16> {
        let view = tls_parse::parse_client_hello(ch).expect("合法 CH");
        let mut out = Vec::new();
        let ok = tls_parse::walk_extensions(ch, view.extensions_start, view.extensions_end, |ext| {
            out.push(ext.ext_type);
        });
        assert!(ok, "扩展链必须恰好走到 ext_end");
        out
    }

    /// PC-009: 模板回放扩展顺序每连接随机变化 (JA3 随机化), 但 JA4 恒定、
    /// 首尾 GREASE 书挡与 0x0015 padding 保持原索引位不动。
    #[test]
    fn build_from_template_shuffles_extension_order_preserving_ja4_and_bookends() {
        let tpl = build_chromium(b"example.com", &[0x11u8; 32], &[0x22u8; 32]);
        let sid = [0xABu8; 32];
        let rnd = [0xCDu8; 32];
        let base_seq = ext_type_seq(&tpl);
        assert!(is_grease_val(base_seq[0]) && is_grease_val(*base_seq.last().unwrap()));

        let mut seqs = Vec::new();
        for _ in 0..20 {
            let out = build_from_template(&tpl, b"apple.com", &sid, &rnd).expect("replay");
            // JA4 恒定 (扩展按排序集计, 洗牌不影响)。
            assert_eq!(ja4(&tpl), ja4(&out), "JA4 must stay constant across replays");
            let seq = ext_type_seq(&out);
            // 槽多重集不变 (等长重排, 只换顺序; GREASE 书挡值会被刷新, 排除后比较)。
            let mut sorted: Vec<u16> = seq.iter().copied().filter(|t| !is_grease_val(*t)).collect();
            sorted.sort_unstable();
            let mut base_sorted: Vec<u16> = base_seq.iter().copied().filter(|t| !is_grease_val(*t)).collect();
            base_sorted.sort_unstable();
            assert_eq!(sorted, base_sorted, "扩展多重集不变");
            // 首尾 GREASE 书挡保持原索引位不动。
            assert!(is_grease_val(seq[0]) && is_grease_val(*seq.last().unwrap()));
            seqs.push(seq);
        }
        // 跨连接扩展顺序必须变化 (否则 = 静态重放指纹)。
        assert!(
            seqs.windows(2).any(|w| w[0] != w[1]),
            "回放扩展顺序必须每连接随机变化"
        );
    }

    /// PC-009: 模板回放后各槽 GREASE 取独立随机值 —— cipher 首槽 /
    /// supported_versions / supported_groups+key_share 独立 (仅 groups==key_share 共享)。
    #[test]
    fn build_from_template_uses_independent_grease_values() {
        let tpl = build_chromium(b"example.com", &[0x11u8; 32], &[0x22u8; 32]);
        let sid = [0xABu8; 32];
        let rnd = [0xCDu8; 32];
        let mut saw_independent = false;
        for _ in 0..10 {
            let out = build_from_template(&tpl, b"apple.com", &sid, &rnd).expect("replay");
            let g_cipher = u16::from_be_bytes([out[78], out[79]]); // cipher 首槽
            let g_sv = first_version_grease(&out);
            let g_groups = first_group_value(&out).expect("supported_groups");
            let ks_first = key_share_entries(&out).into_iter().next().expect("key_share 首条目");
            assert!(is_grease_val(g_cipher) && is_grease_val(g_sv) && is_grease_val(g_groups));
            // groups 与 key_share 必须共享同一 GREASE 值 (真浏览器约束)。
            assert_eq!(g_groups, ks_first.0, "groups 与 key_share 共用同一 GREASE");
            // versions 与 groups/key_share 独立 (跨迭代至少出现一次不等)。
            if g_sv != g_groups {
                saw_independent = true;
            }
        }
        assert!(saw_independent, "supported_versions GREASE 必须独立于 groups/key_share");
    }

    /// supported_versions (0x002b) 首条目 GREASE 值 (data: [len][ver...], 首 ver 在 d+1)。
    fn first_version_grease(ch: &[u8]) -> u16 {
        let view = tls_parse::parse_client_hello(ch).expect("合法 CH");
        let mut found = None;
        let _ = tls_parse::walk_extensions(ch, view.extensions_start, view.extensions_end, |ext| {
            if ext.ext_type == 0x002b && ext.data.len() >= 3 {
                found = Some(u16::from_be_bytes([ext.data[1], ext.data[2]]));
            }
        });
        found.expect("supported_versions 扩展")
    }

    /// PC-009: ECH (0xfe0d) 32B `enc` 刷新后必须是真 X25519 公钥 (MSB == 0),
    /// 且 config_id 每连接随机化。
    #[test]
    fn template_replay_ech_enc_uses_valid_x25519() {
        let tpl = build_chromium(b"example.com", &[0x11u8; 32], &[0x22u8; 32]);
        let sid = [0xABu8; 32];
        let rnd = [0xCDu8; 32];
        let ech_of = |ch: &[u8]| -> (Vec<u8>, Vec<u8>) {
            // (config_id, enc)
            let view = tls_parse::parse_client_hello(ch).expect("合法 CH");
            let mut found = None;
            let _ = tls_parse::walk_extensions(ch, view.extensions_start, view.extensions_end, |ext| {
                if ext.ext_type == 0xfe0d && ext.data.len() >= 40 {
                    let enc_len = u16::from_be_bytes([ext.data[6], ext.data[7]]) as usize;
                    assert_eq!(enc_len, 32);
                    found = Some((ext.data[5], ext.data[8..40].to_vec()));
                }
            });
            let (cid, enc) = found.expect("ECH 扩展 (enc 32B)");
            (vec![cid], enc)
        };
        let mut cid_set = std::collections::HashSet::new();
        for _ in 0..10 {
            let out = build_from_template(&tpl, b"apple.com", &sid, &rnd).expect("replay");
            let (cid, enc) = ech_of(&out);
            assert_eq!(enc[31] & 0x80, 0, "ECH enc 32B 必须是真 X25519 公钥 (MSB==0)");
            cid_set.insert(cid);
        }
        assert!(cid_set.len() > 1, "config_id 必须每连接随机化");
    }

    /// PC-009: key_share P-384 (0x0018, 97B) 条目刷新为合法曲线点 (ring 校验)。
    #[test]
    fn template_replay_refreshes_p384_key_share() {
        // 造一个含 P-384 占位条目的最小合法 CH 模板。
        let sid0 = [0x11u8; 32];
        let rnd0 = [0x22u8; 32];
        let mut list = Vec::new();
        list.extend_from_slice(&0x0018u16.to_be_bytes());
        list.extend_from_slice(&97u16.to_be_bytes());
        list.extend_from_slice(&[0u8; 97]); // 占位 (非曲线点)
        let mut ks_data = (list.len() as u16).to_be_bytes().to_vec();
        ks_data.extend_from_slice(&list);
        let exts = vec![
            sni_ext(b"example.com"),
            ext(0x0033, &ks_data),
        ];
        let tpl = assemble(&sid0, &rnd0, &[0x13, 0x01], &concat_exts(&exts));

        let out = build_from_template(&tpl, b"apple.com", &[0xABu8; 32], &[0xCDu8; 32])
            .expect("replay");
        let entries = key_share_entries(&out);
        let p384 = entries.iter().find(|(g, _)| *g == 0x0018).expect("P-384 条目");
        assert_eq!(p384.1.len(), 97);
        assert_eq!(p384.1[0], 0x04, "未压缩点前缀");
        assert_ne!(&p384.1[..], &[0u8; 97], "占位字节必须被刷新");
        // ring 曲线检查: 刷新后的点必须在 P-384 曲线上。
        let rng = ring::rand::SystemRandom::new();
        let priv_key =
            ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P384, &rng).unwrap();
        let unparsed = ring::agreement::UnparsedPublicKey::new(&ring::agreement::ECDH_P384, &p384.1);
        ring::agreement::agree_ephemeral(priv_key, &unparsed, |shared| shared.len())
            .expect("P-384 公钥必须在曲线上 (ring 检查)");
    }

    /// 拼接扩展字节串 (测试用)。
    fn concat_exts(exts: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for e in exts {
            out.extend_from_slice(e);
        }
        out
    }

    /// PC-009: CUSTOM_TEMPLATE ArcSwap 热替换与清空 (免重启); 非法模板自动回落内置轮换。
    #[test]
    fn custom_template_hot_swap_and_clear() {
        let sid = [0x7Bu8; 32];
        let rnd = [0x8Cu8; 32];
        let tpl = build_chromium(b"template.example.com", &sid, &rnd);
        // 热装入: 出站握手复刻模板指纹 (JA4 一致; SNI 被替换但 JA4 排除 SNI 内容)。
        set_custom_template(tpl.clone());
        let out = build_client_hello_with_random("camo.example.com", &sid, &rnd);
        assert_eq!(ja4(&out), ja4(&tpl), "自定义模板必须生效 (JA4 复刻)");
        // 热替换: 换另一个模板同样生效。
        let tpl2 = build_firefox(b"tpl2.example.com", &sid, &rnd);
        set_custom_template(tpl2.clone());
        let out2 = build_client_hello_with_random("camo.example.com", &sid, &rnd);
        assert_eq!(ja4(&out2), ja4(&tpl2), "热替换必须生效");
        // 非法模板: 自动回落内置轮换 (不 panic, 仍产出合法 CH)。
        set_custom_template(vec![0u8; 80]);
        let out3 = build_client_hello_with_random("camo.example.com", &sid, &rnd);
        assert!(tls_parse::parse_client_hello(&out3).is_some(), "非法模板必须回落内置轮换");
        // 清空: 回落内置轮换。
        clear_custom_template();
        let out4 = build_client_hello_with_random("camo.example.com", &sid, &rnd);
        assert!(tls_parse::parse_client_hello(&out4).is_some());
        // 清理全局状态, 避免污染其他测试。
        clear_custom_template();
    }
}
