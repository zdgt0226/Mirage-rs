//! Shadowsocks AEAD (SIP004) 客户端 —— 让 Mirage **服务端**能把流量再经 SS 发往上游出口,
//! 即把 Mirage 当作中转站:
//!
//! ```text
//! 客户端 ──(Mirage 加密隧道)──▶ Mirage 服务端 ──(Shadowsocks)──▶ SS 服务器 ──▶ 目标
//! ```
//!
//! 只实现**客户端侧的 TCP**(SIP004 AEAD)。协议要点:
//!
//! - 主密钥由密码经 OpenSSL 的 `EVP_BytesToKey`(MD5 链)派生 —— 这是 SS 的历史约定,
//!   所有现存服务器都这么算, 不能换成别的 KDF, 否则连不上。
//! - 每条连接每个方向各自随机一个 salt(长度 = 密钥长度), 用
//!   `HKDF-SHA1(主密钥, salt, "ss-subkey")` 派生该方向的会话子密钥。
//! - 流格式: `[salt][chunk][chunk]...`, 每个 chunk 是
//!   `[加密长度(2B)+tag][加密载荷+tag]`, 长度上限 0x3FFF。
//! - nonce 是 12 字节**小端**计数器, **每次加密后 +1** —— 长度和载荷各消耗一个 nonce。
//! - 首个载荷是 SOCKS5 格式的目标地址 `[ATYP][ADDR][PORT_BE]`。
//!
//! **不实现 UDP**: SS 的 UDP 是另一套包格式 (每包独立 salt, 无分块)。当前配了 SS 上游时
//! 服务端的 UDP 中继仍走直连, 详见 `handle_tcp_relay` 调用处的说明与启动告警。

use anyhow::{anyhow, bail, Result};
use md5::{Digest, Md5};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey};
use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// SS 单个 chunk 的载荷长度上限 (协议规定 11 位 + 掩码, 实际 0x3FFF)。
const MAX_CHUNK: usize = 0x3FFF;
const TAG_LEN: usize = 16;

/// SIP004 salt 重放过滤的**单代**容量上限。两代合计恒定有界 (~65,536 条), 防内存膨胀。
const SALT_FILTER_MAX_PER_GEN: usize = 32_768;

/// 有界两代轮换的 salt 重放过滤器 (SIP004 入站用)。
///
/// 原理: SS 入站的首包 `[salt][加密首块]` 里 salt 是**明文**, 攻击者一旦抓到完整首包
/// 即可原样重放 —— 重复建连/重复请求/探测。服务端记录近期见过的客户端上行 salt,
/// 同一 salt 再现即拒。有界两代: `current` 满 `max_per_gen` 后整代滚入 `previous`
/// (再早的丢弃), 内存恒定上界 2×max_per_gen, 又能覆盖"抓包后短时间内重放"的窗口。
/// 标准库 Mutex 即可: 每连接只在首包 salt 处锁一次, 非热点。
pub struct SaltReplayFilter {
    inner: Mutex<SaltFilterInner>,
}

#[derive(Default)]
struct SaltFilterInner {
    current: HashSet<Vec<u8>>,
    previous: HashSet<Vec<u8>>,
    max_per_gen: usize,
}

impl SaltReplayFilter {
    pub fn new(max_per_gen: usize) -> Self {
        Self {
            inner: Mutex::new(SaltFilterInner {
                current: HashSet::new(),
                previous: HashSet::new(),
                max_per_gen,
            }),
        }
    }

    /// 仅查询 (不登记): 两代窗口内见过该 salt → `true`。
    /// 注意: 不得单凭此结果放行 —— 须待该连接**首个 AEAD chunk 成功解密并认证**后
    /// 再调 [`Self::insert`] 登记 (P0-09): 未认证的随机 salt 洪水不得挤掉合法条目。
    pub fn contains(&self, salt: &[u8]) -> bool {
        // 中毒不 panic: 锁内只碰本结构, 持锁线程崩溃不会破坏不变量。
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.current.contains(salt) || inner.previous.contains(salt)
    }

    /// 登记 salt。**只允许在该连接首个 AEAD chunk (lenbuf + 头部/载荷) 成功解密并
    /// 认证之后调用** (P0-09) —— 否则攻击者可用海量未认证 salt 把两代表整代冲掉。
    pub fn insert(&self, salt: &[u8]) {
        // 中毒不 panic: 锁内只碰本结构, 持锁线程崩溃不会破坏不变量。
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.current.contains(salt) || inner.previous.contains(salt) {
            return;
        }
        if inner.current.len() >= inner.max_per_gen {
            // 当前代满 → 整代滚入上一代 (旧上一代被丢弃, 总量有界)
            inner.previous = std::mem::take(&mut inner.current);
        }
        inner.current.insert(salt.to_vec());
    }

    /// 查 salt 并登记: 没见过 → `true` (已登记); 见过 (两代窗口内) → `false` (重放)。
    /// 保留为 `contains` + `insert` 的包装 (既有单测直接调用)。**生产路径**应分开用:
    /// 读 salt 时 `contains` 判定, 首个 AEAD chunk 认证成功后才 `insert` (P0-09)。
    pub fn check_and_insert(&self, salt: &[u8]) -> bool {
        if self.contains(salt) {
            return false;
        }
        self.insert(salt);
        true
    }
}

/// 易失清零: 走 aead::zeroize_bytes (write_volatile + compiler_fence(SeqCst)), 避免 LLVM DSE 优化掉 Drop 清零。
fn zeroize_vec(v: &mut [u8]) {
    crate::crypto::aead::zeroize_bytes(v);
}

impl Default for SaltReplayFilter {
    fn default() -> Self {
        Self::new(SALT_FILTER_MAX_PER_GEN)
    }
}

/// 进程级 SS 入站 salt 重放过滤器 (跨入站共享): 重放是跨连接的攻击, 过滤窗口也必须跨连接。
static SERVER_SALT_FILTER: LazyLock<Arc<SaltReplayFilter>> =
    LazyLock::new(|| Arc::new(SaltReplayFilter::default()));

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    // ── SIP004 AEAD (经典) ──
    Aes128Gcm,
    Aes256Gcm,
    Chacha20IetfPoly1305,
    // ── SIP022 (Shadowsocks 2022) ──
    Ss2022Aes128Gcm,
    Ss2022Aes256Gcm,
    Ss2022Chacha20Poly1305,
}

impl Method {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            // 两种写法在生态里都常见, 都认
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::Chacha20IetfPoly1305),
            "2022-blake3-aes-128-gcm" => Ok(Self::Ss2022Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Ss2022Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Ss2022Chacha20Poly1305),
            other => bail!(
                "unsupported Shadowsocks cipher `{other}`. Supported: \
                 aes-128-gcm / aes-256-gcm / chacha20-ietf-poly1305 (SIP004), \
                 2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm / \
                 2022-blake3-chacha20-poly1305 (SIP022). \
                 (legacy stream ciphers such as aes-256-cfb lack integrity verification and are deprecated, not supported)"
            ),
        }
    }

    /// 是否为 Shadowsocks 2022 (SIP022)。两代在**密钥来源**与**帧结构**上都不同, 不可混用。
    pub fn is_2022(&self) -> bool {
        matches!(
            self,
            Self::Ss2022Aes128Gcm | Self::Ss2022Aes256Gcm | Self::Ss2022Chacha20Poly1305
        )
    }

    /// 密钥长度。salt 长度与之相同 (两代皆然)。
    pub fn key_len(&self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::Chacha20IetfPoly1305
            | Self::Ss2022Aes256Gcm
            | Self::Ss2022Chacha20Poly1305 => 32,
        }
    }

    fn algorithm(&self) -> &'static ring::aead::Algorithm {
        match self {
            Self::Aes128Gcm | Self::Ss2022Aes128Gcm => &ring::aead::AES_128_GCM,
            Self::Aes256Gcm | Self::Ss2022Aes256Gcm => &ring::aead::AES_256_GCM,
            Self::Chacha20IetfPoly1305 | Self::Ss2022Chacha20Poly1305 => {
                &ring::aead::CHACHA20_POLY1305
            }
        }
    }
}

/// SIP022 的 BLAKE3 KDF context。**必须逐字一致**, 差一个字符就得出完全不同的密钥,
/// 表现为"能连上但握手后对不上", 极难排查。
const SS2022_KDF_CONTEXT: &str = "shadowsocks 2022 session subkey";

/// SIP022 会话子密钥: `BLAKE3::derive_key(context, PSK || salt)`, 取 key_len 字节。
///
/// 注意 key_material 的顺序是 **PSK 在前、salt 在后**, 与 SIP004 的 HKDF(ikm=主密钥,
/// salt=salt) 是完全不同的构造 —— 两者不能互相套用。
fn ss2022_session_key(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(SS2022_KDF_CONTEXT);
    hasher.update(psk);
    hasher.update(salt);
    let mut out = vec![0u8; key_len];
    hasher.finalize_xof().fill(&mut out);
    out
}

/// SIP022 的 PSK 在配置里是 **base64 编码**的, 且解码后长度必须等于 key_len。
///
/// 这与 SIP004 的"任意密码经 EVP_BytesToKey 派生"完全不同 —— 2022 不做密码拉伸,
/// 配置里那串就是密钥本身。长度不对必须直接报错: 若容忍并截断/补齐, 会得到一个
/// 双方不一致的密钥, 表现为连上后解密全失败, 而错误信息完全指不到根因。
pub fn decode_ss2022_psk(b64: &str, key_len: usize) -> Result<Vec<u8>> {
    use base64::Engine;
    let psk = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| anyhow!("SIP022 password must be a base64-encoded key: {e}"))?;
    if psk.len() != key_len {
        bail!(
            "SIP022 key invalid length: {} bytes after base64 decode, cipher requires {} bytes. \
             (generate with `openssl rand -base64 {}`)",
            psk.len(), key_len, key_len
        );
    }
    Ok(psk)
}

/// 上游 SS 服务器配置。
///
/// `block_udp` 严格说不属于"如何连 SS", 但它恰好在**存在上游时**才有意义, 且本结构
/// 已被一路传到 control.rs 的分派点 —— 让它搭个便车比另开一条管线更简单也更不易漏。
#[derive(Clone)]
pub struct SsConfig {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub method: Method,
    /// true = 拒绝 UDP 中继 (默认)。见 config::UdpPolicy 的说明。
    pub block_udp: bool,
}

impl std::fmt::Debug for SsConfig {
    /// 手动 Debug: `password` 必须脱敏 —— derive 会把上游 SS 密码明文打印, 一旦
    /// 配置对象进入日志/panic 输出即泄密 (P1-11)。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsConfig")
            .field("server", &self.server)
            .field("port", &self.port)
            .field("password", &"<redacted>")
            .field("method", &self.method)
            .field("block_udp", &self.block_udp)
            .finish()
    }
}

impl Drop for SsConfig {
    fn drop(&mut self) {
        crate::crypto::aead::zeroize_string(&mut self.password);
    }
}

impl SsConfig {
    pub fn addr(&self) -> String {
        // IPv6 字面量需方括号
        if self.server.contains(':') && !self.server.starts_with('[') {
            format!("[{}]:{}", self.server, self.port)
        } else {
            format!("{}:{}", self.server, self.port)
        }
    }
}

/// OpenSSL `EVP_BytesToKey(md5, salt=NULL, iter=1)` —— SS 的密码→主密钥派生。
///
/// `d_0 = ""`, `d_i = MD5(d_{i-1} || password)`, `key = (d_1||d_2||...)[..key_len]`。
/// 这是历史约定而非安全选择; 换成任何"更好"的 KDF 都会导致连不上现存服务器。
pub fn evp_bytes_to_key(password: &str, key_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while out.len() < key_len {
        let mut h = Md5::new();
        h.update(&prev);
        h.update(password.as_bytes());
        // 上一轮摘要 (中间密钥材料) 在被覆盖前先清零 (KDF 临时量, P1-11)。
        zeroize_vec(&mut prev);
        prev = h.finalize().to_vec();
        out.extend_from_slice(&prev);
    }
    zeroize_vec(&mut prev);
    out.truncate(key_len);
    out
}

/// `HKDF-SHA1(ikm=主密钥, salt, info="ss-subkey")` → 该方向的会话子密钥。
fn hkdf_subkey(master: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    struct Len(usize);
    impl ring::hkdf::KeyType for Len {
        fn len(&self) -> usize {
            self.0
        }
    }
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt).extract(master);
    let okm = prk
        .expand(&[b"ss-subkey"], Len(key_len))
        .expect("hkdf expand 长度合法");
    let mut out = vec![0u8; key_len];
    okm.fill(&mut out).expect("hkdf fill");
    out
}

/// 单方向的 AEAD 状态: 密钥固定, nonce 是每次加/解密后自增的小端计数器。
struct Crypter {
    key: LessSafeKey,
    nonce: [u8; 12],
}

impl Crypter {
    fn new(method: Method, subkey: &[u8]) -> Self {
        let unbound = UnboundKey::new(method.algorithm(), subkey).expect("子密钥长度匹配算法");
        Self { key: LessSafeKey::new(unbound), nonce: [0u8; 12] }
    }

    /// 小端 96 位计数器 +1 (SIP004 规定)。
    fn bump(&mut self) {
        for b in self.nonce.iter_mut() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                break;
            }
        }
    }

    /// 原地加密并追加 tag。
    fn seal(&mut self, buf: &mut Vec<u8>) -> Result<()> {
        let n = Nonce::assume_unique_for_key(self.nonce);
        self.key
            .seal_in_place_append_tag(n, Aad::empty(), buf)
            .map_err(|_| anyhow!("shadowsocks encryption failed"))?;
        self.bump();
        Ok(())
    }

    /// 原地解密 (buf 含 tag), 返回明文长度。
    fn open(&mut self, buf: &mut [u8]) -> Result<usize> {
        let n = Nonce::assume_unique_for_key(self.nonce);
        let plain = self
            .key
            .open_in_place(n, Aad::empty(), buf)
            .map_err(|_| anyhow!("shadowsocks decryption failed (password or cipher mismatch?)"))?;
        let len = plain.len();
        self.bump();
        Ok(len)
    }
}

/// 把 `host:port` 编成 SOCKS5 地址格式 `[ATYP][ADDR][PORT_BE]`。
pub fn encode_socks_addr(target: &str) -> Result<Vec<u8>> {
    let (host, port_s) = target
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("target missing port: {target}"))?;
    let port: u16 = port_s.parse().map_err(|_| anyhow!("invalid port: {port_s}"))?;
    // 去掉 IPv6 字面量的方括号
    let host = host.trim_start_matches('[').trim_end_matches(']');

    let mut out = Vec::with_capacity(1 + host.len() + 3);
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&v6.octets());
    } else {
        if host.is_empty() || host.len() > 255 {
            bail!("invalid domain length: {host:?}");
        }
        out.push(0x03);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// 解析 SOCKS5 目标地址头 `[ATYP][ADDR][PORT_BE]` (encode_socks_addr 的逆, SS 入站用)。
/// 返回 (host:port 串, 头部消耗字节数) —— 剩余字节是紧随的初始载荷。
pub fn decode_socks_addr(buf: &[u8]) -> Result<(String, usize)> {
    if buf.is_empty() {
        bail!("SS target header is empty");
    }
    match buf[0] {
        0x01 => {
            if buf.len() < 1 + 4 + 2 {
                bail!("SS IPv4 target header truncated");
            }
            let ip = std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok((format!("{ip}:{port}"), 7))
        }
        0x04 => {
            if buf.len() < 1 + 16 + 2 {
                bail!("SS IPv6 target header truncated");
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(o);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok((format!("[{ip}]:{port}"), 19))
        }
        0x03 => {
            if buf.len() < 2 {
                bail!("SS domain target header truncated");
            }
            let dlen = buf[1] as usize;
            let end = 2 + dlen;
            if buf.len() < end + 2 {
                bail!("SS domain target header truncated");
            }
            let host = std::str::from_utf8(&buf[2..end]).map_err(|_| anyhow!("SS domain is not UTF-8"))?;
            let port = u16::from_be_bytes([buf[end], buf[end + 1]]);
            Ok((format!("{host}:{port}"), end + 2))
        }
        a => bail!("SS unknown ATYP: {a:#x}"),
    }
}

// ────────────────────────────────────────────────────────────────────────────
// SIP022 (Shadowsocks 2022) 帧结构
// ────────────────────────────────────────────────────────────────────────────
//
// 与 SIP004 完全不同, 不能套用:
//
//   请求 (客户端→服务端):
//     [salt: key_len]
//     [AEAD(定长头): 11 + tag]      类型(1)=0 | 时间戳(8, u64 BE) | 变长头长度(2, u16 BE)
//     [AEAD(变长头): 上述长度 + tag] 目标地址 | padding 长度(2) | padding | 首段载荷
//     [后续 chunk: 与 SIP004 同构]
//
//   响应 (服务端→客户端):
//     [salt: key_len]
//     [AEAD(定长头): 1+8+key_len+2 + tag]  类型(1)=1 | 时间戳(8) | **请求 salt** | 载荷长度(2)
//     [AEAD(载荷): 上述长度 + tag]
//     [后续 chunk]
//
// 两个 SIP004 没有的安全要素:
//   · **时间戳**: 双方校验 ±30s, 用于抗重放。这也意味着两端时钟偏差过大会直接连不上
//     (与 Mirage 自己的握手容差是同类问题, 见 auth_ts_tolerance_secs)。
//   · **请求 salt 回显**: 服务端必须在响应头里回显客户端的 salt, 把响应绑定到本次请求。
//     不校验它, 攻击者就能把另一会话的响应重放给你。

const SS2022_TYPE_CLIENT: u8 = 0;
const SS2022_TYPE_SERVER: u8 = 1;
/// 时间戳容差 (秒)。协议规定 30s。
const SS2022_TS_TOLERANCE: u64 = 30;

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 构造 SIP022 请求的定长头与变长头明文。
///
/// `initial_payload` 为空时塞一段随机 padding —— 协议如此规定, 目的是让"只建连不发数据"
/// 的请求不至于呈现固定长度特征。有首段载荷时 padding 长度写 0。
fn build_2022_request(target: &str, initial_payload: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
    let addr = encode_socks_addr(target)?;

    let mut var = Vec::with_capacity(addr.len() + 2 + 64 + initial_payload.len());
    var.extend_from_slice(&addr);
    if initial_payload.is_empty() {
        // 1..=64 的随机 padding (协议允许 1..=900, 取小段即可打散长度特征)。
        // **绝不能为 0**: pad_len=0 会让"空载荷请求"呈现固定长度特征 (P1-11)。
        let pad_len = fastrand::usize(1..=64);
        var.extend_from_slice(&(pad_len as u16).to_be_bytes());
        var.extend(std::iter::repeat_n(0u8, pad_len).map(|_| fastrand::u8(..)));
    } else {
        var.extend_from_slice(&0u16.to_be_bytes());
        var.extend_from_slice(initial_payload);
    }

    if var.len() > u16::MAX as usize {
        bail!("SIP022 variable-length header too long: {} bytes", var.len());
    }
    let mut fixed = Vec::with_capacity(11);
    fixed.push(SS2022_TYPE_CLIENT);
    fixed.extend_from_slice(&now_unix().to_be_bytes());
    fixed.extend_from_slice(&(var.len() as u16).to_be_bytes());

    Ok((fixed, var))
}

/// 校验服务端响应的定长头。返回随后那段载荷的长度。
///
/// 三项都必须查: 类型 / 时间戳 / **请求 salt 回显**。少查任何一项都会留下重放面。
fn parse_2022_response_header(plain: &[u8], our_salt: &[u8]) -> Result<usize> {
    let klen = our_salt.len();
    if plain.len() != 1 + 8 + klen + 2 {
        bail!("SIP022 response fixed-length header abnormal size: {}", plain.len());
    }
    if plain[0] != SS2022_TYPE_SERVER {
        bail!("SIP022 response header type expected {SS2022_TYPE_SERVER}, got {}", plain[0]);
    }
    let ts = u64::from_be_bytes(plain[1..9].try_into().unwrap());
    let now = now_unix();
    if now.abs_diff(ts) > SS2022_TS_TOLERANCE {
        bail!(
            "SIP022 response timestamp exceeds +/-{SS2022_TS_TOLERANCE}s (peer {ts}, local {now}) - \
             clocks out of sync between peers, or replayed response"
        );
    }
    if &plain[9..9 + klen] != our_salt {
        bail!("SIP022 response did not echo this request's salt - likely a replayed response from another session");
    }
    Ok(u16::from_be_bytes(plain[9 + klen..].try_into().unwrap()) as usize)
}

// ────────────────────────────────────────────────────────────────────────────
// 读写半边
// ────────────────────────────────────────────────────────────────────────────

pub struct SsWriter<W> {
    inner: W,
    crypter: Crypter,
    buf: Vec<u8>,
    /// **惰性 salt** (仅服务端): 待发的下行 salt (明文)。服务端**不**在握手时立刻吐 salt —— 那会
    /// 让"连上不发数据就收到一串高熵随机数"成为可被主动探测的指纹 (早期 SS 被封的核心特征)。
    /// 改为攒到有真实下行数据要发时, 把 salt 拼进首个加密块**一次** write 送出。None = 客户端
    /// (客户端本就该主动带 salt) 或 salt 已发。
    pending_salt: Option<Vec<u8>>,
}

impl<W> Drop for SsWriter<W> {
    fn drop(&mut self) {
        // 释放前清零待发 salt (密钥材料, P1-11)。
        if let Some(mut salt) = self.pending_salt.take() {
            zeroize_vec(&mut salt);
        }
    }
}

impl<W: AsyncWriteExt + Unpin> SsWriter<W> {
    /// 取回底层写半程 (如对其 `forget()` 以 RST 收尾, 见 `net_util::abort_socket`)。
    pub fn into_inner(self) -> W {
        // SsWriter 实现了 Drop (清零 pending_salt), 用 ManuallyDrop 接管后显式
        // 清理并 drop 其余字段 (crypter/buf), 避免每次调用泄漏 16.4KB buf 与绕过 ring 密钥清零。
        let mut md = std::mem::ManuallyDrop::new(self);
        if let Some(mut salt) = md.pending_salt.take() {
            zeroize_vec(&mut salt);
        }
        // SAFETY: md 不会被自动 drop; 先读出 inner, 再逐一 drop 剩余字段 (crypter, buf)。
        unsafe {
            let inner = std::ptr::read(&md.inner);
            std::ptr::drop_in_place(&mut md.crypter);
            std::ptr::drop_in_place(&mut md.buf);
            inner
        }
    }

    /// 关闭底层写半程 (发送 FIN)。
    pub fn poll_shutdown(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    /// 写入明文, 内部按 MAX_CHUNK 切块并逐块加密。首次写入时若有惰性 salt, 拼在首块前一次送出。
    pub async fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        let mut pending = self.pending_salt.take();
        for chunk in data.chunks(MAX_CHUNK) {
            if let Some(salt) = pending.take() {
                // 惰性 salt: [salt 明文][加密长度+tag][加密载荷+tag] 一次 write。防主动探测:
                // 探针连上不发数据 → 上游无回包 → 本函数不被调 → 服务端一字节不吐。
                // 出错时把 salt 恢复到 pending_salt 保持状态一致 (不静默丢 salt)。注意: SS 写错
                // 本质不可续 —— crypter nonce 有状态、seal 已推进, 调用方须丢弃本 writer, 不重试;
                // 恢复仅为状态正确, 不承诺可续写。
                let mut out = salt.clone();
                if let Err(e) = self.seal_chunk_into(chunk, &mut out) {
                    self.pending_salt = Some(salt);
                    return Err(e);
                }
                if let Err(e) = self.inner.write_all(&out).await {
                    self.pending_salt = Some(salt);
                    return Err(e);
                }
                continue;
            }
            self.buf.clear();
            // [加密长度+tag]
            self.buf.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
            self.crypter
                .seal(&mut self.buf)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            // [加密载荷+tag]
            let mut body = Vec::with_capacity(chunk.len() + TAG_LEN);
            body.extend_from_slice(chunk);
            self.crypter
                .seal(&mut body)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            self.buf.extend_from_slice(&body);
            // 一次 write_all 送出整个 chunk, 避免长度与载荷分成两个小包
            self.inner.write_all(&self.buf).await?;
        }
        // data 为空 (无 chunk) 时 pending 未消费 → 放回, 留到下次真有数据再发 (probe 防护)。
        self.pending_salt = pending;
        self.inner.flush().await
    }

    /// 把整块明文密封后**追加到 out**, 不写网络 —— **不套** chunk 的长度前缀。
    /// SIP022 的定长头/变长头就是这样发的: 它们自身已带长度语义, 再套一层就错了。
    ///
    /// 之所以只密封不发送: 握手的几段必须**合并成一次 write** 送出。开着 TCP_NODELAY
    /// 逐段 write+flush 会让 salt / 定长头 / 变长头 各成一个 TCP 段, 而真实 SS 客户端
    /// 是一段 —— 那是个可被观察到的握手指纹。
    fn seal_into(&mut self, plain: &[u8], out: &mut Vec<u8>) -> std::io::Result<()> {
        let mut b = plain.to_vec();
        self.crypter
            .seal(&mut b)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        out.extend_from_slice(&b);
        Ok(())
    }

    /// 把 chunk (带长度前缀) 密封进 out, 同样不写网络。供握手合并发送用。
    fn seal_chunk_into(&mut self, chunk: &[u8], out: &mut Vec<u8>) -> std::io::Result<()> {
        let mut lenb = (chunk.len() as u16).to_be_bytes().to_vec();
        self.crypter.seal(&mut lenb).map_err(|e| std::io::Error::other(e.to_string()))?;
        out.extend_from_slice(&lenb);
        let mut body = chunk.to_vec();
        self.crypter.seal(&mut body).map_err(|e| std::io::Error::other(e.to_string()))?;
        out.extend_from_slice(&body);
        Ok(())
    }
}

/// 用给定 salt 构造一个写半边 —— 仅供测试与交叉验证 (需要可复现的 salt)。
/// 生产路径请用 `connect`, 它每条连接随机 salt。
#[doc(hidden)]
pub fn test_writer<W: AsyncWriteExt + Unpin>(
    inner: W,
    method: Method,
    master: &[u8],
    salt: &[u8],
) -> SsWriter<W> {
    let subkey = hkdf_subkey(master, salt, method.key_len());
    SsWriter { inner, crypter: Crypter::new(method, &subkey), buf: Vec::new(), pending_salt: None }
}

pub struct SsReader<R> {
    inner: R,
    crypter: Option<Crypter>, // 首次读到 salt 后才建立
    method: Method,
    /// SIP004: EVP_BytesToKey 出的主密钥; SIP022: base64 解码出的 PSK。
    master: Vec<u8>,
    /// 本次请求用的上行 salt。SIP022 必须拿它校验服务端响应头里的回显, 防重放。
    req_salt: Vec<u8>,
    /// SIP022 首个 chunk 混在响应定长头之后, 与后续 chunk 结构不同, 需单独处理一次。
    ss2022_first_done: bool,
    /// SIP004 服务端: 客户端上行 salt 的重放过滤 (None = 客户端侧/不启用)。
    replay_filter: Option<Arc<SaltReplayFilter>>,
}

impl<R> Drop for SsReader<R> {
    fn drop(&mut self) {
        zeroize_vec(&mut self.master);
        zeroize_vec(&mut self.req_salt);
    }
}

impl<R: AsyncReadExt + Unpin> SsReader<R> {
    /// 读并解密一个 chunk。返回空 Vec 表示对端正常 EOF。
    pub async fn read_chunk(&mut self) -> std::io::Result<Vec<u8>> {
        // 待登记 salt: 只有**首个 AEAD chunk 成功解密并认证后**才插入重放过滤器
        // (P0-09) —— 未认证的随机 salt 洪水不得挤掉两代窗口里的合法条目。
        let mut pending_salt: Option<Vec<u8>> = None;
        // 重放判定: 读 salt 时只**记录**, 不立即行动 —— 必须先像无效密文路径一样
        // 消费掉同样的 lenbuf 字节再报错, 消除按字节消耗区分两种失败方式的
        // "字节阈值 oracle" (P0-09)。
        let mut replay_detected = false;

        // 首个 chunk 之前先收下行 salt
        if self.crypter.is_none() {
            let klen = self.method.key_len();
            let mut salt = vec![0u8; klen];
            match self.inner.read_exact(&mut salt).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(Vec::new()),
                Err(e) => return Err(e),
            }
            // 服务端: 重放过滤。同一 salt 再现 = 首包重放 (见 SaltReplayFilter)。
            if let Some(filter) = &self.replay_filter {
                if filter.contains(&salt) {
                    replay_detected = true;
                }
            }
            let mut subkey = if self.method.is_2022() {
                ss2022_session_key(&self.master, &salt, klen)
            } else {
                hkdf_subkey(&self.master, &salt, klen)
            };
            self.crypter = Some(Crypter::new(self.method, &subkey));
            // KDF 临时量: 子密钥用毕即清零 (P1-11)。
            zeroize_vec(&mut subkey);
            if !replay_detected {
                pending_salt = Some(salt);
            }
        }

        // SIP022: salt 之后是定长响应头 (含请求 salt 回显), 其后那段载荷的长度由它给出。
        // 这一步每条连接只做一次, 之后回到与 SIP004 同构的 chunk 循环。
        if self.method.is_2022() && !self.ss2022_first_done {
            self.ss2022_first_done = true;
            let klen = self.method.key_len();
            let hdr_len = 1 + 8 + klen + 2;
            let mut hdr = vec![0u8; hdr_len + TAG_LEN];
            match self.inner.read_exact(&mut hdr).await {
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(Vec::new()),
                Err(e) => return Err(e),
            }
            let c = self.crypter.as_mut().unwrap();
            let n = c.open(&mut hdr).map_err(|e| std::io::Error::other(e.to_string()))?;
            // 重放判定在此行动 (与 SIP004 同理: 先消费字节、AEAD open 成功再拒)。
            if replay_detected {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "duplicate shadowsocks salt (replay rejected)",
                ));
            }
            // 定长头 = SIP022 的首个已认证 AEAD chunk → 认证成功后原子 check_and_insert,
            // 消除双并发连接同 salt 的 TOCTOU 重放窗口 (P0-09)。
            if let (Some(filter), Some(s)) = (&self.replay_filter, pending_salt.take()) {
                if !filter.check_and_insert(&s) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "duplicate shadowsocks salt (replay rejected)",
                    ));
                }
            }
            let plen = parse_2022_response_header(&hdr[..n], &self.req_salt)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            if plen > 0 {
                let mut body = vec![0u8; plen + TAG_LEN];
                self.inner.read_exact(&mut body).await?;
                let c = self.crypter.as_mut().unwrap();
                let bl = c.open(&mut body).map_err(|e| std::io::Error::other(e.to_string()))?;
                body.truncate(bl);
                return Ok(body);
            }
            // plen == 0: 头声明零长首载荷 —— **不是 EOF** (返回空 Vec 会让调用方
            // 误判对端关闭)。继续落入下方常规 chunk 循环读后续块 (P1-11 修复)。
        }

        let c = self.crypter.as_mut().unwrap();

        // [加密长度(2)+tag]
        let mut lenbuf = [0u8; 2 + TAG_LEN];
        match self.inner.read_exact(&mut lenbuf).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(Vec::new()),
            Err(e) => return Err(e),
        }
        c.open(&mut lenbuf)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        // 重放判定在此行动 (P0-09): lenbuf 已被 AEAD open, 重放与无效密文两条失败
        // 路径消费了**相同字节**, 不存在字节阈值 oracle。
        if replay_detected {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "duplicate shadowsocks salt (replay rejected)",
            ));
        }
        let n = u16::from_be_bytes([lenbuf[0], lenbuf[1]]) as usize;
        if n == 0 || n > MAX_CHUNK {
            return Err(std::io::Error::other(format!(
                "shadowsocks chunk 长度非法: {n}"
            )));
        }

        // [加密载荷+tag]
        let mut body = vec![0u8; n + TAG_LEN];
        self.inner.read_exact(&mut body).await?;
        let plen = c
            .open(&mut body)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        body.truncate(plen);
        // 首个 AEAD chunk (lenbuf + 头部/载荷) 已成功解密并认证 → 原子 check_and_insert,
        // 消除双并发连接同 salt 的 TOCTOU 重放窗口 (P0-09)。
        if let (Some(filter), Some(s)) = (&self.replay_filter, pending_salt.take()) {
            if !filter.check_and_insert(&s) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "duplicate shadowsocks salt (replay rejected)",
                ));
            }
        }
        Ok(body)
    }
}

/// 拼出完整的握手字节 (salt + 头部), 供**一次** write 送出。
///
/// 之所以拼成一整块而不是逐段发: 开着 TCP_NODELAY 逐段 write+flush 会让
/// salt / 定长头 / 变长头 各成一个 TCP 段, 而真实 SS 客户端是一段 —— 那是个
/// 可被观察到的握手指纹, 对一个以"不可区分"为目标的中转链路是实打实的缺陷。
///
/// 抽成独立函数是为了可测: 网络层测不出这个性质 (TCP 接收侧会把多段合并,
/// 一次 read 照样拿全), 只能在拼装这一层验证。
fn build_handshake<W: AsyncWriteExt + Unpin>(
    writer: &mut SsWriter<W>,
    method: Method,
    salt: &[u8],
    target: &str,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(salt.len() + 256);
    out.extend_from_slice(salt); // salt 是明文前缀, 不加密 (两代皆然)
    if method.is_2022() {
        // SIP022: 定长头 + 变长头 (目标地址在变长头里, 不是普通 chunk)
        let (fixed, var) = build_2022_request(target, &[])?;
        writer.seal_into(&fixed, &mut out)?;
        writer.seal_into(&var, &mut out)?;
    } else {
        // SIP004: 首个 chunk 就是目标地址
        let addr = encode_socks_addr(target)?;
        writer.seal_chunk_into(&addr, &mut out)?;
    }
    Ok(out)
}

/// 连接上游 SS 服务器并完成"首包送目标地址"。
///
/// 返回 (读半边, 写半边, 底层 TCP 的裸 fd) —— fd 供调用方沿用既有的
/// `shutdown(SHUT_RDWR)` 双向唤醒机制。
#[allow(clippy::type_complexity)]
pub async fn connect(
    cfg: &SsConfig,
    target: &str,
) -> Result<(
    SsReader<tokio::net::tcp::OwnedReadHalf>,
    SsWriter<tokio::net::tcp::OwnedWriteHalf>,
    std::os::fd::RawFd,
)> {
    use std::os::fd::AsRawFd;

    // PSK/密码格式错是配置问题, 先于建连校验 —— 否则网络错误 (拒连/超时) 会盖住真正原因。
    let key_len = cfg.method.key_len();
    if cfg.method.is_2022() {
        decode_ss2022_psk(&cfg.password, key_len)?;
    }

    // P1-11: 用 connect_smart 取代裸 TcpStream::connect —— DNS 缓存 + IPv4 优先 +
    // 每候选 IP 带连接超时 (PER_ATTEMPT_TIMEOUT), 避免无界挂起。
    let stream = crate::proxy::resolver::connect_smart(&cfg.addr()).await?;
    stream.set_nodelay(true).ok();
    let fd = stream.as_raw_fd();
    let (r, w) = stream.into_split();
    let (reader, writer) = client_handshake_over(r, w, cfg, target).await?;
    Ok((reader, writer, fd))
}

/// SS **客户端**握手, 跑在**已建好的任意字节流半程**上 (物理 TCP, 或链式代理里另一出站给的
/// OutStream)。生成上行 salt, 一次发出 [salt + 加密目标头], 返回 (SsReader, SsWriter)。
/// 这样 SS 出站既能直连 SS 服务器, 也能骑 Mirage 隧道 (SS-over-Mirage, 类 shadow-tls+ss)。
pub async fn client_handshake_over<R, W>(
    read_half: R,
    write_half: W,
    cfg: &SsConfig,
    target: &str,
) -> Result<(SsReader<R>, SsWriter<W>)>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    let key_len = cfg.method.key_len();
    let master = if cfg.method.is_2022() {
        decode_ss2022_psk(&cfg.password, key_len)?
    } else {
        evp_bytes_to_key(&cfg.password, key_len)
    };

    // 上行 salt: 每连接随机。
    let mut salt = vec![0u8; key_len];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut salt)
        .map_err(|_| anyhow!("failed to generate salt"))?;
    let mut subkey = if cfg.method.is_2022() {
        ss2022_session_key(&master, &salt, key_len)
    } else {
        hkdf_subkey(&master, &salt, key_len)
    };

    let mut writer = SsWriter {
        inner: write_half,
        crypter: Crypter::new(cfg.method, &subkey),
        buf: Vec::with_capacity(MAX_CHUNK + 2 * TAG_LEN + 2),
        pending_salt: None, // 客户端主动带 salt (下方 build_handshake 里)
    };
    // KDF 临时量: 子密钥已拷入 Crypter (ring 内部自带 drop 清零), 用毕即清零 (P1-11)。
    zeroize_vec(&mut subkey);
    // 整个握手 (salt + 头部) 拼成一个缓冲, **一次** write 送出 (避免握手指纹分段)。
    let handshake = build_handshake(&mut writer, cfg.method, &salt, target)?;
    writer.inner.write_all(&handshake).await?;
    writer.inner.flush().await?;

    let reader = SsReader {
        inner: read_half,
        crypter: None,
        method: cfg.method,
        master,
        req_salt: salt,
        ss2022_first_done: false,
        replay_filter: None, // 客户端侧不参与入站重放过滤
    };
    Ok((reader, writer))
}

/// SS **服务端**握手 (仅 SIP004): 生成本端下行 salt 发出并建 SsWriter; SsReader 懒读客户端上行
/// salt (首个 read_chunk 时)。返回 (SsReader, SsWriter)。首个解密 chunk 的前缀是 SOCKS 目标头
/// (见 decode_socks_addr), 其后是初始载荷。
///
/// 使用进程级 [`SERVER_SALT_FILTER`] 做客户端上行 salt 重放过滤。
///
/// SIP022 服务端 (请求盐回显 / EIH / 时间戳防重放) **未实现** —— 调用方须在 check 阶段仅允许
/// SIP004 method 配 SS 入站, 这里再兜一层。
pub async fn server_handshake<R, W>(
    read_half: R,
    write_half: W,
    method: Method,
    password: &str,
) -> Result<(SsReader<R>, SsWriter<W>)>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    server_handshake_with_filter(read_half, write_half, method, password, SERVER_SALT_FILTER.clone())
        .await
}

/// 可注入重放过滤器的服务端握手: 单测用独立过滤器验证重放行为, 不碰进程级全局状态。
pub(crate) async fn server_handshake_with_filter<R, W>(
    read_half: R,
    write_half: W,
    method: Method,
    password: &str,
    filter: Arc<SaltReplayFilter>,
) -> Result<(SsReader<R>, SsWriter<W>)>
where
    R: AsyncReadExt + Unpin,
    W: AsyncWriteExt + Unpin,
{
    if method.is_2022() {
        bail!("SS inbound does not support SIP022 yet (SIP004 only: aes-128/256-gcm / chacha20-ietf-poly1305)");
    }
    let key_len = method.key_len();
    let master = evp_bytes_to_key(password, key_len);

    // 下行 (server→client) salt: 每连接随机, 派生写子密钥。**不立刻发** —— 存进 SsWriter 惰性
    // salt, 攒到有真实下行数据时才随首个加密块一起送出 (见 SsWriter.pending_salt)。防主动探测:
    // 探针连上不发数据 → 服务端一字节不吐 (若立刻发 salt = 吐一串高熵随机数, 是可探测指纹)。
    let mut salt = vec![0u8; key_len];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut salt)
        .map_err(|_| anyhow!("failed to generate salt"))?;
    let mut subkey = hkdf_subkey(&master, &salt, key_len);

    let writer = SsWriter {
        inner: write_half,
        crypter: Crypter::new(method, &subkey),
        buf: Vec::with_capacity(MAX_CHUNK + 2 * TAG_LEN + 2),
        pending_salt: Some(salt),
    };
    // KDF 临时量: 子密钥已拷入 Crypter, 用毕即清零 (P1-11)。
    zeroize_vec(&mut subkey);
    // 上行读端: crypter=None → 首个 read_chunk 懒读 client salt 派生读子密钥。SIP004 不用 req_salt。
    let reader = SsReader {
        inner: read_half,
        crypter: None,
        method,
        master,
        req_salt: Vec::new(),
        ss2022_first_done: false,
        replay_filter: Some(filter),
    };
    Ok((reader, writer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evp_bytes_to_key_known_vectors() {
        // EVP_BytesToKey(MD5, "foobar") —— d1 = MD5("foobar"), d2 = MD5(d1||"foobar")
        // MD5("foobar") = 3858f62230ac3c915f300c664312c63f
        let k16 = evp_bytes_to_key("foobar", 16);
        assert_eq!(hex::encode(&k16), "3858f62230ac3c915f300c664312c63f");
        // 32 字节 = d1 || d2, 前 16 字节必须与上面一致 (链式派生)
        let k32 = evp_bytes_to_key("foobar", 32);
        assert_eq!(&k32[..16], &k16[..]);
        assert_eq!(k32.len(), 32);
        // 不同密码必须得到不同密钥
        assert_ne!(evp_bytes_to_key("other", 32), k32);
    }

    #[test]
    fn method_parse_and_lengths() {
        assert_eq!(Method::parse("aes-128-gcm").unwrap().key_len(), 16);
        assert_eq!(Method::parse("AES-256-GCM").unwrap().key_len(), 32);
        assert_eq!(Method::parse("chacha20-ietf-poly1305").unwrap().key_len(), 32);
        assert_eq!(Method::parse("chacha20-poly1305").unwrap().key_len(), 32);
        // legacy 流式加密必须明确拒绝, 且错误信息要解释原因
        let e = Method::parse("aes-256-cfb").unwrap_err().to_string();
        assert!(e.contains("aes-256-cfb") && e.contains("deprecated"), "实际: {e}");
    }

    #[test]
    fn nonce_is_little_endian_counter() {
        let mut c = Crypter::new(Method::Aes256Gcm, &[7u8; 32]);
        assert_eq!(c.nonce[0], 0);
        c.bump();
        assert_eq!(c.nonce[0], 1, "应从低位字节开始自增 (小端)");
        // 低位溢出应进位到下一字节
        c.nonce = [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        c.bump();
        assert_eq!(&c.nonce[..2], &[0x00, 0x01], "0xff+1 应进位");
    }

    #[test]
    fn socks_addr_encoding() {
        assert_eq!(encode_socks_addr("1.2.3.4:443").unwrap(),
                   vec![0x01, 1, 2, 3, 4, 0x01, 0xbb]);
        let d = encode_socks_addr("example.com:80").unwrap();
        assert_eq!(d[0], 0x03);
        assert_eq!(d[1], 11);
        assert_eq!(&d[2..13], b"example.com");
        assert_eq!(&d[13..], &[0x00, 0x50]);
        let v6 = encode_socks_addr("[::1]:443").unwrap();
        assert_eq!(v6[0], 0x04);
        assert_eq!(v6.len(), 1 + 16 + 2);
        // 畸形输入
        assert!(encode_socks_addr("noport").is_err());
        assert!(encode_socks_addr("host:notaport").is_err());
    }

    #[test]
    fn hkdf_subkey_is_salt_dependent() {
        let master = evp_bytes_to_key("pw", 32);
        let a = hkdf_subkey(&master, &[1u8; 32], 32);
        let b = hkdf_subkey(&master, &[2u8; 32], 32);
        assert_ne!(a, b, "不同 salt 必须派生出不同子密钥");
        assert_eq!(a.len(), 32);
        // 同 salt 必须可复现 (否则两端对不上)
        assert_eq!(a, hkdf_subkey(&master, &[1u8; 32], 32));
    }

    /// **互通性黄金向量**。
    ///
    /// 下面这串字节是本实现产出的真实上行流(password="test-password",
    /// aes-256-gcm, salt 固定 0x5A×32, 载荷 = 地址 example.com:443 + "hi"),
    /// 并已用**独立实现**(Python `cryptography` 按 SIP004 规范另写一遍服务端解密)
    /// 验证过能正确解出。
    ///
    /// 为什么需要它: 自洽回环测试(writer→reader)证明不了互通 —— 两边可以以同样的方式
    /// 错而依然对得上。锁死这串字节, 等于锁死 EVP_BytesToKey、HKDF 子密钥、分块格式、
    /// 小端 nonce 递进、地址编码这一整套**对外契约**; 任何一处改动都会让它变红。
    #[tokio::test]
    async fn golden_vector_interop() {
        const GOLDEN: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a\
                              b0e16a5dceed77b0fea00d5e6ecd971a6c5939cd1dc66594a807c9298737205d\
                              1517bf21efb2134f646d613f8afddbed4a7d05656d1a9961a2afe1fecb79fe74\
                              aa82c2cb6da24c3c49aded518cec7bbf4b3efc8bfc";
        let method = Method::Aes256Gcm;
        let master = evp_bytes_to_key("test-password", 32);
        let salt = vec![0x5Au8; 32];

        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&salt);
        {
            let mut w = test_writer(&mut wire, method, &master, &salt);
            w.write_all(&encode_socks_addr("example.com:443").unwrap()).await.unwrap();
            w.write_all(b"hi").await.unwrap();
        }
        assert_eq!(
            hex::encode(&wire),
            GOLDEN.replace(['\n', ' '], ""),
            "线格式发生了变化 —— 这会破坏与真实 SS 服务器的互通, 除非你确认新格式仍符合 SIP004"
        );
    }

    /// 自洽回环: 用 SsWriter 加密的字节流, 能被 SsReader 原样解回来。
    /// 这同时验证了分块、nonce 递进、salt 协商三者一致。
    #[tokio::test]
    async fn writer_reader_roundtrip() {
        let method = Method::Chacha20IetfPoly1305;
        let master = evp_bytes_to_key("secret", method.key_len());
        let salt = vec![9u8; method.key_len()];
        let subkey = hkdf_subkey(&master, &salt, method.key_len());

        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&salt); // reader 先吃 salt
        {
            let mut w = SsWriter {
                inner: &mut wire,
                crypter: Crypter::new(method, &subkey),
                buf: Vec::new(),
                pending_salt: None,
            };
            w.write_all(b"hello").await.unwrap();
            w.write_all(&vec![0xABu8; 40000]).await.unwrap(); // 跨多个 chunk
        }

        let mut r = SsReader {
            inner: &wire[..],
            crypter: None,
            method,
            master: master.clone(),
            req_salt: salt.clone(),
            ss2022_first_done: false,
            replay_filter: None,
        };
        let mut got = Vec::new();
        loop {
            let c = r.read_chunk().await.unwrap();
            if c.is_empty() {
                break;
            }
            got.extend_from_slice(&c);
        }
        let mut want = b"hello".to_vec();
        want.extend_from_slice(&vec![0xABu8; 40000]);
        assert_eq!(got, want, "回环数据必须原样还原 (含跨 chunk 情形)");
    }

    #[tokio::test]
    async fn wrong_password_fails_to_decrypt() {
        let method = Method::Aes256Gcm;
        let salt = vec![3u8; method.key_len()];
        let good = evp_bytes_to_key("right", method.key_len());
        let subkey = hkdf_subkey(&good, &salt, method.key_len());

        let mut wire: Vec<u8> = Vec::new();
        wire.extend_from_slice(&salt);
        {
            let mut w = SsWriter {
                inner: &mut wire,
                crypter: Crypter::new(method, &subkey),
                buf: Vec::new(),
                pending_salt: None,
            };
            w.write_all(b"payload").await.unwrap();
        }
        // 用错密码解 → 必须失败而不是返回垃圾
        let mut r = SsReader {
            inner: &wire[..],
            crypter: None,
            method,
            master: evp_bytes_to_key("wrong", method.key_len()),
            req_salt: salt.clone(),
            ss2022_first_done: false,
            replay_filter: None,
        };
        assert!(r.read_chunk().await.is_err(), "密码不匹配必须解密失败");
    }
}

#[cfg(test)]
mod ss2022_crypto_tests {
    use super::*;

    /// **对照验证**: 会话子密钥派生必须与成熟实现 `shadowsocks-crypto` 逐字节一致。
    ///
    /// 这是 SIP022 最容易搞错、错了又最难排查的一步 (context 字符串差一个字符、
    /// key_material 拼接顺序反了, 都会得出完全不同的密钥, 表现为"连上但解不开")。
    /// shadowsocks-crypto 是 dev-dependency, 不进发布二进制。
    #[test]
    fn session_key_matches_reference_impl() {
        use shadowsocks_crypto::v2::BLAKE3_KEY_DERIVE_CONTEXT;
        // 先确认双方用的是同一个 context 字符串
        assert_eq!(SS2022_KDF_CONTEXT, BLAKE3_KEY_DERIVE_CONTEXT,
                   "BLAKE3 KDF context 必须与参考实现完全一致");

        for (klen, label) in [(16usize, "aes-128"), (32usize, "aes-256")] {
            let psk = vec![0xABu8; klen];
            let salt = vec![0x5Cu8; klen];

            // 参考实现的派生方式 (照搬 shadowsocks-crypto TcpCipher::new 的算法)
            let key_material = [&psk[..], &salt[..]].concat();
            let mut h = blake3::Hasher::new_derive_key(BLAKE3_KEY_DERIVE_CONTEXT);
            h.update(&key_material);
            let mut expect = vec![0u8; klen];
            h.finalize_xof().fill(&mut expect);

            let got = ss2022_session_key(&psk, &salt, klen);
            assert_eq!(got, expect, "{label} 的会话子密钥与参考实现不一致");
        }
    }

    /// 我们用两次 update 喂 (psk, salt), 参考实现用一次 update 喂拼接结果。
    /// BLAKE3 是流式哈希, 两者必须等价 —— 这条测试把这个假设钉死。
    #[test]
    fn streaming_update_equals_concat() {
        let psk = b"0123456789abcdef";
        let salt = b"fedcba9876543210";
        let mut a = blake3::Hasher::new_derive_key(SS2022_KDF_CONTEXT);
        a.update(psk);
        a.update(salt);
        let mut ka = [0u8; 32];
        a.finalize_xof().fill(&mut ka);

        let mut b = blake3::Hasher::new_derive_key(SS2022_KDF_CONTEXT);
        b.update(&[&psk[..], &salt[..]].concat());
        let mut kb = [0u8; 32];
        b.finalize_xof().fill(&mut kb);

        assert_eq!(ka, kb, "分次 update 必须等价于拼接后一次 update");
    }

    #[test]
    fn psk_must_be_base64_of_exact_length() {
        use base64::Engine;
        let ok = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        assert_eq!(decode_ss2022_psk(&ok, 32).unwrap(), vec![7u8; 32]);

        // 长度不匹配必须报错 (静默截断/补齐会造成两端密钥不一致)
        let short = base64::engine::general_purpose::STANDARD.encode([7u8; 16]);
        let e = decode_ss2022_psk(&short, 32).unwrap_err().to_string();
        assert!(e.contains("16 bytes") && e.contains("32 bytes"), "实际: {e}");

        // 非 base64 必须报错
        assert!(decode_ss2022_psk("不是base64!!!", 32).is_err());
    }

    #[test]
    fn method_parse_2022() {
        let m = Method::parse("2022-blake3-aes-256-gcm").unwrap();
        assert!(m.is_2022());
        assert_eq!(m.key_len(), 32);
        let m = Method::parse("2022-blake3-aes-128-gcm").unwrap();
        assert!(m.is_2022());
        assert_eq!(m.key_len(), 16);
        // SIP004 的不能被误判成 2022
        assert!(!Method::parse("aes-256-gcm").unwrap().is_2022());
        let m = Method::parse("2022-blake3-chacha20-poly1305").unwrap();
        assert!(m.is_2022());
        assert_eq!(m.key_len(), 32);
        // 仍未实现的变体要明确报错而非静默接受
        assert!(Method::parse("2022-blake3-chacha8-poly1305").is_err());
    }

    /// P1-11: SIP022 空首载荷时 padding 长度绝不能为 0 —— pad_len=0 会让
    /// "只建连不发数据"的请求呈现固定长度特征。反复抽样验证 ∈ [1, 64]。
    #[test]
    fn ss2022_empty_payload_padding_never_zero() {
        for _ in 0..64 {
            let (_, var) = build_2022_request("example.com:443", &[]).unwrap();
            // var 布局: [socks 地址][pad_len: 2B BE][padding]
            // 域名地址: ATYP(1) + 域名长度(1) + 域名 + 端口(2)
            let addr_len = 1 + 1 + "example.com".len() + 2;
            let pad_len = u16::from_be_bytes([var[addr_len], var[addr_len + 1]]) as usize;
            assert!(pad_len >= 1, "pad_len 绝不能为 0 (否则空载荷请求有固定长度特征)");
            assert!(pad_len <= 64, "取小段 1..=64 即可, 实得 {pad_len}");
            assert_eq!(var.len(), addr_len + 2 + pad_len);
        }
    }

    /// P1-11: SIP022 服务端响应头 `plen == 0` **不得**被当成假 EOF —— 旧实现
    /// 直接返回空 Vec (调用方会误判对端关闭), 正确行为是继续读后续常规 chunk。
    #[tokio::test]
    async fn ss2022_zero_plen_is_not_false_eof() {
        let method = Method::Ss2022Aes256Gcm;
        let klen = method.key_len();
        let psk = vec![0xC3u8; klen];
        let down_salt = vec![0x7Eu8; klen]; // 服务端下行 salt (明文前缀)
        let req_salt = vec![0x31u8; klen]; // 客户端上行 salt (响应头须回显它)
        let subkey = ss2022_session_key(&psk, &down_salt, klen);

        // 构造服务端响应线格式: [salt][AEAD(定长头, plen=0)][后续常规 chunk]
        let mut wire = down_salt.clone();
        let mut crypter = Crypter::new(method, &subkey);
        {
            let mut hdr = vec![SS2022_TYPE_SERVER];
            hdr.extend_from_slice(&now_unix().to_be_bytes());
            hdr.extend_from_slice(&req_salt);
            hdr.extend_from_slice(&0u16.to_be_bytes()); // plen = 0
            let mut sealed = hdr;
            crypter.seal(&mut sealed).unwrap();
            wire.extend_from_slice(&sealed);
        }
        // plen==0 之后没有首载荷体, 直接跟一个常规 chunk: "after"
        {
            let mut lenb = (5u16).to_be_bytes().to_vec();
            crypter.seal(&mut lenb).unwrap();
            wire.extend_from_slice(&lenb);
            let mut body = b"after".to_vec();
            crypter.seal(&mut body).unwrap();
            wire.extend_from_slice(&body);
        }

        let mut r = SsReader {
            inner: &wire[..],
            crypter: None,
            method,
            master: psk,
            req_salt,
            ss2022_first_done: false,
            replay_filter: None,
        };
        let chunk = r.read_chunk().await.unwrap();
        assert_eq!(
            &chunk, b"after",
            "plen==0 不得产生假 EOF, 应继续读到后续 chunk (返回空 Vec = 被误判为对端关闭)"
        );
    }
}

#[cfg(test)]
mod handshake_shape_tests {
    use super::*;

    /// 记录 write 次数的假 writer。
    struct CountingWriter {
        writes: usize,
        buf: Vec<u8>,
    }
    impl tokio::io::AsyncWrite for CountingWriter {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            b: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            self.writes += 1;
            self.buf.extend_from_slice(b);
            std::task::Poll::Ready(Ok(b.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    fn mk_writer(method: Method, key: &[u8]) -> SsWriter<CountingWriter> {
        SsWriter {
            inner: CountingWriter { writes: 0, buf: Vec::new() },
            crypter: Crypter::new(method, key),
            buf: Vec::new(),
            pending_salt: None,
        }
    }

    /// 握手必须拼成**一整块**, 而不是分段。
    ///
    /// 注意: 这个性质**测不了网络层** —— TCP 接收侧会把多段合并, 服务端一次 read
    /// 照样能拿全, 所以"服务端一次读到多少"根本区分不出客户端发了几次
    /// (我最初就写了这样一个测试, 变异后仍然通过 = 假信心, 已删)。
    /// 只能在拼装这一层验证: 断言 build_handshake 一次性产出完整字节。
    #[tokio::test]
    async fn handshake_is_one_contiguous_block() {
        for (name, klen) in [
            ("2022-blake3-aes-256-gcm", 32usize),
            ("aes-256-gcm", 32),
        ] {
            let m = Method::parse(name).unwrap();
            let mut w = mk_writer(m, &vec![0x5u8; klen]);
            let salt = vec![0xAAu8; klen];

            let hs = build_handshake(&mut w, m, &salt, "example.com:443").unwrap();

            // 拼装阶段不应产生任何 write
            assert_eq!(w.inner.writes, 0, "{name}: 拼装握手时不该写网络");
            // salt 必须是明文前缀
            assert_eq!(&hs[..klen], &salt[..], "{name}: salt 应为明文前缀");
            // 且后面必须还有头部 —— 整块一起返回, 而非只有 salt
            let min = if m.is_2022() { klen + (11 + TAG_LEN) + TAG_LEN } else { klen + 2 + TAG_LEN };
            assert!(hs.len() > min,
                    "{name}: 握手应含 salt + 头部共 {}+ 字节, 实际只有 {} —— \
                     说明头部没被拼进来 (会导致分多次发送 = 可观察的握手指纹)",
                    min, hs.len());
        }
    }

    /// SS 入站服务端握手端到端: 客户端 connect() ↔ 服务端 server_handshake, 验证服务端能解出
    /// 目标地址 + 收发双向解密加密 (SIP004)。
    #[tokio::test]
    async fn ss_server_handshake_e2e() {
        use tokio::net::TcpListener;
        let method = Method::parse("aes-256-gcm").unwrap();
        let password = "sspw";

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = s.into_split();
            let (mut ssr, mut ssw) = server_handshake(r, w, method, password).await.unwrap();
            // 首 chunk = SOCKS 目标头 (我们的 client 把 addr 单独封一块)。
            let first = ssr.read_chunk().await.unwrap();
            let (target, hlen) = decode_socks_addr(&first).unwrap();
            assert_eq!(target, "example.com:443", "服务端应解出目标");
            assert_eq!(&first[hlen..], b"", "本 client addr 单独成块, 无附带载荷");
            // 下一 chunk = 客户端数据。
            let data = ssr.read_chunk().await.unwrap();
            assert_eq!(&data, b"hello-ss", "服务端应解密客户端数据");
            ssw.write_all(b"reply-ss").await.unwrap();
        });

        let cfg = SsConfig {
            server: addr.ip().to_string(),
            port: addr.port(),
            password: password.into(),
            method,
            block_udp: true,
        };
        let (mut cr, mut cw, _fd) = connect(&cfg, "example.com:443").await.unwrap();
        cw.write_all(b"hello-ss").await.unwrap();
        let back = cr.read_chunk().await.unwrap();
        assert_eq!(&back, b"reply-ss", "客户端应解密服务端回复");
        srv.await.unwrap();
    }

    /// SIP004 salt 重放防护: 捕获真实客户端首包 → 重放到第二条连接必须被拒 (InvalidData),
    /// 而全新 salt 的新连接必须正常放行。
    #[tokio::test]
    async fn salt_replay_rejected_fresh_salt_ok() {
        use tokio::io::AsyncRead;

        /// 记录读到的原始字节的读包装: 捕获客户端首包 (= 重放素材)。
        struct Recording<R> {
            inner: R,
            log: std::rc::Rc<std::cell::RefCell<Vec<u8>>>,
        }
        impl<R: AsyncRead + Unpin> AsyncRead for Recording<R> {
            fn poll_read(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                let before = buf.filled().len();
                let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
                if let std::task::Poll::Ready(Ok(())) = &r {
                    let filled = buf.filled();
                    self.log.borrow_mut().extend_from_slice(&filled[before..]);
                }
                r
            }
        }

        let method = Method::Aes256Gcm;
        let password = "replay-test-pw";
        let klen = method.key_len();
        // 独立过滤器 (不碰全局状态): 两条连接共享同一个。
        let filter = Arc::new(SaltReplayFilter::new(SALT_FILTER_MAX_PER_GEN));
        let cfg = SsConfig {
            server: "example.com".into(),
            port: 443,
            password: password.into(),
            method,
            block_udp: true,
        };

        // ── 连接 1: 真实客户端握手, 服务端用 Recording 捕获首包原始字节 ──
        let (ca, cb) = tokio::io::duplex(1 << 16);
        let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let (cr, cw) = tokio::io::split(ca);
        client_handshake_over(cr, cw, &cfg, "example.com:443").await.unwrap();
        let (sr_raw, sw) = tokio::io::split(cb);
        let rec = Recording { inner: sr_raw, log: log.clone() };
        let (mut ssr, _ssw) =
            server_handshake_with_filter(rec, sw, method, password, filter.clone())
                .await
                .unwrap();
        // 服务端读首 chunk (目标头) —— Recording 同时记下原始字节。
        let first = ssr.read_chunk().await.unwrap();
        let (target, _) = decode_socks_addr(&first).unwrap();
        assert_eq!(target, "example.com:443", "首 chunk 应解出目标");

        // 捕获的必须正是客户端首包: [salt][加密长度+tag][加密载荷+tag]
        let captured = log.borrow().clone();
        assert!(
            captured.len() >= klen + (2 + TAG_LEN) + (7 + TAG_LEN),
            "首包应含 salt + 至少一个地址块, 实得 {} 字节", captured.len()
        );

        // ── 连接 2: 重放捕获的首包 → 必须 InvalidData 拒绝 ──
        let (pa, pb) = tokio::io::duplex(1 << 16);
        let (pb_r, pb_w) = tokio::io::split(pb);
        let (mut rssr, _rssw) =
            server_handshake_with_filter(pb_r, pb_w, method, password, filter.clone())
                .await
                .unwrap();
        let (_pa_r, mut pa_w) = tokio::io::split(pa);
        pa_w.write_all(&captured).await.unwrap();
        match rssr.read_chunk().await {
            Err(e) => {
                assert_eq!(e.kind(), std::io::ErrorKind::InvalidData, "重放应报 InvalidData, 实际: {e}");
                assert!(e.to_string().contains("replay"), "错误信息应点名重放, 实际: {e}");
            }
            Ok(_) => panic!("重放的首包必须被拒绝"),
        }

        // ── 连接 3: 全新 salt 的新连接 → 必须放行且双向可用 ──
        let (na, nb) = tokio::io::duplex(1 << 16);
        let (nr, nw) = tokio::io::split(na);
        let (mut fresh_cr, mut fresh_cw) =
            client_handshake_over(nr, nw, &cfg, "example.com:443").await.unwrap();
        let (nbr, nbw) = tokio::io::split(nb);
        let (mut fssr, mut fssw) =
            server_handshake_with_filter(nbr, nbw, method, password, filter.clone())
                .await
                .unwrap();
        let ffirst = fssr.read_chunk().await.unwrap();
        let (ftarget, _) = decode_socks_addr(&ffirst).unwrap();
        assert_eq!(ftarget, "example.com:443", "新 salt 的新连接必须放行");
        fresh_cw.write_all(b"fresh-payload").await.unwrap();
        let fp = fssr.read_chunk().await.unwrap();
        assert_eq!(&fp, b"fresh-payload", "上行数据应正常解密");
        fssw.write_all(b"fresh-reply").await.unwrap();
        let fr = fresh_cr.read_chunk().await.unwrap();
        assert_eq!(&fr, b"fresh-reply", "下行数据应正常解密");
    }

    /// 两代轮换必须有界且干净: 超过 max_per_gen 后旧代滚入上一代 (仍拦重放),
    /// 更早的丢弃, 总量恒定 ≤ 2×max_per_gen。
    #[test]
    fn salt_filter_rotates_generations_and_stays_bounded() {
        let f = SaltReplayFilter::new(4);
        // 第一代: 4 个不同 salt 全部放行
        for i in 0..4u8 {
            assert!(f.check_and_insert(&[i]), "salt {i} 应放行");
        }
        // 重复必须拒
        assert!(!f.check_and_insert(&[0]));
        assert!(!f.check_and_insert(&[3]));
        // 第 5 个不同 salt → 触发换代: previous = 第一代, current = {4}
        assert!(f.check_and_insert(&[4]));
        // 第一代的 salt 仍在上一代窗口内 → 仍拒
        assert!(!f.check_and_insert(&[0]));
        assert!(!f.check_and_insert(&[2]));
        // 新的放行
        assert!(f.check_and_insert(&[5]));
        // 再灌大量 salt → 有界: 每代 ≤ max_per_gen
        for i in 100..200u16 {
            f.check_and_insert(&i.to_be_bytes());
        }
        let inner = f.inner.lock().unwrap_or_else(|e| e.into_inner());
        assert!(inner.current.len() <= 4, "current 必须有界: {}", inner.current.len());
        assert!(inner.previous.len() <= 4, "previous 必须有界: {}", inner.previous.len());
        // 最近的 salt 必须还在窗口里; 最老的 (0..4) 早已滚出两代窗口 (不再拦, 可接受)
        let recent = 199u16.to_be_bytes().to_vec();
        assert!(
            inner.current.contains(&recent) || inner.previous.contains(&recent),
            "最近登记的 salt 必须在窗口内"
        );
    }

    /// 防主动探测: 探针连上但不发数据 → 服务端**一字节不吐** (惰性 salt)。
    /// 旧的即时发 salt 会让"一碰就吐高熵随机数"成为可探测指纹。
    #[tokio::test]
    async fn ss_server_lazy_salt_no_probe_leak() {
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};
        let method = Method::parse("aes-256-gcm").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = s.into_split();
            let (_ssr, _ssw) = server_handshake(r, w, method, "pw").await.unwrap();
            // 握手后不写任何下行数据 (模拟未认证/无回包), 保持连接一会。
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        });
        let mut probe = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 64];
        let got = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            probe.read(&mut buf),
        )
        .await;
        assert!(got.is_err(), "客户端发数据前服务端不应吐任何字节 (防主动探测)");
        srv.await.unwrap();
    }

    /// P1-11: SsConfig 的 Debug 必须脱敏 password —— derive 会把上游 SS 密码
    /// 明文打印, 一旦配置对象进入日志/panic 输出即泄密。
    #[test]
    fn ss_config_debug_redacts_password() {
        let cfg = SsConfig {
            server: "ss-upstream.example.com".into(),
            port: 8443,
            password: "super-secret-password-123".into(),
            method: Method::Aes256Gcm,
            block_udp: true,
        };
        let out = format!("{cfg:?}");
        assert!(
            !out.contains("super-secret-password-123"),
            "Debug 不得包含明文密码: {out}"
        );
        assert!(out.contains("<redacted>"), "password 应标记为脱敏: {out}");
        assert!(
            out.contains("ss-upstream.example.com"),
            "非敏感字段应仍可见 (便于排障): {out}"
        );
    }

    /// P0-09: 未认证的垃圾 salt 不得挤掉合法的重放过滤条目。
    ///
    /// 旧实现在读到 salt 时就 check_and_insert → 攻击者用海量随机 salt 连接
    /// (每连接 2MB) 即可把两代窗口里的合法条目整代冲掉, 重放防护形同虚设。
    /// 新实现只在首个 AEAD chunk 成功解密并认证后才登记: 垃圾连接的 salt 永远
    /// 进不了过滤器, 合法条目安然无恙。
    #[tokio::test]
    async fn unauthenticated_garbage_salts_do_not_evict_valid_entries() {
        let method = Method::Aes256Gcm;
        let klen = method.key_len();
        let password = "pw-garbage-test";
        let master = evp_bytes_to_key(password, klen);
        let filter = Arc::new(SaltReplayFilter::new(2)); // 故意用小代数, 放大旧实现的缺陷

        // ── 合法连接: 已知 salt + 正确加密的首 chunk → 认证成功后登记 ──
        let good_salt = vec![0x5Au8; klen];
        let mut good_wire = good_salt.clone();
        {
            let mut w = test_writer(&mut good_wire, method, &master, &good_salt);
            w.write_all(b"\x01\x7f\x00\x01\x00\x50") // SOCKS 地址 127.0.0.1:80
                .await
                .unwrap();
        }
        {
            let (a, b) = tokio::io::duplex(1 << 16);
            // 客户端持 a 两端 (写 cw → 服务端从 sr 读), 服务端持 b 两端。
            let (cr, mut cw) = tokio::io::split(a);
            let (sr, sw) = tokio::io::split(b);
            // 先把完整首包写入 duplex 再交给服务端 (写端随后 drop → 服务端读到 EOF)。
            drop(cr);
            let write_task = tokio::spawn(async move { cw.write_all(&good_wire).await.unwrap() });
            let (mut ssr, _ssw) =
                server_handshake_with_filter(sr, sw, method, password, filter.clone())
                    .await
                    .unwrap();
            assert!(
                ssr.read_chunk().await.is_ok(),
                "合法首 chunk 应解密成功"
            );
            write_task.await.unwrap();
        }
        assert!(
            filter.contains(&good_salt),
            "合法 salt 应在首个 chunk 认证成功后被登记"
        );

        // ── 垃圾连接洪水: 随机互异的 salt + 随机密文 → 全部 AEAD open 失败,
        //    谁都不该被登记 → 合法条目不得被换代冲掉 (旧实现下必败) ──
        for i in 0u16..16 {
            let mut garbage_salt = vec![0xA5u8; klen];
            garbage_salt[0] = i as u8; // 与 good_salt (0x5A..) 及其互异
            let mut garbage = Vec::with_capacity(klen + 2 + TAG_LEN);
            garbage.extend_from_slice(&garbage_salt);
            // 伪造 lenbuf + tag: 随机字节, AEAD open 必败 (不必凑满一个完整 chunk)
            garbage.extend(std::iter::repeat_n(0u8, 2 + TAG_LEN).map(|_| fastrand::u8(..)));

            let (a, b) = tokio::io::duplex(1 << 16);
            let (cr, mut cw) = tokio::io::split(a);
            let (sr, sw) = tokio::io::split(b);
            drop(cr);
            let write_task = tokio::spawn(async move { cw.write_all(&garbage).await.unwrap() });
            let (mut gssr, _gssw) =
                server_handshake_with_filter(sr, sw, method, password, filter.clone())
                    .await
                    .unwrap();
            match gssr.read_chunk().await {
                Err(e) => assert!(
                    !e.to_string().contains("replay"),
                    "垃圾 salt 未登记过, 不得报重放: {e}"
                ),
                Ok(_) => panic!("垃圾密文必须解密失败, 不能返回数据"),
            }
            write_task.await.unwrap();
        }

        assert!(
            filter.contains(&good_salt),
            "未认证的垃圾 salt 洪水不得挤掉合法条目 (P0-09)"
        );
    }
}
