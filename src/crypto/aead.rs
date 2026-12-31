use anyhow::{anyhow, Result};
use ring::aead::{self, LessSafeKey, UnboundKey, Nonce as RingNonce};
use crate::crypto::cipher::Cipher;
use hkdf::Hkdf;
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter};

/// CryptoWriter 内嵌 BufWriter 容量 (方向一 Part 2).
///
/// 上游 tcp_relay `buf = vec![0u8; 65536]` 是本 CryptoWriter 单次 send_data
/// 接收的最大 plaintext. 加密封装单帧开销 = 5B TLS header + 1B inner
/// content type + 16B Poly1305 tag = 22 字节.
///
/// alpha.23 曾用 64KB (65536), **漏算了这 22 字节 × N 帧 overhead**, 满载
/// 时最后一帧塞不进导致 2 次 syscall (外部审计发现). 精确计算 worst case:
///
/// - alpha.23 帧 size 分桶 rng (50%=16384, 35%=8192, 15%=4096)
/// - 65536 plaintext 全 4KB chunk → 16 帧, 16 × 4118 = **65888 bytes**
/// - 65536 plaintext 全 16KB chunk → 4 帧, 4 × 16406 = 65624 bytes
///
/// 68 KB = 69632 覆盖 worst case (65888) 还有 3744 headroom, 未来提高 tcp_relay
/// buf size 也有小 buffer 缓冲.
const WRITER_BUF_CAPACITY: usize = 68 * 1024;

pub const NONCE_SIZE: usize = 12;
pub const TAG_SIZE: usize = 16;
pub const MAX_RECORD_SIZE: usize = 16384;

/// 动态记录分片 (DRS, 参考 Cloudflare nginx / hikyaku):
/// 弱网/高丢包下大 AEAD 记录跨 ~10 个 TCP 段, 丢 1 段即卡死整帧解密;
/// 突发或空闲 >1s 后从单 MSS 附近随机起步 [1200..=1400] (加上 5B 头 + 1B CT + 16B tag ≤ 1422B),
/// 随连续大块写出以随机步长 [1200..=1500] 爬升至满速区 [4096..=MAX_RECORD_SIZE], 兼顾 TTFB、大下载吞吐与无长度尖峰。
const DRS_INIT_MIN: usize = 1200;
const DRS_INIT_MAX: usize = 1400;
const DRS_STEP_MIN: usize = 1200;
const DRS_STEP_MAX: usize = 1500;
const DRS_IDLE_RESET: std::time::Duration = std::time::Duration::from_secs(1);

pub const INNER_TYPE_TARGET_UNREACHABLE: u8 = 0x18;

pub const TARGET_UNREACHABLE_CONNECT_FAILED: u8 = 0x01;
pub const TARGET_UNREACHABLE_EGRESS_BLOCKED: u8 = 0x02;
pub const TARGET_UNREACHABLE_ROUTING_REJECT: u8 = 0x03;
pub const TARGET_UNREACHABLE_UPSTREAM_FAILED: u8 = 0x04;

pub const SESSION_INFO_V2: &[u8] = b"mirage-session-v2";
pub const SESSION_INFO_V2_PFS: &[u8] = b"mirage-session-v2-pfs";

/// 易失性清零: 防编译器把"写零后不再读"当死存储优化掉 (普通 `= 0` 可被 LLVM 合法删除)。
/// `write_volatile` 保证写真实落地; `compiler_fence` 防止把密钥的后续使用重排到清零之后。
/// 零依赖 (不引 zeroize crate), 仅用于密钥材料销毁。
#[inline(never)]
pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid mutable reference to an initialized `u8`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// 对 String 内容做易失性清零 (销毁口令等字符串密钥材料用)。
/// SAFETY: `as_mut_vec` 返回与 String 内容等长的可变切片; 清零不改 len/capacity,
/// NUL 是合法 UTF-8 字节, String 仍有效 (内容已全零, 调用方不得再读取其语义内容)。
pub(crate) fn zeroize_string(s: &mut String) {
    // SAFETY: 见上文文档注释。
    unsafe { zeroize_bytes(s.as_mut_vec()) };
}

/// 生成会话主密钥 (Session Master Key)。
/// v0.15 断代: 废弃旧的 "pyrealiy-session" 协议常量，salt 改为 client_random || server_random (64 字节)，
/// 引入双向新鲜度保证，彻底阻断重放与密钥流复用漏洞。
fn derive_master(password: &str, client_random: &[u8; 32], server_random: &[u8; 32]) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_random);
    salt[32..].copy_from_slice(server_random);
    let hk = Hkdf::<Sha256>::new(Some(&salt), password.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(SESSION_INFO_V2, &mut okm).unwrap();
    okm
}

/// 从 master + 方向 info + cipher 派生 AEAD 密钥。cipher 折进 HKDF info 做**域分隔**:
/// 不同 cipher 得不同 key, 使 re-key 时 (key,algo) 整体变化, nonce 归零安全。
/// ChaCha20 的后缀为空 → info 与旧版一致 → bootstrap 密钥**字节兼容**老协议。
fn expand_key(master: &[u8; 32], info: &[u8], cipher: Cipher) -> LessSafeKey {
    let hk = Hkdf::<Sha256>::from_prk(master).unwrap();
    let mut full_info = Vec::with_capacity(info.len() + 10);
    full_info.extend_from_slice(info);
    full_info.extend_from_slice(cipher.hkdf_suffix());
    let mut okm = [0u8; 32];
    hk.expand(&full_info, &mut okm).unwrap();
    let unbound = UnboundKey::new(cipher.ring_algorithm(), &okm).unwrap();
    zeroize_bytes(&mut okm); // 派生的密钥中间量用完即毁, 清零后再离开作用域。
    LessSafeKey::new(unbound)
}

#[inline]
fn format_nonce(n: u64) -> RingNonce {
    let mut buf = [0u8; NONCE_SIZE];
    buf[4..12].copy_from_slice(&n.to_be_bytes());
    RingNonce::assume_unique_for_key(buf)
}

// ============================================================================
// CryptoWriter (发送端)
// ============================================================================

pub struct CryptoWriter<W: AsyncWrite + Unpin> {
    /// 内嵌 BufWriter(64KB): 多帧写入自动 coalesce 为一次 syscall (方向一 Part 2).
    /// send_data 尾部的 flush() 会主动 drain BufWriter, 契约与 alpha.22 完全
    /// 一致 — 所有 caller (healthcheck / dns / control / handler 等) 无需改.
    writer: BufWriter<W>,
    cipher: LessSafeKey,
    nonce: u64,
    /// 保存 master + cipher_kind 供 re-key (cipher agility) 重派生密钥。
    master: [u8; 32],
    cipher_kind: Cipher,
    /// rekey 已执行 (master 已易失性清零): 二次 rekey 会从全零 master 派生密钥, 必须 fail-closed 拒绝。
    rekeyed: bool,
    /// 加密临时区: [chunk_bytes, content_type=0x17] → seal_in_place 后附 tag
    buffer: Vec<u8>,
    is_initiator: bool,
    rng: fastrand::Rng,
    /// TLS record padding 开关 (从全局 cipher::tls_padding_enabled() 取)。
    padding: bool,
    /// 已发记录数, 用于只整形握手后前 scheme.len() 条 (跨 rekey 不重置, 表流内位置)。
    records_sent: u32,
    /// 本连接生效的填充整形方案 (new() 时从全局快照; config 换方案对新连接生效)。
    scheme: std::sync::Arc<Vec<(usize, usize)>>,
    /// DRS 当前上限: 突发起步于单 MSS 附近, 随连续有效负载爬升至 MAX_RECORD_SIZE, 空闲 >1s 回落。
    drs_limit: usize,
    /// 上次 send_data 时间戳 (tokio::time::Instant 便于 paused-clock 单测验证空闲回落)。
    last_send: Option<tokio::time::Instant>,
}

// 填充整形方案 (paddingScheme, 借鉴 AnyTLS / XTLS Vision): 握手后前 N 条记录的目标 plaintext
// 大小取自对应区间, 把一大条 inner TLS 握手记录切分+填充成一串定长小记录, 抹掉封装 TLS 握手的
// burst 长度序列 (USENIX Sec 2024 Xue et al. 主检测向量)。第 N 条后回落吞吐分桶、不填充。收端恒剥
// 尾零 + 逐记录重组, 故纯发端生效、wire 向后兼容。默认方案见 cipher::DEFAULT_PAD_SCHEME; B' 起可由
// config `tls_padding_scheme` 覆盖 + 热重载 (CryptoWriter::new 快照 cipher::padding_scheme())。

impl<W: AsyncWrite + Unpin> CryptoWriter<W> {
    pub fn new(writer: W, master_key: &[u8; 32], is_initiator: bool) -> Self {
        // bootstrap 恒 ChaCha20 (与老协议字节兼容); 协商成功后由 rekey 切 AES。
        let info: &[u8] = if is_initiator { b"c2s" } else { b"s2c" };
        let cipher = expand_key(master_key, info, Cipher::ChaCha20Poly1305);
        let mut rng = fastrand::Rng::new();
        let drs_limit = rng.usize(DRS_INIT_MIN..=DRS_INIT_MAX);
        Self {
            writer: BufWriter::with_capacity(WRITER_BUF_CAPACITY, writer),
            cipher,
            nonce: 0,
            master: *master_key,
            cipher_kind: Cipher::ChaCha20Poly1305,
            rekeyed: false,
            // 预分配最大容量，杜绝运行时内存分配开销
            buffer: Vec::with_capacity(MAX_RECORD_SIZE + TAG_SIZE),
            is_initiator,
            rng,
            padding: crate::crypto::cipher::tls_padding_enabled(),
            records_sent: 0,
            scheme: crate::crypto::cipher::padding_scheme(),
            drs_limit,
            last_send: None,
        }
    }

    /// 显式设置 padding (运行期协商命中 CAP_TLS_PADDING 后对后续业务帧动态启用, 无需重造
    /// CryptoWriter; 也供测试绕过全局开关)。生产默认由 new() 从全局取。
    pub(crate) fn set_padding(&mut self, on: bool) {
        // 动态启用 padding (off → on): 重置记录计数, 确保后续业务帧完整享受全部
        // scheme 整形槽位 (不被协商前已发的 TIME_SYNC / CAP_REQ / CAP_ACK 记录吃掉前几槽)。
        if on && !self.padding {
            self.records_sent = 0;
        }
        self.padding = on;
    }

    /// 切换 AEAD 算法 (cipher agility 协商后)。重派生该 cipher 的密钥 + **nonce 归零**
    /// (新 (key,algo) 组合, 归零不复用)。只应在协商算法改变时调一次。
    ///
    /// 防呆: 只允许从 bootstrap (ChaCha20) 切到**别的** cipher。rekey 回 ChaCha20 (含同 cipher) 一律拒绝 ——
    /// ChaCha20 的 HKDF 后缀为空, 回切会重新派生出 bootstrap 密钥且 nonce 归零 = (key,nonce) 复用。
    ///
    /// 审计 P2: 返回 `Result`, fail-closed —— 二次调用 (master 已清零) 或非法 cipher 均报错,
    /// 而非静默 no-op; 调用方必须传播错误, 不得带着不同步的密钥继续收发。
    pub fn rekey(&mut self, cipher: Cipher) -> Result<()> {
        // 审计 P2: master 在首次 rekey 后已易失性清零, 二次 rekey 会从全零 master 派生密钥
        // (密钥流损坏), 必须拒绝。
        if self.rekeyed {
            return Err(anyhow!("rekey refused: already rekeyed, master zeroized"));
        }
        if cipher == self.cipher_kind || cipher == Cipher::ChaCha20Poly1305 {
            debug_assert!(false, "rekey refused: identical/bootstrap cipher {:?}", cipher);
            return Err(anyhow!("rekey refused: identical/bootstrap cipher {:?}", cipher));
        }
        let info: &[u8] = if self.is_initiator { b"c2s" } else { b"s2c" };
        self.cipher = expand_key(&self.master, info, cipher);
        self.cipher_kind = cipher;
        self.nonce = 0;
        // 审计 P2: master 重派生后即不再需要, 立即易失性清零, 缩短密钥材料驻留窗口。
        zeroize_bytes(&mut self.master);
        self.rekeyed = true;
        Ok(())
    }

    /// 当前发送 nonce。
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// 当前 cipher (供协商/调试)。
    pub fn cipher(&self) -> Cipher {
        self.cipher_kind
    }

    /// 发送 TLS 1.3 格式的加密数据块
    pub async fn send_data(&mut self, plaintext: &[u8]) -> Result<()> {
        let plaintext_len = plaintext.len();
        if self.is_initiator {
            crate::monitor::add_up(plaintext_len as u64);
        } else {
            crate::monitor::add_down(plaintext_len as u64);
        }

        let now = tokio::time::Instant::now();
        if self
            .last_send
            .is_some_and(|prev| now.saturating_duration_since(prev) > DRS_IDLE_RESET)
        {
            self.drs_limit = self.rng.usize(DRS_INIT_MIN..=DRS_INIT_MAX);
        }

        let mut offset = 0;

        while offset < plaintext.len() {
            let remaining = plaintext.len() - offset;
            self.buffer.clear(); // 复用 Buffer, 零分配

            let scheme_idx = self.records_sent as usize;
            if self.padding && scheme_idx < self.scheme.len() {
                // paddingScheme 整形: 本记录 plaintext (含 content_type + 零填充) 定长 = rng[lo,hi]。
                // 取 target-1 字节数据 (留 1B content_type), 不足则纯零填充补满 → 记录大小恒 = target,
                // 与真实数据量无关, 切断 inner TLS 握手 burst 的长度关联。
                let (lo, hi) = self.scheme[scheme_idx];
                let target = self.rng.usize(lo..=hi);
                let take = target.saturating_sub(1).min(remaining);
                self.buffer.extend_from_slice(&plaintext[offset..offset + take]);
                offset += take;
                self.buffer.push(0x17); // inner content type = application_data
                if self.buffer.len() < target {
                    self.buffer.resize(target, 0); // 零填充补满至 target (收端恒剥尾零)
                }
            } else {
                // 第 N 条之后 (或未开 padding):
                // - 爬升期 (drs_limit < MAX_RECORD_SIZE): 围绕 drs_limit 连续随机采样, 降低弱网丢包
                //   首包队头阻塞 (TTFB); 仅当本帧确实发出较满负载 (≥ drs_limit/2) 时递增上限,
                //   避免小控制帧提前把上限拉满。
                // - 满速期 (drs_limit >= MAX_RECORD_SIZE): [4096, MAX_RECORD_SIZE] 内连续均匀采样,
                //   无长度尖峰且保持满速吞吐。
                let limit = if self.drs_limit < MAX_RECORD_SIZE {
                    let lo = self.drs_limit.saturating_sub(128).max(DRS_INIT_MIN);
                    self.rng.usize(lo..=self.drs_limit)
                } else {
                    self.rng.usize(4096..=MAX_RECORD_SIZE)
                };
                let end = std::cmp::min(offset + limit, plaintext.len());
                let written = end - offset;
                self.buffer.extend_from_slice(&plaintext[offset..end]);
                offset = end;
                self.buffer.push(0x17); // inner content type = application_data
                if self.drs_limit < MAX_RECORD_SIZE && written >= self.drs_limit / 2 {
                    let step = self.rng.usize(DRS_STEP_MIN..=DRS_STEP_MAX);
                    self.drs_limit = self.drs_limit.saturating_add(step).min(MAX_RECORD_SIZE);
                }
            }
            self.records_sent = self.records_sent.saturating_add(1);

            // nonce 用尽即断: (key,nonce) 复用会毁掉 AEAD 安全。2^64 帧物理不可达,
            // 但显式拦住比依赖"到不了"稳妥 (溢出在 debug 会 panic, release 会回绕)。
            if self.nonce == u64::MAX {
                return Err(anyhow!("AEAD nonce exhausted, refusing reuse"));
            }
            let nonce_bytes = format_nonce(self.nonce);
            self.nonce += 1;

            self.cipher
                .seal_in_place_append_tag(nonce_bytes, aead::Aad::empty(), &mut self.buffer)
                .map_err(|e| anyhow!("encryption failed: {:?}", e))?;

            // header + body 分两次写进内嵌 BufWriter —— BufWriter 把两者合进同一内部缓冲,
            // flush 时一次 syscall 送出, wire 字节与旧的"先拼 framed 再单次 write_all"完全一致。
            // 省掉每帧把 sealed body (≤16KB) 拷进 framed 的那次 memcpy (buffer→framed→BufWriter 的双拷贝
            // 减为单拷贝)。不碎片化: coalescing 由 BufWriter 负责, 非靠调用方预拼。
            let bl = (self.buffer.len() as u16).to_be_bytes();
            let header = [0x17, 0x03, 0x03, bl[0], bl[1]];
            self.writer.write_all(&header).await?;
            self.writer.write_all(&self.buffer).await?;
        }
        // 显式 flush 保证数据推向 OS 网络层
        self.writer.flush().await?;
        self.last_send = Some(tokio::time::Instant::now());
        Ok(())
    }

    /// 发送**单条** TLS 1.3 格式记录 `[plaintext][0x17][0x00 * pad_bytes]`: 收端恒剥尾零,
    /// 原样还原 `plaintext`。用于 `proto_ver >= 0x03` 下随机散布控制帧 (如 TIME_SYNC) 密文
    /// 长度, 消灭定长指纹; `plaintext.len() + 1 + pad_bytes` 超 [`MAX_RECORD_SIZE`] 时钳制
    /// `pad_bytes`。与 [`send_data`](Self::send_data) 同走 nonce 守卫 / AEAD 加密 / BufWriter
    /// 写入与 flush / 统计计数 / `last_send` 更新。
    pub(crate) async fn send_data_with_zero_pad(&mut self, plaintext: &[u8], pad_bytes: usize) -> Result<()> {
        let plaintext_len = plaintext.len();
        if self.is_initiator {
            crate::monitor::add_up(plaintext_len as u64);
        } else {
            crate::monitor::add_down(plaintext_len as u64);
        }

        // 钳制填充: 记录体 [plaintext][0x17][pad] 不超 MAX_RECORD_SIZE。
        let pad_bytes = pad_bytes.min(MAX_RECORD_SIZE.saturating_sub(plaintext_len + 1));

        self.buffer.clear(); // 复用 Buffer, 零分配
        self.buffer.extend_from_slice(plaintext);
        self.buffer.push(0x17); // inner content type = application_data
        self.buffer.resize(plaintext_len + 1 + pad_bytes, 0); // 尾零填充 (收端恒剥尾零)

        // nonce 用尽守卫 (与 send_data 一致): (key,nonce) 复用会毁 AEAD 安全。
        if self.nonce == u64::MAX {
            return Err(anyhow!("AEAD nonce exhausted, refusing reuse"));
        }
        let nonce_bytes = format_nonce(self.nonce);
        self.nonce += 1;
        self.records_sent = self.records_sent.saturating_add(1);

        self.cipher
            .seal_in_place_append_tag(nonce_bytes, aead::Aad::empty(), &mut self.buffer)
            .map_err(|e| anyhow!("encryption failed: {:?}", e))?;

        // header + body 分写进 BufWriter (合并同 send_data), 随后 flush。
        let bl = (self.buffer.len() as u16).to_be_bytes();
        let header = [0x17, 0x03, 0x03, bl[0], bl[1]];
        self.writer.write_all(&header).await?;
        self.writer.write_all(&self.buffer).await?;
        self.writer.flush().await?;
        self.last_send = Some(tokio::time::Instant::now());
        Ok(())
    }

    async fn send_control_record(&mut self, body: [u8; 2], inner_type: u8) -> Result<()> {
        self.buffer.clear();
        self.buffer.extend_from_slice(&body);
        self.buffer.push(inner_type);

        // nonce 用尽守卫 (与 send_data 一致): (key,nonce) 复用会毁 AEAD 安全。2^64 帧物理不可达,
        // 仅一致性 —— 关闭帧也不例外。
        if self.nonce == u64::MAX {
            return Err(anyhow!("AEAD nonce exhausted, refusing reuse"));
        }
        let nonce_bytes = format_nonce(self.nonce);
        self.nonce += 1;

        self.cipher
            .seal_in_place_append_tag(nonce_bytes, aead::Aad::empty(), &mut self.buffer)
            .map_err(|e| anyhow!("encryption failed: {:?}", e))?;

        // header + body 分写进 BufWriter (合并同 send_data), 随后 flush (关闭是终态, 立即刷保证对端 EOF)。
        let bl = (self.buffer.len() as u16).to_be_bytes();
        let header = [0x17, 0x03, 0x03, bl[0], bl[1]];
        self.writer.write_all(&header).await?;
        self.writer.write_all(&self.buffer).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// 发送 TLS 1.3 close_notify 警告，优雅关闭连接
    pub async fn send_close_notify(&mut self) -> Result<()> {
        self.send_control_record([0x01, 0x00], 0x15).await
    }

    /// 发送经 AEAD 认证的"目标不可达"记录 (与 close_notify 逐字节同长, 仅密文不同), 告诉客户端
    /// 连接失败源于目标或出站策略, 而非本服务端节点故障。
    pub async fn send_target_unreachable(&mut self, reason: u8) -> Result<()> {
        self.send_control_record([reason, 0x00], INNER_TYPE_TARGET_UNREACHABLE).await
    }

    /// 不发 close_notify, 直接关闭底层传输的写方向 (TCP 为 FIN): 告诉对端"本端异常结束写",
    /// 对端读到裸 EOF 即判截断 (服务端据此对上游 RST, 而非把残缺上行当完整结束)。
    pub async fn shutdown_transport(&mut self) -> Result<()> {
        self.writer.shutdown().await?; // BufWriter::shutdown 先刷残留再关内层
        Ok(())
    }
}

// 注: Drop 只碰 master/buffer (与 W 无关); 约束与结构体声明一致 (E0367 要求不严于结构体)。
impl<W: AsyncWrite + Unpin> Drop for CryptoWriter<W> {
    fn drop(&mut self) {
        // 连接结束销毁密钥材料: master (会话主密钥) + buffer (seal 中间区, 含明文帧与密钥调度残留)。
        zeroize_bytes(&mut self.master);
        zeroize_bytes(&mut self.buffer);
    }
}

// ============================================================================
// CryptoReader (接收端)
// ============================================================================

/// 对端发来经 AEAD 认证的 close_notify (inner type 0x15) —— 唯一能证明"对端是主动、完整地结束写"
/// 的信号。EOF / RST / 解密失败都可能是路径注入的截断, 调用方须用 [`is_close_notify`] 区分。
/// Display 文案沿用旧字符串 (含 "close_notify"), 兼容按文案匹配的旧调用方与日志。
#[derive(Debug)]
pub struct PeerCloseNotify;

impl std::fmt::Display for PeerCloseNotify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("peer sent TLS alert (close_notify)")
    }
}

impl std::error::Error for PeerCloseNotify {}

/// `recv_data*` 的错误是否为认证过的 close_notify (见 [`PeerCloseNotify`])。
pub fn is_close_notify(e: &anyhow::Error) -> bool {
    e.downcast_ref::<PeerCloseNotify>().is_some()
}

/// 对端发来经 AEAD 认证的"目标不可达"记录 (inner type 0x18) —— 服务端连接最终目标失败时的通知。
/// 客户端收到此错误即可区分"目标不可达"与"代理节点不可达", 避免因目标故障而误罚节点。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerTargetUnreachable {
    pub reason: u8,
}

impl std::fmt::Display for PeerTargetUnreachable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "peer reported target unreachable (reason={:#04x})", self.reason)
    }
}

impl std::error::Error for PeerTargetUnreachable {}

/// `recv_data*` 的错误是否为认证过的"目标不可达"通知。若为是，返回 reason 码。
pub fn target_unreachable_reason(e: &anyhow::Error) -> Option<u8> {
    e.downcast_ref::<PeerTargetUnreachable>().map(|u| u.reason)
}

pub struct CryptoReader<R> {
    reader: R,
    cipher: LessSafeKey,
    nonce: u64,
    master: [u8; 32],
    cipher_kind: Cipher,
    /// rekey 已执行 (master 已易失性清零): 二次 rekey 必须 fail-closed 拒绝 (与 CryptoWriter 一致)。
    rekeyed: bool,
    is_initiator: bool,
    /// 解密复用缓冲: 构造时一次性分配到最大记录尺寸, 之后每帧 read+open_in_place 都复用它,
    /// 杜绝 recv 热路径的每帧 alloc + zero-fill (见 recv_data_borrowed)。
    scratch: Vec<u8>,
}

impl<R: AsyncRead + Unpin> CryptoReader<R> {
    pub fn new(reader: R, master_key: &[u8; 32], is_initiator: bool) -> Self {
        let info: &[u8] = if is_initiator { b"s2c" } else { b"c2s" };
        let cipher = expand_key(master_key, info, Cipher::ChaCha20Poly1305);
        Self {
            reader,
            cipher,
            nonce: 0,
            master: *master_key,
            cipher_kind: Cipher::ChaCha20Poly1305,
            rekeyed: false,
            is_initiator,
            // 一次性预分配到最大记录尺寸; 之后每帧解密复用, 热路径零 alloc/zero-fill。
            scratch: vec![0u8; MAX_RECORD_SIZE + 1 + TAG_SIZE],
        }
    }

    pub fn inner(&self) -> &R {
        &self.reader
    }

    /// 切换 AEAD 算法 (cipher agility 协商后, 与对端 writer 的 rekey 同步)。重派生密钥 + nonce 归零。
    /// 防呆同 CryptoWriter::rekey: 拒绝同 cipher 或回切 bootstrap ChaCha20 (会复用 bootstrap 密钥+归零 nonce)。
    /// 审计 P2: 返回 `Result`, fail-closed (二次调用 / 非法 cipher 报错而非静默 no-op)。
    pub fn rekey(&mut self, cipher: Cipher) -> Result<()> {
        if self.rekeyed {
            return Err(anyhow!("rekey refused: already rekeyed, master zeroized"));
        }
        if cipher == self.cipher_kind || cipher == Cipher::ChaCha20Poly1305 {
            debug_assert!(false, "rekey refused: identical/bootstrap cipher {:?}", cipher);
            return Err(anyhow!("rekey refused: identical/bootstrap cipher {:?}", cipher));
        }
        let info: &[u8] = if self.is_initiator { b"s2c" } else { b"c2s" };
        self.cipher = expand_key(&self.master, info, cipher);
        self.cipher_kind = cipher;
        self.nonce = 0;
        // 审计 P2: master 重派生后立即易失性清零 (与 CryptoWriter::rekey 一致)。
        zeroize_bytes(&mut self.master);
        self.rekeyed = true;
        Ok(())
    }

    /// 当前接收 nonce。
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// 当前 cipher (供协商/调试)。
    pub fn cipher(&self) -> Cipher {
        self.cipher_kind
    }

    /// 接收并解密一帧, 返回**借用**内部复用缓冲的明文切片 (零 alloc / 零 zero-fill / 零 copy-out)。
    /// 热路径 (纯"读隧道→写目标"的 relay 循环) 用它: 切片借用到下次 recv 前有效, 期间不碰 reader。
    /// 需 owned 明文 (跨 channel / 需留存) 的调用方用 [`recv_data`] (薄 wrapper, 多一次 to_vec)。
    pub async fn recv_data_borrowed(&mut self) -> Result<&[u8]> {
        let mut header = [0u8; 5];
        self.reader.read_exact(&mut header).await?;

        // 虽然伪装成了 TLS 1.3 Application Data，我们还是简单断言一下
        if header[0] != 0x17 || header[1] != 0x03 || header[2] != 0x03 {
            return Err(anyhow!("invalid TLS header magic bytes"));
        }

        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        if len > MAX_RECORD_SIZE + 1 + TAG_SIZE {
            return Err(anyhow!("TLS record exceeds max size"));
        }

        // 读入复用缓冲的前 len 字节 —— scratch 构造时已按最大尺寸分配, 此处无每帧 alloc/zero-fill。
        self.reader.read_exact(&mut self.scratch[..len]).await?;

        if self.nonce == u64::MAX {
            return Err(anyhow!("AEAD nonce exhausted, refusing reuse"));
        }
        let nonce_bytes = format_nonce(self.nonce);
        self.nonce += 1;

        // In-place 极速解密 (就地在 scratch 上)
        let plaintext_slice = self.cipher
            .open_in_place(nonce_bytes, aead::Aad::empty(), &mut self.scratch[..len])
            .map_err(|e| anyhow!("decryption failed: {:?}", e))?;

        // 剥零 + 取 inner_type + monitor 计数, 返回 content 长度 (切片索引, 不搬字节)。
        let content_len = Self::process_plaintext(self.is_initiator, plaintext_slice)?;
        Ok(&self.scratch[..content_len])
    }

    /// 接收并解密一帧, 返回 owned 明文 (兼容既有调用方; 内部走 [`recv_data_borrowed`] + 一次 to_vec)。
    pub async fn recv_data(&mut self) -> Result<Vec<u8>> {
        Ok(self.recv_data_borrowed().await?.to_vec())
    }

    /// open_in_place 后的明文处理 (剥尾零 + 取 inner_content_type + 流量计数)。
    /// 返回 content 长度 (0x17); 0x15=close_notify / 其它=非法, 均报错。**逐字节等价于旧 recv_data**。
    /// 布局: `[content...][inner_type=0x17][zero padding...]` —— 剥尾零停在 0x17, content 自身尾零在其前不误剥。
    fn process_plaintext(is_initiator: bool, pt: &[u8]) -> Result<usize> {
        if pt.is_empty() {
            return Err(anyhow!("empty plaintext received"));
        }
        // 从尾剥零, end 指向第一个非零字节(inner_type)之后
        let mut end = pt.len();
        while end > 0 && pt[end - 1] == 0 {
            end -= 1;
        }
        // 剥零后若空 = 整帧全零, 畸形。
        if end == 0 {
            return Err(anyhow!("padding-only record (no content type)"));
        }
        let inner_type = pt[end - 1];
        let content_len = end - 1;

        let payload_len = content_len as u64;
        if is_initiator {
            crate::monitor::add_down(payload_len);
        } else {
            crate::monitor::add_up(payload_len);
        }

        if inner_type == 0x17 {
            Ok(content_len)
        } else if inner_type == 0x15 {
            Err(anyhow::Error::new(PeerCloseNotify))
        } else if inner_type == INNER_TYPE_TARGET_UNREACHABLE {
            let reason = if content_len >= 1 {
                pt[0]
            } else {
                TARGET_UNREACHABLE_CONNECT_FAILED
            };
            Err(anyhow::Error::new(PeerTargetUnreachable { reason }))
        } else {
            Err(anyhow!("unknown TLS inner content type {:#x}", inner_type))
        }
    }
}

// 注: 结构体声明无约束, Drop impl 也不能加 (E0367); 只碰 master/scratch, 无需 R 约束。
impl<R> Drop for CryptoReader<R> {
    fn drop(&mut self) {
        // 连接结束销毁密钥材料: master + scratch (open 中间区, 含解密后明文残留)。
        zeroize_bytes(&mut self.master);
        zeroize_bytes(&mut self.scratch);
    }
}

// ============================================================================
// 便捷构造工厂
// ============================================================================

pub fn create_crypto_pair<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    writer: W,
    password: &str,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    is_initiator: bool,
) -> (CryptoReader<R>, CryptoWriter<W>) {
    let mut master = derive_master(password, client_random, server_random);
    let pair = (
        CryptoReader::new(reader, &master, is_initiator),
        CryptoWriter::new(writer, &master, is_initiator),
    );
    // 审计 P2: 栈上 master 仅用于两端派生密钥, 返回前易失性清零, 避免会话主密钥
    // 随栈帧残留到连接结束。
    zeroize_bytes(&mut master);
    pair
}

/// 前向保密 (PFS) master: 在口令派生的基础上**混入临时 X25519 ECDH 共享秘密**。
///
/// - salt 同样为 client_random || server_random (64 字节)。
/// - IKM = password || ecdh —— ecdh 是一次性的, 私钥用完即弃, 故口令泄露也解不了已录流量。
/// - info label 为独立的 "mirage-session-v2-pfs", 与非 PFS 严格域分隔。
fn derive_master_pfs(
    password: &str,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    ecdh: &[u8; 32],
) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_random);
    salt[32..].copy_from_slice(server_random);
    let mut ikm = Vec::with_capacity(password.len() + 32);
    ikm.extend_from_slice(password.as_bytes());
    ikm.extend_from_slice(ecdh);
    let hk = Hkdf::<Sha256>::new(Some(&salt), &ikm);
    let mut okm = [0u8; 32];
    hk.expand(SESSION_INFO_V2_PFS, &mut okm).unwrap();
    zeroize_bytes(&mut ikm); // ikm 含 password || ecdh 共享秘密, 返回前清零。
    okm
}

/// 同 `create_crypto_pair`, 但走 PFS master 派生 (混入 ecdh 共享秘密)。仅 pfs 两端调用。
pub fn create_crypto_pair_pfs<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    reader: R,
    writer: W,
    password: &str,
    client_random: &[u8; 32],
    server_random: &[u8; 32],
    ecdh: &[u8; 32],
    is_initiator: bool,
) -> (CryptoReader<R>, CryptoWriter<W>) {
    let mut master = derive_master_pfs(password, client_random, server_random, ecdh);
    let pair = (
        CryptoReader::new(reader, &master, is_initiator),
        CryptoWriter::new(writer, &master, is_initiator),
    );
    // 审计 P2: 栈上 master 仅用于两端派生密钥, 返回前易失性清零 (同 create_crypto_pair)。
    zeroize_bytes(&mut master);
    pair
}

#[cfg(test)]
mod zeroize_tests {
    use super::*;

    #[test]
    fn zeroize_bytes_clears_nonzero_buffer() {
        let mut buf = [0xA5u8; 96];
        buf[0] = 0x7f; // 混合非零字节
        zeroize_bytes(&mut buf);
        assert!(buf.iter().all(|&b| b == 0), "zeroize_bytes 应把整个缓冲清零");
    }

    #[test]
    fn zeroize_bytes_empty_buffer_ok() {
        let mut buf: Vec<u8> = Vec::new();
        zeroize_bytes(&mut buf); // 空缓冲不 panic
    }
}

#[cfg(test)]
mod rekey_tests {
    use super::*;
    use tokio::io::duplex;

    /// writer(c2s, initiator) ↔ reader(c2s, 非 initiator) 一对; 可选先 rekey 到某 cipher。
    async fn roundtrip(rekey_to: Option<Cipher>) {
        let (a, b) = duplex(64 * 1024);
        let master = [7u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        let mut r = CryptoReader::new(b, &master, false);
        if let Some(c) = rekey_to {
            w.rekey(c).unwrap();
            r.rekey(c).unwrap();
        }
        let msg = b"hello cipher agility 1234567890 payload";
        w.send_data(msg).await.unwrap();
        assert_eq!(&r.recv_data().await.unwrap(), msg);
    }

    #[tokio::test]
    async fn roundtrip_default_chacha() {
        roundtrip(None).await;
    }
    #[tokio::test]
    async fn roundtrip_rekey_aes() {
        roundtrip(Some(Cipher::Aes256Gcm)).await;
    }
    /// 回切 bootstrap ChaCha20 必须被拒 (否则重新派生出 bootstrap 密钥 + nonce 归零 = 复用)。
    /// 只在 release (无 debug_assert) 下验"拒绝后 cipher/nonce 不变"; debug 下由下方 should_panic 覆盖。
    #[cfg(not(debug_assertions))]
    #[test]
    fn rekey_back_to_bootstrap_chacha_refused() {
        let (a, _b) = duplex(1024);
        let mut w = CryptoWriter::new(a, &[7u8; 32], true);
        w.rekey(Cipher::Aes256Gcm).unwrap();
        w.nonce = 5;
        assert!(w.rekey(Cipher::ChaCha20Poly1305).is_err(), "回切 ChaCha 必须被拒");
        assert_eq!(w.cipher(), Cipher::Aes256Gcm, "回切 ChaCha 必须被拒");
        assert_eq!(w.nonce(), 5, "被拒的 rekey 不得动 nonce");
    }

    #[tokio::test]
    async fn mismatched_cipher_fails_closed() {
        // writer 切 AES, reader 留 ChaCha20 → 解密必失败 (fail-closed, 不静默出乱数据)。
        let (a, b) = duplex(64 * 1024);
        let master = [9u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        let mut r = CryptoReader::new(b, &master, false);
        w.rekey(Cipher::Aes256Gcm).unwrap();
        w.send_data(b"boom").await.unwrap();
        assert!(r.recv_data().await.is_err(), "cipher 不同步必须解密失败");
    }

    #[tokio::test]
    async fn rekey_resets_nonce_and_keeps_stream() {
        // 发 5 帧推进 nonce → rekey → nonce 归零 + 新 cipher 端到端仍通。
        let (a, b) = duplex(64 * 1024);
        let master = [3u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        let mut r = CryptoReader::new(b, &master, false);
        for _ in 0..5 {
            w.send_data(b"x").await.unwrap();
            r.recv_data().await.unwrap();
        }
        assert_eq!(w.nonce, 5);
        assert_eq!(r.nonce, 5);
        w.rekey(Cipher::Aes256Gcm).unwrap();
        r.rekey(Cipher::Aes256Gcm).unwrap();
        assert_eq!(w.nonce, 0, "rekey 后 writer nonce 归零");
        assert_eq!(r.nonce, 0, "rekey 后 reader nonce 归零");
        w.send_data(b"post-rekey-payload").await.unwrap();
        assert_eq!(&r.recv_data().await.unwrap(), b"post-rekey-payload");
    }

    #[test]
    fn chacha_key_bytes_match_legacy() {
        // 向后兼容硬约束: ChaCha20 (后缀空) 派生的密钥必须与"折 cipher 前"完全一致。
        let master = [42u8; 32];
        let k_new = expand_key(&master, b"c2s", Cipher::ChaCha20Poly1305);
        let hk = Hkdf::<Sha256>::from_prk(&master).unwrap();
        let mut okm = [0u8; 32];
        hk.expand(b"c2s", &mut okm).unwrap();
        let k_old = LessSafeKey::new(UnboundKey::new(&aead::CHACHA20_POLY1305, &okm).unwrap());
        let mut b1 = b"legacy-compat".to_vec();
        let mut b2 = b1.clone();
        k_new.seal_in_place_append_tag(format_nonce(0), aead::Aad::empty(), &mut b1).unwrap();
        k_old.seal_in_place_append_tag(format_nonce(0), aead::Aad::empty(), &mut b2).unwrap();
        assert_eq!(b1, b2, "ChaCha20 密钥必须与旧版字节一致 (向后兼容)");
    }

    #[test]
    fn master_deterministic_and_depends_on_both_randoms() {
        let c_rand = [1u8; 32];
        let s_rand1 = [2u8; 32];
        let s_rand2 = [3u8; 32];
        // 确定性: 同输入同密钥
        assert_eq!(
            derive_master("pw", &c_rand, &s_rand1),
            derive_master("pw", &c_rand, &s_rand1),
        );
        // 不同 server_random 必须派生不同 master (新鲜度注入)
        assert_ne!(
            derive_master("pw", &c_rand, &s_rand1),
            derive_master("pw", &c_rand, &s_rand2),
            "同 client_random 不同 server_random 必须派生不同 master"
        );
        // 域分隔: PFS master 必须 != 非 PFS master
        let ecdh = [4u8; 32];
        assert_ne!(
            derive_master_pfs("pw", &c_rand, &s_rand1, &ecdh),
            derive_master("pw", &c_rand, &s_rand1),
            "PFS master 必须与非 PFS 域分隔",
        );
        // ecdh 变 → master 变
        assert_ne!(
            derive_master_pfs("pw", &c_rand, &s_rand1, &ecdh),
            derive_master_pfs("pw", &c_rand, &s_rand1, &[9u8; 32]),
            "不同 ecdh 必须派生不同 master",
        );
    }

    #[tokio::test]
    async fn non_pfs_pair_roundtrips() {
        let (a, b) = duplex(64 * 1024);
        let c_rand = [7u8; 32];
        let s_rand = [8u8; 32];
        let (_ra, mut wa) = create_crypto_pair(tokio::io::empty(), a, "pw", &c_rand, &s_rand, true);
        let (mut rb, _wb) = create_crypto_pair(b, tokio::io::sink(), "pw", &c_rand, &s_rand, false);
        let msg = b"non-pfs v2 payload 0123456789";
        wa.send_data(msg).await.unwrap();
        assert_eq!(&rb.recv_data().await.unwrap(), msg);
    }

    #[tokio::test]
    async fn pfs_pair_roundtrips() {
        // 两端同 (password, c_rand, s_rand, ecdh) → create_crypto_pair_pfs 端到端解密通。
        let (a, b) = duplex(64 * 1024);
        let c_rand = [7u8; 32];
        let s_rand = [8u8; 32];
        let ecdh = [9u8; 32];
        let (_ra, mut wa) = create_crypto_pair_pfs(tokio::io::empty(), a, "pw", &c_rand, &s_rand, &ecdh, true);
        let (mut rb, _wb) = create_crypto_pair_pfs(b, tokio::io::sink(), "pw", &c_rand, &s_rand, &ecdh, false);
        let msg = b"pfs payload 0123456789";
        wa.send_data(msg).await.unwrap();
        assert_eq!(&rb.recv_data().await.unwrap(), msg);
    }

    #[tokio::test]
    async fn pfs_mismatched_ecdh_fails_closed() {
        // 一端 ecdh 不同 (模拟 pfs 失配) → master 不同 → 解密必失败, 不静默出乱数据。
        let (a, b) = duplex(64 * 1024);
        let c_rand = [7u8; 32];
        let s_rand = [8u8; 32];
        let (_ra, mut wa) = create_crypto_pair_pfs(tokio::io::empty(), a, "pw", &c_rand, &s_rand, &[8u8; 32], true);
        let (mut rb, _wb) = create_crypto_pair_pfs(b, tokio::io::sink(), "pw", &c_rand, &s_rand, &[9u8; 32], false);
        wa.send_data(b"boom").await.unwrap();
        assert!(rb.recv_data().await.is_err(), "ecdh 不一致必须解密失败 (fail-closed)");
    }

    #[cfg(debug_assertions)] // 依赖 debug_assert!, release 测试下不触发
    #[test]
    #[should_panic(expected = "rekey refused")]
    fn writer_rekey_identical_cipher_debug_assert() {
        let (a, _b) = duplex(1024);
        let master = [7u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        // 初始为 ChaCha20Poly1305, 传入相同 cipher 触发防呆 debug_assert!
        let _ = w.rekey(Cipher::ChaCha20Poly1305);
    }

    /// 审计 P2: rekey 二次调用必须 fail-closed —— 报错且不触碰 cipher/nonce
    /// (master 已易失性清零, 再派生会毁密钥流), 被拒后流仍可用。
    #[tokio::test]
    async fn rekey_second_call_fails_closed() {
        let (a, b) = duplex(64 * 1024);
        let master = [7u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        let mut r = CryptoReader::new(b, &master, false);
        w.rekey(Cipher::Aes256Gcm).unwrap();
        r.rekey(Cipher::Aes256Gcm).unwrap();
        assert!(
            w.rekey(Cipher::Aes256Gcm).is_err(),
            "writer 二次 rekey 必须 fail-closed (master 已清零)"
        );
        assert!(
            r.rekey(Cipher::Aes256Gcm).is_err(),
            "reader 二次 rekey 必须 fail-closed (master 已清零)"
        );
        assert_eq!(w.cipher(), Cipher::Aes256Gcm, "被拒的 rekey 不得改 cipher");
        assert_eq!(r.cipher(), Cipher::Aes256Gcm);
        assert_eq!(w.nonce(), 0, "被拒的 rekey 不得动 nonce");
        // 被拒后密钥流仍正常 (master 清零未影响已派生 cipher)。
        w.send_data(b"still-alive").await.unwrap();
        assert_eq!(&r.recv_data().await.unwrap(), b"still-alive");
    }
}

#[cfg(test)]
mod cipher_bench {
    use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
    use std::time::Instant;

    fn bench(alg: &'static aead::Algorithm, name: &str) -> f64 {
        let key = LessSafeKey::new(UnboundKey::new(alg, &[0x42u8; 32]).unwrap());
        let mut buf = vec![0u8; 16384 + 16]; // 16KB record + tag 空间
        let iters = 200_000u64; // 200k × 16KB ≈ 3.1 GB
        let t = Instant::now();
        for i in 0..iters {
            let mut nb = [0u8; 12];
            nb[4..12].copy_from_slice(&i.to_be_bytes());
            buf.truncate(16384);
            key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nb), Aad::empty(), &mut buf).unwrap();
        }
        let secs = t.elapsed().as_secs_f64();
        let gb = (iters * 16384) as f64 / 1e9;
        let gbps = gb / secs;
        println!("  {name:22} {gbps:6.2} GB/s  ({gb:.1} GB in {secs:.2}s)");
        gbps
    }

    /// crypto **相对吞吐哨兵** (`#[ignore]`, 仅 CI 显式跑: `cargo test --release -- --ignored`)。
    ///
    /// 用**比值** (非绝对 GB/s) 当门 —— 两个 cipher 同机同条件跑, 比值抵消大部分绝对计时噪声。
    /// AES-NI 机器上 AES-256-GCM 实测 ~2× ChaCha20 (cipher agility 选 AES 的前提)。设宽松下限
    /// 1.3× 抗噪, 但 AES 回归到 ChaCha 水平 (没走 AES-NI / ring 算法配错 / 硬件加速丢失) 会跌破。
    /// 仅在检测到 AES-NI 时断言 (无 AES-NI 的 arm 等平台只打印不断言, ChaCha 本就更快)。
    #[test]
    #[ignore]
    fn aes_chacha_throughput_ratio_sentinel() {
        println!("\n== AEAD seal 吞吐 (16KB record, 本 CPU) ==");
        let cc = bench(&aead::CHACHA20_POLY1305, "ChaCha20-Poly1305");
        let aes = bench(&aead::AES_256_GCM, "AES-256-GCM");
        let ratio = aes / cc;
        println!("  → AES-256-GCM / ChaCha20 = {ratio:.2}x");
        #[cfg(target_arch = "x86_64")]
        if std::is_x86_feature_detected!("aes") && std::is_x86_feature_detected!("pclmulqdq") {
            assert!(
                ratio >= 1.3,
                "AES/ChaCha 吞吐比 {ratio:.2}x < 1.3 哨兵下限 —— AES-NI 机器上 AES 该显著更快; \
                 cipher agility 选 AES 的前提崩了 (没走 AES-NI / ring 算法配错)?"
            );
        }
    }
}

#[cfg(test)]
mod padding_tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt};

    async fn roundtrip_with_padding(payloads: &[&[u8]]) {
        let (a, b) = duplex(256 * 1024);
        let master = [9u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        let mut r = CryptoReader::new(b, &master, false);
        w.set_padding(true);
        for p in payloads {
            w.send_data(p).await.unwrap();
            assert_eq!(
                &r.recv_data().await.unwrap(),
                p,
                "开 padding 的往返必须精确还原原文"
            );
        }
    }

    /// 前 4 条被填充、之后不填, 全部必须精确还原。
    #[tokio::test]
    async fn padding_roundtrip_exact() {
        roundtrip_with_padding(&[b"first", b"second", b"third", b"fourth", b"fifth-nopad", b"sixth"]).await;
    }

    /// 关键安全性: content **自身尾部的零字节**不得被剥零逻辑误删 (它们在 content_type 之前)。
    #[tokio::test]
    async fn padding_preserves_content_trailing_zeros() {
        roundtrip_with_padding(&[b"data\x00\x00\x00", b"\x00", b"x\x00y\x00\x00"]).await;
    }

    /// 收端恒剥零, 但发端不填时无零可剥, 尾零内容照样原样还原 (向后兼容基座)。
    #[tokio::test]
    async fn recv_strip_is_noop_when_sender_unpadded() {
        let (a, b) = duplex(64 * 1024);
        let master = [3u8; 32];
        let mut w = CryptoWriter::new(a, &master, true); // padding 默认 off
        let mut r = CryptoReader::new(b, &master, false);
        let msg = b"no padding here\x00";
        w.send_data(msg).await.unwrap();
        assert_eq!(&r.recv_data().await.unwrap(), msg);
    }

    /// 大 payload (跨 paddingScheme 整形段 + 之后吞吐分桶) 必须逐记录重组后精确还原。
    #[tokio::test]
    async fn padding_large_payload_reassembles_exact() {
        let (a, b) = duplex(512 * 1024);
        let master = [11u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        let mut r = CryptoReader::new(b, &master, false);
        w.set_padding(true);
        let big: Vec<u8> = (0..40_000u32).map(|i| (i * 7 + 3) as u8).collect();
        w.send_data(&big).await.unwrap();
        let mut got = Vec::new();
        while got.len() < big.len() {
            got.extend_from_slice(&r.recv_data().await.unwrap());
        }
        assert_eq!(got, big, "大 payload 逐记录重组必须精确还原");
    }

    /// paddingScheme: 前 N 条记录被**定长整形** (body ∈ 区间+tag) 且大 payload 被**切分**
    /// 成小记录 (远小于原始 40KB), 抹掉 inner TLS 握手 burst 长度序列。
    #[tokio::test]
    async fn scheme_shapes_first_records_and_splits() {
        let (a, mut b) = duplex(512 * 1024);
        let master = [12u8; 32];
        // 锁只护 "设默认 + new() 快照" (不跨 await); writer 快照后与全局解耦, 故读取阶段可释锁。
        let mut w = {
            let _g = crate::crypto::cipher::PAD_TEST_LOCK.lock().unwrap();
            crate::crypto::cipher::set_padding_scheme(crate::crypto::cipher::DEFAULT_PAD_SCHEME.to_vec());
            CryptoWriter::new(a, &master, true)
        };
        w.set_padding(true);
        let big = vec![0xABu8; 40_000];
        w.send_data(&big).await.unwrap();
        // 原始读前 3 条记录头, 断言定长整形 + 切分 (每条 ≤ 区间上限+tag, 远小于 40000)。
        for (i, &(lo, hi)) in crate::crypto::cipher::DEFAULT_PAD_SCHEME.iter().take(3).enumerate() {
            let mut h = [0u8; 5];
            b.read_exact(&mut h).await.unwrap();
            assert_eq!([h[0], h[1], h[2]], [0x17, 0x03, 0x03]);
            let body = u16::from_be_bytes([h[3], h[4]]) as usize;
            assert!(
                body >= lo + TAG_SIZE && body <= hi + TAG_SIZE,
                "记录 {i} body {body} 不在方案 [{lo},{hi}]+tag 内"
            );
            let mut skip = vec![0u8; body];
            b.read_exact(&mut skip).await.unwrap(); // 跳到下一条头
        }
    }

    /// `send_data_with_zero_pad` 线长度 = 5 (记录头) + plaintext.len() + 1 (0x17) + pad + 16 (tag),
    /// 且收端恒剥尾零精确还原原 plaintext (含 content 自身尾零字节不误剥)。
    #[tokio::test]
    async fn zero_pad_wire_length_and_roundtrip() {
        // 10B TIME_SYNC 形态帧, content 自身以 0x00 结尾 (剥零逻辑不得误删)。
        let plain: &[u8] = b"\x01\x03\x00\x00\x00\x00\x12\x34\x56\x00";
        let pad = 37usize;

        // 1. 原始线长度 (直接读记录头, 不经 CryptoReader)。
        let (a, mut b) = duplex(64 * 1024);
        let master = [21u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        w.send_data_with_zero_pad(plain, pad).await.unwrap();
        let mut h = [0u8; 5];
        b.read_exact(&mut h).await.unwrap();
        assert_eq!(h[..3], [0x17, 0x03, 0x03]);
        let body_len = u16::from_be_bytes([h[3], h[4]]) as usize;
        assert_eq!(body_len, plain.len() + 1 + pad + TAG_SIZE);

        // 2. 往返: 收端精确还原原 plaintext; 同连接后续普通帧继续正常 (nonce / 流连续)。
        let (a, b) = duplex(64 * 1024);
        let master = [22u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        let mut r = CryptoReader::new(b, &master, false);
        w.send_data_with_zero_pad(plain, pad).await.unwrap();
        assert_eq!(r.recv_data().await.unwrap(), plain);
        w.send_data(b"after-zero-pad").await.unwrap();
        assert_eq!(r.recv_data().await.unwrap(), b"after-zero-pad");
    }

    /// pad_bytes 超限 → 钳制到记录体恰 `MAX_RECORD_SIZE` (不超收端上限), 往返仍精确。
    #[tokio::test]
    async fn zero_pad_clamps_oversized_pad() {
        let plain = b"clamped";
        // 1. 原始线长度: 钳制后 body = MAX_RECORD_SIZE + tag。
        let (a, mut b) = duplex(MAX_RECORD_SIZE + 4096);
        let master = [23u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        w.send_data_with_zero_pad(plain, MAX_RECORD_SIZE).await.unwrap();
        let mut h = [0u8; 5];
        b.read_exact(&mut h).await.unwrap();
        let body_len = u16::from_be_bytes([h[3], h[4]]) as usize;
        assert_eq!(body_len, MAX_RECORD_SIZE + TAG_SIZE);
        // 2. 极端 pad (usize::MAX, 经 saturating 钳制) 往返仍精确。
        let (a, b) = duplex(MAX_RECORD_SIZE + 4096);
        let mut w = CryptoWriter::new(a, &master, true);
        let mut r = CryptoReader::new(b, &master, false);
        w.send_data_with_zero_pad(plain, usize::MAX).await.unwrap();
        assert_eq!(r.recv_data().await.unwrap(), plain);
    }

    /// `set_padding(true)` (off → on): 重置 `records_sent`, 后续业务帧完整享受全部 scheme
    /// 整形槽位 (不被协商前记录吃掉前几槽); 重复 on 不重置, off → on 再次重置。
    #[tokio::test]
    async fn set_padding_on_from_off_resets_records_sent() {
        let (a, b) = duplex(64 * 1024);
        let master = [24u8; 32];
        // 锁全局方案 + 快照 writer (同 scheme_shapes_first_records_and_splits), 避免 racy 全局。
        let mut w = {
            let _g = crate::crypto::cipher::PAD_TEST_LOCK.lock().unwrap();
            crate::crypto::cipher::set_padding_scheme(crate::crypto::cipher::DEFAULT_PAD_SCHEME.to_vec());
            CryptoWriter::new(a, &master, true)
        };
        let mut r = CryptoReader::new(b, &master, false);
        w.set_padding(false); // 显式关, 不读 racy 全局
        w.send_data(b"pre-negotiation").await.unwrap();
        assert_eq!(w.records_sent, 1);
        assert_eq!(r.recv_data().await.unwrap(), b"pre-negotiation");
        w.set_padding(true); // off → on: 重置, 后续业务帧完整享受全部整形槽位
        assert_eq!(w.records_sent, 0);
        // 动态启用后首条记录走 scheme 槽位 0 (target ∈ [64,256], 14B 明文不拆条)。
        w.send_data(b"post-negotiation").await.unwrap();
        assert_eq!(w.records_sent, 1);
        assert_eq!(r.recv_data().await.unwrap(), b"post-negotiation");
        // 重复 set_padding(true) (已 on) 不重置。
        w.set_padding(true);
        assert_eq!(w.records_sent, 1);
        // off → on 再次重置。
        w.set_padding(false);
        w.set_padding(true);
        assert_eq!(w.records_sent, 0);
    }
}

#[cfg(test)]
mod recv_borrow_tests {
    use super::*;
    use tokio::io::duplex;

    // Mirage 是字节流: writer 按分桶/padding 自由切记录 (一次 send_data 可能出多条记录),
    // 故正确性断言 = **拼接所有 recv 帧 == 拼接所有发送明文**, 而非逐帧 1:1。

    fn concat(msgs: &[&[u8]]) -> Vec<u8> {
        let mut v = Vec::new();
        for m in msgs { v.extend_from_slice(m); }
        v
    }

    // 借用式读满 total 字节 (每帧复制进 acc 后才 recv 下一帧, 借用不跨调用)。
    async fn read_borrowed<R: AsyncRead + Unpin>(r: &mut CryptoReader<R>, total: usize) -> Vec<u8> {
        let mut acc = Vec::new();
        while acc.len() < total {
            let f = r.recv_data_borrowed().await.unwrap();
            acc.extend_from_slice(f);
        }
        acc
    }

    async fn owned_stream<R: AsyncRead + Unpin>(r: &mut CryptoReader<R>, total: usize) -> Vec<u8> {
        let mut acc = Vec::new();
        while acc.len() < total {
            acc.extend_from_slice(&r.recv_data().await.unwrap());
        }
        acc
    }

    async fn borrowed_stream_eq(msgs: &[&[u8]], padding: bool) {
        let (a, b) = duplex(256 * 1024);
        let master = [5u8; 32];
        let mut w = CryptoWriter::new(a, &master, true);
        w.set_padding(padding); // per-writer 开关, 不碰全局 (避免与并行测试撞全局 padding flag)
        let mut r = CryptoReader::new(b, &master, false);
        let want = concat(msgs);
        for m in msgs { w.send_data(m).await.unwrap(); }
        let got = read_borrowed(&mut r, want.len()).await;
        assert_eq!(got, want, "borrowed 流内容不符 (padding={padding})");
    }

    #[tokio::test]
    async fn borrowed_various_sizes_no_pad() {
        let big = vec![0xABu8; MAX_RECORD_SIZE + 5000]; // 跨记录 (>16KB, 必拆多条)
        let msgs: Vec<&[u8]> = vec![b"a", b"hello world", &big, b"x", b"trailing-zero\x00\x00".as_slice()];
        borrowed_stream_eq(&msgs, false).await;
    }

    #[tokio::test]
    async fn borrowed_various_sizes_padded() {
        // padding on → 剥零路径; content 自身尾零不得误剥。
        let big = vec![0xCDu8; 9000];
        let msgs: Vec<&[u8]> = vec![b"a", b"payload-1234567890", &big, b"end-with-zero\x00".as_slice(), b"z"];
        borrowed_stream_eq(&msgs, true).await;
    }

    // INV5: 同一 msg 集, owned 流与 borrowed 流逐字节相等 (且都 == 原文拼接)。
    #[tokio::test]
    async fn owned_and_borrowed_byte_equal() {
        let big = vec![0x5Au8; 40000];
        let msgs: Vec<&[u8]> = vec![b"one", &big, b"three", b"f\x00\x00".as_slice()];
        let want = concat(&msgs);
        let m = [8u8; 32];

        let (a1, b1) = duplex(256 * 1024);
        let mut w1 = CryptoWriter::new(a1, &m, true);
        w1.set_padding(false); // 显式关 padding, 不读racy全局
        let mut r1 = CryptoReader::new(b1, &m, false);
        for x in &msgs { w1.send_data(x).await.unwrap(); }
        let owned = owned_stream(&mut r1, want.len()).await;

        let (a2, b2) = duplex(256 * 1024);
        let mut w2 = CryptoWriter::new(a2, &m, true);
        w2.set_padding(false);
        let mut r2 = CryptoReader::new(b2, &m, false);
        for x in &msgs { w2.send_data(x).await.unwrap(); }
        let borrowed = read_borrowed(&mut r2, want.len()).await;

        assert_eq!(owned, want, "owned 流 ≠ 原文");
        assert_eq!(borrowed, owned, "borrowed 流 ≠ owned 流");
    }

    // 错误行为不变: bad magic 直接测 borrowed。
    #[tokio::test]
    async fn borrowed_bad_magic_errors() {
        let (mut a, b) = duplex(1024);
        let m = [1u8; 32];
        let mut r = CryptoReader::new(b, &m, false);
        a.write_all(&[0x16, 0x03, 0x03, 0x00, 0x05]).await.unwrap(); // 0x16 非 0x17
        a.write_all(&[0u8; 5]).await.unwrap();
        assert!(r.recv_data_borrowed().await.is_err(), "bad magic 必报错");
    }

    // P1 wire 契约: header/body 分写 BufWriter 后, 出线字节必须是 [0x17,0x03,0x03, len_be(2), body...]。
    // 锁死组帧格式 (防 header 顺序/字节被误改, 独立于收端)。
    #[tokio::test]
    async fn frame_wire_contract() {
        let mut sink: Vec<u8> = Vec::new();
        let m = [7u8; 32];
        {
            let mut w = CryptoWriter::new(&mut sink, &m, true);
            w.set_padding(false);
            w.send_data(b"hello").await.unwrap();
        }
        assert_eq!(&sink[0..3], &[0x17, 0x03, 0x03], "TLS record header magic");
        let body_len = u16::from_be_bytes([sink[3], sink[4]]) as usize;
        assert_eq!(sink.len(), 5 + body_len, "总长 = 5B header + body_len");
        // 未 padding: body = plaintext(5) + inner_type(1) + tag(16) = 22
        assert_eq!(body_len, 5 + 1 + TAG_SIZE, "无 padding body 长度");
    }

    // 线上格式硬约束: target_unreachable 记录长度必须与 close_notify 逐字节同长, 外层 5 字节头完全一致。
    #[tokio::test]
    async fn target_unreachable_record_wire_length_and_header_match_close_notify() {
        let m = [0x55u8; 32];

        let mut sink_close = Vec::new();
        {
            let mut w = CryptoWriter::new(&mut sink_close, &m, true);
            w.send_close_notify().await.unwrap();
        }

        for reason in [
            TARGET_UNREACHABLE_CONNECT_FAILED,
            TARGET_UNREACHABLE_EGRESS_BLOCKED,
            TARGET_UNREACHABLE_ROUTING_REJECT,
            TARGET_UNREACHABLE_UPSTREAM_FAILED,
            0x99, // 未知 reason
        ] {
            let mut sink_unreach = Vec::new();
            {
                let mut w = CryptoWriter::new(&mut sink_unreach, &m, true);
                w.send_target_unreachable(reason).await.unwrap();
            }

            assert_eq!(
                sink_unreach.len(),
                sink_close.len(),
                "target_unreachable (reason={:#x}) 记录长度必须与 close_notify 记录完全相同",
                reason
            );
            // 5 字节外层头: 0x17 0x03 0x03 0x00 0x13 (19 bytes body: 2B body + 1B inner_type + 16B tag)
            assert_eq!(
                &sink_unreach[0..5],
                &sink_close[0..5],
                "外层 5 字节头必须逐字节相同"
            );
            assert_eq!(&sink_unreach[0..5], &[0x17, 0x03, 0x03, 0x00, 0x13]);
            assert_eq!(sink_unreach.len(), 24, "整条记录总长必须为 24 字节");
            // 密文内容不同
            assert_ne!(sink_unreach[5..], sink_close[5..]);
        }
    }

    #[tokio::test]
    async fn target_unreachable_duplex_roundtrip() {
        let m = [0x77u8; 32];
        for reason in [
            TARGET_UNREACHABLE_CONNECT_FAILED,
            TARGET_UNREACHABLE_EGRESS_BLOCKED,
            TARGET_UNREACHABLE_ROUTING_REJECT,
            TARGET_UNREACHABLE_UPSTREAM_FAILED,
            0x99, // 未知 reason
        ] {
            let (a, b) = duplex(1024);
            let mut w = CryptoWriter::new(a, &m, true);
            let mut r = CryptoReader::new(b, &m, false);

            w.send_target_unreachable(reason).await.unwrap();
            let err = r.recv_data().await.unwrap_err();

            assert_eq!(
                target_unreachable_reason(&err),
                Some(reason),
                "必须正确还原 target_unreachable reason"
            );
            assert!(
                !is_close_notify(&err),
                "target_unreachable 绝不能被误判为 close_notify"
            );
        }
    }

    #[tokio::test]
    async fn close_notify_is_not_target_unreachable() {
        let m = [0x88u8; 32];
        let (a, b) = duplex(1024);
        let mut w = CryptoWriter::new(a, &m, true);
        let mut r = CryptoReader::new(b, &m, false);

        w.send_close_notify().await.unwrap();
        let err = r.recv_data().await.unwrap_err();

        assert!(is_close_notify(&err));
        assert_eq!(target_unreachable_reason(&err), None);
    }
}

#[cfg(test)]
mod drs_tests {
    use super::*;
    use tokio::io::{duplex, AsyncReadExt};

    async fn read_raw_record_body_lens(buf: &[u8]) -> Vec<usize> {
        let mut lens = Vec::new();
        let mut pos = 0;
        while pos + 5 <= buf.len() {
            assert_eq!(&buf[pos..pos + 3], &[0x17, 0x03, 0x03]);
            let body_len = u16::from_be_bytes([buf[pos + 3], buf[pos + 4]]) as usize;
            pos += 5 + body_len;
            lens.push(body_len);
        }
        assert_eq!(pos, buf.len());
        lens
    }

    #[tokio::test]
    async fn drs_starts_small_ramps_up_and_roundtrips_exact() {
        let m = [0x33u8; 32];
        let mut wire = Vec::new();
        let payload: Vec<u8> = (0..128 * 1024u32).map(|i| (i * 13 + 5) as u8).collect();
        {
            let mut w = CryptoWriter::new(&mut wire, &m, true);
            w.set_padding(false);
            w.send_data(&payload).await.unwrap();
        }
        let body_lens = read_raw_record_body_lens(&wire).await;
        assert!(body_lens.len() >= 10, "128KB 应切出多条爬升与满速记录");
        // 首帧必须在单 MSS 附近: plaintext ∈ [1200..=1400], 加上 1B inner CT + 16B tag
        assert!(
            body_lens[0] >= DRS_INIT_MIN + 1 + TAG_SIZE
                && body_lens[0] <= DRS_INIT_MAX + 1 + TAG_SIZE,
            "首帧大小 {} 超出 DRS 初始区间",
            body_lens[0]
        );
        // 后续必爬升进入大帧区 (>4096)
        assert!(
            body_lens.iter().any(|&l| l > 4096 + 1 + TAG_SIZE),
            "大下载应爬升至大帧满速区: {body_lens:?}"
        );

        // 收端完整还原
        let mut r = CryptoReader::new(std::io::Cursor::new(wire), &m, false);
        let mut got = Vec::new();
        while got.len() < payload.len() {
            got.extend_from_slice(&r.recv_data().await.unwrap());
        }
        assert_eq!(got, payload);
    }

    #[tokio::test(start_paused = true)]
    async fn drs_resets_to_small_record_after_idle() {
        let m = [0x44u8; 32];
        let (a, mut b) = duplex(512 * 1024);
        let mut w = CryptoWriter::new(a, &m, true);
        w.set_padding(false);

        // 先送 128KB 把 drs_limit 爬到满速 MAX_RECORD_SIZE
        let big = vec![0xAAu8; 128 * 1024];
        w.send_data(&big).await.unwrap();
        assert_eq!(w.drs_limit, MAX_RECORD_SIZE);

        // 排空对端字节
        let mut drain = vec![0u8; 256 * 1024];
        let mut drained = 0;
        while drained < big.len() {
            let n = b.read(&mut drain).await.unwrap();
            drained += n;
        }

        // 模拟静默超过 DRS_IDLE_RESET (1s)
        tokio::time::advance(std::time::Duration::from_millis(1500)).await;

        let burst = vec![0xBBu8; 16 * 1024];
        w.send_data(&burst).await.unwrap();
        let mut hdr = [0u8; 5];
        b.read_exact(&mut hdr).await.unwrap();
        let first_body = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        assert!(
            first_body <= DRS_INIT_MAX + 1 + TAG_SIZE,
            "空闲 >1s 后首帧应回落到小帧, 实际={first_body}"
        );
    }

    #[tokio::test]
    async fn drs_tiny_writes_do_not_prematurely_inflate() {
        let m = [0x55u8; 32];
        let mut wire = Vec::new();
        {
            let mut w = CryptoWriter::new(&mut wire, &m, true);
            w.set_padding(false);
            // 连续 3 次极小控制/头写入不应拉大 drs_limit
            w.send_data(b"tiny-1").await.unwrap();
            w.send_data(b"tiny-2").await.unwrap();
            w.send_data(b"tiny-3").await.unwrap();
            assert!(
                w.drs_limit <= DRS_INIT_MAX,
                "极小写不应提前拉大 drs_limit: {}",
                w.drs_limit
            );
            let burst = vec![0xCCu8; 8192];
            w.send_data(&burst).await.unwrap();
        }
        let lens = read_raw_record_body_lens(&wire).await;
        // 前 3 条是 tiny, 第 4 条是突发首帧, 仍应 ≤ DRS_INIT_MAX + 1 + TAG_SIZE
        assert!(
            lens[3] <= DRS_INIT_MAX + 1 + TAG_SIZE,
            "极小写后的首个突发帧仍应为小帧, 实际={}",
            lens[3]
        );
    }
}
