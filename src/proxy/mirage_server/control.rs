//! 加密 channel 建立 + v0.4 协议 TIME_SYNC 帧下发 + first_chunk 接收 +
//! 根据 first_chunk 内容分发到 TCP 或 UDP relay.
//!
//! 调用方: `handshake::handle_connection` 在 ClientHello 鉴权 + fake tail 消费
//! 通过后进入这里. 不再退回 handshake — 这之后所有流量都是加密的.

use tracing::debug;
use tokio::io::AsyncReadExt;

use super::tcp_relay;
use super::udp_relay;

/// 解析 TCP 目标头 `[2B len][host:port 字符串][可选 piggyback payload]`。客户端
/// `outbound.rs::connect` / `dns::server::tunnel_target_header` 构造, 必须与此保持一致 ——
/// 抽成共享函数, 让回归测试直接调它 (而非内联复述解析逻辑, 那样改了分派也测不出)。
pub(crate) fn parse_tcp_target(first_chunk: &[u8]) -> Result<(String, Option<Vec<u8>>), &'static str> {
    if first_chunk.len() < 2 {
        return Err("first_chunk too short to be valid");
    }
    let target_len = u16::from_be_bytes([first_chunk[0], first_chunk[1]]) as usize;
    if first_chunk.len() < 2 + target_len {
        return Err("first_chunk too short for target_len");
    }
    let target = String::from_utf8(first_chunk[2..2 + target_len].to_vec())
        .map_err(|_| "target UTF-8 parsing failed")?;
    let payload = if first_chunk.len() > 2 + target_len {
        Some(first_chunk[2 + target_len..].to_vec())
    } else {
        None
    };
    Ok((target, payload))
}

/// 控制帧接收错误: 区分超时与 reader 错误 (close_notify / 解密失败等), 让调用方按语义处置
/// (优雅关闭 / 密钥失配提示 / 预热回收), 而非一锅烩。
#[derive(Debug)]
enum RecvControlErr {
    /// 共享 deadline 到期。
    Timeout,
    /// `recv_data` 报错 (对端 close_notify、解密失败、协议违反等)。
    Reader(anyhow::Error),
}

/// 在共享 deadline 内接收首条**非空**记录: `tls_padding` 开启时发端可能发出 target=1 整形的
/// 空内容记录 (`recv_data` 返回 `Ok(空)` 不是 EOF), 须跳过继续收, 直到出现有内容的记录。
/// 超时与 reader 错误分开返回, 由调用方保留各自的诊断/处置语义。
///
/// 审计 P2: 连续空记录数封顶 [`MAX_CONSECUTIVE_EMPTY_RECORDS`] —— 已认证对端不得用
/// 空记录无限占用 60s deadline (正常整形最多前导几条空记录, 现有测试发 2 条)。
const MAX_CONSECUTIVE_EMPTY_RECORDS: usize = 16;

async fn recv_non_empty_until<R: AsyncReadExt + Unpin>(
    reader: &mut crate::crypto::aead::CryptoReader<R>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, RecvControlErr> {
    let mut consecutive_empty = 0usize;
    loop {
        match tokio::time::timeout_at(deadline, reader.recv_data()).await {
            Ok(Ok(v)) if v.is_empty() => {
                // 空内容记录 (padding 整形), 跳过; 连续超过封顶则按协议违反处理。
                consecutive_empty += 1;
                if consecutive_empty > MAX_CONSECUTIVE_EMPTY_RECORDS {
                    return Err(RecvControlErr::Reader(anyhow::anyhow!(
                        "too many consecutive empty padding records (>{MAX_CONSECUTIVE_EMPTY_RECORDS})"
                    )));
                }
                continue;
            }
            Ok(Ok(v)) => return Ok(v),
            Ok(Err(e)) => return Err(RecvControlErr::Reader(e)),
            Err(_) => return Err(RecvControlErr::Timeout),
        }
    }
}

/// 流式累积 TCP 目标头 `[2B len][host:port][可选 piggyback payload]` 后解析。
/// `tls_padding` 开启时头部会被拆进多条 TLS 记录 (默认方案首条 target=64 即会拆任何
/// ≥62 字节的头), 须逐记录累积到完整头部再解析。target_len 校验 (1..=512) 在读完长度
/// 前缀后立即做, 恶意客户端无法用超大长度迫使服务端读大量数据。
pub(crate) async fn read_tcp_target_streaming<R: AsyncReadExt + Unpin>(
    reader: &mut crate::crypto::aead::CryptoReader<R>,
    mut buf: Vec<u8>,
    deadline: tokio::time::Instant,
) -> Result<(String, Option<Vec<u8>>), anyhow::Error> {
    while buf.len() < 2 {
        match recv_non_empty_until(reader, deadline).await {
            Ok(v) => buf.extend_from_slice(&v),
            Err(RecvControlErr::Timeout) => return Err(anyhow::anyhow!("TCP target header read timeout")),
            Err(RecvControlErr::Reader(e)) => return Err(e),
        }
    }
    let target_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if target_len == 0 || target_len > 512 {
        return Err(anyhow::anyhow!("invalid TCP target_len: {target_len}"));
    }
    while buf.len() < 2 + target_len {
        match recv_non_empty_until(reader, deadline).await {
            Ok(v) => buf.extend_from_slice(&v),
            Err(RecvControlErr::Timeout) => return Err(anyhow::anyhow!("TCP target header read timeout")),
            Err(RecvControlErr::Reader(e)) => return Err(e),
        }
    }
    parse_tcp_target(&buf).map_err(|e| anyhow::anyhow!(e))
}

/// 判断错误链中是否存在指示对端断开/超时的 I/O 错误 (如 UnexpectedEof, ConnectionReset 等)。
/// 首帧前客户端断开 (预热池回收/切网等) 属于常规关闭, 不应误报为密钥失配。
pub(crate) fn is_peer_disconnect(e: &anyhow::Error) -> bool {
    e.chain().find_map(|c| c.downcast_ref::<std::io::Error>()).is_some_and(|io_err| {
        matches!(
            io_err.kind(),
            std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::BrokenPipe
        )
    })
}

/// Class 1 统一能力协商 (proto_ver >= 0x03, PROTOCOL.md §5.2): 流式收满 CAP_REQ →
/// 解析 client_caps 与 TLVs → 计算 server_caps / agreed → 单次 `send_data` 发 CAP_ACK
/// (传输无关字节流, 客户端按头内 `tlv_len` 跨记录流式重组) → 按确定性顺序切状态
/// (rekey → padding → deadline → 版本登记)。
///
/// 任何 fail-closed 点 (错误哨兵/版本、超长 TLV、CAP_ACK 前非法管线尾字节、截断、
/// rekey 失败) 返回 Err, 调用方断连。
async fn handle_cap_negotiation<R: AsyncReadExt + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    reader: &mut crate::crypto::aead::CryptoReader<R>,
    writer: &mut crate::crypto::aead::CryptoWriter<W>,
    deadline: &mut tokio::time::Instant,
    mut acc: Vec<u8>,
    client_ip: Option<std::net::IpAddr>,
) -> Result<Vec<u8>, anyhow::Error> {
    use crate::crypto::cap;

    let max_frame_len = cap::CAP_HEADER_LEN + cap::MAX_CAP_TLV_LEN;
    if acc.len() > max_frame_len {
        return Err(anyhow::anyhow!(
            "CAP_REQ exceeds max frame length ({} > {max_frame_len})",
            acc.len()
        ));
    }

    // 1. 累积满 8B 头 (tls_padding 下可能被拆进多条记录)。
    while acc.len() < cap::CAP_HEADER_LEN {
        match recv_non_empty_until(reader, *deadline).await {
            Ok(v) => {
                if acc.len() + v.len() > max_frame_len {
                    return Err(anyhow::anyhow!("CAP_REQ exceeds max frame length"));
                }
                acc.extend_from_slice(&v);
            }
            Err(e) => return Err(cap_recv_err("CAP_REQ header", e)),
        }
    }
    let hdr: [u8; cap::CAP_HEADER_LEN] = acc[..cap::CAP_HEADER_LEN].try_into().unwrap();
    let (client_caps, tlv_len) = cap::parse_cap_header(&hdr, cap::CAP_REQ_SENTINEL)?;

    // 2. 继续累积直至恰好收满 `8 + tlv_len` 字节 (CAP_ACK 前不允许携带管线尾字节,
    //    避免 rekey/padding 状态切换前后密钥不同步)。
    let expected_len = cap::CAP_HEADER_LEN + tlv_len;
    while acc.len() < expected_len {
        match recv_non_empty_until(reader, *deadline).await {
            Ok(v) => {
                if acc.len() + v.len() > expected_len {
                    return Err(anyhow::anyhow!(
                        "CAP_REQ trailing bytes before CAP_ACK ({} > {expected_len})",
                        acc.len() + v.len()
                    ));
                }
                acc.extend_from_slice(&v);
            }
            Err(e) => return Err(cap_recv_err("CAP_REQ TLVs", e)),
        }
    }
    if acc.len() != expected_len {
        return Err(anyhow::anyhow!(
            "CAP_REQ trailing bytes before CAP_ACK ({} > {expected_len})",
            acc.len()
        ));
    }
    let tlvs = cap::parse_cap_tlvs(&acc[cap::CAP_HEADER_LEN..expected_len])?;

    // 3. server_caps: AES 需本机硬件加速; tls_padding 服务端恒支持 (收端剥零 + 发端整形);
    //    IDLE_HINT 置位。未知客户端位由交集自动剔除 (子集铁律)。
    let mut server_caps = cap::CAP_TLS_PADDING | cap::CAP_IDLE_HINT;
    if crate::crypto::cipher::local_supports_aes() {
        server_caps |= cap::CAP_AES256GCM;
    }
    let agreed_caps = cap::negotiate_caps(client_caps, server_caps);

    // 4. IDLE_HINT 命中: 取客户端期望值 (缺省 60), 钳制到 [60, max_idle_reap_secs] 并回传生效值。
    let effective_reap = if agreed_caps & cap::CAP_IDLE_HINT != 0 {
        let desired = tlvs.idle_reap_secs.unwrap_or(cap::DEFAULT_IDLE_REAP_SECS);
        Some(cap::clamp_idle_reap_secs(desired, cap::max_idle_reap_secs()))
    } else {
        None
    };
    let mut ack_tlvs: Vec<(u8, Vec<u8>)> = Vec::new();
    if let Some(reap) = effective_reap {
        ack_tlvs.push((cap::TLV_IDLE_REAP_SECS, reap.to_be_bytes().to_vec()));
    }
    // 随机填充 TLV (0x00, 预算允许时追加): 散布 CAP_ACK 密文长度, 消灭定长指纹;
    // 客户端按未知 TLV type 静默忽略 (仍校验边界)。
    if let Some(pad) = cap::make_padding_tlv(cap::MAX_CAP_TLV_LEN.saturating_sub(cap::encoded_tlvs_len(&ack_tlvs))) {
        ack_tlvs.push(pad);
    }
    let ack = cap::encode_cap_ack(agreed_caps, &ack_tlvs)?;

    // 5. 发送 CAP_ACK (bootstrap ChaCha20 信道内, 单次 send_data —— 不耦合记录边界;
    //    客户端流式按头内 tlv_len 重组, 无论单记录、多记录还是 1B padding 碎片均兼容)。
    writer
        .send_data(&ack)
        .await
        .map_err(|e| anyhow::anyhow!("send CAP_ACK failed: {e:?}"))?;

    // 6. 确定性状态切换 (PROTOCOL.md §5.2.4 顺序, 业务首帧前):
    //    a) AES rekey (nonce 归零、master 清零; 失败即 fail-closed 断连);
    //    b) tls_padding 动态开启 (后续业务帧按 scheme 整形);
    //    c) deadline 刷新为生效 reap;
    //    d) TLV_CLIENT_VERSION → 登记客户端版本。
    if agreed_caps & cap::CAP_AES256GCM != 0 {
        if let Err(e) = writer
            .rekey(crate::crypto::cipher::Cipher::Aes256Gcm)
            .and_then(|()| reader.rekey(crate::crypto::cipher::Cipher::Aes256Gcm))
        {
            return Err(anyhow::anyhow!("cap negotiation rekey failed: {e}"));
        }
    }
    if agreed_caps & cap::CAP_TLS_PADDING != 0 {
        writer.set_padding(true);
    }
    if let Some(reap) = effective_reap {
        *deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(u64::from(reap));
    }
    if let Some(ver) = tlvs.client_version {
        if let Some(ip) = client_ip {
            debug!("Mirage Server: client version {ver} recorded via CAP_REQ");
            crate::client_info::record_version(ip.to_string(), ver);
        }
    }
    debug!(
        "Mirage Server: cap negotiation agreed_caps={agreed_caps:#x} effective_reap={effective_reap:?}"
    );

    // 7. 读下一条真实业务首帧 (用更新后的 deadline)。
    match recv_non_empty_until(reader, *deadline).await {
        Ok(v) => Ok(v),
        Err(e) => Err(cap_recv_err("business first_chunk after CAP_ACK", e)),
    }
}

/// 控制帧接收错误 → anyhow (保留超时/reader 语义文案)。
fn cap_recv_err(stage: &str, e: RecvControlErr) -> anyhow::Error {
    match e {
        RecvControlErr::Timeout => anyhow::anyhow!("{stage} read timeout"),
        RecvControlErr::Reader(err) => err,
    }
}

pub(super) async fn dispatch_authenticated(
    read_half: crate::proxy::tunnel::TunnelRead,
    write_half: crate::proxy::tunnel::TunnelWrite,
    client_ip: Option<std::net::IpAddr>,
    mut password: String,
    user: String, // 命中的用户名 (多用户统计维度); 单用户 config 恒为 "default"
    cred_revoked: std::sync::Arc<std::sync::atomic::AtomicBool>,
    client_random: [u8; 32],
    server_random: [u8; 32],
    upstream: Option<std::sync::Arc<crate::proxy::upstream::UpstreamOutlet>>,
    ecdh: Option<[u8; 32]>,
    allow_local_targets: bool,
    inbound_tag: Option<std::sync::Arc<str>>,
) {
    // 审计 P2: 早期吊销检查 —— 凭据可能在进入本函数前已被吊销 (握手后刚被删除/热重载吊销),
    // 此时不必再建立加密会话, 直接 fail-closed。保留下方预热后的检查 (预热期间凭据仍可能被吊销)。
    if cred_revoked.load(std::sync::atomic::Ordering::Relaxed) {
        tracing::debug!("Mirage Server: credentials revoked before session setup, refusing");
        return;
    }

    // 3. Setup Crypto Stream。PFS 开时 (ecdh=Some) 走混入 ecdh 的 master 派生。
    // read_half/write_half 已是传输无关的 TunnelRead/Write (TCP=Tcp 变体, QUIC=Boxed);
    // client_ip 由握手层从底层连接的 peer 地址传入。
    let mut ecdh = ecdh;
    let (mut reader, mut writer) = match ecdh.as_mut() {
        Some(e) => crate::crypto::aead::create_crypto_pair_pfs(
            read_half,
            write_half,
            &password,
            &client_random,
            &server_random,
            e,
            false, // is_initiator = false (Server)
        ),
        None => crate::crypto::aead::create_crypto_pair(
            read_half,
            write_half,
            &password,
            &client_random,
            &server_random,
            false, // is_initiator = false (Server)
        ),
    };

    // 审计 P2: password / ecdh 共享秘密仅用于上方 master 派生, 用后立即易失性清零,
    // 不在连接存活期内保留明文密钥材料。
    crate::crypto::aead::zeroize_string(&mut password);
    if let Some(e) = ecdh.as_mut() {
        crate::crypto::aead::zeroize_bytes(e);
    }

    // 3.5 v0.4 协议: 通过加密 channel 主动下发服务器时间, 让客户端无需 NTP/HTTP 探测.
    //     帧格式: [0x01 type=TIME_SYNC][0x01 proto_ver][8B u64 BE server unix sec] = 10 字节
    {
        // 服务端作为时间权威, 恒取纯本地时钟 local_now_sec, 不受出站学到的 TIME_OFFSET 污染。
        let now = crate::time_sync::local_now_sec();
        let mut frame = [0u8; 10];
        frame[0] = 0x01; // type = TIME_SYNC
        // proto_ver: cap_negotiation 灰度开 → 0x03 (统一能力协商); 否则开 cipher_agility →
        // 0x02; 否则 0x01 (老客户端严格只认 0x01|0x02, 见 config 注释)。
        frame[1] = if crate::crypto::cap::cap_negotiation() {
            crate::crypto::cap::PROTO_VER_CAP
        } else if crate::crypto::cipher::server_cipher_agility() {
            crate::crypto::cipher::PROTO_VER_AGILITY
        } else {
            crate::crypto::cipher::PROTO_VER_LEGACY
        };
        frame[2..10].copy_from_slice(&now.to_be_bytes());
        // proto_ver = 0x03 (cap_negotiation 开) 且未启用全局 tls_padding: 单条 TLS 1.3 记录
        // [10B 帧][0x17][随机 8..=120B 尾零] 随机散布 TIME_SYNC 密文长度 (32B → 40..=152B),
        // 消灭定长指纹; 收端 CryptoReader 恒剥尾零还原原 10B 帧, 零协议断代。
        // cap_negotiation 关 (0x01/0x02) 或全局 padding 开时保持原 send_data 路径不变。
        let send_result = if crate::crypto::cap::cap_negotiation()
            && !crate::crypto::cipher::tls_padding_enabled()
        {
            writer.send_data_with_zero_pad(&frame, fastrand::usize(8..=120)).await
        } else {
            writer.send_data(&frame).await
        };
        if let Err(e) = send_result {
            tracing::error!("Mirage Server: failed to send TIME_SYNC frame: {:?}", e);
            return;
        }
    }

    // 4. Read first data chunk to determine TCP or UDP.
    //
    // 60s 是这条连接握手完成到收到 target_header 的最大空闲时间. 设这么长
    // 是为了配合客户端 WarmPool 的"预热长连"语义 — 客户端会持有空闲 tunnel
    // 60s 内随时复用, 不能让服务端这边过早 (旧版 5s) 把它们 reap 掉, 否则
    // pool 里全是"客户端以为活着、服务端已经关闭"的死 tunnel, 用户能复现
    // "无响应 / 5 分钟后 handler timeout" 的诡异行为.
    //
    // 配合客户端 Tunnel::max_age_sec 上限 50s (见 src/proxy/tunnel.rs), 留
    // 10s 余量, 保证 pool.get() 拿出来的 tunnel 在服务端这边一定还存活.
    //
    // DOS 防御: 这条 path 只在握手 (token 验证 + Poly1305 tag) 通过后才进
    // 入, 攻击者拿不到 password 就过不了, 不构成 unauth 资源放大.
    // 控制帧共享 deadline: 首帧、CIPHER_NEGO 累积、CLIENT_INFO 累积、TCP 目标头流式累积
    // 全部共用这一份 60s 预算 (tls_padding 下一帧可能拆成多条记录, 逐帧各给 60s 会放大等待)。
    let mut deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut first_chunk = match recv_non_empty_until(&mut reader, deadline).await {
        Ok(data) => data,
        Err(RecvControlErr::Reader(e)) => {
            // close_notify 是客户端主动优雅关闭 (warmup expire 时 pool sweeper 触发),
            // 不算错误. 对端提前断开 (UnexpectedEof/ConnectionReset 等) 亦作为常规关闭处理.
            // 只有其余错误 (crypto 解密失败 / 协议违反) 才视为会话密钥失配等真错误.
            if crate::crypto::aead::is_close_notify(&e) {
                tracing::debug!("Mirage Server: warmup gracefully closed by client");
            } else if is_peer_disconnect(&e) {
                tracing::debug!("Mirage Server: client closed before first frame: {:?}", e);
            } else {
                // token 认证已过却解不开首个加密帧 = 会话密钥失配。给一次完整排查提示 (密码/时钟/
                // 高级特征单边), 而非裸 error 让运维无从下手。池化补货会反复撞到, 故只详细提示一次。
                static HINTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                if !HINTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    tracing::warn!(
                        "Mirage Server: first_chunk decryption failed ({:?}).{}",
                        e,
                        crate::crypto::hello_auth::session_decrypt_failure_hint()
                    );
                } else {
                    tracing::debug!("Mirage Server: recv_data failed: {:?}", e);
                }
            }
            return;
        }
        Err(RecvControlErr::Timeout) => {
            // 60s idle 后客户端仍没发数据 → 预期清理路径 (理论上不会触发, 因为
            // 客户端 sweeper 30-50s 内就会主动 close. 若真触发说明客户端 sweeper
            // 没跑或者大幅延迟, DEBUG 即可, 别刷 ERROR).
            tracing::debug!("Mirage Server: idle warmup reaped after 60s (client sweeper missed)");
            return;
        }
    };

    // Class 1 统一能力协商 (proto_ver >= 0x03, `tuning.cap_negotiation` 灰度开): 客户端首帧是
    // CAP_REQ (0xFE) → 收满头/TLV → 回 CAP_ACK (两条记录: 8B 头 + TLV 体, 客户端两段精确读,
    // 天然抗 tls_padding 拆包) → 按确定性顺序切状态 → 读真业务首帧。
    // 首字节非 0xFE (老客户端 / probe.rs 等跳过协商路径) → 不进本分支, 原样走下方旧分派。
    let mut cap_negotiated = false;
    if crate::crypto::cap::cap_negotiation() && first_chunk.first() == Some(&crate::crypto::cap::CAP_REQ_SENTINEL) {
        cap_negotiated = true;
        match handle_cap_negotiation(&mut reader, &mut writer, &mut deadline, std::mem::take(&mut first_chunk), client_ip).await {
            Ok(v) => first_chunk = v,
            Err(e) => {
                tracing::warn!("Mirage Server: cap negotiation failed (fail-closed, disconnecting): {e}");
                return;
            }
        }
    }

    // cipher agility: 开关开 + 客户端首帧是 CIPHER_NEGO → 协商 AEAD, 回 CIPHER_ACK, 两端 rekey,
    // 再读**真**首帧 (target)。非 NEGO (老客户端发的真 target) → 原样, 维持 ChaCha20。
    // tls_padding 下 3 字节 NEGO 帧可能拆进多条记录: 以 0xFF 哨兵打头时先累积满 3 字节再解析。
    // (cap 协商路径已覆盖 AES rekey, 命中后不再进旧 NEGO/CLIENT_INFO 分支。)
    let first_chunk = if !cap_negotiated && crate::crypto::cipher::server_cipher_agility() {
        if first_chunk.first() == Some(&0xFF) {
            let mut nego = first_chunk;
            while nego.len() < 3 {
                match recv_non_empty_until(&mut reader, deadline).await {
                    Ok(v) => nego.extend_from_slice(&v),
                    Err(e) => {
                        tracing::debug!("Mirage Server: recv CIPHER_NEGO failed: {:?}", e);
                        return;
                    }
                }
            }
            if let Some(client_aes) = crate::crypto::cipher::parse_cipher_nego(&nego[..3]) {
                let final_cipher = crate::crypto::cipher::negotiate(
                    client_aes,
                    crate::crypto::cipher::local_supports_aes(),
                );
                let ack = crate::crypto::cipher::build_cipher_ack(final_cipher);
                if let Err(e) = writer.send_data(&ack).await {
                    tracing::error!("Mirage Server: send CIPHER_ACK failed: {:?}", e);
                    return;
                }
                if final_cipher != writer.cipher() {
                    // 审计 P2: rekey fail-closed (二次调用/已清零会报错), 出错记日志并断开,
                    // 不得带着不同步的密钥继续收发。
                    if let Err(e) = writer
                        .rekey(final_cipher)
                        .and_then(|()| reader.rekey(final_cipher))
                    {
                        tracing::error!("Mirage Server: cipher agility rekey failed: {:?}", e);
                        return;
                    }
                }
                tracing::debug!("Mirage Server: cipher agility negotiated as {:?}", final_cipher);
                // 读 rekey 后的真首帧; 3 字节之外的残余 (守规矩客户端不会有) 视作下一帧开头。
                if nego.len() > 3 {
                    nego[3..].to_vec()
                } else {
                    match recv_non_empty_until(&mut reader, deadline).await {
                        Ok(d) => d,
                        Err(e) => {
                            tracing::debug!("Mirage Server: recv frame after cipher agility failed: {:?}", e);
                            return;
                        }
                    }
                }
            } else {
                nego
            }
        } else {
            first_chunk
        }
    } else {
        first_chunk
    };

    // 客户端版本识别 (两端 client_info 同开时): agility 之后这一帧可能是 CLIENT_INFO。读到即记
    // 客户端 IP → 版本, 再读**真**首帧 (target)。默认关 → 不读, 老客户端不发, 零兼容影响。
    // tls_padding 下 sentinel 可能单独成一条记录, 此时再累积一帧后解析。
    // (cap 协商路径已用 TLV_CLIENT_VERSION 取代独立 0xC1 帧, 命中后不再进本分支。)
    let first_chunk = if !cap_negotiated && crate::client_info::enabled() {
        let mut client_info = first_chunk;
        if client_info == [crate::client_info::CLIENT_INFO_SENTINEL] {
            match recv_non_empty_until(&mut reader, deadline).await {
                Ok(v) => client_info.extend_from_slice(&v),
                Err(e) => {
                    tracing::debug!("Mirage Server: recv CLIENT_INFO failed: {:?}", e);
                    return;
                }
            }
        }
        if let Some(ver) = crate::client_info::parse_frame(&client_info) {
            if let Some(ip) = client_ip {
                crate::client_info::record_version(ip.to_string(), ver);
            }
            match recv_non_empty_until(&mut reader, deadline).await {
                Ok(d) => d,
                Err(e) => {
                    tracing::debug!("Mirage Server: recv frame after client_info failed: {:?}", e);
                    return;
                }
            }
        } else {
            client_info
        }
    } else {
        first_chunk
    };

    debug!("Mirage Server: Received first_chunk of len {}", first_chunk.len());

    // 凭据是否已吊销
    if cred_revoked.load(std::sync::atomic::Ordering::Relaxed) {
        tracing::debug!("Mirage Server: credentials revoked, refusing dispatch and disconnecting");
        let _ = writer.send_close_notify().await;
        return;
    }

    // 分发前一次性取出用户限额句柄: 非 default 用户若取到 None (说明已被删除或不存在), 拒绝分发并断开连接。
    // 将句柄直接传给后续 relay, 消除与 connect 之间的 TOCTOU 窗口。
    let user_limit = crate::proxy::user_limits::get_user_limit(&user);
    if user != "default" && user_limit.is_none() {
        tracing::debug!("Mirage Server: user `{}` has been deleted or does not exist, refusing dispatch and disconnecting", user);
        let _ = writer.send_close_notify().await;
        return;
    }

    let session_auth = super::SessionAuth::new(user_limit, cred_revoked);

    if first_chunk.len() == 1 && first_chunk[0] == 0x00 {
        // UDP Mode.
        // 策略为 block 时直接拒绝, 让客户端立刻知道 UDP 不可用, 而不是静默走错出口。
        //
        // SS 上游默认如此: SS 的 UDP 未实现, 放行会让 UDP 从本机 IP 出去而 TCP 从上游出去 ——
        // 出口 IP 不一致, 对落地解锁是功能性错误 (QUIC 会"成功"但用错 IP, 不像被封那样回落 TCP)。
        // WG 上游**默认不走这里**: 隧道能承载 UDP, 出口与 TCP 一致, 默认策略是 tunnel。
        let legacy_up = super::server_router::current_inbound_upstream(inbound_tag.as_deref(), upstream.as_ref());
        if let Some(up) = legacy_up.as_ref().filter(|u| u.block_udp()) {
            tracing::warn!(
                "Refusing UDP relay: upstream {} has udp policy set to block. {}",
                up.describe(),
                match &**up {
                    crate::proxy::upstream::UpstreamOutlet::Shadowsocks(_) =>
                        "SS UDP is unimplemented; allowing it would route UDP through local IP inconsistent with TCP exit IP. \
                         If legacy behavior is required, set \"udp\": \"direct\".",
                    #[cfg(feature = "wg-upstream")]
                    crate::proxy::upstream::UpstreamOutlet::Wireguard(_) =>
                        "Note that WG tunnels can carry UDP by default (\"tunnel\", same exit as TCP); \
                         block was explicitly configured here.",
                }
            );
            let _ = writer.send_close_notify().await;
            return;
        }
        udp_relay::handle_udp_relay(reader, writer, upstream, client_ip, user, session_auth, allow_local_targets, inbound_tag).await;
    } else if first_chunk.len() == 1 && first_chunk[0] == crate::proxy::udp_mux::MUX_SENTINEL {
        // UDP MUX Mode: 一条隧道复用多条 UDP 流 (session-id)。block_udp 同样拒绝。
        let legacy_up = super::server_router::current_inbound_upstream(inbound_tag.as_deref(), upstream.as_ref());
        if legacy_up.as_ref().is_some_and(|u| u.block_udp()) {
            tracing::warn!("Refusing UDP mux relay: upstream udp policy is block");
            let _ = writer.send_close_notify().await;
            return;
        }
        udp_relay::handle_udp_mux_relay(reader, writer, upstream, client_ip, user, session_auth, allow_local_targets, inbound_tag).await;
    } else if first_chunk.len() >= 2 {
        // TCP Mode: 头部可能跨多条 TLS 记录 (tls_padding), 流式累积后再解析。
        match read_tcp_target_streaming(&mut reader, first_chunk, deadline).await {
            Ok((target, payload)) => {
                debug!("Mirage Server: Target resolved to {}", target);
                tcp_relay::handle_tcp_relay(target, payload, reader, writer, upstream, client_ip, user, session_auth, allow_local_targets, inbound_tag).await;
            }
            Err(e) => tracing::error!("Mirage Server: {}", e),
        }
    } else {
        tracing::error!("Mirage Server: first_chunk too short to be valid!");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::anyhow;
    use std::io::{Error, ErrorKind};
    use tokio::io::duplex;

    use crate::crypto::aead::{CryptoReader, CryptoWriter};

    /// 构造开了 padding + 指定整形方案的 CryptoWriter。
    /// PAD_TEST_LOCK 护住全局 scheme 改动 (CryptoWriter::new 快照方案, 故只在构造期持锁)。
    fn padded_writer<W: tokio::io::AsyncWrite + Unpin>(
        w: W,
        master: &[u8; 32],
        scheme: Vec<(usize, usize)>,
    ) -> CryptoWriter<W> {
        let _g = crate::crypto::cipher::PAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::crypto::cipher::set_padding_scheme(scheme);
        let mut writer = CryptoWriter::new(w, master, true);
        crate::crypto::cipher::set_padding_scheme(vec![]); // 复位默认方案, 不污染并行测试
        writer.set_padding(true);
        writer
    }

    #[test]
    fn test_is_peer_disconnect() {
        let eof = anyhow::Error::new(Error::new(ErrorKind::UnexpectedEof, "unexpected eof"));
        assert!(is_peer_disconnect(&eof));

        let eof_context = anyhow::Error::new(Error::new(ErrorKind::UnexpectedEof, "unexpected eof"))
            .context("failed to read frame");
        assert!(is_peer_disconnect(&eof_context));

        let reset = anyhow::Error::new(Error::new(ErrorKind::ConnectionReset, "connection reset"));
        assert!(is_peer_disconnect(&reset));

        let aborted = anyhow::Error::new(Error::new(ErrorKind::ConnectionAborted, "aborted"));
        assert!(is_peer_disconnect(&aborted));

        let broken_pipe = anyhow::Error::new(Error::new(ErrorKind::BrokenPipe, "broken pipe"));
        assert!(is_peer_disconnect(&broken_pipe));

        let decrypt_err = anyhow!("decryption failed");
        assert!(!is_peer_disconnect(&decrypt_err));
    }

    /// tls_padding 把 120B 目标头 + piggyback payload 拆进多条 TLS 记录
    /// (方案 (64,64): 每条记录只带 63B 内容, 头部横跨两条),
    /// read_tcp_target_streaming 须跨记录重组出完整 (target, payload)。
    #[tokio::test]
    async fn read_tcp_target_streaming_reassembles_split_records() {
        let master = [21u8; 32];
        let (a, b) = duplex(64 * 1024);
        let mut writer = padded_writer(a, &master, vec![(64, 64)]);
        let mut reader = CryptoReader::new(b, &master, false);

        // 118B host:port (RFC 5737 保留地址 + example 子域填充) → 目标头共 2+118=120B;
        // 帧 = 120B 头 + 6B payload = 126B, 恰为两条 (64,64) 记录 (63+63):
        // 头部被拆进两条记录, payload 落在第二条尾部, 累积窗口内完整可重建。
        let target = format!("203.0.113.10{}:443", ".aa".repeat(34));
        assert_eq!(target.len(), 118);
        let payload = b"piGgy!"; // 6B: 头部累积到第 2 条记录边界 (126B) 后的剩余窗口
        let mut frame = Vec::new();
        frame.extend_from_slice(&(target.len() as u16).to_be_bytes());
        frame.extend_from_slice(target.as_bytes());
        frame.extend_from_slice(payload);
        assert_eq!(frame.len(), 126);
        writer.send_data(&frame).await.unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let (got_target, got_payload) =
            read_tcp_target_streaming(&mut reader, Vec::new(), deadline).await.unwrap();
        assert_eq!(got_target, target);
        assert_eq!(got_payload.as_deref(), Some(payload.as_slice()));
    }

    /// 前导空记录 (方案 (1,1) 两条 → 内容为空的 padding 记录) 后接目标头:
    /// read_tcp_target_streaming 须跳过空记录并干净解析。
    #[tokio::test]
    async fn read_tcp_target_streaming_skips_empty_records() {
        let master = [22u8; 32];
        let (a, b) = duplex(64 * 1024);
        let mut writer = padded_writer(a, &master, vec![(1, 1), (1, 1), (32, 32)]);
        let mut reader = CryptoReader::new(b, &master, false);

        // 目标头 18B + 5B payload = 23B 帧: 前两条记录内容为空 (被跳过),
        // 第三条 (target=32) 带全部 23B。
        let target = "203.0.113.10:443";
        let payload = b"tail!";
        let mut frame = Vec::new();
        frame.extend_from_slice(&(target.len() as u16).to_be_bytes());
        frame.extend_from_slice(target.as_bytes());
        frame.extend_from_slice(payload);
        writer.send_data(&frame).await.unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let (got_target, got_payload) =
            read_tcp_target_streaming(&mut reader, Vec::new(), deadline).await.unwrap();
        assert_eq!(got_target, target);
        assert_eq!(got_payload.as_deref(), Some(payload.as_slice()));
    }

    /// 审计 P2: recv_non_empty_until 对连续空填充记录 > 16 必须报错
    /// (已认证对端不得用空记录无限占用 60s deadline)。
    #[tokio::test]
    async fn recv_non_empty_until_caps_consecutive_empty_records() {
        let master = [24u8; 32];
        let (a, b) = duplex(64 * 1024);
        // 20 条 (1,1) 记录: 每条内容均为空; 第 21 条携带真实数据。
        let mut writer = padded_writer(a, &master, vec![(1, 1); 20]);
        let mut reader = CryptoReader::new(b, &master, false);
        writer.send_data(b"real-payload").await.unwrap();

        // 前 16 条空记录照常跳过, 第 17 条触发封顶错误。
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let err = recv_non_empty_until(&mut reader, deadline).await.unwrap_err();
        assert!(
            matches!(err, RecvControlErr::Reader(_)),
            "超过 16 条连续空记录必须报 Reader 错误, 实际: {:?}",
            err
        );
    }

    /// 边界: 恰好 16 条连续空记录仍须照常跳过并返回首条非空记录。
    #[tokio::test]
    async fn recv_non_empty_until_allows_up_to_16_empty_records() {
        let master = [25u8; 32];
        let (a, b) = duplex(64 * 1024);
        let mut writer = padded_writer(a, &master, vec![(1, 1); 16]);
        let mut reader = CryptoReader::new(b, &master, false);
        writer.send_data(b"real-payload").await.unwrap();

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let v = recv_non_empty_until(&mut reader, deadline).await.unwrap();
        assert_eq!(v, b"real-payload", "16 条空记录后必须正常返回首条非空记录");
    }

    /// target_len == 0 或 > 512 必须立即拒绝 (防恶意客户端用超大长度迫使服务端大量读)。
    #[tokio::test]
    async fn read_tcp_target_streaming_rejects_bad_target_len() {
        let master = [23u8; 32];
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);

        // target_len = 0
        let (a, b) = duplex(4096);
        let mut writer = CryptoWriter::new(a, &master, true);
        let mut reader = CryptoReader::new(b, &master, false);
        writer.send_data(&[0x00, 0x00]).await.unwrap();
        assert!(read_tcp_target_streaming(&mut reader, Vec::new(), deadline).await.is_err());

        // target_len = 513 (0x0201)
        let (a, b) = duplex(4096);
        let mut writer = CryptoWriter::new(a, &master, true);
        let mut reader = CryptoReader::new(b, &master, false);
        writer.send_data(&[0x02, 0x01]).await.unwrap();
        assert!(read_tcp_target_streaming(&mut reader, Vec::new(), deadline).await.is_err());
    }
}
