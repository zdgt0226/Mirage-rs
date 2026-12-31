# Mirage-rs 协议主体结构与演进规范

> **地位**：Mirage-rs 线协议唯一权威规范（Single Source of Truth）。当前对应线协议代际：**Generation 2（v0.15.0 – v0.19.x / HEAD，无断代互通）**。
> 任何线协议变更须先核对本文 §5 演进分级，再同步登记至 `docs/PROTOCOL_CHANGES.md`。

---

## 1. 协议主体分层总览

```text
+-----------------------------------------------------------------------+
| L5  数据面承载层 (Data Plane Framing)                                  |
|     - TCP 流式透明转发 / UDP Legacy 帧 / UDP-Mux ([0x01] + 4B sid)     |
|     - TLS 1.3 内层记录: [plaintext][inner_ct=0x17|0x15|0x18][0x00...] |
|     - 发端整形: 前 N 条 tls_padding -> 后续随机化 DRS (1200..16384B)   |
+-----------------------------------------------------------------------+
| L4  加密信道控制面 (In-Channel Control & Future Capabilities)          |
|     - S->C: TIME_SYNC (10B)  [0x01][proto_ver][u64 BE server_sec]     |
|     - C->S: CIPHER_NEGO (3B) [0xFF][0xFF][aes_flag] (proto_ver==0x02) |
|     - S->C: CIPHER_ACK (2B)  [0x03][final_cipher] -> 单向 Rekey       |
|     - C->S: CAP_REQ (0xFE) / S->C: CAP_ACK (0xFD) (proto_ver>=0x03)   |
|     - C->S: CLIENT_INFO (可选) / Future Capability TLV (Class 1 扩展) |
|     - C->S: 首帧分派 (TCP 目标头 [2B len][host:port][payload] / UDP)   |
+-----------------------------------------------------------------------+
| L3  会话密钥与前向保密层 (Key Schedule & PFS)                          |
|     - HKDF-SHA256(salt = client_random || server_random [64B])        |
|     - 标准: ikm = password,            info = "mirage-session-v2"     |
|     - PFS : ikm = password || ecdh32,  info = "mirage-session-v2-pfs" |
|     - 初始 AEAD: ChaCha20-Poly1305 (c2s / s2c 域分隔), nonce u64 BE   |
+-----------------------------------------------------------------------+
| L2  预认证与伪装回落层 (Pre-Auth & Camouflage Reflection)              |
|     - 鉴权载荷藏于 ClientHello.session_id (32B 均匀随机外观)           |
|     - 鉴权通过: 注入对齐时序 + 回复真伪装站再随机化 ServerHello 模板   |
|     - 鉴权失败/超限/畸形: 透明双向反射至 camouflage_host:443 (零特征)  |
+-----------------------------------------------------------------------+
| L1  底层传输层 (Transport)                                             |
|     - 主链路: TCP fake-TLS (抗审查主力, 字节级仿真真浏览器 ClientHello)|
|     - 实验链路: QUIC Model X (UDP + 可选 Salamander 混淆 + SPKI pin)   |
+-----------------------------------------------------------------------+
```

---

## 2. 主链路（TCP fake-TLS）精确线格式

### 2.1 握手阶段（明文 TLS 1.3 外观）

1. **Client → Server：fake `ClientHello`**（`src/crypto/tls_raw.rs` / `src/crypto/hello_auth.rs`）
   - 浏览器 Profile 轮换（Chrome / Firefox / Android-Conscrypt）或 `client_hello_template` 抓取模板（`PC-009`：支持 `ArcSwap` 热重载、Chrome 110+ 每连接扩展等长洗牌、独立 GREASE、真 X25519 ECH `enc` 与 P-384 曲线点刷新；`tls_capture` 拦截 PSK/early_data/无 SNI 并支持 8192B 跨包重 peek）。
   - `client_random`（32B）：
     - 非 PFS：真随机 32B。
     - `pfs: true`：Elligator2 编码的一次性 X25519 公钥 representative（32B，torsion-dirty + 高 2 位随机化，统计学均匀不可区分，`src/crypto/pfs.rs`）。
   - `session_id`（32B 认证 token）：
     ```text
     [0..8]   random_prefix (8B 真随机)
     [8..16]  hidden_ts     = ts_u64_be XOR HMAC-SHA256(SHA256(password), random_prefix)[0..8]
     [16..32] poly1305_tag  = Poly1305(
                                key = SHA256(password || ts_u64_be || random_prefix || "mirage-token-v2"),
                                msg = ts_u64_be || client_random[32]
                              )
     ```
   - 服务端校验（`src/crypto/hello_auth.rs`）：遍历活跃凭据快照 → 还原 `ts` 核对 `|ts - local_now| <= auth_ts_tolerance_secs`（默认 60s）→ 常量时间比对 `poly1305_tag` → 分区防重放缓存 `check_and_insert`（fail-closed）→ 查用户配额与 `CredConnGuard` 并发上限。
   - **认证失败**：不落任何异常响应，立即将原始字节透明转发至 `camouflage_host:443`。

2. **Server → Client：fake `ServerHello` Flight**（`src/crypto/handshake_cache.rs`）
   - 从真实 `camouflage_host` 预抓取的 TLS 1.3 模板中按客户端 `key_share` 预发曲线首选顺序匹配选取（`PC-009`：双路交替抓取 Chrome `0x11EC` X25519MLKEM768 与 OkHttp 经典 `0x001D` 模板，确保现代 CDN 伪装站下合法连接与透明反射的 ServerHello 曲线/长度一致）。
   - 逐连接重写：`server_random`（非 PFS 为真随机 32B；`pfs: true` 为服务端 Elligator2 representative 32B）、回显客户端 `session_id`、随机化 `key_share` 公钥载荷（`X25519` 32B 或 `X25519MLKEM768` 1120B）、将伪装站多条 `0x17` 加密记录**合并为单条 `0x17` 记录**（封顶 16384B，保证书链尺寸且消除残留记录破坏首帧解密）。
   - 下发前按 `camouflage_rtt` EWMA 注入对齐延迟，使认证成功与失败回落首包 RTT 不可区分。

3. **Client → Server：`fake_client_tail`**
   - 客户端在收到伪装 ServerHello 后发送符合 TLS 1.3 外观的 `ChangeCipherSpec` + 加密 Finished 占位记录；服务端在 8s 窗口内静默消费完即进入 L3/L4 加密信道。

### 2.2 密钥派生与 AEAD 记录格式（`src/crypto/aead.rs`）

- **Master Key**：
  - `salt = client_random[32] || server_random[32]`（64B，保证双向新鲜度）
  - 非 PFS：`HKDF-SHA256(salt, ikm = password, info = "mirage-session-v2")` → 32B
  - PFS：`ecdh = X25519(my_sk, from_representative(peer_rep))`（严格校验 `was_contributory()`），`HKDF-SHA256(salt, ikm = password || ecdh, info = "mirage-session-v2-pfs")` → 32B
- **方向子密钥**：`HKDF-Expand(master, info = ("c2s" | "s2c") || cipher.hkdf_suffix())` → 32B。
  - Bootstrap 恒为 `ChaCha20-Poly1305`（`hkdf_suffix = ""`）。
  - 经 `CIPHER_NEGO` 切至 `AES-256-GCM` 后，使用非空后缀重派生子密钥，**nonce 归零**，并立即 `write_volatile` 清零 `master`（二次 rekey 强制 fail-closed 拒绝）。
- **TLS 1.3 加密记录封装**：
  ```text
  [0x17][0x03][0x03][2B ciphertext_len] + AEAD_Seal(
      nonce = [0,0,0,0 || seq_u64_be],
      aad   = 5B TLS record header,
      pt    = [payload || inner_content_type (1B) || zero_padding (0..N B)]
  )
  ```
  - `inner_content_type` 定义：
    - `0x17`：应用数据 / 控制帧
    - `0x15`：TLS Alert `close_notify`（优雅关闭）
    - `0x18`：`TARGET_UNREACHABLE`（服务端主动拒连/出站失败，带 1B 原因码：`0x01` 连接失败、`0x02` SSRF/egress 拦截、`0x03` 路由拒绝、`0x04` 上游失败；客户端据此不误罚健康节点、不重放）
  - **发端整形与分片**：
    - `tls_padding` 开启时，前 N 条记录按 `padding_scheme` 切分补尾零（抹平内层 TLS ClientHello 长度指纹）；收端恒剥尾零。
    - 后续记录走**随机化动态记录分片（DRS）**：从 `[1200..=1400]` 起步，仅在有效大块写出（`>= drs_limit/2`）时按 `[1200..=1500]` 随机爬升至 `[4096..=16384]`，空闲 `> 1s` 回落起步区。

### 2.3 L4 加密控制帧与分派（`src/proxy/mirage_server/control.rs`）

所有控制帧均在 AEAD 信道内按序交换，服务端共享 60s `first_chunk` deadline（连续空 padding 记录封顶 16 条），客户端控制帧读取超时 `8~12s` 随机抖动：

| 顺序 | 方向 | 帧名 | 精确线格式 | 触发条件 |
|---|---|---|---|---|
| 1 | S → C | `TIME_SYNC` | `[0x01][proto_ver: 0x01\|0x02\|0x03][server_unix_sec: u64 BE]`（10B） | 总是发送 |
| 2a | C → S | `CIPHER_NEGO` | `[0xFF][0xFF][aes_flag: 0\|1]`（3B） | 仅 `proto_ver == 0x02` |
| 3a | S → C | `CIPHER_ACK` | `[0x03][final_cipher: u8]`（2B） | 响应 `CIPHER_NEGO`，随后两端单向 rekey |
| 2b | C → S | `CAP_REQ` | `[0xFE][0x01][client_caps: u32 BE][tlv_len: u16 BE][TLVs]` | 仅 `proto_ver >= 0x03`（取代 2a/3a/4） |
| 3b | S → C | `CAP_ACK` | `[0xFD][0x01][agreed_caps: u32 BE][tlv_len: u16 BE][TLVs]` | 响应 `CAP_REQ`，按确定性顺序切状态 |
| 4 | C → S | `CLIENT_INFO` | 哨兵 `0xC1` + 版本载荷（`src/client_info.rs`） | `proto_ver < 0x03` 且两端 `client_info` 开启时 |
| 5 | C → S | 业务首帧分派 | 见下表 | 控制阶段结束后 |

**业务首帧分派规则**：
- **UDP Legacy**：单字节 `[0x00]` 哨兵 → 进入单流 UDP 中继。
- **UDP-Mux**（`src/proxy/udp_mux.rs`）：单字节 `[0x01]` 哨兵 → 进入多路复用 UDP 中继，后续双向帧格式：`[2B body_len][4B sid][1B ATYP(1/3/4)][ADDR][2B port][payload]`。
- **TCP Relay**：`[2B target_len (1..=512)][UTF-8 "host:port"][可选 piggyback initial_payload]`（支持跨记录流式重组；客户端空首包路径做 10ms / 16KB 首包合并，完整 TLS ClientHello 支持首响应前最多 2 次透明故障转移重放）。

---

## 3. 实验传输（QUIC Model X，`--features quic`）

> ⚠️ **安全边界**：QUIC 路径使用 `quinn` + `rustls`（ALPN=`h3`，强制 SPKI pinning，可选 Salamander UDP 混淆与源端口 ≤ 目标端口规避），但 ClientHello 仍暴露 rustls JA4-QUIC 指纹，**不具备强抗审查隐蔽性**；且当前仅承载 TCP（`WarmPool::udp_unsupported()`）。

- 复用单条 QUIC 连接承载多条双向流，**无内层 fake-TLS 与重复 AEAD**。
- 每条双向流首部：`[token: 32B (bind="mirage-quic-lean-v2")][2B target_len][UTF-8 "host:port"][可选 initial_payload]`，其后裸流透传。
- 目标不可达流重置码：`QUIC_RESET_TARGET_UNREACHABLE = 0x18`（与 TCP `inner_ct=0x18` 语义对齐）。

---

## 4. 版本兼容矩阵

| 客户端 \ 服务端 | ≤ v0.14（Gen 1） | v0.15.0 – v0.19.x / HEAD（Gen 2） |
|---|---|---|
| **≤ v0.14（Gen 1）** | ✅ 同断代内互通（注：v0.3 与 v0.4 曾断代） | ❌ 不兼容（认证失败回落伪装站） |
| **v0.15.0 – v0.19.x / HEAD（Gen 2）** | ❌ 不兼容 | ✅ 全区间双向互通（零协议断代） |

> 跨断代升级一律采用**双端口并行平滑迁移**：服务端在新端口拉起新版 → 客户端逐台切换（含 `Mirage-android` / `MirageMac`）→ 下线旧端口。

---

## 5. 协议演进与扩展规范（核心治理机制）

后续所有协议演进必须先归类，再按对应通道执行：

### 5.1 三级变更分类

| 级别 | 定义 | 示例 | 准入门槛 |
|---|---|---|---|
| **Class 0（零线协议改动）** | 仅改内部实现、调度、缓冲、发端合法分片或纯单边配置，对端无需感知 | Happy Eyeballs 竞速、DRS、`TieredBuf`、WarmPool 动态 floor、`CredConnGuard`、`ipv6_fail_closed` | 正常 PR + 单测/E2E + 记 `PROTOCOL_CHANGES.md`（若影响架构） |
| **Class 1（加密信道内能力扩展，零断代）** | 新增需两端配合的能力，完全发生在 L4 加密信道内部，明文握手零字节变化 | 协商开启 `tls_padding`、UDP-Mux v2 帧头、UDP-over-QUIC 能力位、服务端推送空闲 reap 时长 | **必须走 §5.2 标准扩展帧** + `interop-prev-release.sh` 双向验证 + 记 `PROTOCOL_CHANGES.md` |
| **Class 2（明文/预认证层断代）** | 改动 L2 认证 token 格式、KDF 或 L3 握手前密钥绑定 | 预认证口令 KDF 拉伸 + 每入站盐（H-1）、PFS 强制默认切换（H-2） | **必须立项 RFC** + 确认安全收益 > 三端同步成本 + 同步发版 `Mirage-rs`/`Mirage-android`/`MirageMac` + 双端口迁移方案 + 升级代际号（Gen 3） |

### 5.2 Class 1 标准扩展机制（`proto_ver = 0x03` 统一加密能力协商）

为避免继续用零散哨兵字节（`0xFF`、`0xC1`、`0x00`、`0x01`）堆叠导致状态机膨胀与多轮往返，自 `proto_ver = 0x03` 起，**统一采用单轮 `CAP_REQ` / `CAP_ACK` 加密内能力协商**（与 `cipher_agility` 相比零额外 RTT，且未来所有 Class 1 扩展不再升 `proto_ver`）：

1. **服务端通告与兼容守门**：
   - `TIME_SYNC` 第 2 字节广播 `proto_ver = 0x03`（由服务端 `tuning.cap_negotiation` 灰度控制；Phase 1 默认 `false`，避免现网仅认 `0x01|0x02` 的 v0.15–v0.18.0 客户端 fail-closed 拒连）。
   - `cap_negotiation` 开启（`proto_ver = 0x03`）且服务端未启用全局 `tls_padding` 时，`TIME_SYNC` 以**单条 TLS 1.3 记录随机尾零填充**发送：`[10B 帧][0x17][随机 8..=120B 尾零]`，密文记录长度随机散布于 `40..=152B`，消灭 `32B` 定长指纹（OpenGFW v0.4.3 实测 `[80, 32, 44, 35]` 控制帧定长序列）；收端 `CryptoReader` 恒剥尾零还原原 10B 帧，零协议断代。`cap_negotiation` 关闭（`0x01`/`0x02`）或全局 `tls_padding` 开启时保持原发送路径不变。
   - 新客户端无条件接受 `0x01`、`0x02` 与 `>= 0x03`；服务端收首帧仍按首字节分派（`0xFE` 进 `CAP_REQ`、`0xFF` 进旧 `CIPHER_NEGO`、`0x00..=0x02` 直进业务），确保 `probe.rs` 等跳过协商的路径无缝通过。
2. **精确帧格式（Bootstrap ChaCha20 信道内，固定 8B 头 + 有界 TLV）**：
   ```text
   CAP_REQ (C -> S): [0xFE][ver=0x01][client_caps: u32 BE][tlv_len: u16 BE][TLVs...]
   CAP_ACK (S -> C): [0xFD][ver=0x01][agreed_caps: u32 BE][tlv_len: u16 BE][TLVs...]
   TLV item        : [1B type][2B len BE][value: len bytes]
   ```
   - `tlv_len` 硬上限 `MAX_CAP_TLV_LEN = 512`（超限或截断 fail-closed）；两段精确流式读取（先收 8B 头，再收 `tlv_len` 字节），天然抗 `tls_padding` 拆包。
   - **子集与前向兼容铁律**：`agreed_caps = server_caps & client_caps`；客户端强制验证 `(agreed_caps & !client_caps) == 0`（违者 fail-closed）；双方对未知 bit 与未知 TLV type 静默跳过（仍校验 TLV 边界）。
3. **能力位与 TLV 分配**：
   - `Bit 0`（`1 << 0`）：`CAP_AES256GCM` — 两端硬件 AES 加速时单向 rekey 至 AES-256-GCM（取代旧 `CIPHER_NEGO`）。
   - `Bit 1`（`1 << 1`）：`CAP_TLS_PADDING` — 双方自动对后续数据帧开启 TLS 1.3 原生尾零整形。
   - `Bit 2`（`1 << 2`）：`CAP_IDLE_HINT` — 协商暖池空闲超时，对齐客户端 `max_age` 与服务端 `first_chunk` deadline。
   - `Bit 3`（`1 << 3`）：`CAP_UDP_FRAMED_V2`（预留）— 显式 2B UDP 控制帧头，淘汰 `0x00`/`0x01` 单字节哨兵。
   - `TLV 0x00`：`PADDING`（任意长度真随机字节）— 两端在 `MAX_CAP_TLV_LEN` 预算允许时向 `CAP_REQ` / `CAP_ACK` 追加 `16..=128B` 随机填充，随机散布控制帧密文长度、消灭定长指纹；收端按未知 TLV type 静默忽略（仍校验边界），天然前向兼容所有 `0x03` 对端。
   - `TLV 0x01`：`CLIENT_VERSION`（C → S，UTF-8 版本串 ≤ 32B，替代独立 `0xC1` 帧）。
   - `TLV 0x02`：`IDLE_REAP_SECS`（2B `u16 BE`：C 报期望值，S 钳制在 `[60..=300]` 并回传生效值，C 将 `tunnel.max_age_sec` 设为 `(effective - 30)..(effective - 10)`）。
4. **确定性状态切换顺序（发/收完 `CAP_ACK` 后，业务首帧前）**：
   1. `CAP_AES256GCM` 命中 → 双端 `rekey(Aes256Gcm)`（nonce 归零、`master` 清零）；
   2. `CAP_TLS_PADDING` 命中 → 双端开启发端 `tls_padding`（`set_padding(true)` 同时重置记录计数，确保后续业务帧完整享受全部 `DEFAULT_PAD_SCHEME` 整形槽位，不被协商前已发的 `TIME_SYNC` / `CAP_REQ` / `CAP_ACK` 记录占用）；
   3. `CAP_IDLE_HINT` + `TLV 0x02` 命中 → 服务端刷新 `deadline`、客户端调整该隧道 `max_age_sec`；
   4. `TLV 0x01` 存在 → 服务端登记客户端版本；
   5. 进入业务首帧分派。
5. **灰度与转正节奏**：Phase 1 服务端默认关 + 客户端全支持 → Phase 2 三端（`Mirage-rs` / `Mirage-android` / `MirageMac`）覆盖 ≥ 2 小版本 → Phase 3 服务端默认开。

### 5.3 动协议前强制检查清单

- [ ] 是否破坏 R1（明文 ClientHello / ServerHello / `fake_client_tail` 零新增特征）？
- [ ] 是否保持老客户端 ↔ 新服务端、新客户端 ↔ 老服务端（Class 0/1）双向互通？
- [ ] 是否同步评估 `Mirage-android` 与 `crates/mirage-apple`？
- [ ] 是否新增自动化测试并更新 `docs/PROTOCOL.md` 与 `docs/PROTOCOL_CHANGES.md`？
