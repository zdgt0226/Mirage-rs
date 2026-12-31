# Mirage-rs 协议与架构变更账本（ADR Log）

> **地位**：只记录**协议层（L1–L5）与关键架构决策**，与日常 bugfix / CLI 调整（见根目录 `CHANGELOG.md`）解耦。
> **维护规则**：每次涉及协议行为、安全边界、抗识别机制或核心数据面架构的变更，按顺序追加 `PC-xxx` 条目，标注变更级别（`Class 0 / 1 / 2`，定义见 `docs/PROTOCOL.md` §5.1）。

---

## 变更总览索引

| 编号 | 版本 | 日期 | 级别 | 标题 | 三端同步 |
|---|---|---|---|---|---|
| `PC-001` | v0.4.0 | 历史 | Class 2（断代） | 引入加密带内 `TIME_SYNC` 控制帧（10B） | 是 |
| `PC-002` | v0.7.0 | 历史 | Class 1 | 加密信道内 `cipher_agility`（ChaCha20 → AES-256-GCM 单向 Rekey） | 渐进 |
| `PC-003` | v0.9.3 | 历史 | Class 1（opt-in） | Elligator2 编码一次性 X25519 PFS | 双边开关 |
| `PC-004` | v0.15.0 | 历史 | Class 2（断代） | Gen 2 协议新鲜度重构（`client_random` 绑定 + 64B 双向盐） | 是 |
| `PC-005` | v0.16.x | 历史 | Class 0/扩展 | 实验性 QUIC Model X 传输 + SPKI Pinning + Salamander 混淆 | 可选 |
| `PC-006` | v0.18.0 | 2026-12-30 | Class 0 | 单 `0x17` 模板合并、移动网 8–12s 超时抖动与弱网四项优化 | 否（全兼容） |
| `PC-007` | v0.19.0 | 2026-12-30 | Class 0 | 低配硬件精简（Feature-gate / `TieredBuf` / 动态 WarmPool / IPv6 fail-closed / `CredConnGuard`） | 否（全兼容） |
| `PC-008` | v0.19.0 | 2026-12-31 | Class 1 | `proto_ver = 0x03` 统一加密能力协商 Phase 1 + 随机控制帧填充（消除 `[80, 32, 44, 35]` 定长指纹） | 渐进（客户端全支持 / 服务端灰度） |
| `PC-009` | v0.19.x | 2026-12-31 | Class 0 | 服务端 ML-KEM 伪装模板双路对齐 + `tls_capture`/`client_hello_template` 演进加固 | 否（全兼容） |

---

## 详细决策记录

### PC-001 — 引入加密带内 `TIME_SYNC` 控制帧
- **版本 / 级别**：v0.4.0 / `Class 2`（与 v0.3 断代）
- **动机**：解决客户端本地时钟漂移导致预认证 token 时间窗校验失败的问题，同时避免客户端通过明文 NTP/HTTP 探针校时暴露行为。
- **变更内容**：认证完成后由服务端在 AEAD 信道内主动下发 10B `TIME_SYNC` 帧 `[0x01][proto_ver][u64 BE server_sec]`；客户端据此维护 per-server 时间偏移（`src/time_sync.rs`）。
- **关联代码**：`src/proxy/mirage_server/control.rs`、`src/time_sync.rs`。

### PC-002 — 加密信道内 `cipher_agility` 算法协商
- **版本 / 级别**：v0.7.0 / `Class 1`（无断代，服务端按开关广播 `proto_ver=0x02`）
- **动机**：无 AES-NI 的 ARM/MIPS 路由器跑 ChaCha20 更快，有 AES-NI 的 x86/新 ARM64 跑 AES-256-GCM 吞吐更高。
- **变更内容**：保留 ChaCha20 为 bootstrap AEAD；服务端广播 `proto_ver=0x02` 时客户端回 `CIPHER_NEGO`（3B），服务端定案回 `CIPHER_ACK`（2B）后两端单向 rekey 并清零 `master`（二次 rekey 强制 fail-closed）。
- **关联代码**：`src/crypto/cipher.rs`、`src/crypto/aead.rs`、`src/proxy/mirage_server/control.rs`。

### PC-003 — 基于 Elligator2 的可选前向保密（PFS）
- **版本 / 级别**：v0.9.3 / `Class 1`（`pfs: true` 双边 opt-in，默认关）
- **动机**：防"先抓后解"（store-now-decrypt-later），同时不引入任何 TLS 握手明文扩展变化。
- **变更内容**：利用 `ClientHello.random` / `ServerHello.random` 交换 32B Elligator2 representative（拒绝采样 + torsion-dirty + 高 2 位随机化，消除 Legendre 曲线指纹），ECDH 共享秘密严格校验 `was_contributory()` 后混入 HKDF。
- **遗留债**：当前仍为默认关闭；待未来 Class 2 或统一版本窗口切默认开（见 H-2）。
- **关联代码**：`src/crypto/pfs.rs`、`src/crypto/aead.rs`。

### PC-004 — Gen 2 协议新鲜度与防重放重构
- **版本 / 级别**：v0.15.0 / `Class 2`（与 ≤ v0.14 彻底断代）
- **动机**：彻底消除非 PFS 模式下跨会话重放与密钥流复用风险。
- **变更内容**：
  1. `session_id` token 的 Poly1305 MAC 绑定 `client_random[32]` 与域分隔常量 `"mirage-token-v2"`；
  2. 会话主密钥 HKDF salt 改为 `client_random || server_random`（64B 双向新鲜度），info 升级为 `"mirage-session-v2"` / `"mirage-session-v2-pfs"`；
  3. 同步决定预认证口令 KDF 暂不改动（避免热路径 DoS 与频繁断代），留待下一代 Class 2 评估（离线加载期一次性拉伸方案已备于 `docs/design-p2-inchannel-capabilities.md`）。
- **关联代码**：`src/crypto/hello_auth.rs`、`src/crypto/aead.rs`。

### PC-005 — 实验性 QUIC Model X 传输
- **版本 / 级别**：v0.16.x / `Class 0`（独立 `--features quic`，不影响 TCP 主链路）
- **动机**：应对高丢包长肥管道（TCP 队头阻塞严重），提供高吞吐替代通道。
- **变更内容**：单 QUIC 连接多双向流，每流头 `[token(32B)][2B target_len][host:port]`，去内层 fake-TLS/重复 AEAD；补充 `h3` ALPN、SPKI pinning（fail-closed）、Erasure-aware CC 与可选 Salamander UDP 混淆。
- **边界声明**：rustls ClientHello 指纹裸露，**严禁当作抗强审查主链路**；当前仅承载 TCP（UDP 需回落 TCP 传输或后续 Class 1 扩展）。
- **关联代码**：`src/proxy/quic.rs`、`src/proxy/quic_obfs.rs`。

### PC-006 — 实机握手对齐、移动网超时调优与弱网四项优化
- **版本 / 级别**：v0.18.0 / `Class 0`（100% 兼容 v0.15–v0.17）
- **动机**：消除多记录 `0x17` 模板残留破坏首帧解密的实机问题、修复移动网 3s `TIME_SYNC` 超时误杀、提升 20% 丢包弱网 TTFB 与抗缓冲膨胀表现。
- **变更内容**：
  1. `handshake_cache.rs`：抽干真实伪装站多条 `0x17` 并合并为单条 `0x17`（≤16384B），修复 `X25519MLKEM768` 1120B 份额长度，合成 fallback 绝不入池；
  2. 移动网超时：`TIME_SYNC` / `CIPHER_ACK` 等待由固定 3s 改为 `8~12s` 每连接随机抖动，服务端 `consume_fake_client_tail` 放宽至 8s；
  3. 弱网四项：Happy Eyeballs v2 并发竞速拨号与 30s 胜者钉选（`resolver.rs`）、随机化 DRS `1200..16384B`（`aead.rs`）、`TCP_NOTSENT_LOWAT=16KB` + 10ms 首包合并（`net_util.rs` / `handler.rs`）、完整 TLS ClientHello 首响应前最多 2 次透明故障转移（`handler.rs`）；
  4. XDP DNS：单趟流式双 SipHash-2-4 融合，BPF 指令数压至 `1,106`（通过 Linux 6.x BPF verifier）。
- **关联测试**：`tests/test_multi_enc_pfs_padding_e2e.rs`、`scripts/interop-prev-release.sh`、实机数据见 `docs/BENCHMARKS.md`。

### PC-007 — 低性能硬件精简与抗统计指纹第一批加固
- **版本 / 级别**：v0.19.0（合入 `main`）/ `Class 0`（100% 兼容 v0.15–v0.18）
- **动机**：解决独立全局审阅暴露的低配内存压力（每连接固定 ~213KB 缓冲、默认编译重型依赖）、客户端 WarmPool 恒定保底 10 条制造的周期握手指纹、IPv6 透明旁路裸奔与单凭据并发耗尽问题。
- **变更内容**：
  1. **Feature-gate**：`boringtun`/`smoltcp` → `wg-upstream`，`reqwest` → `geo-updater`；`--no-default-features` 产出纯 headless 精简核心；`crates/mirage-apple` 依赖树同步瘦身；
  2. **阶梯缓冲 & 低配档位**：新增 `TieredBuf`（16KB 起步 → 连续 2 次满读升 64KB → `low_memory` 封顶 16KB）；`low_memory` 收紧重放缓存（5k/桶、20k 总量）与 WG socket 上限（256）；
  3. **动态 WarmPool**：低流量（`total_gets < 4` 且无等待）floor 降至 2，突发抬回 `min(10, max_size)`，`low_end` 恒 2 且空闲 `max_age` 放宽至 `120..240s`；
  4. **嗅探快路径**：transparent 默认嗅探超时 `2s → 500ms`，裸 IP 访问 `22/25/110/143/3306/5432` 直接跳过；
  5. **IPv6 fail-closed**：`tc_divert.c` `divert_cfg` 增 `ipv6_fail_closed` 位（默认 0 兼容），开启后白名单放行 ICMPv6 / `fe80::/10` / `ff00::/8` / `::1`，全球单播 `TC_ACT_SHOT`；
  6. **Per-credential 并发上限**：`tuning.max_connections_per_user`（默认 512，0=不限）+ RAII `CredConnGuard`。
- **关联代码**：`Cargo.toml`、`src/proxy/relay_buf.rs`、`src/proxy/pool.rs`、`src/proxy/tunnel.rs`、`src/proxy/sniff.rs`、`src/proxy/transparent.rs`、`ebpf-src/tc_divert.c`、`src/proxy/mirage_server/mod.rs`。

### PC-008 — `proto_ver = 0x03` 统一加密能力协商（Class 1 标准扩展 Phase 1）
- **版本 / 级别**：v0.19.0（合入 `main`）/ `Class 1`（零断代，服务端 `tuning.cap_negotiation` 灰度控制，Phase 1 默认 `false`）
- **动机**：避免继续用零散哨兵字节（`0xFF` CIPHER_NEGO、`0xC1` CLIENT_INFO、`0x00`/`0x01` UDP 哨兵）堆叠状态机与多轮往返；未来所有 Class 1 扩展（tls_padding 动态开启、空闲 reap 对齐、UDP-over-QUIC 能力位）不再升 `proto_ver`。
- **变更内容**（全部在 L4 Bootstrap ChaCha20 AEAD 加密信道内，R1 零明文指纹 —— ClientHello / ServerHello / `fake_client_tail` 一字不改）：
  1. 服务端 `tuning.cap_negotiation = true` 时 TIME_SYNC 第 2 字节广播 `proto_ver = 0x03`；收首帧仍按首字节分派（`0xFE` 进 `CAP_REQ`、`0xFF` 进旧 `CIPHER_NEGO`、`0x00..=0x02` 直进业务），`probe.rs` 等跳过协商路径无缝通过；
  2. 新帧格式：`CAP_REQ (C→S) = [0xFE][ver=0x01][client_caps: u32 BE][tlv_len: u16 BE][TLVs]`，`CAP_ACK (S→C) = [0xFD][ver=0x01][agreed_caps: u32 BE][tlv_len: u16 BE][TLVs]`；固定 8B 头 + 有界 TLV（`MAX_CAP_TLV_LEN = 512`，超限/截断 fail-closed）；TLV `0x01` = CLIENT_VERSION（UTF-8 ≤ 32B，替代独立 `0xC1` 帧），TLV `0x02` = IDLE_REAP_SECS（2B u16 BE，服务端钳制 `[60..=300]` 回传生效值）；
  3. 能力位：Bit0 `CAP_AES256GCM`（取代旧 CIPHER_NEGO 的单轮 rekey）、Bit1 `CAP_TLS_PADDING`（命中后 `CryptoWriter::set_padding` 对后续业务帧动态整形）、Bit2 `CAP_IDLE_HINT`（服务端刷新 first_chunk deadline，客户端 `max_age_sec` 严格小于生效 reap，消除 low_end 冷重建）、Bit3 `CAP_UDP_FRAMED_V2`（预留，Phase 1 不开启）；
  4. 铁律：`agreed_caps = client_caps & server_caps`；客户端强制校验 `(agreed_caps & !client_caps) == 0`（违者 fail-closed）；未知能力位与未知 TLV type 静默跳过（仍校验边界）；确定性状态切换顺序（rekey → padding → deadline/max_age → 版本登记）两端一致；
  5. 客户端**无条件支持** `0x01`/`0x02`/`>= 0x03`（`process_time_sync_frame_for` 按 proto_ver 分派 `TimeSyncMode::{Legacy, Agility, Cap}`，`0x00`/非法长度 fail-closed）；`Agility` 保留旧 CIPHER_NEGO/CIPHER_ACK 路径不动。
- **定长指纹消除（OpenGFW v0.4.3 实测修复，零协议断代）**：实测发现 `proto_ver = 0x03` 握手后紧跟 `fake_client_tail` CCS 的 4 字节流长度序列恒为定长常量 `[80, 32, 44, 35]`（fake_client_tail 80B / TIME_SYNC 32B / CAP_REQ 44B / CAP_ACK 35B），极易被针对 Mirage 的专用规则直接指纹化。消除措施（老模式 `0x01`/`0x02` 路径零改动）：
  1. `CAP_REQ` / `CAP_ACK` 在 `MAX_CAP_TLV_LEN` 预算允许时追加随机 `TLV 0x00: PADDING`（`16..=128B` 真随机字节；收端按未知 TLV type 静默忽略、仍校验边界，前向兼容所有 `0x03` 对端），随机散布控制帧密文长度；
  2. `cap_negotiation` 开启（`proto_ver = 0x03`）且服务端未启用全局 `tls_padding` 时，`TIME_SYNC` 改用单条 TLS 1.3 记录 `[10B 帧][0x17][随机 8..=120B 尾零]`（密文记录 `32B` → `40..=152B` 随机散布）；收端 `CryptoReader` 恒剥尾零还原原 10B 帧；
  3. `CryptoWriter::set_padding(true)` 动态启用（off → on）时重置 `records_sent`，确保后续业务帧（目标头 + 内层 TLS ClientHello）完整享受全部 `DEFAULT_PAD_SCHEME` 整形槽位（不被此前 `TIME_SYNC`/`CAP_REQ`/`CAP_ACK` 占用前几槽）。
- **兼容验证**：老客户端（仅认 `0x01|0x02`）↔ 老服务端（`cap_negotiation = false`）零改动互通；新客户端 ↔ 老模式服务端（`0x01`/`0x02`）无缝回落；`tests/test_cap_negotiation_e2e.rs` 覆盖三类组合 + `tests/test_cipher_agility.rs` 旧路径回归 + `src/crypto/cap.rs` 单测（编解码往返/未知位剔除/截断与非法长度 fail-closed/reap 钳制边界）。
- **灰度节奏**：Phase 1 服务端默认关 + 客户端全支持 → Phase 2 三端覆盖 ≥ 2 小版本 → Phase 3 服务端默认开（见 `docs/PROTOCOL.md` §5.2.5）。
- **关联代码**：`src/crypto/cap.rs`、`src/crypto/aead.rs`（`set_padding` 放开 `pub(crate)`）、`src/proxy/mirage_server/control.rs`、`src/proxy/pool.rs`、`src/proxy/tunnel.rs`、`src/config.rs`、`src/startup.rs`、`src/config_watcher.rs`。

### PC-009 — 服务端 ML-KEM 伪装模板双路对齐 + 客户端指纹捕获/回放演进加固
- **版本 / 级别**：v0.19.x（合入 `main`）/ `Class 0`（100% 兼容 v0.15–v0.19，零协议断代；ClientHello / ServerHello / `fake_client_tail` 线格式一字不改，仅真实伪装站模板拉取策略与本地指纹模板基建加固）
- **动机**：独立审阅发现两处高优先级抗识别漏洞：① 服务端模板池 fetch 写死只发 OkHttp CH（无 `0x11EC`），当 camouflage 站支持 ML-KEM（Cloudflare/Google/现代 CDN）时，主动探针（真 Chrome CH）经透明反射拿到 ~1210B `0x11EC` ServerHello，而合法 Mirage 客户端拿到模板池 ~122B `0x001D` 模板 → 同 IP 同 SNI 100% 可区分的 ServerHello 长度与曲线分裂；② 客户端 `tls_capture` 抓包无 PSK/SNI 门禁（易抓到含 PSK 的废模板）、大体积 ML-KEM ClientHello（~1786B）跨 TCP 拆包时单次 peek 静默失败、模板回放扩展顺序恒定（静态重放指纹）、`client_hello_template` 只能重启生效。
- **变更内容**：
  1. **服务端双路模板拉取**（`handshake_cache.rs`）：`fetch_real_server_hello` 参数化 `prefer_mlkem`（`true` 发带 `0x11EC` 的真 Chrome CH，`false` 发仅 `0x001D/P256/P384` 的 OkHttp CH）；`fetch_batch` 交替/配对拉取两路（5 条中 3 条 Chrome + 2 条 OkHttp）。camouflage 站支持 ML-KEM 时池内同时拥有 `0x11ec` 与 `0x001d` 两桶真实模板；不支持时两路均协商回 `0x001d`，行为自洽无报错。`patch_key_share` 对 `0x11EC`（1088B 均匀随机 ML-KEM ct + 32B 真 `ring` X25519 pk = 1120B）与 `0x001D`/`0x0017` 的每连接刷新逻辑不变；
  2. **`select_template` 按客户端首选顺序优先匹配**：依次遍历客户端 `key_share` (0x0033) 预发曲线顺序，优先在匹配 `offered[0]` 的模板中随机抽取，无匹配再尝试 `offered[1]` 以此类推。Chrome/FF 客户端（预发 `[0x11ec, 0x001d]`）在伪装站支持 ML-KEM 时 100% 拿到 `0x11EC` ServerHello（与真站反射行为完全一致）；OkHttp 客户端（仅预发 `[0x001d]`）绝不拿 `0x11EC`（绝不回错曲线）；RFC 8446 §4.2.8 约束（模板曲线必须在客户端预发集合内）不变；
  3. **客户端核验大体积 `0x11EC` ServerHello**：`pool::read_server_handshake` 常量 `MAX_HANDSHAKE_RECORD_LEN = 16384 + 256` 对 ~1210B ServerHello 无障碍（已补单测验证客户端正确解析 ~1210B `0x11ec` ServerHello flight）；
  4. **`tls_capture` 抓包门禁**：`parse_for_capture` 改用 `tls_parse::parse_client_hello` + `walk_extensions` 统一原语（消除手写解析偏移）：必须含合法 SNI（非空且 ≤255B）；含 `0x0029` (pre_shared_key) / `0x002a` (early_data) 拒绝并打 `info!` 提示（保持 `armed = true` 等待下一次完整新握手）；回放试跑 `build_from_template(...).is_some()` 确保抓成功即 100% 可被回放引擎接受；
  5. **拆包重 peek**：peek 缓冲扩至 8192B，首次 peek 识别为 `0x16` 且 `record_len > n`（≤8192）时在总 500ms 预算内 10ms 步进轮询重 peek，收齐完整 record；
  6. **抓包元数据自检 + 0600 原子写**：`Captured` 与 sidecar JSON 增加 `ja4`（`tls_raw::ja4`）与 `key_share_groups`（十六进制列表），日志同步打印；`write_files` 对 `<path>` 与 `<path>.json` 均 `.tmp` + `0600`（Unix）+ 原子 `rename`；
  7. **模板回放扩展洗牌**：`build_from_template` 对捕获模板扩展区等长重排（复刻 Chrome 110+ 每连接随机 JA3）：首尾 GREASE 书挡、`0x0015` padding、`0x0029`（已拦截）保持原索引位，其余普通扩展槽随机重排 —— 三层总长度与 JA4 不变、JA3 每连接自然随机；
  8. **动态字段刷新补齐**：cipher 首槽 / `supported_versions` / `supported_groups`+`key_share` 各取独立随机 GREASE（仅后者两者共享，与真 BoringSSL/Chrome 一致）；ECH `0xfe0d` `enc_len == 32` 时用真 X25519 公钥（RFC 9180 DHKEM(X25519)，MSB 恒 0）并随机化 `config_id`；`key_share` 补充 P-384 (0x0018, 97B) 合法曲线点刷新（`ring::agreement::ECDH_P384`），未知非 GREASE 曲线一次性 `warn!`（防静默重放未来新曲线静态公钥）；
  9. **自定义模板热重载**：`CUSTOM_TEMPLATE` 由 `OnceLock<Vec<u8>>` 改为 `LazyLock<ArcSwap<Option<Vec<u8>>>>`（与 `PADDING_SCHEME` 同模式），新增 `clear_custom_template`；`config_watcher.rs` 热重载同步调模板加载：新路径合法 → 原子切换免重启；读失败/非法 → `warn!` 且 fail-closed 保留旧有效模板；配置移除 `client_hello_template` → 清空回落内置轮换。
- **兼容验证**：`cargo test --lib -- crypto::tls_raw crypto::handshake_cache proxy::tls_capture proxy::pool::pool_handshake_tests`（select_template 优先级 / ~1210B `0x11ec` flight 解析 / PSK、early_data、无 SNI 拒绝 / sidecar ja4+key_share_groups / 扩展洗牌 JA4 恒定 / 独立 GREASE / ECH MSB==0 / P-384 刷新 / ArcSwap 热替换与清空）+ `tests/test_multi_enc_pfs_padding_e2e.rs`、`tests/test_cap_negotiation_e2e.rs`、`tests/test_lite_e2e.rs` 全部通过；老客户端/老服务端零改动互通（线协议未变）。
- **关联代码**：`src/crypto/handshake_cache.rs`、`src/crypto/tls_raw.rs`、`src/proxy/tls_capture.rs`、`src/proxy/pool.rs`、`src/startup.rs`、`src/config_watcher.rs`。

---

## 待评估队列（未来 Class 1 / Class 2 候选）

以下项目已在审计中识别，**尚未改动线协议**，待排期按 `docs/PROTOCOL.md` §5 流程立项：

1. ~~**Class 1**：启用 `proto_ver = 0x03` 加密能力帧，协商自动开启 `tls_padding`、`CAP_IDLE_HINT` 与 UDP-over-QUIC。~~ 已落地 Phase 1（AES rekey / `tls_padding` 动态开启 / `CAP_IDLE_HINT`），见 `PC-008`；`CAP_UDP_FRAMED_V2`（Bit3）与 UDP-over-QUIC 仍待后续 Phase。
2. **Class 2（Gen 3 候选）**：凭据加载期一次性 KDF 拉伸 + 每入站盐（修复 H-1 离线弱口令穷举）+ PFS 默认开启（修复 H-2）+ 重放摘要持久化/首跳后收紧容差（H-3）。
3. **Class 0**：多 `camouflage_host` 自动轮换 + `cam_rtt == 0` 保守延迟地板（M-1）；QUIC 服务端接入 `CredConnGuard`。
