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
| `PC-007` | v0.18.1-dev | 2026-12-30 | Class 0 | 低配硬件精简（Feature-gate / `TieredBuf` / 动态 WarmPool / IPv6 fail-closed / `CredConnGuard`） | 否（全兼容） |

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
- **版本 / 级别**：v0.18.1-dev（未发版）/ `Class 0`（100% 兼容 v0.15–v0.18）
- **动机**：解决独立全局审阅暴露的低配内存压力（每连接固定 ~213KB 缓冲、默认编译重型依赖）、客户端 WarmPool 恒定保底 10 条制造的周期握手指纹、IPv6 透明旁路裸奔与单凭据并发耗尽问题。
- **变更内容**：
  1. **Feature-gate**：`boringtun`/`smoltcp` → `wg-upstream`，`reqwest` → `geo-updater`；`--no-default-features` 产出纯 headless 精简核心；`crates/mirage-apple` 依赖树同步瘦身；
  2. **阶梯缓冲 & 低配档位**：新增 `TieredBuf`（16KB 起步 → 连续 2 次满读升 64KB → `low_memory` 封顶 16KB）；`low_memory` 收紧重放缓存（5k/桶、20k 总量）与 WG socket 上限（256）；
  3. **动态 WarmPool**：低流量（`total_gets < 4` 且无等待）floor 降至 2，突发抬回 `min(10, max_size)`，`low_end` 恒 2 且空闲 `max_age` 放宽至 `120..240s`；
  4. **嗅探快路径**：transparent 默认嗅探超时 `2s → 500ms`，裸 IP 访问 `22/25/110/143/3306/5432` 直接跳过；
  5. **IPv6 fail-closed**：`tc_divert.c` `divert_cfg` 增 `ipv6_fail_closed` 位（默认 0 兼容），开启后白名单放行 ICMPv6 / `fe80::/10` / `ff00::/8` / `::1`，全球单播 `TC_ACT_SHOT`；
  6. **Per-credential 并发上限**：`tuning.max_connections_per_user`（默认 512，0=不限）+ RAII `CredConnGuard`。
- **关联代码**：`Cargo.toml`、`src/proxy/relay_buf.rs`、`src/proxy/pool.rs`、`src/proxy/tunnel.rs`、`src/proxy/sniff.rs`、`src/proxy/transparent.rs`、`ebpf-src/tc_divert.c`、`src/proxy/mirage_server/mod.rs`。

---

## 待评估队列（未来 Class 1 / Class 2 候选）

以下项目已在审计中识别，**尚未改动线协议**，待排期按 `docs/PROTOCOL.md` §5 流程立项：

1. **Class 1**：启用 `proto_ver = 0x03` 加密能力帧，协商自动开启 `tls_padding`、`CAP_IDLE_HINT` 与 UDP-over-QUIC。
2. **Class 2（Gen 3 候选）**：凭据加载期一次性 KDF 拉伸 + 每入站盐（修复 H-1 离线弱口令穷举）+ PFS 默认开启（修复 H-2）+ 重放摘要持久化/首跳后收紧容差（H-3）。
3. **Class 0**：多 `camouflage_host` 自动轮换 + `cam_rtt == 0` 保守延迟地板（M-1）；QUIC 服务端接入 `CredConnGuard`。
