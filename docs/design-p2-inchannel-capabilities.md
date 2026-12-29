# P2-7 设计草案：加密信道内能力协商演进与协议断代边界

> 状态：设计评审草案（**未改线协议**）。前置约束来自全量 `CHANGELOG.md` 审计与 `deepseek-v4-pro` 独立复核（v0.7.0 `cipher_agility`、v0.9.3 PFS、v0.15.0 断代先例、v0.15.6 KDF 决策）。

---

## 1. 核心铁律（不可违背）

1. **零明文指纹铁律**：严禁在 `ClientHello`、`ServerHello`、`fake_client_tail` 或任何明文记录头中增加 `v2` 版本标记或能力位。一切能力协商必须**完全落在 AEAD 加密信道内部**，复用现有 `TIME_SYNC`（`src/proxy/mirage_server/control.rs`）与 `CIPHER_NEGO`/`CIPHER_ACK`/`CLIENT_INFO` 范式，确保外部被动观测与主动探测下 TLS 握手字节零变化。
2. **三端同步成本约束**：凡涉及**握手前/明文层**的破坏性变更（如认证 token KDF），必须同步升级 `Mirage-rs`（服务端/客户端）、`Mirage-android`（vendored `mirage-core`）与 `MirageMac`（`crates/mirage-apple`），且须沿用 v0.15.0 决策标准——仅在安全收益显著大于三端同步成本时才允许协议断代。

---

## 2. 现有加密信道内协商基础

当前代码已具备两段加密信道控制帧基础：

| 控制帧 | 方向 | 位置 | 现状 |
|---|---|---|---|
| `TIME_SYNC` `[0x01, proto_ver, u64 BE]`（10B） | Server → Client | `control.rs` / `pool.rs` | `proto_ver=0x01`（legacy），`0x02`（server 开启 `cipher_agility`） |
| `CIPHER_NEGO` `[0xFF, 0x02, aes_flag]`（3B） | Client → Server | `control.rs` / `pool.rs` | 仅 `proto_ver==0x02` 时发送 |
| `CIPHER_ACK` `[0x03, final_cipher]`（2B） | Server → Client | `control.rs` / `pool.rs` | 决定最终 AEAD 并单向 rekey |
| `CLIENT_INFO` | Client → Server | `src/client_info.rs` | 加密信道内版本上报 |

关键观察：**大部分「向后兼容债务」无需协议断代**，通过加密信道内能力位即可渐进解锁；真正被明文层卡死的仅「预认证 token KDF」一项。

---

## 3. 分阶段演进方案

### 阶段 A：无断代、纯加密信道能力位（推荐 v0.18 优先评估）

将 `TIME_SYNC` 后紧跟的协商扩展为带能力位掩码（`cap_bits: u16`）的加密帧（仅在服务端显式广播 `proto_ver >= 0x03` 时触发；对只认 `0x01`/`0x02` 的老客户端保持默认 `0x01`/`0x02`，零回归）：

- **Bit 0 — `CAP_TLS_PADDING`**：
  - 痛点：`tuning.tls_padding` 目前默认 `false`（单边开启会因老对端不剥末尾零字节而断连）。
  - 方案：服务端/客户端在握手后首条加密控制帧交换 `CAP_TLS_PADDING` 位，双方均置位后才在**后续数据帧**（target 及之后）开启 TLS 1.3 原生零填充；单边老客户端自动退回无填充。
  - 指纹影响：零新增明文特征；加密帧长分布更接近真实 TLS 1.3。
- **Bit 1 — `CAP_UDP_FRAMED_V2`**：
  - 痛点：当前 UDP 中继控制消息依赖 `0x00`/`0x01` 哨兵字节，扩展性弱。
  - 方案：双方置位后，UDP 隧道采用显式 2 字节帧头 `[version_flags, msg_type, ...]`，未置位仍走旧哨兵格式。
- **降级规则**：服务端默认不广播未就绪的 `proto_ver`（或按配置灰度开启），待 `Mirage-rs` / `Mirage-android` / `MirageMac` 均覆盖至少 2 个小版本后再切换默认开启。

### 阶段 B：预认证 Token KDF 升级（独立评估，绑定未来大版本断代）

- **现状与已落地缓解**：`src/crypto/hello_auth.rs` 用 `SHA256(password || ...)` 派生 Poly1305 key，被动抓包可离线字典爆破弱口令；v0.15.6（`CHANGELOG.md:417`）已明确决策「改 KDF 要动协议暂不做」，并以 `<16 字符 WARN` 与 README 安全声明缓解。
- **为何不能放进加密信道协商**：Token 在解密之前用于服务端认证（决定走真代理还是转发伪装站），因此变更 KDF 必然是断代变更。
- **服务端 DoS 权衡（关键阻塞点）**：
  - 若在**每次握手路径**现场计算 Argon2id/scrypt，攻击者发随机假 ClientHello 可直接打满服务端 CPU；
  - 且多用户模式当前对 `creds` 列表线性扫描（`O(N)`），单次昂贵 KDF 会放大 `N` 倍！
  - **正确解法**（若未来立项）：静态口令在**配置加载/热重载时**离线一次性派生 `auth_key = Argon2id(password, salt="mirage-kdf-v3" || user_id)`（耗时仅在启动时发生一次，握手热路径仍保持 O(1) 快速 MAC 校验 + 常量时间比对），即可在不引入预认证 CPU DoS 的前提下彻底提高离线字典爆破门槛。
- **立项准入条件**：需确认三端同步发版窗口，并配套 `interop` 双版本测试与 `v0.15` 同级别的迁移引导。

---

## 4. 评审检查清单（动代码前必过）

- [ ] 抓包验证 `ClientHello` / `ServerHello` / `fake_client_tail` 逐字节与现网一致（零 JA3/JA4 偏移）。
- [ ] 验证老客户端（v0.17.x）连新服务端、新客户端连老服务端双向零退化（含 `interop-prev-release.sh`）。
- [ ] 核算 `Mirage-android` 与 `MirageMac` 同步窗口，避免单端长期脱节。
