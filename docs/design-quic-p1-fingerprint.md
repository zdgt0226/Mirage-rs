# N1 设计调研：QUIC 传输 P1 字节级 ClientHello 指纹仿真立项评估

> 状态：独立技术调研与选型草案（**未改代码**）。背景源自 `docs/quic-transport-design.md` 及 `CHANGELOG.md:1934, 1994, 2014` 长期遗留的「QUIC P0/P3 实验层指纹不隐蔽，勿用于敌对网络」缺口。

---

## 1. 问题定义

当前 `transport: "quic"`（`src/proxy/quic.rs` + `third_party/quinn-proto`）已具备：
- SPKI 证书固定（`quic_pin`）、Salamander UDP 混淆（`quic_obfs`）、擦除感知拥塞控制（`quic_cc`）与流级健康/半关闭语义。

但**当未开启 `quic_obfs`（或需要伪装为标准 HTTP/3 / Chrome QUIC 流量）时**，握手暴露明显的非浏览器指纹：
1. **TLS 1.3 ClientHello（嵌套在 QUIC Initial CRYPTO 帧内）**：底层 `rustls` 不暴露扩展排列顺序、GREASE 注入、ECH GREASE、ALPS、cert_compression 等底层控制，JA4 / QUIC 指纹与 Chrome/Firefox 差异显著。
2. **QUIC Transport Parameters（TP）**：`quinn-proto` 发送的 TP 集合、顺序、初始窗口值及 GREASE TP 与主流浏览器（Chromium `quiche` / Safari / Firefox）特征不同。
3. **Initial 包填充与帧排布**：padding 尺寸分布与 PADDING 帧位置固定。

> 说明：开启 `quic_obfs`（Salamander）时整包高熵混淆可抹去明文 QUIC 头，但高熵未知 UDP 流量本身在白名单/QoS 严格网络下易被限速或阻断；P1 的目标是让**标准 QUIC 外观**达到接近真实浏览器 HTTP/3 的隐蔽性。

---

## 2. 三种技术路线横向对比

| 维度 | 方案 A：Patch `rustls` + 扩展 `third_party/quinn-proto` | 方案 B：引入 Cloudflare `quiche`（BoringSSL） | 方案 C：自定义 Rust-uTLS / `boring` crate 接管 `quinn-proto::crypto::Session` |
|---|---|---|---|
| **TLS ClientHello 仿真度** | 中~高（需维护扩展顺序/GREASE/ECH patch） | **极高**（Chromium 同源 BoringSSL + 原生 HTTP/3 TP） | 高（可精确构造 CH，但完整状态机需对标 RFC 9001） |
| **QUIC TP 仿真度** | 高（`third_party/quinn-proto` 已 vendored，直接可控） | 高（`quiche` 参数可配） | 高（复用现有 `third_party/quinn-proto`） |
| **跨平台构建复杂度** | **低**（纯 Rust，musl 静态 PIE / Android NDK 16KB / macOS Universal 零新增 C 工具链） | **高**（引入 BoringSSL + CMake + Perl/Go/NASM，交叉编译 `i686`/`armv7` musl 与 Android NDK 维护成本大） | 中（若用 `boring` 仍带 BoringSSL；若纯 Rust-uTLS 则需自维护 TLS 1.3 握手正确性） |
| **复用现有 `quic_cc` / `quic_obfs`** | **100% 复用**（保留擦除感知 CC 与 Salamander） | 需重接或放弃现有 `quinn-proto` 定制 CC | **100% 复用** |
| **安全与维护风险** | 中（跟随上游 `rustls` 升级需定期 rebase patch） | 低安全风险 / 高构建维护成本 | 纯 Rust-uTLS 安全审查面大（自写 TLS 状态机风险高） |

---

## 3. 推荐推进路径（分阶段 Gate，先 PoC 后决策）

综合 Mirage-rs 当前已 vendored `third_party/quinn-proto` 且维护 6 个 Linux 目标 + Android `.so` + macOS `.dmg` 的现实约束，建议优先按 **方案 A（最小侵入 Patch `rustls` + 扩展 `quinn-proto` TP）** 做低成本 PoC 验证；若 `rustls` patch 面过大（超过 ~600 行核心改动或触及密码状态机），再切方案 B 评估独立 feature。

### Phase 0 — 指纹基线测量（零生产改动，1~2 天）
- 用 `tshark` / `ja4` 采集当前 Chrome/Firefox HTTP/3 真实 Initial 包（ClientHello 扩展序列 + QUIC TP 列表）与当前 `mirage quic` 产出的逐字段 diff。
- 明确验收靶标：JA4 完全一致 + QUIC TP 键集合/顺序对齐 + Initial 1200B+ 填充分布对齐。

### Phase 1 — 最小 PoC（仅在 `third_party/` 与实验分支验证）
1. 在 `third_party/quinn-proto` 增加可选 `TransportParameters` 顺序/GREASE 预设（Chrome / Firefox profile）。
2. 评估给 `rustls` 客户端 `ClientHello` 注入可配置扩展顺序 + GREASE + ECH GREASE 的最小 patch 体积（不动密钥派生与证书验签）。
3. 验证 `x86_64-unknown-linux-musl`、`aarch64-linux-android`、`macos` 三类构建产物均可通过 CI。

### Phase 2 — 决策门禁
- 仅当 PoC 满足：① JA4/TP 与真实浏览器实测一致；② 6 平台交叉构建全绿；③ 安全审计确认未削弱证书 `quic_pin` 验签与密钥隔离，才决定合入主线并更新 README/CHANGELOG 解除「实验指纹」警告。
