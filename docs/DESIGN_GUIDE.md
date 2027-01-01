# Mirage-rs 总体设计指导文件（项目宪章）

> **地位**：本项目最高级别设计宪章。任何新开发者或新 AI 模型接手本仓库，须优先通读以下四件套，再动代码：
> 1. **总体设计指导**（本文）：`docs/DESIGN_GUIDE.md` — 目标、红线、模块边界与裁剪原则
> 2. **协议权威规范**：`docs/PROTOCOL.md` — 线格式、状态机、扩展与演进机制
> 3. **协议与架构变更账本**：`docs/PROTOCOL_CHANGES.md` — `PC-xxx` 决策记录（与日常 bugfix 分离）
> 4. **实测基线与验证记录**：`docs/BENCHMARKS.md` — 弱网、低配、抗探测与 eBPF 实测真值

---

## 1. 两大核心设计目标

Mirage-rs 的一切架构与取舍，必须同时服务于两根支柱：

1. **抗识别代理（Anti-Detection / Censorship Resistance）**
   - 面对被动 DPI、主动探测、重放探测与统计流量分析，主链路（TCP fake-TLS）须保持**与真实 HTTPS 浏览器/网站不可区分**。
   - 认证失败、超时、畸形包或配额耗尽，一律走真实伪装站回落（camouflage reflection），不暴露任何协议特征、错误码或时序侧信道。
2. **低性能硬件高效转发（Low-End Hardware Efficiency）**
   - 目标覆盖 **64–256MB RAM、单/双核 ARMv7/ARM64/MIPS 路由器与廉价 VPS**（常无 AES-NI / 弱 SIMD）。
   - 控制二进制体积、常驻内存、每连接缓冲、无效握手频率与热路径 CPU 拷贝，保证在低配硬件与丢包弱网下依然稳定低延迟。

---

## 2. 六条不可违背的硬红线（Invariants）

任何 PR、重构或新特性均不得违反以下红线：

| # | 红线 | 具体约束 | 校验方式 |
|---|---|---|---|
| **R1** | **零明文指纹** | 严禁在 `ClientHello`、`ServerHello`、`fake_client_tail` 或任何明文 TLS 记录头中新增自定义魔数、协议版本号或能力位。一切新能力协商**必须落在 AEAD 加密信道内**。 | `docs/PROTOCOL.md` §5、抓包与 `test_leak_guards.rs` |
| **R2** | **Fail-Closed 安全边界** | 重放缓存满桶/满总量、非法配置热重载、rekey 二次调用、低阶 Elligator2 点、SSRF 目标、超出 `max_connections_per_user`、未编译 `wg-upstream` 却配置 WG 出站——一律拒绝或保留旧状态，绝不静默降级为裸奔/放行。 | 单元测试 + `tests/test_leak_guards.rs` |
| **R3** | **时序与行为对齐** | 服务端认证成功与认证失败（伪装回落）在首包响应延迟上须通过 `camouflage_rtt` 对齐；未认证连接不得触发认证后逻辑或差异化报错；客户端 `TIME_SYNC` / 控制帧超时须带随机抖动（8–12s）且严禁倒挂于服务端。 | `src/proxy/mirage_server/handshake.rs`、`camouflage_rtt.rs` |
| **R4** | **零真实端点入库** | 严禁在源码、测试、脚本、文档或配置示例中硬编码真实服务器 IP、节点 URI、口令或密钥。一律使用 RFC 保留地址（`203.0.113.x` / `198.51.100.x` / `192.0.2.x` / `2001:db8::/32`）或保留域名（`example.com` / `.test` / `localhost`）。 | `bash scripts/check-no-real-endpoints.sh`（CI 硬门禁） |
| **R5** | **低配资源预算** | 所有全局表/缓存必须有明确容量上限（禁止无界 `HashMap`/`Vec`）；数据面热路径禁止每帧堆分配；relay 缓冲须走阶梯自适应（`TieredBuf` 16KB→64KB）并支持 `low_memory` / `low_end` 档位；重型非核心能力必须 optional feature-gate。 | `cargo check --no-default-features`、代码审查 |
| **R6** | **三端协同与协议守门** | 涉及 `Mirage-rs`、`Mirage-android`（vendored core）、`MirageMac`（`crates/mirage-apple`）互通的线协议改动，必须按 `docs/PROTOCOL.md` §5 分级走流程；跨版本互通须通过 `scripts/interop-prev-release.sh`。 | `scripts/interop-prev-release.sh`、三端发版清单 |

---

## 3. 架构分层与 Feature 矩阵

### 3.1 代码模块边界

- **密码与握手层**（`src/crypto/`）：`tls_parse.rs`（无 panic 统一解析）、`tls_raw.rs`（浏览器 CH 仿真）、`hello_auth.rs`（token 与分区防重放）、`handshake_cache.rs`（真伪装站 SH 模板池）、`pfs.rs`（Elligator2 X25519）、`aead.rs`（ChaCha20/AES-GCM、DRS、`tls_padding`、volatile 清零）、`cipher.rs`。
- **传输与数据面**（`src/proxy/`）：`mirage_server/`（握手、伪装回落、`control.rs`、`tcp_relay.rs`、`udp_relay.rs`）、`pool.rs` / `tunnel.rs`（客户端暖池）、`handler.rs`（SOCKS/HTTP/透明入站转发、首包合并、TLS ClientHello 透明故障转移）、`relay_buf.rs`（`TieredBuf`）、`resolver.rs`（Happy Eyeballs v2 竞速 + 胜者钉选 + SSRF 过滤）、`udp_mux.rs`、`splice.rs`、`quic.rs`（实验传输）。
- **路由、DNS 与内核加速**（`src/router/`、`src/dns/`、`src/ebpf/`、`ebpf-src/`）：路由规则引擎、Fake-IP 稀疏映射、XDP 极速 DNS 缓存、`tc_divert` 透明分流（支持 `ipv6_fail_closed`）。
- **外围能力**（严格可裁剪）：WebUI（`src/api/`）、WireGuard 用户态上游（`src/proxy/wg/`）、Geo 在线更新与订阅拉取（`src/router/geo_updater.rs`）。
- **零额外依赖运维 CLI**（`src/bin/mirage/`）：配置交互编辑与校验（`config_edit.rs` / `group_adjust.rs`）、初始配置生成（`init_config.rs`：唯一的配置构建入口，`install.sh` 不得再新增 bash 拼 JSON）、跨 init 系统服务管理与启动错误检索（`service.rs`，支持 systemd / OpenRC / init.d，纯 `std` 无第三方依赖）。

### 3.2 Cargo Feature 矩阵（精简与低配指南）

| Feature | 包含依赖 | 默认开启 | 适用场景 |
|---|---|---|---|
| `--no-default-features` | 纯核心（零 WebUI / 零 WG / 零 reqwest / 零 QUIC / 零 eBPF） | — | **低配路由器 / 极简 headless 服务端 / 嵌入式静态库** |
| `gui` | `axum`, `tower-http`, `async-stream` | ✅ | 内置 Web Console 看板 |
| `wg-upstream` | `boringtun`, `smoltcp` | ✅ | `upstream: wireguard` 用户态 WireGuard 链式出站 |
| `geo-updater` | `reqwest` | ✅ | 在线拉取 GeoIP/GeoSite 与订阅链接 |
| `quic` | `quinn`, `quinn-proto`, `rustls`, `rcgen`, `zeroize` | ❌（release 含） | 实验性 QUIC 传输（⚠️ 不具备抗指纹隐蔽性，仅限非强审查高丢包链路） |
| `ebpf` | `aya` | ❌（Linux 网关含） | Linux ≥ 5.10 XDP DNS + TC 透明网关 |

> **低性能硬件运行建议**：编译使用 `--no-default-features`（按需仅加 `ebpf`）；运行配置开启 `tuning.low_memory: true` 与 `tuning.low_end: true`（relay 缓冲锁 16KB、重放缓存收紧 10×、WG socket 上限 256、WarmPool floor 降至 2、空闲 `max_age` 放宽至 120–240s）。

---

## 4. 严禁误删的核心抗识别基建

以下模块在代码量或复杂度上看似"可简化"，实为抗识别命脉，**严禁在未证明等价替代前裁剪**：

1. `src/crypto/tls_raw.rs`：Chrome / Firefox / Android-Conscrypt 三浏览器 Profile 轮换与 GREASE/扩展构造。
2. `src/crypto/handshake_cache.rs`：真实伪装站 ServerHello/加密记录抓取、合并单 `0x17` 记录与逐字段再随机化模板池。
3. `src/proxy/mirage_server/camouflage_rtt.rs`：EWMA 伪装站 RTT 自校准与认证成功时序注入对齐。
4. `src/crypto/pfs.rs`：Elligator2 拒绝采样 + torsion-dirty + 高 2 位随机化 + 低阶点 `was_contributory()` 校验。
5. `src/proxy/splice.rs`：Linux 直连出站零拷贝 `splice`。
6. `tests/test_leak_guards.rs`、`proptest-regressions/`、`scripts/check-ebpf-insns.sh`、`scripts/check-no-real-endpoints.sh`：安全/回归/指令数/端点防线。

---

## 5. 文档维护与演进纪律

- **改协议 / 握手 / 帧格式 / 密钥派生** → 必须同步更新 `docs/PROTOCOL.md` 与 `docs/PROTOCOL_CHANGES.md`（新增一条 `PC-xxx`）。
- **做实机测试 / 弱网压测 / 低配基准 / eBPF 指令数调整** → 必须追加记录至 `docs/BENCHMARKS.md`（脱敏合规）。
- **日常 bugfix、CLI 改动、发版清单** → 继续记在根目录 `CHANGELOG.md`。
- **专项设计文档**：`docs/` 下保留的专项文档（如 `MACOS_DESIGN_MANUAL.md`、`api-contract.md`、`threat-model.md`、`quic-transport-design.md`、`protocol-freshness-design.md` 等）作为细分领域补充，**与核心契约冲突时一律以本四件套及当前源码为准**。
