# Mirage-rs 实测基线与验证记录

> **地位**：本项目统一实测真值账本。任何涉及超时调优、吞吐优化、低配内存裁剪、抗探测对齐或 eBPF 改动，均须以本文件历史真值为基线并追加新实测记录。
> **安全铁律**：严禁记录任何真实服务器公网 IP、域名节点或口令；所有拓扑描述必须脱敏（仅用地区/架构/链路指标或 RFC 保留地址）。

---

## 1. 标准测试口径（后续实测统一对齐）

| 维度 | 核心指标 | 采集方法 |
|---|---|---|
| **公网弱网（WAN）** | 基线 ICMP RTT（min/avg/max）与丢包率；冷/热 HTTPS TTFB；空闲 2s 后首包 TTFB；满载 5MB 下载并发小包 TTFB（缓冲膨胀指标）；5MB 大文件吞吐（med/max）；E2E 失败率 | 跨洲双栈 Linux VPS 隔离目录（`/dev/shm`），非破坏性起停独立测试实例，同时测 TCP（`pfs+tls_padding`）与 QUIC |
| **低配硬件（Low-End）** | Release stripped 二进制体积（default vs `--no-default-features`）；空载与 100 并发 RSS 内存；单核弱 ARM/MIPS 吞吐 | `cargo build --release` + `size`/`ls -lh` + `/proc/<pid>/status` `VmRSS` |
| **抗探测与隐蔽性** | 畸形/拆包/重放/截断探针 0 假 ServerHello 泄露；auth-succ vs auth-fail RTT 对齐差；`ClientHello` JA4 一致性 | 离线对抗测试 + 真实伪装站抓包对比 |
| **eBPF 指令数与验证器** | 5 个 `.elf` 指令数对比 `scripts/ebpf-insns-baseline.txt`；Linux netns 真实 `BPF_PROG_LOAD` 通过 | `scripts/check-ebpf-insns.sh` + CI `eBPF netns 验证器` |

---

## 2. 关键历史实测沉淀（设计决策依据）

### 2.1 移动网 `TIME_SYNC` 超时基线（为何从 3s 调至 8–12s 抖动）
- **背景**：v0.4 遗留客户端加密控制帧等待超时固定为 `3s`。
- **实测现象**：移动蜂窝网络下基站切换 / 丢包触发 2–3 次 TCP RTO（1s + 2s + 4s = 7s）时，固定 `3s` 超时高频误杀正常握手，且固定超时时间本身构成时序特征。
- **决策落地（v0.18.0）**：客户端控制帧等待调整为 `8~12s` 每连接随机抖动（基准 10s），`probe` 对齐 10s，服务端 `consume_fake_client_tail` 放宽至 8s，彻底消除客户端早于服务端放弃的倒挂。

### 2.2 多记录 `0x17` 伪装模板实机故障（为何必须合并单条 `0x17`）
- **背景**：现代真实 TLS 1.3 伪装站（如 CDN 节点）在 ServerHello flight 中常下发多条独立 `0x17` 加密记录。
- **实测现象**：服务端原样回放多条 `0x17` 时，部分旧/新客户端只消费首条记录，残留 `0x17` 字节被后续 `CryptoReader` 当作 `TIME_SYNC` 密文读取导致首帧解密失败。
- **决策落地（v0.18.0）**：`handshake_cache.rs` 抽干伪装站全部 `0x17` 记录并合并为**单条 `0x17` 记录**（封顶 16384B），既保留真实证书链总字节分布，又实现两端零兼容断代。

---

## 3. 版本里程碑实测记录表

### 3.1 `v0.18.0` — 海外双栈弱网实机验证（2026-12-30）

- **环境与链路基线**：
  - 服务端：海外双栈 Linux VPS（Debian 11，`/dev/shm` 隔离实例，测试后全量清理，未触碰现网服务）
  - 基线链路：ICMP RTT `124.0 / 131.2 / 135.2 ms`（min/avg/max），**实测 ICMP 丢包率 20%**；Happy Eyeballs v2 在服务端自动通过 IPv6 胜出连接海外目标。
  - 验证规模：**13/13 E2E 全通**（TCP / UDP / QUIC / PFS / `tls_padding` / 抗畸形与重放探针）+ **52/52 弱网压测请求 0 失败**；服务端日志 **0 ERROR / 0 PANIC**。

| 传输模式 | 指标 | 实测值 | 结论 |
|---|---|---|---|
| **Mirage TCP** (`PFS + tls_padding + DRS + LOWAT + RaceDial + Failover`) | 冷启动首个 HTTPS TTFB | **340.3 ms** | 约 2.6× RTT，无额外探测延迟 |
| **Mirage TCP** | 热小包（10×）TTFB | min **309.9 ms** / med **525.5 ms** | 20% 丢包下无超时卡死 |
| **Mirage TCP** | 空闲 2s 后 100KB TTFB | **400.5 ms** | DRS 空闲回落至单 MSS 起步生效 |
| **Mirage TCP** | 5MB 满载下载期并发小包（5×）TTFB | med **350.1 ms** | `TCP_NOTSENT_LOWAT=16KB` 彻底抑制缓冲膨胀 |
| **Mirage TCP** | 5MB 大文件下载吞吐 | med **9.73 Mbps**（max **12.26 Mbps**） | 20% 丢包弱网稳定爬满 |
| **Mirage QUIC** (`obfs + SPKI pin + ErasureCC + Coalesce + RaceDial`) | 6× 并发突发 Total | med **584.3 ms**（559.0–604.9 ms） | 并发抖动极窄 |
| **Mirage QUIC** | 5MB 满载期并发小包（5×）TTFB | med **563.6 ms** | 无队头阻塞恶化 |
| **Mirage QUIC** | 5MB 大文件下载吞吐 | med **21.89 Mbps**（max **32.72 Mbps**） | 约为 TCP 的 **2.25×** |

### 3.2 `v0.18.0` — eBPF BPF 指令数与内核验证器基线（2026-12-30）

| BPF 程序 | 基线指令数（`scripts/ebpf-insns-baseline.txt`） | 实测验证器结果 | 备注 |
|---|---:|---|---|
| `dns_xdp` | 1,371（单趟融合后实测 **1,106**） | ✅ CI netns 1m50s 通过 | 单趟流式双 SipHash-2-4，无 verifier 状态爆炸 |
| `tc_divert` | 429 | ✅ 通过（含 v0.18.1-dev `ipv6_fail_closed` clang BPF 编译） | 无循环、无 `pkt_end` 指针算术 |
| `sockmap` | 92 | ✅ 通过 | — |
| `cgroup_connect` | 64 | ✅ 通过 | — |
| `transparent` | 32 | ✅ 通过 | — |

### 3.3 `v0.18.1-dev` — 第一批精简、低配体积/内存与 Class 1 (`proto_ver=0x03`) 公网实机验证（2026-12-30）

- **离线编译与测试矩阵**：`--no-default-features`、`--all-targets`、`--features quic`、`--features ebpf`、`--features quic,ebpf`、`crates/mirage-apple` 全部通过，`clippy -D warnings` 0 告警；`cargo test --lib`（含 QUIC 1000 passed）+ 全部 20 套件 + `test_cap_negotiation_e2e`（4/4）+ `test_lite_e2e`（10/10）+ `test_multi_enc_pfs_padding_e2e`（1/1）+ `test_server_routing_e2e`（1/1）+ `test_quic_e2e`（5/5）全绿；`crates/mirage-apple/Cargo.lock` 减少 1,556 行。
- **二进制体积实测（`x86_64-unknown-linux-musl` release stripped）**：

| 构建配置 | Stripped 字节数 | 体积 | 对比变化 |
|---|---:|---:|---|
| `default + quic`（含 WebUI / WG / reqwest / QUIC） | 22,705,832 B | **21.65 MiB** | 基线 |
| `--no-default-features`（headless 纯核心） | 12,481,448 B | **11.90 MiB** | **-45.0%（-9.75 MiB）** |

- **三节点海外 VPS 隔离实机验证（2026-12-30 ~ 2026-12-31，全部 `/dev/shm` 隔离实例，测后全量清理，0 触碰现网）**：
  - 统一测试组合：**headless 客户端（`low_memory + low_end + pfs=true + tls_padding=false`）↔ headless 服务端（`cap_negotiation=true + max_idle_reap_secs=240 + low_memory + pfs=true + tls_padding=false + client_info=false`）**。
  - **三节点一致验证结论**：全部 3 台节点双端日志均命中 `agreed_caps=0x7`（`CAP_AES256GCM | CAP_TLS_PADDING | CAP_IDLE_HINT`）、`tls_padding` 经 `CAP_ACK` 自动激活、`effective_reap=180s` 且客户端自动收敛 `max_age` 至 `158–165s`（严格 `<180s`）、`TLV_CLIENT_VERSION` 正常登记；全部 3 台 **0 业务失败、0 ERROR、0 PANIC**，旧 `proto_ver=0x01` 回落（3×3）、`mirage test` 探测（3/3）、SOCKS5 UDP DNS（3/3）及主动探测（3×3，随机垃圾/截断 `0x16` 零泄露 + 真实伪装站反射）全部通过。

| 节点样本（脱敏） | 基线 RTT / 丢包 | 服务端 RSS（空→载） | 客户端 RSS（空→载） | 冷首包 / Warm 10× med | 5MB 满载小包 5× med | 5MB 吞吐 med（max） | 协商 `max_age` / `probe` HTTP |
|---|---|---:|---:|---:|---:|---:|---|
| **VPS-A**（Debian 11, 475 MiB） | 117.3 ms / 0–20% | 8.27 → **8.91 MiB** | 10.01 → **11.23 MiB** | 307.4 ms / 457.3 ms | **345.8 ms** | 13.08 Mbps（15.80） | 165s / 106 ms ✅ |
| **VPS-B**（Debian 12, 1 vCPU AES-NI, 973 MiB） | 135.8 ms / 0% | 8.38 → **8.90 MiB** | 9.50 → **11.25 MiB** | 383.5 ms / 392.2 ms | **391.6 ms**（0 膨胀） | **26.09 Mbps**（26.72） | 158s / 143 ms ✅ |
| **VPS-C**（Debian 12, 1 vCPU AES-NI, 1463 MiB） | 172.5 ms / 0% | 7.98 → **8.88 MiB** | 9.64 → **10.98 MiB** | 454.4 ms / 445.5 ms | **456.1 ms**（+10.6 ms） | **15.64 Mbps**（19.02） | 163s / 178 ms ✅ |

- **三节点 211.5s 延长压测 + OpenGFW v0.4.3 在线内联 DPI + 27 项主动探测（2026-12-31）**：
  - **211.5s 跨 `IDLE_HINT=180s` 换血周期长测**（7 轮 × 30s，3 节点并发）：总计 **150/150 请求 0 失败**（VPS-A/B/C 各 50/50，含 99 小包 + 21×1MB + 9×5MB + 21 UDP DNS）；3 节点服务端终态 RSS 稳在 **8.80–8.98 MiB**（0 ERROR），单客户端 3 池全程 RSS `9.69 → 11.09 → 11.17 → 11.27 → 11.18 → 11.34 MiB`（零内存泄漏）；5MB med：VPS-A `9.74 Mbps`、VPS-B `26.40 Mbps`、VPS-C `18.73 Mbps`。
  - **OpenGFW v0.4.3 在线内联 NFQUEUE 拦截实测**（对测试端口开启 `block-fet` / `block-trojan` / `block-socks` / `block-ssh` 阻断规则 + 正对照观测规则，60/60 业务请求 0 失败，`ruleset_match_errors = 0`）：
    - `obs-tls-sni`（解析为真实伪装域名）：**258** 次命中
    - `obs-fet-exempt`（USENIX '23 全加密检测豁免，`ex5=true`）：**351** 次豁免，**`block-fet = 0`**（0% 检出）
    - `obs-trojan-negative`（20k 样本 TLS-in-TLS 决策树判否）：**60** 次判否，**`block-trojan = 0`**（0% 检出），`block-socks = 0`，`block-ssh = 0`
  - **三节点主动探测矩阵（9 项 × 3 节点 = 27/27 PASS）**：真实抓包 ClientHello 立即重放（全部命中防重放并反射真伪装站 `0x16`）、`session_id` / `client_random` 单比特翻转反射、Slowloris 慢速拆包反射、`record_len=0` / 截断 `0x16` / 明文 HTTP（全部 0B 零假 ServerHello 泄露）、5/5 完整 TLS 1.3 真证书握手全部通过。
  - **定长指纹修复与 OpenGFW 复测验证（已根治）**：
    - 修复前 OpenGFW `TrojanAnalyzer` 记录到 `proto_ver=0x03` 控制帧 4 字节流序列恒为常量 `[80, 32, 44, 35]`（60 次握手唯一度 `1/60`）。
    - 落地 `TLV_PADDING`（`0x00`, `16..=128B` 随机）+ `TIME_SYNC` TLS 1.3 尾零随机填充（`8..=120B`）+ `set_padding(true)` 槽位重置后，OpenGFW v0.4.3 三节点实机复测结果：**60/60 业务全通 + 27/27 主动探测全通**，`obs-tls-sni = 254`，`obs-fet-exempt = 345`（`block-fet = 0`），`obs-trojan-negative = 60`（`block-trojan = 0`），**`trojan.seq` 唯一度升至 `60/60`（100% 互异）**：`TIME_SYNC` `43..152B`（47 异值）、`CAP_REQ` `64..174B`（46 异值）、`CAP_ACK` `54..166B`（46 异值），彻底消灭定长特征。

### 3.4 `v0.18.1-dev` — 实机测试与远端 CI 问题排查记录（2026-12-30 ~ 2026-12-31）

| # | 阶段 | 暴露现象 | 根因定位 | 解决与防回归结论 |
|---|---|---|---|---|
| **T-01** | VPS-A 首次公网联调 | 客户端连接 `19443` / `19445` 全数 `SSL_ERROR_SYSCALL`，服务端持续 `auth failed` 并回落伪装站 | 本地容器与远端 VPS-A 系统时钟偏差 **132s**，超出服务端默认 `auth_ts_tolerance_secs = 60`；首跳认证不过导致 `TIME_SYNC` 无法 bootstrap | 测试服务端设 `auth_ts_tolerance_secs: 300` 后首跳即完成 `TIME_SYNC` 偏移同步；VPS-B（-4s）与 VPS-C（-26s）在默认 `±60s` 下一次通过。印证生产主机须保 NTP 同步 |
| **T-02** | VPS-A 旧 `0x01` 回落联调 | 新客户端开 `client_info: true` 连旧 `proto_ver=0x01`（`client_info: false`）服务端，服务端报 `invalid TCP target_len: 49456` | `49456 = 0xC130` 即旧 `CLIENT_INFO` 哨兵 `0xC1` + 版本首字节 `'0'`；旧 `client_info` 属双边强耦合开关，单边开即 fail-closed | 旧 `0x01` 须两端同开或同关；同时实机印证 `proto_ver=0x03` 的优势——`TLV_CLIENT_VERSION` 随 `CAP_REQ` 携带，即使服务端 `client_info: false` 也零报错正常登记 |
| **T-03** | Class 1 代码审阅 | 初版 `CAP_ACK` 拆 2 条 `send_data` 发送，客户端用 `recv_exact_control_frame` 强耦合记录边界 | 若任一实现（如 `Mirage-android`/`MirageMac`）单次 `send_data` 发整帧 `CAP_ACK`，客户端会误判 `oversized` | 改为服务端单次 `send_data(&ack)` + 客户端 `recv_cap_ack_frame` 跨记录流式重组，并补单记录/1B 碎片+空记录/尾字节 fail-closed 三重单测 |
| **T-04** | OpenGFW v0.4.3 初测 | 首轮 OpenGFW 所有 7 条规则命中均显示 `0`（含正对照规则） | OpenGFW `expr` 端口字段为 `port.dst`/`port.src`（非 `tcp.dport`），且未加正对照极易造成"0 拦截假绿" | 保留正对照规则（`obs-tls-sni` / `obs-fet-exempt` / `obs-trojan-negative`）作强制门禁；修正 `expr` 后实测命中 `258 / 351 / 60` 且 `match_errors = 0` |
| **T-05** | OpenGFW v0.4.3 深度解析 | `block-trojan = 0`，但 `obs-trojan-negative` 暴露 60 次握手的 `trojan.seq` 恒为常量 `[80, 32, 44, 35]` | `TIME_SYNC`（32B）、`CAP_REQ`（44B）、`CAP_ACK`（35B）均为定长密文记录，可被专用规则指纹化 | 落地 `TLV_PADDING` (`0x00`, 16–128B) + `TIME_SYNC` 随机尾零（8–120B）+ `set_padding` 重置；复测 60/60 唯一度 100% 且 `block-trojan = 0` |
| **T-06** | 远端 CI (`eBPF netns`) | `verify_tc_divert.sh` 失败：`Error: invalid value size 20, expected 24` | `ebpf-src/tc_divert.c` 与 `src/ebpf/tc_divert.rs` 已增 `ipv6_fail_closed: u32`（24B），但 `examples/verify_tc_divert{,_tcp,_orphan}.rs` 本地副本仍为 20B | 同步 3 个示例文件至 24B（`9790c1e`），远端 CI `eBPF netns 验证器` 5/5 全绿 |
| **T-07** | 远端 macOS CI | `mirage_tun_helper::accept_loop_bounds_concurrent_slow_clients` 在 macOS arm64 连续 2 次必现失败（Linux 恒过） | BSD/macOS 上 `accept()` 继承监听 `UnixListener` 的 `O_NONBLOCK` 标志（Linux 清除），导致 `handle_client` 读慢客户端立即 `EWOULDBLOCK` 退出并释放并发槽位 | 在 `handle_client` 入口显式 `stream.set_nonblocking(false)`（`ed25a2d`），`Build macOS Client` Universal 全绿 |

---

## 4. 新记录追加模板

```markdown
### `vX.Y.Z` — <场景简述>（YYYY-MM-DD）
- **环境与链路基线**：<架构/内存/内核/RTT/丢包，禁止真实 IP>
- **关键数据**：
  | 模式 | 指标 | 实测值 | 对比基线变化 |
  |---|---|---|---|
  | ... | ... | ... | ... |
- **异常与结论**：<0 ERROR / 暴露问题 / 调优结论>
```
