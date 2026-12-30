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

### 3.3 `v0.18.1-dev` — 第一批精简与低配优化离线验收（2026-12-30）

- **编译矩阵**：`--no-default-features`（headless 零 `axum`/`tower-http`/`boringtun`/`smoltcp`/`reqwest`）、`--all-targets`、`--features quic`、`--features ebpf`、`--features quic,ebpf`、`crates/mirage-apple` 全部通过，`clippy -D warnings` 0 告警。
- **测试套件**：`cargo test --lib`（含 QUIC 1000 passed）、全部 20 套件、`test_lite_e2e`（10/10）、`test_multi_enc_pfs_padding_e2e`（1/1）、`test_server_routing_e2e`（1/1）、`test_quic_e2e`（5/5）全绿。
- **依赖树瘦身**：`crates/mirage-apple/Cargo.lock` 减少 1,556 行；headless 构建彻底剥离 WebUI、用户态 WG 栈与 HTTP 客户端。
- **待补实机项**：下一轮实机测试需补充 `default` vs `--no-default-features` release 二进制体积对比（MB）及 `low_memory + low_end` 100 并发 `VmRSS` 实测值。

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
