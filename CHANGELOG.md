# Changelog - Mirage-rs

## [Unreleased]

- **无协议断代**，与 v0.15.x – v0.19.0 两端 100% 互通。

### refactor(install): 配置构建层重构 + 新增 `mirage init` 子命令
- **`mirage-rs init`**（`src/bin/mirage/init_config.rs`，零新增依赖）：由二进制自身用 `serde_json` 构建 `server` / `client` / `lite-server` / `lite-client` 配置，彻底取代 `install.sh` 里 bash 字符串拼 JSON。
  - 口令 / GUI token / 入站认证仅经环境变量（`MIRAGE_INIT_PASSWORD` / `MIRAGE_INIT_GUI_TOKEN` / `MIRAGE_INIT_INBOUND_AUTH=user:pass`）传入，不进 argv；出站 / 规则 / 上游经 `--outbounds-file` / `--rules-file` / `--upstream-file` 传入并逐项校验（tag 唯一、类型合法）。
  - 写盘前走与 `mirage check` 同一套 `Config::parse_with_diagnostics` 闸门（lite 角色走 serde 校验），有问题拒绝落盘；恒 `0600` 原子写，已存在文件须 `--force` 并自动备份 `.bak`。
  - 新装服务端默认开启 `tuning.cap_negotiation`（Class 1 能力协商，`tls_padding` / AES-256-GCM / 空闲回收对齐均在加密信道内自动协商，不再写静态 `tls_padding`），默认 `block_private_targets: true`；`--profile auto` 按 `MemTotal <= 256MiB` 自动套 `low_memory` + `low_end`。
  - 8 项单测（特殊字符口令往返、tag 冲突、缺口令拒绝、网关/路由预设校验、低内存阈值等）。
- **`install.sh`**：
  - 新增配置构建层（`mirage_init_supported` / `run_mirage_init` / `write_*_config` / `verify_config_file` / `ask_uint`）：优先调用 `mirage-rs init`；二进制过旧（无 `init`）时回退为 `legacy_write_*`（已修复 GUI token 未转义）。生成后统一再跑 `mirage-rs check` 闸门，未通过须用户确认才继续注册服务。
  - 服务端部署新增「Class 1 能力协商」询问（默认开，提示需所有客户端 >= v0.19.0）；日志滚动参数改为正整数校验；代理用户名含 `:` 直接拒绝。
  - 服务注册优先使用 `mirage-rs service install`（systemd / OpenRC / init.d 统一模板 + 启动失败自动根因诊断），旧二进制或 `proxy_local` 客户端（需 resolv.conf 守护）回退脚本内置模板。
  - **交互与视觉体验重构（UI v2，参考 `pi.dev/install.sh` / `rustup`）**：
    - 渐进增强：完整 TTY 下支持方向键/数字直选菜单（带 `<TAB>` 分栏说明）、单键确认 (`y`/`n`/`Enter`)、交互后自动折叠为单行结论、下载 spinner（实时显示已用时与已下载体积）、步骤编号 `phase` (`[1/3]`)、`preflight_panel` 环境预检面板、`summary_box` 配置摘要与部署汇总，以及 `EXIT` trap 自动恢复终端光标；非交互/管道/`NO_COLOR`/`TERM=dumb`/`MIRAGE_PLAIN=1` 自动降级为无转义码纯文本，非 UTF-8 终端自动降级为 ASCII 字形。
  - `tests/install_ui_test.sh` 升级 UI v2 契约并新增 B9 配置构建层（总计 114/114 PASS）。
- **fix(service)**：`mirage service errors` 不再把 INFO 级 "configuration validation passed (no unknown fields...)" 正常行误报为错误（INFO/DEBUG/TRACE 行仅匹配强错误关键字），并补回归单测。
- 实机（Debian 12 VPS）验证：`init` 生成配置 → `check` → `service install` → `mirage test` 握手 45ms → `uninstall` 清理，全链路通过。

### feat(cli): 内置系统服务管理 (`mirage service`)
- **跨 Init 系统统一管理**（`src/bin/mirage/service.rs`、`src/bin/mirage.rs`，零新增第三方依赖）：
  - 自动探测宿主机 init 系统（优先级对齐 `install.sh`：`systemd` > `OpenRC` > `init.d` / SysV / BusyBox，支持 `--init` 显式覆写），自动发现 `install.sh` 标准名（`mirage-rs-{server,client,lite-server,lite-client,server-v15}`、`mirage-{server,client}`）及 `mirage*` 自定义服务。
  - 完整子命令：`status`（状态/PID/自启/定义与配置路径/退出码/重启次数）、`start` / `stop` / `restart`（启停后 600ms 复检，未拉起或秒崩自动触发启动错误诊断）、`enable` / `disable`、`logs [-l N] [-f]`（`journalctl` 或纯 Rust 尾部读取 + 日志轮转续追）、`install` / `uninstall`（安装前默认 `Config::parse_with_diagnostics` 校验拦截，生成对齐 `install.sh` 的 unit/脚本）。
  - **启动错误检索与根因诊断 (`mirage service errors`)**：同步做内联配置静态预检 + 扫描日志错误上下文，自动归类端口占用、配置解析/未知字段、二进制或配置路径缺失、权限/eBPF memlock、OOM（提示 `low_memory`/`low_end`）与 Rust panic 并给出排障命令。
  - 严格安全边界：纯 argv 数组调用外部命令（禁用 `sh -c`），严格校验服务名与脚本路径防注入；非 Linux 平台明确提示并通过 `cfg` 门控保持零编译告警。
- 新增 6 项 `service::tests::*` 单元测试并在 Debian 12 实机 systemd 环境完成端到端冒烟验证。

### feat(tls): 服务端 ML-KEM 伪装模板双路对齐与指纹捕获/回放加固 (`PC-009`)
- **服务端双路真实伪装站模板池**（`src/crypto/handshake_cache.rs`、`src/proxy/pool.rs`）：
  - `fetch_real_server_hello` 参数化 `prefer_mlkem`，`fetch_batch` 配对交替拉取 Chrome（含 `X25519MLKEM768` `0x11EC`）与 OkHttp（仅经典 `0x001D`/P256/P384）两路真实伪装站模板，消除现代 CDN 伪装站主动探针（~1210B `0x11EC`）与合法连接（~122B `0x001D`）的 ServerHello 长度与曲线分裂。
  - `select_template` 改为按客户端 `key_share (0x0033)` 预发顺序优先匹配（同时保持 RFC 8446 §4.2.8 曲线集合约束），客户端补充 ~1210B `0x11EC` ServerHello flight 解析单测。
- **客户端指纹捕获与回放演进加固**（`src/proxy/tls_capture.rs`、`src/crypto/tls_raw.rs`、`src/startup.rs`、`src/config_watcher.rs`）：
  - `tls_capture` 切换至 `tls_parse` 统一解析器：强制含合法 SNI、拦截 `pre_shared_key (0x0029)` / `early_data (0x002a)` 并保持 armed 等待新握手、回放前试跑 `build_from_template` 确保捕获即有效；peek 缓冲扩至 8192B 并支持 500ms 跨 TCP 拆包重 peek（覆盖 ~1786B ML-KEM ClientHello）；sidecar JSON 新增 `ja4` 与 `key_share_groups` 并以 `0600` 权限原子落盘。
  - `build_from_template` 新增 Chrome 110+ 每连接扩展等长洗牌（固定首尾 GREASE 书挡与 `0x0015` padding，保持总长与 JA4 恒定、JA3 每连接自然随机）；补齐多槽位独立 GREASE、真 X25519 ECH `enc`（RFC 9180 MSB 恒 0 + 随机 `config_id`）、P-384 (`0x0018`, 97B) 合法曲线点刷新与未知曲线一次性 `warn!`。
  - `client_hello_template` 迁至 `ArcSwap` 实现配置热重载免重启（非法模板 fail-closed 保留旧有效模板，移除字段自动回落内置浏览器轮换）。

## [v0.19.0] - 低性能硬件精简、治理四件套与 Class 1 能力协商 (`proto_ver=0x03`) (2026-12-31)

- **Phase 2 三端同步基线版本**：`Mirage-rs` 与 `MirageMac` 同步内置 `proto_ver=0x03` 客户端能力；`Mirage-android` 同步 `vendor-sync.sh` 后即可开启服务端 `tuning.cap_negotiation: true`。
- **无协议断代**，与 v0.15.x – v0.18.0 两端 100% 互通（服务端 `tuning.cap_negotiation` Phase 1 默认 `false` 灰度守门；客户端无条件支持 `0x01`/`0x02`/`>=0x03`）。

### feat(protocol): Class 1 统一加密能力协商 Phase 1 (`proto_ver=0x03`, `PC-008`)
- **单轮统一能力协商**（`src/crypto/cap.rs`、`src/proxy/mirage_server/control.rs`、`src/proxy/pool.rs`、`src/proxy/tunnel.rs`、`src/crypto/aead.rs`、`src/config.rs`）：
  - 在 L4 Bootstrap ChaCha20 加密信道内实现单轮 `CAP_REQ (0xFE)` / `CAP_ACK (0xFD)`（8B 固定头 + `cap_bits: u32 BE` + 有界 TLV `<= 512B`，严格零明文指纹），无额外 RTT 收编 `CAP_AES256GCM`（硬件 AES 单向 rekey）、`CAP_TLS_PADDING`（动态启用后续数据帧尾零整形并重置 `records_sent` 享满整套 `DEFAULT_PAD_SCHEME`）、`CAP_IDLE_HINT`（`TLV 0x02` 对齐服务端 `first_chunk` deadline 与 `low_end` 客户端 `max_age_sec`，钳制 `60..=300s`）及 `TLV 0x01` `CLIENT_VERSION`（替代独立 `0xC1` 帧）。
  - 严格 fail-closed：子集铁律 `(agreed_caps & !client_caps) == 0`、未知 bit 与未知 TLV 静默跳过、服务端 `CAP_ACK` 单次 `send_data` 发送 + 客户端 `recv_cap_ack_frame` 跨记录流式重组（记录边界无关）、禁止 `CAP_ACK` 前非法管线尾字节；`probe.rs` 跳过 `0xFE` 透传兼容。
- **消除 OpenGFW 暴露的控制帧定长指纹**：
  - `CAP_REQ` / `CAP_ACK` 追加 `TLV_PADDING`（`0x00`，`16..=128B` 真随机字节），`proto_ver=0x03` 下 `TIME_SYNC` 通过 `CryptoWriter::send_data_with_zero_pad` 追加 `8..=120B` 随机 TLS 1.3 尾零填充，彻底消灭定长 4 元组 `[80, 32, 44, 35]`（OpenGFW v0.4.3 实测 `trojan.seq` 唯一度由 `1/60` 升至 **`60/60`**，且 `block-trojan = 0` / `block-fet = 0`）。
- 新增 13 项 `crypto::cap` / `aead` 单测与 4 项端到端测试 `tests/test_cap_negotiation_e2e.rs`。

### perf,security: 低性能硬件精简与抗统计指纹第一批加固 (`PC-007`)
- **Feature-gate 与 Headless 构建**（`Cargo.toml`、`src/proxy/wg/`、`src/router/geo_updater.rs`、`src/bin/mirage.rs`）：
  - `boringtun`+`smoltcp` 迁入可选 `wg-upstream`，`reqwest` 迁入可选 `geo-updater`（`default` 保持默认全含兼容）；`--no-default-features` 产出纯 headless 精简核心（`x86_64-unknown-linux-musl` stripped 体积由 **21.65 MiB → 11.90 MiB，-45.0%**），`crates/mirage-apple/Cargo.lock` 同步瘦身 -1,556 行。
- **阶梯缓冲与低配档位**（`src/proxy/relay_buf.rs`、`src/proxy/handler.rs`、`src/proxy/mirage_server/tcp_relay.rs`、`src/crypto/hello_auth.rs`）：
  - 新增 `TieredBuf`（16KB 起步 → 连续 2 次满读升 64KB → `tuning.low_memory` 封顶 16KB）；`low_memory` 收紧重放缓存（5k/桶、20k 总量）与 WG socket 上限（256）。
- **动态 WarmPool 与 `low_end` 预设**（`src/proxy/pool.rs`、`src/proxy/tunnel.rs`）：
  - 取消写死保底 10 条：低流量/空闲自动缩容至 floor=2，突发抬升至 `min(10, max_size)`；`low_end` 恒为 2 且放宽空闲 `max_age`，压低无流量周期性握手指纹与低配 CPU 占用。
- **安全与延迟加固**：
  - Transparent 裸 IP 嗅探超时 `2s → 500ms`，对 `22/25/110/143/3306/5432` server-first 端口跳过嗅探（`src/proxy/sniff.rs`、`src/proxy/transparent.rs`）。
  - `ebpf-src/tc_divert.c` 与 `src/ebpf/tc_divert.rs` 新增 24B `DivertCfg::ipv6_fail_closed`（默认关闭兼容，开启后白名单放行 ICMPv6 / `fe80::/10` / `ff00::/8` / `::1`，全球单播 `TC_ACT_SHOT`）；同步修复 `examples/verify_tc_divert{,_tcp,_orphan}.rs` 布局。
  - 服务端新增 `tuning.max_connections_per_user`（默认 512，0=不限）与 RAII `CredConnGuard`（`src/proxy/mirage_server/mod.rs`、`handshake.rs`）。

### fix(macos): 修复 `mirage_tun_helper` BSD `O_NONBLOCK` 继承问题
- `crates/mirage-apple/src/bin/mirage_tun_helper.rs`: 在 `handle_client` 入口显式调用 `stream.set_nonblocking(false)`，修复 BSD/macOS 上 `accept()` 继承监听 `UnixListener` `O_NONBLOCK` 标志导致慢客户端立即 `EWOULDBLOCK` 退出的平台缺陷。

### docs & 实测基线
- 建立四件套核心治理文档并锚定至 `GEMINI.md` / `CLAUDE.md` / `README.md`：`docs/DESIGN_GUIDE.md`、`docs/PROTOCOL.md`、`docs/PROTOCOL_CHANGES.md`、`docs/BENCHMARKS.md`。
- **三节点海外实机长测 + OpenGFW v0.4.3 对抗汇总**（详述与排查记录见 `docs/BENCHMARKS.md`）：3 节点 211.5s 跨换血周期 **150/150 零失败**，服务端满载 RSS 稳在 **8.80–8.98 MiB**，客户端 3 池全程 RSS **9.69–11.34 MiB**（零泄漏），5MB 吞吐达 **26.4–27.5 Mbps** 且满载零缓冲膨胀；OpenGFW 在线内联 DPI 实测 `block-fet = 0`（345 豁免）、`block-trojan = 0`（60/60 互异序列）、27/27 主动探测全过。

## [v0.18.0] - 弱网专项优化、深度审计 P0–P2 加固与实机握手对齐 (2026-12-30)

- **无协议断代**, 与 v0.17.x 及更早版本两端互通 (实机远端 Linux 双栈 VPS 隔离部署与公网 TCP/UDP/QUIC/抗探测 13/13 E2E + 52/52 弱网压测 0 失败)。

### perf,feat: 弱网专项优化与实机验证 (2026-12-30)

- **服务端并发竞速拨号与胜者钉选** (`src/proxy/resolver.rs`):
  - `connect_smart_filtered` 域名出站由串行逐 IP 改为 Happy Eyeballs v2 并发竞速 (`race_connect_candidates`, 单次并发上限 8), 首个连上即胜出, 败者连接通过 `abort_socket` 发 RST 立即回收; 严格保留 SSRF `filter` 与 `P1-07` `resolved_ip` 钉选。
  - 胜者 IP 钉选 30s (`WINNER_PIN_TTL`), 下次先独跑 250ms (`PIN_ATTEMPT_DELAY`), 早败或超时立即解除钉选并全量并发竞速; DNS 缓存过期 (未超 `DNS_STALE_CAP`) 时乐观复用旧 IP 竞速并单飞后台刷新。
- **随机化动态记录分片 (DRS)** (`src/crypto/aead.rs`):
  - 保留前 N 条 `tls_padding` 整形不变; 之后由单 MSS 附近 `[1200..=1400]` 随机起步, 仅有效大块写出 (`>= drs_limit/2`) 才按 `[1200..=1500]` 随机爬升至 `[4096..=16384]` 满速区, 静默 `> 1s` 回落小帧, 降低弱网丢包队头阻塞与 TTFB 且无固定长度尖峰。
- **`TCP_NOTSENT_LOWAT=16KB` 与首包合并** (`src/net_util.rs`, `src/proxy/pool.rs`, `src/proxy/mirage_server/handshake.rs`, `src/proxy/handler.rs`):
  - 客户端与服务端认证后 TCP 隧道设置 `TCP_NOTSENT_LOWAT = 16384` (Linux/Android/macOS/iOS best-effort), 抑制下载方向内核缓冲膨胀 (不触碰服务端未认证伪装回源)。
  - 新增 `coalesce_initial_payload` (上限 10ms / 16KB): SOCKS5 等空 `initial_payload` 路径合并应用首包与目标头单帧发出 (TCP 与 QUIC 均生效), `server-first` 协议至多 10ms 后照常发出。
- **客户端 TLS ClientHello 透明故障转移** (`src/proxy/handler.rs`):
  - 严格校验完整 TLS ClientHello 记录 (`0x16 0x03 .. HandshakeType=0x01` 且完整收齐、`<= 64KB`), 首响应前遇半死池连接断连或静默超时 (8s, 末次不截断) 自动换新隧道重放目标头 + ClientHello (最多 2 次重放); 收到 `close_notify`、`target_unreachable` 或非 TLS 明文流绝不重放。
- **海外双栈弱网实机数据** (基线 RTT `124.0/131.2/135.2 ms`, 实测 ICMP 20% 丢包, 13/13 E2E + 52/52 压测 0 失败):
  - **Mirage TCP (`PFS+padding+DRS+LOWAT+RaceDial+Failover`)**: 冷启动首个 HTTPS TTFB **340.3 ms**; 热小包 (10x) TTFB min **309.9 ms** / med **525.5 ms**; 空闲 2s 后 100KB TTFB **400.5 ms**; 5MB 下载满载期并发小包 (5x) med **350.1 ms** (无缓冲膨胀); 5MB 大下载 med **9.73 Mbps** (max **12.26 Mbps**)。
  - **Mirage QUIC (`obfs+pin+ErasureCC+Coalesce+RaceDial`)**: 6x 并发突发 Total med **584.3 ms** (559.0~604.9 ms); 5MB 满载期小包 med **563.6 ms**; 5MB 大下载 med **21.89 Mbps** (max **32.72 Mbps**, 2.25× TCP)。

### security,fix: 深度审计 P0–P2 修复与实机握手对齐 (2026-12-30)

- **抗探测与伪装握手 (P0-01 / P0-02 / P0-03)**:
  - `mirage_server/handshake.rs`: 认证前限流槽 (`UNAUTH_CONNS` / `IpSlotGuard`) 提前至 `UNAUTH_RATE_PACE` 休眠前获取; 拆包/畸形 `record_len=0`/截断 `0x16` 探针不泄假 ServerHello 且无死锁。
  - `crypto/handshake_cache.rs`: 抽干伪装站完整多条 `0x17` 加密记录并**合并为单条 `0x17` 记录** (封顶 16384B, 既保留真实证书链尺寸, 又消除实机暴露的多 `0x17` 残留字节破坏 `TIME_SYNC` 首帧解密问题, 100% 兼容新旧客户端); 合成 fallback 绝不入池; 模板选择按客户端预发 `key_share (0x0033)` 曲线匹配; 修正 ServerHello `X25519MLKEM768 (0x11ec)` 密钥份额长度 `1120B` (`1088B ct + 32B X25519`) 与刷新逻辑。
  - `crypto/tls_parse.rs`: 新建统一无 panic (`checked_add` + `.get()`) 的 TLS 记录 / ClientHello / ServerHello / 扩展解析器并补 2,400 组确定性对抗模糊测试, 替换 `handshake_cache.rs`、`tls_raw.rs`、`mirage_server/handshake.rs` 三处手写偏移。
- **协议、密钥与数据面加固**:
  - `proxy/pool.rs` / `proxy/probe.rs` / `mirage_server/handshake.rs`: 抽出共享原语 `perform_fake_tls_handshake` 消除 `probe.rs` 握手分叉, `probe_mirage` 及全部 4 处调用方 (`mirage test` / `import --test` / `config` / `mirage-apple`) 完整透传 `pfs` 与 `server_key`。
  - **移动网 `TIME_SYNC` / `CIPHER_ACK` / tail 超时调优**: 客户端加密控制帧等待超时从 v0.4 遗留 `3s` 调至 `8~12s` 每连接抖动 (基准 `10s`, 消除固定超时指纹并覆盖 3 次 TCP RTO + 基站切换抖动); `probe` `auth_wait` 对齐 `10s`; 服务端认证后 `consume_fake_client_tail` 由 `5s` 放宽至 `8s` (杜绝客户端先于服务端放弃的倒挂)。
  - `proxy/mod.rs`: 抽出单层展平 `write_timeout` / `lock_write_timeout` 与 `#[must_use] IdleOutcome` / `idle_read_timeout` 组合子, 收拢 `tcp_relay`、`mirage_server/udp_relay`、`udp_relay`、`transparent_udp` 重复超时逻辑, 修复此前嵌套 `Result` 吞写错与 `Err(Elapsed) => continue` 问题。
  - `proxy/shadowsocks.rs` / `proxy/quic.rs`: 敏感密钥缓冲改用 `zeroize` / volatile 清零; 修复 `SsWriter::into_inner` 缓冲泄露与原子重放登记; `quic` 缓冲配置限幅 `1..=256MB` 并清零 PEM。
  - `proxy/udp_relay.rs` / `proxy/transparent_udp.rs` / `proxy/wg/`: SOCKS5 UDP ASSOCIATE 绑定收敛回环 (`127.0.0.1`); 修复 Fake-IP 经 Mirage UDP 转发域名泄露与回包改写; 修复 `DnsHijackPermit` 零计数键泄漏; 加固 WireGuard DNS 标签边界与锁序。
- **DNS、eBPF、WebUI 与配置/热重载**:
  - `dns/fake_ip.rs` / `dns/server.rs`: `/8` 128 MiB 稠密时间戳数组改为 `ip_to_domain` 内稀疏 `(String, AtomicU64)`; 拒控制字符并守卫 `0.0.0.0` 哨兵; 全死出站组返回 `SERVFAIL`。
  - `ebpf-src/{dns_xdp,tc_divert}.c` / `src/ebpf/mod.rs`: C 侧 SipHash ASCII 转小写、去 `#pragma unroll` (`dns_xdp.elf` 由 26,819 压降至 **1,371** 条 BPF 指令, `tc_divert.elf` 429 条)、非零 `DnsSeed` 校验与静态边界检查。
  - `api/` / `config.rs` / `config_watcher.rs` / `crates/mirage-apple`: WebUI Cookie 认证 (`303` + `HttpOnly; SameSite=Strict` + `Referrer-Policy: no-referrer`)、`trusted_proxies` XFF 防伪造限流、热重载非法配置 `fail-closed` 保留旧状态、`mirage_tun_helper` 权限与并发收口。
- **工程化、测试与运维门禁 (P0 / P1 / P2)**:
  - 新增离线全链路 E2E `tests/test_multi_enc_pfs_padding_e2e.rs` (多记录 `0x17` Mock 伪装站 + `pfs=true` + `tls_padding=true` + TCP/UDP); `scripts/interop-prev-release.sh` 新增 Phase 2 跨版本 `pfs + tls_padding + SOCKS5 UDP` 校验。
  - 新增独立 eBPF 指令数回归相对门禁 `scripts/check-ebpf-insns.sh` + `scripts/ebpf-insns-baseline.txt` (已接入 `build.yml` 与 `ci-local.sh`); `scripts/ci-local.sh` 补齐端点门禁、`clippy`、`quic`、`install_ui_test` 与 `mirage-apple`。
  - `time_sync.rs` / `handshake_cache.rs` / `hello_auth.rs`: 补齐 `TimeOffsetStore` / `HostCacheRegistry` / 显式时钟校验等最小可注入测试接缝。
  - `install.sh` + `tests/install_ui_test.sh`: 新增安装/更新前磁盘剩余空间检查 (`<64MB` 拦截, `<256MB` 告警) 与 systemd `journald` `SystemMaxUse=200M` 建议 (84/84 PASS); `.github/workflows/release.yml` 新增 ELF 硬化门禁 (musl 无 `PT_INTERP` + 64 位 PIE / Full RELRO / NX)。
  - 新增设计评审草案: `docs/design-p2-inchannel-capabilities.md` (P2-7 加密信道内能力协商) 与 `docs/design-quic-p1-fingerprint.md` (N1 QUIC P1 指纹仿真)。

## [v0.17.13] - 全局深度审计安全/协议/双栈/eBPF 加固 (2026-12-27)

- **无协议断代**, 与 v0.17.x 及更早版本两端互通。

### security,fix: 全局审计 P0–P3 批量加固 (2026-12-27)

- **安全与鉴权边界 (P0/P1)**:
  - `mirage_tun_helper`: 消除固定明文 session token 与环境变量密码传递风险, 改为 `/dev/urandom` 生成 64 位随机十六进制会话令牌 (fail-closed) 与受限长度行读取; `start_tun` 在完整数据面就绪前保持 fail-closed。
  - WebUI API: 修复非回环监听 CORS 通配符风险 (`cors_origins` 显式校验)、SSE/WS 连接数上限与 `x-forwarded-for` 信任边界、按 IP 限流防爆破。
  - `mirage_server`: 客户端 `server_random` / token 校验与重放防护加固; 握手模板抓取消除未校验重定向/SSRF 风险; `NodeUri` / `Config` 密码字段 `Debug` 脱敏。
  - `aead` / `pfs`: 敏感密钥派生缓冲区与 `CryptoWriter` / `CryptoReader` 落盘/析构前 `write_volatile` + `SeqCst` 内存清零。
- **协议与传输正确性 (P1/P2)**:
  - 每服务器 `time_sync` 时钟偏移隔离 (上限 512 节点), 多节点切换/探测不再互相污染时钟偏移。
  - `TIME_SYNC` (10B) 与 `CIPHER_ACK` (2B) 控制帧改用 `recv_exact_control_frame` 跨记录流式重组, 兼容 `tls_padding` 拆包与前导空记录。
  - `MirageStream` / `SsStream`: 零 `unsafe` `DualWaker` 修复跨任务 `tokio::io::split` 写方 waker 被窃死锁; `poll_shutdown` 真正发送幂等 TLS `close_notify`。
  - 双栈与入站/出站加固: `socks5` / `mixed` / `ss_inbound` / `udp_relay` / `internal_socks` / `resolver` / `quic` / `wg` / `shadowsocks` 地址族匹配、IPv6 端口拼接与并发连接上限。
- **eBPF 与路由/热重载 (P1/P2)**:
  - `ebpf-src/{dns_xdp,sockmap,tc_divert}.c`: 指针边界校验与解析健壮性加固。
  - **域名规则大小写与尾点绕过**: 域名规则 (`domain_suffix` / `domain_keyword` / `domain_regex` 及 geosite 规则) 统一归一化 (转小写、去 FQDN 尾点), 正则编译加 `(?i:)`。
  - **urltest / fallback / load_balance**: urltest 全死回退首个成员, fallback / load_balance 优先跳过被罚分成员; 网络变更立即唤醒探测; 热重载检测出站配置变更并告警。

## [v0.17.12] - 配置诊断提示在日志中改为英文 (2026-11-09)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。

### chore(log): 配置诊断提示在日志中改为英文 (2026-11-08)

- 启动 / 热重载写进日志的配置检查提示改为英文 (纯 ASCII); `mirage check` 命令行与控制台仍显示中文。

## [v0.17.11] - 多模型审计修复 (2026-11-08)

- **无协议断代**, 与 v0.17.x 及更早版本两端互通: QUIC 路由拒绝的新错误码 0x18 老客户端 (含 Android) 照旧视为失败。发版前实机 (117 ↔ hldk / 本机) 全过。

### fix(relay,quic): 多模型审计修复 (2026-11-08)

- **QUIC 节点不再因服务端路由拒绝被误罚**: 服务端 QUIC 流命中路由拒绝或 QUIC 暂不支持的上游时, 改用专用错误码 0x18 重置流 (原为 0); 新客户端识别后按"目标不可达"处理, 不计节点失败。老客户端照旧视为失败 (兼容)。服务端连目标失败的 QUIC 流仍正常结束 (不变)。
- **服务端上游故障仍计节点失败**: "目标不可达"原因为服务端 SS / WG 上游故障 (0x04) 时, 客户端照常计入节点真实失败; 连接失败 / 出口被禁止 / 路由拒绝仍不计。
- **目标不可达一律给本地应用 RST**: 原先本地先半关闭 (发完请求即 FIN) 时会给应用 FIN, 应用误以为是正常的空响应。
- **服务端首包写目标失败也发"目标不可达"**: 直连 / SS / WG 三条路径, 原先直接断开会被客户端记为节点失败。配额超限 / 凭据吊销仍直接断开。
- **半关闭收尾计时写成功后也刷新**: 原先只在读到数据时刷新, 本地应用暂停读导致的写阻塞时间会被算作空闲。
- **Mirage TCP 与 WG 出站首包计入流量统计** (与 QUIC / SS 一致)。

## [v0.17.10] - 服务端半关闭收尾 / 日志改英文 (2026-11-08)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。⚠️ 运行时日志改为英文, 按中文关键字匹配日志的脚本需改用英文关键字。

### test(e2e): 修复 e2e 测试偶发失败 (2026-11-08)

- 全量并行时偶发失败的根因: 取空闲端口后立即释放, 连取两次可能拿到同一端口 (客户端 SOCKS 撞上服务端端口); 固定 sleep 等启动; 伪装站用真实域名启动时抓外网模板拖慢时序; 配置文件写仓库根目录并发互相覆盖、失败时残留。
- 新增 `tests/common`: 同时持有 n 个监听器分配互不相同的端口、轮询端口就绪 (最多 10s) 替代固定 sleep、每测试独立临时目录自动清理、子进程守卫; 写死端口全部改为动态分配。除 `test_tls_fingerprint` (本身测真实指纹) 外测试不再访问外网 (伪装站改 `camouflage.test`)。仅改测试代码, 连续 5 轮全量通过。

### chore(log): 运行时日志与错误文本改为英文 (2026-11-07)

- **日志全部英文 + 纯 ASCII**: 部分系统 / 终端 / 日志采集不是 UTF-8 时中文日志会乱码。约 500 处日志宏 (error / warn / info / debug / trace) 与会写进日志的错误文本 (anyhow / bail / context / io::Error) 改为英文, 且只含 ASCII 字符 (箭头、破折号、± 等也换成 ASCII)。`mirage check` 的检查提示与 `mirage config` 等命令行交互界面保持中文。若有脚本按中文日志关键字匹配 (如 grep "降级"), 需改用英文关键字。

### fix(server,outbounds): 服务端 TCP relay 半关闭收尾 + 出站组无可用成员日志 (2026-11-07)

- **服务端 TCP relay 半关闭收尾 30s**: 服务端上游先结束后, 客户端 30s 不关隧道即断开, 原等 1800s; 对 v0.17.9 之前不做收尾的老客户端尤其有用。直连 / SS 上游 / WG 上游三条路径都生效; close_notify / FIN / RST 规则不变。
- **出站组无可用成员时日志明确**: 出站组 (urltest / fallback / selector / load_balance) 所有成员全部判死时, TCP 日志由误导的 `Unexpected leaf type "proxy" ... dropping` 改为 `outbound group `X` has no available member (all dead)`; UDP / DNS 路径同样改清楚, 用 debug 级避免逐包刷屏。行为不变 (仍丢弃该连接)。

## [v0.17.9] - 半关闭收尾 30s / QUIC 节点健康统计 / 服务端报告目标不可达 (2026-11-07)

- **无协议变更 (向后兼容)**: 新增的"目标不可达"控制记录老客户端 (含 Android) 视为错误, 行为同前; 新客户端连老服务端照常。与 v0.17.x 及更早版本两端互通。

### fix(protocol): 目标不可达信号偶发丢失 (2026-11-06)

- **服务端发"目标不可达"后按正常顺序收尾**: 原先发完记录立即断开, 客户端在目标头后发来的请求数据未被读走, 内核回 RST 而非 FIN, RST 先到时客户端缓冲里的记录被丢弃 —— 实机约 1/3 丢失, 仍会误罚节点。现发记录后先关写方向 (FIN), 读掉客户端残余数据直到其关闭 (最多 5s) 再断开; 实机 30/30 送达。

### feat(protocol): 服务端报告目标不可达 (2026-11-06)

- **服务端报告目标不可达**: 服务端连目标失败时发一条经认证的"目标不可达"记录 (与 close_notify 等长, 线上外观与正常关闭一致), 新客户端据此不再把目标故障记为节点故障; 老客户端 (含 Android) 视为错误, 行为与之前相同; 新客户端连老服务端也照常, 无需同时升级 (非协议断代)。原因码: 连接失败 / 出口被禁止 / 服务端路由拒绝 / 上游 (SS / WG) 失败。QUIC 路径无需此信号 (服务端连目标失败时流正常结束, 本就不计失败)。

### fix(quic): QUIC 流半关闭收尾 + 节点健康统计 (2026-11-05)

- **QUIC 流半关闭收尾 30s (客户端与服务端)**: 一方向结束后 (一端 finish), 剩余方向连续 30s 无数据即关, 原要等 1800s; 截断 / 异常时 RST、reset 语义不变。服务端每 10s 检查一次, 实际 30~40s 关; 活跃时间改为毫秒精度。
- **QUIC 节点参与真实连接失败降级与变慢补测**: 原只对 TCP 节点生效。开流失败、写目标头失败、下行 0 字节且流异常中断记失败; 下行首字节记成功并判是否变慢。服务端连不上目标时 QUIC 流是正常结束 (非异常), 不计入失败, 不会因目标坏而误罚节点。

### fix(relay,outbounds): 遗留问题修复 (2026-11-05)

- **Mirage TCP 隧道半关闭收尾 30s (客户端)**: 一方向结束后 (本地 EOF 发 close_notify, 或收到服务端 close_notify), 剩余方向连续 30s 无数据即关, 原要等 1800s; 有数据持续流动不受影响, 截断判定与 close_notify 语义不变。对侧未结束时不做周期轮询, 无额外唤醒。
- **标记活动只取一次时间**: 出站组 / 链式出站标记真实流量活动时, 顶层取一次时间往下传, 不再每个成员各取一次。
- **SS 入站首包载荷计入上行字节**: 首块附带的初始数据计入上行字节数。
- **出站组 `outbounds` 写错键名有提示**: 组成员为空时, 若组里有未知字段, 在提示中列出, 如写成 `outbound` 会提示 "是否想写 `outbounds`?" (原只报组为空)。

## [v0.17.8] - 多模型审计修复 / 出站组 filter 遗留问题 (2026-11-05)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。

### fix(config,cli): 出站组 filter 遗留问题 (2026-11-05)

- **check 能查出 filter/显式成员与 underlying 形成的循环引用**: 针对 Mirage/Shadowsocks 出站的 `underlying` 底层代理与出站组显式或 `filter` 匹配展开后构成的循环引用链路（如叶子底层指向组、组通过 filter 或显式包含该叶子，或跨多跳环），在 `semantic_issues` 配置校验阶段使用 DFS 三色环检测直接发现并报告包含 tag 路径及 filter 触发关系的 issue，避免原实现 check 阶段通过而仅在启动或热重载时失败报错的问题。
- **命令行列表/删除/自动建组认 filter 匹配的成员**: CLI 配置管理全面支持出站组 `filter` 动态匹配成员。`list` 显示出站节点所属组时包含经 filter 匹配入组的信息；`delete` 校验节点引用时仅被 filter 匹配的成员视为非阻塞引用且删除后自动退出该组，删除节点不破坏出站组 JSON 配置；`group_adjust` 自动建组在判断节点是否已入组时正确识别 filter 匹配成员。

### fix(outbounds,relay): 多模型审计修复 (2026-11-05)

- **罚分到期后失败计数清零**: 修复节点 300s 罚分到期后未重置真实失败计数与近期失败目标列表、导致到期后遭遇 1 次新目标失败即被重罚 300s 的问题。到期后首次失败前先重置失败计数与目标历史，重新按跨 3 个不同目标累积判定。
- **统一出站接口真实流量保活与链式传递**: 新增 `connect_active` 接口，使 Shadowsocks 入站接入的真实流量能正确激活出站节点与底层组的活跃时间；`mark_active` 支持链式传递至 Shadowsocks 和 Mirage 的 `underlying` 底层组；保留内部流程（如 geo 下载、订阅刷新、底层建连）使用普通 `connect`，避免内部通信造成虚假保活。
- **Shadowsocks 出站写半程关闭 (FIN)**: 修复 `SsStream::poll_shutdown` 仅 flush 未关闭底层写半程、导致客户端半关闭后服务端收不到 FIN 并一直挂起到 30s drain 超时的问题。在 flush 完成后对底层 writer 执行 `poll_shutdown` 发送 FIN，并保证幂等。
- **真实连接成功与 TTFB 判定时机提前至首字节**: 修复原实现在长连接彻底关闭后才记录真实成功与 TTFB 判慢、导致成功挡不住连续失败且长连接慢信号易被快短连接冲掉的问题。提前至下行收到首字节时单次获取写锁立即记录成功与 TTFB 判慢，连接关闭后仅保留 0 字节错误退出分支。
- **空闲暂停恢复后快速补测与获取隧道失败惩罚**: 探测从空闲暂停恢复后采用 2s 短间隔连续探测（最多 3 轮），直至节点健康状态确定（连续失败 3 次判死或连续成功 2 次判活）再切回正常探测周期，大幅缩短恢复后的切走/恢复延迟；Mirage 分支在 `pool.get()` 失败时立即计一次真实失败并按规则触发罚分。
- **配置导出保留仅含 filter 的出站组**: 修复 `mirage-rs export` 在组仅配置 `filter` 正则而未配置显式 `outbounds` 成员时误将该组丢弃的问题。支持通过 `filter` 匹配已导出叶子代理节点并将该组保留在导出配置中，非法正则视为不匹配。
- **RTT 测速类型遵守变慢下限**: 修复 `test_type = "rtt"` 绕过 `PoolStats` 变慢下限（slow_floor）的问题。Mirage 节点在 slow_floor 生效期间读取 RTT 时返回 `max(rtt, floor.rtt)`，确保基于 TCP RTT 选路时同样尊重变慢惩罚。
- *已知限制*: `transport=quic` 的节点不参与真实失败降级与变慢补测；服务端连目标失败与节点故障客户端暂无法区分 (需协议支持), 靠"跨 3 个不同目标 + 首字节即记成功"降低误罚。

## [v0.17.7] - 出站组按节点名过滤 / WG·SS relay 补超时 (2026-11-05)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。

### fix(relay): WG/SS 出站与 SS 入站 TCP relay 补超时 (2026-11-05)

- **补齐空闲与排空超时 (参考 honk)**: 修复客户端 WG 出站、客户端 SS 出站及服务端 SS 入站因裸 `copy_bidirectional` 或裸 loop 缺乏超时导致对端崩溃/丢状态/不关闭时协程与 FD 永久泄漏的问题。
- **整体空闲超时与半关闭守望**: 整体双向共同静默超时对齐 `relay_idle` (默认 1800s); 一方向正常 EOF 结束后对另一端写半程执行 shutdown (传递 FIN 半关闭), 剩余方向进入 drain 排空守望 (连续 30s 无字节进展即双向关闭, 测试环境 500ms); 剩余方向若有数据持续流动则不断重置计时器, 不打断合法的长时间单向慢速大传输。
- **SS 入站传递半关闭**: 服务端 SS 入站下行读到目标 EOF 后取出底层写半程执行 shutdown, 正确向客户端传递 TCP 结束语义。

### feat(outbounds): 出站组按节点名正则过滤 (2026-11-04)

- **出站组节点名正则过滤 (参考 dae)**: 出站组 (`urltest` / `fallback` / `selector` / `load_balance`) 新增可选字段 `filter` (正则字符串), 并在配置 `filter` 时允许省略 `outbounds`。
- **合并顺序与去重**: 组成员计算结果为显式 `outbounds` (保持原顺序) + 按配置中出站声明顺序追加 tag 匹配 `filter` 的节点; 自动去重 (已在显式列表中的不再追加), 且绝不包含组自身的 tag。
- **只匹配叶子代理节点**: `filter` 仅匹配叶子代理节点 (`Mirage` / `Wireguard` / `Shadowsocks`), 不匹配 `Direct` / `Block` 或其它出站组, 避免组嵌套与自引用环。
- **校验与容错**: check 阶段非法正则直接报错 (`semantic_issues`), filter 无匹配且显式成员亦为空时提示 `(filter 未匹配到任何节点)`; 运行时若遇非法正则记录 warn 告警并退回仅使用显式成员, 避免阻断网关启动; 启动时记录 filter 额外加入的节点数。
- **配置持久化保护**: 过滤仅在运行时建组与校验时动态展开, 不改写配置本身, 避免 `format` 或 `config` 回写文件时固化展开列表。

## [v0.17.6] - urltest 真实失败降级 / 变慢补测 / 空闲暂停探测 (2026-11-04)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。

### feat(outbounds): urltest 按真实连接失败降级 (2026-11-04)

- **真实连接失败降级**: 解决隧道可建立 (TLS 握手成功) 但服务端出口被封或上游阻断时节点仍被判定为健康并持续被 urltest 选中的假活问题。真实 TCP 转发下行 0 字节且对端异常结束 (非 close_notify 且非空闲超时, 且本地没有先结束), 或连续两次首写均失败放弃时计为真实连接失败。
- **跨目标失败判定与罚分状态**: 单个目标连不上不归咎于节点, 判定必须跨多个不同目标。连续 3 个不同目标真实连接失败 (`PENALIZE_AFTER_FAILURES = 3`) 触发节点罚分降级 (`PENALTY_DURATION = 300s`); 同一目标重复失败不重复计入; 失败之间穿插成功立即清零计数; 处于罚分状态时连续 2 次真实连接成功 (`PENALTY_CLEAR_SUCCESSES = 2`) 或 300s 到期后解除罚分; 网络变化 (`on_network_change`) 时清空罚分与失败计数。
- **urltest 优先优选未罚分节点**: 罚分不改变节点健康状态 (`is_healthy` / `dead`), 不影响 fallback / selector / load_balance, 仅用于 urltest 选路。当健康候选节点中存在未罚分节点时, 仅在未罚分节点中按最低延迟和容差迟滞选路, 被罚分的当前节点不享受容差保护直接切走; 当全部健康节点均被罚分时回退至全部健康节点中按延迟选路。

### feat(outbounds): urltest 连续明显变慢触发补测 (2026-11-04)

- **真实连接首字节耗时判慢**: 首字节耗时 (TTFB, 本地成功首发至收到首个回包) 超过 `max(4 × 中位延迟, 中位 + 1500ms)` 判定为慢连接; 穿插正常耗时连接清零变慢计数; 跨 3 个不同目标 (`SLOW_TRIGGER_COUNT = 3`) 判定为慢后触发主动补测。
- **补测通道与 60s 冷却**: 同节点触发补测享有 60s 冷却时间 (`PROBE_TRIGGER_COOLDOWN = 60s`), 避免高频唤醒健康检查; 通过 `Notify` 通道即时唤醒周期探测任务 (健康检查 `interval=0` 时不生效)。
- **确认变慢设延迟下限**: 补测轮拿到的 RTT 相对触发时的中位延迟同样判慢, 即确认节点变慢, 300s 内 (`SLOW_FLOOR_DURATION`) urltest 看到的延迟取 `max(中位, 补测 RTT)` 并按此重选; 不直接改样本, 因为暖池每建一条隧道都记握手耗时, 服务端出口慢时握手照样快, 中位很快会被拉回。期间普通探测恢复正常则提前解除; 补测未确认变慢则照常记样本 (多半是目标慢); 补测失败照常记失败; 网络变化 (`on_network_change`) 一并清空变慢计数、基线与下限。

### feat(outbounds): 出站组空闲暂停健康探测 (2026-11-04)

- **出站组空闲暂停探测 (参考 honk)**: 组成员 1800s 内无真实流量 (TCP / UDP / 经隧道的 DNS) 时暂停周期探测, 省流量并减少固定周期探测特征; 有流量立即补测恢复; selector 只算当前选中的成员; 控制台查询不算活动; 暂停期间健康状态与延迟保持原值。

## [v0.17.5] - DNS 慢上游先回旧答案 / 失败记忆 / 临期预刷新 (2026-11-04)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。

### feat(dns): 上游失败 30s 内直接回过期答案, 临期条目后台预刷新 (2026-11-04)

- **上游失败短期记忆 (RFC 8767 failure recheck timer)**: 当上游查询失败 (网络超时返回 None 或响应 RCODE=2 SERVFAIL) 时记录失败时间戳 (`failed_at`)。在 30s (`FAILURE_RECHECK = 30s`) 内后续相同查询若存在 1 小时内的可用过期正条目，直接返回该过期旧答案，不向不可用上游发重复请求也不 spawn 后台任务，降低网络抖动期间上游压力；上游成功刷新时清除失败记忆。
- **临期预刷新 (DNS Prefetch)**: 缓存命中正条目时，若原始 TTL ≥ 10s 且剩余有效期 ≤ 原始 TTL 的 10%，在向客户端立即返回当前可用结果的同时，后台异步触发预刷新查询 (`tokio::spawn`)；通过 `prefetching` 标志防止并发重复预刷新；预刷新成功自动更新缓存并复位标志，预刷新失败时复位标志并记录失败时间戳。负条目不参与预刷新。
- **解析入口统合 (`resolve_cached`)**: 将本地解析、远程规则与节点出站查询等 4 个调用点的缓存读取、预刷新调度、失败记忆与超时/兜底逻辑统一收敛至 `resolve_cached`，消除重复逻辑。

### feat(dns): 上游慢时 1.8s 先回过期答案并后台刷新 (2026-11-03)

- **超时先行返回过期答案 (RFC 8767 Client Response Timer)**: 当上游查询耗时超过 1.8s (`STALE_ANSWER_DELAY = 1800ms`) 时，若本地缓存中存在 1 小时内 (`STALE_WINDOW = 3600s`) 的过期旧答案，先行向客户端返回该过期答案兜底（TTL 改写为 30s），避免客户端长时间等待上游超时；后台异步任务继续跑完上游查询并将新鲜结果写回缓存。
- **生效条件与兜底限制**: 仅在存在 1 小时内过期正条目时启用先行兜底；无过期条目或缓存未开启时行为保持不变，正常等待上游结果。
- **分流探测与学习安全**: `auto_classify` 的 A 记录分流探测不受超时先行兜底影响；针对 `ResolveRemote` 分支解出 CN IP 的自适应学习逻辑仅对上游真实解析结果生效，超时提前返回的过期旧答案不参与学习。

## [v0.17.4] - DNS 过期缓存兜底 / 负缓存 (2026-11-03)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。

### feat(dns): 上游失败时用过期缓存兜底, NXDOMAIN / 空答复负缓存 (2026-11-03)

- **过期缓存兜底 (RFC 8767 serve-stale)**: 当上游查询失败 (网络超时返回 None 或响应 RCODE=2 SERVFAIL) 时，若 DNS 响应缓存中存在未超出 1 小时窗口 (`STALE_WINDOW = 3600s`) 的过期正响应条目，将其 answer 段所有记录 TTL 改写为 30s (`STALE_TTL = 30`) 后返回客户端兜底；超出 1 小时窗口的条目删除。负缓存条目不参与 stale 兜底。仅在 DNS 缓存开启时生效，缓存未开启时行为完全不变。
- **负缓存 (RFC 2308)**: 允许缓存上游返回的 NXDOMAIN (RCODE=3) 或 NODATA (RCODE=0 且 ancount=0) 响应；要求 authority 段包含 SOA 记录，缓存 TTL 取 `min(SOA RR TTL, SOA MINIMUM)`，下限 1s、封顶 300s。无 SOA 的负响应、SERVFAIL 及服务自身合成的 NXDOMAIN/空答复不缓存。
- **缓存键加解析路径**: 缓存键新增解析路径 (国内 cn/direct 上游 或 隧道远端上游), 同一域名两条路径的答案 (含负缓存与过期兜底) 不再互相命中; 修正此前 `resolve: cn` / `resolve: remote` 规则切换后可能拿到另一路径缓存答案的问题。
- **缓存驱逐优化**: 缓存容量满时，清理保留 `expiry + STALE_WINDOW > now` 的条目；仍满时优先驱逐已过期条目，无过期条目时才淘汰任意条目。

## [v0.17.3] - 出站组健康检查间隔默认 60s (2026-11-03)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。

### feat(outbounds): urltest / fallback / load_balance 组健康检查间隔默认改为 60s (2026-11-03)

- `interval` 缺省从 300s 改为 60s: 节点空闲 (没有新建连接) 且暖池也没感知到断线时, 只能靠周期探测发现故障; 连续 3 次失败才判死, 原来最坏要 3×300s=15 分钟, 现在 3 分钟。显式配置的 `interval` 不受影响; 设 `0` 仍为关闭。每组每成员每分钟多 1 次探测, 开销可忽略。
- `mirage client --group-interval` 帮助文本同步。

## [v0.17.2] - urltest 死节点修复 / 节点健康判定迟滞 (2026-11-03)

- **无协议变更**, 与 v0.17.x 及更早版本两端互通。

### fix(outbounds): urltest 组不再黏在已判死的当前节点上 (2026-11-03)

- urltest 选路的迟滞判断 (当前节点延迟在 `tolerance` 内就不切换) 没检查当前节点是否健康; 节点失败时历史延迟样本不清空, 当前节点挂掉后只要其旧延迟仍在容差内 (默认 50ms) 就一直被选中, 新连接要等满 10s 超时才失败。改为迟滞只保护健康的当前节点, 判死后立即切到健康节点中延迟最低的。补回归测试。

### feat(outbounds): 节点健康判定迟滞与网络变化后快速恢复 (2026-11-03)

- **节点健康判定引入迟滞机制 (Hysteresis)**: 节点判死维持连续失败 3 次 (`DEAD_AFTER_FAILURES = 3`) 不变；恢复健康由单次成功改为需连续成功 2 次 (`RECOVER_AFTER_SUCCESSES = 2`)，避免网络抖动导致出站组 (urltest / fallback / load_balance) 在活/死状态间反复翻转切换。
- **网络变更快速恢复与立即重建**: 检测到网络路径变更时，连接池重置退避计时 (`consecutive_failures = 0`, `last_failure_time = None`) 并唤醒退避休眠中的 builder 协程，立即基于新网络路径并发重建隧道。
- **网络变更后判死节点敏捷恢复**: 网络变更后已判死节点只需成功 1 次探测即可恢复健康状态，兼顾链路切换后的快速自愈与常规运行下的抗抖动稳定性。

## [v0.17.1] - `/api/proxies` 补全出站组信息 (2026-11-02)

- **无协议变更**, 与 v0.17.0 及更早版本两端互通; 只新增 API 字段, 老控制台不受影响。配套 Mirage-console 出站组切换界面已上线。

### feat(api): `/api/proxies` 补全出站组信息 (2026-11-02)

- 新增返回 `fallback` / `load_balance` 组 (`type` 为 `Fallback` / `LoadBalance`, 只读); 原来只返回 selector / urltest, 控制台看不到这两类组。
- 顶层新增 `default` (当前生效默认出站), 子成员新增 `healthy`; 只新增字段, 老前端不受影响。
- 组按 tag 排序返回 (原按 HashMap 顺序, 控制台每次轮询组卡片顺序会变)。

## [v0.17.0] - 出站组随节点自动调整 / 默认出站取第一条出站 / selector 选择持久化 (2026-11-02)

### 升级须知

- **无协议变更**, 与 v0.15.x / v0.16.x 两端互通 (实机: 新服务端 × 新客户端、v0.16.3 客户端 × 新服务端)。Android 内核本版不同步, 下次同步时一并带上默认出站规则变化。
- **行为变化: 未写 `routing.default_outbound` 时, 默认出站改为 outbounds 第一条** (原为固定 `direct`)。`install.sh` 生成的配置与仓库模板都显式写了 default_outbound, 不受影响; 手写配置若没写且第一条是代理节点, 升级后未命中规则的流量会改走该节点 —— 要保持直连请显式写 `"default_outbound": "direct"`。显式写成空串仍报错。
- 出站有增减 (新增节点 / 出站组) 的配置改动需要重启生效; 这类改动触发热重载时, 若新路由引用了运行中不存在的出站, 本次重载会被拒绝并在日志提示重启 (原来会导致未命中规则的流量失败)。
- selector 手动选择保存在 state 目录 (默认 `selector_state_client.json`, 与 `gui.stats_persist_path` 同目录; 可用 `tuning.selector_persist_path` 指定)。

### feat(outbounds): 统一默认出站推导、出站组自动调整与 Selector 持久化 (2026-11-02)

#### 升级须知 (行为变化)

- **默认出站推导规则变更 (原则 1)**: 当 `routing.default_outbound` 缺省时，系统不再无条件固定为 `"direct"`，而是与主流代理工具对齐，**统一取 `outbounds` 列表第一项的 tag**；若 `outbounds` 列表亦为空时才回退至 `"direct"`。已在核心解析层 (`Config` 反序列化及 `resolve_default_outbound_from_value`) 统一收敛，运行时、`check` 校验、热重载、API、CLI 判定完全一致。
- **存量配置影响评估**: 若历史配置未显式声明 `routing.default_outbound` 且第一项出站不是 `direct`，升级后默认出口将变为该第一项出站。官方样例 (`templates/`、`config.json`) 及安装脚本 (`install.sh`) 生成的配置均已显式指定 `default_outbound` 或首项为 `direct`/`proxy`，出口行为保持不变；如需强制走直连，请在 `routing` 中显式指定 `"default_outbound": "direct"`。

#### 详细改动

- **默认出站统一解析 (原则 1)**: `src/config.rs` 新增 `resolve_default_outbound` 与 `resolve_default_outbound_from_value`，在反序列化规范化阶段确定 `default_outbound`。`check` 严格校验推导出的默认出口是否存在。
- **出站组自动调整与交互控件 (原则 2)**: 命令行新增节点（`import`、`subscribe`、`mirage-rs config`）后，当代理节点数 ≥ 2 时自动触发建组与加组引导：
  - 尚未包含出站组时，提供 `auto` (urltest, 默认勾选)、`select` (selector, 默认勾选)、`fallback`、`load_balance` 四类候选组供选择，并针对所选组多选纳入的节点。若同时创建 auto 与 select，select 首项默认引用 auto。新组自动插入 `outbounds` 最前作为默认出站，并询问更新 `routing.default_outbound`。
  - 已包含出站组时，列出现有组并默认勾选已全量包含其它节点的组，引导新节点加入。
  - 基于 libc/termios 原生实现复选框交互（空格切换勾选、上下键移动、回车确认，RAII 确保异常恢复终端模式）；非 TTY 环境平滑退回空格分隔编号行输入（回车接受默认, 输错编号提示重输）；非交互/EOF 保持现状不建组。`--group` 现有参数兼容保留。
- **Selector 选择状态持久化 (任务 B)**: 通过 API (`POST /api/proxies/select`) 手动切换出站组节点后，自动以 0600 权限原子落盘至 `selector_state.json`（路径可通过 `tuning.selector_persist_path` 自定义，默认置于 GUI 统计同级目录）。服务启动时自动恢复选择 (配置热重载本就整体保留出站, 选择不丢)；记录的节点已不在组里时回退首项并清理该记录；只有配了 selector 的配置才读写该文件, 本配置里没有的组的记录不动 (同机服务端 / 客户端共用 state 目录时互不干扰)；持久化异常仅 warn 不中断代理转发。
- **交互式配置编辑器完整识别四类组 (任务 C)**: `mirage-rs config` 统一采用 `is_group_type` 识别 `urltest`、`fallback`、`selector`、`load_balance` 四种组 (原先只认 urltest / selector, 删除只在 fallback / load_balance 组里引用的节点时不提示、组里留下悬空引用)。在节点列表、引用检测、节点删除时全量覆盖四类出站组并自动同步剔除。
- **多模型独立审计 (Gemini / Sonnet) 后修复**: selector 切换时写锁只罩切换本身, 落盘 (fsync) 移到阻塞线程池, 不再卡选路; subscribe 批量导入时本次新增的全部节点一起询问入组 (原来只问最后一个); 建组交互按 Ctrl-C 取消时整体中止、不写配置并以 130 退出; 删除推导出的默认出站 (未写 default_outbound 时的第一条) 会被拦下, `mirage-rs config` 的改动 diff 也按推导规则显示默认出站变化; 显式写成空串的 default_outbound 照旧由 check 报错, 不被第一条出站掩盖; 单按 ESC 不再吞掉下一个按键; stdin、stdout 都是终端才进勾选控件 (输出重定向时退回行输入); 光标控制序列写到输出端; 长说明截断避免折行重绘错位; 默认出站不是组时 (如显式 direct) 提示组尚未被使用; `mirage-rs config` 加节点不再先问一遍"加入已有出站组"; 状态文件默认按统计文件名区分 (selector_state_client.json / selector_state_server.json), 临时文件名带 pid 与随机数, 写入软链接时写到链接目标。
- **第二轮复审后修复**: 热重载时若新路由 (默认出站 / 规则) 引用了运行中出站表里没有的出站 (例如 CLI 刚建的出站组成了默认出站), 拒绝本次重载并保留旧状态、提示重启 —— 原来会照换路由, 未命中规则的流量全部 "outbound not found" 直到重启; selector 落盘在锁内读取内存中的最新选择, 连续快速切换时文件不会停在旧选择; 勾选控件按终端宽度 (中文按 2 列) 截断每一行, 长标题不再折行错位; 支持 SS3 方向键 (`ESC O A/B`), 读按键被信号打断时重读, 光标恢复放进终端守卫 (含 panic 路径); `mirage-rs config` 删除默认出站节点时候选包含出站组与 direct, 中途放弃会撤回已改的默认出站, 引用检查覆盖 `routing.profiles` 里的策略规则; `stats.json` 对应的状态文件名为 `selector_state.json`; 写入软链接目标时为目标所在目录建目录。
- **安装脚本客户端部署支持多节点与建组 (任务 A)**: `install.sh` 客户端完整版部署完成首个节点后，新增多节点追加循环（`ask_yn "再添加一个节点?"`），支持透传终端交互调用 `mirage-rs import` 接入后续节点并自动建组 (导入失败只告警, 不中断安装)；`tests/install_ui_test.sh` 补充离线模拟测试。

### style(install): 安装脚本文案与排版整理 (2026-11-02)

- 统一显示层级: 主步骤用 `title` (═ 双线框), 子步骤改用单行 `── 标题 ──` (`section`), 背景说明改为暗色 `note` 与提问区分; 原 `section_box` 的整框改为子标题 + 暗色说明。提问统一缩进 2 格、选项 4 格。
- 精简长说明: 伪装 SNI、Brutal 速率、上游出口、SS UDP、WG 隧道内 DNS、部署形态、轻量版说明、跨版本迁移步骤、家庭 WG 用法等由 6~12 行压到 2~4 行; 长提问 (PFS、监听地址、LAN 网卡、DNS 接管等) 改短, 解释放到提问前的说明里。
- 去掉终端里会原样显示的 `**粗体**` 星号; 首项选项不再同时显示「(推荐) (默认)」; SS 加密方式列表对齐; 选路模式不再先列一遍说明再列一遍选项; WG 本机公钥改为单行显示, 不再用右边框对不齐的方框。
- 菜单 9 当前状态改为与其它页面一致的样式 (出站 tag 对齐、`★ 默认` 标注、规则末尾显示「其余 → 默认出站」), 并遵循 `NO_COLOR` / 非终端不输出颜色。
- 修 `title` 不遵循 `NO_COLOR` / 非终端输出也带转义码的问题。`install_ui_test.sh` B4 新增 5 项 (title / section / note 的颜色开关与格式)。
- 第二轮 (Gemini / Sonnet 独立提案 + 主持方核实后统一): 安装结束只留一个「安装完成」页, 按部署角色列出服务端 / 客户端的启动与日志命令 (原来部署客户端也提示看服务端日志, 且与「客户端部署完成」框重复); 客户端汇总降为「客户端信息」小节; 节点导入串、LAN 侧指引改为小节, 不再与主标题叠两个大框; 去掉残留 ⚠️; 选择提示去掉与选项重复的「(默认 1)」; systemd 下不再显示 init 系统检测行; 客户端路由选项 4 改为「不设规则 (含局域网, 全部走代理)」, 与选项 2 区分; 用户可见字符串的全角逗号 / 括号统一为半角。
- 卸载前先确认 (默认否): 原来选菜单 6 直接停服务并删二进制, 手滑无法挽回。
- 客户端手动输入服务端地址不再给 `1.2.3.4` 默认值, 留空会提示并重问。
- 轻量客户端与完整版一样, 检测到本机刚导出的节点串 (同机部署) 时回车即可复用 (共用 `local_node_uri`)。
- 只改显示文字与排版 (外加卸载确认), 选项顺序与编号不变 (菜单 7 / 9 等编号照旧)。

## [v0.16.3] - 安装脚本修复与增强: 菜单 9 报错 / brutal 版本 / 多上游 / wgcf 导入 / 入口绑定 (2026-10-29)

### 升级须知

- **无协议变更, 二进制行为不变** (只改 `install.sh` 与 CI), 与 v0.15.x / v0.16.x 两端互通; Android 无需同步。
- 用 v0.16.x 的 `install.sh` 进「管理服务端出口与路由」遇到 `SyntaxError: unterminated string literal` 的, 换本版脚本即可。
- CI 新增「安装脚本」门禁: `bash -n install.sh` + `tests/install_ui_test.sh` (含所有内嵌 python 段可编译检查)。

### fix/feat(install): 菜单 9 报错 / brutal 版本识别 / 部署多上游 / 导入 wgcf 配置 / 入口绑定出口 (2026-10-29)

- **修菜单 9 `SyntaxError: unterminated string literal`**: 「管理服务端出口与路由」显示规则时, 内嵌在 bash 单引号里的 python 用了含单引号的 f-string, bash 提前截断字符串, 只要配置里有路由规则就报错 (删除规则的列表同样)。`tests/install_ui_test.sh` 新增检查: 按 bash 实际传入的内容截取所有 `python3 -c '...'` 段逐段编译 (对旧脚本能抓到这两处)。
- **修 tcp-brutal 版本识别**: 上游 v1.0.3 源码里的 `MODULE_VERSION` 仍写 "1.0.2", 只读 `/sys/module/brutal/version` 会把 v1.0.3 认成 v1.0.2。改为优先取 `dkms status` 记录的已安装包版本 (兼容新旧两种输出格式, 多版本取最高), 无 dkms 记录时才退回模块自报版本; 另比对已加载模块与磁盘模块的 `srcversion`, 装了新版未重新加载时提示重启或 `rmmod brutal && modprobe brutal`。
- **部署服务端可添加多个上游**: 部署时可连续添加多个 SS / WG 上游出口 (tag 自动去重), 「全部走上游」模式下选择默认走哪个上游; 分流规则可逐条添加, 每条选择命中后走的出站 (含 direct)。仍为纯 bash 生成 JSON, 不依赖 python3。
- **导入 WireGuard 配置文件 (含 wgcf / Cloudflare WARP)**: WG 上游新增「导入配置文件」来源, 解析 wg-quick 格式 (`[Interface]` PrivateKey / Address / DNS / MTU, `[Peer]` PublicKey / PresharedKey / Endpoint / PersistentKeepalive), 取第一个 IPv4 地址与 IPv4 DNS (隧道内只支持单个地址), 生成独立的 WG 出站供路由规则引用; 本机装有 `wgcf` 时可现场注册 WARP 并生成配置 (账号保存在 `${ETC_DIR}/wgcf`)。纯 awk 解析, 不依赖 python3。部署流程与菜单 9 新增出站都可用。
- **入口 → 出口绑定 (链式代理指针)**: 菜单 9 新增操作, 选一个服务端入站与一个出站, 前插一条只按入站匹配的规则 (`{"inbound": [...], "outbound": ...}`), 该接入端口的流量全部走指定出口; 同一入站重复绑定会替换, 可解除绑定。规则列表显示补上 `inbound` 条件。
- `install_ui_test.sh` 新增 B6 (13 项): 内嵌 python 可编译、dkms 版本解析、wg 配置导入 (IPv4 选取 / 域名端点 / 缺字段失败)、tag 去重、入口绑定 (前插 / 替换 / 解除)。

## [v0.16.2] - 三个 P3 修复: 服务端 geo 内存 / WG UDP 解析阻塞 / QUIC 错口令首次无日志 (2026-10-28)

### 升级须知

- **无协议变更**, 与 v0.15.x / v0.16.x 两端互通, 可单端升级; Android 内核未同步 (由 Android 项目后续拉取)。
- 纯服务端配置不再加载两份 geosite / geoip, 内存占用下降; WebUI 规则命中统计在纯服务端下显示服务端路由表。
- 客户端 QUIC 出站口令错误时, 第一个失败的请求就会打出可能原因的 WARN (此前要到第二次请求才有日志)。

### fix(router): 纯服务端配置下客户端 RouterEngine 规则置空避免 geosite/geoip 内存翻倍 (`src/config_watcher.rs`, `src/proxy/mirage_server/server_router.rs`)

- **纯服务端内存优化**: 当所有入站均为 `mirage_server` 时，客户端路由表（`CoreState.router`）不再加载 `routing.rules`，规则数置为 0，避免重复解析与载入 geosite / geoip 数据（此前纯服务端会同时在 `ConfigWatcher::build_state` 与 `build_server_router_state` 各加载一份，导致 geo 内存翻倍）；混合配置与纯客户端配置行为完全不变。 改动只给"设备规则展开 / 并入全局规则"两处加判断; 测试直接调服务端表构建函数断言, 不读进程级全局表 (并行测试会互相覆盖)。
- **统计接口对齐**: `/api/stats` 在客户端规则为空且服务端路由表存在时，自动读取服务端路由引擎的 `hit_stats`，使 WebUI 能正常展示服务端路由规则命中统计。

### fix(server): 非 mux UDP 经 WireGuard 出口会话内按目标缓存域名解析结果 (`src/proxy/mirage_server/udp_relay.rs`)

- **WG 隧道解析缓存与负缓存冷却**: 非 mux UDP 上行循环（`handle_udp_relay`）发往 WireGuard 出口时，新增会话内按目标缓存解析结果（`WgResolveCache`，成功缓存 60s，容量上限 1024 条）；隧道内 DNS 不通解析失败时自动进入 10s 负缓存冷却期，冷却期内对相同域名目标直接丢包并跳过网络调用，避免每次发包串行阻塞 5s 查询超时而拖死同会话中其它目标（包括直连）的上行转发。
- **IP 字面量零开销**: IP 字面量目标直接构造目标地址，不进行域名解析、不查询也不占用缓存条目。

### fix(quic): 客户端口令错误首个请求失败立即结算服务端拒绝与告警 (`src/proxy/quic.rs`, `src/proxy/handler.rs`)

- **首请求失败立即结算与日志告警**: 修复客户端 QUIC 出站口令错误时首个请求失败没有任何日志（仅第二次请求才延迟打印 WARN/ERROR）的问题。当首条流建连并发送 token 遭服务端认证失败执行通用 `close(0)` 拒绝时，后台连接监听任务与 `handler` 退出流程立即调用 `check_conn_closed` 捕获连接关闭并触发 `note_conn_closed` 结算；第 1 次失败即输出明确的 `warn!` 日志（提示服务端刚建连即关闭与口令/时钟/吊销等常见原因），并同步激活退避冷却窗口；沿用现有防刷屏限频机制（同一连接的拒绝仅结算一次），协议与服务端行为零改变。

## [v0.16.1] - 客户端暖池建连失败退避 (2026-10-27)

### 升级须知

- **无协议变更**, 与 v0.15.x / v0.16.0 两端互通; 只改客户端行为, 服务端无需升级。Android 内核未同步此修复 (协议无关, 可后续同步)。
- 客户端连不上服务端 (口令错误 / 时钟偏差 / 被拒 / 网络断) 时, 暖池重连从每秒数次改为指数退避 (1s 起, 封顶 30s); 有请求在等待时最快 2s 重试一次。实测错口令客户端对服务端的握手次数降约 40 倍, 客户端日志不再每次失败都打 ERROR。

### fix(pool): 客户端暖池建连失败指数退避与需求唤醒 (`src/proxy/pool.rs`)

修复客户端暖池（`WarmPool`）在上游建连失败时缺乏退避导致的高频握手与日志刷屏问题：
- **指数退避 (`backoff_delay`)**: builder 主循环根据连续失败次数执行指数退避，额外等待 min(1s × 2^(n-1), 30s) 并叠加 ±20% 随机抖动（打散多客户端同步重试尖峰）；建连成功即恢复常规节奏并保留原有 SYN 抖动。
- **删除无效休眠**: 移除建连子任务内位于 `in_flight.fetch_sub(1)` 之后的冗余 `sleep(1s)`。
- **需求唤醒 (Demand Wake-up)**: 退避休眠期间若有 `get()` 在等待可用隧道，通过专用 `demand_notify` 提前唤醒 builder 尝试建连，同时严格限制距上次失败至少间隔 2s，兼顾用户请求低延迟与服务端故障防冲击。
- **日志限频**: 连续失败时仅第 1 次记录 `error!`（保留完整错误原文），之后仅在失败次数为 2 的幂次（2、4、8、16...）时记录 `warn!` 并提示连续失败次数与下次重试间隔，其余失败降低至 `debug!`；上游恢复建连时输出 `info!` 提示此前连续失败次数。
- **快速停机响应**: `Drop` 用 `notify_one` 通知 builder (留 permit, 不会因 builder 恰好不在等待而丢失), 退避等待立即中断, 无 30s 停机卡顿。
- 实测背景: 两个错口令客户端几分钟内让服务端记录 662 条 "auth failed" (约每客户端每秒 2 次完整握手)。

## [v0.16.0] - 服务端出站路由: 多上游分流 / 落地双模式 / 热重载 (2026-10-27)

### 升级须知

- **无协议变更**, 与 v0.15.x 两端互通, 可单端升级 (实机验证: 本版服务端 ↔ v0.15.7 客户端); Android 端无需同步。
- **服务端现在读取配置顶层的 `outbounds` 与 `routing`** (此前服务端忽略它们、一律直连)。由 `install.sh` 生成的服务端配置 (只有 `direct` 出站、默认直连) 行为不变。升级前建议先跑 `mirage-rs check -c <配置>`:
  - 服务端配置里若残留从客户端抄来的 routing (引用 `mirage` 等服务端用不了的出站) 且没配任何 SS / WG 出站, 视为旧配置: 忽略 routing、全部直连, 启动时告警。
  - 路由引用了**未定义**的出站 tag、或 `ip_cidr` 写法非法, 服务端会**启动失败**并报出具体问题 (此前会被静默忽略)。
  - 同一进程既跑服务端又跑客户端的混合配置: 服务端只采用 `inbound` 限定到服务端入站的规则, 默认出站一律直连。
- 入站上旧的 `upstream` 字段继续有效且优先于路由; 可用 `install.sh` 菜单 `9) 管理服务端出口与路由` 一键迁移成独立出站。
- QUIC 传输的入站不支持经上游出口转发: 路由选到 SS / WG 出站的流会被拒绝并告警 (直连照常)。
- 服务端的 `outbounds` / `routing` 改动**热重载生效, 无需重启**; 配置有误时热重载被拒绝并保留旧状态。入站监听端口等仍需重启。
- 新增 `mirage-rs wg-keygen [--psk]` / `mirage-rs wg-pubkey`; `install.sh` 可自动生成 WG 私钥、PSK 与 SIP022 密码, 节点信息显示 WG 出站的本机公钥。

### feat(server): 服务端出站路由、多上游分流与配置热重载 (2026-10-27)

服务端现已完整支持出站路由与多上游分流，打破以往服务端只能在单个入站绑定单跳上游的限制，实现中转落地与多落地分流。

- **服务端出站与路由引擎 (`src/proxy/mirage_server/server_router.rs`, `src/config.rs`)**:
  - 服务端配置顶层 `outbounds` 生效，支持 `direct`、`block`（拒绝）、`shadowsocks`、`wireguard` 出站类型，允许多个出站并存；路由选到服务端不支持的出站（mirage / urltest 等）一律拒绝、绝不回落直连，纯服务端配置下 `check` 直接报错；Shadowsocks 出站新增 `udp: "block"` (默认) | `"direct"` 选项；WireGuard 出站 UDP 全量隧道转发。
  - 服务端顶层 `routing` 生效，复用客户端 `RouterEngine`：
    - 支持模式一（`default_outbound: "direct"`，按规则将部分流量分流到上游）；
    - 支持模式二（`default_outbound: "<上游 tag>"`，全部流量走落地上游，通过规则将部分流量拉回 direct 直连）。
  - 选路优先级：入站旧 `upstream` 字段优先（向后兼容，不经路由） > 服务端顶层 `routing` 规则 > 默认出站（无 `routing` 段时全部 direct）。
  - 路由规则与请求扩展：`RoutingRequest` 与 `Rule` 新增 `user: Vec<String>` 条件匹配命中的用户名（单用户固定为 "default"，多用户为各用户名，客户端无用户信息时不匹配）。
  - 域名惰性解析：路由匹配时仅当匹配到 IP 类规则（`ip_cidr` / `geoip`）且目标为域名时才触发 DNS 解析，不额外解析无关域名。
  - 上游故障 fail-closed：上游连接失败直接阻断并不静默回落 direct，记录警告日志，避免泄露真实出口 IP。
  - QUIC 传输限制（选项 A）：路由命中非 direct 出站时显式 reset 该流（不让客户端误以为是正常结束的空响应），并按 `(tag, target)` 限频记录 WARN 提示建议使用 TCP 传输或调整路由。
  - UDP（非 mux）会话内按目标缓存选路结果，不再逐包跑一遍规则匹配。
  - WebUI / Monitor 监控：出站流量按实际出站的 tag（如 `ss-up` / `wg-up` / `direct`）正确归属与上报。
- **服务端热重载 (`src/config_watcher.rs`, `server_router.rs`)**:
  - 运行时修改 `outbounds` 与 `routing` 自动生效，通过 `ArcSwapOption` 原子替换 `ServerRouterState` 与出站表（整份配置构建成功后才替换）；配置未变的上游出口复用旧实例（WG 出口若重建会以同一私钥另起会话，对端漫游后旧连接即断）；只有含 `mirage_server` 入站的配置才建服务端路由表（纯客户端不多占一份 geosite 内存）；已建连接沿用旧出口，新连接无缝使用新出口；重载失败保持旧配置并记录 error 日志。入站监听端口等监听级字段变动提示重启。
- **配置校验增强 (`src/config.rs`)**:
  - `mirage-rs check` 新增对规则引用未定义出站 tag、服务端 `default_outbound` 不存在、Shadowsocks `udp` 非法值的拦截报错；QUIC 入站 + 路由可能选到非 direct 出站告警提示（仅打 warn，不进入 `semantic_issues`）。
- **WireGuard 密钥生成 CLI (`src/bin/mirage.rs`, `src/proxy/wg/mod.rs`)**:
  - 新增 `mirage-rs wg-keygen [--psk]`：基于 `x25519-dalek` 生成 Base64 编码的私钥与公钥，可选生成 32 字节 PSK。
  - 新增 `mirage-rs wg-pubkey`：从 stdin 读取 Base64 私钥推导并输出 Base64 公钥（格式与系统 `wg pubkey` 完全兼容）。
  - 单测覆盖 RFC 7748 X25519 标准测试向量与 clamping 规范校验。
- **一键脚本升级 (`install.sh`, `tests/install_ui_test.sh`)**:
  - 主菜单第 9 项升级为「管理服务端出口与路由」：显示当前出站列表、默认出站、分流规则与旧入站 upstream；支持出站增删、设置默认出站、分流规则增删（支持 domain_suffix / geosite / geoip / ip_cidr / port / user 等）、旧入站 upstream 一键迁移为独立出站 + 按入站 tag 的前插规则（默认出站不变，其它入站行为不变）；部署服务端时上游写成独立出站并选择模式，生成配置不依赖 python3；原子改写、备份 `.bak`、`check -c` 闸门及热重载生效提示。
  - 主菜单第 5 项「查看服务端节点信息」：当存在 WG 出站或 WG upstream 时，显示其 tag、endpoint、隧道内 IP 及通过 `wg-pubkey` 派生的本机公钥（隐藏私钥）。
  - WG 上游引导（`ask_wg_upstream`）：支持自动生成密钥对（优先用 `mirage-rs wg-keygen`，退回 `wg genkey`）并醒目提示向服务端登记本机公钥；可选生成 PSK。
  - SS 密码生成：支持 32/16 字节安全随机生成（openssl / python3 / /dev/urandom）。
  - `tests/install_ui_test.sh`：更新 B5 并在 B5.12~B5.23 全面覆盖新菜单、增删出站/规则、迁移与热重载提示（49 项全 PASS）。
- **多模型独立审计修复 (Sonnet / Fable / Gemini, 2026-10-27)**:
  - 入站旧 WG `upstream` 只保留一份实例: 原先监听器与路由表各建一份, 同一私钥两个 WG 会话互踢; UDP (非 mux) 与 UDP 预检改读当前路由表, 热重载 / 迁移后立即生效。上游出口按配置指纹复用 (改 tag、迁移成独立出站也不另起会话), 新建的 WG 出口装表时即后台握手, 免得首批请求排队等握手超时。
  - 热重载: 服务端路由引用未定义 / 服务端不可用的出站、非法 CIDR 一律构建失败, 整次热重载拒绝并保留旧状态 (原先坏路由照样装上, 或只跳过服务端表形成半新半旧状态却报成功); 冷启动同样报错退出。
  - 升级兼容: 未配置任何上游出站的旧服务端配置, 路由有问题时按旧版行为全部直连 (不再因残留的客户端 routing 全部拒绝); 服务端 + 客户端混合配置只采用 `inbound` 限定到服务端入站的规则。
  - UDP (非 mux) 重写出口选择: 主 socket 恒直连, WG 出口按 tag 懒建; 会话空闲以所有出口最后收包为准; 各出口独立的回包来源白名单; WG 目标走隧道内解析 (与 TCP / mux 一致); 修下行泵退出后会话不拆、WG 泵空闲退出后回包黑洞。
  - 规则 `ip_cidr` 写裸 IP 时服务端也按 /32 处理 (原先被静默丢弃, 规则退化成匹配所有流量); `check` 新增非法 CIDR、服务端 SS 出站 `underlying` 不生效的提示; QUIC 告警不再把 `block` 说成上游。
  - WG 出站新增 `udp` 字段 (`tunnel` 默认 / `block` / `direct`, 仅服务端语义), 旧入站 upstream 迁移后保留原 UDP 策略。
  - `install.sh`: 菜单 9 的改动先写临时文件并 `check`, 通过才原子替换正式配置 (热重载不会先读到坏配置); 不允许覆盖或删除 `direct` 出站; 修正迁移 / 删除出站的提示文案; 部署时配置文件先建 600 再写入。
- **复核修复 (Fable / Sonnet 复审, 2026-10-27)**:
  - 「旧配置」降级收窄: 只有路由引用了服务端用不了的出站类型 (mirage / urltest 等, 即客户端抄来的 routing) 且没配任何 SS / WG 出站时才忽略 routing 全部直连; 未定义的出站 tag、非法 CIDR 一律报错 (只配 direct + block 的配置拼错 tag 不会让 block 规则悄悄失效)。
  - 混合配置: 服务端默认出站一律直连; 只为服务端规则用到的出站建上游实例 (客户端的 WG 出站不会被服务端以同一私钥另起会话)。
  - WG 出口只差 `udp` 策略时共用同一条隧道; 改 `udp` 策略热重载不重建会话。
  - UDP (非 mux): WG 出口在锁外建立, 失败后 10s 冷却 (不再每包等握手超时拖住同会话的直连包); 回包任务订阅停止信号后先查一次 (收尾瞬间建出的任务不会泄露); 出口缓存键带实例 (热重载后同 tag 新配置不与旧隧道混用); 上行限速与配额放到选路之后, 被拒 / block 丢弃的包不计费。
  - 服务端 SS 出站的 `underlying` 改为只告警 (原先作为 check 错误会挡住 install.sh 菜单的所有改动); `install.sh` 修 `set -e` 下迁移失败直接退出脚本、配置为软链接时被替换成普通文件。
- **测试覆盖**:
  - 路由单元测试：双模式、旧 upstream 优先、`user` 条件匹配、多上游分流、无 routing 段回退 direct、惰性解析断言、block / 不可用出站拒绝、热重载复用未变出口、纯客户端不建服务端路由表。
  - 配置解析与 check 测试：非法 tag / 非法 SS udp / QUIC 路由警告等。
  - 端到端集成测试 (`tests/test_server_routing_e2e.rs`)：本地 SS 上游服务器与 echo 服务器，验证模式一规则分流、模式二落地拉回直连、以及文件写入触发的动态热重载全流程。

## [v0.15.7] - 上行截断对称 + 中继双向空闲超时 + 服务端上游菜单 (2026-10-27)

### 升级须知

- **无协议变更**, 与 v0.15.0 ~ v0.15.6 两端互通, 可单端升级 (实机验证: 本版服务端 ↔ v0.15.6 客户端); Android 端无需同步。
- 隧道上行被异常截断时, 上游现在收到 RST 而不是 FIN (此前上游会把残缺请求当作完整); 正常结束仍是 FIN。
- TCP 中继空闲超时改为两个方向共享计时: 单向长传输 (大文件下载 / 上传期间另一方向静默) 不再在 30 分钟时被掐断。
- `install.sh` 主菜单新增 `9) 修改服务端上游出口`, 已部署服务端可单独改 SS / WG 上游。

### feat(install): 主菜单新增「修改服务端上游出口」 (2026-10-27)

- `install.sh` 主菜单加 `9) 修改服务端上游出口 (中转 / 落地)`: 对已部署的服务端 (完整版 `config_server.json` / 轻量版 `lite_server.json`) 显示当前上游, 交互式配置 / 替换 (Shadowsocks / WireGuard, 复用部署时的 `ask_upstream` 引导) 或移除 (恢复直连), 不必重走部署流程。
- 用 python3 原子改写 JSON (保留其余字段, 权限 600, 旧配置备份为 `.bak`); 完整版写到所有 TCP `mirage_server` 入站 (QUIC 入站不支持上游, 跳过), 写后过 `mirage-rs check`, 不通过自动还原。上游不热重载, 服务在运行时询问是否立即重启。
- `tests/install_ui_test.sh` 新增 B5 (11 项) 覆盖改写 / 替换 / 移除 / 轻量版 / 无可配入站。

### fix: 上行截断对称 + QUIC lean 异常收尾 + TCP 中继双向空闲超时 (2026-10-20)

上一轮遗留的两条 P3 与一条 P2 (单向空闲超时), 改后经 Sonnet / Fable 独立复核再修。**无线上格式变更** (close_notify 早已存在, 只改"何时发 / 收到后怎么收尾"), 新老两端互通。

- **上行截断不再伪装成正常结束** (`mirage_server/tcp_relay.rs`, `proxy/handler.rs`): 服务端原先 upload / download 任一方退出都 `SHUT_RDWR`, 上游看到 FIN —— 路径攻击者往隧道上行注入 FIN, 或下行先因超额 / 吊销 / 写隧道失败退出时, 目标会把残缺上传当完整。现只有 upload 收到 close_notify 或 download 读到上游自身干净 EOF 才对上游 FIN, 其余一律 RST (直连路径到目标; SS 上游路径只到 SS 服务端); upload 写半程一律 `forget()`, 免得 drop 时补发的 FIN 抢在 RST 之前; 写上游失败 (上游已断) 仍走 `SHUT_RDWR`, 不清接收队列, 上游已发出的早期响应 (如 413) 照常转给客户端。WG 上游一律 `abort()`, 既有行为未改。客户端本地应用 RST 时不再发 close_notify, 改为关隧道写方向 (`CryptoWriter::shutdown_transport`); 嵌套出站 (隧道骑在 `MirageStream` / `SsStream` 上) 的 `poll_shutdown` 只 flush 不关底层, 关写方向服务端看不到 EOF 会两端挂死, 故退回发 close_notify。
- **RST 改为当场发出** (`net_util::abort_socket`, 由 `handler.rs` 的 `abort_local_socket` 移来供两端共用): 原先 SO_LINGER=0 + SHUT_RD 只叫醒读, 卡在满发送缓冲上的写叫不醒 (download 改为 abort 后 upload 可能挂在写上游); 改用 `connect(AF_UNSPEC)` (内核 `tcp_disconnect`) 立即发 RST, 读写两侧都报错返回, 失败才退回旧方案。
- **QUIC lean 路径异常收尾** (`proxy/handler.rs`, `mirage_server/mod.rs`): quinn `SendStream` drop 会隐式 finish, 目标 RST / 超额 / 空闲等异常结束时客户端读到干净 EOF、给本地 FIN。现服务端泵交还半程与"是否经 EOF 正常结束", 异常时只对未正常结束的方向收尾 (RESET 流 / RST 目标), 已半关闭的完整方向不动; 客户端读到 RESET / 连接断 / 超时时 RST 本地, 本地应用 RST、下行截断或空闲超时后 RESET 上行流 (原先 finish)。半关闭语义不变。
- DNS 隧道转发、健康检查、`mirage-rs test` 穿隧道探测正常结束时补发 close_notify, 免得新服务端把正常结束按截断 RST 上游。`MirageStream::poll_shutdown` 有意不发 (发了服务端会掐断下行, 破坏 SS 入站现有的半关闭); 进程内消费者不读到 EOF 就 drop 时上游会看到 RST, 无功能影响。新增 `SsWriter::into_inner`。
- **TCP 中继改为双向共享空闲超时** (P2, `proxy/mod.rs`, `proxy/handler.rs`, `mirage_server/tcp_relay.rs`): 原先 Model-Y 两端中继循环 (直连 / SS / WG) 与 QUIC lean 客户端各自按单方向计 `relay_idle` (默认 1800s), 单向长传输 (HTTP/1.1 大文件下载、只收不发的 SSE/WebSocket) 超过 30 分钟静默方向超时退出即掐断整条连接。现通过 `IdleClock` 双向共享最后活跃时间, 两个方向都静默达 `relay_idle` 才断开; 等待中若另一方向有数据流动则按剩余时间继续等 (总空闲上界为 `relay_idle`, 不重新计满); 与 QUIC lean 服务端及 Android 端实现一致。
- 兼容: 老客户端 / Android 正常结束都发 close_notify (本地 EOF、读错误、空闲), 新服务端对其仍是 FIN; 老客户端 DNS / 健康检查不发, 上游在响应已收完后看到 RST, 无功能影响。老服务端 + 新客户端: 关隧道写与 close_notify 在老服务端处理相同。Android 无需同步。
- 测试: 新增工具单测 `test_idle_timeout_sustained_by_other_direction` / `test_idle_timeout_both_silent` / `test_idle_timeout_touch_once_remaining_wait` (双向共享活跃、两向全静默超时、按剩余时间等待; 换回单向 `timeout` 时第一、三项失败); 以下回归测试在旧代码上均失败: 单测 `tunnel_upload_truncation_reaches_upstream_as_reset` / `download_abnormal_exit_reaches_upstream_as_reset` / `tunnel_upload_clean_close_reaches_upstream_as_fin` / `abort_socket_wakes_reader_and_resets_peer` (加: 叫醒卡在满缓冲上的写、fd 未关时 RST 已发出); lite e2e `app_reset_reaches_target_as_reset`; QUIC e2e `quic_target_reset_reaches_app_as_reset` / `quic_app_reset_reaches_target_as_reset` / `quic_target_clean_close_reaches_app_as_fin` / `quic_app_half_close_still_gets_response`。

## [v0.15.6] - 协议实现审计修复 + 依赖安全升级 (2026-10-26)

### 升级须知

- **无协议变更**, 与 v0.15.0 ~ v0.15.5 两端互通, 可单端升级 (实机验证: 本版服务端 ↔ v0.15.5 客户端); Android 端无需同步。
- 隧道下行被异常截断 (未收到 close_notify) 时, 新客户端对本地应用发 RST 而非 FIN, 以 EOF 定界的明文协议不再把残缺数据当完整; 正常结束不受影响。
- 依赖升级修复 RUSTSEC-2026-0382 / 0383 / 0385 / 0386 (rustls-webpki、webpki-root-certs、ctutils、tokio)。

### chore(deps): 依赖安全公告升级 (2026-10-26)

cargo-deny 新增 4 条公告致 CI 供应链门禁失败, 仅 `cargo update -p`, 只动 `Cargo.lock`:
- `rustls-webpki` 0.103.15 → 0.103.16 (RUSTSEC-2026-0382, 证书校验可能接受被吊销信任的中间证书)
- `webpki-root-certs` 1.0.7 → 1.0.11 (RUSTSEC-2026-0383, 内置根仍信任被吊销信任的 emSign 中间证书)
- `ctutils` 0.4.2 → 0.4.6 (RUSTSEC-2026-0385, 掩码生成与 `u128` 比较非常数时间)
- `tokio` 1.52.3 → 1.54.1 (RUSTSEC-2026-0386, `AsyncFd::new` 等违反 I/O 安全)

### fix: 协议实现多模型审计 + Multi-Agent Debate 修复 (2026-10-19)

Sonnet / Fable / Gemini (agy) / Opus 独立审计协议实现 (握手 token / 重放缓存 / 密钥派生 / AEAD 记录层 / 控制帧 / 中继收尾), 再经三轮辩论定方案。**无线上协议变更**, 新旧两端任意组合互通; Android 无需同步。密钥派生、nonce、rekey、方向分离、帧解析均核对无问题。

- **重放缓存按凭据分区** (P2, `crypto/hello_auth.rs`): 原先全局一份、单桶满 10 万即对**所有用户** fail-closed; 持有任一口令的用户可自选时间戳与随机前缀铸造海量合法 token (QUIC 每流一个, 开流很便宜) 打满它, 让全体用户认证失败。现按口令派生的 scope 分区, 每凭据每 10s 桶上限 5 万 (5000 次认证/秒), 满了只拒该凭据; 元素改定长数组省去每条一次堆分配。
- **`MirageStream` / `SsStream` 写后不 flush 会挂死** (P2, `proxy/mirage_stream.rs`, `proxy/ss_stream.rs`): `poll_write` 建好发送 future 就返回 Ready, 从不 poll 它。SS 入站 `write_all` 首包后直接进 `copy_bidirectional` 时首包永远发不出, 两端互等到空闲超时 (受影响: SS 入站经 Mirage / SS 出站、Mirage-over-X 链)。现建好即推进一次, 读路径顺带推进在途写, 写错误留到下次 write/flush 报出。
- **下行截断不再伪装成正常结束** (P3, `crypto/aead.rs`, `proxy/handler.rs`, `mirage_server/tcp_relay.rs`): 原先任何隧道读错误 (含路径注入的 FIN/RST) 都给本地应用干净 FIN, 服务端在上游出错 / 超额 / 吊销 / 空闲超时时也照发 close_notify, 以 EOF 定界的明文协议会把残缺数据当完整。现在 close_notify 是带类型的错误 (`PeerCloseNotify`); 服务端只在上游**自己**干净 EOF 时发 (upload 先退出造成的 EOF 不算); 客户端只在收到 close_notify 时给本地 FIN, 否则对本地 RST。本地应用先结束写的正常收尾仍是 FIN。
- **空内容记录被 `MirageStream` 当 EOF** (P3): 自定义 `tls_padding_scheme` 含 `lo=1` 时发端可能发出只有 inner type 的记录, 读端提前结束。现只有 close_notify 是 EOF。
- **短口令启动提示** (P3, `config.rs`, `startup.rs`): ClientHello 的 token 可被抓包后离线逐个试口令 (改 KDF 要动协议, 不做), 服务端口令少于 16 个字符时启动打 WARN。不进 `semantic_issues` (否则 `mirage-rs config` 会拒绝写回现有配置)。README 安全声明补"PFS 不防口令被猜"。
- `client_info` 版本表加 4096 条上限 (P3); 修正 `udp_relay.rs` 中"recv_data 是 cancel-safe"的错误注释。
- 结论为不修: 不支持应用层 TCP 半关闭 (客户端分不清半关与全关, 按半关处理会复活僵尸连接, 已在 `tcp_relay.rs` 头注释写明); 记录头不进 AEAD AAD (篡改只会解密失败, 改要动协议); 服务端 `parse_tcp_target` 不限 target 长度 (仅已认证对端可达, 失败即断)。误报: 客户端 SOCKS-UDP 帧长 `as u16` 截断 (UDP 数据报上限使帧体 ≤65524)。
- 留待下一轮: 上行方向截断时让上游看到 RST (需先让 `MirageStream::poll_shutdown`、DNS 转发等消费者正常结束时也发 close_notify, 否则误伤)。

## [v0.15.5] - 全库审计修复: 并发上限 / DNS 缓存与单飞 / QUIC 被拒退避 (2026-10-19)

### 升级须知

- **无协议变更**, 认证成功路径的线上交互未改, 与 v0.15.0 ~ v0.15.4 两端互通, 可单端升级 (CI 跨版本互通测试通过); Android 端无需同步。
- QUIC 认证失败: 服务端不再用专用码 `AUTH` 重置流, 统一应用层 `close(0)` (抗探测)。老客户端口令 / 时钟配错时不再显示「口令错误」专用提示, 只见连接被关; 新客户端会退避并输出一条可能原因汇总 WARN。
- 服务端新增全局并发连接上限 `tuning.max_connections` (默认 8192, env `MIRAGE_MAX_CONNS` 可覆盖), 以及单来源**未认证**连接上限 `max(16, min(1024, 全局/4))`; 认证成功即归还单来源名额, 透明网关 / CGNAT 后的大并发不受影响。
- 本地 DNS 现在拒绝 QDCOUNT≠1 的查询, 校验上游响应 Question 段; 带 EDNS 选项 (Cookie / ECS) 或非 IN class 的查询不走缓存与单飞。

### fix: 多模型本地审计修复 (2026-10-19)

Sonnet / Fable / Gemini (agy) / Opus 独立审计未推送的 9 个提交 (无确认的 P0/P1), 修复如下:

- **单来源连接上限只管未认证连接** (`mirage_server/mod.rs`, `handshake.rs`): 原先单来源 1024 条的上限覆盖连接全程, 透明网关 / CGNAT 后整个 LAN 共用一个出口 IP, 已认证并发超过 1024 时新连接在 accept 处被静默关闭。改为认证成功即归还单来源名额 (认证失败转发伪装站的连接仍持到结束), 已认证连接只受全局上限约束。告警文字改为「单来源未认证」。
- **QUIC 单来源流预算与通告值对齐** (`mirage_server/mod.rs`): `DEFAULT_MAX_STREAMS_PER_IP` 512 → 2048, 与 `max_concurrent_bidi_streams(2048)` 一致 —— 原先网关经 QUIC 的第 513 条并发流被 reset, 客户端却以为还有额度; 超限改为采样告警 (原为 debug)。
- **DNS 单飞 key 用精确 UDP 上限** (`dns/server.rs`): 单飞按缓存分档合并时, 同档内声明更小的等待者 (如 4096 档里的 1500) 会收到 leader 的大响应, 越过自己的上限 (缓存 `get` 有长度守卫, 单飞没有)。改用精确值 (无 OPT 为 0)。
- **DNS 缓存区分请求是否带 OPT** (`dns/server.rs`): 原先无 OPT 与 OPT bufsize ≤512 同档, 带 OPT RR 的响应会给到无 OPT 的客户端 (违反 RFC 6891)。无 OPT 单独一档。
- **上游不回显 question 的错误响应透传** (`dns/server.rs`): `response_matches` 强制 QDCOUNT=1 后, QDCOUNT=0 的 FORMERR/REFUSED 会被当噪声丢弃, 客户端等满超时拿到合成 NXDOMAIN 并负缓存。现对 QDCOUNT=0、RCODE≠0、无答案的响应按 tx_id + QR 接受 (不含记录, 也不会入缓存); `patch_for_query` 对这类响应只换 tx_id。
- **DNS 单飞条目摘除改为 drop 守卫** (`dns/server.rs`): 单飞表改用同步锁, 摘除放进 drop —— 结果已出但调用方恰在摘除前被取消时, 已完成的条目不再永久残留被后来者当结果拿走。
- **install.sh: API token 生成失败真正终止安装**: `ask_gui` 在 `$(...)` 子 shell 中运行, 其中 `err` 的 `exit 1` 只退出子 shell, `read <<< "$(ask_gui)"` 拿到空值后安装继续。调用处改为先赋值 `|| exit 1` 再 `read`。
- **DNS 查询必须恰有一个问题段** (`dns/server.rs`, agy 审计): 入口原先只拒 QDCOUNT=0。QDCOUNT>1 时 `extract_domain` 取第一问的名字、`get_qtype` 却读最后一问的类型, 缓存/单飞命中时 `patch_for_query` 还会按两问长度把问题段拷进单问题响应、覆盖答案段。抽出 `is_wellformed_query` (QDCOUNT==1) 并加测试。
- **预连降级只在真正超时后计数** (`handshake.rs`, agy 审计): 原先信号量一时拿不到就先记一次降级并告警, 即使随后在 800ms 预算内排到了名额 —— 突发时指标与告警虚高。
- **第二轮复审补强** (`dns/server.rs`): 单飞守卫在「无人等待的未完成条目」时也摘除 (leader 取消且无等待者时原先会残留空条目, 随机子域名 + 取消可使表无界增长); 非 IN class (CH 等) 查询不进缓存与单飞 (key 不含 class); OPT 带选项 (DNS Cookie / ECS, RDLEN>0) 的查询不进单飞也不读写缓存 (回显按客户端, 不能共享)。
- 未采纳: 「热重载后连接上限日志与实际不符」—— `scan_runtime_config` 只在启动时调用一次, 热重载路径不调 `set_max_connections`, 不成立; 单飞 key 缺 qclass/RD 位属理论问题, 不改。
- 范围外 (原有设计, 非本批引入, 另议): `DnsCache` 键不含解析来源 (cn 直连 / 隧道 remote / 设备策略), 同一域名在不同分流路径间共用缓存条目。「认证成功归还单来源名额」缺端到端测试 (TCP 侧无进程内握手测试框架)。
- 新增测试: 无问句错误响应透传 / 无 OPT 与 OPT 512 缓存隔离 / 单飞 key 精确大小 / 单飞摘除与取消安全。

### docs: README 精简与层级整理 (2026-10-19)

- **`README.md` 480 → 约 367 行**: 修正标题跳级与多余的 `</details>`；新增「安装部署」总标题，把一键安装 / 容器 / 签名校验 / 源码构建并到下面；轻量模式加入完整版与轻量版对比表；路线图「已完成」与版本表压成要点，细节改为指向 `CHANGELOG.md` 与 `docs/`。代码块、配置示例、版本号、默认值、警告与路线图状态不变；补一句 QUIC 使用要点（两端同设 `transport: "quic"`、客户端必配 `quic_pin`、暂不支持 UDP 中继）。

### docs: erasure 拥塞控制重写前后吞吐对照 (2026-10-19)

- **`docs/benchmark-2026-09.md` 新增 §3.7**: 本机 netns + netem（RTT 180ms、100 Mbps、队列 1000）下对 `a735671`（v0.15.4）与 `2c6f821`（含 `quic_cc.rs` 的 `ErasureController` 重写）做交错 A/B。无丢包持平（72.4 vs 72.4 Mbps）；下行 10%/上行 5% 中位数 +3.0%（95% 区间 −2.9% ~ +6.7%）；下行 20%/上行 10% 中位数 +0.9%（区间 −14.5% ~ +14.4%）；90 次 50MB 下载零失败。结论: 没有测到吞吐回退，但 20%/10% 场景噪声大，不能排除 ≤14% 的差别；本机无丢包基线 72 Mbps 低于 §3.5 的 90 Mbps，故只作相对比较。「结论」补一条。

### fix: 全库审计修复 (A1~A8) —— 抗探测预连对齐 / DNS 完整性与放大 / fd 竞态 / 模板多样性 / 并发上限 / DNS 缓存维度 / 可观测性 (2026-10-18)

- **DNS 回包/上游发包失败可观测** (A8, `dns/server.rs`): 两处原本的 `let _ = send_to(...)` 改为计数 + 采样告警（每 500 次一条，带对端地址与排查提示）—— 回程 UDP 被防火墙丢弃时不再“DNS 时好时坏但零日志”。其余 `let _ =` 按性质归类为有意忽略，不逐个改动。

- **服务端单来源连接上限** (A5 补强, `mirage_server/mod.rs`): 全局 8192 上限之上新增按来源 IP 的子上限 `max(16, min(1024, 全局/4))` (IPv6 归一 /64)，accept 时先过来源上限再取全局名额，单一来源不能再独占全部名额把合法新连接挤掉 (否则 DoS 只是从 "内存被打满" 变成 "可用性被打满")。`MIRAGE_MAX_CONNS` 非法值现在会 WARN 而不是静默忽略，启动日志打印夹取后的实际生效值。
- **`rate_limit_key` 还原 IPv4-mapped 地址** (`mirage_server/handshake.rs`): 监听 `[::]` 的双栈部署里 v4 客户端以 `::ffff:a.b.c.d` 出现，原先 /64 归一会把它们全部清零成同一个 `::` 桶 —— `UNAUTH_RATE` 等按来源的限流/限额对所有 v4 来源共用一个额度。现先 `to_canonical()` 再归一。
- **QUIC 客户端对 "服务端拒绝" 的退避与诊断** (`quic.rs`): 服务端为抗探测已把认证失败统一成应用层 close(0) 且不再有专用错误码，客户端原先不退避 —— 口令/时钟配错时每条新流都会重做一次完整 QUIC 握手。现在 `QuicMux` 识别 "刚建连 (<10s) 即被应用层 close(0)" 为服务端拒绝，指数冷却 1s/2s/4s…封顶 30s (冷却内 `open_stream` 立即失败)，首次输出一条 WARN 列出可能原因 (口令不符 / 时钟偏差 / IP 被屏蔽 / 凭据吊销 / 服务端配置了上游中继)。长会话后被关、空闲超时等不计入。注意: 此前的专用码 `QUIC_AUTH_FAILED_CODE` 及 `is_quic_auth_failed_io` 等公开 API 已在上一提交移除，Android 同步时需留意。
- **QUIC 服务端状态门控补集成测试** (`mirage_server/mod.rs`): 起真 `start_quic_server` + 真 `QuicMux`，覆盖 错 token 首流立即关整条连接且客户端进入冷却 / 握手后 5s 无首流被回收 / 合法 token 首流与后续流正常中继。

- **DNS 上游查询单飞** (A7, `dns/server.rs`): 新增通用 `singleflight()`（`OnceCell` 表，初始化完成即摘；leader 被 cancel 时下一个接替），接入 `direct_query`（key 含 **上游集合指纹**）与 `dns_over_tunnel`（key 含隧道 host/port）。同 key 并发 miss 的上游查询与**隧道消耗**从 N 降为 1。等待者用公共 `patch_for_query()` 换上自己的 tx_id/question（否则客户端丢包）；key 含上游集合避免把 CN/境外解析器的不同答案合并。

- **DNS 缓存按 DO/CD 分维 + 大小适配** (A6, `dns/server.rs`): 缓存 key 从 `(domain, qtype)` 改为 `(domain, qtype, DO, CD)`，并新增 `edns_info()`（OPT 的 `CLASS`=客户端 UDP 上限/`TTL` bit15=DO/header byte3 `0x10`=CD，畸形安全回退）。命中时若条目超过当前客户端声明的大小 → 视为 miss 现查。修复三件事：`DO=1` 客户端拿到无 RRSIG 的条目（DNSSEC 降级）、`CD=1` 的上游未验证结果被发给 `CD=0` 客户端（绕过校验）、`4096` 字节条目下发给只声明 `512` 的客户端（越过协议上限）。因本服务只监听 UDP（无 TCP 重试），不用 `TC=1` 截断而是改走现查（代价：key 空间 ×4，命中率略降）。

- **服务端全局并发连接上限** (A5, `mirage_server/mod.rs` + `config.rs` + `startup.rs`): 认证前窗口只受 `hard_deadline`(5s) 约束, 而 accept 循环无任何全局上限 ⇒ flood 可持有 `速率×5s` 个任务与 socket 打满内存/任务表 (QUIC 有 `rt_limiter`, TCP 没有)。现新增进程级 `Semaphore`：`tuning.max_connections`（默认 **8192**，`MIRAGE_MAX_CONNS` 可覆盖，`0`=默认，夹到 `[16,1e6]`），accept 即占名额, 超限**直接关闭连接**并计数（每 500 次采样 WARN）。作用域=全进程（多入站共享），**重启生效**；`check` 对 `<16` 直接报错。

- **抗探测预连改为有界等待** (A1, `mirage_server/handshake.rs`): 移除不减少总连接数却拉大关闭时间偏差的 `PRECONNECT_RATE_PER_SEC`(30/s) 限速，保留 `PRECONNECT_MAX_INFLIGHT=128` 并将配额获取改为 `preconnect_permit(800ms)` 有界等待，过载时仅降级为部分对齐而非完全不对齐，新增降级计数与每 500 次采样告警。
- **DNS 上游响应强制校验 Question 段** (A2, `dns/server.rs`): 新增 `response_matches()`，在 UDP 与 TCP 上游查询路径同时校验 `txid + QR + QDCOUNT==1 + question(域名 ASCII 大小写无关 / QTYPE / QCLASS)` 全等，防止恶意响应污染 `DnsCache`；新增 8 条断言的单元测试。
- **TCP 中继 `shutdown` 独立持有 `dup(fd)`** (A3, `mirage_server/tcp_relay.rs`): 已撤回: 原写法安全 (见 docs/codebase-audit-2026-10.md A3)。
- **握手模板刷新防多样性塌缩与陈旧告警** (A4, `crypto/handshake_cache.rs`): `install_templates()` 在新抓取模板数少于现有缓存时与旧集合并，避免回放退化为单一 ServerHello；连续超过 6 小时（12 个周期）未成功刷新时周期性输出陈旧告警。
- **握手模板刷新单向棘轮与陈旧告警防御** (`crypto/handshake_cache.rs`): 设定 `BATCH=5` 与池上限 `MAX_TEMPLATES=10`；整批拉取成功时整体替换，部分成功时新在前旧在后拼接并截断淘汰最旧，消除单向棘轮导致模板只增不减与旧模板永不淘汰问题；在 `prewarm` 与 `get_server_hello_pfs` 首次成功填充缓存后记录 `LAST_OK_SECS`，并增加初值为 0 时防御不告警，避免初次刷新失败误报已 1.7e9s 未更新。
- **DNS 缓存与单飞按 EDNS 缓冲大小分档** (`dns/server.rs`): 新增 `udp_bucket`（`<=512 / <=1232 / 其它`）并入 `CacheKey` 与 `FlightKey`，避免 512B 客户端与 4096B 客户端的缓存条目互串与并发单飞错误合并；`DnsCache::put` 开头对 `TC=1` 截断响应直接拒绝缓存。
- **dns_over_tunnel 单飞 key 补全出站节点标识** (`dns/server.rs`): 单飞 key 加入出站 `WarmPool` 节点指针标识，防止不同出口节点查同一远端 DNS 被错误合并而串用出口地域相关答案。
- **WebUI 事件委托与脚本/CI 权限加固** (`src/api/index.html` / `install.sh` / `.github/workflows/build.yml`): WebUI 移除动态列表内联事件并统一改为 `data-action` 事件委托；`install.sh` 在 `/dev/urandom` 熵不足时直接报错退出、Brutal 安装改为下载到临时文件、打印其 SHA256 供人工核对, 并经交互确认后执行 (非交互环境直接跳过; 不与任何已知哈希比对)；CI workflow 声明 `permissions: contents: read`。
- 新增全库审计报告 `docs/codebase-audit-2026-10.md`。

### fix: QUIC 单飞/UDP 中继本地改动与全局审计遗留修复 (2026-10-18)

- **TCP 叶子节点转发支持 `Shadowsocks` 出站** (P1, `handler.rs`): `proxy_tcp_target` 此前漏匹配 `OutboundNode::Shadowsocks`，导致直接路由或经 `urltest`/`selector`/`fallback` 选到 SS 出站的 TCP 流量被静默丢弃；现已补齐 `Shadowsocks` 分支并接入连接字节统计。
- **Mirage 出站目标地址长度统一前置校验 (`1..=512` 字节)** (P2/P3, `handler.rs` / `outbound.rs`): 在 `proxy_tcp_target` 与 `OutboundNode::connect` 入口统一拦截空目标或超过 512 字节的目标地址，避免 QUIC lean 分支消耗流配额或在 TCP 隧道 `target_header` 构造时发生 `as u16` 截断。
- **健康检查改持 `Weak<OutboundNode>` 并按节点去重** (P2, `healthcheck.rs` / `outbound.rs`): `start_health_checker` 改为持有弱引用并在每次探测后释放强引用，配置热重载替换旧 `OutboundManager` 后旧探测任务自动退出、不再泄漏 `WarmPool`；同一 `Mirage` 节点被多个策略组引用时仅启动一个探测任务。
- **`tls_raw::ja4` 补齐完整切片边界检查** (P2, `tls_raw.rs`): 对截断或畸形的 ClientHello 切片安全退化，不再因越界索引触发 panic。
- **`quic_obfs::deobfs_datagram` 防御 `stride == 0`** (P2, `quic_obfs.rs`): 当传入 `stride == 0` 时退化为单段长度 `len`，消除死循环风险。
- **`quic_cc` 时钟单调性防御** (P3, `quic_cc.rs`): `ErasureController::maybe_finalize` 改用 `saturating_duration_since`，与文件内其余时间戳差值计算保持一致。
- **QUIC lean 流认证失败日志与双向空闲超时回收** (P3, `mirage_server/mod.rs`): `authenticate_quic_stream_token` 在首次 `WARN` 之后增加 `DEBUG` 级别追踪；`quic_pump` 共享双向 `last_active` 时间戳，在任一方向活跃时不断流、双向均静默达 `relay_idle()` 时自动发 stop 回收孤儿流。
- **Fake-TLS `read_server_handshake` 校验握手消息类型** (P3, `pool.rs`): 仅在 `ct == 0x16` 且 `body[0] == 0x02` (ServerHello) 时提取 `server_random` 与 `cipher_suite`。
- **单飞测试确定性等待** (P3, `quic.rs`): `test_quic_mux_singleflight_shares_connection_and_backoff` 改为等待 `tx.receiver_count() >= 2` 后再触发 Leader 取消，消除高负载下的时序抖动。

## [v0.15.4] - 全局审计修复: API DNS rebinding / 多入站用户管理 / 限速桶热重载 (2026-10-17)

### 升级须知

- **无协议变更**, 与 v0.15.0 ~ v0.15.3 两端完全互通, 可单端升级; Android 端无需同步。
- `gui.listen` 非本机且**未配 `gui.token`** 时, WebUI 只能用 IP 地址或 `localhost` 访问 (用域名/主机名访问返回 403, 防 DNS rebinding); 需要主机名访问请配置 token。
- `/api/users` 行为变化 (WebUI 与 `mirage-rs config` 不受影响): 不带 `inbound` 的操作作用于全部 `mirage_server` 入站; `set_limits` 省略字段改为保留原值; `upsert` 带限额字段返回 422。详见 `docs/api-contract.md`。
- 日志与压缩归档改为 0600 权限, 已存在的旧日志会在打开时收紧。

### fix: 用户管理 API 与按 IP 限速 —— 审计遗留 5 处 (2026-10-17)

- **`/api/users` 覆盖全部 `mirage_server` 入站** (P2): 此前只读写第一个入站, 多入站部署 (如 TCP + QUIC) 下删用户 / 改口令在其他入站不生效, 旧口令仍可登录。现在不传 `inbound` 的操作同步到全部入站, 可用 `inbound: "<tag>"` 只改指定入站; GET 合并全部入站并新增 `inbounds` 字段。
- **热重载沿用限速桶** (P2): 此前每次热重载新建按 IP 的限速表, 已有连接留旧桶、新连接拿新桶, 同一 IP 速率翻倍且逐次叠加。现在限速未变的 IP 沿用原桶; 改了限速的网段换新桶 (已有连接按旧速率跑到断开)。
- **限速表满时不挤掉活跃条目**: 只淘汰无活跃连接的条目; 全部在用时新 IP 共用所命中网段的溢出桶 (偏严, 不会超限)。
- **`set_limits` 改为局部更新**: 不传 = 保留, `null` = 清空, 数字 = 设置 (此前不传也会清空)。
- **`upsert` 带限额字段返回 422** (`limits_not_allowed`): 此前会被静默丢弃, 建出的用户不限速不限额。
- `docs/api-contract.md` 同步; 新增单测 7 个。

### fix: 全局审计 P3 批量修复 —— 配置 / 配额 / 监控 / API (2026-10-17)

- `user_limits`: 时钟接近 1970 年时周期起点算出负天数, `as u64` 回绕成极大值导致该用户永不滚动周期; 截为 0。
- 日志与压缩归档以 0600 创建, 已存在的旧日志 (历史 0644) 打开时收紧 —— 日志含客户端 IP 与访问域名。
- 统计持久化文件为软链接时, 写到真实文件并保留软链接 (此前 rename 会把软链接替换成普通文件; 配置文件已有同样处理)。
- `GuiConfig` 的 `Debug` 输出遮蔽 `gui.token`, 与 `MirageUser` 等凭据结构一致。
- 路由规则 `ip_cidr` 写裸 IP 时按 /32 (/128) 处理, 与 `source_ip_cidr` 一致; 此前会被静默丢弃, 规则失效。
- `tuning.geo_sources.name` 拒绝空名、路径分隔符与 `..` (更新器不再写出 `geodata_dir` 之外, `check` 报错提示)。
- `/api/users`: 判断配置是否变化时比较解析后的 JSON 而非原文, 仅 `reset_quota` 不会再因缩进不同而重写配置、触发热重载。
- WebUI 流量采样拿 eBPF 锁失败时沿用上次读数, 不再在下一秒画出累计值大小的假尖峰。
- 新增单测 6 个 (周期起点截 0 / 日志权限 / 统计软链接 / token 遮蔽 / 裸 IP 规则 / geo 名校验)。

### fix(api): 非本机监听且未配 token 时补上 DNS rebinding 防护 (2026-10-17)

- 此前仅 `gui.listen` 为回环地址时校验 Host; 监听 `0.0.0.0` / LAN IP 且未配 `gui.token` 时完全不校验, 恶意网页可经 DNS rebinding 借局域网访问者的浏览器读写配置与用户。
- 现在未配 token 时一律校验: 回环监听保持原有严格白名单; 非回环监听额外放行任意 IP 字面量 Host (LAN IP 管理不受影响), 域名 Host 返回 403。用主机名访问需配 `gui.token` (install.sh 选「全网开放」已自动生成)。
- 新增单测 `rebinding_host_ok_by_listen_scope`。

## [v0.15.3] - 服务端主动探测加固 + 版本兼容矩阵与迁移向导 + rustls 安全更新 (2026-10-16)

### 升级须知

- **无协议变更**, 与 v0.15.0 ~ v0.15.2 两端完全互通, 可单端升级 (CI 跨版本兼容性 job 已验证 v0.15.2 客户端 ↔ 本版服务端); Android 端无需同步。
- 服务端新增可选调参项 `tuning.client_hello_guard`, 不配置即用默认值; 详见下方条目。
- `rustls` 升至 0.23.46, 修复 RUSTSEC-2026-0346 ~ 0349。
- 仍在 v0.14 及更早版本的部署: 见 `docs/version-compatibility.md` 与 `install.sh` 的并行迁移选项。

### feat(anti-probing): 默认翻转补全（offset 0ms）+ 移除 F 播种负收益 + R3 双模式交替复测全绿 (2026-10-15)

- **R1 默认翻转补全**（`config.rs::default_auth_succ_offset_ms` 100→0, `handshake.rs::AUTH_OFFSET_US`=0）：
  - 彻底清理旧推论“$P \approx 100\text{ms}$（证书检索/CPU/回源）”，更正为 DNS 保活后的真实 Fastly 边缘处理底限 $P_{\text{edge}} \approx 1\sim 4\text{ms}$（证实旧 100ms 系 DNS 解析阻塞产生的历史污染）。
  - 保留 2.0× 纯倍率，消除静态偏置在合法握手注入上的 ~99ms 虚高过冲。
- **R2 彻底移除 F 播种（负收益剔除）**（`mod.rs` & `handshake_cache.rs`）：
  - 彻底删除 `seed_fail_latency_from_cache` 与 `LAST_FAIL_LATENCY_US`。
  - 根因分析：prewarm 仅进行单次 fetch，若偶发遭遇建连抖动（如 S2 遇到 61.16ms），该异常初值会被永久锁定在 EWMA 中且无样本稀释（实质为 FAIL）。冷启动纯倍率与真值差距仅 ~1.5ms，移除播种回归纯倍率冷启动具备极强的网络鲁棒性与自愈性。
- **P6-C 128ms / 59ms 首字节疑点确证与物理收敛**：
  - S1 测得 128ms 确证为静态公式 $2.0\times 2.5 + 100 = 105\text{ms}$ 叠加 $\pm 25\%$ 抖动中位数；S2 测得 59ms 为 61.16ms 播种锁定叠加抖动中位数。R1 与 R2 落地后两节点首字节直接回归真站水平（S1 6~13ms, S2 3~4ms）。
- **R3 真机验证全绿（P5-4 / T3 闭环）**：
  - 三节点 9445 独立测试实例成对交替探测（`--modes badauth,authsucc --interleave -c 20 --first-byte-only`）：
    - **S1**：auto 占比 20/20 (100%), median $\Delta_T = +5.0\text{ms}$ (ci95=[3.0, 7.5]), IQR=6.0ms, PASS。
    - **S2**：auto 占比 20/20 (100%), median $\Delta_T = +1.0\text{ms}$ (ci95=[0.5, 1.0]), IQR=1.0ms, PASS。
    - **S3**：auto 占比 20/20 (100%), median $\Delta_T = +2.0\text{ms}$ (ci95=[1.5, 2.0]), IQR=1.0ms, PASS。
  - 生产原生端口（8443 / 443 / 9443）全周期持续在线、零扰动。
- **启动时序并发优化**（`mirage_server::mod.rs`）：
  - 伴随 R2 移除 F 播种，"串行等待 DNS 保活防 EWMA 污染"的门禁约束解除。
  - `keep_warm_dns` 与 `prewarm` 改由 `tokio::join!` 并发执行，将最差异常启动等待从 $2\text{s} + 5\text{s} = 7\text{s}$ 压减至 $\max(2\text{s}, 5\text{s}) = 5\text{s}$。
- **评测口径与运维指引补充**（`docs/plan-phase6-dns-optimization.md`）：
  - 显式澄清 R3（`--first-byte-only`）针对热缓存口径，冷缓存保活有效性由 §6.1 覆盖（>65s 间隔下 `resolve_us ≈ 21µs`）。
  - 追加 CDN 迁移运维指引：当前默认 `offset=0` 依托于 Fastly $F \approx 2\times\text{cam\_rtt}$ 特征；迁移其他 CDN 时须按 $P = \text{fail\_us} - \text{cam\_rtt\_us}$ 重新实测定级。

### feat(anti-probing): 生产默认值翻转至 Tier B（1×RTT 50~200ms）+ 开启 auto_calibrate (2026-10-14)

- **生产默认定档翻转**：
  - `src/config.rs`：`default_preconnect_mult` 2→**1**、`default_preconnect_min_ms` 100→**50**、`default_preconnect_max_ms` 500→**200**、`default_auto_calibrate` false→**true**。
  - `src/startup.rs`：未配置 `tuning` 时的回退默认值与 `config.rs` 保持严格一致（使用 `unwrap_or_else` 绑定）。
  - `src/proxy/mirage_server/handshake.rs`：全局原子初始值同步翻转（`PC_MULT`=1, `PC_MIN_US`=50_000, `PC_MAX_US`=200_000, `AUTO_CALIBRATE`=true）。
- **自校准上限护栏**（`handshake.rs::injection_base_us`）：
  - 增设 `MAX_AUTH_SUCC_INJECTION_US = 500_000` (500ms) 护栏；若全局 EWMA 采样的 F 样本大于 500ms，触发 WARN 并回落静态公式，最终注入值严格封顶 500ms，防止异常慢链路导致合法握手延迟失控。
- **真机验收定案（Phase-6）**：
  - S1 / S2 / S3 三节点真机验证全绿通过：`resolve_us` (EWMA) 收敛至 **1~21µs**（S1 降幅 99.98%），`pc_ready_us - ①` 收敛至 **1.86~3.26ms**（S1 从历史 +156.1ms 彻底归零），同连接常数 $K$ 收敛至 **+2.2ms / -20.9ms / -8.0ms**（满足 $|K| \le 50\text{ms}$），`authsucc` 热缓存对照 20/20 PASS。
- **测试**：新增 `test_config_startup_defaults_consistency` 与 `test_tier_b_implicit_vs_explicit_config_identical`，单测 531 passed，门禁 0 命中。

### perf(anti-probing): 伪装站 DNS 保活（E13 闭环）+ 解析/连接耗时分裂度量 (2026-10-13)

- **DNS 保活**（`resolver::keep_warm_dns`）: 伪装站域名按 `TTL × [0.65,0.85]` **抖动**后台刷新，幂等、启动不阻塞（首次解析 await 2s 上限）、解析失败保留旧 IP 且**陈旧上限 1h**。
  动机与实测（Phase-5 §E13）: 60s TTL 对"连接间隔 > 60s"的场景必然过期（`empty` 探测、`badauth` 等真站 idle 关闭、安静服务器的偶发合法连接），而解析耗时会被算进 `pc_ready_us` 与 F ⇒ **1:1 抬高可观测的关闭时间偏差**。S1 解析 ≈153ms ⇒ 其 Δ 从 ~53ms 涨到 ~206ms（S2/S3 仅 ≈3~5ms）。
- **度量**（`handshake.rs` / `camouflage_rtt.rs`）: `[CH-GUARD]` 增 `cam_rtt_us=`（纯 connect EWMA）与 `resolve_us=`（解析 EWMA）⇒ "解析是否回到关键路径"与 `P_edge` 从此**逐连接可证**，不再依赖推断。
- **F 冷启动播种**（`handshake_cache::last_fail_latency_us` + `mod.rs::seed_fail_latency_from_cache`）: 用 prewarm 取模板的"connect + 真站首包"全时延（**零新增流量**）播种自校准的 F，使 `auto_calibrate` 从首个连接起即覆盖；**门禁 `resolver::cache_fresh`** —— DNS 未热则跳过播种并 WARN（避免把解析耗时灌进 EWMA）。
  ⚠️ 顺序：`keep_warm_dns(...).await` **必须**排在 `prewarm` 之前。
- **分析器**（`scripts/phase5-analyze.sh`）: `tiers`/`gap750` 补每档 **①参数自检** 与 `fail/cam_rtt/resolve` 中位数（空字段显示 `n/a`）。
- **测试**: +5 单测（保活间隔 < TTL 且落在抖动区间 / 陈旧延长边界 / IP 字面量短路 / 缓存热度查询 / resolve EWMA）⇒ 530 passed。
- **计划**: `docs/plan-phase6-dns-optimization.md`（判据预注册：服务端因果量 + 冷/热穿插对照 + 负例；默认值翻转三处位置与护栏）。

### fix(anti-probing): 冷启动注入虚高 + 降级态可观测 + Phase-4 报告归因勘误 (2026-10-11)

- **冷启动不再叠加 `offset`**（`injection_base_us`）: `auto_calibrate` 开启但尚无 F 样本时，注入从
  `2×cam_RTT + offset` 改为**纯倍率** `2×cam_RTT`。依据：实测 `F ≈ 2×cam_RTT + P` 且 `P ≪ offset`
  （静态偏置是按某一节点定档的），叠加会凭空引入 ~100ms 虚高。`offset` 自此**只在
  `auto_calibrate=false` 时生效**（含单测）。
- **出站边缘可观测**（`camouflage.rs`）: 伪装站连接落到的边缘 IP **变更时打印**（`伪装站出站边缘: <ip>`）。
  同源 baseline 复核时，baseline 探针与转发连接必须落同一 IP，否则 `Δ = T_mirage − B_srv` 会混入
  “不同 CDN 边缘的空闲超时差”（Phase-4 的残差 `K` ≈ 300~600ms 疑因此）。
- **降级态启动提示**（`startup.rs`）: `auto_calibrate=false` 时启动 **WARNING**（静态 `P` 换节点/换伪装站
  后会残留）；auto 开启时打印“有 F→F；冷启动→纯倍率”的语义。
- **Phase-4 报告勘误 E8–E12**（`docs/phase4-real-machine-verification-report.md` §8）:
  “B 比 C 优化 41%”归因撤销（三档实测的**客户端 RTT 并不同**，且 `Δ_C−Δ_B` ≫ `①_C−①_B`），
  定档理由改为**机制上界收紧 + 实测不劣性**；`ch_read_us` 列与 Tier A S1 行标记待核/待复测；
  因果硬门改述为 `T_ready < gap_actual`；新增“同连接对齐（`Δ ≈ pc_ready_us`）”复测口径。
- **修 CI 门禁**（`examples/probe_close_timing.rs`）: Phase-4 追加参数/缩进后 `clippy --all-targets -D warnings`
  变红（`too_many_arguments` / `doc_overindented_list_items`），已修复。
- 待复测（代码默认值**暂不翻转**）: Tier A S1 行复测、`Δ ≈ pc_ready_us` 同连接核对、解析 IP 一致性。
- **新增复测规范与分析器**: `docs/plan-phase5-verification.md`（判据预注册：同会话交替、baseline 同边缘 IP、`rtt_us==0 ⇒ ① 取上限` 的分支说明）+ `scripts/phase5-analyze.sh`
  （只读日志，输出中位数/IQR/Wilson/中位数 bootstrap 与 PASS/WEAK/FAIL；含空列表与条数不一致守卫，mawk 兼容）。

### feat(anti-probing): Phase-3 三节点实测闭环 —— 自校准验收 / 反向不对称免疫 (2026-10-10)

- **反向不对称免疫**（`9fd42d8`）: 新增 `CamouflageRtt::observe_connect_failure()`——建连彻底失败时
  **归零** `cam_rtt` 与注入用的 F（EWMA），配合 `injection_base_us` 首行 `cam_rtt_us == 0 → 0` 守卫，
  消除"伪装站不可达时 auth-succ 反而比 auth-fail 慢"的反向侧信道（旧实现无条件注入 offset）。
  实测（S3 强制建连拒绝，n=10 成对）：`inj_us = 0`、Δmean **+1.7ms**、95% CI [−28.2, +31.6] ∋ 0。
- **度量字段**（`9fd42d8`）: `[CH-GUARD]` 增 `fail_us=`（自校准 F 的 EWMA）与 `inj_us=`（本次注入基准），
  使"自校准是否生效"在**服务端可证**（`fail_us == inj_us`，µs 级），不依赖客户端侧推算。
- **`auto_calibrate` 入 config**: `tuning.client_hello_guard.auto_calibrate`（默认 **false**，静态公式兜底），
  env `MIRAGE_CH_AUTO_CALIBRATE` 仍可覆盖（不再每握手 `std::env::var`）。
- **空连接探测优化**（`a189030`）: 空 ClientHello 不再等待"真站首字节"（它永不主动推送），直接进入双向透传，
  避免 idle 重试；⚠️ 同一提交把非空 CH 的 `probe.write_all` 失败由 `Err` 改为 `Ok`（不再换连接重试/回落
  合成模板）——**待 Phase-4 复核是否有意为之**，见 `docs/plan-phase4-verification.md` §0-B。
- **实测结论（详见 `docs/phase3-real-machine-verification-report.md`）**:
  - `judge_silence = 1000ms` **保持**（550/750ms 弱网重传下 18/18 零误杀）；`500ms` 档**已实测证伪**（gap≥550ms 时 0/5 误杀）。
  - `①` 预连收紧的**收益排序未能与测量噪声区分**（baseline 跨轮跨度 656ms > A/B/C 间差异）→
    **默认档保持 `2×, 100~500ms`**，是否收窄到 `1×, 50~200ms` 由 Phase-4 的**同源 baseline** 复测定档。
  - `Δ = ① + cam_rtt + (cam_idle − baseline_idle)`：baseline 与转发路径**不同源**时会混入 CDN 边缘的空闲超时差异
    （S3 实测 Δ 为负即此因），故 Δ 类指标必须先同源化。

### fix(anti-probing): auth-succ 时序注入按实测定档 —— 「倍率 + 固定偏置」(2026-10-08)

- **来源**: S1/S2 真机 A2 实测 (见 `docs/real-machine-verification.md` A2.1–A2.3): 只注入 `2 × cam_RTT` 时
  auth-succ 比 auth-fail **系统性快 118~125ms** (Δp50, n=20)。
- **根因**: auth-fail 的实际耗时 = `2 × cam_RTT + P`, 其中 `P` 是**伪装站/CDN 对 ClientHello 的固有处理底限**
  (证书检索/CPU/回源, ~100ms), **与 RTT 无关**。纯倍率调节在高 RTT 链路过冲、低 RTT 链路补不足
  (实测 2.5× 反而把 S1 的 Δp50 从 −224ms 拉到 −397ms)。
- **改动**: 注入公式改为 `(auth_succ_mult_x10/10 × cam_RTT + auth_succ_offset_ms) × jitter(75%~125%)`,
  参数入 `tuning.client_hello_guard` (**默认按实测 `2.0× + 100ms`**), `check` 拦非法值
  (`auth_succ_mult_x10 ∈ 1..=100`、`auth_succ_offset_ms ≤ 2000`)。
  环境变量: `MIRAGE_CH_AUTH_MULT_X10` / `MIRAGE_CH_AUTH_OFFSET_MS` (旧名 `MIRAGE_DELAY_MULT_TENTHS` /
  `MIRAGE_DELAY_OFFSET_MS` 仍兼容, 不破坏真机 A/B 脚本)。
- **顺带修冷启动**: 由于偏置非 0, **无 RTT 样本时也注入偏置** (旧实现 `rtt == 0` 则完全不注入 →
  刚启动时会重现"合法秒回、探测慢 2×RTT"的 T5 窗口)。
- **实现细节**: 参数改在**启动时**一次设定 (旧实现在每次握手内联 `std::env::var`, 热路径上加锁+分配);
  注入公式抽为纯函数 `auth_succ_delay_us` 并加单测 (含饱和、无 RTT 样本两例)。
- **换伪装站需重校**: `P` 按 Fastly 测定; 换 Cloudflare/Akamai 等应重跑 A2 并调 `auth_succ_offset_ms`
  (自校准方案记为后续方向, 见设计文档 §6.2)。
- **待复测**: 用新默认重跑 A2.1 (n ≥ 20), 并以"|Δ| 落在同轮测量噪声 (≲1σ)"为判据 (原"个位数 ms"过严)。
- **顺带修了一个初始化顺序缺陷** (验证新参数时发现): 默认配置模板的创建原本在
  `scan_runtime_config` **之后**, 而后者才是把所有全局调参 (含本节的 `MIRAGE_CH_*` 覆盖与启动日志)
  设进全局静态的地方 → **配置缺失时 (全新安装首启) 这些参数会静默回落到编译期默认值且无生效日志**, 很难排查。
  已把模板创建提前到 scan 之前 (`lib::ensure_default_config`), 并在服务端模式下 WARN 说明写入的是
  **客户端**模板 (无需静默降级)。

### fix(anti-probing): 对齐/容错分离 —— 推测性预连 + 宽容判定期限（修丢包误杀合法客户端）(2026-10-06)

- **修 P1（可用性缺陷）**: 上一版把"何时转发"与"静默多久判为探测"合成一个 `clamp(2×RTT, 100ms, 500ms)`
  窗口。但真实 Chromium ClientHello ~1786B（`tests/test_tls_fingerprint.rs::chromium_size_matches_real`）
  在 IW10 下**背靠背**发出（段间隔 ≈ 0），真正出现间隔的只有**丢包** —— 那时发送端已无数据可发，只能等
  TLP(≈2×SRTT)/RTO(≥200ms)，而窗口下限 100ms 扛不住 → **丢段的合法客户端被判成探测转发去真站**。
- **拆成三个时钟**（详见 `docs/client-hello-timing-design.md`）: ① 预连触发 `clamp(2×RTT, 100~500ms)`
  （对齐）· ② 静默判定期限默认 1000ms（容错，必须大于 TCP 重传退避）· ③ 总时限 5000ms（slowloris 兜底）。
- **推测性预连**: accept 后延迟 ① 仍未见完整 ClientHello → 后台连一条伪装站连接备用；真站空闲计时起点
  ≈ 探测者连上 + ①（**对齐**）；合法快客户端在此之前读完 → 任务被 abort → **零**预连；认证成功则关掉它。
  **未采用评估文档 §4 的方案 A**（accept 即预连）：对齐上限同量级，但会把到伪装站的连接量放大到接近
  入站连接数，与取消预热的初衷冲突。
- **预连自带预算**（独立于反射守卫）: 全局在途 ≤128 + 全局发起速率 30/s；预算不足自动退化为按需建连
  （只损失对齐）。反射守卫仍在**转发时**计数 —— 用它们给预连计数会惩罚触发预连的合法慢客户端。
- **修 P2（DNS 进关键路径 / 污染 RTT 样本）**: 伪装站连接改经 `proxy::resolver::resolve_cached`
  （60s 缓存 + 尊重 `tuning.dns_tcp_resolver`），DNS 排在计时之外 → `cam_RTT` 只含 TCP connect
  （注入量 `2×cam_RTT` 才准）；顺带修掉"出向 UDP 被封的 VPS 上每次探测都要先等 DNS"。
- **修 P2（冷启动时序对齐失效）**: 用 `HandshakeCache` 预热/刷新本来就有的那次建连播种 `cam_RTT` 初值
  （零新增流量，`handshake_cache::last_connect_us()`），并每 30 分钟重播一次防过时。
- **可观测性（修测量方法的幸存者偏差）**: `MIRAGE_CH_MEASURE=1` 输出 `[CH-GUARD]` 行，**含 Fallback
  样本**与 `max_gap_us`（只统计"到达之间"的间隔）—— "丢包误杀"因此可计数
  （`outcome=fallback && pre_tls=1 && max_gap_us≥150ms`），首次出现打 WARN 并给出调参指引。
- **P3 清理**: `observe_connect` 读-改-写改 CAS（并发丢样本）；重试注释与行为对齐（connect 失败不重试，
  多候选已在内部试过）；测试裕量放大（30ms/100ms → 200ms/2000ms）。
- **配置/环境变量**: `tuning.client_hello_guard { preconnect_mult, preconnect_min_ms, preconnect_max_ms,
  judge_silence_ms, hard_deadline_ms }`；`MIRAGE_CH_*` 覆盖；`check` 拦 `judge_silence_ms < 200`。
- **测试**: 新增 P1 回归 `retransmit_gap_within_judge_is_tolerated`（重传间隔 < 判定期限必须读完）、
  对照锚点 `retransmit_gap_beyond_judge_is_forwarded`、`read_timing_excludes_trailing_silence`、
  预连优先 `preconnected_socket_is_used_without_new_connect`、并发 EWMA 等。**521 lib 测试全绿**。

### feat(anti-probing): 延迟预连取代伪装站预热连接池 + ClientHello 静默间隔读取 (2026-10-06)

- **动机** (见 `docs/active-probing-assessment-2026-10.md`): 旧 `CamouflagePool` 后台常驻 8 条到
  camouflage_host 的预连, 供 auth-fail / 读取异常路径即时取用。它消除了 auth-fail 分支的 TCP
  3-way 时延侧信道, 但把**池中连接的已存在时长**继承给了真站的 idle-timeout —— 探测者 (空连接 /
  半截 ClientHello) 看到的关闭时间比真站提前 8~14s (实测 46.6~56.0s vs 真站 60.3~64.0s), 可区分 (T2/T3)。
- **延迟预连**: 转发路径改为**判定要转发的时刻即时建连** (失败重试一次 → 回落合成模板),
  池龄恒 ≈ 0 → 真站 idle 计时起点与探测者连上的时刻只差一个服务器→伪装站 RTT。同时不再有后台
  常驻连接打伪装站 (旧 ~0.32 conn/s 的 churn 消失, 只有真实探测/异常才建连)。
- **静默间隔读取**: `read_client_hello` 从 "单一 5s 总截止" 改为 "**最后一次收到数据后静默
  quiet_timeout 即判异常**" (+ `hard_deadline` 5s 兜底防 slowloris 滴发)。合法慢客户端
  (ClientHello 分多段 / 丢包重传) 会持续发 → 永不触发静默, 不受高延迟环境影响。
- **RTT 自适应窗口 (可配)**: 窗口 `= clamp(mult × 客户端 RTT, min_ms, max_ms)`, RTT 取自内核
  `TCP_INFO.tcpi_rtt` (已建立连接零成本读取, 不发包), 默认 `2 / 100ms / 500ms`, 供真机 A/B 调参。
  ⚠️ **这个窗口把"对齐"与"容错"合成一个参数 —— 已被上一节（对齐/容错分离）修正**: 窗口下限 100ms
  小于 TCP 重传退避 (RTO≥200ms), 会把丢段的合法客户端误判成探测。现称 ① `preconnect_delay`,
  对应 `tuning.client_hello_guard.preconnect_*` / `MIRAGE_CH_PRECONNECT_*`。
- **auth-succ 时序对齐同步调整**: auth-fail 现为即时建连 (建连 RTT + 转发 RTT = 2 × cam_RTT),
  故 auth-succ 注入量由 1 × 翻倍到 2 × cam_RTT (T5 无时序侧信道)。RTT EWMA 由每次即时建连测量维护
  (`camouflage_rtt.rs`, 取代 `camouflage_pool.rs`)。
- **测试**: 静默语义 (分段到达不误判 / 滴发被 hard deadline 兜底)、自适应窗口、按需建连 (触发前
  0 连接、触发后恰好 1 条) 均有单测。端到端关闭时间对齐仍需真机复测 (见文档)。
- **审查修复 (P2 ×2)**: ① 静默窗口初始化移出 `if let Some(tuning)` 块 —— 配置未写 `tuning` 时
  `MIRAGE_QUIET_*` 环境变量覆盖与启动日志此前不生效; ② `MIRAGE_QUIET_MIN_MS` / `MAX_MS` 为 0 时忽略
  (回落配置值), 防止窗口归零把所有合法 ClientHello 判为异常 (与 config `check` 的 `min_ms > 0` 一致)。

### docs: 新增实机验证任务列表 `docs/real-machine-verification.md` (2026-10-06)

- 汇总**所有需要真机 / 真实网络 / netns 才能完成的验证项** (单测覆盖不到的时序、内核、真实链路
  行为), 每项给出来源、步骤与判据。首期收录: A1 T2/T3 关闭时间端到端对齐 · A2 **auth-succ 与
  auth-fail 首字节时延差核对** · A3 `T_quiet` 参数标定 · B1–B3 探测面 (SNI/IP 对照 / 生产升级 /
  伪装站就近) · C1–C4 内核/eBPF (TCP listener 复核 / LPM CPU 热点 / ICMP 反射) · D1–D3 传输性能
  (UDP mux 带机量 / QUIC 不超发 / QUIC 反识别) · E1–E2 泄漏测试补全 · F1–F2 工程与供应链。

### fix(transparent-udp): 网关透明 UDP 主 socket 接收缓冲加大到 4MB (2026-10-06)

- 全部 LAN UDP 汇入一个主 socket, 默认 rmem (~208KB) 在高并发下溢出 (`UdpRcvbufErrors`)。改为
  `SO_RCVBUFFORCE` 4MB (失败回落 `SO_RCVBUF`), 启动日志打印实际值。
- 实测 (netns, A/B 各 3 轮): 主 socket 丢包每轮 1405~1776 → 0; 2000 并发数据报丢失 5.6% → 3.1%。
  并发拐点不变 —— D1 复查确认斜坡拐点来自流翻转累积 (mux sid 槽 K×512, 60s 回收), 单级加压 2000 并发 99.5% 通过。

### docs: 实机验证 C1–C3 / D1–D2 回填 (2026-10-06)

- C1 TCP listener 分水岭 ✅ · C2 LPM 非热点 (12 万 pps 下 `trie_lookup_elem` 0.77%, 低于内核路由查找) → 不加 flow cache ✅ ·
  C3 fake-IP ICMP 本地反射且 WAN 口无 ICMP ✅ (netns 三段网关拓扑)。
- D2 QUIC 定速在无丢包链路上全部 ≤ 设定值、零队列丢弃 ✅ (netns + 实链路)。
- D1 UDP mux 突破 pool_size (关 mux 拐点 <100, 开 mux ≈1000–1400) ✅; 但上限不是 MAX_FLOWS 4096,
  而是网关透明 UDP socket 接收缓冲溢出 (`UdpRcvbufErrors`), 记为后续可选优化。

### docs: 验证与测试交接指南 `docs/verification-handoff.md` (2026-10-06)

- 面向**接手的 AI 模型 / 协作者**: §1 零成本门禁 (完整命令 + 预期/判据) · §2 本次改动的不变量 ↔
  锁定它的测试 (含"未覆盖、必须真机验"的 I10–I12) · §3 真机项索引 (指向 real-machine-verification)
  · §4 判据总表 · §5 结果回填模板与验证记录表 · §6 红线与陷阱 (端点护栏 / 协议冻结常量 / 本次
  特有陷阱) · §7 文件与命令速查 · §8 交接清单。

### test(tooling): 实机探测采集工具 + A3 标定度量 (2026-10-06)

- 新增 `examples/probe_close_timing.rs`: 对多个 target 并发发起 `empty` (空连接) / `partial`
  (半截 ClientHello) / `badauth` (完整但 token 错误) 三种探测, 逐条记录 `connect_ms` /
  `first_byte_after_connect_ms` / `close_ms`, 输出 P50/P95/P99, 并对第 2..n 个 target 给出相对
  第 1 个 (真站基线) 的 Δp50。服务 `docs/real-machine-verification.md` 的 A1 (T2/T3 关闭时间
  对齐) 与 A2 (auth-succ vs auth-fail 首字节时延)。用法:
  `cargo run --release --example probe_close_timing -- -t <真站>:443 -t <Mirage>:443 --count 5`。
- `handshake.rs` 新增 opt-in 度量: 设 env `MIRAGE_QUIET_MEASURE=1` 时, 每个读完整 ClientHello 的
  连接输出 `[QUIET-MEASURE] ch_read_us=… bytes=… authed=… quiet_us=… rtt_us=…`, 供 A3 用真实流量
  分布标定 `tuning.client_hello_quiet` 的 min/max。默认关 (零开销)。

### docs: 主动探测专项加固评估 (2026-10-05)

- 新增 `docs/active-probing-assessment-2026-10.md`: 基于晚高峰观察到的疑似 GFW 主动探测, 实测探测者能否把 Mirage 与真实伪装站区分开。ServerHello 时延仅多 3–7ms (低风险); **空连接与半截 ClientHello 的关闭时间比真站提前 8–14 秒 (可区分)**, 根因是转发时使用了已存在 0–27 秒的预热连接。给出加固建议: P1 建连即预连伪装站以对齐空闲超时, P2 验证 SNI 与 IP 一致性的作用, P3 探测可观测性, P4 生产服务器升级, P5 伪装站就近。

### docs+feat: 版本兼容性矩阵、install.sh 并行迁移向导与 CI 发布版本互通测试 (2026-10-16)

- **版本兼容矩阵与迁移指南**（`docs/version-compatibility.md`）：新增客户端 × 服务端版本兼容矩阵（v0.14 及更早 / v0.15.x / v0.15.2 之后），阐明 v0.15 密码学断代原因与老版本双端口平滑迁移步骤；README 同步兼容性说明与路线图状态位。
- **install.sh 升级向导加固**：检测到本机 mirage 版本 < v0.15.0 时提示协议不兼容与客户端同步升级警告；提供原地升级、新端口并行迁移（老服务保持运行、新版独立配置与服务、打印后续迁移与下线老服务命令）及取消选项；非交互模式保持默认行为并记录警告。
- **CI 跨版本互通兼容性测试**（`scripts/interop-prev-release.sh` & `.github/workflows/build.yml`）：自动拉取上一个已发布 Release 的客户端二进制（校验 SHA256SUMS），与当前源码构建服务端在 127.0.0.1 回环经 SOCKS 穿透下载多兆字节文件 3 次，全量校验文件尺寸与哈希一致性；CI 中作为独立 job 门禁运行。

### fix(ci): rustls 升级修复 4 个安全公告 + 适配新版 Rust 弃用告警 (2026-10-16)

- `rustls` 0.23.45 → 0.23.46：修复 RUSTSEC-2026-0346 / 0347 / 0348 / 0349（cargo-deny 门禁报红）。
- `src/proxy/user_limits.rs`：新版 Rust 将 `AtomicU64::fetch_update` 改名 `try_update` 并标记弃用，CI 的 `-D warnings` 因此报错；该处加 `#[allow(deprecated)]`，保留旧名以兼容旧工具链。

### docs: 多版本实测对比 (v0.5 → v0.15.2) + 测试路径说明 (2026-10-05)

- `docs/benchmark-2026-09.md` 新增 §5: 7 个大版本在两台 VPS 上的直连 (穿 GFW) 长时间观测、处理效率、抗审查静态测试 (主动探测回应 / 原样重放 / OpenGFW fet·trojan / ClientHello·ServerHello 特征)。结论: TCP 性能自 v0.5 起持平; 实测可量化的抗审查提升集中在 v0.15 (非 TLS 探测回应与真站一致、ServerHello key_share 不再跨连接重复)。
- 测试环境补路径说明: 此前由本地客户端发起的公网测试经局域网网关代理出境、不直接穿过 GFW, 涉及「GFW 如何对待该流量」的结论以国内直连客户端数据为准。
- §5.4 晚高峰直连复测: 443 与非 443 仍无差异; QUIC 定速与 hysteria2 持平 (约 58 vs 57 Mbps), 比 TCP 快约 3.7 倍; 观察到疑似 GFW 主动探测 (国内 IP 池回连 3 个特定端口共 50 次, 含 v0.15.2), 探测均获真站回应, 之后未发生封锁。

## [v0.15.2] - release 二进制带上 QUIC + QUIC 高丢包吞吐修复 + install.sh brutal 版本可选 (2026-10-04)

### 升级须知

- **无协议变更**, 与 v0.15.0 / v0.15.1 两端完全互通, 可单端升级; Android 端无需同步。
- **release 二进制首次包含 QUIC 传输** (实验特性): 只有配置了 `transport: "quic"` 的入站 / 出站才会监听或使用 QUIC, 不配置时行为与之前完全一致。
- **QUIC 默认流控窗口 2MB → 8MB** (两端): 已在用 QUIC 且未显式设置 `quic_window_mb` 的部署会自动生效; 依赖本版自带的 quinn-proto 补丁 (乱序段上限 1024 → 8192), 自行编译时请保留 `third_party/quinn-proto` 与 `[patch.crates-io]`。
- QUIC 入站 / 出站配置 `brutal_rate_mbps` 即启用 QUIC 定速模式 (公网实测 78–84 Mbps, 同线路 sing-box hysteria2 67–78)。
- `install.sh`: brutal 默认速率 50 → 100 Mbps, 可选 v2 / v1.0.3 版本; 仅影响新安装 / 重新配置。

### build(release): release 二进制带上 QUIC 传输 (2026-10-04)

- `release.yml` 全部 8 个目标改为 `--features quic` (有 eBPF 的目标为 `quic,ebpf`): QUIC 代码随 release 发布, 但仍是实验特性 —— 只有配置了 `transport: "quic"` 的入站 / 出站才会监听或使用 QUIC, 不配置时行为与之前完全一致。`cargo build` 默认仍不编 QUIC。
- 依赖面: 新增的均为纯 Rust 库 (quinn / quinn-udp / rcgen 等); aws-lc 在默认构建中本已存在 (经 reqwest → rustls), 交叉编译无新增 C 依赖。
- CI (`build.yml`) 补 `cargo clippy --all-targets --features quic` 一步 (此前 quic 只跑 lib 单测与 e2e)。

### fix(quic): 修复高丢包下吞吐被流控窗口卡住 —— quinn-proto MAX_CHUNKS 补丁 + 默认窗口 8MB (2026-10-04)

- **根因** (本机 netns + netem 实验坐实, 见 `docs/quic-transport-design.md` §5.9): 2MB 流控窗口在丢包时被队头阻塞卡住 (180ms / 10% 丢包下定速与 erasure 都只有 ≈30 Mbps, 与 CC 无关); 而窗口放大后 quinn-proto 的乱序段上限 `MAX_CHUNKS = 1024` 会被突破, 接收端以 `too many gaps in stream buffer` 断开连接 (公网偶发的 2.3 Mbps 塌陷同源)。quinn-proto 0.11.19 仍为 1024。
- **新增 `third_party/quinn-proto`**: quinn-proto 0.11.17 原样副本, 经 `[patch.crates-io]` 替换, 只把 `MAX_CHUNKS` 改为 8192; 原因、安全取舍 (未认证对端最坏 defragment CPU 上升, 内存仍受接收窗口约束) 与升级重打步骤见 `MIRAGE-PATCH.md`。端点门禁排除 `third_party/`。
- **QUIC 默认流控窗口 2MB → 8MB** (`config::DEFAULT_QUIC_WINDOW_MB`, 两端统一; 下载方向起作用的是客户端接收窗口)。`GAP_SAFE_CHUNKS` 同比例 800 → 6400。
- **效果** (netns, RTT 180ms, 100 Mbps): 10% / 20% 丢包下定速 66–71 / 49–61 Mbps, sing-box hysteria2 63–73 / 50–60, 基本持平 (补丁前 27–31 / 20–23); erasure 也由 27–31 升至 47–66; 无丢包定速 50 实测 43–44 不超发。详见 `docs/benchmark-2026-09.md` §3.5。
- **公网复测** (晚间, 丢包 5–20%): 定速 78–84 Mbps vs hysteria2 67–78, erasure 61–79 (补丁前 58–76 / 31–63); 服务端 CPU 定速约少 20%。详见 §3.6。

### feat(quic): QUIC 定速模式 (复用 brutal_rate_mbps, 实验) (2026-10-03)

- **新增 `quic_cc::FixedRateConfig`**: transport=quic 时, 服务端入站配了 `brutal_rate_mbps` 即下行按该速率定速发送, 客户端出站配了即上行定速; 不配仍为 erasure CC, 行为不变。一个客户端一条 QUIC 连接 (mux), 速率天然按客户端计。
- **窗口公式**: rate × smoothed RTT / ack_rate² —— ack_rate 取最近 5 个 1 秒槽的送达率 (下限 0.8, 样本不足 50 个 MTU 视为无丢包), 第一次补偿丢包重发量、第二次补偿丢失包判定前占用的窗口; 无丢包时为 1 不超发, 最多约 1.56 倍。丢包只记账不退让; gap-safety 封顶 (防 quinn 乱序上限关连接) 照常, 抽为 erasure 与定速共用的 `gap_safe_cap`。
- **`QuicCc` 枚举** 取代原 `erasure: bool` 参数 (Stock / Erasure / FixedRate); `MIRAGE_QUIC_CC=off|erasure` 覆盖时不走定速。
- **实测** (晚间, 丢包 5–35%): 定速 100 → 58–76 Mbps, erasure 31–63, sing-box hysteria2 77–90, TCP+brutal 100 4–32; 与 hysteria2 差距由 37% 缩到约 20–25%。详见 `docs/benchmark-2026-09.md` §3.4 与 `docs/quic-transport-design.md` §5.8。

### feat(install): brutal 版本可选 (v2 / v1.0.3) + 脚本语法与显示结构优化 (2026-10-02)

- **`install.sh` 支持选择 Brutal 版本 (v2 最新 / v1.0.3 老内核兼容)**:
  - 自动读取 `/sys/module/brutal/version` 探测当前已加载模块版本；检测到 1.x 时提示无分组限速（多连接并发叠加超发），并支持交互更换版本。
  - 安装/更换菜单提供三个选项：1) v2 最新（推荐，按客户端分组限总速，需内核 ≥ 5.10）；2) v1.0.3（兼容老内核，单连接独立限速）；3) 不安装（使用系统默认 BBR）。默认回车选择 1。
  - 内核低于 5.10 时选项 1 标注不支持，若仍选则提示并自动转用 v1.0.3；已加载其它版本更换时追加 `-f` 强制覆盖重装。
  - 已加载时进入更换流程又选「不安装」→ 保持当前模块 (仍视为 brutal 可用); 更换后若内核里仍是旧版本 (运行中服务占用模块无法卸载), 明确提示需重启或 `rmmod brutal && modprobe brutal`, 不误报「已装好」。
- **脚本语法与健壮性优化**:
  - 修复 `install.sh` 全部 warning 级别 shellcheck 告警（SC2155 变量声明与命令替换分离、SC2206 安全 IFS 切分数组、SC2318 修复同一 local 声明中连续引用等），严格保持语义与控制流等价。
- **显示结构统一**:
  - 新增 `section_box` 辅助函数收敛说明框输出，统一伪装 SNI 说明与 Brutal 限速说明的终端排版与边框风格。

### docs: 实测记录 + install.sh brutal 默认策略按实测调整 (2026-10-02)

- **新增 `docs/benchmark-2026-09.md`**: v0.15 真实链路功能 / 安全实测、443 与非 443 端口对照 (晚高峰 + 白天)、与 sing-box 1.13.14 的吞吐 / CPU / 内存对比 (回环 + 白天 + 晚间, 含 hysteria2 vs Mirage QUIC)、brutal 与 BBR 对照。服务器与客户端均以代号表示, 不含真实地址。
- **`install.sh` brutal 默认速率 50 → 100 Mbps**, 取值建议由「出口带宽 30–50%」改为「客户端实际跨境带宽, 一般 50–150, 不建议超过 200」(实测 50 被硬限在 ≈48, 200 重传 ≈30%); 删除与实现不符的「不适合的链路会自动回落到 BBR」(服务端无自动回落)。端口提示注明非 443 实测无性能差异。
- **README 计划池新增「QUIC 定速模式 (待选优化)」**: 晚间 Mirage QUIC 51 vs hysteria2 81 Mbps, 定位为 CC 策略差异 (erasure CC 自适应 vs 定速), 方案为复用 `brutal_rate_mbps` 语义的可选定速发送。

## [v0.15.1] - v0.15 实测修复 + `mirage-rs config` 交互式配置编辑 (2026-10-02)

### 升级须知

- **无协议变更**, 与 v0.15.0 客户端 / 服务端完全互通, 可单端升级; Android 端无需同步。
- 服务端每连接日志 (目标地址等) 由 info 降为 debug: 默认 `log_level: info` 下不再落盘用户访问记录, 排障需临时调到 debug。
- 手动下载 glibc 版二进制需 glibc ≥ 2.34; Debian 11 等老系统请用 `-musl` 版 (`install.sh` 默认即 musl)。

### feat: mirage-rs config 交互式配置编辑 (2026-09-30)

- **新增 `mirage-rs config -c <配置>` 交互式配置编辑命令**:
  - 提供分层架构设计: 纯逻辑层 (`classify_changes`、结构化增删改与引用检查) 与交互层 (终端菜单驱动、改动差异摘要与自动保存应用)。
  - **客户端与出站管理**: 支持列出出站节点、粘贴 `mirage://` 链接或逐项手动输入添加节点 (支持可选测活与自动加入 urltest/selector 出站组)、节点参数修改 (服务器、端口、口令、伪装域名、PFS、传输方式、QUIC 指纹、连接池大小、Brutal 下行限速)、删除出站前的引用关系检查 (引用为默认出站时强制引导重设，组引用支持自动从组移出) 以及修改默认出站。
  - **服务端与入站管理**: 支持列出 `mirage_server` 入站、入站核心参数修改、多用户增删改与限速/配额配置、生成并展示入站主凭据或指定用户的 `mirage://` 客户端节点链接。
  - **通用调优与安全保护**: 支持调整 `tls_padding` 与 `cipher_agility` 调优开关；协议类参数改动时给出两端须同设的明确告警；终端输出中所有口令恒打码展示 (`ab****yz`)，仅在明确请求导出节点链接时完整展示；改动写回恒经 `atomic_write_config` 进行原子写与 0600 备份防护。
  - **生效分类策略与服务协同**: 自动比对配置变动并分类，仅包含可热重载项（路由规则/默认出站/用户凭据与限额/Geo更新）时提示自动热重载，涉及不可热重载项（出站节点变动/入站网络与协议参数/核心调优）时列出具体原因并询问是否重启服务，支持通过 systemd 自动探测与重启服务（测试中通过可注入命令执行器替身隔离）。
- **`install.sh` 菜单集成**: 主菜单追加 `修改现有配置 (交互式)` 操作选项，自动识别已安装的完整版服务端或客户端配置并调起 `mirage-rs config` (轻量版平铺配置不支持, 给出直接编辑提示)。
- **生效判定采用允许名单**: 仅确认可热重载的字段 (路由 / advanced_dns / mirage_server 的 password 与 users / tuning.geo_sources 与 geo_update_days) 判为热重载, 其余任何字段 (含将来新增字段) 一律提示重启, 避免改了不生效却不提示。
- **口令安全**: 随机口令使用 CSPRNG 生成; 客户端节点口令须与服务端一致, 不提供随机生成; 打码按字符切分, 多字节口令不 panic。
- **节点链接参数提示**: `mirage://` 链接不含 pfs / transport 等两端须同设的参数, 菜单 9 显示链接时列出客户端须手动设置的项。

### fix: 服务端日志降级、断开误诊修复与安装说明补充 (2026-09-29)

- **服务端每连接日志降为 debug (隐私保护)**: 将服务端每连接的 `Received first_chunk`、`Target resolved to` 以及握手尾部消费完成等日志从 info 降为 debug 级别，避免默认 info 级落盘记录用户访问的目标地址与连接细节。
- **首帧前对端断开免误报密钥失配**: 在接收首帧数据时增加对端断开判断（`UnexpectedEof`、`ConnectionReset`、`ConnectionAborted`、`BrokenPipe`），客户端提前断开（预热池回收、切网等）时仅记录 debug 并安全退出，不再误诊为会话密钥失配且不占用唯一一次的排查告警配额。
- **握手尾部读取中断降为 debug**: Fake Client Tail 读取时的超时与连接断开错误从 error 降为 debug 级别，避免对端提前断开或网络探测流量刷屏错误日志。
- **README 补全 glibc 与 musl 版本说明**: 补充说明预编译 glibc 版本二进制依赖 glibc ≥ 2.34，老系统（如 Debian 11 / CentOS 8）需选用 `-musl` 版本，并注明 `install.sh` 默认下载 musl 版本。

### fix: brutal 多入站速率隔离、QUIC UDP 快速失败与 QUIC 客户端诊断增强 (2026-09-29)

- **brutal group 跨入站隔离 (P3)**: `group_id_for(ip, rate_bytes_per_sec)` 将客户端 IP 与入站速率联合哈希分组，解决多入站配置不同 `brutal_rate_mbps` 时同一客户端被并入同一内核 group 导致后设速率覆盖整组的问题；同速率入站仍共享配额，不同速率入站互不干扰。
- **QUIC 传输 UDP 快速失败与明确告警 (P3)**: 出站为 `transport=quic` 时，SOCKS5 UDP 与透明 UDP (含 mux) 中继直接快速失败（原先等暖池 10s 超时后静默丢弃）并进程内只警告一次，提示 QUIC 传输暂不支持 UDP 中继并建议改用 TCP 传输或路由规则分流；同时为 TCP 模式下连接池获取隧道失败补充 debug 日志，并在 README QUIC 说明中明确不支持 UDP 中继。
- **QUIC 客户端证书指纹与口令错误诊断 (P3)**: 握手失败时区分证书指纹不符与网络异常，若因 SPKI 或签名不符（`quic_pin mismatch`）明确提示检查 pin 或私钥配置；QUIC lean 服务端 token 认证失败时使用专用错误码（`QUIC_AUTH_FAILED_CODE`）重置流，客户端识别重置错误码后限频输出 "QUIC 认证失败: 口令不符或时钟偏差超容差" 告警，避免黑盒排查。
- **配置热重载日志措辞修正 (P3)**: 修正 `config_watcher` 中热重载成功日志，准确说明改口令或移除用户时其存量会话会被吊销断开，避免与实际行为不符。

### fix: 入站监听冲突区分协议维度与 QUIC 出站远程 DNS/健康检查支持 (2026-09-30)

- **`mirage check` 监听冲突区分 TCP 与 UDP 协议维度**: 修复同端口的 TCP 入站与 QUIC 入站（UDP）被误判为监听冲突（`address already in use`）的问题；按各类入站实际 bind 的协议集合（Socks/Mixed/Shadowsocks 绑定 TCP，Dns 绑定 UDP，Transparent 绑定 TCP+UDP，MirageServer 按 transport=tcp 绑定 TCP、transport=quic 绑定 UDP）进行精确交集判定，仅在同一协议与监听地址端口重叠时报错，报错文案中明确标注协议（如 `udp 0.0.0.0:443`）。
- **QUIC 出站支持经隧道远程 DNS 与健康检查**: QUIC 出站（Model X lean）不建 fake-TLS 暖池，提取 `WarmPool::open_quic_lean` 在共享 QUIC 连接上直接开流；修复 `dns_over_tunnel` 与 `start_health_checker` 在 `transport=quic` 时因调用 `pool.get()` 等待暖池导致 10s 超时恒失败的问题，同时保持原有 TCP 路径行为与时序逐字节不变。

### chore(ci): 端点防泄露门禁与测试用例安全加固 (2026-09-29)

- **新增端点与敏感信息扫描门禁**: 增加 `scripts/check-no-real-endpoints.sh` 与 `scripts/endpoint-allowlist.txt`，在 CI 工作流最前置步骤硬门禁拦截真实公网 IP、非文档节点 URI、硬编码口令与环境变量默认值。
- **历史文档与测试用例脱敏规范化**: 替换历史排障笔记与单测中的真实/公网端点为 RFC 5737 文档专用地址（`203.0.113.x`）与 `example.com`；在被跟踪的 `GEMINI.md` 中固化安全防泄露规范 (`CLAUDE.md` 被 .gitignore 忽略, 仅本地生效, 同步写入)。

### fix: 2026-09-29 第七轮审计缺陷修复 (P3)

- **UDP mux 空闲会话周期吊销唤醒**: 在 `handle_udp_mux_relay` 的 `writer_pump` 中引入周期性定时唤醒（复用 `REVOKE_CHECK_INTERVAL` = 10s），检查 `SessionAuth::should_stop()`。在双向完全空闲场景下，吊销发生后无需等待长达 300s 的 `UDP_IDLE_TIMEOUT`，即可在 ~10s 内经 stop watch 通道通知 uplink 协同终止会话，消除长连接僵死占用。
- **build_state 两次读盘窗口说明**: 在 `src/config_watcher.rs` 中补注文档，阐述 `build_state` 首次读盘与 `apply_user_config_from_file` 锁内二次读盘之间的窄窗口自愈机理（外部并发写盘必然触发新的文件系统事件或被 30s 兜底轮询捕获，从而排队重载收敛）。

## [v0.15.0] - 协议断代 + 多用户限速配额 + 多轮安全审计加固 (2026-09-28)

### ⚠️ 升级须知

- **协议断代, 客户端与服务端须同时升级到 v0.15** (旧客户端连不上新服务端, 反之亦然):
  - **协议新鲜性** (#148): 握手 token tag 绑定 `ClientHello.random` 与 `"mirage-token-v2"` 域分隔, 会话 master salt 混入服务端实际下发的 `ServerHello.random`, 彻底杜绝会话重放; 协商不变时不触发 rekey, 杜绝 ChaCha20 下 nonce 复用。
  - **PFS Elligator2 编码** (#156, 仅 `pfs: true`): 开启 PFS 时临时公钥经 Elligator2 均匀编码并随机化高位, 消除 X25519 公钥的 Legendre 区分特征; 线上格式不兼容旧版。
  - **TIME_SYNC 强校验** (#157): 客户端握手等待服务端下发 TIME_SYNC 与 CIPHER_ACK 改为 fail-closed, 不再兼容不发时间同步帧的老服务端。
- **QUIC 传输 (实验特性) 客户端出站必须配置 `quic_pin`** (#151):
  - 服务端引入私钥持久化 (`quic_key.pem`, 0600) 与自签证书, 客户端引入 `PinnedVerifier` 强制校验 43 字符 SPKI 指纹与 TLS 1.3 握手签名, 缺 pin 或校验失败拒绝连接。部署前可通过 `mirage-rs quic-pin -c <服务端配置>` 获取指纹。
- **服务端行为变化**:
  - **重复入站 tag 拒绝启动**: 配置中存在重复 tag 的 `mirage_server` 入站现在直接拒绝启动 (热重载时同样拒绝应用)。
  - **出站 SSRF 防护**: 直连出站默认拒绝回环 (127.0.0.0/8, ::1)、链路本地 (169.254.0.0/16, fe80::/10)、云元数据特殊地址以及本机网卡自身所有 IP (含公网 IP、docker 网桥等); 确需服务端访问本机或链路本地服务的需显式配置 `"allow_local_targets": true`。
  - **UDP 非 mux 回包白名单收紧**: 服务端 UDP 非 mux 直连出口维护已发送目标白名单 (上限 1024 条), 仅接受白名单目标的回包, 将 full-cone UDP 收紧为 restricted-cone (防止伪造来源刷配额或注入数据)。
  - **凭据热重载与会话实时吊销**: 改口令、改主口令或删除用户时, 会在下一块数据或最长空闲超时内断开该凭据上已建立的存量会话; 从配置中移除的入站 tag 会被置为空凭据并吊销其全部存量会话 (监听端口需重启服务才关闭)。

### fix: 2026-09-28 第六轮审计缺陷批量修复 (P3)

- **QUIC 空闲流与 UDP mux 吊销唤醒 (P3-1)**: `quic_pump` 增加 10s 周期唤醒分支检查凭据吊销, 避免两端空闲时流常驻无法断开; `handle_udp_mux_relay` 增加 watch 协同通道使 writer_pump 吊销退出时即刻通知 uplink 结束 (TCP 与非 mux UDP 空闲方向保持在下一块数据或最长超时内断开).
- **非 mux UDP 下行帧长溢出校验 (P3-2)**: 非 mux UDP 下行回包在封帧后增加 `frame.len() > u16::MAX as usize` 校验, 超限直接丢弃并记 debug 日志, 杜绝 IPv6 大报文转 u16 截断导致的解帧失步.
- **消除热重载与 API 覆盖竞态 (P3-3)**: watcher 触发用户配置热重载时在 `APPLY_USER_CONFIG_LOCK` 内重新读取并解析配置文件后再应用 (`apply_user_config_from_file`), 杜绝并发写盘时 watcher 晚于 API 应用旧内容.
- **多层软链接与中间目录链接 30s 兜底轮询 (P3-4)**: watcher 增加 30s 周期性真实路径与元数据比对轮询, 事件驱动覆盖一层软链接与 K8s ConfigMap, 跨目录及多层软链接由轮询兜底自动检测并触发重载与监听迁移.
- **热重载入站 tag 校验与移除凭据吊销 (P3-5)**: `apply_user_config` 发现新配置存在重复 `mirage_server` tag 时拒绝应用并报错; 对已删除/改名的入站 tag 替换为空凭据列表吊销其存量会话并 warn.
- **优化同目录软链接无关写事件检查 (P3-6)**: `should_recheck_symlink` 针对真实目录与配置目录相同时限制仅匹配配置文件名、真实文件名或 `..` 前缀时才触发 `canonicalize`, 避免同目录无关写入引起的多余解析.
- **敏感口令配置结构 Debug 打码脱敏 (P3-7)**: 为 `MirageUser`、`InboundAuth`、`UpstreamConfig`、`InboundConfig` 与 `OutboundConfig` 手写 `Debug` 实现, 密码、预共享密钥等敏感字段自动脱敏为 `"[REDACTED]"`, 消除 `{:?}` 打印时的口令明文泄露风险.
- **审阅修正 (测试)**: P3-5 的"已移除 tag 全部吊销"会作用于进程级凭据注册表中所有不在所给配置里的 tag —— 生产中注册表只含配置入站无碍, 但测试里 mirage_server/handshake 的凭据测试以随机 tag 注册且未持锁, 会被 config_watcher 新测试顺带吊销 (新的 flaky 源)。这 6 个测试补持 `REGISTRY_TEST_LOCK` (锁序: registry → time_sync, 无反向); 16 线程连跑 6 次零失败。

### fix(security): 改口令 / 改主口令 / 删用户 会断开已建立的会话 (审计第五轮 P2-1)

- **凭据级吊销与会话中断**: 改口令、改 default 主口令或删除用户时, 以入站为单位的凭据快照会为失效凭据置位 `revoked` 标志, 并自动复用未变动凭据 (同名同口令) 的吊销令牌。
- **全转发路径实时检查**: TCP 双向中继、UDP 直连与 UDP mux 的上下行、QUIC lean pump 以及 SS/WG 上游转发在热路径上进行 Relaxed 原子检查, 凭据被吊销后立即终止会话 (与流量超额相同逻辑)。改口令 / 改主口令 / 删用户 现在会断开该凭据上已建立的会话。

- **审阅修正**: `CredEntry` 初稿 `#[derive(Debug)]` 含口令字段 (经 `{:?}` 可明文进日志) → 手写 Debug 打码; 恢复初稿误删的 3 处既有注释 (handshake 凭据说明、config_watcher find-vs-first 与 updater 全量更新理由)。

### fix: 修复配置软链接指向变更或 K8s ConfigMap 原子切换导致热重载失效 (审计第五轮 P2-2)

- **动态跟踪符号链接真实路径**: 热重载 watcher 针对配置目录事件 (如 `..` 开头的 K8s ConfigMap 原子切换、直接 `ln -sf` 覆盖或指向新真实文件) 动态重新解析配置路径的规范化真实路径。
- **自动迁移真实目录监听**: 真实目标目录发生变化时自动取消旧真实目录的监听并接入新真实目录, 杜绝软链接改指向后静默丧失热重载响应能力的问题。

### fix: 服务端 UDP 非 mux 双栈回包地址族编码错误 (#161 回归, 审计第五轮 P1)

- #161 让服务端非 mux UDP 直连改用 `[::]:0` 双栈 socket, IPv4 目标回包的来源地址因此是 `::ffff:a.b.c.d`; 下行封帧仍用未归一化的地址 → 编码成 `ATYP=4` + 16B, 客户端按 IPv6 源回给应用 → **支持 IPv6 的服务端上非 mux UDP 的全部 IPv4 回包失效** (如经代理的 DNS)。改为用 `normalize_addr` 后的地址封帧 (抽出 `encode_reply_frame` 并加单测)。mux 路径每目标按地址族单独 connect, 不受影响。

### fix: 修复 /api/users 校验受 "user" 子串匹配误拦问题 (审计 P2-1)

- 抽取 `user_hard_errors` 替代原先在语义提示文本中匹配 `"user"` 子串的粗暴逻辑, 避免跨入站同名用户限额提示等普通 issue 误被当成硬错拦截 (422), 恢复多入站场景下的用户修改与限额设定能力。

### fix: 修复配置文件为软链接时的热重载失效与写入降级问题 (审计 P2-2)

- 热重载监听增加对真实目标路径的父目录支持, 确保软链接目标文件修改时能正常触发重载事件。
- `atomic_write_config` 在写入前将目标路径规范化解析为真实路径, 并在真实文件同目录执行临时文件与重命名操作, 避免直接覆盖将软链接替换为普通文件。

### fix: 修复 UDP 非 mux 回包白名单"先发后记"丢包时序竞态 (审计 P2-3)

- 在非 mux 转发路径中, 调整为在 `send_to` 发送前先行记录目标地址到白名单, 避免在极快回包到达时因先发后记而丢弃首个响应包。

### fix: 2026-09-28 审计缺陷批量修复 (P3)

- **UDP 目标白名单满额淘汰 (P3-1)**: 将 1024 满额直接整表清空改为 LRU / 超时淘汰策略, 优先清理超过空闲超时未刷新的条目, 仍满则淘汰最旧条目, 避免丢弃活跃目标回包。
- **并发热重载与已撤销句柄复用防护 (P3-2)**: `apply_user_config` 增加进程级互斥锁串行化; `build_registry` 禁止复用已被标记为 revoked 的旧句柄, 改为创建全新句柄并经 `RESTORED_QUOTAS` 延续同周期用量, 根除有效用户永久拒登问题。
- **分发与句柄获取间的 TOCTOU 竞态消除 (P3-3)**: 在连接分发阶段一次性预取 `UserLimitHandle` 传入后续 TCP / UDP relay 与 QUIC lean 路径, 移除后续重复查询并废弃 `user_still_valid`。
- **QUIC 单流认证失败连接保护 (P3-4)**: QUIC lean 单流认证失败改为连接级错误计数门控, 失败仅中断该流, 同一连接累计失败 ≥3 次才关闭连接, 避免误杀同连接其它已认证的流。
- **冷启动重复应用配置告警消除 (P3-5)**: `build_state` 限制仅在热重载时调用 `apply_user_config`, 消除冷启动阶段凭据未注册时产生的虚假 warning 日志。
- **配额周期重置与时钟回拨统一 (P3-6)**: `build_registry` 周期重置逻辑与 `maybe_rollover` 保持严格一致, 系统时钟回拨时不倒退起点且不清零用量; 仅在前滚至新周期或管理员显式修改账单日时重置。
- **服务端 UDP 直连新增 IPv6 目标支持 (P3-7)**: 非 mux 路径采用 `[::]:0` 双栈绑定与 IPv4-mapped 自动转换 (并在无 IPv6 主机上回退 `0.0.0.0:0`), mux 路径按目标地址族自适应绑定, 补齐服务端 UDP 直连的 IPv6 出站能力。
- **QUIC 端到端测试去除固定 sleep (P3-8)**: `test_quic_e2e` 改为带超时的重试连接机制, 消除脆弱的固定 1500ms 睡眠。

- **审阅修正**: 服务端 UDP 直连双栈 socket 绑 `[::]:0` 后探测 `IPV6_V6ONLY`, 若主机设了 `net.ipv6.bindv6only=1` 则退回 `0.0.0.0:0` (初稿直接用双栈 socket, 此类主机上所有 IPv4 目标将不通, 比修复前更糟); 新增的 API 跨入站测试与周期重置测试补持 `REGISTRY_TEST_LOCK`; 恢复初稿误删的 4 处既有注释。

### fix: 2026-09-28 审计剩余 P3 缺陷修复 (第三批)

- 凭据热重载: `apply_user_config` 检查 `reload_creds` 返回值并在 tag 未注册时记录 warn 日志; 启动阶段检查 `mirage_server` tag 重复并致命报错拒绝启动。
- 配额时钟回拨: `maybe_rollover` 改为 `expected_start <= cur_start` 直接返回, 杜绝系统时钟回拨跨账单日时逆向回滚并重复清零用量。
- 出站阻断日志去重: `warn_egress_blocked` 抽取 `WARNED_EGRESS_CAPACITY` 常量 (1024), 超过上限 retain 10s 条目后若仍满则 clear, 杜绝无界增长。
- 时间戳饱和与无符号边界: `ts_within_tolerance` 中加法改用 `saturating_add`, 修复客户端超大时间戳导致的 debug panic; `now_sec` 增加 `.max(0)` 避免负数回绕。
- 伪装地址拼接规范化: 新增 `host_with_default_port` 与 `extract_hostname`, 统一规范 `[v6]:port`、裸 IPv6、`name:port` 等格式拼接与 SNI 提取, 修复伪装站连接与握手缓存对 IPv6 字面量的错误拼接。
- UDP 来源校验 (收紧行为说明): 服务端 UDP 非 mux 转发维护会话已发送目标白名单集合 (上限 1024 条), 下行丢弃非白名单来源报文 (防伪造来源刷配额/注入数据); 注意此改动会将 full-cone UDP (如部分 STUN/P2P) 语义收紧为 restricted-cone。
- UDP 配额超额退出: 上行 `record_bytes` 超额后通过标签 break 退出整个会话循环, 协同停止下行任务并关闭连接。
- QUIC 精简流认证失败关闭连接: `handle_quic_stream_lean` 在 token 认证失败时立即调用 `conn.close` 关闭整个底层 QUIC 连接, 防范单连接穷举试探 token。
- 伪装模板 key_share 校验加固: 抽取 `key_share_group`, 并在真实 ServerHello 模板入缓存前校验其 key_share 为支持重新生成的 group (X25519/P-256), 否则拒绝缓存回落 fallback。
- 配置文件重复口令/跨入站同名用户提示: 启动与热重载时对重复口令 issue 输出 error! 日志显著提醒; 在 `semantic_issues` 新增不同 `mirage_server` 入站下同名用户限额配置不一致的检查提示。
- ⚠️ 行为变化: 配置中存在重复 tag 的 `mirage_server` 入站现在**拒绝启动** (此前仅 WARN, 两入站实际共用同一份凭据快照 → A 入站用 B 的口令鉴权); 升级前请用 `mirage-rs check` 确认。UDP 非 mux 回包来源收紧见上。
- 审阅修正: 恢复初稿误删的 udp_relay `send_to` 失败排障注释; build_state 改为只解析一次配置 (初稿对同一内容解析两遍)。

### test/ci: 修复 QUIC 端到端集成测试并在 CI 中纳入回归测试 (审计 P2)

- **QUIC 端到端测试补齐 (`tests/test_quic_e2e.rs`)**:
  - 服务端入站配置添加 `"quic_key_path"` 指向临时目录唯一样本, 并在测试结束时自动通过 RAII drop 清理, 杜绝在工作区根目录生成 `quic_key.pem` 污染代码库。
  - 服务端配置添加 `"allow_local_targets": true`, 修复自 #153 起因回环直连默认拒绝导致连往 127.0.0.1 echo 服务端被重置的问题。
  - 测试初始化阶段通过 `load_or_generate_key` 与 `spki_pin` 预生成私钥并计算 SPKI 指纹, 填入客户端出站 `"quic_pin"`, 解决自 #151 起出站缺失 pin 校验失败的问题。
- **CI 流程补齐 (`.github/workflows/build.yml`)**:
  - 在 `Run tests (quic feature)` 之后新增独立运行 `cargo test --features quic --test test_quic_e2e --verbose` 步骤, 杜绝 QUIC 端到端测试再度被漏跑。

### fix(security): 出站 SSRF 过滤拦截本机网卡自身所有地址与 Azure WireServer (审计 P2)

- **本机网卡所有接口地址动态识别与定时刷新 (`src/net_util.rs`, `src/lib.rs`, `src/lite.rs`)**:
  - 利用已有依赖 `nix::ifaddrs::getifaddrs()` 枚举当前节点全部网络接口的 IPv4 与 IPv6 单播地址, 存入进程级 `ArcSwap<HashSet<IpAddr>>`。
  - 在服务端启动时 (标准版含 `MirageServer` 入站及轻量版服务端) 立即刷新并在后台每 60 秒定期刷新一次; 枚举失败时仅记录警告日志并保留旧集合。
- **SSRF 出站白名单拦截完善 (`src/net_util.rs`)**:
  - `egress_allowed`: 当 `allow_local == false` 时, 若目标 IP (经 IPv4-mapped 还原后) 属于本机网卡自身地址集合, 坚决拒绝出站; 当 `allow_local == true` 时予以放行 (与回环语义一致)。
  - 云元数据黑名单新增 Azure WireServer (`168.63.129.16`), 默认拒绝直连出站。
- **文档与威胁模型补充 (`README.md`, `templates/config_server.jsonc`, `docs/threat-model.md`)**:
  - 明确标注本机自身地址 (含公网 IP、docker 网桥等) 默认拒绝直连访问; 说明云主机 1:1 NAT (如 AWS EIP) 并不在网卡上绑定的残余风险, 建议管理 API 监听 127.0.0.1 或配置 token。

### fix(security): QUIC 握手限流引入抗源地址伪造 Initial 的有压 Retry 与超时释放 (审计 P2)

- **自适应有压 Retry 地址验证 (`src/proxy/mirage_server/mod.rs`)**:
  - 避免对所有连接恒常发 Retry (抗审查考虑: 普通 HTTP/3 极少发 Retry, 恒发具有特征且增加 1 RTT)。
  - 在 `QuicHandshakeLimiter` 中引入软阈值 `soft_global` (默认全局上限的一半 1024) 与 `under_pressure(ip)` 查询方法: 仅在全局在途并发达到软阈值或该 IP 已达每 IP 上限时处于压力状态。
  - 当处于压力状态且对端地址未验证 (`!incoming.remote_address_validated()`) 时, 若支持 Retry (`incoming.may_retry()`), 调用 `incoming.retry()` 发送 Retry 包验证源地址真实性, 且不占在途配额, 彻底防范伪造源地址 Initial 包打满全局握手槽位或锁死受害 IP。
  - 地址验证通过后才占用并发槽位, 超出硬上限则 `refuse`。
- **握手超时兜底与黑名单前置 (`src/proxy/mirage_server/mod.rs`)**:
  - `incoming.await` 增加 10 秒超时门控 (`tokio::time::timeout`), 避免未完成握手的连接长期占用槽位, 超时立即 drop guard 释放并发名额。
  - 黑名单拦截前置到 `endpoint.accept()` 之后、握手之前, 对黑名单 IP 立即 `incoming.refuse()`, 节约握手 CPU 开销。

- **审阅修正**: 初稿每 IP 计数不区分源地址是否已验证 —— 攻击者冒充受害者 IP 发 32 个伪造 Initial 占满该 IP 名额后, 受害者即使完成 Retry 验证也被每 IP 上限拒绝, 每 10s 补 32 包即可持续锁死该用户。改为按 (归一 IP, 是否已验证) 分桶, 伪造的未验证连接挤不掉已验证名额 (附回归测试)。同批 SSRF 部分: 合并重复的网卡枚举代码; 既有"RFC1918 / 公网默认放行"断言改为跳过恰为本机网卡的地址, 避免在网关等内网主机上误挂。

### fix: 配置文件热重载监听父目录解决 rename 覆盖失效 (影响已发布版本: API 管理用户第二次起不生效)

- **监听父目录与事件过滤 (`src/config_watcher.rs`)**:
  - `spawn_watcher` 改为监听配置文件的父目录 (NonRecursive), 解决由于 `atomic_write_config` 和 vim 等采用 tmp+rename 覆盖导致旧 inode 被替换后 inotify watch 失效的问题 (影响已发布版本中 API 管理用户第二次起删用户/改密/改限额不生效)。
  - 实现纯函数 `is_config_event`, 结合父目录 canonicalize 与文件名精准匹配配置文件自身变动, 避免同目录下 `.tmp`、stats 等无关文件触发重载; 若 geodata 目录与配置目录一致则自动避免重复 watch。
- **用户配置变更同步应用 (`src/config_watcher.rs`, `src/api/handlers/users.rs`)**:
  - 抽取 `apply_user_config` 统一处理限额注册表重载与入站凭据原子更新; `/api/users` 写盘成功后直接同步应用, 不单向依赖 inotify。

### fix(security): 用户被删后立即吊销限额句柄并在分发前复核状态 (审计 P2)

- **旧句柄立即吊销 (`src/proxy/user_limits.rs`)**:
  - `UserLimitHandle` 新增 `revoked: AtomicBool`, 在用户被移除时由 `reload_user_limits` 置为 `true`。
  - `is_exhausted()` 在 `revoked` 时恒返回 `true`, 促使 relay 循环中的限额检查立即断开该用户的已有存量连接; `record_bytes()` 与 `charge()` 路径在句柄被撤销时立即返回 `true`。
  - 删后再加回同名用户时新建 handle 并保持 `revoked = false`, 确保不复用旧已撤销句柄。
- **连接/流分发前有效性复核 (`src/proxy/mirage_server/control.rs`, `src/proxy/mirage_server/mod.rs`)**:
  - 新增 `user_still_valid(user)` 判定: "default" 恒有效, 其余用户查注册表句柄。
  - 在 `control.rs` 接收到 `first_chunk` 准备分发 TCP/UDP 之前, 以及 QUIC lean 每条流鉴权完成后, 复核用户是否仍然有效; 若用户已被删除则直接拒绝分发并断开连接/流, 彻底消除认证通过但等待分发期间用户被删导致绕过限额的漏洞。

### test: 统一测试中持 REGISTRY_TEST_LOCK 锁顺序, 修复 stats_persist 测试偶发失败 (审计 P3)

- **测试锁顺序收敛 (`src/monitor.rs`)**:
  - 凡调用 `load_stats`、`flush_stats`、`restore_persisted_quotas` 的持久化测试, 统一先获取 `conn_registry_tests::TEST_LOCK`, 再获取 `crate::proxy::user_limits::REGISTRY_TEST_LOCK`, 避免跨模块并行测试改写进程级用户限额注册表与 `RESTORED_QUOTAS` 导致的偶发竞争失败, 杜绝潜在死锁。

- **审阅补漏**: 压力跑 (`--test-threads=16` 连跑) 仍暴露另一类 flaky —— #157 新增的 `server_verification_unaffected_by_client_time_offset` 临时改全局 `TIME_OFFSET` (+500s), 并行的 `hello_auth` 多用户测试与 `handshake` 测试经 `make_session_token` 生成的 token 时间戳被带偏、超出容差。这些测试现统一持 `time_sync::tests::TEST_LOCK`; 修复后 16 线程连跑 15 次零失败。另恢复初稿误删的 config_watcher 既有注释 (geodata 时序、find vs first、updater 全量更新理由)。

### fix: 2026-09-27 审计剩余 P3 问题修复

- **配额周期滚动原子化与即时生效 (`src/proxy/user_limits.rs`)**:
  - `UserLimitHandle` 新增 `maybe_rollover(now)`: 基于 Howard Hinnant 日历算法计算预期周期起点 `expected_start`, 当跨越周期时通过 `compare_exchange` 原子 CAS 争抢更新 `period_start`; 仅抢赢的单一线程清零 `period_used` 并调用 `reevaluate_exhausted()`, 彻底消除并发清零写覆盖竞态。
  - 在新连接握手门控 `is_user_exhausted` 与 `get_user_limit` 返回前以及 API 查询统计时即时触发 `maybe_rollover`, 跨周期后首个连接立即解除超额并清零, 消除旧实现最多延迟 10 分钟的窗口; 后台滚动定时检查间隔从 600s 缩减至 60s。
- **RESTORED_QUOTAS 内存快照生命周期收敛 (`src/proxy/user_limits.rs`)**:
  - `RESTORED_QUOTAS` 明确语义为"当前不在注册表中的用户的最近已知用量": `build_registry` 在新用户分支消费 snapshot 后从 map 中即刻移除; `restore_persisted_quotas` 对已在注册表中的用户应用后不再保留进 map。
  - 配置热重载 `reload_user_limits` 时, 自动将本次被移除用户的当前 `period_used`/`period_start` 写入 map, 确保在同周期内删除后重新加回时保留原有用量, 跨周期时不沿用。
- **重放缓存对时钟大幅回拨自愈 (`src/crypto/hello_auth.rs`)**:
  - `TokenReplayCache::check_and_insert` 新增大幅回拨检测: 当 `current_bucket.saturating_add(retain_buckets) < hwm` 时判定服务器系统时钟大幅回拨, 记录 warn 日志并清空 cache、重置 `hwm = current_bucket` 后正常插入, 避免回拨期间新桶被未来 hwm 立即淘汰导致重放检测失效。
  - 论证清空安全性: 回拨前已缓存 token 的 ts 相对回拨后的本地时间落在未来且超出容差, 任何旧 token 重放均在门控前被 `ts_within_tolerance` 拦截; 且单个旧 token 绝无法满足回拨条件, 完全保留 F1 语义。
- **服务端权威鉴权时钟与客户端 TIME_OFFSET 隔离 (`src/time_sync.rs`, `src/crypto/hello_auth.rs`)**:
  - 新增 `time_sync::local_now_sec()` 纯本地时钟基准 (不加 TIME_OFFSET, unwrap_or_default 防 panic); 服务端校验会话 token (`verify_session_token`) 以及下发 TIME_SYNC 帧时统一改用 `local_now_sec`, 杜绝同一进程内作为客户端出站时同步到的 `TIME_OFFSET` 污染服务端的权威时间基准。
- **客户端握手 TIME_SYNC 与 CIPHER_ACK 接收改为 Fail-Closed (`src/proxy/pool.rs`)**:
  - 客户端在连接池握手阶段等待服务端主动下发的 TIME_SYNC 帧改为严格 fail-closed: 接收超时 (3s)、解密失败或帧格式异常 (长度/类型/版本) 均直接返回 Err 关闭隧道, 客户端不再兼容 v0.14 以前不发 TIME_SYNC 的老服务端, 避免迟到的时间帧污染隧道上层应用数据或将转至伪装站的死隧道误入连接池。
  - 发送 `CIPHER_NEGO` 协商后, 若接收 `CIPHER_ACK` 发生超时 (3s)、格式异常或 recv 错误, 同样直接返回 Err 关闭隧道, 防止两端 cipher/rekey 状态不一致导致死连接入池。
- **审阅修正**: `maybe_rollover` 初稿抢到 CAS 后 `store(0)` —— CAS 与清零之间其它线程已按新周期 `record_bytes` 的字节会被一并抹掉 (其并发测试断言恰为此场景, 会偶发失败)。改为 CAS 前快照旧用量、抢到后 `saturating_sub` 只减旧周期部分。另修两处测试对 `local_now_sec()` 两次读取做精确相等断言 (跨秒边界偶发失败), 改为容 1s。

### feat(security)!: PFS 模式引入 Elligator2 编码消除 Legendre 区分特征

修复 PFS 模式 (`pfs: true`) 下 `ClientHello.random` 与 `ServerHello.random` 中放裸 X25519 公钥可被审查者单次 Legendre 检验区分的指纹漏洞:
- **Elligator2 均匀编码**: 引入 `elligator2` crate, 临时公钥经拒绝采样生成并编码为 32B 均匀 representative; 自动处理 torsion-dirty 构造 (`E_pub = clamp(e)·B + T`), 避免公钥恒为素数阶; representative 高 2 位经真随机化填充, 解码时自动 mask。
- **Fail-Closed 低阶点拒绝**: 协商时经 `elligator2::from_representative` 解码对端 representative 为 Montgomery u 坐标, 并在 ECDH 后强制校验 `SharedSecret::was_contributory()`, 拒绝低阶点使共享秘密退化为全 0 的攻击输入。
- **BREAKING CHANGE (PFS 线上格式不兼容)**: 开启 PFS 的两端必须同时升级至 v0.15 才能正常协商; 非 PFS 模式 (`pfs: false`) 不受影响。

### fix(security): 伪造 Client Finished 长度随协商套件动态调整 (审计 P2)

修复客户端 Client Finished fake tail 固定 64B (53B 体) 与真实 TLS 1.3 协商 0x1302 套件时的长度指纹差异:
- **客户端解析套件并匹配长度**: `read_server_handshake` 扩展返回 `ServerHandshake` (含 `server_random` 与 `cipher_suite`); `build_fake_client_tail` 接收套件参数, 协商 `TLS_AES_256_GCM_SHA384` (0x1302) 时生成 69B 体 (总长 80B: 6B CCS + 5B 头 + 69B 体), 其余套件保持 53B 体 (总长 64B)。
- **服务端结构化消费**: 服务端 `consume_fake_client_tail` 按结构严格校验 6B CCS (`14 03 03 00 01 01`) 与 5B 0x17 记录头, 仅接受 53B 或 69B 体长并丢弃, 任何不符或超时直接断开并防多读后续载荷。

### fix(security): QUIC 认证前握手按 IP 及全局并发限流防 DoS (审计 P2)

修复 QUIC 服务端在 accept 后直接并发进行 QUIC/TLS 握手导致的 CPU DoS 风险:
- **并发跟踪与门禁**: 新增 `QuicHandshakeLimiter`, 按源 IP (IPv6 自动归一化到 /64) 限制并发握手数 (上限 32), 同时设置全局并发握手上限 (2048)。
- **即时拒绝与 RAII 释放**: 达到并发上限时立即调用 `incoming.refuse()` 拒绝连接; 采用 RAII `QuicHandshakeGuard` 确保握手完成、失败或超时退出时可靠释放槽位。

### fix: 禁止同一入站内重复口令防鉴权串号 (审计 P3)

- **重复口令拦截**: 在 `Config::semantic_issues()` 中新增口令查重逻辑, 若同一 `mirage_server` 入站内多个凭据 (顶层 `password` 与 `users[].password`) 存在重复口令, 产生含 `user` 关键字的校验错误, 防止鉴权命中顺序导致流量记账串号。
- **管理 API 与启动闸门联动**: `/api/users` 自动将其作为硬错拒绝写入配置并返回 422, `mirage-rs check` 同样拦截并退出非零码。

### fix: /api/users 的 reset_quota 延后至写配置成功后执行 (审计 P3)

- **事务时序修正**: 将 `handle_post_users` 中的 `reset_quota` 操作挪至配置未修改直接返回以及 `atomic_write_config` 成功返回的两条成功路径上执行; 当请求因其他错误或落盘失败中断时, 保证不会误清空用户配额用量。
- **审阅修正 (测试)**: 新增的 reset_quota 测试会替换进程级用户限额注册表, 与既有 `eve`/`frank`/`grace` 测试并行时互相覆盖 (持有的句柄与注册表脱节 → 偶发失败)。新增 `#[cfg(test)] REGISTRY_TEST_LOCK`, 所有 init 注册表的测试先持锁串行。 后续补漏 (CI 偶发失败暴露): `config_watcher::build_state` 会 reload 注册表, 其测试辅助 `forwarder_for` 也须持锁。

### fix: 统计持久化与配置原子写增加 fsync 防止掉电文件截断 (审计 P3)

- **可靠落盘**: 在 `monitor::flush_stats` 与 `atomic_write_config` (API handlers 及 CLI) 中, 于临时文件 rename 覆盖目标前显式调用 `sync_all()`, 并在 Unix 下对父目录尽力执行 `sync_all()`, 保证系统掉电或断电重启时统计与配置文件不丢失、不截断。保持 0600 权限机制不变。

### fix: TCP 中继连接首帧 initial_payload 计入配额与限速 (审计 P3)

- **首帧门禁计费**: 在服务端直连 (direct)、Shadowsocks 上游以及 WireGuard 上游三处写出 `initial_payload` 前调用 `charge`, 与后续上行数据采用相同限速桶与配额 handle; 若已超额立即终止连接, 避免连接首帧上行数据绕过用量统计与限速。

### fix(security): 伪装模板 ServerHello key_share 与加密 flight 逐连接随机化 (审计 #3)

修复回放模板缓存生命周期内 (1800s) 所有 Mirage 握手的 ServerHello key_share 公钥与 0x17 加密记录逐字节相同、可被被动去重识别的指纹漏洞:
- **key_share 公钥重新生成**: 在 `patch_server_hello` 中解析 ServerHello extensions, 对 X25519 (0x001d, 32B) 调用 ring 生成全新合法 X25519 公钥 (最高位按 RFC 7748 规范保持为 0, 不做随机化以匹配真实 TLS 服务器分布); 对 P-256 (0x0017, 65B) 调用 ring 生成全新 ECDH_P256 未压缩临时公钥; 未知 group 保持原样; 全程安全边界检查, 畸形或越界安全退回。
- **0x17 加密记录体随机化**: 遍历 ServerHello 之后的所有记录, 保持记录头及 0x14 CCS 不动, 将所有 content type 0x17 (ApplicationData) 的记录体替换为等长随机字节, 消除跨连接加密段逐字节相同指纹。
- **降级合成模板覆盖**: `fallback_server_hello` 合成模板直接返回路径与预热 push 进 cache 路径均经 `patch_server_hello` 随机化, 确保无外网/回落模式下亦逐连接不同。

### fix(security): 认证前增量读取与主动探测全量透传 (审计 #4)

消除服务端认证前异常与明文探测时的静默断开/超时行为差异, 防止审查者主动探测识别 Mirage 代理:
- **单一截止时间增量缓冲读取**: 将 `run_handshake` 的 ClientHello 读取重构为基于单截止时间 (保持 5s 总体语义) 的循环增量 `read`, 实时追踪已接收的完整字节流。
- **主动探测与异常全量回落**: 首字节非 0x16 (如 HTTP GET 明文探测) 立即判定并透传已收到的全部字节给伪装站 (不再误把 "GET /" 当作 8239 字节记录头等待 5s 超时); 非法/超长记录长 (==0 或 >16384)、读取超时或 EOF 读不全时, 将已接收的部分字节原样交由伪装站并双向透传; 仅对端在发送任何字节前关闭时才直接释放连接。
- **统一防护闸门抽离**: 将认证失败与读取异常回落的防滥用逻辑统一收敛为 `reflect_to_camouflage` helper, 共用 `GLOBAL_UNAUTH` 5000 并发门禁、源 IP 窗口反射速率限制以及 `UNAUTH_CONNS` 每 IP 槽位守护。
- **审阅修正**: 增量读取在记录头未齐时单次只读到 5B、头齐后只读到记录末尾, 绝不越过首个 record (初稿头未齐时一次读 1024B, 会吞掉 ClientHello 之后的管道化字节并误判回落); 伪装站不可达时的合成 ServerHello 兜底仅对首字节 0x16 的探针生效, 明文探测 / 0 字节超时直接断开 (服务端对非 TLS 输入主动回 ServerHello 反成特征)。

### fix(auth): 凭据热重载生效 —— 按入站 tag 注册快照并在热重载时更新 (影响已发布的 v0.14.x)

修复自 v0.14.0 起凭据不热更新的访问控制缺陷 (#1):
- **原子凭据快照与全局注册**: 每个 `mirage_server` 入站按 tag 在全局凭据注册表注册快照 (`Arc<ArcSwap<Vec<(String, String)>>>`); 握手与 QUIC lean 建立每条新连接/新流时 `load()` 当前快照进行认证, 已建立的存量连接不受影响。
- **配置热重载联动**: `config_watcher` 监听到配置文件变化时, 遍历所有 `mirage_server` 入站, 按 tag 重建凭据并原子替换快照; 增/删用户或修改密码立即生效, 无需重启服务。
- **文档一致性**: 修正 `src/api/handlers/users.rs` 顶部文档, 准确说明凭据快照原子替换与热重载生效机制。
- **限额注册表汇总所有入站** (审阅补充): 限额注册表是全进程一张表, 每次 init/reload 整表替换。初稿在热重载里逐入站调用
  → 后一个入站覆盖前一个, 仅出现在前面入站的用户掉出注册表变成不限速不限额。改为 `collect_users` 汇总所有
  `mirage_server` 入站 (同名先到为准) 后一次性构建; 启动初始化同样汇总 (原先只读第一个入站, 顺带修掉该 P3)。

### fix(security): 服务端直连出站 SSRF 防护 —— 默认禁止访问回环、链路本地与云元数据

修复多用户场景下服务端直连目标无内网过滤导致的 SSRF 风险 (#2):
- **严格出站 IP 判定 (`egress_allowed`)**:
  - 先将 IPv4 映射的 IPv6 地址 (`::ffff:a.b.c.d`) 还原为 IPv4, 防止 IPv6 映射绕过。
  - 默认拒绝回环 (127.0.0.0/8, ::1)、未指定地址 (0.0.0.0, ::)、链路本地 (169.254.0.0/16 含 169.254.169.254, fe80::/10)、组播/广播、云元数据地址 (AWS `fd00:ec2::254`, 阿里云 `100.100.100.200`)。
  - RFC1918 私网、其余 ULA 及其余 CGNAT 默认放行 (兼容通过服务端访问内网 LAN 场景)。
- **DNS 解析后即时过滤**:
  - 新增 `resolve_first_filtered` 与 `connect_smart_filtered`, 在 DNS 解析出实际目标 IP 后逐一过滤, 拒绝并跳过受限 IP, 防范域名解析指向 127.0.0.1 绕过。
  - 严格限制在服务端 4 处直连出口 (TCP relay、UDP relay 标准、UDP 多路复用 relay、QUIC lean), 不影响客户端与上游中转路径。
- **入站配置与告警**:
  - `mirage_server` 入站配置新增 `allow_local_targets: bool` (默认 false); 配置为 true 时放开回环与链路本地。
  - 目标被拒时 TCP/QUIC 立即终止连接/流, UDP 丢弃报文, 并通过带限频/去重的 warn 日志记录用户名与被阻断目标。
- **审阅补充**: `resolve_first_filtered` 在解析结果为空时仍返回 `NotFound` (与原 `resolve_first` 一致), 不误报为"被过滤";
  客户端路径经 `resolve_first` 走同一实现, 行为不变。实现初稿 agy staffer, 全部实测复核。

### docs(api): 修正 `/api/users` POST 契约 —— 与实现不符

`docs/api-contract.md` 中 #150 写入的 POST 操作格式 (`op` 字段、`add` / `change_password`) 与后端实现不符 (实为
`action: upsert | remove | set_limits | reset_quota`), 按 `src/api/handlers/users.rs` 真实实现重写, 并写明
**`set_limits` 三字段整体替换** (不传或 `null` 即清空, 须带齐三项) 与 `default` 保留名、422 等语义, 供 Mirage-console 对接。

### feat(quic): QUIC 腿服务端证书固定 (SPKI Pinning) —— 防主动中间人 + 私钥持久化

按 `docs/quic-cert-pinning-design.md` 为实验 QUIC 传输腿引入 SPKI 指纹固定, 解决 Model X lean 裸转发在外层 TLS 不认证服务端时的中间人威胁 (修 T6 / A1):
- **服务端私钥持久化**: `mirage_server` 入站新增 `quic_key_path` (默认 `"quic_key.pem"`), 存在则读取 (读/解析失败拒绝启动, 绝不静默重新生成), 不存在则以 0600 权限原子写 (.tmp + rename) 生成并持久化 ECDSA P-256 私钥; 每次启动用该密钥重签自签证书 (`CN=localhost`), 启动日志 info 打印 `quic_pin` 指纹。
- **SPKI 指纹编码**: 提取公钥 SPKI DER 计算 `base64url_nopad(SHA-256(SPKI))`, 43 字符定长, 两端与 CLI 共用 `spki_pin`。
- **客户端 PinnedVerifier**: 彻底移除无条件放行的 `NoVerify`, 替换为 `PinnedVerifier`。`verify_server_cert` 提取 SPKI 指纹并使用常数时间比较 (`ct_eq`); `verify_tls13_signature` / `verify_tls12_signature` 接入 ring 标准验签, 真正校验握手签名 (封死出示合法证书但无私钥的 MITM 路径)。
- **客户端强制必填 (Fail-Closed)**: Mirage 出站新增 `quic_pin`; `semantic_issues` 校验 transport=quic 时缺 pin 或格式非法即报错; 运行时缺 pin 拒绝建立 QUIC 连接并输出明确错误。
- **CLI 子命令 `mirage-rs quic-pin`**: `quic-pin -c <服务端配置>` 直接读取服务端配置中的私钥并输出指纹 (若私钥不存在则预先生成并以 0600 保存), 便于部署前获取指纹。不起服务、不联网。
- **文档与模板**: 配置模板补充 `quic_pin` 与 `quic_key_path` 示例; `threat-model.md` T6 标注 QUIC 腿已 pinning 并记录残余风险; README 补充说明。
- **审阅与验证** (实现初稿 agy staffer, 全部实测复核): 核实 `PinnedVerifier` 验签调用 rustls 标准实现; **变异验证**把
  `verify_tls13_signature` 改成无条件 `Ok` 后, 回归测试 `test_signature_verification_regression` 确实转红, 证明它能锁住
  "只比指纹不验签"这一致命退化; CLI 实测: 指纹 43 字符、私钥 0600、重复运行指纹不变、私钥损坏退出码 1 且不覆盖原文件;
  `rustls-webpki` 仍为依赖树中唯一的 0.103.15。`cargo test` 全量 + `--features quic --lib` 通过, clippy 默认 / quic (含测试) 干净。

### feat(proxy): 多用户 v2 —— 按用户独立限速 + 按月流量配额 + 管理 API

在 v0.14 多用户凭据与统计持久化的基础上, 实现多用户限速与流量配额全套闭环 (纯服务端, 协议零改动):
- **限速叠加**: 用户桶 (该用户所有连接共享一个上行桶与一个下行桶) 与客户端源 IP 限速桶同时生效, 两桶同时扣减 (原子双桶取更严), 覆盖 TCP relay、服务端 UDP relay (含 UDP 多路复用 udp_mux) 及 QUIC lean。
- **配额周期**: 支持 `quota_gb` (上下行合计) 与 `quota_reset_day` (1..=28, 默认 1, 按 UTC 计算周期起点)。周期用量纳入 `stats_persist_path` 持久化 (通过 `user_quota` 字段, serde default 向后兼容旧 stats 文件), 服务端重启不丢用量。加载及定时任务 (每 10 分钟) 自动检测并滚动周期, 跨月平滑重置。
- **超额即断与握手伪装**: 新握手当用户已超额时按认证失败处理, 静默回落到与伪装目标完全相同的转发路径, 不向外界暴露超额状态; 存量活跃连接跨额实时置位原子标志并触发双方双向断开 (至多越额 1 个 chunk)。
- **配置与热重载**: `MirageUser` 配置扩展 `rate_limit_kbps`, `quota_gb`, `quota_reset_day`, 严格校验非零及有效范围; 热重载时按用户名平滑继承当前周期已用流量, 仅限额变更时按新额度重评超额状态。
- **管理 API**:
  - `GET /api/users`: 扩展返回每个用户的 `rate_limit_kbps`, `quota_gb`, `quota_reset_day`, `period_used_bytes`, `period_start`, `exhausted`。
  - `POST /api/users`: 新增 `set_limits` op (修改/清空用户限速与配额, 走配置文件原子落盘与热重载) 与 `reset_quota` op (清零用户当前周期用量与超额标志, 立即落盘, 不改动配置文件)。保留用户 `default` 禁止设限与重置。
- **审阅修正 (实现初稿 agy staffer, 其报告中的测试输出为编造, 已全部实测复核)**:
  - **热重载不再"孤立"在用连接的计数**: 初稿每次热重载为所有用户新建 handle, 在用连接仍往旧 handle 累加 →
    注册表看不到这些字节, 长连接可绕过配额 (任何配置变更都会触发, 包括 `set_limits` 自身)。改为复用同一 handle,
    限额字段 (`ArcSwapOption` 桶 / 原子配额 / 原子账单日) 原地更新; 回归测试断言 `Arc::ptr_eq` + 旧连接用量可见。
  - **上游中转路径补齐限制**: `relay_via_shadowsocks` / `relay_via_wireguard` 初稿未接入 → 配了上游即可绕过用户
    限速与配额; 现两条路径均接用户桶 + 配额, 并顺带补上此前就缺失的客户端 IP 限速。
  - **QUIC lean 半关闭回归**: 初稿把 `copy_bidirectional` 改写为手写双循环, 一侧 EOF 即发停止信号 → 客户端先关写时
    目标的响应被丢、且不向对端传 FIN。改为 `quic_pump`: EOF 只 shutdown 对端写方向, 出错/超额才双向断开。
  - 统一门控 `user_limits::charge()` (扣用户桶 + 计配额), TCP / 上游中转 / QUIC 共用。
- `cargo test` 全量通过; clippy 默认 / quic `-D warnings` 干净; `--features ebpf --examples` 构建通过。

### feat(monitor): 统计与状态持久化补全 —— 多用户 / 全局总量 / 屏蔽名单 / 0600权限 / 落盘串行化

补全 `gui.stats_persist_path` 持久化范围, 重启后完整保留 WebUI 排行、用量及访问控制规则:
- **多用户统计 (USER_STATS)**: 纳入持久化, 记录每个用户的累计连接数及上下行流量 (conns/up/down); `active` 为瞬态, 加载时安全归零。
- **全局总量 (GLOBAL_UP / GLOBAL_DOWN)**: 纳入持久化并在启动加载时恢复, 避免网关或服务端重启后吞吐计数归零。
- **屏蔽名单 (blocklist)**: 服务端源 IP 屏蔽名单 (`BLOCKED`) 纳入同一持久化文件 (`blocklist` 字段); 屏蔽与解封操作 (`block`/`unblock`/API `/api/clients/block`) 触发立即原子落盘, 不依赖 60s 周期刷新, 重启不失效。
- **向后兼容**: 新增字段一律 `#[serde(default)]`, 旧版仅包含 3 张表 (outbound/domain/device) 的统计文件可平滑加载, 新字段自动取默认值。
- **文件权限 0600**: 统计包含域名访问排行等隐私数据, 临时文件与目标文件均严格以 0600 权限创建 (Unix 使用 `mode(0o600)` 与 `set_permissions`), 与配置原子写风格一致。
- **落盘串行化**: 引入全局 `STATS_FLUSH_LOCK`, 串行化周期落盘、关服落盘与关键事件即时落盘, 避免并发写入同一个 `.tmp` 导致文件损坏。
- **默认开启**: `install.sh` 生成 full 模式 `config_server.json` 与 `config_client.json` 时默认配置 `stats_persist_path` (服务端 `/var/lib/mirage-rs/stats_server.json`, 客户端 `stats_client.json` —— 按角色分文件, 同机装两种角色时统计与屏蔽名单互不覆盖); 同步更新配置模板注释。

### feat(crypto)!: 协议新鲜性加固 —— **BREAKING: v0.15 协议断代, 不兼容旧版本**

修 2026-09-26 审计的两条协议级 P1 (设计与论证: `docs/protocol-freshness-design.md`, 威胁模型新增 T6)。
**客户端与服务端 (含 Android 客户端) 必须同时升级到 v0.15**, 新旧版本互连直接认证失败 (转伪装站, 与探针无异);
不提供兼容开关 —— 不完善的旧协议直接断舍离。
- **P1-A 非 PFS 缺服务端新鲜性 → 会话重放 / two-time pad**: 旧会话密钥只由 `client_random` + 口令派生、token 不绑
  random, 主动中间人把新鲜 token 与旧 random 拼接即可让服务端派生出旧会话密钥并执行重放。修:
  - token tag = `Poly1305(SHA256(pw‖ts‖prefix‖"mirage-token-v2"), ts‖bind)`, TCP 的 `bind = ClientHello.random`;
    QUIC lean 每流 token 用独立 `bind = "mirage-quic-lean-v2"` (两类 token 互不可冒用)。布局仍 32B, 线上字节形状不变。
  - 会话 master salt = `client_random ‖ server_random` (info `mirage-session-v2` / PFS `mirage-session-v2-pfs`),
    server_random 为服务端**线上实际发出**的 ServerHello.random (`apply_server_random` 返回写入值沿 handshake → control
    传递) → 服务端重启清空 replay cache 后, 重放的录制会话也派生不出原密钥。
  - server_random 全 0 (模板未写入 / 客户端未捕获) → **客户端与服务端都 fail-closed**。
- **P1-B cipher agility 协商为 ChaCha 时 (key, nonce) 复用**: 旧逻辑 rekey 回 ChaCha 会派生与 bootstrap 相同的 key 且
  nonce 归零。修: 协商结果 == 当前 cipher 时不 rekey (nonce 继续递增); `rekey()` 只允许 bootstrap ChaCha20 → 其它
  cipher, **拒绝同 cipher 或回切 ChaCha20** (ChaCha20 HKDF 后缀为空, 回切会重派 bootstrap 密钥 + nonce 归零)。
- 测试: bind 翻位/QUIC-TCP 域隔离/**随机数替换攻击回归** (`tests/test_hello_auth.rs`)、双随机派生与域分隔、
  客户端全 0 fail-closed、同 cipher rekey 防呆; e2e (full/lite/ss 上游) 在新协议下全部互通。
- 实现初稿由 agy staffer 完成 (任务末尾因 API 错误中断), 经逐文件审阅; 补服务端全 0 server_random 拒绝与 rekey 回切
  防呆。另经不同模型独立密码学复核: 无 P0/P1/P2。已知前提: 非 PFS 现也要求伪装模板首条 0x16 record 含完整
  ServerHello.random (≥38B, 真实服务器几乎不拆), 不满足则 fail-closed (可用性, 非安全)。
- 全量 `cargo test` 506 通过; clippy 默认/quic `-D warnings` 干净; `--features ebpf --examples` 构建通过。


## [v0.14.1] - 审计阶段 1 安全修复 (配置权限 / API rebinding / XDP 缓存) + 细节优化 (2026-09-26)

### fix(security): 审计阶段 1 —— 配置权限 / API rebinding / XDP 缓存陈旧 / 资源上限 (纯服务端, 向后兼容)

2026-09-26 多模型本地审计 (4 个模型分切面 + 逐条回源核实) 中**只改服务端、完全兼容**的一批。
- **配置文件权限 (P2)**: full 模式 `config_server.json` / `config_client.json` 安装后是 0644 (仅 lite 配置
  chmod 600), 本机任意用户可读全员口令/WG 私钥/gui token; API 改配置 (`/api/users|rules|profiles`) 的
  tmp+rename 又会把手工改好的 0600 打回 0644。修: install.sh 两处补 `chmod 600`; API 与 CLI
  (`import`/`subscribe` 回写及 `.bak`) 的原子写统一**恒以 0600 创建** —— 不沿用原权限, 让早期安装遗留的
  0644 在下一次写入时自愈。
- **API DNS rebinding (P2)**: 默认 `127.0.0.1:9090` 不设 token 时唯一防线是 Origin==Host, rebinding 后两者
  同为 `evil.tld:9090` → 恶意网页可读日志/配置、改路由/用户 (原注释称能挡, 不成立)。修: **loopback 监听 +
  无 token** 时校验 Host 必须是 localhost / 回环 / 监听 IP, 否则 403 (含 GET)。非 loopback 监听不校验
  (本就对 LAN 敞开且启动已告警, 强校验只会误伤用 LAN IP/主机名访问的管理员)。配了 token 行为不变。
- **XDP DNS 缓存陈旧 → 误路由 (P2)**: fake-IP 地址段用完轮转复用时, 用户态删了旧域名映射, 但 XDP
  `mirage_dns_cache` 里 `hash(旧域名)→IP` 仍在, XDP 继续用已归新域名的 IP 回答旧域名 → 流量被透明代理
  送到错误主机。修: `lookup_or_assign_with_eviction` 返回被淘汰域名, DNS 两处应答路径同步
  `remove_dns_cache`; 配置热重载时 `clear_dns_cache` (XDP 回落用户态, 下次查询重新填)。
  `ConfigWatcher::set_reload_hook` 改为链式追加 (原为覆盖, 第二个钩子会顶掉 tc_divert 的)。仅开
  `advanced_dns.xdp_interface` 时相关。
- **域名统计无上限 (P2)**: `DOMAIN_STATS_CAP` 淘汰检查写在 `ConnGuard::drop` 里, 而 `register()` 早已插入 →
  死代码, 长跑网关 (海量随机子域) 内存持续爬升。修: 移到 `register()` 插入前 (同 DEVICE_STATS 写法)。
- **连接池 watcher 任务泄漏 (P3)**: `WarmPool` 的网络变更监听任务只在网络变更时查 shutdown, drop 不唤醒它 →
  每次热重载每个 Mirage 出站泄漏一个任务。修: 专用关闭 Notify + select; drop 用 `notify_one` (存 permit,
  避免任务未首次 poll 或正处理变更时漏唤醒)。
- **限速 live 表无上限 (P3)**: `RateLimiter.live` 加 4096 上限, 满时优先淘汰无活跃连接持有的桶 (不拆分在用
  IP 的聚合限速)。
- **tc_divert MSS clamp 回绕 (P3)**: `__u8 pos` 累加畸形 option 长度可回绕 → 改 `__u32` 并越界即停。

测试 +6: API 原子写收紧 0600、Host 白名单 (合法/rebinding 用例)、fake-IP 淘汰返回旧域名、域名统计封顶、
限速表封顶、CLI `import` 回写配置与 `.bak` 均为 0600。`cargo test` 全过 (lib 406); clippy (默认 / quic)
`-D warnings` 干净; `cargo build --features ebpf` 通过。协议级两条 P1 (非 PFS 缺服务端新鲜性 / agility
协商 ChaCha 时 nonce 复用) 需两端改, 留阶段 2。


### test(quic): 补 Salamander 混淆 GRO 去混淆测试 + CI 纳入 `--features quic`

测试补漏审计: 401 lib 测覆盖已强, 剩余缺口多为 IO/网络/eBPF (难单测)。但 **quic_obfs 的 GRO 逐段
去混淆** 是全仓最易错的纯逻辑之一 (注释记载搞错真机崩 15-40x), 却零测试; 且 **CI 默认构建不含
quic, 这些模块此前从不编译也从不测试**。
- 把 poll_recv 里的逐段去混淆抽成纯函数 `deobfs_datagram(key, buf, len, stride) -> usize` (纯提取,
  poll_recv 行为不变), 便于单测。
- 加 6 个测试: `xor_keystream` 对合性 + 跨 1KB keystream 块、单 datagram roundtrip、**GRO 多段
  各自 salt 解压实**、残段 (<SALT_LEN) 丢弃、错 key 腐化。
- CI `build.yml` 增 `Run tests (quic feature)` 步 (`cargo test --features quic --lib`), 补上 quic 覆盖洞。

`cargo test --features quic --lib` 全过; 默认 `cargo test` 401 passed 不受影响。

### feat(config): check 增补入站监听 `listen:port` 冲突检测

审 `semantic_issues` 校验覆盖: 出站/入站 tag 查重、WG/mirage/SS 必填、路由引用、组成员等都已很全,
但**两个入站绑同一 `listen:port`** 没查 —— 启动时第二个 bind 会 `address already in use`, 配置层此前
零提示。补上: 精确匹配 (listen, port) 跨入站查重, 命中报明"启动时会 bind 失败"。
- 精确匹配, 不拦 `0.0.0.0` 与 `127.0.0.1` 的通配重叠 (需按接口判, 非本 check 目标, 避免误报)。
- port=0 已另有校验, 冲突检测跳过 0 避免双重报错。
- 测试: `duplicate_listen_bind_caught` (同 listen:port 必报) + `distinct_listen_bind_ok` (同端口不同
  地址不误报)。config 校验测试 52 → 54。

### chore(err): 文件加载错误补 `.with_context` (线上排障可诊断性)

多处 fs 读取用裸 `?` 传播, 错误只剩 "No such file (os error 2)" 不带路径, 线上排障靠猜。给
config / geo / fake-ip 这批**文件加载**路径补 `anyhow` 上下文 (带文件名 + 是"读"还是"解析"):
- `config.rs` `load_from_file`: 读配置文件 / 解析配置 JSON 各带 path。
- `router/geo.rs`: `load_geosite_dat` / `load_geoip_dat` / `load_all_geoip` / `load_singbox_json`
  (读 + JSON 解析) 各带 path 与 geo 文件类型。
- `dns/fake_ip.rs` `load`: 读 fake-ip 持久化文件带 path。
- `router/geo_updater.rs`: `create_dir_all` 带目录名。
- 未动: `.ok()?` 静默转 None 的点 (config_watcher / proc_lookup, 故意吞错)、`tls_capture`
  (返 `std::io::Result` 非 anyhow, 且 debug 抓包路径, 不为它改签名)。

`cargo test` 全过; `clippy --all-targets -D warnings` 干净。

### perf: 两处热路径细节 (clippy pedantic/nursery 分诊后精选)

跑 `clippy --lib -W clippy::pedantic -W clippy::nursery` 分诊, 过滤掉 85 个 `cast_possible_truncation`
等风格噪声, 只取真·热路径收益两处 (其余边际/风险项按 surgical 原则不动):
- **`pool.rs` 连接池获取: 缩短 queue 锁持有** (`significant_drop_in_scrutinee`)。原 `if let Some(t) =
  self.queue.lock().await.pop_front()` 让 async MutexGuard 活到整个 if-let body 结束 —— `is_stale()`
  探测 (syscall) 与 `tokio::spawn` 期间都占着锁, 串行化其它 `pool.get()`。改成先 `let popped = …pop_front()`
  当即释放锁, 再处理。热路径 (handler/dns/udp_relay 都走 pool.get) 减锁竞争。
- **`monitor.rs` per-device 统计: `or_insert` → `or_insert_with`** (`or_fun_call`)。原每次注册连接都**急构造**
  `DeviceAgg { …, last: Instant::now() }` (含 `Instant::now()` syscall) 即使条目已存在; 改惰性构造, 仅新
  设备才求值 (且 `last` 随后即被覆盖, 原求值双重浪费)。

`cargo test` 399 passed; `clippy --all-targets -D warnings` 干净。

### perf(crypto): send 路径 copy2 基线 bench —— 实测无收益, 不改 (热路径已到地板)

承接 v0.13.3 的 recv/send 压榨, 审 send 路径剩余 memcpy: 每帧 sealed body 经 `write_all` 进内嵌
`BufWriter` 时被拷进其 64KB 内部缓冲 (copy2, 换 syscall 合并)。评估 single-copy 版 (复用 `framed` +
`seal_in_place_separate_tag` 就地封装 + 单次 `write_all`, 省 copy2)。
- **新增 `examples/bench_send.rs`**: 同 ring key / 同数据 / 同 sink, 手工复刻现状 (A, 含 copy2) vs
  single-copy (B, 无 copy2), 隔离测 copy2 净成本。
- **结论: B vs A = -0.1% (噪声内), copy2 净成本 ≈ 0 → 不改。** 根因: copy2 操作的是 64KB BufWriter
  缓冲, **常驻 L2 cache**, 相对 ChaCha20 流式过 RAM 的 seal (实测 266 vs memcpy 3093 MB/s, seal 是一遍
  memcpy 的 ~12 倍) 可忽略。P2「crypto 是墙」延伸到 send 分帧: recv/send/relay 无可再压的 alloc/memcpy。

## [v0.14.0] - 多用户凭据 (per-user 密钥隔离 + 用量统计 + Mirage-console 管理) (2026-09-21)

### feat(auth): 多用户凭据 (per-user 密钥隔离 + 用量统计 + 管理 API)

`mirage_server` 加 `users: [{name, password}]` —— 每人独立口令。**协议零改动、向后兼容**:
token 格式不变, 客户端只配自己那份 password; 服务端握手对每个凭据试 `verify_session_token`,
命中即认出用户 (`identify_session_token`, O(N) HMAC)。非匹配凭据在 tag 比对处即返回, 不碰
replay → replay 对同一 token 仍单插 (与单用户语义一致)。主 `password` 恒为凭据 "default"。
- **per-user 密钥隔离**: 用命中用户的 password 派生会话 master, 各用户流量不同密钥。
- **per-user 统计** (monitor): 连接数 / 上下行字节 / 活跃连接, 按用户名聚合 (内存版重启清零)。
- **管理 API** (供 Mirage-console): `GET /api/users` 列 name + 用量 (**绝不返 password**);
  `POST /api/users` (**op-based 增删/改密**, 因 GET 藏 password 无法整表替换) 改 `mirage_server.users[]` (复用 profiles 的 version 乐观锁 + parse/semantic
  校验 + dry_run + 原子写 + 热重载)。
- config `check` 校验: user name 非空且唯一 (含不撞保留名 `default`)、password 非空。
- 覆盖 TCP 主路 + QUIC(lean) 实验腿。README 安全声明更新 (单口令 → 多用户按人吊销)。
- v2 (未做): per-user 限速/流量配额 enforcement + 计量持久化。

## [v0.13.3] - recv/send 热路径压榨 (借用式解密 + 去 framed 拷贝) + rustls 安全修复 (2026-09-21)

### perf(crypto): send 写路径去 framed 双拷贝 (header/body 分写 BufWriter)

`CryptoWriter` 此前每帧把 sealed body (≤16KB) 先 `extend` 进 `framed` Vec 再 `write_all`
→ buffer→framed→BufWriter 内部**双拷贝**。但 `writer` 本就是 BufWriter (自动合帧),`framed`
拼接冗余。改: 删 `framed` 字段, header(5B) 与 body 分两次写进 BufWriter (它合进同一内部缓冲,
flush 一次 syscall 送出) —— **wire 字节与旧法完全一致**, 省掉每帧一次 ≤16KB memcpy。
- **bench (release, 隔离 framing 层, `examples/bench_recv.rs`)**: framing 环节 2896 → 9208 MB/s
  (**+218%**); 真实路径被 AES seal 稀释, 全路径写增益约数个百分点 (framing 约占写路径 ~9%)。
- 逐字节等价: 既有 aead roundtrip + 新 `frame_wire_contract` (锁 `[0x17,03,03,len_be,body]` 格式)
  全过; 全 `cargo test` 18 组 + clippy `--all-targets` 0。

### perf(crypto): recv 解密热路径去每帧 alloc + zero-fill (借用式)

`CryptoReader::recv_data` 此前每帧 `vec![0u8; len]` (分配 + 清零 ≤16401B, 而 `read_exact` 随即
全覆盖 → 清零纯浪费) 再返 owned Vec。137MB/s 下 ~8400 帧/s/隧道全在 alloc+zero+free。
改: `CryptoReader` 加**构造时一次性**分配的 `scratch` 缓冲, 新 `recv_data_borrowed()->&[u8]`
就地读+解密+剥零, **零 alloc / 零 zero-fill / 零 copy-out**; `recv_data()` 变薄 wrapper
(`to_vec`, 18 个 owned 调用方零改动)。热 TCP relay 循环 (server `tcp_relay` ×3 + client
`handler` 下行, 均只读 `data`) 转 `recv_data_borrowed`。
- **bench (release, 纯解密热路径, `examples/bench_recv.rs`)**: 每帧 alloc **1.00 → 0**,
  吞吐 295.7 → 309.1 MB/s (**+4.5%**)。alloc 归零在高并发 allocator 争用 / 低端 CPU 上收益更大。
- 逐字节等价旧实现 (剥零/nonce/错误行为不变): 4 新单测 (流语义 owned==borrowed==原文 / padding 剥零 /
  bad magic) + 既有 14 aead 测试全过; 4 变异 (不剥零/含inner_type/放行错magic/返回原始len) 全被杀。

rustls 0.23.40 存在 TLS 1.3 握手消息跨加密层被错误接受的漏洞 (GHSA-2mjx-qc3c-rqvc)。
经 reqwest (geo/更新下载 + 实验 QUIC 腿) 引入。`cargo update -p rustls --precise 0.23.45`
(连带 aws-lc-rs 1.18.1 / aws-lc-sys 0.45.0 / rustls-webpki 0.103.15)。纯 lockfile,
无 Cargo.toml/API 改动; 全量 cargo test 通过, cargo-deny advisories 恢复 PASS。

### style(install): install.sh 颜色/排版/选项 微调 (old-coder 流程)

- **颜色自动关闭**: `_c` 现按 `_init_color` 门控 —— stderr 非 tty (管道/重定向) 或设了 `NO_COLOR`
  时只发纯文本, 免日志里留 `\033[..m` 转义乱码 (遵循 no-color.org)。**配色值不变** (info=36/ok=32/
  warn=33/err=31/title=1;35)。
- **ask_choice 默认项标记**: 抽出 `_render_choice`, 默认项 (第 1 项) 行尾标 `(默认)`, 一眼可见;
  读入/校验逻辑不变。
- **章节框统一**: `ask_upstream`、`部署形态` 两处手写 ═ 框改用 `title()`, 与其余章节头同一视觉。
- **选项措辞一致化**: 主操作菜单去混杂英文括注 (简洁 CN + 简短澄清); routing 策略选项半角括号对齐。
- **source-guard**: 末行 `main "$@"` 加 `[[ BASH_SOURCE == $0 ]]` 守卫 —— 直接执行行为逐字不变,
  被 `source` 时不跑 main, 使 UI helper 可单测。
- 验证 (安装逻辑逐字不变): `tests/install_ui_test.sh` 25 断言全过 · `tests/mutate_install_ui.sh`
  5/5 变异被杀 · shellcheck install.sh 零新增 (基线 49) · 一键 `tests/gauntlet_install_ui.sh`。
  SPEC/EVIDENCE 见 `SPEC-install-ui.md` / `EVIDENCE-install-ui.md`。

## [v0.13.2] - 移除废弃 api 段 + 全面刷新配置模板 (2026-09-14)

### chore(config): 移除废弃 `api` 段 + 全面刷新 .jsonc 模板

- **移除 `api` 配置段**: 该 stub 从首版起解析了但**从不被任何代码使用**, `api.secret` 不提供
  任何鉴权 (真鉴权走 `gui.token`)。删掉 `ApiConfig` 结构 + `Config.api` 字段 + 启动告警。
  向后兼容: 老配置里残留的 `api` 段变成未知字段, `mirage check` 会照常提示 (不再崩)。
- **`templates/config_client.jsonc` + `config_server.jsonc` 全面重写**: 旧模板已过时数版,
  且 client 模板还写着"advanced_dns.rules 已移除"(本轮 #122 又加回, 注释是**错的**)。
  按当前全部特性刷新 + 详细注释, 核心字段 active、进阶特性以注释块给出:
  - client: transparent 的 `proxy_local`/`dns_hijack`、mirage 的 `pfs`/QUIC 全家/`underlying`、
    fakeip 的 `exclude`/`persist_path`、**重新纳入的 `advanced_dns.rules` DNS 选路层**、
    `auto_classify.verify_cn`、`static`/`ip_strategy`、`device_profiles` 限速、`udp_mux` 等。
  - server: **`brutal_rate_mbps` 下载加速** (单服务端部署即生效的核心)、`pfs`、`auth_ts_tolerance_secs`、
    `upstream` 中继 (SS + WG, 含 udp 策略说明)、QUIC、`cipher_agility`/`tls_padding` 两端同开约束。
  - 两份模板剥注释后均过 `mirage check` (无未知字段, 引用完整)。
- **`templates/lite_client.jsonc` + `lite_server.jsonc`**: 补上缺失的 `pfs` 字段 (两端同开的
  前向保密); lite_server 的 upstream 注释补一个 WireGuard 上游变体示例。lite 模板仍被测试解析。

## [v0.13.1] - 被动指纹 + geo 载入自检 + config 模板修正 (2026-09-14)

### docs: 修正 config.json 示例模板 + 清理跟踪矛盾

- **config.json** (`mirage check/format/export` 等的默认目标, 也是新用户第一份参考): 从首提交至今
  没动的 bare stub (纯 socks:1080 + 全 direct, **无 mirage 出站根本不代理**, 无任何现有特性) 更新为
  **当前代表性客户端网关示例** —— mirage 出站 + fakeip + **auto_classify + persist_path** (体现全局
  fakeip 下 CN 非标端口连不上的正解) + CN geosite/geoip/私网直连分流 + remote-via-proxy resolver。
  `mirage check` 校验通过。(缺失时 lib.rs 仍自动写最小 stub 兜底, 那是"别崩"用途, 不受影响。)
- **sandbox_config.json**: 之前同时被跟踪 + 被 .gitignore 列入 (矛盾) → `git rm --cached` 停止跟踪
  (它是 sandbox_ebpf 调试 bin 的运行时文件, 只该 ignore)。
- README: camouflage_host 补一句"选与 VPS 同 ASN/同段的真实站点, 用 tools/find_camouflage.py 扫" 的隐蔽性建议。

### fix(crypto): ServerHello.random 每连接随机化 (PFS 关时也是, 修被动指纹)

回放的 ServerHello.random 此前仅在 **PFS 开**时被覆写 (成服务端一次性公钥); **PFS 关 (默认)**
时直接用模板里的固定 random → 同一模板的所有连接**共享一个 random**, 跨连接重复。真 TLS 的
ServerHello.random 每次握手全新, 故这是可被动辨识的指纹 (观测者见 Mirage 出口的 ServerHello.random
在小固定集里循环)。修: `apply_server_random` 统一处理 —— PFS 开注入公钥, **PFS 关填 32B 新随机**
(与真 TLS 语义一致; 客户端 PFS 关时不读 server random, 安全)。session_id 回显早已逐连接处理。
- 抽出 `apply_server_random` + 单测 (PFS 关每连接不同 / PFS 开 == 注入公钥 / 非 ServerHello 不动)。
- 遗留 (未改, 记录): ServerHello 内 key_share 的服务端公钥同样来自固定模板、跨连接重复, 真 TLS 每
  握手全新 —— 是另一处同类被动特征, 但需定位扩展偏移改写 (较 random 复杂), 后续单独评估。

### feat(dns): geo 数据载入自检 (启动 + 热重载数条目, 空壳/损坏即 WARN)

geo_updater 只校验它**自己下载**的 .dat (validate_dat); 手动放置 / 半截下载 / 磁盘损坏的
geo 文件走 RouterEngine 宽容 load 会静默返回空表 → 引用它的规则全部 fall back default, 只在
翻日志时才暴露。补 `validate_geodata_dir`: build_state (启动 + 每次热重载) 对 geodata 目录逐个
自检, 0 条目 / 解析失败即 WARN。**覆盖两类格式**:
- v2ray `.dat` (geosite/geoip) — `count_categories` 数分类
- **sing-box `.json` rule-set** (第三方) — `load_singbox_json` 数 domain/ip_cidr 条目
排除 updater 的 `meta.json` (元数据非 geo, 免误报)。best-effort, 不阻断启动。
实机验证: 空壳 .dat / 空壳 sing-box .json → 载入 0 条目告警; 有效文件与 meta.json 无误报。

## [v0.13.0] - DNS 解析增强线 + 限速 UI + fakeip fail-fast (2026-09-10)

### fix(proxy): fake-IP 反查 miss + 非 HTTP 端口不再连死地址 (fail-fast)

段内 fake-IP 反查不出域名 (网关重启清内存表等) 且非 HTTP 无法嗅 SNI/Host 时, 旧逻辑回退到
**连字面 fake-IP (198.18.x) = 不可路由死地址** → 国内非标端口服务 (DB/SSH/NAS/游戏等) 卡死。
- `transparent.rs` + `handler.rs` 双路: 段内 fake-IP miss + 嗅不到域名 → **reset 快速失败** (客户端
  重解析拿新 fake-IP), 不再连死地址。handler 侧若嗅到域名则用域名当目的地 (fake-IP 是合成 IP、
  非客户端真实选择, 与"裸真实 IP 不改目的地"规则不同)。`is_fake_ip` 区分段内 fake-IP 与裸真实 IP
  (后者仍直连)。建议配 `fakeip.persist_path` 扛重启 (根治 miss)。

### fix(install): 透明网关模板默认开 auto_classify (修全局 fakeip 下国内非标端口服务连不上)

透明网关模板生成的 config 开了 fakeip 但**没带 auto_classify** → geosite:cn 未收录的国内域名
落 default proxy → fakeip → 甩到境外服务器 → 国内非 web/私网/地域封锁服务 (DB/SSH/NAS/游戏等
非标端口) 境外够不着 → 连不上。且 `geoip:cn→direct` 规则在 fakeip 下空转 (假 IP 挡在真解析前)。
- 模板 `advanced_dns` 补 `"auto_classify": { "enabled": true }` —— geosite 未命中的域名按解析首个 A
  的 geoip 判 CN→直连真实 IP (fakeip 兼容的 geoip 分流正解), 非标端口正常。`persist_path` 早已默认。
- 实机验证 (172.16.0.162 透明网关): 补 auto_classify 后 CN→真实 IP 直连 / 海外→fakeip, 分流正确。

### feat(dns): remote 多上游 failover + 境外解析 CN IP 自适应降级 cn (复用 auto_classify)

- **remote 多 server**: `resolvers` 里多个 tag=remote/proxy 全收集, 隧道-DNS **故障转移** (按序试, 首成即返)。
  非并发 race (隧道路径 racing 每个各耗一条 WarmPool 隧道, 太贵)。cn 侧多上游并发首应答早已支持。
- **remote geoip 降级 (case ②)**: `resolve: remote` 查出的首个 A 若属 CN (geoip), 学习该域名 →
  **后续降级走 cn 解析** (免隧道 + 就近), 本次仍返 remote 有效结果。**简化版: 不等第二个应答**
  (remote 经隧道无污染, 单应答可信)。复用 `auto_classify` (其 `is_cn` geoip + 新增对称 `cn_learned`
  TTL 缓存), 不另造临时表; 仅 auto_classify 开启时生效。
- `AutoClassify` 加 `cn_learned` 缓存 (mark/is, 与 foreign 对称); `advanced_dns.cached_remote_servers`;
  `dns_over_tunnel_ha` failover 助手 (rule + Mirage 分支共用)。cn_learned TTL/geoip 单测; cargo test 全绿。

### feat(dns): DNS 规则层 `advanced_dns.rules` (选路/host/reject, 与 fake-ip 无关)

有序 DNS 规则层 (首匹配, static_hosts 之后 / routing 之前), **fakeip 关时也生效** —— 解决"不启用
fake-ip 时也要按域名选 DNS 出口"。域名维度 flatten 复用 `DomainRuleSet` (与 routing.rules 同字段)。
动作 (只做 routing 覆盖不到的非冗余 3 项):
- `resolve` + `server: cn|remote` —— **选 DNS 出口**: 本地 cn_dns 明文 / 远端经隧道查 (防污染)。
  routing 管流量出站、管不了用哪个 DNS server, 这是核心非冗余能力。
- `host` + `ip: [...]` —— 直接返静态 IP (per-rule host 模式, 复用 static_answer, 支持混 v4/v6)。
- `reject` —— NODATA 空答复 (广告拦截式)。

实机 dig 验 (fakeip 关): resolve:cn→真实 A · host→静态 A/AAAA · reject→NODATA。remote 走现有
dns_over_tunnel (default 出站 Mirage 池; 非 Mirage 回落 cn)。`config.rs` DnsRuleConfig/DnsRuleAction/
DnsServer/CompiledDnsRule; `config_watcher` 预编译; `dns::server` 抽 `resolve_cn` 助手 (exclude 共用)。

### feat(dns): 域名匹配增强 —— fakeip.exclude 结构化 (对齐 routing.rules 字段命名)

`fakeip.exclude` 升级为**结构化域名规则** (`DomainRuleSet`), 字段命名对齐 `routing.rules`,
避免同一项目两套写法:
```json
"exclude": { "domain": ["router.lan"], "domain_suffix": ["apple.com","*.lan"],
             "domain_keyword": ["ads"], "domain_regex": [".*\\.cn$"] }
```
- `domain` 精确整域 (sing-box 风格, 非少见的 `domain_full`) · `domain_suffix` 根域+子域 (兼容 `*.`/`.`)
  · `domain_keyword` 子串 · `domain_regex` 正则整串 (忽略大小写, 非法项跳过 WARN)。大小写不敏感。
- 抽出可复用 `dns::domain_match::DomainMatcher` (`from_ruleset`/`from_parts`); `FakeIpMapper` 委托它。
  复用已依赖的 `regex` crate; 空规则零开销。
- 6 匹配器单测 + fake_ip 单测 + `mirage check` 结构化校验通过。

### feat(dns): fake-ip 排除域名 (`advanced_dns.fakeip.exclude`)

fake-ip 开启后默认接管全部代理域名解析。新增 `fakeip.exclude` 域名列表: 命中的域名**不分配
fake-IP**, DNS 改走真实解析 (cn/direct resolver) → 客户端拿真实 IP 直连、绕过代理隧道。
- 匹配: 精确 or **子域后缀**, 大小写不敏感; 接受 `apple.com` / `.apple.com` / `*.apple.com`
  三种写法 (均等价于覆盖 `apple.com` 及其子域)。
- 用途: 把内网服务、想直连的 CDN、fake-IP 下行为异常的站点排除在代理外。
- 实现: `FakeIpMapper::is_excluded`; DNS `process_query` 在路由前统一拦截 (覆盖 Mirage /
  auto_classify 等所有会给 fake-IP 的分支), 命中即真实解析 (尊重 IP 策略 + DNS 缓存)。
- 单测 (精确/子域/大小写/通配前缀/边界不误伤); `mirage check` 校验通过。

### feat(webui): 限速旋钮接后端 —— 设备分配加 rate_limit_kbps 列 + 清过时 stub

限速数据面 (用户态令牌桶: TCP 整形 · UDP policing 全路径含 SOCKS/transparent/服务端/mux) 早已做,
但 WebUI 只有"需新数据面/planned"的**过时 stub**、设备分配编辑器也没暴露速率旋钮。本次补齐 UX:
- Admin → 用户策略 → 设备分配表新增 **「限速 (kbps)」** 列 (0/空=不限; 客户端按设备源 IP、服务端按
  连接的客户端 IP), 经已有 `/api/profiles` pass-through 写 `device_profiles.rate_limit_kbps`。
- 两张"planned"stub 卡改为"已启用 —— 在下方填 kbps", 描述订正 (数据面是用户态令牌桶, 无需 eBPF)。
- 纯前端 (`src/api/index.html`) + i18n 中英; 后端零改动 (schema/enforce/API 均已就绪)。
- 实测: 同源 POST rate_limit_kbps → HTTP 200 written, GET round-trip + 磁盘 config 写入确认。

## [v0.12.1] - tcp-brutal 2.0 groups 适配 (服务端按客户端分组) + 多模型审计加固 (2026-09-07)

### feat(brutal): 适配 tcp-brutal 2.0 groups —— 服务端按客户端分组共享总速率

install.sh 现装的 tcp-brutal 已是 2.0。适配其 **groups** 特性: **服务端按客户端 IP 分 group**
(`group_id = hash(peer_ip)`), 该客户端的所有连接 (暖池 + UDP-mux) 共享**一个** brutal 总速率
(谁发谁用, 空闲让给别的连接), 修此前**每条连接各设 `brutal_rate`** 导致并发聚合 **N× 超发**
(brutal 无视丢包死磕设定率, N 条各全速会淹链路)。
- `TCP_BRUTAL_PARAMS` struct 12B→20B (+`group_id: u64`); `getsockopt(TCP_BRUTAL_VERSION=23302)`
  探测缓存, **≥2.0 才发 20B 带 group, v1/探测失败回落 12B per-socket** (老行为无损)。
- **单一部署不变**: 只服务端装 brutal (2.0), 客户端不装照拿 server→client 下载加速; 客户端出站
  `set_brutal_rate(.., 0)` 不分组。rules/brutalctl/`ip route proto 233` 不吸收 (透明路由用, 与 Mirage
  userspace per-socket setsockopt 模型不匹配)。
- 新增 group_id 单测 (确定性/非零/不同 IP 不同组); brutal 9 测 + `cargo test` 全绿。
- **多模型审计 (opus/sonnet/haiku 独立复核, 对照内核 `brutal.h`/`brutal_sockopt.c`)**: ABI 逐字节匹配
  (内核自带 `BUILD_BUG_ON(sizeof != 20)`)、packed 整体取引用无 UB、client group_id=0 回落无 regression,
  一致判无阻断。采纳两项加固: ① **版本探测失败不再永久缓存** (sonnet P3: 首连接 CC 未 install 的瞬时
  getsockopt 失败若被缓存会把真 2.0 误钉成 v1、静默退回 N× 超发 —— 改为只缓存成功探测, 失败留待下条
  连接重探 + WARN 一次); ② 注释标注 **CGNAT/共享 IP 多客户端归一组会聚合限速**的已知取舍 (sonnet P2)。

## [v0.12.0] - 填充整形抗 TLS-in-TLS 统计指纹 (A/B') + install/文档对齐 (2026-09-06)

### feat(crypto): 填充整形升级 —— paddingScheme 抗 TLS-in-TLS 统计指纹 (A)

`tls_padding` 开启后的填充从"前 4 条记录追加 ≤256B 零"升级为 **paddingScheme 定长整形** (借鉴
AnyTLS / XTLS Vision): 握手后**前 8 条记录**按区间表**切分 + 零填充成定长小记录**, 记录大小与真实
数据量解耦, 抹掉"封装 TLS 握手"的 burst 长度序列 (USENIX Sec 2024 Xue et al. 主检测向量)。第 8 条
之后回落吞吐分桶。
- **纯发端改动, wire 向后兼容**: 收端本就恒剥尾零 + 逐记录重组, 无需 bump 协议, 与开 `tls_padding`
  的对端集合一致。仍受 `tuning.tls_padding` 两端开关门控 (对端须已具剥零逻辑)。
- 新增 2 单测 (大 payload 跨整形+分桶精确重组; 前 3 条定长整形+切分断言), 全套 aead 14 测通过。
- 静态方案 = A; 可配置 + 热重载 = B' (下条)。

### feat(crypto): 填充方案 config 可换 + 热重载 (B')

新增 `tuning.tls_padding_scheme` (格式 `lo-hi;lo-hi;...`, 每项对应握手后第 i 条记录目标大小)。默认方案
被指纹化时, **改 config + 热重载即可换填充特征、无需重编/重启**; 两端各自从 config 读, 发端-only 生效、
**零协议改动**。非法/越界整串忽略并回落内置默认 (仅 WARN)。
- `PAD_SCHEME` 从编译常量提为 `cipher::DEFAULT_PAD_SCHEME` + `ArcSwap` 全局; `CryptoWriter::new` 快照,
  换方案对新连接生效 (池子持续换连接)。
- 未采用运营侧极少需要的"服务端协议热推 (B1)": 会加控制帧 + 版本矩阵 + desync 面, 对两端自控的
  部署模型不划算。真到大规模不可控客户端再议。
- 新增 3 单测 (解析合法/拒非法/空回落默认); crypto 全 46 测通过。

### docs: README + install.sh 对齐 v0.11.0

- README 版本表补 **v0.11.0** (指纹捕获+回放) + **v0.10.0** (WebUI Console) 两行 (此前停在 v0.9.4); roadmap 加"指纹捕获+回放"已完成项。
- install.sh 完整客户端配置生成加**可选** `client_hello_template` 提示 (仿 PFS 开关, 留空=内置轮换); 未配时装后提示可跑 `mirage tls-capture`。生成配置经 `mirage check` 校验通过。

## [v0.11.0] - TLS 指纹捕获 + 回放 (D + B): `tls-capture` / API + `client_hello_template` (2026-09-04)

### feat(tls): 出站复刻捕获指纹 —— `client_hello_template` (B, 依赖 D 的捕获)

配 `client_hello_template: "<path>"` (指向 `tls-capture` 抓的 `.bin`), 出站 fake-TLS 握手即**复刻该真实
ClientHello 的 JA3/JA4**, 只替换三处动态字段: **SNI**(→camouflage_host) / **session_id**(Poly1305 token) /
**random**(PFS 一次性公钥); 其余字节 (cipher / 扩展顺序 / GREASE / key_share / ECH) 原样保留。变长 SNI 会重编
server_name 扩展并修正 record / handshake / extensions 三层长度。不配 = 内置 Chrome/FF/OkHttp 加权轮换 (保留)。
装载失败 (文件缺失 / 非 ClientHello / session_id≠32B) 只 WARN 并落回内置轮换, 不阻断启动。
- `tls_raw::build_from_template` (启动装入 `OnceLock` 全局, `build_client_hello_with_random` 命中即用) + 2 单测
  (真 Chromium 150 模板回放: JA4 不变 + SNI/token/random 替换到位 + 三层长度自洽; 拒非法/截断/session_id≠32)。
- 实机验证: `tls-capture` 抓 517B 真 ClientHello → 配 `client_hello_template` 启动装载成功。

### feat(tls): 指纹捕获 —— CLI `tls-capture` + API (抓真浏览器 ClientHello 作模板)

抓本机真浏览器的 ClientHello 当 fake-TLS 指纹模板, **不 phone-home** (用实时真握手, 非联网拉取)。
两种触发, 不走 config:
- **CLI `mirage tls-capture --listen --out`**: 起一次性 SOCKS5 抓取代理, 把浏览器 SOCKS5 指向它、
  访问一次 HTTPS, 其 ClientHello 即被抓存 (原始字节 + `.json` 偏移 sidecar) 并自动退出。无需 config/重启。
- **API `POST /api/v1/tls/capture`** (arm, 仅内存) + **`GET`** (取回 base64 + 偏移): 给已运行的透明网关
  免重启抓取 / WebUI 按钮。
机制: relay 入口 (`handler.rs` SOCKS/mixed + `transparent.rs` 透明) 各 `maybe_capture`, armed 时 peek 首包
抓合法 TLS1.3 ClientHello (32B session_id) 一次; 未 arm 近零开销。⚠️ 落盘/取回含那次访问的明文 SNI。
- 实机验证 (CLI 抓 517B 自动退出码 0; API arm→curl→取回 b64+sni) + 2 单测。现有多 Profile 轮换保留; 回放 (B) 后续。

## [v0.10.8] - 前端对接契约 v1 全对齐 (P0/P1/P2/P3) + 架构原理图 (2026-09-03)

### docs: 架构图 + 连接处理/判定原理图 (archify, docs/diagrams/)

用 archify 生成两张独立交互 HTML (基于真实代码核对): `architecture.html` (组件拓扑: 客户端/网关
eBPF·入站·DNS/fake-IP·路由·出站 + 墙外服务端握手鉴权·camouflage) + `connection-flow.html`
(连接处理+判定管线: 入站→取目标→规则引擎首个命中→限速→出站)。附源 spec 可复现。


### feat(api): 对接契约 P3 SSE 推流 (GET /events, 替代 1s 轮询)

按前端对接契约 v1 §08/§10 P3 (最后一批, 契约全对齐):
- **`GET /api/v1/events`**: SSE 流, 每秒推 `event: overview` + `data: <overview JSON>`, 前端 EventSource
  订阅替代 1s 轮询。EventSource 无法设 header, 故此端点经 `?token=` 查询鉴权 (auth_mw 对 `/events`
  放行 query; ⚠️ token 会进访问日志, 属该端点取舍)。
- overview 数据体抽 `build_overview()` 供 GET /overview 与 SSE 复用。async-stream 依赖 (gui 特性下)。
- 实机验证 (每秒 overview event; 无 token 401)。docs 同步。**契约 §10 全部完成** (P0/P1/P2/P3)。


### feat(api): 对接契约 P0/P1 (正确 HTTP 状态码/错误体 + 配置乐观锁)

按前端对接契约 v1 对齐后端 (第三批, 契约剩余 P0+P1):
- **P0 统一错误体 + 正确状态码**: 写端点 (rules/profiles/clients/proxies) 失败改返 `{status:"error",
  code, message, issues}` + 正确 HTTP 码 —— 400 (非法输入) · 404 (找不到) · 409 (乐观锁) · 422 (语义
  校验失败) · 500 (内部)。前端把 `message` 直接弹用户。
- **P1 配置乐观锁** (契约 §07): `GET /rules|/profiles` 返配置指纹 `version`; `POST` 带 `version`, 与
  当前不符 → **409 `stale_version`** (防多端编辑静默覆盖)。不带 version = 不检查 (兼容)。写成功也返新
  `version` 供前端更新本地锁值。
- 实机验证 (version · 409 stale · 422 · 400 · 404, 错误体标准)。docs 同步。剩 P3 SSE。


### feat(api): 对接契约 P2 一致性 (xdp_attached bool + logs 游标 + devices mac/hostname)

按前端对接契约 v1 §10 P2 对齐后端 (第二批):
- **`overview.xdp_attached` 改 bool**: 原返 attach 计数, 前端只关心挂没挂 → 返 `true/false`。
- **`/logs` 游标增量**: MemoryWriter 每行带单调 seq; `GET /logs?after=<cursor>&limit=<n>` 只回 seq>after
  的新行 + 新 `cursor`。免每 2s 全量传日志。不带 after=首次全量 (向后兼容内置 WebUI)。
- **`/devices` 补 `mac`/`hostname`**: `mac` best-effort 读 `/proc/net/arp` (LAN 设备可得); `hostname` 暂 null
  (无免费可靠源: DHCP 租约/mDNS/PTR 需额外机制, 前端 null 时回落显 IP)。
- 实机验证 (xdp=bool · 游标 5→10 增量 · devices 字段)。docs 同步。
- 契约剩余: P0 统一错误体+状态码, P1 配置乐观锁 (409), P3 SSE。


### feat(api): 对接契约 P0/P1 一致性 (X-Requested-With CORS + /version + connections 封顶)

按前端「Mirage 内核对接契约 v1」的 §10 优先级对齐后端 (第一批):
- **P0 CORS 放行 `X-Requested-With`**: 前端所有 POST 带此头 (跨源 `<form>` 伪造不出, 作 CSRF 信号),
  预检必须放行 —— 否则跨源写接口全不可用。加进 CorsLayer allow_headers。
- **P1 `GET /api/v1/version`**: 返 `{version, api_version:"v1", build}`, 干掉前端硬编码版本号。
- **P1 `/connections` 封顶**: `active` 单次上限 500 + 加 `active_total` (真实数), 防大规模响应体失控。
- 实机验证 (预检放行 x-requested-with / /version=0.10.7 / connections 带 active_total)。docs 同步。
- 后续批次: P0 统一错误体+正确状态码, P1 配置乐观锁 (409), P2 日志游标/xdp bool/devices hostname, P3 SSE。


## [v0.10.7] - API CORS + /api/v1 版本化 + 统计持久化 (为 UI 独立成项目铺路) (2026-08-30)

### feat(api): CORS (gui.cors_origins) + /api/v1 版本前缀 —— 为 UI 独立成项目铺路

独立前端 (跨 origin) 对接后端的两块基建:
- **CORS**: 配 `gui.cors_origins` —— `[]` 默认不发 ACAO (仅同源, 向后兼容); 精确白名单
  `["https://ui.example.com"]`; `["*"]` 任意 origin。放行 GET/POST/OPTIONS + Authorization/
  Content-Type 头; CorsLayer 在最外层, 预检 OPTIONS 在鉴权前直接应答。Bearer 鉴权非 cookie 故
  不配 Allow-Credentials (无 cookie 泄露面)。
- **/api/v1 版本前缀**: 15 个 endpoint 同时挂 `/api/*` (向后兼容内置 WebUI) 与 `/api/v1/*` (独立前端
  冻契约)。路由抽 `api_routes()` builder nest 到两前缀。
- **实机验证**: 鉴权中间件对 `/api` 与 `/api/v1` 一致生效 (无 token 均 401, nest+route_layer 覆盖新
  前缀确认); CORS 预检 OPTIONS 应答正确 ACAO, 白名单 origin 带 ACAO、非白名单不带。
- docs/api-contract.md 同步 (CORS/v1 缺口标为已补)。

### feat(monitor): 统计持久化 (gui.stats_persist_path) —— 重启不丢 WebUI 排行/总量

原 monitor 三张聚合表 (域名/设备/出站流量) 纯内存, 网关重启后 WebUI 排行/总量清零。补可选持久化:
- 配 `gui.stats_persist_path` (如 `/var/lib/mirage-rs/stats.json`) → 启动加载 + 60s 周期落盘 + 退出前
  最终落盘 (原子 .tmp+rename, 镜像 fake-IP persist 模式)。不配 = 纯内存 (向后兼容)。
- **范围**: 只持久化三张聚合表 (跨连接存活的累计量); live 连接 + 最近关闭环是瞬态, 不存。
  `DeviceAgg.last` (Instant 不可序列化) 落盘丢弃、load 重置为 now (仅影响"最近活跃"相对排序)。
- **限速桶不持久化**: 令牌桶秒级回填自愈, 重启丢了无感, 存了没意义 (刻意不做)。
- **实机验证**: 3 连接累积 → SIGTERM 落盘 stats.json (三表齐) → 重启 `[STATS] 从…恢复` 生效。+2 单测。

## [v0.10.6] - 服务端 UDP 限速 + 透明 UDP IPv6 目标出口 + 反射 flood 守卫 (2026-08-29)

### feat(server): 认证失败反射 flood 守卫 (按源 IP 窗口速率, 防被当反射工具惹 abuse)

REALITY 式 fallback (认证失败转发真 `camouflage_host`) 的固有残余风险: 攻击者狂发认证失败连接 →
服务器反复连 `camouflage_host:443` → 本机 IP 被当反射源惹 VPS abuse 单。已有并发上限 (单 IP 100
concurrent + 全局 5000) 只挡"同时挂着"的反射, **挡不住"快速开-失败-关"的高频反射** (每条短命 →
并发低但速率高)。
- 补按源 IP(/64 归一, 复用现有 `rate_limit_key`) 的**窗口速率上限**: 默认 30 次 / 10s, 超限直接 drop
  不再反射。阈值远超 GFW 低频主动探测 (探测一次一两条), 只掐 flood 滥用; 表有界 (8192, 满淘汰最旧)。
- **注**: Mirage fallback 转发目标是 config 写死的单个 `camouflage_host` (不跟客户端 SNI), 故本就
  **不是任意主机开放反代** —— 本守卫只收紧"反射到固定站"的高频滥用面。+2 单测。

### feat(transparent): 透明 UDP 支持 IPv6 目标出口 (Direct 腿)

原透明 UDP 对解析出 IPv6 的目标直接 `dropping` (`unsupported in v1`)。客户端始终是 IPv4 LAN
(fake-IP/tc_divert 都 V4), 但域名可能 AAAA-only → 解析成 V6 → 被静默丢。现按目标族绑 egress
socket (`[::]:0` vs `0.0.0.0:0`), 回包仍发回 V4 客户端 (reply 路径不变), 让 IPv4 LAN 客户端能
访问 AAAA-only/双栈目标的 UDP (QUIC/HTTP3 等)。
- **范围**: Direct 出口腿。V6 fake-IP + V6 LAN 客户端 (需 V6 tc_divert/sk_lookup/flow key 大重构)
  与 WG 腿 V6 出口仍未做, 列后续。
- **验证**: V6 UDP egress 机制 sanity (`[::]:0` 绑 + connect V6 + roundtrip) 通过; V4 回包路径
  earlier netns 网关测试已证; compile + clippy + 现有 transparent 测试 (8) 绿。

### feat(relay): 服务端 UDP + udp_mux 限速 (按客户端 IP, policing)

补齐限速最后一条 UDP 路 —— 服务端按连接的客户端 IP policing (令牌不足丢包)。此前限速 UDP 只覆盖
客户端 SOCKS (v0.10.4) + transparent 网关 (v0.10.4), 服务端 `mirage_server/udp_relay.rs` 未接 →
运营者设 `rate_limit_kbps` 时 TCP 生效、**UDP 逃逸**。
- `handle_udp_relay` + `handle_udp_mux_relay`: 复用 `rate_limit::server_buckets_for(client_ip)` (同
  `tcp_relay` 的全局 limiter), 上行 (客户端→目标) send 前、下行 (目标→客户端) 回发前各 policing。
  mux 多 sid 共享同一客户端 IP 的桶。
- **实机验证**: 完整 server+client 隧道, 服务端限 2000kbps → flood → recv **247KB/s** (cap 精准),
  无限速对照 **9.6MB/s** (39x)。clippy + 全 test 绿。
- 至此限速全覆盖: TCP (两侧整形) + UDP (SOCKS/transparent/服务端/mux 四路 policing)。

## [v0.10.5] - 隧道 DNS 全链修复 (帧格式/重组) + 第三方审计加固 (2026-08-28)

### fix: 审计遗留中/低危批量加固 (6 项)

清掉审计列的其余未修项:
- **monitor 统计无界** (`DOMAIN_STATS`/`DEVICE_STATS`): 原按域名/源 IP 永久累积无上限, 长跑网关
  (数周) 增长到数十 MB。加 4096 上限 + 满时淘汰 (域名淘最小流量、设备淘最久未活跃), 与
  `CLOSED_RING_CAP`/fake-ip/DNS 缓存的有界风格对齐。
- **DNS 入站无并发封顶** (`run_loop`): 原每查询无信号量 `spawn` + 向上游多发/3 轮重传 → LAN
  洪水/伪源可无界 spawn + 放大上游流量。加 `DNS_MAX_CONCURRENT=256` 信号量, 满则丢本查询 (客户端重试)。
- **udp_query EDNS 截断**: UDP DNS 缓冲 1500→4096 (EDNS(0) 默认), 免大响应 (DNSSEC/EDNS) 静默截断。
- **API 写配置竞态** (`rules`/`profiles` 端点): 两端点共用 `config.json` + 同名 `.tmp`, 并发/交错 POST
  会撕裂 `.tmp` 或丢更新。加共享 `CONFIG_WRITE_LOCK`, 读改写全程串行。
- **auth_ts_tolerance_secs 无上限**: 容忍窗口推导 replay 去重桶数, 极大值放大内存。`semantic_issues`
  加 3600s 上限校验 + 单测。
- **send_close_notify 缺 nonce 守卫**: 补 `nonce==u64::MAX` 拒绝 (与 `send_data` 一致; 2^64 不可达, 仅一致性)。

(审计另列的 "CLI unwrap 43 处 panic" 复核为误报: 全部 unwrap 上游均有 outbounds/geo_sources
数组守卫, 无 panic 路径, 未改。)

### fix(dns): 隧道 DNS 重组三处收紧 (want 守卫/总时限/纯函数可测)

复审上条重组逻辑, 补三处小纰漏:
- **`want<12` 守卫**: 原 `want<2` 太松, DNS 报文至少 12B 报头, `want` 落 2..=11 会返回残缺"响应"。收紧 `want<12`。
- **总时限**: 原逐帧各 `TCP_TIMEOUT`(5s), 最坏 5s×64 帧≈320s, 持有效凭据对端可拖住任务。加 10s
  整体 `deadline`, 每帧等待取 `min(剩余, TCP_TIMEOUT)`。
- **抽纯函数可测**: 重组判定抽 `reassemble_tcp_dns(acc)->Reassembled{Need/Done/Malformed}`, +单测覆盖
  前缀单独成帧 / 跨帧大响应 / len 非法 / 多余尾字节 (原逻辑只有代码审查兜底)。

### fix(dns): 隧道 DNS 响应跨帧重组 + u16 长度守卫 + 测试改调真解析 (审计遗留)

紧接上一条隧道 DNS 帧格式修复, 补该路径三处遗留纰漏 (非新引入):
- **响应重组 (潜在截断)**: `dns_over_tunnel` 原只读一条 `recv_data` 就当完整响应。服务端逐 read
  逐帧转发, 上游若把 TCP-DNS `[2B len]` 前缀与体分两个 TCP 段发 (段间有延迟时服务端 greedy
  try_read 也收不全), 客户端首帧只拿 2B → `resp[2..]` 空 → 空响应; 大响应 (DNSSEC/EDNS) 跨帧
  同理。改为循环 `recv_data` 重组到 `2+len` 字节 (64 帧上限防跑飞), 按 len 精确切分。
- **u16 长度守卫**: `tunnel_target_header` 补 `remote_host` 超长拦截 (对齐 `outbound.rs`; DNS 主机名
  ≤253 实际不可达, 仅防配置怪值 + 一致性)。
- **测试端到端化**: 抽服务端 `control::parse_tcp_target` 共享解析函数, 回归测试直接调它 (而非内联
  复述解析逻辑) —— 改了服务端分派这测试才会跟着红。dispatch 分派同步改用该函数。

### fix(dns): 隧道 DNS 目标头帧格式修正 (SOCKS5 ATYP → [2B len][host:port]) —— 隧道 DNS 曾全失败

审计发现: `dns_over_tunnel` 客户端发送侧用 SOCKS5 ATYP 头 (`pack_address`), 服务端 (`control.rs`
TCP 分派) 只认 `[2B len][host:port 字符串]` (同 `outbound.rs::connect`)。`8.8.8.8:53` 被编成
`01 08080808 0035`, 服务端读前 2B `0x0108=264` 当 target_len → `first_chunk too short` 丢弃 →
**所有隧道 DNS 查询静默失败** (客户端 5s 超时回 NXDOMAIN)。可达路径: fakeip 关时被代理域名
A/AAAA、fakeip 开时非 A/AAAA (AAAA 等)、auto_classify 后台校验。原路径零测试覆盖。
- 修: 抽 `tunnel_target_header` 发 `[2B len][host:port]`; 删死掉的 `pack_address`; 收包侧 `resp[2..]`
  剥 TCP-DNS 长度前缀本就自洽, 不动。+ 回归单测锁死帧格式 (含 ATYP 首字节护栏)。

### fix(config): mirage 出站 `pool_size=0` check 阶段拦下

`semantic_issues` 未校验 `pool_size>0`。设 0 → 暖池永不建货, `pool.get()` 恒 10s 超时, 全部代理
连接静默失败 ("服务看着在跑、全连不上")。与 WG 密钥 / SS PSK 等 fail-fast 标准对齐。+ 单测。

## [v0.10.4] - UDP 带宽限速 (SOCKS + transparent 两路, policing) + TIME_SYNC 降噪 + install.sh 对齐 (2026-08-28)

### feat(relay): transparent UDP 限速 (网关 LAN 设备, policing)

限速覆盖到透明网关 UDP —— LAN 设备走 tc_divert/TPROXY 的 UDP 流按设备源 IP policing (令牌不足丢包)。
补齐 SOCKS UDP (#82) 之后的另一条 UDP 路。复用同一 `device_profiles` + `TokenBucket::try_consume`。
- `transparent_udp.rs`: 上行主循环逐包 policing (转 sink 前, 未配限速时 buckets_for 早返廉价);
  下行 Direct/WireGuard/Mirage 三条回包循环各 policing (setup_flow 按 client IP 解析桶一次, Mirage
  下行 async move 用 clone)。只计已投递字节; got_downlink 按收到下行置位 (拆流节奏不受 policing 影响)。
- **实机验证 (netns eBPF 网关, TPROXY)**: 搭 3-netns (LAN 客户端 → 网关跑完整 mirage transparent
  入站 + sk_lookup 引擎 + fake-IP + iptables TPROXY → echo 后端) 端到端验: 限 2000kbps → flood
  26MB/s → recv **246KB/s** (cap 精准), 无限速对照 **15.7MB/s** (64x)。transparent 路 policing 坐实。
  (另: SOCKS UDP 路 #82 已 CN2 真机验 245KB/s; 两条 UDP 路各有实机凭据。) compile + clippy(-D warnings)
  + 全 test 绿。

### feat(relay): UDP 带宽限速 (SOCKS/mixed UDP relay, policing 丢包)

限速补上 UDP 半边 (TCP 见 v0.10.3)。UDP **无背压** —— 不能像 TCP 那样 await 整形 (会加延迟/乱序),
故用 **policing**: 令牌不足即**丢本报文** (同 tc police)。`TokenBucket::try_consume(n)->bool` 非阻塞消费,
复用 `device_profiles` 的 `rate_limit_kbps`, 按源 IP 上/下行各独立。
- 接入 SOCKS/mixed UDP relay (`udp_relay.rs`): 上行 (设备→目标) sink 分发前 policing; 下行
  (目标→设备) 各 sink 下行任务发回客户端前 policing。按 payload/帧体字节计。
- **实机验证**: 本地 flood 26MB/s → recv **245KB/s** (cap 250, 误差<2%), 无限速对照 14.6MB/s;
  CN2 真机 flood 114MB/s → recv **245KB/s**, 无限速 56MB/s (230x)。+1 单测 (try_consume policing)。
- **范围**: 仅 SOCKS/mixed UDP relay。**transparent UDP (网关 LAN 设备) + 服务端 UDP + udp_mux
  后续** —— 同 policing 机制, 但 transparent 需 eBPF LAN 环境才能实机验, 未在本次一并接入。

### chore(log): TIME_SYNC "无变化/微抖动" 降 trace, 消 debug 级刷屏

TIME_SYNC 每条 pool 连接握手都跑一次 (设计: 服务端下发时间帧, 0 外部依赖 0 指纹), 池频繁补货时
`Δ==0` "offset maintained" 与 `<3s` "minor drift" 两条 debug 会淹没日志 —— 它们无诊断价值 (啥也没变 /
正常系统 jitter)。降到 **trace**, debug 级清爽; 真时钟跳变 (`≥3s`, 值得关注) 仍走 **INFO** 不变。
(注: 这非"同步间隔"—— TIME_SYNC 是每连接握手帧非定时器; 日志量随连接频率, 不是间隔短。)

### chore(install): install.sh 品牌名对齐 + 新功能指引

- 面板名 "Neon Dashboard" → **Mirage Console** (v0.10.0 已改名, 向导提示 + 客户端汇总统一)。
- 客户端部署完成汇总加一句 (GUI 开时): 按设备限速 / 用户策略在 Web 看板 Admin 区管理, 无需改配置。
- 审查确认 install.sh 生成的 config schema 当前有效, 核心流程 (server/client/lite/透明网关/brutal/PFS/
  上游中转/GUI/systemd) 均在。限速/用户策略是 WebUI 运行时管理 (非安装期); QUIC 不入向导 (release
  二进制不含 `--features quic`)。

## [v0.10.3] - TCP 带宽限速 (按设备/按客户端) + WarmPool 优雅停机 (Android 反哺) (2026-08-25)

### feat(pool): WarmPool 优雅停机 + 资源回收 (Android 反哺)

WarmPool 加 `shutdown: Arc<AtomicBool>` + `impl Drop`: 池销毁/重置时置位 shutdown、`notify_waiters`
唤醒阻塞协程、`try_lock` 清空闲置 Tunnel。Manager/Builder/net_rx 三后台协程加退出信号检查; `get()`
加 fast-fail (对已停机池不空等, 返回类型内部改 `Option<Tunnel>` 区分停机 vs 超时)。
- 来源: Android 客户端引擎重建 (node 切换/切网 arc-swap) 时 drop 池, 无此则后台协程 + FD 泄漏。
  Mirage-rs 侧池热重载保留、进程退出才 drop, 价值有限但好习惯。net_rx 协程仅下次网络变更才看到
  shutdown 退出 (阻塞非自旋, 无害)。
- 评审剔除原提案另两项: `.cargo/config.toml` (Mirage-rs 不交叉编译 Android = 死配置) 与
  `dns/server.rs` 源校验 (与 known_issues "anycast/NAT 异源故意不加"决策冲突, 已反馈 Mirage-android)。

### feat(relay): TCP 带宽限速 (按设备/按客户端, 用户态 token bucket)

T2 剩项旗舰 —— 客户端**按 LAN 设备** / 服务端**按连接的客户端**限 TCP 带宽。用户态 token bucket
整形 relay 字节流 (无 eBPF 依赖), 复用 `routing.device_profiles`: 给设备分配加 `rate_limit_kbps`
(kbps), 命中源 IP 的上/下行各独立整形、按源 IP 聚合跨该 IP 全部连接共享。
- **两侧同一套 device_profiles 配置**: 客户端按 LAN 设备源 IP (走 `CoreState.rate_limiter`, 随 config
  热重载); 服务端按连接的客户端 IP (进程级 limiter, 仿 blocklist 全局模式, 启动/热重载装)。
- **整形非丢包**: 令牌不足则 `await` 到够 → 停 read/recv → TCP 背压自然减速。桶容量 = 0.5s 量 (下限
  64KB)。新 `src/proxy/rate_limit.rs` (TokenBucket + 按源 IP 的 CIDR→rate registry)。
- **实机验证**: 本地两侧各限 1MB/s → 1.00-1.01MB/s (误差<1%), 无限速对照 79MB/s; CN2→US 服务端限
  250KB/s (线路可跑 4.25MB/s) → 249/240KB/s, 17x 低于线路率证 cap 无疑生效。3 单测 (整形/解析/空)。
- UDP 后续 (无背压, 需丢/缓冲策略); WebUI Admin 占位入口待接后端。仅 TCP relay 路径 (direct 出站)。

## [v0.10.2] - QUIC Salamander 混淆 (实验) + Android 内核工程化 (CI 交叉编译·.so 随 release) + TCP relay idle env 化 (2026-08-25)

### release: Android 内核 .so 随 Release 发布 (与客户端 App 独立)

`release.yml` 加 `android-core` job: tag 发版时用**本 tag commit** vendor-sync 协议核 → cargo-ndk
交叉编译 `libmirage_jni-{arm64-v8a,x86_64}.so` (16KB 对齐) → 附到 GitHub Release, 哈希纳入 cosign
keyless 签名的 `SHA256SUMS`。
- **内核与客户端独立**: 本仓库随协议版本发内核 .so; Android 客户端 App 在 Mirage-android 仓自行发版
  并引用对应 .so。发出的 .so 与服务端协议严格同版 (同 commit sync)。
- 构建步骤与已在 runner 跑绿的 CI `android-core` job 一致 (双 ABI + 16KB 校验)。

### ci: Android 内核 (mirage-core → .so) 交叉编译门禁 + 治 vendored 漂移

`build.yml` 加 `android-core` job: checkout Mirage-android → 把**本仓库当前 commit** 的协议核
`vendor-sync` 进 `native/mirage-core` → cargo-ndk 交叉编译 mirage-jni 到 **arm64-v8a + x86_64**
(16KB 页对齐校验 = Android 15+ 合规) → 跑 core 单测 → 传 .so 产物。
- **治漂移**: 用当前协议核构建, 上游一改动破坏移动端裁剪边界当场红灯 (Android 客户端 vendored 核
  长期靠手工 vendor-sync 易滞后, 之前落后上游多 commit)。漂移时步骤内 `::warning::` 提示 android 仓
  需重跑 sync。
- 本地实测: cargo-ndk 出双 ABI 均 16KB 对齐 (LOAD align=0x4000); 当前上游 sync 进移动端核后
  host check + aarch64 交叉编译均绿。
- ⚠️ Mirage-android 若私有: 需在本仓库 Secrets 加 `ANDROID_REPO_PAT` (对 android 仓 read 权)。
### feat(relay): TCP relay 空闲超时 env 可调 (`MIRAGE_RELAY_IDLE`)

TCP 隧道 relay 的空闲超时从硬编码 1800s 改为 env `MIRAGE_RELAY_IDLE` (秒) 可调, 默认仍 1800s
(行为不变)。资源受限 / 高频短连接场景 (软路由 · 低配 VPS · 移动端) 可调小防僵尸连接钉住 task+缓冲
—— 此需求由 Android 客户端实战验证 (它把该值降到 300s 治 FD 泄露)。
- 统一到 `crate::proxy::relay_idle()` (OnceLock 读一次 env, 解析失败/非数字回落 1800, 下限 5s 防病态 0)。
- 客户端 `handler.rs` (4 处) + 服务端 `mirage_server/tcp_relay.rs` (6 处) 共用此值, **两端须同设**
  才保持"一致不互相早关"。UDP 侧 idle (300s/60s) 是另一套已调好的, 不动。

### fix(transport): QUIC Salamander 混淆两个吞吐 bug (实机才暴露) —— GRO 腐化 + recv buffer 截断

Salamander (#69) 沙箱 loopback 功能测过, 但**真机 CN2→US 暴露吞吐比 plain QUIC 崩 8-40x** (obfs
~0.1-0.4MB/s vs plain ~2.3MB/s)。定位到两个收端 bug (loopback 因不走真 NIC/GRO、包不满 MTU 而测不出):
- **GRO 合并腐化**: inner socket 被 quinn-udp 恒开 UDP_GRO, 会把多个独立 datagram 合并进一个 buffer
  (小包如 ACK 尤甚)。原 poll_recv 把整块当单包、用**首段 salt** 解全部 → 除首段外全腐化 → 下载方向
  ACK 大面积失效 → CC 饿死。修: **GRO-aware 逐段解** (按 `meta.stride` 拆段, 每段用各自 salt, 剥 salt
  后压实, 新 stride = 原 stride − 8)。
- **recv buffer 截断**: quinn 按 `max_udp_payload_size(1444) × max_receive_segments` 定 buffer。obfs
  线上包 = QUIC(≤1444) + salt(8) = 最多 1452 > 1444 → 满包被**截尾 8B** → 解出腐化 QUIC 包被丢 →
  bulk 下载大面积丢包。修: `max_receive_segments` 1→**2** (buffer 2888 容得下 1452)。
- **真机验证 (CN2→US, 165ms/丢包波动线)**: 修后 obfs 中位 ~1.5MB/s vs plain ~2.05MB/s (≈73%, ~27%
  开销 = 发端关 GSO + 每包 blake3/salt, 属全流量混淆合理代价)。抓包复核: 线上仍纯随机 (无 QUIC 长头/
  version, 对照 plain 首字节 0xc8+version 0x00000001)。见 docs/quic-transport-design.md §5.7。

### feat(transport): QUIC Salamander 混淆 —— 把 QUIC 藏成随机 UDP (抗审查)

给 QUIC 性能腿补一层 Hysteria2 式 Salamander 混淆, 直接废掉 GFW 基于 SNI 的 QUIC 封锁
(GFW 解 QUIC Initial 读 SNI 封, USENIX Security 2025)。**定位: 补强性能腿的抗审查, 非取代 TCP
fake-TLS 主链路。**
- **做法**: UDP socket 层对每包 XOR —— `[salt(8B 随机)][原包 XOR keystream(blake3-XOF(key,salt))]`,
  key = blake3(obfs 密码)。GFW 看到纯随机字节、连"这是 QUIC"都认不出, 更读不到 Initial 里的 SNI。
- **不 fork rustls/quinn**: 靠 quinn `AsyncUdpSocket` + `new_with_abstract_socket` 包 `ObfsSocket`
  (新 `src/proxy/quic_obfs.rs`)。避开 JA4 字节仿真的 fork 重工 —— 混淆后根本无 QUIC 指纹可查。
- **配置**: `quic_obfs` 密码 (MirageServer 入站 + Mirage 出站两端须一致); 默认关。与 pre-packet 二选一。
- 关 GSO/GRO (每报文单独混淆); `max_udp_payload_size=1444` 留 +8B salt 头余量保不分片。
- **验证**: 两端同密码 e2e 2MB 全传; 不匹配 (一端 obfs 一端不) http=000 连不通, 反证混淆真生效。
  default+quic 双构建 clippy 绿; 354 lib + 全集成 + quic e2e 绿。见 docs/quic-transport-design.md §5.7。

### feat(config): QUIC 配置 check 阶段 fail-fast

`mirage`/`mirage_server` 的 QUIC 配置在 `check` 阶段就校验, 别等运行时才报错:
- **transport=quic 但未 `--features quic` 编译** → check 直接报 (之前每连接运行时才 bail)。
- **quic_window_mb 越界** (0 或 >256) → 报不合理 (荐 2~64; 重排序线路 2, 干净长肥 16-64)。
- **transport=quic + upstream (SS/WG)** → 报 lean 路暂不支持中转 (提示改 tcp 或去 upstream)。

### fix(transport): QUIC Model X 中继加固 —— 空闲超时 + 字节计数

Model X 首版用裸 `copy_bidirectional` 转发, 丢了 Model-Y 路径的两样, 补回:
- **空闲超时** (`MIRAGE_RELAY_IDLE` 1800s): 半开/卡死的流按方向超时收掉, 不再无限挂着。
- **字节计数** (`_conn.counter().up/down`): 上/下行字节喂进 monitor → WebUI 域名排行/流量统计对 QUIC
  连接也有数 (之前只登记不计字节)。
- 上行结束 `send.finish()` 半关让对端 EOF, 下行结束 `lw.shutdown()` —— 优雅关闭。
default+quic 双构建 clippy 绿; 354 lib + 全集成 + quic e2e 绿。

### feat(transport): QUIC Model X 精简 —— 去掉 per-stream fake-TLS + 内层 AEAD

QUIC 路径从 Model Y (每流跑完整 fake-TLS 握手 + AEAD) 改为 **Model X 精简**: 每流首部
`[token(32B)][2B target_len][host:port]`, 之后裸转发。**去掉 per-stream fake-TLS 握手 (省往返/模板/tail)
+ 内层 AEAD** (QUIC 自己的 TLS1.3 已加密所有流; 且 fake-TLS 在 QUIC 里不可见、抗检测价值为零; 双重
加密还是之前的 crypto CPU 瓶颈之一)。

- **客户端** (`handler.rs` 主路径 + `outbound.rs::connect` 链式路径): transport=quic 时走精简路 ——
  `mux.open_stream()` + 写 token+target + 裸 `copy_bidirectional`, 不经 fake-TLS 暖池 (暖池对 quic 跳过)。
- **服务端** (`handle_quic_stream_lean`): 读 token (无状态每流认证, HMAC 密码+时间) → 校验 → 读 target
  → 直连 → 裸转发。替换原 Model-Y 的 fake-TLS+AEAD 路 (`handle_connection_quic` 删除)。
- 认证: 无状态每流 token (32B, 无往返, 防开放代理)。机密性靠 QUIC TLS1.3; 主动 MITM 弱于密码绑定 AEAD
  (抗审查威胁模型下够用, QUIC 本就不是抗审查主力)。上游 SS/WG 中继 lean 路暂不支持 (有则拒)。
- QUIC 实验默认关, 破坏性协议改动无兼容负担。default+quic 双构建 clippy 绿; 354 lib + 全集成 + quic e2e 绿。

### fix(transport): QUIC 默认窗口 16→2MB + gap-safety 封顶 (治重排序线路断连)

深挖真机"QUIC ~1MB 就断" (曾误判 GFW): client debug 日志锁定 **quinn-proto 0.11.17 的
`MAX_CHUNKS=1024` 硬界** ("too many gaps in stream buffer", 正是修 RUSTSEC-2026-0185 引入的界)。
根因 = **重排序线路** (部分 CN2 优化线路多路径) + 大窗口 → 在途包多 → 并发乱序 chunk 超界 → quinn
关连接。**非 GFW** (TCP 同路径满速)。

- **默认 `quic_window_mb` 16→2MB**: 真机确认默认 16/8/4MB 在 CN2 均切、2MB 稳 (3×50MB @ ~11MB/s,
  即使 0% 丢包也是 4 切 2 稳 = 重排序驱动)。面向中国重排序线路取安全默认; 干净长肥路径可调大 16-64。
- **erasure CC 加 gap-safety cwnd 封顶** (`quic_cc.rs` GAP_SAFE_CHUNKS=800): 按测到的丢包率封顶在途,
  治丢包驱动的 gap; 纯重排序主要靠小窗口。
- 教训记入 `docs §5.5`: 传输被切先查自己的栈, 别急归因 GFW; 升级依赖可能引入行为回归。

### feat(transport): QUIC 抗审查 P1-② —— pre-packet (ECH 评估后不做)

- **pre-packet (opt-in `quic_pre_packet`, 默认关)**: QUIC 握手前先在同一 4-tuple 上发一个随机 UDP 包
  (8~64B), desync GFW 的 UDP 四元组追踪 (USENIX Security 2025 规避法之一)。到达服务端被当无效包丢弃,
  无副作用。客户端 endpoint 改为自建 socket + `Endpoint::new` (统一承载源端口规避 + pre-packet)。
- **ECH 评估后不做**: rustls 0.23 **无服务端 ECH 支持** (只客户端连真 ECH 站), 自建 QUIC 服务端解不了
  内层 ClientHello; 且**良性 SNI (①) 已覆盖当前 SNI-based 封锁**, ECH 冗余。记此结论, 不硬凑。

### feat(transport): QUIC 抗审查 P1-① —— 良性 SNI + 源端口规避

据 USENIX Security 2025 (揭示 GFW 基于 SNI 的 QUIC 封锁): GFW 解密 QUIC Initial 读 **SNI** 按黑名单封,
**不是**按 ClientHello 指纹 (JA4)。故有效规避在 SNI 层, 不需 fork rustls 做字节级指纹仿真。

- **良性 SNI (默认开)**: QUIC ClientHello 的 SNI 改用 **camouflage_host** (良性域名) 而非 server 真身。
  即使被 GFW 解密查看, SNI 不在黑名单即过。可 `quic_sni` 覆盖。(P0 证书不校验, SNI 不影响握手。)
- **源端口 ≤ 目标端口 (opt-in `quic_low_src_port`, 默认关)**: 利用 GFW "仅 src>dst 才查 QUIC" 规则,
  best-effort 绑 ≤dst 的源口让 GFW 干脆不查。dst≤1024 需特权口, 无 root 回落临时口。默认关 (良性 SNI
  已是主防御, 低源口本身略反常)。
- ⚠️ 防的是**当前 (2024-25) GFW 的 SNI-based QUIC 封锁**; 后续 ②pre-packet+ECH ③Initial 分片 更鲁棒。

### feat(transport): QUIC mux 架构 —— 一个连接多流 (治过冲崩溃 + 真共享瓶颈)

把 P0 的"一条 Mirage 隧道 = 一条 QUIC 连接"改成 **所有隧道共享一个 QUIC 连接、各占一条 bi-stream**。
这是「UDP mux → QUIC」epic 的核心, 也是 P4 想要而独立控制器做不到的真·共享瓶颈。

- `QuicMux` (`src/proxy/quic.rs`): 持有 endpoint + 当前连接, 跨 `open_stream` 复用; 连接断了下次
  `open_stream` 重拨。`WarmPool` 每个 quic 出站建一个 QuicMux; warming 照常预建隧道进队列, 但都是
  同一连接上的流 (`handshake_over_quic` 用 `mux.open_stream()` 取代每次 dial 新连接)。
- **服务端零改动** —— `start_quic_server` 早已 `accept_bi` 循环 (一条流一 handler)。
- `max_concurrent_bidi_streams` 提到 2048 (默认 ~100 不够高并发代理)。
- **真机验证 (CN2→US)**: **WND=128 从崩溃 (~0) 变稳定 ~41MB/s** —— 10/20 流共享一个连接的连接级
  `receive_window` + **一个 CC**, 无 N× 过冲; 20 并发扩展平坦 ~41MB/s。WND=64 mux ~43 (vs pre-mux 独立
  连接 ~50, 单 CC 略保守, 换来鲁棒 + 无过冲 + 省 per-conn 开销)。
- 权衡: 一个连接 = 单点 (断则该服务器所有隧道齐掉, 靠 `open_stream` 重拨 + 池 stale 检测/handler
  重试恢复)。Model X (QUIC 即混淆、内层瘦认证) 与 per-stream fake-TLS 精简是后续。

### feat(transport): QUIC ALPN → h3 + P1 指纹仿真方案 (P1 首步)

- **ALPN `mirage-p0` → `h3`**: QUIC Initial 的 ClientHello 明文可读, "mirage-p0" 是活靶子; 改真 h3
  ALPN 混进浏览器 QUIC 人群。**必要但远不充分**。
- **P1 完整指纹仿真仍未做** (见 `docs/quic-transport-design.md §7`): 核心是 Initial 内 TLS1.3
  ClientHello 的扩展顺序/GREASE 字节级仿真, 卡在 **rustls 不暴露该控制 + Rust 无成熟 uQUIC/uTLS**。
  三条路 (patch rustls[倾向] / quiche-BoringSSL / 等 Rust-uTLS), 均非小工程, 列为独立 epic。
- ⚠️ **QUIC 路径当前不隐蔽, 勿用于敌对网络** —— 直到 ClientHello 字节级仿真 (P1) 落地。

### feat(transport): QUIC erasure CC 抗过冲 damping (P4a)

erasure 控制器加**拥塞压力 damping**: 拥塞信号 (excess = p−floor) 出现时把窗口补偿从满 inflation
收敛回 1x (纯 BBR)。纯 erasure 路径 (excess≈0, 如 china-us 27% 独立丢包) 满补偿不变、75x 保住;
队列建立时退补偿, 减少单控制器过冲。**加法安全, 不回归已验路径**。

- ⚠️ **不解决超大窗口 (128MB+) 崩溃** —— 真机实测 128MB×10 流仍崩, 因巨大流控窗口在 CC 反应前就
  允许远超 BDP 的在途量。治本靠"别设超大窗口"(默认 16, 荐 ≤64) + 未来 **mux 架构** (多流骑一 QUIC
  连接、一个 CC)。真正的**跨连接共享瓶颈** (queqiao PathModel) 受 quinn Controller API 无 peer 上下文
  所限, 也需 mux 才能干净实现 —— 列为后续 epic。

### feat(transport): QUIC 窗口/CC 进 config (免手动 env)

真机调参 (见 docs §5.3) 确定的最优旋钮写进配置, 不再依赖 `MIRAGE_QUIC_*` 环境变量:

- `mirage`/`mirage_server` 新增 `quic_window_mb` (默认 16, 长肥独占场景调 64 榨单流吞吐; 过大
  128+ 在并发+丢包下过冲反崩) + `quic_erasure_cc` (默认 true)。仅 `transport=quic` 生效, 两端各配。
- 环境变量 `MIRAGE_QUIC_WND` / `MIRAGE_QUIC_CC=off` 仍优先覆盖 (供真机 A/B 快速调参)。

### fix(transport): QUIC 流控窗口调大 (长肥管道单流不再被卡死)

海外 US↔JP 真机 (111ms RTT / 0% 丢包 / 干净高带宽) 暴露: quinn 默认流控窗口 (~1MB 级) 在长肥
管道上把**单流**卡死。`transport_config` 显式放大 `stream_receive_window` (默认 16MB) +
`receive_window`/`send_window` (×4), 可 `MIRAGE_QUIC_WND` (MB) 覆盖。

- **真机 A/B (US↔JP, 500MB 下载)**:

  | 场景 | QUIC | TCP |
  |---|---|---|
  | 默认小窗口·单流 | 7.5–9 MB/s (窗口卡死) | 48 MB/s |
  | **16MB 窗口·单流** | **37 MB/s** | 36–51 MB/s |
  | 4 并发聚合 | **52 MB/s** | 50 MB/s |

  调窗后 **QUIC 追平 TCP**, 双双撞链路/CPU 上限 (~400Mbps)。erasure CC 在干净路径 floor≈0 自动
  退化纯 BBR、不伤性能。⚠️ 大窗口更吃内存 (每连接), 受限设备可 `MIRAGE_QUIC_WND` 调小。

### feat(transport): QUIC erasure-aware 拥塞控制 P3 (实验, `--features quic`)

给 QUIC 传输加 **erasure-aware CC** (吸收 queqiao ErasureSender), 解 P0 真机暴露的致命问题:
quinn 默认 CC 在独立 erasure 丢包上把信道底噪当拥塞、环路自我归零。

- `src/proxy/quic_cc.rs`: `ErasureController` 包 quinn 内置 BBR, 两处修正 (见 `docs/quic-transport-design.md §2.1`):
  ① 测 **erasure floor** (丢包率 p 的下包络), 纯 erasure (p≈floor) 的 congestion event **吞掉不传 BBR**;
  ② 窗口按 **1/(1-floor)** 补偿 erasure 损耗 (封顶 3.3x)。校准前 (样本<20 间隔) 透传=纯 BBR。
- 挂到 quinn `TransportConfig::congestion_controller_factory` (client+server 双向)。默认启用;
  `MIRAGE_QUIC_CC=off` 回退原生 CC (供 A/B)。加 `quinn-proto` dep (RttEstimator 类型)。
- **真机 A/B (china-us, 27% 独立丢包 / RTT 157ms)**:

  | CC | 50MB 下载吞吐 |
  |---|---|
  | stock quinn (P0) | ~28 KB/s |
  | **erasure (P3)** | **~2.1 MB/s (稳定)** |
  | TCP 基线 | 0.5–2.9 MB/s (波动大) |

  **erasure CC ≈ 75-100x 提升**, QUIC 追平 TCP 且更稳。P3a 首版验证成立。
- ⚠️ 仍是 P0/P3 实验层: 指纹不隐蔽 (P1 未做)。窗口补偿是首版近似 (未做 queqiao 的 pacing 层 /(1-p)),
  后续可细化。

### feat(transport): QUIC 传输 P0 (实验, `--features quic`, 默认关)

给 Mirage 隧道加**可选 QUIC 底层传输**, 运行时开关 `transport: "quic"` (两端同设), 与默认
TCP fake-TLS 主链路**并存不替代**。对应 roadmap「UDP mux → QUIC Datagram」epic 的 P0 骨架
(吸收 queqiao, 见 `docs/quic-transport-design.md`)。

- **Model Y (P0 抄近路)**: QUIC 只做底层字节管道, 上面照跑 Mirage 现有 fake-TLS 握手 + AEAD +
  TCP/UDP relay。一条 QUIC 双向流 = 一条隧道, 语义等价一条 TCP。**协议逻辑零改动**。
- 新模块 `src/proxy/quic.rs`: 客户端 `dial` (quinn Endpoint + open_bi, read 半程锚定 endpoint
  生命周期) · 服务端 `server_endpoint` (rcgen 自签, P0 客户端不校验证书——认证在内层 Mirage) ·
  `QuicBiStream` 适配器 (合 send/recv 成 AsyncRead+AsyncWrite, 供握手阶段)。
- **服务端数据面泛型化**: `handle_connection` 抽出传输无关的 `run_handshake<S>` (握手/鉴权/模板
  回放/tail 泛型), TCP 入口走 `into_split`→`TunnelRead::Tcp` (静态分发+无锁, **TCP 热路径零回归**),
  QUIC 入口走 `QuicBiStream::into_halves`→`Boxed`。dispatch + relay 签名由 `OwnedReadHalf/WriteHalf`
  改 `TunnelRead/TunnelWrite` enum (复用客户端已有抽象); camouflage auth-fail 路径泛型化。
- **cargo 特性 `quic`** (默认关): quinn 0.11 + rustls 0.23 (复用树内版本, `rustls-ring` 保持纯 Rust
  交叉编译) + rcgen 自签。release 二进制**暂不含** (P0 实验, 隐蔽性未做, 见下)。
- ⚠️ **P0 不隐蔽**: quinn 默认 QUIC 指纹裸奔, 证书自签不校验。**勿用于敌对网络。** 指纹仿真
  (path A: patch rustls 对齐浏览器 QUIC) 是 P1 的活。走 UDP 的理由是烂链路性能, 非隐蔽。
- 端到端测试 `tests/test_quic_e2e.rs` (feature-gated): SOCKS5 → mirage-over-QUIC → direct → echo
  真实往返 (本地 camouflage 免外网)。default + quic 双构建 clippy 绿, 354 lib 全测试绿。

## [v0.10.1] - 用户策略 (不同用户匹配不同规则) + gui 编译特性 (2026-08-23)

- **用户策略 (device profiles)**: `routing.profiles` 命名策略 + `routing.device_profiles` 设备→策略,
  build 时展开成带 `source_ip_cidr` 的规则前插 (设备规则首命中优先)。WebUI Routing「用户策略」卡
  可视化管理 + `GET/POST /api/profiles`。
- **gui 编译特性**: Web 看板改 `gui` cargo 特性 (默认开); headless 服务端 `--no-default-features`
  编译期剔掉整个 WebUI (更小攻击面 + 体积)。不拆独立进程 (评估后)。

### build(gui): Web 看板改 `gui` 编译特性 (headless 可剔除)

WebUI 从"永远编进二进制"改成 `gui` cargo 特性 (默认开, 行为不变)。纯服务端/无面板部署可
`--no-default-features` **编译期整个剔掉 WebUI**。

- `axum` + `tower-http` 设 `optional`, 归入 `gui` 特性; `default = ["gui"]` (默认构建仍含看板)。
- `src/api` 模块 + `lib.rs` 的 GUI 启动块按 `#[cfg(feature = "gui")]` 门控; headless 下若 config 配了
  `gui.enabled` 启动 WARN 提示面板不可用。
- **收益**: headless 无 axum/HTTP 监听面、无 config 写/日志读接口 → **更小攻击面 + 更小二进制**
  (debug 实测 180→165 MB, 二进制 0 个 axum 符号)。看板对 core 是"core 写全局登记表 / WebUI 只读"
  的松耦合, 故剔除只去掉读取侧, 不影响 core。
- **不做进程隔离**: 评估后 WebUI 不拆独立进程 —— 它需高频读 in-process 活状态 (eBPF map/atomics/
  config), 单机网关场景进程隔离收益边际、成本 (控制面协议+状态同步) 高; 编译期可分离 (本特性) 已够。
- default + headless (`--no-default-features`) 双构建 + clippy 均绿; 349 lib 全测试绿 (default)。

### feat(routing): 用户策略 —— 不同用户匹配不同规则 (device profiles)

给不同设备/用户绑不同的命名规则组。复用现有扁平 router (profile 是 config 糖, 编译展开)。

- **config 模型**: `routing.profiles` (名 → 一组规则, 不写 source_ip_cidr) + `routing.device_profiles`
  (设备网段 → profile + 可选别名)。`build_state` 展开: 每个设备分配把其 profile 的规则注入
  `source_ip_cidr`(设备网段) **前插**到全局 rules 之前 (设备规则首命中优先; 未命中落全局 → default)。
- **校验**: profile 规则的出站必须存在 · device_profiles 引用的 profile 必须存在 (否则静默不生效),
  纳入 `semantic_issues` + dry_run 预检。3 个校验单测。
- **API**: `GET/POST /api/profiles` (与 /api/rules 同款 dry_run 预检 + 结构/语义校验 + 原子写 + 热重载)。
- **WebUI**: Routing 视图「用户策略」卡 —— 定义命名 profile (每个 = 一组规则, 复用规则字段编辑器,
  无 source_ip_cidr) + 设备分配表 (名称·源网段·profile 下拉)。i18n 中/英。
- 真机 smoke: 设备 127.0.0.1 分配到 "kids"(block example.com) → 该设备访 example.com 被 block +
  规则命中计数确认; API GET/POST/dry_run/坏校验 全过。clippy 0 + 全测试绿。

## [v0.10.0] - Mirage Console 全新看板 (界面重构 + 中/英双语 + 服务端/客户端多模式管控) (2026-08-22)

WebUI 一整轮重做: 从 NEON PULSE 换成简洁现代的 **Mirage Console** (侧栏切视图 + 暗/亮双主题 +
Canvas 流量图), 加**中/英双语**, 按运行模式 (server/client) 分视图 + 「特定入口」Admin 区。Admin
落地: 客户端 **LAN 设备 + 按设备一键路由**; 服务端 **域名排行 · 连接历史 · 连接的客户端 (版本 +
屏蔽)**。客户端版本识别走两端 opt-in `tuning.client_info` (加密信道内, 零指纹)。

### feat(webui): 客户端版本识别 (T2-b)

服务端 WebUI「连接的客户端」显示各客户端版本 (便于知道谁该升级)。走项目既有的**两端 opt-in
config 门控**模式 (同 pfs/cipher_agility/tls_padding), **零指纹影响**。

- 新 `tuning.client_info` (默认 false)。两端同开时: 客户端握手后 (TIME_SYNC/agility 之后、target
  之前) 于**加密信道内**发一帧 `CLIENT_INFO`(自身版本); 服务端读到即记 `客户端 IP → 版本`。
- **兼容**: 默认关 → 不发不读, 老客户端/老服务端零影响。单边开 = fail-closed (同 agility 约束,
  README/模板已注明"两端必须同开")。ClientHello 一字不改 —— 帧在加密信道内, 不上明文握手。
- 新 `client_info` 模块 (crate 级: enabled 门控 + 帧 build/parse + IP→版本内存表); `startup` 从
  `tuning.client_info` 设全局; `pool` (客户端发) + `control` (服务端读) 各接一处。
- `GET /api/clients` 加 `version` 字段; 前端 Clients 表加版本列 (未上报=—)。config 模板补 `client_info`。
- 真机双端 smoke: 两端开 → 隧道 200 + `/api/clients` 显示 `version=0.9.6`。frame_roundtrip 单测 +
  clippy 0 + 全测试绿。T2 剩: 限速 (流量整形数据面, 最大)。

### feat(webui): 屏蔽客户端 (服务端, T2-a)

多模式 WebUI T2 首块: 服务端可屏蔽客户端 IP。自包含, 无协议改无数据面。

- 新 `blocklist` 模块 (crate 级全局单例, 内存版): `block/unblock/is_blocked/list`。
- **accept 处拒**: `mirage_server` 收到连接后**第一步**查屏蔽名单, 命中即立刻关连接 (drop
  stream + continue), 省掉握手/BPF/brutal 全部开销。
- API: `GET /api/clients` (连接的客户端 = device_stats 源 IP + 屏蔽标记 + 当前名单)、
  `POST /api/clients/block` `{ip, blocked}` (鉴权+CSRF 走 auth_mw)。
- 前端: 服务端 Clients「Connected clients」真表 (客户端 IP·连接数·↑↓·空闲) + 每行 **Block /
  Unblock** 按钮 (屏蔽二次确认); 被屏蔽的半透明标记。i18n 补键 (中/英两语对称)。
- **边界**: 内存版, **重启清零** (真持久化需写 config, 后续)。blocklist 单测锁行为。
- 真机 smoke: 屏蔽 127.0.0.1 → 客户端连服务端 curl exit 000 (被拒) → 解除恢复。clippy 0 +
  全测试绿。T2 剩: 限速 (流量整形数据面) · 客户端版本识别 (握手加字段)。

### feat(webui): 连接历史 (轻量内存版, T1 收尾)

服务端 Clients 视图「连接历史」从占位变真表 —— 轻量内存版, 不加持久化依赖。

- 最近关闭连接环 `CLOSED_RING_CAP` 100→300 (≈数十 KB, 够看"最近谁连过哪")。
- 前端: 服务端 Clients「Connection history」卡渲染 `/api/connections` 的 `recent_closed`
  (倒序 top-150, 目标·走向·协议·时长·↑↓), 3s 轮询。复用现有连接快照, 零新后端。
- **明确边界**: 内存版, **重启清零**; 真跨重启历史需内嵌存储 (评估后暂不加 sqlite/sled 依赖,
  违背轻量网关气质)。至此 T1 三块 (域名排行 · LAN 设备规则 · 连接历史) 齐, 限速/版本/屏蔽
  留 T2 (占位卡标注)。

### feat(webui): LAN 设备列表 + 按设备一键路由 (T1-b)

多模式 WebUI T1 客户端块: 客户端 Devices 视图从占位变真功能。

- **设备/来源聚合**: monitor 连接登记加 `source` 维度 (发起方 IP); 新 per-设备累计
  (连接数 + 上下行字节 + 最近活跃)。客户端 transparent/SOCKS 的源 IP = LAN 设备; 服务端的
  源 IP = 连接的客户端 (同一聚合两用)。register 各调用点透传 source (handler 的 source_ip /
  transparent_udp 的 client / 服务端 relay 的 client_ip)。
- 新 `GET /api/devices` 出设备列表 (按最近活跃排序)。
- **前端**: 客户端 Devices 视图「LAN devices」真表 (设备 IP·连接数·↑↓·空闲) + **按设备一键路由**:
  每行选出站 + Route → 前插一条 `source_ip_cidr:[ip/32]` 规则 (首命中即用, 设备规则优先) 并经
  dry_run 预检落盘。复用现有 `/api/rules` 后端, 零新数据面。
- 「Per-device speed limit」仍 planned (需流量整形数据面, T2)。「连接历史」仍 planned (需持久化,
  不擅自加内嵌存储依赖)。i18n 补 6 键 (中/英, 105 处两语对称)。
- 真机 smoke: `/api/devices` 正确聚合 (ip/conns/字节/idle) + 按设备路由规则 dry_run 校验通过。
  clippy 0 + 全测试绿。

### feat(webui): 服务端连接登记 + 域名排行 (T1-a)

多模式 WebUI T1 首块: 服务端也登记连接 + 域名排行, 点亮服务端 Admin/Clients 的「Top domains」+
让服务端 Connections 视图有数据。

- **服务端连接登记**: `mirage_server` 的 `handle_tcp_relay` 在收到 target 后登记进 monitor
  `{目标, 客户端 IP(inbound), 出站(direct/ss-upstream/wg-upstream), tcp}`, 覆盖 direct + ss/wg
  全路径; 字节在 direct relay 双向循环累加 (ss/wg 子路径仅登记可见, 同客户端 splice 限制)。
  客户端 IP 从 `dispatch_authenticated` 的 stream peer 取, 透传进 relay。UDP 服务端 relay 先接
  住 client_ip 参数, per-datagram 域名登记留后续。
- **域名排行聚合**: monitor 加 per-域名累计 (连接数 + 上下行字节, key=target 去 :port, IPv6 剥
  `[..]`)。`register` 计连接数, 断连补字节。新 `GET /api/domains` 出 top-30 (按流量降序)。
- **前端**: 服务端 Clients 视图「Top domains」占位卡 → 真表 (域名·连接数·↑↓, 3s 轮询); 服务端
  Connections 视图现有服务端连接数据。i18n 补 3 键 (中/英, 99 处两语对称)。
- 真机 e2e smoke: client→隧道→server→direct→目标, 服务端 `/api/domains` + `/api/connections`
  正确登记 (target/客户端 IP/出站)。349 lib + 全集成 + clippy 0。

### feat(webui): 服务端/客户端模式分视图 + Admin 入口脚手架 (T0)

多模式 WebUI 地基: 看板按运行模式 (server / client) 展示不同功能。

- 后端: `is_server` 从 `start_proxy` 接线到 `AppState`, `/api/overview` 新增 `mode` 字段
  (`server` / `client`)。
- 前端: 导航按 `data-mode` 分 —— 通用 (Overview/Connections/Logs) + 客户端专属 (Routing +
  Admin/Devices) + 服务端专属 (Admin/Clients); brand-sub 随模式变 (transparent gateway /
  proxy server); 切模式即隐藏不属于本模式的项。
- **「特定入口」Admin 区脚手架**: 客户端 `Devices` (LAN 设备规则 / 按设备限速) · 服务端
  `Clients` (域名排行 / 连接历史 / 客户端管理·版本 / 屏蔽 / 按客户端限速)。均为**明确标注
  "planned" 的占位卡**, 说明各自后端依赖 (设备发现=eBPF 按源监控 · 服务端登记+聚合+持久化 ·
  握手版本字段 · 流量整形数据面), 不假装已实现。后续分层落地。
- i18n 覆盖新增文案 (中/英, 95 处两语对称)。真机 smoke: client→mode=client, server→
  mode=server, 导航按模式正确显隐。

### feat(webui): 看板界面重构 (Neon Pulse → Mirage Console)

WebUI 视觉与信息架构整体重构: 从霓虹玻璃拟态 (glassmorphism + 辉光 + 渐变) 换成简洁高效的
现代监控台风格 (对标 Linear / shadcn / Vercel)。纯前端, 后端 API 一字未改。

- **布局**: 左侧栏切视图 (Overview / Connections / Routing / Logs), 不再一条长滚动; 顶栏常驻
  实时上下行速率 + 引擎状态。**按视图轮询** (仅活跃视图拉重接口; 规则编辑器进入时拉一次不轮询,
  免打断编辑)。
- **设计**: 冷石板灰中性 + 克制青强调 (去霓虹, 品牌延续); 语义色 (emerald/amber/red) 独立于强调;
  Hanken Grotesk (UI) + JetBrains Mono (数字/目标/日志, tabular 对齐); 发丝线表格 + KPI tile,
  无模糊无辉光。**暗/亮双主题** 完整 token (跟随系统 + 手动切换; dataviz 校验器双主题全 PASS)。
- **流量图**: 重画为 Canvas 面积图 (↑青 ↓紫双序列, 发丝网格 + 强调端点 + 悬停十字线 tooltip,
  色盲可辨 + 对比达标)。
- 全部既有能力保留: overview/history/connections/stats/proxies(选点)/rules(dry_run预检+进程分流
  维度+拖排)/bpf-tunnels/logs 全接线, 真机 smoke 7 端点 200 + 字段对齐。
- **多语言 (i18n)**: 简体中文 / English 双语, 侧栏 `中/EN` 一键切 (存 localStorage; 首访按浏览器
  语言默认 zh/en)。自包含字典 `{en,zh}` + `t(key)`, 静态元素 `data-i18n` + 动态串走 `t()`;
  72 处文案两语对称 (脚本校验无缺译)。可再加语言只需补字典一列。

## [v0.9.6] - WebUI 重构 (连接可视化 + 规则编辑器 + 分流统计) + fake-IP ICMP 反射 (2026-08-19)

### feat(webui): 透明 UDP 连接纳入登记表 (Phase 1b)

WebUI 重构 Phase 1b: 透明 UDP flow 进连接登记表 (此前只有 TCP)。

- `transparent_udp::setup_flow` 每条 flow (client→orig_dst) 在路由决策后登记
  `{目标(域名/IP:port), 入站, 选中出站, proto=udp}`, flow 结束 (idle/拆流) 自动注销并入
  最近关闭环。与 TCP 侧一致, `/api/connections` + `/api/stats` 直接多出 UDP 行。
- 字节: up = 首包 (后续上行在主循环逐包分发不按流计); down 在 Direct / WG / 非-mux
  Mirage 三条下行循环里与既有 `down_ctr` 并行累加。**Mirage-MUX 下行走 demux 任务不经这些
  循环, 字节暂不计 (仍登记可见)**; SOCKS-UDP / client-mux 关联级登记留后续 (per-outbound
  sink 无 per-flow 对象)。
- WebUI 重构四阶段 + 1b 收官: 域名连接表 + 最近关闭 + per-出站分流量 + 规则命中 + 结构化
  规则编辑器, TCP/UDP 全覆盖 (SOCKS-UDP 除外)。

### feat(webui): per-出站分流量 + 规则命中统计 (Phase 4)

WebUI 重构 Phase 4: 新 `GET /api/stats` + 前端「Traffic by Outbound & Rule Hits」面板。

- **per-出站统计**: 每个出站 tag 的累计上下行字节 + 累计连接数 + 当前活跃数。源: monitor
  连接登记表 —— register 时出站连接数 +1, 连接关闭时把终态字节累加进该出站 (累计量跨连接
  存活, 不随登记环淘汰而丢)。活跃数快照时从活跃表现算。
- **规则命中统计**: router 每条规则一个原子命中计数, `route_matched` 命中即 +1; 无规则命中
  走默认出口记 `default_hits`。随 engine 生命周期 —— 配置热重载重建 engine 即归零 (= 本次
  配置期内命中量)。索引对齐 config routing.rules 顺序, 便于对照哪条规则在起作用/是死规则。
- 前端面板: BY OUTBOUND 表 (OUTBOUND·LIVE·CONNS·↑·↓, 按流量降序) + RULE HITS 表
  (#·OUTBOUND·HITS, 0 命中半透明标识死规则, 附 default 行), 2Hz 差量刷新。
- 真机 smoke: 规则命中 (example.com→规则0 hits=1, 默认 hits=1) + per-出站字节/连接数均实测正确。
  router 命中计数单测锁行为。348→349 lib + 全集成 + clippy 0。

### feat(webui): 路由规则编辑器增强 (Phase 3)

WebUI 重构 Phase 3: 补齐规则编辑器的维度与安全性 (后端 `/api/rules` 早已含 dry_run
校验, 此前前端未用)。

- **补维度字段**: `domain_regex` / `process_name` / `inbound` / `port` (此前只有
  suffix/keyword/geosite/ip_cidr/geoip/source_ip_cidr/protocol)。process_name 打通
  "TG 走代理 / 微信直连" 类进程分流的可视化配置。port 存 Number 并校验 1–65535
  (Vec<u16> 反序列化不吃字符串)。
- **Save 前 dry_run 预检**: 先 `POST /api/rules?dry_run=1` 整份候选 config 结构+语义
  校验; 结构非法直接拒绝 (不写坏配置), 仅语义告警则弹确认后再写。写后回读确认落盘
  (兼顾 config 多写者竞态, 见 brain config-write-race)。
- **规则上下移** (↑/↓): 路由首命中即用, 顺序关键, 之前只能删+重加。
- **outbound 下拉建议** (datalist): `GET /api/rules` 新增 `outbounds` 字段 (从
  config.outbounds[].tag 取, authoritative), 前端做输入建议防手误, 仍可自由输入。
- 纯前端 + 一处后端小改 (get_rules 附 outbound 标签); 全用现成校验/热重载。

### feat(webui): 连接面板前端 (Phase 2)

WebUI 重构 Phase 2: 消费 Phase 1 的 `/api/connections`, Neon Dashboard 加「Active
Connections」面板 (放在 Outbounds 与 BPF Tunnels 之间)。

- 活跃连接表: TARGET (域名:端口) · ROUTE (入站 → 出站, direct 灰/block 红/代理绿) ·
  PROTO · PROCESS · AGE · ↑上行/↓下行 (human bytes)。1Hz 轮询, 复用 `setHtmlIfChanged`
  差量刷新 (无闪烁)。
- 「RECENT CLOSED」段: 最近关闭连接 (新在前, 最多 20 条, 半透明)，看"刚才谁连了哪"。
- 纯前端 (index.html, include_str 编译进二进制); 字节/时长格式化 + HTML 转义自带。

### feat(webui): 活跃连接登记表 + /api/connections (域名连接信息, Phase 1)

WebUI 重构 Phase 1 (纯后端): 补「域名连接信息」数据源。此前 `/api/overview` 的
`connections` 是**硬编码 0**, 用户态无任何活跃连接登记。

- 新增 `monitor` 连接登记表 (全局单例, RAII `ConnGuard`): 每条 TCP relay 在路由决策后
  登记 `{域名/IP 目标, 入站 tag, 选中出站 tag, 协议, 进程名, 时长, 上下行字节}`, 断连
  自动注销并入「最近关闭」环形 buffer (cap 100, 看"刚才谁连了哪")。
- per-连接字节: `AtomicU64` 无锁累加。Mirage 隧道路径 relay 循环里 live 累加; splice
  直连 / WG `copy_bidirectional` 只在关闭时返回总量, 故活跃期间显示 0、关闭补总量。
- 新 `GET /api/connections` 出 `{active, recent_closed}`; `/api/overview` 的
  `connections` 改真实活跃数。全用户态、与 eBPF 无关 (lite/网关都有数据, 区别于仅
  eBPF sockops 的 `/api/bpf/tunnels`)。
- 登记装在 `handler.rs` 路由 choke point, 覆盖 transparent + SOCKS/mixed 入站的全部
  TCP 出站 (Mirage/Direct/WG)。**UDP 连接登记留 Phase 1b** (mux 分流较复杂)。
- 前端连接面板 = Phase 2。

### perf(relay): 客户端上行贪婪收割 (对称服务端 download, 高 BDP 上传少碎片)

修复上下行不对称: 服务端 download 早已 64KB heap buf + greedy `try_read` 收割
(单 read 后非阻塞收割 kernel 里已到达的更多数据 → 单 `send_data` → CryptoWriter 的
BufWriter 合成单 write syscall), 但**客户端 upload 仍是 16KB 栈 buf、一读一写、无收割**,
高 BDP 大文件上传时 flush/write syscall 与帧碎片偏多。

- `handler.rs` 上行 relay: `[0u8; 16384]` 栈 → `vec![0u8; 65536]` 堆, 加 greedy try_read
  收割 (与服务端 tcp_relay download 同款; `local_read` 是真 fd 的 OwnedReadHalf 支持 try_read)。
- 透明字节流合并, 语义等价 (test_lite_e2e 端到端覆盖上行路径, 全绿)。BufWriter 容量不动
  (68KB 已覆盖 64KB send_data worst case)。
- **未动**全局 read/BufWriter 尺寸: 灌大到 256KB 是投机, 且 BufWriter 挂每条 warm 池隧道
  (空闲也吃内存), 无实测高 BDP 瓶颈前不做。

### feat(icmp): fake-IP ICMP echo 本地反射 (ping 代理域名可通)

路线图 #6 ICMP 处理第一步 (先本地, 真隧道 RTT 留后续)。LAN 客户端 `ping` 一个走代理的域名时,
DNS 回的是 fake-IP (默认 `198.18.0.0/16`), 该 IP 无真实主机, echo request 转发出去无路由被丢 →
ping 超时, 用户以为"不通"。

- `tc_divert.c` 新增 ICMP 分支: 仅对 **fake-IP 段** 的 Echo Request 就地翻成 Echo Reply 弹回客户端
  (交换 MAC / 交换 IP src·dst / `type 8→0` / ICMP 校验和增量修正 / `bpf_redirect` 回同网卡 egress)。
  IP 校验和因 src·dst 交换是反码和的换位而保持有效; TTL 不动。校验和增量已用 Rust 独立复算比对确认。
- `DivertCfg` 加 `fakeip_net/fakeip_mask` 两字段, 由 `lib.rs` 从 `fake_ip_mapper` 灌入; fake-IP 未
  启用 (mask=0) 则反射整体关闭, 不影响任何现有分流路径。只反射 fake-IP 段 (非全体非直连), 避免对真实
  IP 谎报 RTT。
- 对齐 Clash/sing-box 的 fake-ip ping 体验。RTT 是本机假值 (~0ms), 仅解决"看起来不通"; 端到端真 RTT
  需 ICMP 隧道 (roadmap 后续)。**本机自身 (非 LAN 客户端) ping fake-IP 不经 tc ingress, 暂不覆盖。**
- 仅 `--features ebpf` 网关模式生效; 待真机验证 (netns/redirect 路径本地难复现)。

## [v0.9.5] - eBPF ELF 漂移根治 + source_ip 设备规则 + 外部审计批修 (2026-08-16)

### ci(release): 显式 BPF 编译步补全 5 个程序 (修 musl 发版)

#44 删除 committed ELF 后, release.yml 的显式编译步只编 `sockmap/dns_xdp/transparent` 3 个 →
musl 目标经 cross 容器 (无 clang) 构建时 `tc_divert`/`cgroup_connect` 无可回落 ELF → build.rs
panic, musl 二进制发版失败 (v0.9.5 首发暴露, 因删 ELF 后首次真跑此路径)。显式步改编全 5 个。


### fix(diag): 握手失配统一诊断补服务端侧 (外部审计 #8 完整化)

此前 #8 只做了客户端 (pool TIME_SYNC 解密失败提示), **服务端 control.rs 的 first_chunk 解密失败
仍是裸 `recv_data failed` 无线索**, 运维无从下手。补齐:
- 新增 `hello_auth::session_decrypt_failure_hint()` **统一文案** (密码/时钟/高级特征单边
  pfs·tls_padding·cipher_agility), 客户端 (pool) + 服务端 (control) **共用**, 两侧诊断一致。单测
  锁三项防漏删。
- 服务端 first_chunk 解密失败改一次性 WARN + 该 hint (非裸 error); 客户端也切到共用 helper。
- 纯日志诊断, 无控制流/行为变化。(从一个陈旧遗留分支抢救出的服务端诊断价值, 干净重施到当前 main。)

### docs(readme): 同步 source_ip 设备规则落地

- 特性概览路由行补「源设备/网段 (`source_ip_cidr`)」维度。
- 路线图「LAN 每主机监控 + 设备专用规则」①设备规则 `[ ]`→`[~]`: source_ip_cidr 现对透明 TCP +
  SOCKS-UDP + 透明 UDP 全路径生效 (#47); ②每主机用量仍待做。

### docs(routing): 钉住 source_ip 语义 (本机 cgroup 出向 / DNS 路径暂 None)

#47 补 source_ip 后的两处语义澄清 (审计后续观察, 均非 bug, comment-only 零行为变化):
- **source_ip = 发起方 IP 非仅 LAN 设备**: 本机出向 (cgroup/connect4 重定向本机 fake-IP 连接) 走
  透明路径时 peer=127.0.0.1 → source_ip=127.0.0.1 也参与 source_ip_cidr 匹配。"非某网段一律走 X"
  会把本机流量算进去 (语义自洽, 要精确圈 LAN 就在 cidr 排除 127.0.0.0/8)。handler.rs 加注释。
- **DNS 查询路径 source_ip 仍 None** (dns/server.rs): 按源分流 DNS (每主机 DNS 策略) 未实现, 标注
  为**故意 None 非疏漏** + 怎么做 (把 run_loop 的 from 传进来)。不现在填 —— 填了 = source_ip_cidr
  开始作用于 DNS 解析路由 = 行为新增, 需产品决策。
- 新增 brain [[source-ip-routing]] 汇总各路径 source_ip 填充语义与陷阱。

### fix(routing): 透明 TCP 填 source_ip，设备/网段规则 (source_ip_cidr) 对 TCP 生效

`proxy_tcp_target` 建 RoutingRequest 时 `source_ip` 恒 `None` (注释写着"Can extract from local
if needed" 但没做) —— 而路由匹配遇到有 `source_ip_cidr` 的规则时, source_ip 为 None 直接判不匹配。
后果: 用户配的**按设备/网段分流** (`source_ip_cidr`) 对**透明 TCP (网页浏览主流量) 静默失效**,
只 UDP 生效 (transparent_udp 已填 source_ip)。配了以为在跑, 实则半瘫。

修法: 从 `local.peer_addr()` 提取源 IP 填进 RoutingRequest —— 透明网关下即 LAN 客户端真实 IP
(TPROXY 保留源址), SOCKS/mixed 下即发起方。一处改, 覆盖所有 TCP 入站路径。顺带 v4-mapped v6
(`::ffff:a.b.c.d`, 双栈 socket 常见) 归一成 v4, 否则 v4 CIDR 规则 `contains` 匹配不中。补 3 单测
(v4-mapped 归一 / 纯 v4 / 纯 v6)。SOCKS-UDP relay 的 source_ip 同样过归一 (与 TCP 一致; 透明 UDP
本就是 SocketAddrV4 恒 v4 无需归一)。
### fix: 外部审计 (Gemini) 一批真缺陷 (IPv6 端口 / 阻塞落盘 / 句柄泄漏 / 扫盘并发闸)

多模型审计报出一批, 逐条独立核实后修真的 (共识 ≠ 正确, 见下 #2/#3/#6 修正):
- **HTTP 代理 IPv6 目标端口丢失** (mixed.rs): `host.contains(':')` 判端口, 对 `[2001:db8::1]`
  恒真 → 不补 `:80` → 下游 `rsplitn(2,':')` 把 IPv6 尾段误切成端口 → IPv6 HTTP 代理请求全挂。
  改用括号感知的 `host_has_explicit_port` (端口是 `]` 之后的冒号)。两处调用点同修 + 4 单测。
- **Fake-IP 周期落盘阻塞 tokio worker** (fake_ip.rs): `spawn_flusher` 每 60s 在 async 任务里直接
  `std::fs::write`+`rename` 同步 IO → 卡 worker (软路由闪存尤甚)。丢 `spawn_blocking`。
- **SOCKS-UDP downlinks 句柄累积** (udp_relay.rs): 弱网下同一关联反复重建 sink, 旧下行 AbortHandle
  不剔除 → 长寿命 UDP 关联 (语音/游戏) 句柄微泄漏。push 前 `retain(!is_finished)`。
- **proc_lookup 扫盘打爆 blocking 池** (proc_lookup.rs): 突发本机建连 (配 process_name 时) 各自
  全量扫 `/proc/*/fd` → 耗尽默认 512 blocking 线程。加 `PROC_SCAN_SEM` **并发闸** (≤16 同时扫,
  抢不到即跳过降级)。⚠️ 审计原建议的 "inode→PID 缓存" **无效** —— socket inode 每连接唯一, 对
  "数千新建连"零命中; 限并发才对症。
- **未修 (说明)**: ①**半关闭不透传** (poll_shutdown 只 flush): Mirage 框式 AEAD 隧道**本无半关帧**
  (shadowsocks/vmess 同), 要传 FIN 需**新增协议半关帧** (双端大改), 且 1800s idle 兜底 —— 是固有
  限制非简单 bug, 留单独议。②**冷启时钟闭锁** (无 RTC + NTP 走代理): 已是代码注释权衡过的架构
  取舍 (`auth_ts_tolerance` 可调 + 别走代理跑 NTP), 非新缺陷。

### docs(build): 无 clang + ebpf 场景引导 + build.rs 失败横幅

- README 加「从源码构建」段: 默认构建无需 clang; `--features ebpf` 必须装 clang/llvm, 缺则明确
  报错 (非神秘失败) —— 让用户一眼知道是缺 clang。
- build.rs eBPF 编译失败 (缺 clang 且无可回落 ELF) 时, panic 前先用 `cargo:warning` 打**醒目黄色
  横幅** (根因 + 修法), 即便 panic 回溯很长也一眼可见。纯提示改进, 无行为变化。

### chore: 清审计 🟡 尾单 (splice 快路径补测 + 删死 feature)

- **splice.rs 补测** (审计 🟡2): 直连零拷贝快路径 (`每个直连连接都走`, unsafe libc splice) 此前
  **0 测试**。补 ①pipe 池 acquire→release 归还语义 ②`splice_relay` 回环端到端 (local ↔ splice ↔
  echo target, 双向数据原样返回 + 返回收发字节数正确)。
- **删死 feature** (审计 🟡3): `tower-http` 的 `cors` feature 声明但全 src 无 `CorsLayer` 用法 (仅
  一句注释提及 CORS 概念), 删之。无行为变化, Cargo.lock 不变。
- (审计 🟡1 mirage.rs/config.rs 巨石拆分**未做** —— 纯维护面、无正确性收益, 缓。)

### fix(ebpf): 根除 committed ELF 与源码漂移 (删 ELF + clang 硬要求)

**问题** (git 历史证实): 仓库里 committed 的 `sockmap/dns_xdp/tc_divert.elf` 落后于 `.c` —— 源码
修复 (如 dns_xdp **域名哈希碰撞 P1**、tc_divert 孤儿过滤器黑洞) 不在旧 ELF 里。build.rs 在
`--features ebpf` 且 **clang 缺失**时会**静默回落**加载这些陈旧 ELF → 悄悄跑带 bug 的 BPF (流量
可能劫持到错 IP)。触发面窄 (默认无 ebpf 构建根本不 include ELF; release CI 显式重编译; ebpf+clang
也重编译), 但确实存在于 ebpf+无 clang 这条路径。

**修法** (根除漂移类, 而非脆弱的 byte-cmp 守卫 —— 不同 clang 版本字节差达 6×, byte-cmp 会假报警):
- build.rs: `--features ebpf` + clang 缺失/失败 由静默回落改为 **硬 panic** (提示装 clang 或去掉
  ebpf feature)。开了 ebpf 就必须能编 BPF, 不再有"静默陈旧"路径。
- **删除 5 个 committed `ebpf-src/*.elf`** + `.gitignore` —— 它们只在被删的回落路径用过, 现无引用
  (release CI 编到临时目录校验, build.rs 编到 OUT_DIR)。漂移类彻底消失。
- 默认构建 (无 ebpf, 无需 clang) 与 `--features ebpf` (有 clang 重编译) 均验证通过, full 429 passed。

### docs(readme): 同步到 v0.9.4 (补 4 版发布 + PFS/供应链特性 + 修陈旧路线图)

README 落后 4 个版本, 追平: 版本徽章 → v0.9.4; 核心特性概览补**可选 PFS** + **供应链签名/容器** +
无 eBPF 服务端说明; changelog 表补 v0.9.1–v0.9.4 行; 路线图 ✅ 补 UDP mux / PFS / 供应链 / 审计
清零 / CI 哨兵; 删陈旧的"隧道 UDP 流复用"未完成项 (v0.9.0 mux 已做, 与 ✅ 自相矛盾)。

## [v0.9.4] - CI 回归哨兵 (mux 容量 + crypto/brutal 相对基准) + 日志降噪 (2026-08-16)

### test(ci): crypto/brutal 相对基准哨兵进 CI

给两处"没人看的相对性能特征"补 CI 哨兵 —— **用相对比值/收敛轨迹**当门, 抗绝对计时噪声:
- **crypto (AES/ChaCha 吞吐比)**: `aes_chacha_throughput_ratio_sentinel` (`#[ignore]`, CI 用
  `cargo test --release -- --ignored` 显式跑)。断言 AES-NI 机器上 AES-256-GCM / ChaCha20 ≥ 1.3×
  (实测 ~2.1×)。比值同机同条件抵消噪声; AES 硬件加速丢失/ring 算法配错 = cipher agility 选 AES
  的前提崩了, 会跌破。仅 x86_64 且检测到 AES-NI 时断言。build.yml 加专门步骤。
- **brutal (收敛轨迹)**: `scenario_congestion_converges_to_bdp_then_recovers` (普通 #[test], 已在
  Run tests 覆盖)。驱动 `decide_brutal_rate` 走满速→拥塞→恢复全程, 断言拥塞收敛到 BDP±20%、恢复
  爬回 ≥90% 满速。确定性无计时; 补单决策测覆盖不到的"跨 tick 整体收敛"。
- 均是**相对/行为**哨兵, 非绝对吞吐门 —— 不上共享 runner 的假报警。

### test(udp-mux): 容量不变量 CI 守卫 (防 22.5× 带机量静默回归)

UDP mux 的 20→450 并发 (22.5×) 靠"N 流散列复用到 K 共享隧道 + MAX_FLOWS 总闸", 此前**零 CI
保护** (bench_udp_capacity.py 只真机手动跑) —— 改坏复用逻辑/调低 MAX_FLOWS 会**功能容量静默
回归**。补确定性守卫 (无 timing 噪声, 非性能 bench):
- 抽 `udp_mux::slot_index` 纯函数 (原 MuxSet::slot_for 的散列)。测: ①恒落 [0,K) 不越界;
  ②1000 条流散布到**全部 K=4 槽** —— 证 N 流骑 ≤K 隧道 (复用), 非退化成单槽/1流1隧道。
- `transparent_udp` 守 `MAX_FLOWS ≥ 1024` / `MAX_MIRAGE_UDP_FLOWS ≥ 128` (远高于 450 实测, 静默
  调低即 CI 红)。
- 手动变异 2/2 kill (slot 塌成单槽 → 散布测红; MAX_FLOWS→256 → 下限测红)。

cipher agility 的**功能选择逻辑**本就有测 (negotiate 仅两端都支持才 AES + 检测对齐); 其相对
**速度**是硬件事实 + timing 噪声, 不进 CI 门 (避免假报警, 即 #14 边际的根因)。

### chore(log): camouflage 模板拉取失败回落 fallback 降为 WARN (原 ERROR)

无外网/camouflage 不可达的 VPS/容器服务端拉不到真 ServerHello 模板时会回落到恒完整的合成
fallback (握手不受影响) —— 这是**优雅降级非故障**, 原打 ERROR 级会让无外网服务端满屏吓人。
降为 WARN。经无 eBPF 环境可用性实测发现 (服务端 TCP/UDP/PFS 均正常, 唯此日志过响)。

## [v0.9.3] - 可选前向保密 PFS + 供应链签名/容器 + 审计尾单清扫 (2026-08-14)

### feat(release): cosign keyless 产物签名 + ghcr 多架构容器镜像 (外部审计 #13)

Release 流水线补供应链完整性, **零密钥** (无需任何 secret):
- **cosign keyless 签名**: CI 聚合 `SHA256SUMS` 后用 cosign keyless (Sigstore, 身份 = 本仓库
  Release workflow 的 GitHub OIDC; Fulcio 短时证书 + Rekor 透明日志) 签名, 产出一文件 bundle
  `SHA256SUMS.cosign.bundle` 挂进 Release。无长期私钥、可公开审计。Release notes 内附 `cosign
  verify-blob` 验证命令。
- **多架构容器镜像**: 新 `container` job 用 buildx 构 linux/amd64+arm64 (装 musl 静态二进制,
  alpine 基镜 + ca-certificates), 推 `ghcr.io/<owner>/mirage-rs:<tag>` 与 `:latest` (GITHUB_TOKEN,
  无 secret), 镜像亦 cosign keyless 签名。新增 `Dockerfile`。
- 顶层 workflow 权限收窄为 `contents: read`, 各 job 按需最小提权 (release: contents+id-token;
  container: packages+id-token)。
- README 补容器用法 + 验签命令。⚠️ 首次推 ghcr 生成的 package 默认 private, 需 owner 在仓库
  Packages 设置里改 public 一次 (匿名 `docker pull` 才可用)。真实验证在下次发版 (tag) 时。

### chore(audit): #7 config 模板防漂移测试 + #8 版本歪斜诊断

补上外部审计 #7/#8 的实处代码 (此前 brain 曾超前记为"落地", 实无代码, 现纠正)。

- **#7 config 模板防漂移测试**: `install_sh_config_templates_fields_take_effect` 断言 install.sh
  生成的**全字段**服务端/客户端配置逐字段**真正生效** (pfs/brutal/upstream/pool_size/…)。不靠
  "未知字段"检测 —— serde_ignored **不下钻** `#[serde(tag)]` 内部标签枚举 (inbound/outbound),
  里面字段改名会被静默吞。改成断言解析后字段值 == 模板值: 字段一改名, 模板那把 key 被忽略 →
  回落默认 → 断言红。变异 2/2 kill (typo pfs/brutal → 测试失败)。
- **#8 版本歪斜诊断**: 客户端 TIME_SYNC 解密失败的排查提示补第 ③ 条 —— 明确点名"两端
  `pfs`/`tls_padding`/`cipher_agility` 开关不一致或版本过老"也会表现为解密失败, 减少把版本歪斜
  误诊成密码/时钟问题。(两端"要求同升"的启动告警本就有。)

### feat(install): install.sh 一键 PFS 开关

四个配置生成流 (完整 server/client + lite server/client) 各加一问: 是否开启前向保密 (PFS)。
选是则写入 `"pfs": true`。每问都提示**两端必须一致** (一端开一端没开会连不上)。默认否 (向后兼容)。
`mirage check` 已认该字段。纯 config 生成改动, 无 Rust 代码。

### feat(crypto): 可选前向保密 PFS (一次性 X25519 ECDH, 外部审计 #2)

补上外部审计 #2 (最大真安全缺口): 原会话密钥纯从口令派生, **口令泄露=历史+未来流量全可解**。
新增 opt-in 前向保密, 两端 config `"pfs": true` 开启后即便口令泄露也解不了已录流量。

- **载体零指纹变化**: 两端各生成一次性 X25519 对, 公钥直接搭 fake-TLS 的 random 字段交换 ——
  ClientHello.random = 客户端临时公钥, ServerHello.random = 服务端临时公钥。任意 32B 都是合法
  X25519 公钥且看起来均匀随机, 而这俩字段本就每连接随机、明文交换, 故**无需额外解析、指纹与
  非 PFS 无异**。⚠️ 抗指纹细节: 裸 X25519 u 坐标 < 2^255-19 → 最高位恒 0 (正常 TLS random 该位
  随机), 会留 1 bit 分布偏差 → 发出前**随机化公钥最高位** (收端按 RFC 7748 mask 掉, 不影响
  ECDH), 使 random 字段各 bit 均匀。ECDH 共享秘密混进会话 master (`derive_master_pfs`: IKM = password‖ecdh, 新 HKDF
  label `pyrealiy-session-pfs`)。临时私钥用完即弃、从不上线 = 前向保密。认证仍靠口令 token, 与
  加密解耦 (对标 REALITY)。新增 `crypto::pfs` (ring X25519 agreement)。
- **opt-in + 两端同开**: 默认关, `pfs=false` 时行为与旧版逐字一致 (向后兼容)。改了会话密钥派生,
  **两端必须同开** —— 失配 fail-closed (AEAD 解密失败, 不静默出乱数据)。config `pfs` 加到
  mirage 出站 / mirage_server 入站 / lite 两端。
- **健壮性 (审查补强)**: 客户端 `pfs=true` 却从 ServerHello 读到全 0 临时公钥 (对端未开 pfs /
  伪装站响应异常) 时打明确 warn —— 该连接会因会话密钥失配而 fail-closed (安全, 不静默出明文),
  warn 帮用户定位"两端 pfs 未同开"。捕获处注释钉死"依赖首条 0x16 record 含完整 ServerHello.random"
  的边界 (与服务端 flight[11..43] 覆写对称; 拆分到首条 <38B 极罕见, 触发即 fail-closed)。
- 测试: `crypto::pfs` 5 单测 (ECDH 对称/异端异秘/公钥 32B/高位随机化/收端 mask 不破 ECDH) +
  `aead` 4 单测 (派生确定性/域分隔/ecdh 变则变/往返+失配 fail-closed) + e2e 3 条 (lite 两端同开
  隧道通 / 失配回环不成功 / **完整 mirage_server 入站 pfs ↔ lite-client pfs 互通**) + 手动变异
  (客户端 pfs gate 破 → e2e FAILED)。

### fix(wg): WgTcpStream::connect 同步失败时泄漏 smoltcp socket (128KB/次)

`WgTcpStream::connect` 先 `sockets.add(sock)` (含 64KB 收 + 64KB 发缓冲) 再 `sock.connect(...)`。
若 connect **同步**失败 (如目标端口 0/不可达路由 → smoltcp Unaddressable), 原 `?` 直接早退,
此时 WgTcpStream 尚未构造、Drop 不触发, 已 add 的 socket **永留 SocketSet 泄漏 128KB**。经隧道
每遭遇一次此类建连失败漏一次, 长跑/被扫描可 OOM。(超时路径已处理: stream 已构造 → Drop 摘除。)

修法: connect 失败时显式 `sockets.remove(handle)` 再 bail。补 RED→GREEN 回归测 (端口 0 触发失败,
断言 SocketSet 计数归零) + 手动变异 1/1 kill。UDP 路径 `bind` 在 `add` 之前故无此问题。

### refactor: start_proxy 巨石拆分 (外部审计 #4/#7, 纯行为保持)

`src/lib.rs::start_proxy` **753 → 400 行**。把内聚启动逻辑逐字抽到新模块 `src/startup.rs`,
**零行为变化** (仅内联块换成函数调用):
- `init_logging` —— tracing subscriber 初始化 (级别/文件/滚动)。
- `scan_runtime_config` —— 配置校验诊断 + tuning 全局开关 (cipher agility/tls padding/udp mux/
  dns-over-tcp) + geo 设置 + ebpf_mode + 预绑内部 geo SOCKS, 返回 `RuntimeScan`。
- `decide_enable_ebpf` (纯函数, 补 6 分支单测) + `init_engines` (ebpf/xdp/transparent)。
- `spawn_ebpf_monitor_tasks` —— eBPF 启用时的后台 DNS 解析 (60s) + RTT 监控/Brutal 调速 (2s)。
- 未动 inbound match 循环 (含 continue 控制流, 单独抽风险高, 留后续)。full 409 passed 前后一致。

### refactor(api): RateLimiter 摊还式定期清理冷却条目

原 `evict` 只在**插入新 IP 且 map 已满 (MAP_CAP=10k)** 时才清过期条目 —— 常态下 map 会一直
保留已冷却完的 IP 记录直到撑满才清。有上限故非漏洞, 但白占内存。

改法: 抽出 `sweep_expired` (原 evict 的 retain 谓词), 由 `is_locked` (每请求必调) **摊还式**驱动
—— 距上次清扫超 `SWEEP_INTERVAL` (60s) 就全表 retain 一次, 常态下也及时回收冷却条目, 不必等满。
O(n) 但每 60s 至多一次, 无后台任务/无额外锁。补 2 单测 (过期回收 / 锁定中不误删) + 手动变异 2/2 kill。

### test: 解析器属性/模糊测试 (proptest, 外部审计 #12)

给三类**解析密集 + 安全敏感**的 parser 补 proptest 属性测试 (`任意输入绝不 panic`), 跑在 stable、
进现有测试套/CI, 无需 nightly/cargo-fuzz:
- **协议帧** `udp_mux::parse_mux_frame` / `parse_mux_uplink`: 随机 + **长度前缀合规**两种输入,
  钻进 sid/ATYP/域名长度/port 偏移, 断言 consumed ∈ [2, len] (进度保证防死循环/越界)。
- **DNS 应答** `resolver::parse_answer_ips`: 随机 + **合规 12B 头 + 随机 rdata**, 钻进 skip_name
  压缩指针 / rtype / rdlen 偏移遍历。
- **config 解析** `serde_json::<Config>`: 任意字符串 + 随机 JSON 对象不 panic。
- 变异验证: 去掉帧的 `frame.len()<4` 守卫 / DNS 的 `pos+10` 越界守卫, 均被对应 proptest 抓成红。
  (裸随机 Vec 因长度前缀几乎总不合规而测不到深层 —— 故用"合规前缀 + 随机 body"的生成策略。)
- 新增 dev-dependency `proptest`。

## [v0.9.2] - 握手模板完整性修复 + 外部审计便宜纯赚 + RTT/brutal 去阻塞 (2026-08-14)

### fix(handshake): 服务端只缓存"三型齐"的 camouflage 模板 (修完整服务端↔客户端握手超时)

- **症状**: 服务端完整模式对接客户端 (含轻量模式) 偶发 `Mirage Server: read_exact tail timed out!`,
  握手卡死。根因: `handshake_cache::fetch_real_server_hello` 抓 camouflage 站 ServerHello 时**固定只
  多读 2 帧**, 遇到把 flight 拆成多条记录的站 (或 TLS 1.2 站, 其响应全是 0x16 Handshake 记录、无
  中间盒兼容 CCS 0x14、无加密 0x17) 会缓存出**缺 content-type 的残模板**。客户端
  `pool::read_server_handshake` 必须读到 **0x16+0x14+0x17 三型齐**才发 64B fake Client Finished
  tail —— 拿到残模板就永远等不到 → 不发 tail → 服务端读 tail 超时。
- **为何沙箱没复现**: 无外网时 fetch 全失败, 走 `fallback_server_hello` (恒含齐三型), 故本地测试全绿。
  非轻量模式特有, 完整客户端同样中招。
- **修法**: 新增纯函数 `template_is_complete` (走 TLS record 头、校验三型齐 + 帧无截断 + 无尾部残字节)。
  fetch 改为**读到集齐三型才停** (封顶 8 帧防坏站吊死), 末尾加**完整性门禁**: 残模板一律 `Err` 丢弃,
  上层回落到恒完整的 fallback。绝不缓存残模板毒化全局 cache。
- 补 **6 单测** (fallback 齐/三型齐/TLS1.2 全 0x16/缺 0x17/缺 0x14/尾部残字节/截断帧) + **1 async
  fetch 边界测** (假站只回单 ServerHello → 必 Err) + **手动变异 4/4 kill** (`&&`→`||` / 去尾部等长检 /
  去后续帧读取 / 去 fetch 门禁)。
- **e2e 回归测** (`test_lite_e2e::server_falls_back_when_camouflage_template_incomplete`): 完整服务端
  camouflage_host 指向本地"只回残 ServerHello"的假站, 轻量客户端经 SOCKS5 打通 echo 隧道必须成功
  (服务端回落 fallback)。同时钉住跨模式互通 (完整服务端↔轻量客户端)。**反证**: 去掉修复该测 10s 读超时
  FAILED, 加回即过 —— 真能咬这个回归。

### refactor: RTT/brutal 监控去阻塞 + 调速逻辑抽纯函数 (外部审计 #5)

- **调速决策抽成纯函数** `proxy::brutal::decide_brutal_rate` —— 原本内联在 `start_proxy` 750 行巨石
  里、几乎无法单测的 P3.1 动态 Brutal 调速逻辑 (拥塞判定/BDP 回退/恢复/5% 抖动抑制) 提成无 IO 纯
  函数, 补 **7 单测 + 手动变异 5/5 kill**。行为逐字等价。
- **阻塞采样移出 tokio worker**: RTT 监控每 2s 的采样 (每个 active fd 一次 `getsockopt` SO_COOKIE +
  TCP_INFO 系统调用 + std 锁遍历) 原在 `tokio::spawn` 的 async 任务里同步跑, 占 worker 线程。改丢
  `spawn_blocking`, 只把"需调整的速率"带回 async 侧 `update_brutal_rate`。
- 顺清死变量 `let _ip = *server_ip...` → 明确的 `is_none()` 跳过门 (server_ip 未解析=无可采样)。

### 外部审计便宜纯赚三件 (API 限流 / 供应链门禁 / 安全声明)

- **feat(api): 认证失败限流 (防 token 暴力猜解)**: 新增 `src/api/ratelimit.rs` per-IP 失败计数 ——
  窗口 60s 内失败 ≥10 次锁定该 IP 300s (期间一律 429), 成功清零; IP 取自 TCP 连接
  (`ConnectInfo`, 不可伪造, 无"伪造源锁死合法用户"的 DoS); map 硬封顶 10k 条 (超限淘汰最旧)。
  仅配了 `gui.token` 时生效。纯逻辑 7 单测 + 手动变异 5/5 kill。
- **chore(ci): 供应链门禁 cargo-deny**: 新增 `deny.toml` (advisories/licenses/sources) + CI job。
  首跑即抓出真问题: `anyhow` 1.0.102 命中 RUSTSEC-2026-0190 (downcast_mut unsound) → 升 1.0.104;
  声明项目 license `GPL-3.0-or-later`; allow-list 收录实际用到的宽松许可 (0BSD/CDLA 等)。现四检全绿。
- **docs(readme): 安全声明**: 明确"未经专业安全审计" + "当前无前向保密 (口令泄露=历史/未来流量可解)"
  + 单一共享口令 + 负责任使用。对齐外部审计 #1/#2/#3, 避免用户产生错误信任。见 brain external-audit-2026-08。

### chore: clippy 收尾 —— 清零 + CI 翻 `-D warnings`

`cargo clippy --all-targets` 从 ~40 条清到 **0**, CI 门禁由裸 `clippy` 翻成 `-D warnings`(新增
warning 会红 CI)。真清理项(sort_by_key / 常量时间比较 type-alias / doc 空行 / checked_div /
collapsible-if-let / is_ok / assert!-bool / 去无用 import·to_vec·identity-op / 同类型 cast /
match→if-let / while-let)逐个手工修; 刻意/组织性模式(while-let 拆流惯用法 · items-after-test-module ·
large-enum-variant 适配器状态机 · too-many-args 数据面入口 · 测试串行锁 await-holding)在源码里
逐条 `#[allow]` 带理由。零行为改动(full 379 passed), 零测试删除。

## [v0.9.1] - WG 入站干净设备 + 抗审查泄漏护甲 + clippy 清理 (2026-08-05)

### feat(install): 家庭 WireGuard 服务端 —— 干净设备接入 (WG 入站落地)

移动设备用**系统原生 WireGuard** 接入家中网关, 经网关 Mirage 抗审查出海, 设备零翻墙痕迹 (只是通用
VPN, 降查水表风险)。**无需改 mirage 代码** —— 现有 eBPF 透明网关按 fake-IP 目标拦截 (sk_lookup 挂
netns 不绑网卡), wg0 收到的目的 fake-IP 包自动本地投递+命中透明代理, 与 LAN 同。
- install.sh 新增菜单 **7) 家庭 WireGuard 服务端**: 装 wireguard-tools + 内核 WG, 生成 wg0 服务端
  (10.7.0.1/24) + NAT + `wg-quick@wg0` 开机自启; 每设备生成配置 (文本 + 二维码), 幂等追加 peer 不覆盖。
  设备配置 DNS 强制指向网关 wg0 IP (命门: 海外域名才解成 fake-IP)。
- **真机端到端验证**: netns 模拟 WG peer → 网关 → Mirage → google/cloudflare `HTTP 200`; 国内 baidu
  走直连 NAT; 被代理域名只解到 fake-IP 不泄真实 IP。决策见 brain chain-proxy-roadmap (否 boringtun
  responder, 用内核 WG + eBPF 透明网关)。
- README: 「干净设备接入 (WireGuard 入站)」一节 + 拓扑 + 命门 DNS + 已知限制 (裸 IP 不覆盖)。

### test: 抗审查泄漏护甲 §7 T2/T4 (进程内, 无 netns)

补齐 docs/threat-model.md §7 映射表标"待补"的 T2 抗 DNS 污染守卫 —— 进程内驱动真实
config→CoreState→`DnsForwarder.resolve_query` 路径 (非 mock):
- `t2_proxied_domain_a_query_gets_fakeip`: 被代理域名 A 查询 → fake-IP (198.18/15), 证明永不走本地 UDP:53 真解析。
- `t2_proxied_domain_aaaa_query_returns_empty_not_local`: AAAA → 空答复, 不落本地解析。
- `t4_blocked_domain_returns_nxdomain`: block 域名 → NXDOMAIN, 不解析不泄漏。

均为**已存在保证的回归护甲** (guard 逻辑早在生产, §7 表此前缺测); 手动变异 3/3 kill 证明会咬
(破 fake-IP / 破 block / 破 AAAA 空答复各令对应测试失败)。仅一处可见性改动 `ConfigWatcher::build_state`
→ `pub(crate)` (复用生产构建器, 无逻辑改)。

### chore: clippy 清理 (安全子集)

`cargo clippy --fix` 应用机器验证安全的重写, 46 → 24 warning (清 22): 去无用 `.into()`/同类型 cast、
`or_insert_with`→`or_default`、补 `Default` impl、map values 迭代、bool 化简等。全套测试保持
376 passed 无行为变。剩 24 条需判断的 (大 enum 变体装箱 / while-let 故意的 timeout 模式 /
too-many-args) 留给后续单独处置, 暂不翻 `-D warnings`。

## [v0.9.0] - UDP 多路复用 (带机量) + 外部审计修复 (2026-08-04)

真机实测 (旁路网关 + 单核 VPS): 并发 UDP 流拐点 **20 → 450 (22.5×)**, 天花板受限于服务端
fd/CPU 而非 mux 本身。两端从 v0.5 升级验证 0.5↔0.9 协议向后兼容, 生产流量正常。

### chore(install): 基于真机部署的改进

- **服务端生成的 config 补 `direct` 出站**: 旧模板 `"outbounds": []` + `default_outbound:"direct"`
  在新版校验下报错 (`default_outbound 不存在于 outbounds`) —— 真机 0.5→0.9 升级即踩此坑。已补。
- **客户端安装询问是否开启 UDP mux** (`tuning.udp_mux`, 透明网关默认开)。
- systemd unit 早已设 `LimitNOFILE=1048576` (真机 200 流墙 = 服务端 fd 1024, 印证此设定必要)。
- README: UDP mux 用法 + 真机结果 + 服务端配置示例补 direct 出站 + 版本历史 v0.9.0。

### fix: 外部审计 4 条修复 (WG 隧道内 DNS 死代码 / mux 背压 / DNS-TCP TXID / 常量时间比较)

- **#1 WireGuard 隧道内 DNS 接线** (功能性静默失败): `WgConfig.dns` + `wg/dns.rs` (隧道内解析,
  含 TXID/压缩指针环防护/TTL clamp) + `resolve_target` 全实装, 但出站/上游两处构造硬编码
  `dns: None`, 把 config 的 `dns` 字段直接丢弃 → 用户配了隧道内 DNS 静默走本机解析 (拿本地
  geo/CDN, WG 出口白配)。现两处正确接线 (解析成 IpAddr 传入), 并在 semantic_issues 加校验
  (`dns` 非法 IP → check 阶段报错, 不再静默)。**尤其命中"干净设备"WG 中继用法** (DNS 是命门)。
- **#2 UDP mux 背压** (mux 特性容量缺口, 默认关): 服务端 sid 表满时此前**静默丢新流**且无日志,
  加上服务端 sid 活 300s / 客户端 60s 换新 sid → 高翻转 (QUIC 迁移/短连/游戏) 下死 sid 堆满
  512 → 新流黑洞、客户端无信号。修: ①服务端 per-sid idle 300s→60s 对齐客户端 (死 sid 快回收);
  ②饱和改限流 warn 不再静默; ③客户端单隧道 sid 上限 512 (与服务端对齐, `try_register`);
  ④mux 流补首下行快拆 (8s 无下行即释放 sid → 回落 TCP, 对齐 legacy FIRST_DOWNLINK_TIMEOUT)。
- **#3 DNS-over-TCP 响应校验 TXID + QR** (防注入): `resolve_via_tcp` (UDP-relay 域名解析路径)
  此前只解 answer 段, 不比响应 ID/QR → 畸形或注入响应可把别域名 A 记录污进 60s 缓存。现校验
  响应 TXID == 查询 TXID 且 QR=1, 不匹配返空 (对齐 dns/server.rs、wg/dns.rs; 这条最常用路径此前漏检)。
- **#4 常量时间比较统一 subtle** (卫生 + 甩弃用依赖): API token 那处用的 `ring::constant_time::
  verify_slices_are_equal` 已被 ring 0.17 标记 deprecated 待移除; 而 hello_auth 握手 tag 校验、
  config 凭据比较仍是手写累加器 (功能正确但 LLVM 不保证)。三处统一换 `subtle::ConstantTimeEq`。
- 顺手清 4 条既有构建 warning (含 #1 的两处 unused `dns`、client udp_relay 死导入、ss 多余 mut)。

### feat(udp): UDP mux —— 多流复用共享隧道, 拿掉"并发 UDP 流 ≤ pool_size"带机量硬伤

透明 UDP 的 Mirage 流原本**一流一隧道** (`pool.get()` 独占一条 WarmPool 隧道至流结束),
并发 UDP 流因此封顶在 `pool_size`, 是局域网网关带机量的硬伤 (见 brain `udp-capacity-findings`)。
新增 **session-id 多路复用**: 多条 UDP 流按 flowkey 散列到少量 (默认 K=4) **长命共享隧道**复用,
UDP 并发脱钩 `pool_size` (只吃 K 个池位, 与流数无关)。
- **协议** (客户端 + 服务端两端, 破坏帧格式故版本门控): 认领 `[0x01]` 单字节为 mux sentinel
  (旧 `[0x00]`=一流一隧道路径原封不动)。mux 帧 = 旧帧超集, 在 frameLen 后插 4B sid:
  `[2B frameLen][4B sid][ATYP][ADDR][2B port][payload]`。上行带目标地址, 下行带回包源地址,
  客户端**按 sid 分流** (忽略地址)。
- **服务端** `handle_udp_mux_relay`: 按 sid 维护**独立连接式 egress socket** + 独立下行泵
  (连接式才能保证"两 sid 打同一目标"回包不串——per-sid NAT); 所有回包经单一 mpsc 汇入唯一
  AEAD writer (cancel-safe)。支持 Direct 与 WG-tunnel 上游 (每 sid 在同一 WG 隧道内绑独立端口)。
  sid 上限 512 封顶资源。
- **客户端** `MuxSet`/`MuxTunnel`: K 条共享隧道懒建/死则重建; 共享 writer 泵跨流合帧 (抗长度指纹);
  单 demux 泵按 sid 路由到各流 reply socket; per-flow 上行泵封 sid 帧 + 合本流突发。
- **门控**: `tuning.udp_mux` (默认关) + `tuning.udp_mux_tunnels` (默认 4)。仿 tls_padding ——
  **仅在服务端也升级后开** (老服务端不认 0x01 → 那些 UDP 流失败 → 客户端回落 TCP), 启动 WARN。
  默认关 = 升级零行为变化。
- **代价 (已知权衡)**: 同隧道内跨流队头阻塞 (一流 TCP 丢包连累同隧道其他复用流), 靠 K 路散列
  分摊; 实时 UDP 建议走 WG 上游 (原生承载, 无 TCP HoL)。非 QUIC (终局方案, 后续)。
- 测试: codec 双向 round-trip + 服务端上行解析 (ATYP 1/3/4, 畸形消费重同步, 边界); 服务端 relay
  **两 sid 同目标不串** e2e; 客户端全链路 (MuxTunnel 上行 → 服务端 relay → demux 按 sid 回)。
  codec 手动变异 5/5 kill (含补边界测试)。
- Sonnet 独立复核加固: ①MuxSet 改持 pool 的 **Weak** + REGISTRY 访问时剪除死条目 —— 堵配置热
  重载泄漏旧 pool/隧道 (兼防 pool 地址复用碰撞); ②mux 路径不再占 legacy 的 256 子上限 permit
  (那前提是每流独占隧道, mux 下失效), 改由主循环 MAX_FLOWS(4096) 兜底, 拿满带机量收益;
  ③sid 注销收进 RAII 守卫 (含 panic 保证, 对齐 FlowGuard 契约); ④frame_mux_domain 域名 >255
  返 None 不静默截断 (fail loud)。
- `scripts/bench_udp_capacity.py` load 加 `--label` (打进表头/结果行, 标记 mux-off/mux-on 多轮对比)。

## [v0.8.1] - 链式代理 (统一出站流 + Mirage-over-X + SS 双向 + SS-over-Mirage) (2026-08-03)

### feat(outbound): Shadowsocks 出站 + SS-over-Mirage 嵌套 (类 shadow-tls+ss)

链式代理 (#5): 新增 `type:"shadowsocks"` **出站节点** —— 选中流量经 SS 加密发往 SS 服务器,
成为可路由/可套娃的出站。配 `underlying:"<mirage-tag>"` 即 **SS-over-Mirage**: SS 到 ss-server
的连接**骑 Mirage 隧道**(Mirage 当相机传输 = shadow-tls 角色, SS 在内)—— 即用户要的
shadow-tls+ss 式嵌套。
- 复用 SS 客户端 codec 反向: `client_handshake_over` 抽出 (SS 握手跑在任意字节流上, 物理 TCP
  或另一出站的 OutStream)。新增 `SsStream` 适配器 (SsReader/SsWriter → AsyncRead+AsyncWrite,
  仿 MirageStream) + `OutStream::Ss`。
- `OutboundConfig/Node::Shadowsocks` + connect() SS 分支 (underlying 则 Box::pin 递归拨底层出站,
  否则直连) + OutboundManager 拓扑排序 (SS-with-underlying 延后建, 环/未解析 → Err) +
  semantic_issues 校验 (method/underlying)。SS 出站无连接池 (按需 connect)。
- 测试: SS 出站 e2e (connect ↔ loopback SS server 目标解出+双向往返) / SS-over-Mirage 建成。

### feat(inbound): 链式代理 Shadowsocks 入站 —— 网关接受 SS 客户端经隧道/规则出

链式代理 (#5) 子件 ②: 新增 `type:"shadowsocks"` 入站, 网关接受 SS 客户端连接, 解出目标后经
**统一出站接口 `OutboundNode::connect`** 走路由出 (SS 入 → router → 任意出站)。配合 routing
的 `inbound` 条件即可 "SS 入 X → 出站 Y" 编排。**connect() 在数据面的首个消费者**。
- 复用现有 SS crypto 反向: 新增 `server_handshake` (SIP004: 发下行 salt + SsWriter, 懒读客户端
  上行 salt) + `decode_socks_addr` (SOCKS 目标头解析)。与真实 SS 客户端互通 (标准 SIP004)。
- 仅 **SIP004** (aes-128/256-gcm / chacha20-ietf-poly1305); SIP022 服务端 (请求盐回显/EIH) 未
  实现, `check` 阶段报错 + 启动跳过。
- **惰性 salt 抗主动探测**: 服务端**不**在握手时立刻吐下行 salt (那会让"连上不发数据就收到一串
  高熵随机数"成为可探测指纹, 早期 SS 被封主因)。改为攒到有真实下行数据时把 salt 拼首个加密块
  一次送出; 探针连上不发数据 → 服务端一字节不吐。(SsWriter 加 pending_salt。)
- 测试: SS 服务端握手 e2e (client connect ↔ server_handshake 双向解密) / SIP022 拒绝 /
  惰性 salt 防探测 (探针无数据 → 服务端 0 字节)。

### feat(outbound): 链式代理 Mirage-over-X —— Mirage 隧道经另一出站拨号 (underlying_dialer)

链式代理 (#5) 首个能力: Mirage 出站配 `underlying: "<tag>"` 后, 其对 server:port 的连接**经该
出站拨号**而非物理网卡 —— 实现套娃 (Mirage-over-WG 经 WG 网到达 server / Mirage-over-Mirage
双跳)。吸收 Gemini 的 underlying_dialer 注入思路。
- 隧道传输改 `enum TunnelRead/TunnelWrite {Tcp | Boxed}`: **TCP 快路径不变** (Tcp 保留 try_read
  探活 + 裸 fd 调 brutal); Boxed 骑另一出站的 `OutStream` (嵌套无裸 fd → 跳过 brutal, 拥塞控制
  由底层出站负责)。`get_raw_fd → Option`, `is_stale` 对嵌套保守判健康。
- `connect_upstream` 分物理 TCP / underlying 两路; 伪装 TLS 握手抽成对任意字节流生效的
  `do_fake_tls`; `read_server_handshake` 泛型化。
- OutboundManager 拓扑排序: Mirage-with-underlying 延后到依赖出站建好再注入; 环/未解析 →
  `new()` 返回 Err (不 panic)。`check`/`semantic_issues` 报未知 underlying / 自引用。
- 测试: Mirage-over-direct 建成 / 环形报错 / Tunnel enum is_stale / MirageStream 往返。

### refactor(outbound): `connect()` 目标改用类型化 `Address` (吸收 Gemini 建议)

`OutboundNode::connect` 从 `&str` 改收 `Address { Domain(host,port) | Socket(SocketAddr) }`:
Domain 交由出站远程解析 (Mirage 服务端 / WG 隧道内 DNS, 抗污染), Socket 直用免解析。替掉
零散的 host:port 字符串解析 (删 split_host_port), 也为链式代理 (#5) 的 dialer 注入铺路。
避开 Gemini 方案的三坑 (不加 Sync bound / 不上 async_trait / 不整体 trait 化, 见 brain
chain-proxy-roadmap)。connect 目前仅测试消费, 趁无生产调用方定型签名免日后返工。

### feat(outbound): 统一出站流接口 + geo 经隧道下载免配 SOCKS 入站

硬地基重构 (解锁链式代理), 见 brain unified-outbound-stream。
- **Phase A**: 抽 `OutboundNode::connect(target) -> OutStream` 统一字节流接口。新增 `MirageStream`
  把 Mirage 隧道帧式 async (`send_data`/`recv_data`) 适配成 `AsyncRead+AsyncWrite` (安全 poll
  适配, 无 unsafe); `OutStream` 枚举覆盖 Direct/Mirage/Wireguard/Block/组。不动 handler 热路径。
- **Phase B**: geo `via: proxy` **不再依赖用户配 socks/mixed 入站** —— 进程内自动起仅回环、免认证
  的临时 SOCKS (`internal_socks`), 经**完整路由 → 隧道**下载 (geo 仍受规则控制)。透明网关模式
  也能拉 geo; 顺带消除旧的"自连用户入站还得过其认证"auth bug。等价 sing-box download_detour。

## [v0.8.0] - TLS record padding (抗包长序列指纹) + 外部审查加固 (2026-08-02)

### feat(crypto): TLS record padding —— 抹掉握手后包长序列指纹 (协议层, 面向 v0.8.0)

抗 GFW 对"握手后前几包长度序列"的 ML 识别。**TLS 1.3 原生零填充**: 数据帧 `[chunk, 0x17]`
的 content_type 后追加随机数量的零字节, 收端从尾剥零再取 content_type —— 与真实 TLS 1.3
padding 字节级一致, 不引入非标字段, ClientHello 不受影响。
- **收端恒剥零** (兼容基座, 无开关): `recv_data` 先剥尾部零再取 content_type; content 自身
  尾零在 0x17 **之前**不受影响。老发端不发零 → 剥零对其无害。
- **发端填充** (config `tuning.tls_padding`, 默认 false): 握手后**前 4 条**记录 (含 server 首帧
  TIME_SYNC, 抹掉其固定 10 字节) 各追加均匀随机 [0,256] 零字节。双向 (client/server 各填)。
- ⚠️ **两端须同为支持剥零的版本**才可开 `tls_padding` (老对端不剥零会把填充零当 content_type
  断连; 启动会 WARN)。默认关 = 行为不变, 零兼容风险。
- 设计规格见 brain `tls-padding-design`; 首版不做记录切分 / 不伪真实站点分布 (后续增强)。

### fix(api/security): token 常量时间比较改用 `ring`, 消除 LLVM 优化破坏风险

手写累加器常量时间比较 (`diff |= a[i]^b[i]`) 虽是正确惯用法, 但 Rust/LLVM **不保证**优化时
不插入短路/向量化破坏常数时间。换成 `ring::constant_time::verify_slices_are_equal` (审计过、
带优化屏障)。语义不变 (等长逐字节比、长度不同即 false)。另记两条 UDP 已知限制/权衡 (brain
`udp-capacity-findings`): WG 上游大 UDP 超 1420 MTU 可能碎化黑洞; UDP-over-TCP 队头阻塞为
每流独立 (mux 复用会变跨流, 已并入 UDP mux 立项约束)。

### feat(api): `POST /api/rules` 写前结构化校验 + dry-run + 告警回传

外部审查建议 #6 (控制面产品化)。原来直接把提交的 rules 塞进 config 落盘, 无校验 —— 写坏
配置会让核心引擎热重载解析失败。现在:
- **写前校验**: 把新 rules 拼进整份候选 config, `parse_with_diagnostics` 结构化校验 (schema) +
  `semantic_issues` 语义检查; **解析失败直接拒绝, 绝不落盘** (返回 `stage:"validate"` + 原因)。
- **dry-run**: `?dry_run=1` 只校验不写, 回 `issues` 列表 (前端"保存前预检")。
- **结果回传**: 写成功返回 `{written:true, issues:[...]}`, issues 即热重载会看到的告警。
- 原子写 (.tmp + rename) 保留; `status:"success"` 字段不变, 前端无需改。

### test(security): 抗审查泄漏守卫场景测试 `tests/test_leak_guards.rs`

外部审查建议 #7 —— 把抗审查**行为保证**提成一等公民集成测试, 对照 `docs/threat-model.md` T1–T5:
- T3: SS 上游 UDP 默认 Block (不从本机真实 IP 裸奔)。
- T3/T4: SS 上游 udp=tunnel (未实现) → check 报错, 不静默降级。
- T4: 未知/淘汰的 fake-IP 反查 None → 调用方 fail-closed drop 而非凭空编目标直连。
- T4: fake-IP 淘汰后旧 IP 无残留反查 (防误路由/串味)。

需真内核/netns 的行为 (透明数据面全链路) 仍由 `examples/verify_*.sh` (CI ebpf-verify) 覆盖;
T2 (被代理域名不采信本地 DNS / WG 隧道内 DNS) 待补, 见 threat-model §7 清单。

### chore: 发布门禁 clippy + 抗审查威胁模型文档 + check 加 DNS 上游校验

外部审查"未来发展建议"首批 (便宜高杠杆):
- **docs(security): 新增 `docs/threat-model.md`** —— 抗审查验收基准 (T1 抗主动探测 / T2 抗 DNS
  污染 / T3 不泄真实 IP / T4 fail-closed / T5 无时序侧信道), 每功能对照验收; 内含 §7 泄漏测试施工清单。
- **ci: clippy 进发布门禁** (`cargo clippy --all-targets`, 现存 ~66 条 warning 清理后再翻 `-D warnings`)。
- **fix(config): `check` 报告直连 DNS 上游解析不出 IP** —— 原为运行期静默跳过回落公共 DNS,
  现在 `semantic_issues` 明确报错 (支持 `tcp://`/`udp://` 前缀剥离后校验)。

### fix: 外部审查四项修复 (DNS resolver / outbound panic / API token / build.rs)

- **fix(dns): resolver 地址 `tcp://`/`udp://` 前缀现能正确解析** —— 模板写 `tcp://8.8.8.8:53`,
  旧 remote 分支 `split(':')` 拆成 host=`tcp` 致隧道 DNS 查错目标; direct/cn 分支则整条跳过
  静默回落公共 DNS。新增 `strip_dns_scheme` 剥前缀 (前缀协议优先于 `protocol` 字段), 两分支
  统一走 `parse_dns_upstream`, remote 分支顺带修 IPv6/端口误拆。**照抄模板不再坏 DNS**。
- **fix(outbound): 未解析/循环出站组返回诊断错误而非 `panic!`** —— `OutboundManager::new`
  改返回 `Result`, 坏配置给清晰报错而不是崩进程 (虽仅启动路径可达, 热重载保留旧 outbounds)。
- **fix(api): `?token=` 仅根路径 `/` 认, `/api/*` 只认 header/cookie** —— 防 token 进 URL
  历史/Referer/反代日志成长期认证泄露面。
- **build: eBPF 编译仅在 `feature=ebpf && target_os=linux` 触发** —— 默认/非 Linux/交叉编译
  不再无谓跑 `clang -target bpf`, 直接指向 committed ELF, 去噪声和不确定差异。

### refactor(api): CSRF 防护重构进中间件, 按认证方式分流 (方案 B)

删掉 `select_proxy`/`update_rules` 里各自的 `is_xhr || UA=curl || Origin` 启发式 (与 token
鉴权冗余、UA 判断易伪造、会误拒带 Origin 的合法跨源客户端), 统一进 `auth_mw`:
- **Bearer header 认证** → 抗 CSRF (跨站页面发不出自定义 Authorization), 免检, 合法 CLI/脚本永不误拒。
- **Cookie/无 token 认证 + 变更方法** (POST/PUT/DELETE/PATCH) → 要求同源 (Origin/Referer 匹配 Host);
  覆盖未配 token 的 localhost 写接口, 挡恶意网页/DNS-rebinding。
- GET/读接口不查。SPA 同源 POST 浏览器自动带 Origin, 无需改前端。

### refactor(config): `routing.rules[].mode` 从自由字符串收成 `RuleMode` 枚举

对标 sing-box/clash 后的配置结构评审首个小 win。`mode` 原为自由 `String`, 拼错 (如 `adn`)
被静默当 `or` —— 会把 `and` 规则**悄悄放宽成 or 致误路由**。现为枚举 `{and, or}`, 拼错在
**解析期直接报错** (`unknown variant`), 不再静默。合法值 (`and`/`or`) 行为不变, 旧配置零破坏。
(DNS 配置合并 / `advanced_dns`→`dns` 改名 / 出站链统一等更大项捆到"统一出站流"重构, 见
brain `config-structure-evolution`。)

### fix(crypto): 服务端开 cipher_agility 时 WARN 提醒客户端须 ≥ v0.7.0

防呆。开 `cipher_agility` 后 TIME_SYNC 的 `proto_ver` 变 `0x02`, 老客户端 (<v0.7.0) 不认
`0x02` → 丢弃 TIME_SYNC 不同步时钟 → 若与服务端时钟偏差超容差 (默认 ±60s) 认证失败连不上。
现服务端启动读到 `cipher_agility=true` 时打一条 WARN 提示升级所有客户端, 避免静默踩坑。

### test(bench): UDP 带机量压测器 `scripts/bench_udp_capacity.py`

无 iperf3 依赖, 纯 stdlib。斜坡拉高并发 UDP 流 (每流独立源端口 = 网关眼里一条独立流 =
一台等效"设备"), 数回包成功率, `flow_ok%` 跌破阈值的并发数 = 带机量极限。含 fd 上限自动
抬升 + 多源 IP (`--source-ips`) 支持。

判读区分**干净流表墙** (墙下低丢、墙上流被拒 → 命中 `MAX_MIRAGE_UDP_FLOWS=256` / `MAX_FLOWS=4096`)
与**退化型** (随并发爬升的丢包 → 吞吐/缓冲/路径退化, 提示去网关读 `nstat RcvbufErrors` + 盯
echo pps 分上/下行定位), 不再乱贴常量墙标签; `opened < 请求数` 标为 fd/系统限而非网关墙。
`echo` 子命令实时打印收包 pps + `--workers` 多进程 (SO_REUSEPORT) 排掉 echo 自身瓶颈。
`load` 也加 `--workers` 多进程加压 (每进程独立 asyncio 事件循环) —— 实测单进程 asyncio 在
~1-2k 流就先于网关塞死 (RTT 飙到 2-3s), 多进程按核数分摊才能真正压到网关极限。

## [v0.7.0] - cipher agility (AES-256-GCM 协商) + IPv6 隧道传输 (2026-07-30)

### feat(crypto): cipher agility —— 两端有 AES-NI 时协商 AES-256-GCM (大流量 ~2x)

隧道 AEAD 从硬编码 ChaCha20-Poly1305 改为**可协商**: 两端都有硬件 AES 加速时自动切
AES-256-GCM (实测 2.1x), 否则维持 ChaCha20 (无加速方 AES 反而更慢)。

```jsonc
"tuning": { "cipher_agility": true }   // 服务端开关, 默认 false; 客户端自动响应无需配置
```

- **协商** (全在**加密信道内**, ClientHello 一字不改 → **TLS 指纹零触碰**): 服务端开了 `cipher_agility`
  才在 TIME_SYNC 广播 `proto_ver=0x02`; 客户端见 0x02 → 发 `CIPHER_NEGO(本机 AES 能力)`, 服务端回
  `CIPHER_ACK(final = 两端都 AES ? AES : ChaCha)`, 两端 `rekey` 到 final。
- **re-key**: 重派生该 cipher 密钥 (HKDF info 折 cipher 后缀做**域分隔** → 与 ChaCha key 不同) + nonce
  归零 (新 (key,algo) 组合, 归零安全)。ChaCha20 后缀为空 → bootstrap 密钥**字节兼容老协议**。
- **AES-NI 检测**: x86 `aes+pclmulqdq` / aarch64 `aes`, 其它架构 → ChaCha20。保守 (仅确有加速才选 AES)。
- **向后兼容**: `cipher_agility` 默认 false = 行为不变; 老客户端发真 target (非 NEGO) → 服务端不协商;
  新客户端遇老服务端 (proto_ver=0x01) → 不协商。**⚠️ 开关只在所有客户端都升到 v0.7.0+ 时开**
  (老客户端严格只认 proto_ver=0x01, 收到 0x02 丢时间同步)。
- 实现 old-coder 证据流程: crypto 层单测 (wire/检测/域分隔/rekey nonce 归零/跨 cipher fail-closed/兼容
  key 字节一致) + 协商纯函数单测 + 集成测试场景 7-10 (both-AES→AES / 单端无 AES→ChaCha / 开关关→ChaCha
  / 老客户端→ChaCha); 手工变异证明 (去 nonce 归零 / 域分隔失效 / negotiate AND→OR 均被杀)。全套测试绿。

### feat(ipv6): 隧道传输支持 IPv6 (服务端 v6 监听 + 客户端连 v6 服务端)

让 IPv6-only / v6-优先的客户端网络 (国内移动网) 能够到墙外服务端。**瘦身自原"IPv6 全栈"大 epic**
—— 透明数据面 v6 (fake-v6/tc_divert v6/…) 评估后**不做**: fake-IP + 服务端远程解析已让客户端 v6
数据面不必要 (海外域名 AAAA 被抑制 → 走 v4 fake-IP/隧道; 连海外 v6-only 站也由服务端侧连 v6)。

- **v6 地址拼接修复** (`net_util::join_host_port`): 裸 v6 字面量自动加方括号 (`2606::1` → `[2606::1]:443`,
  `::` → `[::]:443`)。裸 `format!("{}:{}")` 对 v6 会产生歧义串 (`:::443`) 导致 bind/connect 失败。
- 应用于: 客户端连服务端 (`pool.rs`) · 节点测活 (`probe.rs`) · 所有入站 listen bind (`lib.rs`, 服务端
  `listen: "::"` 现能 v6 监听)。SS 上游本就已处理 v6。
- **节点 URI 解析** (`node_uri`): 支持 `mirage://密码@[2606::1]:443?sni=...` 括号 v6, host 剥括号。
- 服务端→海外目标的 v6 (`connect_smart`) 本就支持 (按域名解析 + 双族 failover)。
- **策略** (已实现, 无需改): 被代理(海外)域名的 AAAA 查询回 NODATA (`dns/server.rs` fake-IP 分支),
  强制海外流量走 v4 fake-IP → 隧道。国内域名 v4/v6 原生直连。
- 残留 (接受): 罕见的"应用用 v6 字面量直连被代理目标"(不经 DNS) 会绕过代理; 纯 v6-only 无 v4 的
  LAN 终端访海外够不到 fake-IP。单测: `net_util` (v6 括号/socketaddr 可解析) + `node_uri` v6。

## [v0.6.9] - DNS 自适应分流 + 命名统一 + 全局审查加固 (2026-07-29)

### feat(dns): 未分类域名自适应分类 (auto_classify) —— 按解析 IP 归属自动分流 + 学习

给**未命中任何 routing 规则** (本会走 `default_outbound`) 的"灰域名"加一层按解析 IP 归属的自适应分流:

```jsonc
"advanced_dns": {
  "auto_classify": { "enabled": true, "ttl": 1800, "max_entries": 4096 }
}
```

- 灰域名先用**国内 DNS** 解析, 看**首个 A 记录** vs GeoIP:
  - **IP ∈ CN** → 返回国内结果 (直连, 国内 CDN 就近)。国内 DNS = 最终回落。
  - **IP ∉ CN** → 改 **fake-IP** (走隧道远程解析, 免污染), 并把域名按 **TTL 学习标记为海外** →
    后续该域名直接 fake-IP, 不再探测。
- 命中显式规则的域名照旧 (direct/mirage/block)。学习缓存纯内存 + TTL + 容量上限 (软淘汰),
  热重载重置。CN 判定复用 `geoip.dat` 的 cn 段 (`geodata_dir` 下)。
- ⚠️ **仅作用于未命中规则的灰域名**: 已知被封域名请用 routing.rules 明确代理, 否则极少数 CN 段
  污染会误判直连 (文档已强调)。geoip.dat 缺失 / cn 段空 → 自动禁用 (WARN)。
- 实现: `router.route_matched()` 区分"命中规则 vs 落 default"; `AutoClassify` (CN 段 + TTL 缓存) 挂
  `CoreState`; `first_a_record` 解析响应首个 A。单测: first_a_record / is_cn / TTL 缓存 / 容量封顶 /
  route_matched。
- **可选交叉校验** `verify_cn: "off"(默认) | "async"`: 国内解出 CN IP 时防少数 CN 段污染误判直连。
  `async` = 立即返回国内答复 (**零延迟**), 后台经隧道**可信解析**确认 —— 若可信判海外则标记该域名,
  **下次**走 fakeip (本次连接不受保护, 非阻塞固有取舍; 阻塞式会拖慢命中的国内域名首查故不做)。
  隧道复用 `default_outbound` 解析出的 mirage 叶子; 非 mirage / 隧道失败则静默不校。
  **需 `advanced_dns.cache` 开**: cache 关时同域名每次查询都重探测, 逐次 spawn 隧道会刷爆 WarmPool,
  故 cache 关时校验自动跳过 (cache 开则每 TTL 每域名只探测一次, spawn 天然有界)。

### ⚠️ 移除死字段 `advanced_dns.rules` (match/use, split-DNS)

该字段自引入起**从未实现** (仅启动 WARN "被忽略")。现彻底移除: `check` 直接报"未知字段", 模板同步删除。
DNS 分流由 `routing.rules` (复用主路由) + 新的 `auto_classify` 承担, 不再有教人写死配置的字段。

### ⚠️ 破坏性: 移除 `load-balance` kebab 别名 —— 统一 snake_case

配置命名统一到 **snake_case 单一形式** (全仓本就 100% snake_case, 唯一例外是 `load_balance`
额外接受的 `load-balance` 连字符写法)。现移除该别名: `type` 只认 `load_balance`, 写 `load-balance`
会被 `check`/启动**直接拒绝** (报 `unknown variant`, 并列出合法值)。内部标签/错误消息里的
`load-balance` 一并改为 `load_balance`, 用户所见处处一致。

**迁移**: 若配置里写了 `"type": "load-balance"`, 改成 `"type": "load_balance"` 即可 (该别名是
v0.6.7 才引入, 预计无存量依赖)。`pyreality`→`mirage` 的旧名别名**保留** (协议改名迁移, 非命名规范问题)。

### docs: README 精简后补回内核门槛/看板安全警告 + CLI 用法章

README 精简时漏掉两处必要说明, 补回 (保持精简风格):

- **运行要求 (内核 ≥5.10)**: eBPF 透明网关依赖 sk_lookup/sk_assign/XDP, 旧内核加载失败; 说明轻量/
  SOCKS 模式不碰 eBPF 可兜底, 服务端侧不需 eBPF。原精简版通篇不提内核门槛。
- **看板安全警告 (`gui.token`)**: 看板可视化改路由规则, `0.0.0.0` 暴露又不设 token = 任何可达者能
  重定向流量。补回醒目警告。
- **新增「CLI 用法」章**: 集中 check/format/import/subscribe/export/test 命令示例 + 组类型/区域判定说明
  (原先散见于 roadmap/changelog)。

### docs: 配置模板同步近期功能 + 修服务端模板死字段

`templates/*.jsonc` 补齐近期功能, jq 格式化 + 注释, 两模板均 `mirage-rs check` 零未知字段:

- **客户端** (`config_client.jsonc`): 加 `load_balance` 负载均衡组 (含混区域提醒) · `mode: "and"`
  多条件组合规则示例 · `tuning` 块 (`geodata_dir` + `geo_sources` 多源下载 + `geo_update_days`,
  节点区域判定也读 geoip.dat)。
- **服务端** (`config_server.jsonc`): **删 4 个死字段** —— `tcp_keepalive`/`decision_cache_max_entries`
  (alpha.18 已删)、`geosite_url`/`geoip_url` (v0.4.3 被 `geo_sources` 取代); 原模板在教用户写
  "已被忽略、不生效"的配置。改为当前 `geo_sources` + 补 `dns_tcp_resolver` (v0.6.5 服务端特性说明)。

### fix: 全局代码审查加固 (4 路 Sonnet 独立复审, 无 P0/P1)

23k Rust + 781 C 全局审查 (crypto/eBPF/proxy 数据面/DNS-router-config 四子系统并行独立复审)。
热路径 (AEAD 帧、proxy 数据面、DNS 解析、geo protobuf) 全清; 一条报告为**假阳性驳回**
(`config_watcher.rs:130` 那行 prefix 硬编码 32/128 恒合法, 到不了 unwrap)。修的都是防御/受限项:

- **fake-ip 段 prefix 下界** (`dns/fake_ip.rs`): 现拒 `/30`-`/32` (主机位不足会发范围外 IP; 最小 `/29`)。
- **路由 `mode` 校验** (`config.rs`): 非法 mode (拼错如 `adn`) 现在 `check` 报错, 不再静默当 `or`
  (原会让 and 规则悄悄放宽)。
- **AEAD nonce 耗尽拦截** (`crypto/aead.rs` 收发两侧): nonce 到 `u64::MAX` 即断, 拒绝 (key,nonce) 复用
  (2^64 帧物理不可达, 但显式拦比依赖"到不了"稳)。
- **eBPF loader prefix_len 守卫** (`ebpf/transparent.rs`+`cgroup_connect.rs`): `> 32` 直接报错, 防
  `32 - prefix_len` 移位下溢 (源头虽已校验, 加固纵深)。
- **eBPF map `.unwrap()` → `context()`** (`ebpf/transparent.rs`): map 缺失给具名错误而非 panic。
- **握手模板长度 cast clamp** (`crypto/handshake_cache.rs`): record/hs 长度改 `clamp` 到合法位宽,
  不再让越界静默回绕。

**刻意不修** (2 条, 均 P3): ① `hello_auth` 的 `SHA256(password)` 非常时 —— 修它需把密码 pad 到定长,
**会改 auth token 派生、破坏协议兼容**, 而只泄露密码长度的时序边际, 不值。② `tc_divert.c` MSS clamp
10 次上限 —— 非可利用 (漏 clamp 安全), 改 eBPF 循环动 verifier 且 eBPF CI 已知坏无法验。

## [v0.6.8] - 配置片段 export/import 闭环 (2026-07-28)

### feat(cli): `mirage-rs export` —— 交互式导出配置片段 (subscribe 的反向)

从本地配置挑节点导出为可分享 JSON 片段 (下一版做 JSON 导入侧闭环):

```
mirage-rs export -c config.json -o share.json
mirage-rs export -c config.json > share.json   # 无 -o 写 stdout (提示走 stderr, 不污染)
```

- 交互问三样: 导出哪些 mirage 节点 (回车/`all`=全部, 或 `1,3,5-7` 选部分) · 是否带路由规则 ·
  是否带 geo 下载地址 (`geo_sources`/`geodata_dir`)。
- **组自动按所选节点匹配**: 组内未选成员剔除, 剔空则跳过 (嵌套组 fixpoint 收敛); 引用到未导出
  出站的规则丢弃, `default_outbound` 悬空则不带。被组/规则引用的 `direct`/`block` 一并带上。
- 输出格式 `{ nodes:[mirage], outbounds:[组+direct/block], routing?:{rules,default_outbound}, geo_sources?, geodata_dir? }`。
- 核心 `build_export` 抽为纯函数; 单测: 组过滤/悬空规则丢弃/direct 携带/序号选择解析 (区间+去重+越界)。

**审计修复 (Sonnet)**: 组 fixpoint 原单阶段有序 bug —— 组A 引用组B 且排在 B 前时, A 成员被冻结成
缺 B 后不再重算, 永久缺 B。改两阶段 (先求可达出站集合, 收敛后再按最终集合过滤成员), 加嵌套回归
测试。另加护栏: `-o` 指向源配置同一文件时**拒绝** (导出是片段, 避免误覆盖源配置)。

### feat(cli): `subscribe` 支持 JSON 片段 + 本地文件 —— 闭合 export/import 环

`subscribe` 现在既能吃 mirage:// 列表, 也能吃 `export` 产出的 **JSON 片段**; 来源既能是 URL 也能是
**本地文件**。payload 以 `{` 开头即走片段合并:

```
mirage-rs subscribe -c config.json share.json              # 合并本地片段
mirage-rs subscribe -c config.json --routing share.json    # 连路由规则一起并 (侵入, 默认不并)
mirage-rs subscribe -c config.json https://host/share.json # 也能远程拉片段
```

- 节点按 `server:port` 去重: dup 不重复加, 但把片段里它的 tag **重映射到配置已有同址节点**,
  引用它的组/规则不悬空。tag 撞现有出站则自动改名并全程重映射到组成员/规则 outbound。
- 组成员 / 规则 outbound 重映射后仍悬空 → 丢弃 (组剔空跳过)。`direct`/`block` 同名已存在则跳过。
- `--routing` 才并 `routing.rules` (侵入); `default_outbound` **一律不动**。`geo_sources` 按 name
  去重, `geodata_dir` 缺则设。
- 核心 `merge_fragment` 纯函数; 单测: 加节点/组/geo · 撞名改名+组重映射 · server:port dup 重映射到
  已有 · 路由开关+悬空规则丢弃。e2e: `export` 子集 → `subscribe` 合并 round-trip。

**审计修复 (Sonnet)**: ① 空组悬空 —— 组的落地改 present fixpoint (学 export): 先求真实可达出站集合,
被跳过的空组 tag 不占位, 父组引用空组也随之跳过, 保证合并结果**无悬空引用** (规则同样按 present 判)。
② `direct`/`block` 仅"同 tag 同 type"才 dedup 跳过; 撞到异类同名出站则改名重映射 (否则片段的
`block` 会静默指到配置里同名的 `direct`/节点)。加两条回归测试。

## [v0.6.7] - 负载均衡组 + 订阅导入 + 节点区域判定 (2026-07-28)

### feat(outbound): 负载均衡出站组 `load_balance` (round-robin)

新增出站组类型, 把连接**分摊**到多个健康成员 (现有 urltest/fallback/selector 都是"选一个")：

```json
{ "type": "load_balance", "tag": "lb", "outbounds": ["n1","n2","n3"], "strategy": "round-robin" }
```

- v1 策略 `round-robin` (每连接原子游标轮流, 只在健康成员里分摊); 其它 strategy 在 check/启动
  报错不静默降级 (留 consistent-hash 等作显式扩展)。`url`+`interval` 同 urltest 做健康检查。
- `type` 认 `load_balance` 与 `load-balance` (alias)。⚠️ round-robin 下同会话多连接可能落不同
  节点, 查 IP 一致性的站点受影响 (会话粘滞的 consistent-hash 后续加)。
- 单测: round-robin 轮流 / 无健康成员退路 / 构建+check / 未支持策略被拦。

### feat(cli): `mirage-rs subscribe <url>` —— 订阅链接批量导入节点

从订阅 URL 拉取并批量导入 mirage 节点为出站:

```
mirage-rs subscribe -c config.json https://example.com/sub
mirage-rs subscribe -c config.json --group https://example.com/sub   # 顺带建 urltest 组
```

- **格式**: URL 返回每行一个 `mirage://` URI (整段是 base64 则先解码, 兼容经典订阅); 跳过
  空行 / `#` 注释。复用 `node_uri` 解析 + `import` 的出站构造 + `--group` urltest 建组。
- 按 `server:port` **去重** (重订阅只加新节点); tag 自动生成 (撞名加 `-2`/`-3`)。
- 原子写回 (备份 + tmp + rename); `--group` 支持 interval/tolerance/test-type/url 调参。
- 重构: 抽 `mirage_outbound_json` / `atomic_write_config` 供 import + subscribe 共用。
- **周期自动刷新暂未做** (手动重跑; 加 --group 会重建组)。
- `subscribe --group` 建组后同 `import --group` 给**混区域告警** (节点跨国时提示)。

### feat(cli): 节点区域判定 (GeoIP) —— test 区域列 + 建组混区域告警

用已下载的 `geoip.dat` 离线判节点区域 (`server` IP 所在国), 辅助负载均衡/选路"同区域分组":

- `mirage-rs test` 每节点显示 `[国家码]` (如 `[US]`/`[CN]`)。
- `import --group` 建组时组内节点跨多区域 → 告警 (出口国不一致影响落地解锁/延迟)。
- 新增 `router::geo::load_all_geoip` (解析全部国家) + `country_for_ip` (IP→国家反查)。
  CLI 从 `tuning.geodata_dir` 定位 geoip.dat; 无 geoip / 未知 IP 静默降级 (不报区域)。
- 离线免费, 对**直连出口**节点准 (VPS IP 国=出口国); 节点自身再经上游中转时不准 (已知限制,
  主动出口探测后续加)。单测: 合成 dat 的 load_all_geoip/country_for_ip; e2e 对真 geoip.dat。

**审计修复 (Sonnet)**: `region_for_host` 域名解析原用 `std::net::ToSocketAddrs` (阻塞、无超时) 在
async 运行时里跑, 慢 resolver 会卡死 worker 线程。改 `tokio::net::lookup_host` + 3s `timeout`
(不阻塞、有界); `mixed_region_warning`/test 区域列同步改 async。

## [v0.6.6] - process_name 分流 + dump_tls 工具 (2026-07-27)

### feat(route): process_name 分流 —— 按发起程序名路由 (本机 loopback 入站)

路由规则新增 `process_name` 维度 (comm 精确匹配), 实现"Telegram 走代理、微信直连":

```json
{ "process_name": ["telegram", "Telegram"], "outbound": "proxy" }
```

- **仅本机 loopback socks/mixed 入站可判定**: 经 `/proc/net/tcp` 找 socket inode → 扫
  `/proc/*/fd` 找 PID → 读 `/proc/PID/comm`。透明/LAN 转发的连接进程在别的机器上, 无从取,
  带此条件的规则对它们不命中 (同 `inbound` 的"信息缺失不猜")。
- **零开销 opt-in**: 仅当配了 `process_name` 规则时才查 `/proc` (router.uses_process_name 门控);
  `/proc` 扫描走 spawn_blocking 不占 tokio worker。
- 纯用户态, 不依赖 eBPF。proc_lookup 支持 v4/v6 loopback。单测含真实 /proc 自反查。

### tools(dump_tls): session_id 复用量化 + 多维对照 (论证 session_id 非指纹)

`dump_tls` 分析工具加 `--session-ids` (量化 `legacy_session_id` 复用率) + `--session-cmp`
(多维统计对照)。实测证明真 Chrome 的 `legacy_session_id` 也每次全新随机, 与我方不可区分 ——
这是"决定不做 TLS resumption 仿真"的证据基础。从搁置的实验分支提取工具本身 (功能不做, 工具留用)。

## [v0.6.5] - 服务端可选 DNS-over-TCP 解析 (UDP 被封的 VPS) (2026-07-27)

### feat(dns): `tuning.dns_tcp_resolver` —— 域名解析改走 TCP

出向 **UDP 被封的 VPS** 做服务端时, 系统 `getaddrinfo` (glibc 默认 UDP) 查不了 DNS, 代理
目标域名全解析失败。新增可选配置:

```json
"tuning": { "dns_tcp_resolver": "1.1.1.1" }
```

- 设了则**本进程所有域名解析走它、经 TCP:53 查** (RFC 7766), 不再用系统 getaddrinfo。
- 地址无端口默认 53。并发查 A + AAAA 合并 (与双栈行为对齐), 复用现有 60s 解析缓存。
- 不设 = 系统解析器 (原行为不变)。自实现轻量 DNS-over-TCP (查询构造 + answer 段 IP 提取),
  无新依赖; 名字压缩指针只跳不追 (无指针环)。
- 对真实 1.1.1.1 端到端验证; 单测覆盖查询构造 / A+AAAA 解析 / 截断容错。

## [v0.6.4] - 节点测试: RTT + HTTP 协同判断网络质量 (2026-07-26)

### feat(cli): `mirage-rs test` 增加穿隧道 HTTP 探测 (默认开)

认证确认后再**穿隧道拉一次**探测地址 (默认 `http://www.gstatic.com/generate_204`), 报三指标
协同判断:

```
proxy  1.2.3.4:443  ✓ 可用  (TCP 42ms · 握手 88ms · HTTP 210ms; 出口 ≈ 168ms, 偏高)
```

- **TCP** = 客户端↔VPS 网络往返; **HTTP** = 穿隧道端到端 (含 VPS 出口); `出口 ≈ HTTP − TCP`。
  低 TCP 高 HTTP = 离你近但出口线路烂 —— 补上单看 RTT "近但出口烂被误判成好"的盲区。
- `--no-http` 关探测 (只握手, 零出口流量); `--probe-url` 换目标 (仅 http://)。
- HTTP 探测失败不影响可用判定 (节点仍 ✓可用, 标"出口可能不通")。
- 复用客户端隧道原语 (目标头 `[2B len][host:port]` + GET, 与 handler.rs 一致)。
  `import --test` 仍只做握手 (不加出口流量)。

## [v0.6.3] - 节点测试子命令 + 导入建组 (2026-07-26)

### feat(cli): `mirage-rs test` —— mirage 节点可用性测试 (完整握手 + 认证验证)

测配置里 mirage 出站是否真能用, **走真 Mirage 握手并解密服务端首帧确认认证** —— 裸 TCP
连通不算数 (伪装前置是真站点, `:443` 本来就通)。认证没过时服务端转伪装站, 会话密钥解不开
其真 TLS 流量 —— 正是"密码不符 / 非 Mirage 服务端 / 时钟偏差"的确定信号。

```
mirage-rs test -c config.json             # 测全部 mirage 出站
mirage-rs test -c config.json --tag proxy # 只测某个 tag
```

- 报每个节点 TCP RTT + 握手+认证 RTT; 结果分 ✓可用 / ⚠可达但未确认认证 (旧服务端?) / ✗不可用。
- 全部通过退出 0, 有失败退出 1 (可做脚本闸门)。`--timeout` 可调 (握手阶段另有 15s 下限, 不低于
  协议自身对慢链路的握手容忍, 避免误判慢但可用的服务端)。
- 复用客户端握手原语 (`proxy::probe::probe_mirage`), 端到端对真 lite-server 验证过
  (对密码=可用 / 错密码=认证失败 / 死端口=不可用 / 挂起=握手超时)。

### feat(cli): `import` 增加节点测试 + urltest 自动建组 (opt-in, 不擅自改路由)

- `import --test`: 导入前测一次节点 (仅告警, 仍导入); `--require-live`: 不可用则拒绝导入。
- `import --group [--group-name auto]`: 建/更新一个 urltest 出站组纳入全部 mirage 节点,
  并把 `routing.default_outbound` 指向它 = 按 RTT 自动选路 (显式启用才改路由)。
- 缺省行为不变 (只加出站不动路由); 但导入后代理节点 > 1 时**打印建议** (给现成 urltest
  配置片段), 让用户自己决定 —— 不静默重写路由 (避免破坏 region-unlock / per-inbound 意图)。
- `--group` 可选自定义组参数: `--group-interval` (检查间隔秒) / `--group-tolerance` (RTT 容差 ms) /
  `--group-test-type` (rtt / ping) / `--group-url` (HTTP 探测地址)。未给则建组走默认、更新时保留原值。

## [v0.6.2] - DNS 直连上游: 默认端口 53 + TCP 协议选项 (2026-07-26)

### feat(dns): direct/cn 上游地址默认端口 53 + 可选 protocol: tcp

- **地址默认端口 53**: 之前 `direct` 上游必须写 `223.5.5.5:53` (SocketAddr 解析要求端口),
  而 `remote` 可省 —— 不一致。现 `direct` 上游不带端口默认 53 (`223.5.5.5` 即可), 与 remote
  统一。裸 IPv6 (`2001:4860:4860::8888`) 直接写, 带端口用方括号。见 `parse_dns_upstream`。
- **每上游 `protocol` (udp 默认 / tcp)**: UDP/53 被封或投毒的网络可给 `direct`/`cn` 上游加
  `"protocol": "tcp"` 走 TCP 解析 (RFC 7766 长度分帧, **并行竞速** + 3s 整体超时)。UDP 上游仍走
  并行竞速 + 重传; 混配则并发竞速取先回的。仅作用于 direct/cn —— remote 恒经隧道 TCP 查。
- install.sh 网关模式 DNS 默认答案去掉 `:53`; README 示例同步 + 补 `protocol` 说明。

## [v0.6.1] - DNS 劫持 + 静态解析 + IP 版本策略 (2026-07-26)

### feat(dns): IP 版本策略 advanced_dns.ip_strategy (v4/v6 返回控制)

控制 DNS 应答的 IP 版本。纯 DNS 服务器按记录类型分别应答, 无法在单查询里"优先" ——
服务端能做的是**抑制某一族** (回 NODATA 逼客户端用另一族)。

```json
"advanced_dns": { "ip_strategy": "prefer_ipv4" }
```

5 档 (默认 `dual`):

| 值 | 语义 |
|---|---|
| `dual` | A/AAAA 都正常应答 (默认, 现行为不变) |
| `ipv4_only` | 硬抑制 AAAA (处处: static + direct) → 全网走 v4 |
| `ipv6_only` | 硬抑制 A (处处) → 全网走 v6 |
| `prefer_ipv4` | 软优先 v4: 名字有 v4 则抑制 AAAA。**仅 static 完全生效** |
| `prefer_ipv6` | 软优先 v6: 名字有 v6 则抑制 A。**仅 static 完全生效** |

- **作用范围**: static + direct 路径。`prefer_*` 在 direct 无法探测另一族是否存在, 降级为
  `dual` (不抑制); 硬模式 (`*_only`) 在 direct 照常抑制。
- **不影响 proxied (Mirage/fake-IP)**: 该路径按设计恒为 v4-fakeIP + AAAA 抑制。故 `ipv6_only`
  下走代理的域名仍返回 v4 fake-IP (无 v6 fake-IP 可给) —— 与 v4-only 代理数据面绑定的已知限制,
  不依赖 IPv6 数据面支持即可用 (static/direct 返回真实地址, 客户端原生连接)。
- 对 DNS 劫持路径同样生效 (共用 process_query)。

### feat(dns): 静态解析 (advanced_dns.static, 类 dnsmasq address=/domain/ip)

自定义域名 → IP 解析, 命中即直接回 A/AAAA, **绕过 fake-IP / 路由 / 上游** —— 该域名完全
由本地接管。本地测试环境把测试域名钉到本机/内网 IP 尤其有用。

```json
"advanced_dns": {
  "static": {
    "test.local": "192.168.1.100",
    "dual.local": ["10.0.0.5", "fd00::1"]
  }
}
```

- **匹配语义**: 精确 + 子域 (`test.local` 同时命中 `api.test.local`、`a.b.test.local`),
  **最长键优先** (dnsmasq 式)。
- 值可写单个 IP 字符串或数组 (混 v4/v6): A 查询回 v4、AAAA 查询回 v6。
- **接管即完全接管**: 命中域名但查询类型无对应家族 IP (如只配 v4 却查 AAAA), 或非 A/AAAA
  查询 → 回 NODATA 空答复, **不放行上游** (防拿到真实记录泄漏)。
- 非法 IP 字符串在配置加载时告警并跳过, 不影响其余条目。
- 优先级最高, 在 fake-IP/路由之前; 对 DNS 劫持路径同样生效 (共用 process_query)。

### feat(dns): 劫持流经 LAN 的 53/UDP+TCP 查询 (可选, 默认关闭)

透明网关新增可选 DNS 劫持: LAN 设备**无需把 DNS 指向网关**, 流经的 53 端口查询即被本机
DNS 服务接管、返回 fake-IP, 后续到 fake-IP 的流量照常走透明分流。开关在 install.sh
安装时询问 (默认否), 或配置 transparent 入站的 `"dns_hijack": true`。

- **只劫持转发流量, 不碰本机自身 DNS**; 不处理 DoT/DoH (加密无从识别)。
- **纯用户态、零新机制**: 复用 tc_divert 的 `sk_assign` (已抓 LAN 转发流量, 含 53 端口)
  + 透明回包 (源伪造回 orig_dst:53), 不改包、无 conntrack、不加 iptables/nftables。
- UDP: `setup_flow` 对 orig_dst 端口 53 直接本地应答, 不建 flow (一问一答)。
- TCP: accept 后按 `[2B 长度][报文]` 逐条读→本地解析→回写 (RFC 7766, 单连接多查询)。
- 关闭时 (默认) 53 端口流量照常按路由走, 行为不变。
- **路由维度**: 劫持的 DNS 解析走合成入站 tag `dns-hijack` (不继承 `dns` 入站规则)。
  开启后校验器登记该 tag, 用户可写 `"inbound":["dns-hijack"]` 规则专门路由; 未开启时
  该 tag 仍按"未知入站"报错 (防拼写误配)。

复用的内核机制均已由既有 netns verifier 覆盖 (verify_tc_divert 的 53/UDP sk_assign、
verify_tc_divert_tcp 的透明 local_addr、verify_udp_transparent 的回包源伪造); 新增的
TCP 长度分帧有单元测试 (`proxy::transparent::tests`)。

## [v0.6.0-alpha.8] - 外部审计修复 + 部署反馈 (2026-07-24)

本版全部是**修复**, 无新功能。外部内核专家模型审计四条 + 真机部署反馈四条。

⚠️ **含一个真 P1 (建议升级)**: DNS 域名哈希碰撞 —— `foo.bar.com` 与 `foobar.com` 哈希相同,
DNS 缓存串扰会把流量劫持到错 IP 且极难排查。

外部审计四条核实结论: 1 真 P1 (DNS 碰撞, 已修) + 2 竞态真但 severity 夸大 (cgroup 自连 /
LPM 非原子, 均已修) + 1 已知取舍 (IPv6 硬编码, 归 roadmap)。规律一贯: 分析方向准, 严重性
系统性夸高, 建议不能照搬 (LPM 的双缓冲方案在 aya 上不划算, 改用先加后删)。
### LPM 同步先加后删 (外部审计 #3)

### fix(tc_divert): direct_cidr 差量同步改"先加后删", 消除半更新漏判窗口

热重载 GeoIP 直连表时逐条增删 LPM map, 非事务原子。旧顺序是**先删后加**: 一个既有段被
remove 后、尚未 re-insert 前, 若 TCP SYN 首包撞上, 会把本该直连的流量误判成代理。

审计建议 ARRAY_OF_MAPS 双缓冲原子切换 —— 核实 aya 0.13: 只把 ARRAY_OF_MAPS 当只读 info
枚举, **无高层 API 操作 inner map**, 要做得换 map 类型 + 裸 syscall + 处理 inner 生命周期,
对一个 P3 竞态性价比太低, 且引入新的加载/verifier 风险。

改用**先加后删**, 几行改动、零新依赖:
1. 先 insert 全部新增段 → 此刻 map = 旧 ∪ 新 (超集), **绝不漏判** (本该直连的段一定在)。
2. 再 remove 过时段。

唯一残留: 刚"不再直连"的段在 remove 前几微秒仍被当直连 —— 但它上一秒本就是直连, 方向
无害 (顶多晚一个包切走)。审计真正担心的"直连被误代理"(漏判) 方向被彻底消除。

容量: geoip cn 段实测约 1 万, 先加后删最坏"旧∪新"≈2 万, 距 max_entries 65536 有 3x 余量。

tc_divert netns 验证器实测 LPM 分流仍正常。

### 修透明代理自连竞态 (外部审计 #2)

### fix(transparent): cgroup origdst 查询落空时丢弃, 不再 fallback 到监听端口 (防自连)

cgroup/connect4 把本机 fake-IP 出向连接改写进透明 listener 后, 用户态按 peer 源端口从
`cc_port` map 查回真实目标。但 `TCP_CONNECT_CB` 写 map 与用户态 `accept` 是**异步竞态** ——
accept 抢在 map 写入前时 `lookup_origdst` 落空。旧逻辑此时 `dst` 保持 `127.0.0.1:lport`
(监听端口), 若拿它当目标, 代理就**连回自己**。

> 审计原文称"无限死循环 FD 耗尽"。核实: 实际是**一次注定失败的自连** (fallback 目标经
> `proxy_tcp_target` 发起普通 connect, 不再触发 cgroup 重定向, 不递归)。表现是偶发卡顿/
> 连不上, 非 FD 爆炸。且**仅影响 `proxy_local` 模式** (本机流量也走代理)。severity 被夸大,
> 但"落空不该 fallback 到监听端口"这条健壮性改进确实该做。

修复两道防线:
1. `lookup_origdst` 落空 → **直接丢弃**该连接 (return)。客户端 TCP 会重传, 届时 map 多半
   已同步 —— 比自旋等待简单且无副作用。
2. 双保险: 无论走哪条路径, 目标若恰为本 listener 端口 (`127.0.0.1:lport`) 一律丢弃。

cgroup netns 验证器实测: map 命中路径 (origdst 正常查回改写) 不受影响。

### 修 DNS 哈希碰撞 (外部审计 #1, 真 P1)

### fix(dns): DJB2 忽略点分隔符导致域名哈希碰撞 → 缓存串扰

XDP DNS 缓存的 key 是域名 DJB2 哈希。旧实现**只对字符字节哈希, 点分隔符/长度字节不进哈希**
(C 侧读长度字节但只用作状态、不入哈希; 用户态 `split('.')` 把点吃掉)。后果:
`foo.bar.com` 与 `foobar.com`、`ex.ample.com` 与 `example.com` 哈希**完全相同** —— 访问其一
写入缓存, 再访问另一个直接命中前者, **流量被劫持到错 IP**, 且极难排查。二者都是合法可注册
域名, 碰撞真实可触发。

修复: 把长度字节 (DNS wire format 里"点"的等价物) 也算进哈希。`foo.bar.com` = `3,f,o,o,3,...`
vs `foobar.com` = `6,f,o,o,...`, 首字节即不同。

双端协议改动 (C + Rust 哈希必须逐字节一致, 否则缓存全 miss):
- 用户态哈希抽成 `ebpf::hash_domain` 单一函数 (原内联在 update_dns_cache)。
- `dns_xdp.c::hash_domain` 长度字节入哈希。
- **消灭第三份拷贝**: `verify_dns_xdp.rs` 原本自带一份哈希"为了独立" —— 正是这份没跟上修复,
  导致端到端验证器 timeout 才暴露。改为直接调 `hash_domain`, 单一真相源。

测试: ①点位置不同必须哈希不同 (碰撞回归); ②Rust 字符串哈希 == C wire-format 哈希 (跨端
护栏, 防两端跑偏); ③大小写不敏感。变异验证 (去掉长度字节) 令碰撞 + 一致性测试双双变红。
端到端 XDP netns 验证器实测哈希一致、收发改包整条通。

## [分支 feat/tls-resumption] - 抓包量化真实基线 (开发中)

### tools(dump_tls): 加 `--session-ids` 模式量化 legacy_session_id 复用

TLS resumption 仿真是破坏性协议变更, 动手前先量化**真实基线** —— 真 Chrome 到同一服务器
反复连时, `legacy_session_id` 到底多常复用? 这决定后续方向:
- 若真 Chrome 也几乎不复用 → 我们"每次全随机"其实不算统计异常, 该功能价值存疑
- 若真 Chrome 高度复用 → "从不复用"确是可观测指纹, 值得补

`dump_tls --session-ids <hexfile>` 读抓包 ClientHello (同 `--ja4` 格式), 抽每个的
session_id、跨行标注复用、给出复用率汇总。抓法: 同一客户端反复连同一服务器, 每次抓
ClientHello 存一行。

自测: 对已知输入 (dump_tls 自身生成、固定 session_id) 正确报出 89% 复用 —— 证明解析
能区分"全新"与"复用"。**下一步需真机抓包数据。**

### 部署反馈修复 (真机反馈 4 条)

### fix(geo): 入站设了认证时, geo 经代理下载因**丢失凭据**而永远失败

真机日志: geo 走 `socks5://127.0.0.1:1080` 自连下载, 但该 mixed 入站设了认证, 握手回
`client does not support username/password auth`。根因: 构造 proxy URL 时用 `..` 丢掉了
入站的 `auth` 字段, reqwest 用无认证方式连自己的代理, 被拒。

修复: 入站有认证时把凭据编进 URL (`socks5://user:pass@host`)。密码里的 `@ : / + =` 等字符
会破坏 URL 结构, 故新增 `urlencoding_encode` 对 userinfo 段做百分号编码 (只保留 RFC 3986
unreserved)。

> 澄清: geo 走 `via: proxy` **本来就是"经隧道下载"的正确方式** —— socks 入站 → 路由 →
> mirage 出站 → 隧道 → 服务端。它不是绕过隧道, 只是自连时漏带了认证。

### feat(config): 日志滚动阈值与归档份数可配

新增 `log_rotate_mb` / `log_keep_archives` 两个可选字段 (不设 = 默认 10MB / 10 份, 与原
行为一致)。此前这两个值是硬编码常量, 无法调整。install.sh 客户端安装时可选引导。

### feat(install): mixed 非回环监听的"知情不设认证"逃生阀

此前非回环监听**强制**设认证。有些纯可信 LAN 场景确实不需要。改为: 仍默认引导设认证,
但允许在**二次确认知悉风险后**不设 —— 警告写明"同一网络任何设备(含被入侵的 IoT/访客)
都能白嫖隧道, 出口 IP 被滥用会连累整条链路"。安全的默认不变, 只多一个明确的出口。

### feat(install): 客户端部署完成后打印汇总

此前只有服务端有安装汇总, 客户端装完只提示两行。现补齐: 代理入站地址、Web 看板 URL
(含 token)、配置文件路径、日志目录、日志/启动命令一屏列清。

### ⚠️ 过程事故
本次编辑中一个 heredoc 误把 lib.rs 的模块声明写进了 `monitor.rs`, 导致后者被整体覆盖。
`cargo build` 立刻报 `file not found for module crypto` 暴露 —— `git checkout src/monitor.rs`
恢复后重做。教训: 多文件连续脚本编辑时, 每步写完立刻验目标文件头部, 别攒着一起验。

## [v0.6.0-alpha.7] - WireGuard 支持 + 路由三项改进 (2026-07-23)

自 alpha.6 以来最大的一版。三条主线: WireGuard 全套支持、路由三项改进、geo 更新器大修。

⚠️ **本版修复了两类"静默走错出口"的问题, 建议升级**:
- **SOCKS5 UDP 完全绕过路由规则** —— 默认直连时, 本该走隧道的 UDP 从本机 IP 裸奔出去;
  写了 `block` 的目标照发不误
- **`inbound` 规则对 transparent 的 UDP 不生效** —— 同一站点 TCP/UDP 两个出口 IP

WireGuard 已对**真实 WG 服务端五层验证互通**(握手 / 裸 IP 包 / TCP / UDP / 隧道内 DNS)。

### SOCKS5 UDP 逐数据报路由 (修复完全绕过路由规则)

### fix(udp): SOCKS5 UDP ASSOCIATE 此前**完全绕过路由规则**

出站在 **ASSOCIATE 那一刻**就用 `default_outbound` 定死 —— 而那时**还没有任何数据报**,
目标是未知的。目标其实逐数据报写在各自的 SOCKS5 头里 (`[RSV][FRAG][ATYP][ADDR][PORT]`),
`parse_socks_udp_addr` 早就在解析它, 只是解析结果**从来没送进路由器**。

后果有方向性:
- 默认 `direct` + 规则说某域名走代理 → **UDP 从本机 IP 裸奔出去**(泄漏)
- 规则说某目标 `block` → **照发不误**(拦截失效, 用户以为拦住了)

改为**逐数据报路由**。关键简化: 会话按**出站 tag** 建而非按目标建 ——
- Mirage 隧道本身多路复用目标 (每帧自带地址, 服务端逐帧解析), 一条隧道服务所有目标;
- 直连 socket 可 `send_to` 任意目标, 一个 socket 够用。

因此不需要 `transparent_udp` 那套按目标的会话表与引用计数配平。同一个关联里不同数据报
**可以走不同出站**, 这正是修复的意义。`block` 改为**逐包丢弃**而非拒绝整个关联。

原来的两个实现 (`handle_udp_associate` 走隧道 / `handle_udp_associate_direct` 直连) 被本次
改动孤立, 已删除, 合并为一个 `handle_udp_associate_routed`。

> ⚠️ **第三次踩同一个假测试坑**: 回归测试初版把被 block 的目标设成
> `127.0.0.2:9` —— 那里**根本没人监听**, 所以"收不到回程"在完全没有路由的情况下也成立,
> 判据恒真。变异测试 (把出站改回 ASSOCIATE 时定死) 当场拆穿: 变异下测试照样通过。
> 已改成**两个都真在监听**的 echo, 按目标端口 block 其中一个 —— 这样"收不到回程"的
> 唯一解释就是路由拦了它。重新变异验证: 变异下必红。

### 自我审查修复 (含 Sonnet 独立复核)

自审 + 换模型独立复核。两边**独立查出同样两条**(下面 1、2), 复核另外查出两条我漏掉的
(3、4)。

1. **`inbound` 规则对 UDP 不生效** (`transparent_udp.rs`): 路由请求里 `inbound` 写死 `None`。
   同一个 transparent 入站, **TCP 认 `inbound` 规则、UDP 不认** —— 写
   `{"inbound":"tproxy","domain_suffix":"netflix.com","outbound":"landing-jp"}` 后
   TCP 走 landing-jp 而 QUIC/UDP 静默走默认出口, 同一站点两个出口 IP。已把 tag 穿透进
   UDP 流。
2. **换 geo 源 URL 不生效** (`geo_updater.rs`) —— **本次新鲜度优化引入的回归**。
   优化前每次启动都重下, 改 URL 立刻生效; 加了新鲜度跳过后, 若不比对 URL, 换源会
   **继续用旧源数据**最长 `update_days` 天, 日志还说"已是最新"。meta 现在记 URL 列表,
   变了就无视新鲜度重下; 且**不带旧源的 ETag**(ETag 是源特定的, 拿去问新源没意义,
   撞上还会误判 304 继续用旧内容)。含老 meta 兼容测试 (无 `urls` 字段不该被判成"变了")。
3. **双重嗅探, 最坏叠加 ~2.3s** (复核发现): transparent 入站自己会先嗅一轮 (2s), 嗅不到
   退回裸 IP; 而新加的集中式嗅探看到裸 IP 又嗅一次 (300ms)。同一条流、仍然没数据, 第二次
   必然也嗅不到, 纯属白等。**没有直接删掉 transparent 那轮** —— 它替换 target 是刻意的
   (把域名交服务端在干净网络解析, 抗 DNS 污染)。改为由调用方传 `already_sniffed` 跳过。
4. **DNS 入站的 tag 被 `..` 丢弃** (复核发现): `InboundConfig::Dns` 解构时直接丢掉 `tag`,
   DNS 路由固定传 `inbound: None` —— 连修的路径都没有。已补齐。
   > 同时写清一条**固有语义**(不是 bug): DNS 查询来自 **dns 入站**, 所以
   > `{"inbound":"tproxy"}` 的规则不会影响 fake-IP 决策。后果是该域名不分配 fake-IP,
   > 透明模式下靠 SNI 嗅探仍能正确分流, 只是少了 fake-IP 这层。README 已注明。

### 路由新增 `inbound` 维度

### feat(route): 规则可按**入站 tag** 限定

多入站部署下"同一个域名, 从不同入站进来走不同出口"此前做不到。新增 `routing.rules[].inbound`
(单值或数组), 只对来自这些入站的连接生效; 不写 = 不限入站, 老配置行为不变。

入站 tag 从 socks / mixed / transparent 三处入站定义穿透到路由判定 (每连接一次 `Arc<str>`
克隆)。lite 模式无多入站概念, 显式传 None。

**信息缺失时不猜**: 调用方没提供入站 tag 时, 带 `inbound` 条件的规则**一律不命中**。
反过来 (缺失就放宽成"任意入站都算") 会让本该只对某入站生效的规则**外溢**到所有连接 ——
例如"家人那条入站走固定落地"的规则会把自己的流量也带过去, 而且完全无声。宁可不命中。
已变异验证。

`check` 校验覆盖: 引用不存在的入站 tag 会被拦下 —— 拼错入站名很常见, 而症状是
"规则写了不生效", 没有这条提示极难自查。

### geo 更新器: 借鉴 Python 版的两条血泪教训

对照 Python 前身 `core/geosite_cache.py` 逐条核对 Rust 版 `geo_updater.rs`。Rust 侧原本
已有的(原子写 tmp+rename、大小阈值、via=proxy 失败回落直连、30s 超时、热重载感知)保持不动;
补上它缺的两条:

### fix(geo): 重启不再无条件重下全部源

原实现**没有任何"上次何时下载"的持久化** —— 每次进程启动 30s 后一律重下所有源, 哪怕
5 分钟前刚下过。调配置反复重启、崩溃重启循环, 就是一次次几 MB 的重复下载; 弱网或走隧道时
更慢, 还可能被上游 (GitHub) 限流。

改用**文件 mtime 当"上次下载时间"**: age < `update_days` 就跳过并打 INFO 说明还差多久。
Python 版是用 `meta.json` 存 `downloaded_at` 解决同一问题; 这里用 mtime 省掉一个额外元数据
文件 —— rename 落地时间与之语义等价。

### fix(geo): 落地前的校验从"能否解析"改为"里面有几个分类"

原来的大小阈值 (`MIN_VALID_BYTES = 1024`) 挡不住"HTTP 200 但返回 HTML 错误页/限流页" ——
那种页面几 KB, 轻松过阈值, 然后**覆盖掉本来好用的 `.dat`**, 导致规则集体失效, 且要到下次
加载才暴露。

第一版改成"用 loader 解析一遍", **测试当场证明这个判据同样无效**: `load_geosite_dat` /
`load_geoip_dat` 是**宽容**的 —— 遇到不认识的 wire type 直接跳过, 什么都没匹配上时返回
`Ok(空表)`。HTML 页面因此照样"解析成功"。

最终判据: 新增 `geo::count_categories()`, 数顶层有多少个带 code 的分类 —— 真实
geosite/geoip 是几百个, 垃圾数据是 0 个。为 0 则保留原文件不覆盖。

测试含**正向用例**(合法结构必须通过): 只测"拒绝垃圾"会让校验写太严也发现不了, 那种
情况表现为 geo 永远更新不了, 而日志只说"下载内容无效", 根因指不到校验本身。
两条契约均已变异验证。

### fix(geo): 超时拆成三段 —— 原来的单一 30s 总超时让大文件**永远下不完**

真机下载验证当场抓到的生产问题: 原实现只设 `.timeout(30s)`, 而 reqwest 的 `timeout` 是
**含 body 的整请求时长**。geo 文件十几 MB, 慢链路上 30 秒根本下不完, 于是每次都是
`read body: error decoding response body`, 更新**永远失败**, 而错误信息完全指不到
"其实是超时太短"。

改成三段, 各司其职:
- `connect_timeout` 15s —— 对端不可达时快速失败, 别耗掉整个预算
- `read_timeout` 60s —— **两次读之间**的最大静默。只要还在收数据就不打断, 对慢速大文件
  友好, 又能识别"连上了但卡死不发"
- `timeout` 600s —— 总预算兜底, 只防"一直慢慢挤字节"的 slowloris 式极端情况

600s 给得宽是**有实测依据的**: 同一个 geoip.dat (17.7 MB), 一次 559 KB/s 用 31s,
紧接着一次只有 48 KB/s 用了 360s —— 同机同链路差一个数量级。总预算给 300s 时后者直接失败。
代价可控: updater 在后台任务里, 单源拖久了不阻塞其他流程。

### 真机下载验证 (`geo_real_download_and_304`, `#[ignore]` 默认不跑)

单测只能证明"元数据能往返、校验判据对", **证明不了上游到底认不认条件请求**。这条真跑三段:

| 阶段 | 实测结果 |
|---|---|
| ① 冷下载 | 17,784,192 字节, 解析出 **260 个分类**, 拿到 `ETag` 与 `Last-Modified` |
| ② 立刻再跑 | 新鲜度命中, 文件未被重写, 未发请求 |
| ③ 拨老 downloaded_at | **上游回 304**, 本地文件未被重写 —— 省掉一次 17MB 全量下载 |

**GitHub release assets 确实支持条件请求** —— 这点此前只能推测, 现在证实。
跑法: `cargo test --lib geo_real_download -- --ignored --nocapture`

### feat(geo): 条件请求 (ETag / Last-Modified) + 多镜像 fallback

把 Python 版剩下的两条也补齐:

- **条件请求**: 新增 `meta.json` (原子写) 持久化每个源的 ETag / Last-Modified /
  `downloaded_at`。到期后先带 `If-None-Match` / `If-Modified-Since` 问一次, 上游回 304
  就复用本地文件, 省掉几 MB 传输。
  - 验证器**仅当本地 .dat 还在时**才带 —— 否则会出现"上游说你已是最新, 而本地文件早被
    删了"的尴尬, 结果是永远拿不到文件 (Python 版踩过同款并明确注释)。
  - 304 时虽然没重写文件, 也要把 `downloaded_at` 记一笔, 否则每个周期都会重新问一次。
    这也是新鲜度判据优先取 meta 而非文件 mtime 的原因 —— 304 不动 mtime。
  - meta 损坏/丢失一律退回空表: 它只是优化, 丢了最多多下一次, 不该让 updater 崩掉。
- **多镜像**: `geo_sources[].url` 现在既接受单个字符串, 也接受数组 (复用配置里已有的
  `one_or_many`)。逐个镜像试, 每个镜像内仍保留原有的 proxy→direct 通道回落。
  全部失败才算失败, 调用方据此保留旧文件。

### 裸 IP 目标也按域名分流 (SNI/Host 嗅探扩到全部入站)

### feat(route): SOCKS5 等入站送裸 IP 时, 嗅 SNI/Host 参与路由判定

此前嗅探**只在 transparent 入站**做。SOCKS5 客户端可以送域名也可以送 IP —— 不少 app 自己
做完 DNS 再送 IP, 那种情况下 `domain_suffix` / `geosite` 这类规则**全部失效**, 用户看到的
是"规则写了不生效"却查不出原因。

实现放在 `proxy_tcp_target` 一处, socks / mixed / lite 全部入站受益, 不必每个入站各写一遍。

三个刻意的设计取舍:

1. **只对裸 IP 嗅**。fake-IP 已还原出域名、或客户端本来就送域名的, 完全不经过这条路径 ——
   浏览器流量零成本。
2. **超时 300ms**(transparent 那边是 2s)。客户端不先说话的协议 (SSH / SMTP / MySQL 等
   server-first) 会一直等到超时才继续, 这段是**白加的延迟**。泛用入站要给得紧。
3. **嗅到的域名只用于路由判定, 不改连接目的地** —— 这条是开发中被自己的测试抓出来的真
   缺陷: 初版把 target 换成了域名, 于是 direct 出站去重新解析它。客户端明确要连
   `1.2.3.4:443`, 重新解析可能落到**另一个 IP** (CDN / 多 A 记录), 等于擅自改了客户端指定
   的目的地; 域名解析不出来时更是直接连不上。sing-box 同样把两者分开
   (`override_destination` 默认关)。现在域名与原始 IP **同时**送进路由器, `domain_suffix`
   与 `ip_cidr` 两类规则都不失效。

测试: 端到端起真实进程, SOCKS5 用 ATYP=1 送裸 IP 再发带 SNI 的 ClientHello, 用
"命中 block 规则 → 连接被丢弃 / 未命中 → echo 正常回显"这组**二选一的可观测差异**做判据
(不靠日志), 并带对照组防恒真。另加一条超时边界测试, 防止有人把 300ms 调回 2s。
均已变异验证。

### WireGuard 支持 (开发中, 未合并 main)

WireGuard 与 Shadowsocks 不是一个层级: SS 是 L4 TCP 流可直接套字节流; WG 是 **L3 IP 包**协议
(Noise IK 握手 + 密钥轮换), 隧道里跑 IP 包。把被代理的 TCP/UDP 送进 WG 绕不开**用户态 TCP/IP 栈**。
选型: boringtun 0.7 (Cloudflare 用户态 WG) + smoltcp 0.13 (用户态 IP 栈), 不手搓 Noise。

### 阶段1: 配置 + 密钥 + Tunn 地基
- `WgConfig` 字段对齐 wg-quick / sing-box, 便于搬配置。
- `decode_wg_key`: 强制 base64 32 字节, 长度不符直接报错 (同 SIP022 PSK 考量, 防"连上但握手永远失败")。
- 验证: Tunn 能产出合法 WG 握手包 (type=1, 148 字节)。

### 阶段2a: `WgDevice` (smoltcp phy::Device 桥接)
- smoltcp 的 Device 是同步接口, UDP 收发与 Tunn 定时器是异步的 —— 用两个 IP 包队列解耦。
- `Medium::Ip` (裸 IP 包, 无以太网头/ARP)。
- 队列封顶 256 包、满则丢最老: 隧道拥塞时无限堆积会 OOM; IP 层本就尽力而为, TCP 重传兜底。

### 阶段2b: 异步 pump (UDP ↔ Tunn ↔ smoltcp + 定时器)
- `connect` 不等握手 —— 握手由首个数据或定时器触发。
- 三个"做错就静默不通"的点已处理: `decapsulate` 返 `WriteToNetwork` 必须发回网络**且用空
  datagram 反复调直到 Done** (一次报文可能解出多个待发包); `update_timers` 必须周期驱动
  (否则握手不重试、密钥不轮换); `poll` 要在 rx 入队后、tx 出队前调。

### 自审计修复 (4 个真问题)
- **pump 任务泄漏**: pump 持 `inner` 的 Arc 克隆, 引用计数永远归不了零。`WgTunnel` 加 `Drop`
  显式 `abort()` —— 否则每条废弃隧道留一个每 250ms 空转的任务。
- **无唤醒机制致 +250ms 延迟**: 应用写数据后 pump 要干等下个 tick 才发包。加 `Notify`,
  `poll_now()` 写完即叫醒 pump。
- **MTU 超限 panic**: boringtun `format_packet_data` 是 `panic!("The destination buffer is
  too small")` 而非返回错误, 且 pump 在 spawn 任务里 —— panic 只让隧道静默死掉。改为建隧道时
  就校验 MTU 并给出可指向根因的错误。
- **UDP recv 截断**: 收包缓冲 2048 改 65535。对端用大 MTU 时截断包认证必失败, 表现为
  "隧道通但偶发丢包", 极难查。

> 测试纪律: `dropping_tunnel_stops_pump` 初版是**假测试** —— 判据用"drop 后收不收得到包",
> 但 boringtun 发完首个 init 后 REKEY_TIMEOUT(5s) 内一律返回 Done, 短窗口里死活都收不到包,
> 测试恒过。已改为断言 `Arc::strong_count`, 并经变异验证 (去掉 `abort()` 后必 FAILED)。

### 阶段3a: pump 重构 (同步锁 + 绝不持锁 await)
`poll_read`/`poll_write` 是同步的, 锁不了 async mutex —— `TunnelInner` 改用 `std::sync::Mutex`。
随之而来的硬约束: 持锁期间**只做纯计算**, 把待发数据报收集起来在锁外发送。原先 `drain_tx`
在持锁时 `await udp.send`, 那样会把 runtime worker 连同锁一起卡住。顺带修掉审计里"持锁做
网络 IO"那条。

### 阶段3b: `WgTcpStream` (smoltcp 轮询 socket → tokio AsyncRead/AsyncWrite)
- 靠 smoltcp 的 `register_recv_waker`/`register_send_waker` (需开 `async` feature) 桥接,
  **不轮询不 sleep** —— 否则要么烧 CPU 要么加延迟。
- `poll_read` 严格区分"暂时没数据"(Pending) 与"对端已关闭"(EOF): 搞混要么永远挂着,
  要么把正常连接误判成断开。
- `send_slice` 后必须 `poll_now()`: 数据进发送缓冲 ≠ 发出去了, 要驱动 smoltcp 生成 IP 包
  并叫醒 pump 加密发送。漏了表现为"写成功但对端半天收不到"。
- `Drop` 里 `close()` + `sockets.remove()`: 不摘除则每条连接泄漏 128KB 缓冲。

> 测试纪律 (第二次踩同一个坑): `connect_drives_traffic_immediately` 又是**假测试** ——
> 握手进行中 boringtun 对后续 `encapsulate` 一律返回 Done, 5s 内不会有任何包出去, 用"对端
> 收没收到包"做判据恒真。已删除, 换成 `wake_drains_tx_promptly`: 直接观察 tx 队列是否被
> 及时排空, 10 次重复试验压掉 tick 干扰。变异验证 (去掉 `notify_one`) 由 10/10 掉到 **0/10**。

### 阶段3c-1: 客户端出站 `OutboundConfig::Wireguard` 接线
配置字段对齐 wg-quick (private_key / peer_public_key / preshared_key / endpoint / address /
mtu / persistent_keepalive), 可在 routing 里按规则选中。

- **隧道懒初始化**: 第一条路由到该出站的连接才真正建隧道 —— 否则没流量也白起一个 pump
  任务反复发握手。失败不缓存, 下一条连接可重试。
- **配错降级为 `block` 而非 `direct`**(安全契约): 用户配 WG 的意图就是流量从 WG 出去,
  悄悄改走直连 = 本该走隧道的流量从本机 IP 裸奔出去且毫无察觉。与 SS 上游的 UDP block
  同一条理由 —— 安全的失败方式是"不发"而不是"发到别处去"。已变异验证。
- **配置校验**(`check` 与启动共用): 密钥 base64 长度、address 是否合法 IP(不带掩码)、
  endpoint 是否带端口、mtu 范围。这些错配的共同特征是不会让进程起不来, 而是让**每条连接
  静默失败** —— 服务看着健康却什么都代理不了。
- 数据面用 `copy_bidirectional` 而非 Direct 的 splice(2): `WgTcpStream` 不是真 fd,
  数据在用户态 smoltcp 里, 无法零拷贝。

> ⚠️ 已知限制: **隧道内没有 DNS**。域名在本机解析后才把 IP 送进隧道, 即 DNS 查询不经 WG。
> 「只想换出口」够用; 若指望 WG 出站同时隐藏 DNS 或拿对端地区的 CDN 解析, 当前做不到。

### 本地 CI (`scripts/ci-local.sh`)
镜像 `build.yml`。动因: feature 分支**不触发任何 workflow**(只认 main 的 push 和指向 main
的 PR), 分支开发期本地跑是从 0 到 1。

⚠️ 本地绿 ≠ CI 绿, 两件事本地测不到: ①**内核版本** —— CI 故意跑 ubuntu-22.04(5.15)来检验
README 的 "≥5.10" 声明, 本地是 6.1; build.yml 里就记着实例(orphan 验证器本地绿、CI 红)。
②**干净环境** —— 本地有热 target/ 和装好的系统库, catch 不到漏声明的依赖。
定位: 本地当快速反馈环, CI 当合并闸门。

### 阶段3c-2: UDP 经隧道
- `WgUdpSocket`: 隧道内绑端口, `send_to` 同步入队(不阻塞收包循环)、`recv_from` 走 waker。
  drop 时摘除 socket, 否则每个 socket 泄漏 128KB 缓冲。
- 接进透明代理 UDP 路由: 新增 `Route::Wireguard` 与 `FlowSink::Wireguard`,
  建流/回包严格照 Direct 腿的 refs 与 guard 配平顺序写, 未自创流程。
- 目标地址在**建流时**解析好 —— 隧道内没有 DNS(同 TCP 侧的已知限制)。

### 阶段3c-3: 服务端 `upstream` 支持 WireGuard (Mirage 作中转站)
新增 `UpstreamConfig::Wireguard`, 并把上游从"只能是 SS"泛化为 `UpstreamOutlet` 枚举。

> **为什么必须做成枚举而不是加个可选字段**: 原 `build_ss_upstream` 写的是
> `let Some(Shadowsocks{..}) = cfg else { return Ok(None) }` —— 加了 WG 变体后, 配了 WG
> 上游会**静默变成"没配上游"= 直连**: 用户以为流量从落地机出去, 实际从本服务端 IP 裸奔
> 出去且毫无提示。这类"悄悄发到别处"的失败必须在类型层面消灭。已加回归测试 +
> 变异验证 (把 WG 分支改回 `Ok(None)` 后测试立刻红)。

- 隧道懒初始化: 服务端启动不建, 第一条要中转的连接才建。
- `relay_via_wireguard`: 与 SS 腿的结构差异在于 `WgTcpStream` **不是真 fd**, 没有 fd 可
  `libc::shutdown`; 改用 `tokio::io::split` + drop 触发 `close()`, 效果等价。
- UDP 同样默认 `block`: 服务端 UDP 中继尚未接到 WG 隧道, 放行会让 UDP 从本机 IP 出去而
  TCP 从上游出去 —— 出口 IP 不一致, 对落地解锁是功能性错误。
- `check` 校验覆盖上游 WG 的密钥/address/endpoint/mtu。

### 阶段4: 对着真实 WireGuard 服务端的互通验证 ✅ 全部通过
`examples/verify_wg_real_peer.rs` —— 分层诊断验证器, 失败时一眼看出断在哪一层。
私钥从文件读 (不进源码、不进命令行历史), 其余参数走环境变量。

对一台真实 WG 服务端实测 (靶子 = 隧道内的 DNS 服务, TCP/UDP 同址):

| 层 | 内容 | 结果 |
|---|---|---|
| L1 | Noise IK 握手 (裸 boringtun) | ✅ 服务端回 type=2, 会话建立 |
| L1.5 | 裸 IP 包经隧道 (绕开 smoltcp) | ✅ 收到隧道内 DNS 响应 |
| L1.6 | ICMP echo → 服务端隧道地址 | ✅ 收到 echo reply |
| L2 | **TCP 经 smoltcp 栈** | ✅ DNS over TCP 往返 (105B, 含回答) |
| L3 | **UDP 经隧道** | ✅ DNS over UDP 往返 (105B, 含回答) |

**这消掉了此前"所有测试都是我方自洽、没证明能和真实 WireGuard 服务器互通"的边界。**
握手、密钥派生、报文格式、DATA 包双向加解密、smoltcp 产出的 TCP/UDP 包被真实服务端路由
并原路返回 —— 全链路已实测。另有一个强旁证: 开放端口连通、关闭端口 (53/443) 正确报 RST
拒绝, 说明 TCP 状态机的区分能力正常, 不是"瞎连都成功"。

> 分层的价值在过程中兑现了: 初测 L2/L3 失败, 但 L1.5 (绕开全部 smoltcp 代码的裸 IP 包)
> 同样不通、而 L1.6 打网关却有回应 —— 由此判定病灶在**服务端未开出网转发**而非本项目代码,
> 换隧道内可达靶子后全绿。没有这层分诊断, 很容易误判成自己的 bug 并瞎改。

### 转正式 PR 前的审查修复 (含 Sonnet 独立复核)
自审 + 换用另一个模型独立复核, 修掉 6 个真问题。**其中 4 个只在真实负载/异常路径下暴露,
现有测试与真机验证全绿也照样查不出来** —— 这正是换模型复核的价值。

1. **`Drop` 从来没真的发出过 FIN** (`wg/socket.rs`)。smoltcp 的 `close()` 只改状态**不发包**,
   FIN 是 `Interface::poll` 遍历**仍在 SocketSet 里**的 socket 时才生成的。旧实现在同一个
   临界区里 `close()` 后立刻 `remove()`, 等 `poll_now()` 跑到时 socket 早没了 —— 对端只能
   干等自己的超时。顺序改为 close → poll → remove。
2. **服务端 WG 中转的"半关闭"是假的** (`mirage_server/tcp_relay.rs`)。`tokio::io::split` 把
   stream 放进 `Arc<Mutex<_>>`, drop 掉一半只减引用计数, 底层 `Drop` 要**两半都 drop** 才跑。
   于是上行结束后下行仍阻塞在读上, 一直挂到 1800s 超时, 每条连接钉住一个 task + 128KB 缓冲
   —— 正是本文件头部注释里说的"僵尸泄漏"那一类, 而当初的提交信息还写着"效果等价"。
   改用新增的 `WgStreamCloser`: smoltcp 在 `async` feature 下 `set_state` 会 wake rx/tx waker,
   `abort()` 因此能叫醒另一个任务里阻塞的读 —— 这是 `libc::shutdown(SHUT_RDWR)` 的等价物。
3. **建连没有超时**。smoltcp 没调 `set_timeout`, SynSent 会以退避 RTO 无限重传、状态机自己
   永不退出; `wait_connected` 又只轮询状态。结果是连一个被丢包的目标就把调用任务和它那
   128KB 缓冲**永久**钉死。加 15s 建连超时 (只管建连, 不设空闲超时 —— 否则代理里合法的
   长空闲连接如 SSH 会被误杀)。
4. **本地端口随机分配的碰撞**。端口空间约 64K, 随机取在 500 条并发时碰撞概率已达 **86%**;
   smoltcp 按 (本地端口, 对端) 首个匹配派发, 同端口且同目标的两条连接会让数据串到另一条上,
   输的那条被静默饿死。代理大量连接打同一个热门目标, 这不是理论风险。改为顺序分配。
   (TCP/UDP 两处都有)
5. **`poll_read` 排空缓冲后没驱动 smoltcp**: 窗口更新/ACK 只在 poll 时产出, 漏了这步对端要等
   下一次 pump 事件 (收包或 250ms tick) 才知道窗口腾开, 持续下载时吞吐被钉在"每 tick 一个
   窗口"的量级。
6. README 补 WireGuard 章节 —— 此前 README/templates/install.sh **完全没提**这个功能, 用户
   根本发现不了。

复核未发现问题的方面 (已逐项确认): MTU/缓冲一致性、持锁跨 await、waker 注册完整性、
`Drop` 的 panic/死锁、队列封顶、`poll_read` 的 Pending-vs-EOF 判定。

修复后本地 CI 全绿, 且**对真实 WG 服务端的四层验证重跑仍全部通过**。

### 服务端 UDP 中继接入 WireGuard 上游
此前服务端的 UDP 中继**硬绑本机 `UdpSocket`** —— 配了上游也照样从本机 IP 出去, 正因如此它
一直被 `udp: block` 挡着。现在抽出 `UdpEgress` 出口层并接到 WG 隧道:

- 新增 `UdpPolicy::Tunnel`, **WG 上游的 `udp` 默认改为 `tunnel`**。默认变更是有依据的:
  block 的唯一理由是"UDP 从本机 IP 出去、与 TCP 出口不一致", 而 WG 隧道本就跑 IP 包、
  天然承载 UDP, 这个理由不成立。SS 上游默认仍是 `block`(其 UDP 确实未实现)。
- 给 SS 上游写 `"udp": "tunnel"` 会在 `check` 阶段报错, 不静默降级。
- 拒绝 UDP 时的日志按上游类型分别说明 —— 原文案写死"SS 的 UDP 尚未实现", 对 WG 已不准确。

真机验证 `examples/verify_wg_upstream_udp.rs`: 经真实 WG 上游发 DNS 查询并收到含回答记录的
响应。**这条链路任何一环接错都会退化成"从本机 IP 出去"而不报错**, 单测覆盖不到, 故单独验。

### 隧道内 DNS (`dns` 字段)
新增 `wg::dns` 模块 + `WgConfig.dns`(对齐 wg-quick 的 `DNS =`)。配了就让走该隧道的域名
**经隧道解析**; 不配保持本机解析, 不强加额外往返。

动机与"出口 IP 不一致"是同一类错误, 只是发生在更早一步: 本机解析拿到的是**本机所在地区**
的结果, 对 CDN/流媒体意味着流量虽从对端出去、目标 IP 却是按你本地位置挑的 —— WG 出口白配。

DNS 报文解析是漏洞温床, 明确防住的几点(都有测试):
- **压缩指针环** —— 指向自己的指针会让朴素实现无限循环 (经典 DoS)。限制跳转次数。
- **响应 ID 校验** —— 不校验的话一个串进来的响应就能把域名解析到攻击者指定的 IP。
- **截断报文**、NXDOMAIN/SERVFAIL、**TTL 钳制**(上限防一条超长 TTL 把错误答案钉死)。

缓存每隧道一份(不与本机解析缓存混用 —— 两者答案含义不同), 条目封顶防唯一域名洪泛。

真机验证: 验证器加 L4 层, `example.com` 经真实 WG 隧道解析成功。

### install.sh 支持 WireGuard 上游
`ask_ss_upstream` 改名 `ask_upstream` 并先问上游类型 (Shadowsocks / WireGuard), 再分流。
WG 分支引导私钥/公钥/endpoint/隧道内地址/PSK/MTU/隧道内 DNS, 并说明:
- 密钥是 `wg genkey`/`wg pubkey` 的 base64 输出, **不是任意密码**;
- `udp` 直接定为 `tunnel`(不问) —— WG 隧道能承载 UDP、出口与 TCP 一致, 没有 SS 那种
  需要 block 兜底的理由;
- 隧道内 DNS 留空的代价(拿到本机所在地区的解析结果, 对 CDN/流媒体等于白配出口)。

已实测: 用桩函数跑通引导流程, 生成的配置能通过 `mirage check`(退出码 0)——
免得装完才发现配置非法。

### 待完成
- 服务端 UDP 中继接到 WG 隧道 (届时可把上游 udp 默认改为放行)。
- 隧道内 DNS (当前域名在本机解析, DNS 不经 WG)。
- 阶段4: 对着真实 WG peer 的 e2e 验证 (当前测试只覆盖到"握手包格式正确", **未证明与真实
  WG 服务器互通**)。

### API 写配置改原子 (2026-07-21)

### fix(api): 路由规则 API 保存改为原子写 (tmp + rename), 防截断变砖

外部审计四条, 逐条核实 —— **仅这条是真核, 其余三条前提错或严重性夸大 (详见 known_issues 存档)**。

`api/handlers/rules.rs` 通过 UI 保存路由规则时用**裸 `tokio::fs::write` 原地覆写**。
中途崩溃 / OOM 杀进程 / 两个管理员同时保存, 都可能把 `config.json` 截成半截 JSON 或空文件
→ 下次重启核心引擎解析失败**直接变砖, 得人工 SSH 救**。讽刺的是 `fake_ip.rs` 落盘早已用
tmp + rename 原子范式, 唯独这个全局配置写漏了。改为先写 `.tmp` 再 `rename` 替换 (同目录同 FS,
rename 原子); 失败则清掉半截 tmp、原文件不动。

> 注: 原子写解决的是**损坏/变砖**(核心风险)。"两管理员并发保存丢更新"是另一回事
> (last-writer-wins, 非损坏), 需版本号/锁, 本次不做。

**另三条核实结论 (证伪, 归档不改)**:
- **IPv6 泄漏 (tc_divert.c:121)**: v4-only 属实但"致命 leak"夸大 —— DNS 层对被代理域名的
  AAAA/HTTPS(type65) 返空答复 (server.rs:495), 强制走 v4 fake-IP。真缺口仅"IPv6 字面量不经
  DNS 直连"(罕见)。见 roadmap「IPv6 全栈」。
- **close_notify 排空卡 500ms (handler.rs)**: 正常关闭 FIN 紧随 close_notify → 排空立即 EOF
  退出, 非每次 500ms; 且"卡满 Tokio 协程耗尽线程池"是把 async pending future 当 OS 线程的
  误解 —— await 中的 task 不占 worker, runtime 可挂百万 pending。排空是有意的优雅关闭 (发 FIN
  非 RST, 隐蔽特征), 500ms 仅对拖延 FIN 的对端的兜底。
- **TCP_INFO ABI 未定义行为 (brutal.rs:237)**: "栈上随机垃圾"错 —— `TcpInfoExt::default()`
  零初始化, 老内核短读后扩展字段是 0 非垃圾; 且 monitor 靠 MIN_SEGS≥500 门控 (老内核 segs_out=0
  跳过评估, 不除零), retrans 用的 total_retrans 是 2.6.27 老字段必填; pacing_rate/bytes_acked
  结构体外**零使用**。无 UB、无 panic。


## [v0.6.0-alpha.6] - 死代码清理 + guard 析构顺序 (2026-07-21)

### fix(handler): active_fd guard 在 cancel 路径也保证"先移出 set、再关 fd"

外部审计指出 `handler.rs` 里 `_guard` (active_fds 成员管理) 的析构顺序在 task 被 cancel
时不对。**核实: 观察属实, 注释本身写错了, 但严重性被大幅夸大。**

- **真核**: `tunnel_reader/writer` 被 **move 进** upload/download 两个 async 块, 而它们声明在
  `_guard` **之后**。原注释以为 fd 的关闭时机绑定在 `let tunnel_*` 那两行、故 guard 会先析构 ——
  实则绑定在 upload/download 上, cancel 时按声明逆序是 `download→upload`(关 fd)`→_guard`(移出 set),
  即先关 fd 后移出, 与注释承诺相反。**已把 `_guard` 声明挪到 upload/download 之后**, 逆序析构
  变为 guard 最先 → 移出 set 再关 fd, cancel 路径也正确。

- **严重性证伪**: 审计称"串位篡改 / 逻辑死锁"严重夸大。① relay 外**无 select!/timeout/abort**,
  cancel 只发生在**进程退出**, 此时 active_fds 与所有连接一并销毁, **不存在 fd 被复用给合法新连接**;
  ② active_fds 只驱动 Brutal CC 调速 + 指标汇总, 最坏后果是某连接 CC 速率误设/统计读到脏 socket
  一个周期 —— **不碰数据(无"串位")、setsockopt 坏 fd 返 EBADF 直接忽略(无死锁)**;
  ③ 消费侧竞态项目早已加固 (F2: update_brutal_rate 持 active_fds 锁期间 setsockopt, 阻塞 guard
  的 remove、fd 保活)。

故这是**防御性正确 + 修正误导性注释**, 而非现存 bug。之所以仍修: 注释承诺了一个 cancel 路径
不成立的保证, 且日后若给 relay 加超时/竞速, 这个窗口会变成真 (虽仍轻微) 的 bug。140 测试全过。


### chore(ebpf): 移除独立的 mss_clamp 死代码 (含其 CI 验证器)

MSS clamp 功能早已内联进 `tc_divert.c`(`clamp_tcp_mss`, 对转发 SYN 生效), 独立的
`ebpf-src/mss_clamp.c/.elf` 从未在生产被加载 —— 只有 `build.rs` 编译它。

**顺带发现一个"假信心"隐患**: CI 的 `verify_mss_clamp` 加载并验证的是那个**独立死 elf**,
而非生产实际运行的内联版。它证明的是一份**不会被使用**的副本能工作 —— 覆盖是虚的,
且两份实现已分叉。故成套删除:

- `ebpf-src/mss_clamp.c` / `mss_clamp.elf`
- `examples/verify_mss_clamp.rs` / `.sh` + Cargo.toml 的 example 声明 + CI 步骤
- `build.rs` 里编译它的两行

保留 `tc_divert.rs` 那句 `mss_clamp mtu={}` 日志 —— 它描述的是**内联版**的 mtu 配置, 是真的。

> 📌 代价: MSS clamp 从此**没有专门的 CI 验证器**。但被删的验证器本就在验非生产的副本,
> 删它不损失真实覆盖。若要给内联版补 CI 覆盖, 需让验证器改加载 `tc_divert.elf` 并配齐
> 其 config map —— 那是独立的一件事, 非本次清理范围。


## [v0.6.0-alpha.5] - 路由标量字段 + 伪装域名确认 + 易用性 (2026-07-21)

### fix(install): 伪装域名搜索的确认逻辑 —— 回车即采用推荐值

原先扫描完提示"留空 = 放弃, 回落手动输入", 默认值给的是空串 —— **回车是放弃**, 与直觉相反,
而且工具自己算出的推荐域名走 stderr, 脚本没捕获、用不上。

改为: 用 `tee` 把工具输出**既展示又捕获一份**, 提取末尾的 "✅ 推荐 camouflage_host: <域名>"
作为 `ask` 的默认值。于是 **回车直接采用推荐域名, 手动输入则用输入的**(靠 `ask` 的
`${val:-$default}` 语义)。提取用 "推荐 " 前缀精确匹配, 避开紧随的 `config 改法` 提示行。
无理想推荐时(工具打印 ⚠️ 而非推荐)保持旧行为: 手动填或留空放弃。

采用推荐前仍提示先人工过目表格(廉价机房同段邻居可能本身也是代理/空壳站)。


### feat(config): 路由规则的列表字段可写单值, 不再强制数组

用户反馈: `"port": 443` 会**解析失败**, 必须写 `"port": [443]` —— 而 sing-box/Clash 都允许
单值省略 `[]`。现全部 10 个列表字段 (`domain_suffix` / `domain_keyword` / `domain_regex` /
`geosite` / `ip_cidr` / `geoip` / `source_ip_cidr` / `source_mac` / `protocol` / `port`)
都接受标量或数组两种写法:

```jsonc
{ "outbound": "direct", "port": 443 }            // ← 现在可以
{ "outbound": "direct", "port": [80, 443] }      // ← 仍然可以
{ "outbound": "direct", "domain_suffix": "cn" }  // 所有列表字段同理
```

纯易用性, 不改变任何匹配语义。单值被解成单元素数组 (`443` → `[443]`), 缺省仍是空。
2 个单测锁定 (标量→单元素 / 数组原样 / 全 10 字段都支持)。


## [v0.6.0-alpha.4] - Shadowsocks 2022 + 服务名区分 + 搜索范围扩大 (2026-07-21)

### feat(install): 轻量版服务名与完整版区分 (`mirage-rs-lite-*`)

此前两种形态共用 `mirage-rs-{server,client}` —— 当初这么设计是为了避免两个 unit 抢同一
端口, 但代价是 `systemctl status` 看不出装的是哪个模式。现改为:

| 形态 | 服务名 | 子命令 | 配置 |
|---|---|---|---|
| 完整版 | `mirage-rs-{server,client}` | `server`/`client` | `config_*.json` |
| 轻量版 | `mirage-rs-lite-{server,client}` | `lite-server`/`lite-client` | `lite_*.json` |

**区分服务名带来一个新风险, 已一并处理**: 两个 unit 现在可以并存, 而它们**默认监听同一
端口** —— 旧模式的服务若还开机自启, 重启后两个抢一个端口, 后启动的 bind 失败, 表现为
"装完却时好时坏"且极难联想到原因。故安装时会主动**停止并 disable 另一形态的同角色服务**
(配置文件保留, 想切回去重跑安装选另一形态即可)。

配套修正:
- 服务名不再散落在各处硬编码, 统一走 `svc_name()`; systemd/OpenRC/SysV 三种 init 与
  start/restart/log 提示、`svc_ctl`、`service_active` 全部跟随。
- **卸载覆盖全部四个名字**(两形态 × 两角色)+ 两个历史旧名 —— 漏掉任何一个都会留下
  开机自启的残留服务。
- README 三处硬编码服务名同步。

### fix(shadowsocks): 握手合并为一次 write —— 消除可观察的握手指纹

上线前自审发现: 开着 `TCP_NODELAY` 却逐段 `write+flush`, 使握手拆成**三个 TCP 段**
(salt / 定长头 / 变长头), 而真实 SS 客户端是**一段**(总共才百来字节, 远小于 MSS)。
观察 Mirage→SS 这条链路的人能据此区分出这不是标准客户端 —— 对一个以"不可区分"为核心的
项目, 这是实打实的缺陷。SIP004 路径同样是两段。现拼成一整块一次送出。

> 📌 **一个失效测试的自我纠正**: 我最初在服务端侧"只做一次 read, 断言能拿全握手"来验证
> 这个性质。**变异后(改回分两次发、中间 sleep 50ms)该测试照样通过** —— 因为 TCP 接收侧
> 会把多段合并进缓冲, 一次 read 自然全拿到。这个性质**在网络层根本测不出来**。
> 已删掉该测试(假信心比没有更糟), 改为把握手拼装抽成独立函数、在**写入层**断言它一次性
> 产出完整字节; 新版做过变异验证(头部不拼进去 → 如实变红)。

### feat(tools): 伪装域名搜索支持按子网掩码扩大范围

`find_camouflage.py` 新增 `--prefix N`(扫包含本机 IP 的 /N), `install.sh` 里也可交互
选择搜索范围(通告前缀 / /22 / /20)。同机房常在相邻网段还有别的前缀, 它们仍属同一 ASN,
照样满足 SNI/IP 一致性。

**只扩范围是不够的 —— 判据也必须改**: 原先的一致性判据是"解析回的 IP 是否落在**通告前缀**内",
扩出去的候选会被**全部判为跨段而淘汰**, 等于白扩。现改为**按 ASN 归属**校验:

    精确IP > 同/24 > 同通告前缀 > 同ASN(不同前缀) > 跨ASN(淘汰)

真机实测(AS906, 通告前缀 `154.21.90.0/24`)对比:

| 范围 | 候选域名数 |
|---|---|
| 默认(通告前缀) | 25 |
| `--prefix 22` | **241** |

新增的候选落在 `154.21.88.x`/`154.21.89.x` —— 在通告前缀之外但仍属 AS906, 被正确标注为
`同ASN`。若沿用旧判据, 这 241 个会一个不剩地被淘汰。

ASN 查询按 /24 缓存(同段 IP 几乎必属同一 ASN), 把请求数从"每候选一次"降到"每 /24 一次",
避免被 RIPEstat 限流。扩大范围时 install.sh 的超时也从 300s 放宽到 1200s, 否则总在快出
结果时被砍掉。

### feat(shadowsocks): 上游出口支持 SIP022 三种加密方式

`2022-blake3-aes-128-gcm` / `2022-blake3-aes-256-gcm` / `2022-blake3-chacha20-poly1305`。
(chacha20 变体在无 AES 硬件加速的设备上更快 —— ARM 路由器/树莓派/低端 VPS 常见。)

SIP022 与 SIP004 **不是"换个哈希"那么简单**, 密钥来源与帧结构都是另一套:

| | SIP004 | SIP022 |
|---|---|---|
| 密钥来源 | 任意密码经 `EVP_BytesToKey`(MD5)拉伸 | **base64 编码的密钥本身**, 不做拉伸, 长度固定 |
| 会话子密钥 | `HKDF-SHA1(主密钥, salt, "ss-subkey")` | `BLAKE3::derive_key("shadowsocks 2022 session subkey", PSK‖salt)` |
| 请求头 | 首个 chunk 就是目标地址 | 定长头(类型/时间戳/长度)+ 变长头(地址/padding/首载荷) |
| 抗重放 | 无 | 时间戳 ±30s + 服务端响应**回显请求 salt** |

- 响应头的三项校验(类型 / 时间戳 / **salt 回显**)一项都不能少: 不校验 salt 回显,
  攻击者就能把另一会话的响应重放过来。
- **PSK 校验前移到建连之前**: 密钥格式/长度错是配置问题, 若先建连, 网络错误
  (Connection refused / 超时)会把真正的原因盖住, 用户对着"连接被拒"根本查不到是密钥写错。
- 无 padding 的请求会塞一段随机 padding(协议规定), 避免"只建连不发数据"呈现固定长度特征。

**上线前自审又发现一个同类闸门漏洞**(与 alpha.2 那次同一类): `check` 放行了长度不对的
SIP022 密钥。而这个错**不会**让服务端起不来 —— 它会正常启动, 然后**每条连接都静默失败**,
服务看着健康却什么都代理不了, 比起不来更难查。已在 `check` 与启动路径**两处**都加上校验
(启动侧直接拒绝启动而非带病运行), 并加回归测试。

**验证**:
- **加解密层对照验证**: 用 `shadowsocks-crypto`(成熟第三方实现, **dev-dependency, 不进
  发布二进制**)在测试里搭一个 SS2022 服务端, 它成功解开本实现的定长头与变长头, 本实现
  也正确解开它的响应。BLAKE3 context 字符串、`PSK‖salt` 拼接顺序、nonce 递进任何一处错
  都会让这条测试红。**AES 与 chacha20 两条路径各跑一遍完整互通** —— 光"编译过"说明不了
  新算法那条路对; chacha20 那条做过变异验证(把算法映射改错 → 参考实现解密失败, 测试如实变红)。
- 另有单测锁定: 会话子密钥与参考实现逐字节一致、分次 `update` 等价于拼接、PSK 长度强制、
  错误 PSK 必须解密失败。

> ⚠️ **诚实的边界**: 帧结构(定长/变长头布局)两侧都出自同一份规范解读, 因此上述验证
> **不能**证明与真实 SS2022 服务器互通, 只能证明"加解密层正确 + 收发自洽"。
> 真正的互通结论需要对着一台真实的 SS2022 服务器验证 —— 手上没有这样的环境。
>
> 📌 `2022-blake3-chacha8-poly1305` 未实现(非标准算法, 生态罕见), 会明确报错。
> SIP022 的 UDP 同样未实现(沿用 `upstream.udp` 默认 `block`)。

## [v0.6.0-alpha.3] - 安装向导与文档补齐 SS 中转 (2026-07-20)

### feat(install): 安装向导补上 Shadowsocks 上游出口配置

v0.6.0-alpha.2 加了 SS 中转能力, 但 `install.sh` **完全没有对应选项** —— 用户跑完向导后
想做中转只能手改配置文件, 等于功能通过安装路径**不可达**。

新增 `ask_ss_upstream()`, 服务端(完整版与轻量版共用)在问完 SNI 后询问是否配置上游:
交互填服务器/端口/密码, 加密方式用选单(只给 SIP004 AEAD 三种, **不提供 legacy 流式加密
选项** —— 无完整性校验、已废弃), UDP 策略默认 `block` 并解释代价。密码经 `json_escape`,
含引号也不会写坏配置。不配则输出空串, 生成的配置与之前完全一致。

### docs(readme): 同步 v0.6.0-alpha.2 的功能与安装引导

README 有多处停留在旧版本:
- **核心特性**完全没提本版新增(轻量模式 / 中转站 / `check`·`format`·`import` / 入站认证)。
- **一键安装描述**说菜单是"4=卸载", 实际已是 6 项, 且没提选完角色后还会问「部署形态」。
- **客户端配置示例**里 mixed 入站写的是 `"listen": "0.0.0.0"` 且无 `auth` ——
  **示例本身演示的就是我们刚修掉的开放代理**。已改为 `127.0.0.1`, 并在代码块**外**
  补 LAN 共享须加 `auth` 的说明(刻意不写进 JSON: 伪注释键会被 `check` 判为未知字段,
  那是在教用户踩自己刚建的校验)。

## [v0.6.0-alpha.2] - 轻量模式 + SS 中转 + CLI 工具 + 入站认证 (2026-07-20)

### 🔴 security(inbound): SOCKS5/HTTP 入站补认证 —— 修默认开放代理

**这是一个真实安全缺陷, 不是加固。** 此前 SOCKS5 只接受无认证方法 `0x00`、HTTP 侧完全没有
`Proxy-Authorization` 处理, 而 `install.sh` 的本地代理监听地址**默认填 `0.0.0.0`** ——
**默认安装出来就是一个开放代理**: 任何能连到 1080 的人都能白嫖隧道, 流量从你的服务端出去,
出口 IP 会被滥用/拉黑。对抗审查部署尤其致命, 因为招来注意力正是最不能承受的。

讽刺的是 v0.5.0-alpha.2 早已给 **Web 看板**加了 bearer token(理由正是"绑 0.0.0.0 即泄漏"),
但价值高得多的**代理本身**却零防护且默认就绑 0.0.0.0 —— 看板锁了, 门开着。

- **新增可选 `auth`** 到 `socks` / `mixed` 入站: `{"username": "...", "password": "..."}`。
  **不配 = 不鉴权**, 既有配置行为完全不变(向后兼容)。
- **SOCKS5**: 实现 RFC 1929 用户名/密码子协商。配了 auth 就**只接受方法 0x02** ——
  否则客户端只要声明"我不想认证"(0x00)就能绕过, 等于没鉴权。失败按协议回 `[0x01,0x01]` 再断,
  不是裸 RST。
- **HTTP**: 校验 `Proxy-Authorization: Basic`, 不通过回 **407 + `Proxy-Authenticate`**
  (浏览器/curl 可弹凭据重试)。header 名大小写不敏感; 密码允许含冒号(只按第一个冒号切分)。
  自带 ~20 行 base64 解码, 不为此引入依赖。
- **凭据比较为常量时间**且用非短路 `&`(用户名与密码都算完), 避免时序泄漏凭据前缀。
- **启动告警**: 监听非回环地址却没配 auth → WARN 指出这是开放代理并给出两种修法。
  不阻止启动(向后兼容 + 可信内网仍是合法用法)。
- **`install.sh`**: 监听地址默认改回 **`127.0.0.1`**; 选非回环时**强制**设账号密码
  (密码可留空自动生成), 并显式警告开放代理风险。

验证: 9 个新测试。SOCKS5 侧用**真实 TCP** 端到端跑四条路径(认证成功 / 密码错拒绝 /
**声明 0x00 不能绕过** / 未配 auth 保持无认证); HTTP 侧覆盖合法 Basic、用户名或密码错、
缺头、`Authorization` 冒充、header 大小写、密码含冒号、base64 已知向量。
"0x00 不能绕过"这条做过变异验证(放宽为也接受 0x00 → 该测试如实变红)。

### feat(shadowsocks): 服务端支持 SS 上游出口 —— Mirage 可作中转站

服务端不再只能直连目标, 可配置把流量再经 Shadowsocks 发往上游:

```
客户端 ──(Mirage 隧道)──▶ Mirage 服务端 ──(Shadowsocks)──▶ SS 服务器 ──▶ 目标
```

典型用途: Mirage 服务端放在离用户近、线路好的位置(如香港)只做中转, 真正出口落在另一台
SS 服务器上。给 `mirage_server` 入站或轻量服务端配置加 `upstream` 即可; 不配 = 直连(原行为)。

- **新增 `src/proxy/shadowsocks.rs`**: SIP004 AEAD 客户端 (TCP)。支持 `aes-128-gcm` /
  `aes-256-gcm` / `chacha20-ietf-poly1305`, 复用 `ring` 的 AEAD 与 HKDF-SHA1;
  密码派生按 SS 的历史约定用 OpenSSL `EVP_BytesToKey`(MD5 链, 新增 `md-5` 依赖 —— 这是
  互通的硬要求, 换任何"更好"的 KDF 都会连不上现存服务器)。
- **明确拒绝 legacy 流式加密**(`aes-256-cfb` 等): 无完整性校验、已被社区废弃、易被主动
  探测识别。错误信息会解释原因而非只说"不支持"。
- **加密方式写错直接报错拒绝启动**, 不静默降级为直连 —— 配了中转却走直连意味着出口 IP
  与预期完全不同, 属于必须立刻知道的错配。
- 中继路径与直连路径结构一致(共享 fd + 任一方退出即 `shutdown(SHUT_RDWR)` 唤醒另一方),
  差别仅在下行按**整块解密**读取: SS 已按 ≤16KB 分块, 直连路径那个基于 `try_read` 的
  贪婪收割在这里没有意义。直连热路径**未受影响**。

> ⚠️ **仅作用于 TCP**。SS 的 UDP 是另一套包格式, 未实现 —— 配了上游后服务端 UDP 中继
> **仍走直连**, 故 UDP 与 TCP 的出口 IP 不同。这是真实的信息泄漏面, 因此启动时会 WARN
> 并在 README/模板中显著标注。

**UDP 策略: 配了上游时默认阻断 (`upstream.udp`, 默认 `block`)**。

原先配了 SS 上游后 UDP 仍走直连, 意味着 UDP 从**本机 IP** 出去而 TCP 从上游出去。这不只是
"不一致" —— 对中转最典型的用途(落地解锁)是**功能性错误**: 流媒体越来越多走 QUIC, QUIC
走直连会被目标判成错误区域, 而且它**不会**像"UDP 被封"那样回落 TCP(QUIC 成功了, 只是从
错误的出口成功的), 表现为解锁时灵时不灵且极难排查。

**你配了中转, 意图就是流量从上游出去; 安全的失败方式是"不发", 而不是"发到别处去"。**
故默认改为直接拒绝 UDP 中继 —— 客户端立刻知道 UDP 不可用, QUIC 回落 TCP(页面照常),
代价是游戏/WebRTC 不可用。确需旧行为写 `"udp": "direct"`(启动会 WARN 说明风险)。
轻量客户端本就仅 TCP, **不受任何影响**。

> 未实现 SS UDP 而是先阻断, 是因为: ①多数 SS 服务器默认不开 UDP, 而 SS UDP 无握手 ——
> 上游不支持时表现为"包石沉大海", 无法探测、只能等用户报障, 实现了也不等于能用;
> ②阻断只要十几行就消除了"走错出口"这个真问题。SS UDP 待有实际需求再做。

**上线前自审发现并修掉一个闸门漏洞**: `check` 命令对写错的 SS 加密方式(如 `aes-256-cfb`)
报"校验通过" —— 而该配置会让服务端**拒绝启动**。也就是说 `check && systemctl restart`
这个闸门在这条路径上形同虚设: 校验放行 → 重启 → 服务起不来。现已把上游校验(加密方式
可解析 / server 非空 / port≠0 / password 非空)加进 `semantic_issues`, 并加了 3 个回归测试。

**验证分三层, 重点在"证明能与真实 SS 服务器互通"而非自洽**:

1. **交叉验证**: 用 Python `cryptography` 按 SIP004 规范**独立**写一遍服务端解密, 成功解开
   本实现产出的三种加密方式的真实流(含地址、跨 chunk 的 20KB 载荷)。自洽回环证明不了
   互通 —— 两边可以以同样的方式错而依然对得上。
2. **黄金向量**: 把上述已被独立实现确认合规的字节流固化进单测, 锁死 EVP_BytesToKey /
   HKDF 子密钥 / 分块格式 / 小端 nonce / 地址编码这一整套对外契约(CI 无需 Python)。
3. **端到端**: 集成测试起一个独立实现的最小 SS 服务器验证互通; 另在本机跑通**完整中转链路**
   (轻量客户端 → Mirage 中转 → Python SS 上游 → 真实 HTTPS 请求), SS 侧日志确认目标地址
   `api.ipify.org:443` 正确送达。

### feat(install): install.sh 支持轻量模式部署

此前轻量模式只能手写配置 + 手动跑二进制, `install.sh` 里零支持。现在选完
"部署服务端/客户端"后会再问一次**部署形态**(完整版 / 轻量版):

- **轻量服务端**: 问端口(**默认 443 但可自定义**)、密码、SNI(可选自动搜同 ASN 伪装域名),
  生成平铺 `lite_server.json` 并注册服务; 同样导出 `mirage://` 节点串 + 二维码。
- **轻量客户端**: 支持**直接粘贴服务端的 `mirage://` 串**导入(免手抄密码/SNI 出错),
  或手动填; 问本地 SOCKS5 监听地址与端口; 非回环监听时**强制设 SOCKS5 认证**
  (与完整版同一策略, 防开放代理)。生成 `lite_client.json` 并注册服务。
- **服务名仍是 `mirage-rs-{server,client}`** —— 一个角色一个服务, 避免完整版与轻量版
  两个 unit 抢同一个端口。systemd/OpenRC/SysV 三种 init 的 ExecStart 都会按形态
  切换到 `lite-server`/`lite-client` 子命令与 `lite_*.json` 配置。
- 轻量客户端不走透明网关那套(它本来就没有), 因此不会去动 NAT/ip rule/resolv.conf。

**顺带修一个真 bug**: 新增 `json_escape()` —— 密码里含 `"` 或 `\` 时, 直接内插会生成
**非法 JSON**, 服务起不来且报错难懂。实测密码 `p@ss"with\quote` 原先直接把配置写坏,
转义后可正常握手连通。

### fix(install): 完整版配置生成同样做 JSON 转义 (密码含引号不再写坏配置)

上一条只修了新增的轻量路径, 完整版仍留着同一个 bug。本次补齐所有**现实中真会含特殊
字符**的字段:

- `config_server`: `password` / `camouflage_host`
- `config_client`: `server` / `password` / `camouflage_host`
- mixed 入站的 `auth.username` / `auth.password`(开放代理修复时新加的, 同样有此问题)

`generate_password` 产出十六进制故默认安全, 但用户**手输**带引号的密码会直接把
`config.json` 写成非法 JSON —— 服务起不来, 且错误信息指向 JSON 解析而非密码, 极难排查。

> 📌 **有意未处理**: 透明网关那段的网络参数(`inbound_listen` / `lan_iface` / `dns_listen` /
> `direct_dns` / `remote_dns` / `fakeip_range`)仍是裸内插。它们同属一个 bug 类, 但
> ①在网卡名或 IP 里打引号属荒诞 typo; ②那段配置生成**无法在开发机上端到端验证**(需真网关)。
> 为防一个不现实的输入去改无法验证的代码, 风险大于收益。

验证: 用 `p@ss"with\back\\slash<TAB>tab` 这种同时含引号、单/双反斜杠、制表符的密码, 走完
完整版服务端 / 完整版客户端 / mixed 认证三条 JSON 生成路径, 均**合法且内容原样还原**;
再用同一密码起真的两端, **握手成功并跑通真实 HTTPS 请求**。

验证: `bash -n` 通过; 用 `json_escape` 生成含 `"` 与 `\` 的配置, 起真的 lite-server +
lite-client **握手成功并跑通真实 HTTPS 请求**; 逐一核对两种形态下 systemd/OpenRC/SysV
的 ExecStart 与配置路径推导正确。

### docs(lite): 补上轻量模式的配置模板 (含端口设置说明)

轻量模式此前**没有任何模板** —— `templates/` 里只有完整版的 client/server, 用户想知道
"服务端端口怎么配"无处可查(功能一直支持, 只是没文档)。新增两份带完整注释的模板:

- `templates/lite_server.jsonc` — 每个字段的含义与取值建议, 其中 `port` 明确说明:
  **可自由自定义不限于 443**; 443 伪装最好但属特权端口(<1024), 非 root 会 bind 失败,
  需 systemd/root 或 `CAP_NET_BIND_SERVICE` 或换 `>1024` 端口。
- `templates/lite_client.jsonc` — 含 `server_port` 必须与服务端 `port` 一致的提示、
  开放代理风险说明、以及"仅 TCP"的已知限制。

同时新增**防模板腐烂**的测试: 断言仓库里发布的模板能被当前代码解析。字段一旦在代码里
改名而模板没跟着改, 用户照着写就会踩坑 —— 仓库中那个用旧 schema、连解析都过不了的
`transparent_config.json` 就是活例子。测试自带一个 JSONC 去注释器(只在引号外识别 `//`,
避免误伤值里的 `http://`, 有专门回归用例)。

验证: 从模板去注释生成真配置, 用**非 443 的自定义端口**(17777/17080)起真的
lite-server + lite-client, 经隧道跑通一条真实 HTTPS 请求。

### feat(lite): 新增轻量模式 `lite-client` / `lite-server`

给"只要能翻墙、不需要分流"的场景一条最短路径: 本机 SOCKS5 → 全部走隧道。

```bash
mirage-rs lite-server -c lite_server.json    # 墙外 VPS
mirage-rs lite-client -c lite_client.json    # 本机
```

- **平铺极简配置**: `{listen, port, server, server_port, password, sni, auth?}`,
  没有 inbounds/outbounds/routing 嵌套。客户端仅 `server`/`server_port`/`password` 必填。
- **不加载**: 分流规则、DNS/fake-IP、透明代理、Web 看板、geo 数据下载、配置热重载。
- **一个都没少**: 加密、TLS 指纹伪装、握手认证、认证失败转发真站。**协议与完整版完全一致,
  轻量客户端可直连完整版服务端, 反之亦然。**
- **仅 TCP**: SOCKS5 UDP ASSOCIATE 按规范回 `REP=0x07` 明确拒绝, 而非静默断开让客户端干等。
  代价是 QUIC/HTTP3 走不了代理(浏览器会自动回落 TCP)。
- 客户端同样带**开放代理告警**: 监听非回环且未配 `auth` 时启动 WARN。

**实现上刻意不复制引擎**: 把平铺配置在内存里展开成内部 `CoreState`(单个 mirage 出站 +
空规则 + default 指向它), 之后直接复用现成的 `proxy_tcp_target` / `mirage_server::start_server`
—— 隧道池、换隧道重试、中继、伪装握手都只有一份实现, 不会与完整版分叉。
「全部转发」因此是**结构性成立**的: 规则为空, 一切都落到唯一的 mirage 出站,
不存在"漏配某条规则导致直连泄漏"的可能。

> 📌 轻量模式是**运行时**精简, **不是**单独编译的小二进制 —— 体积与完整版相同(仍 ~15M)。
> 真正减小体积需要 cargo feature 把 router/dns/api/ebpf 整块编译掉, 那是另一件事。
>
> 📌 `OutboundManager` 会无条件注入内置的 `direct`/`block` 节点, 轻量模式下它们**存在但不可达**
> ——「全部转发」的保证来自路由(零规则 + default 指向 proxy), 不是来自"没有 direct 出站"。
> 已有单测守这条线。

验证: 6 个单测 (配置默认值/必填项/认证/路由全部指向隧道) + 2 个端到端集成测试 ——
起真的 lite-server + lite-client, 经 SOCKS5 打通到本测试自建的 echo 服务并校验数据原样往返
(不依赖外网, CI 可稳定跑), 以及 UDP ASSOCIATE 确实回 `0x07`。
另在真机手工验过一条经隧道的真实 HTTPS 请求。

### feat(cli): 新增 `import` 子命令 —— 导入 mirage:// 节点

```bash
mirage-rs import -c config.json "mirage://密码@host:443?sni=www.apple.com"
```

把节点 URI 转成一个新的 mirage 出站并写回配置。URI 格式与 `install.sh` 的
`build_node_uri` / `parse_node_uri` 严格对齐(密码与 SNI 均百分号编码)。

- **交互询问 tag 并强制不冲突**: 撞上已有出站 tag 就提示现有 tag 列表并**重问**,
  绝不覆盖既有节点(静默顶掉用户的节点是不可接受的)。默认值取 URI 的 host;
  若默认值本身已被占用则不提示它, 免得回车又撞车。stdin 非 TTY 时同样可用(读管道)。
- **写回是破坏性操作, 三重保护**: 先备份 `config.json.bak` → 写 `.tmp` → `rename` 原子替换,
  任一步失败都不留半截配置; URI 解析失败时**完全不碰**原文件。
- **走 `serde_json::Value` 增量插入**, 保留原键序与全部字段(含未知字段), 不会把配置
  过一遍结构体重写。
- **只加出站、不动路由**: 要不要让流量走新节点是策略决定, 命令结束时提示后续步骤
  (改 `default_outbound` 或某条 rule → `check` → 重启)。
- URI 解析独立为 `src/node_uri.rs` 便于单测: 7 个用例覆盖百分号解码、`+` 保持字面量
  (当空格会改掉密码)、域名 host、各类畸形输入、非法转义、未知 query 参数向后兼容。

验证: 5 个集成测试跑真二进制 —— 正常导入(含密码 `p%40ss` → `p@ss` 解码)、
冲突后重问且既有出站不被顶掉、备份内容正确、导入后仍能通过 `check`、
URI 非法时配置零改动。"tag 冲突必须拒绝"做过变异验证(去掉冲突判断 → 该测试如实变红)。

### feat(cli): 新增 `check` / `format` 子命令

启动时校验有个顺序问题: 你得**先重启服务**才知道配置有没有问题 —— 对网关来说反了。
新增两个纯本地子命令(不初始化日志、不起服务、不碰网络):

```bash
# 校验, 有问题即非零退出 → 可当重启前的闸门
mirage-rs check -c config.json && systemctl restart mirage-rs-client

# 格式化输出到 stdout (不改原文件)
mirage-rs format -c config.json > config.pretty.json
```

- **`check` 与启动时校验共用同一个 `parse_with_diagnostics`, 但严格度刻意不同**:
  启动求"不中断"(问题只 WARN), `check` 求"拦得住"(有问题即 exit 1) —— 后者的用途正是当闸门。
  读不了文件 / 解析失败 / 有校验问题, 三种情况均非零退出。
- **`format` 走 `serde_json::Value` 而非 `Config` 结构体**: 后者会**吞掉未知字段**并把默认值
  写进来, 那是改写不是格式化。为此给 serde_json 开 `preserve_order` feature ——
  默认 `BTreeMap` 会把键**按字母序重排**, 格式化器不该动用户的键序。
- **只输出到 stdout, 不就地改写**: 就地重写一个正在跑的配置风险太大; 要落盘用重定向。

验证: 7 个集成测试直接跑编译产物断言**退出码**(库函数测不到这个契约)与关键性质 ——
键序保持、未知字段保留、幂等、各类失败均非零退出。"有问题必须非零退出"做过变异验证
(改成返回 0 → 该测试如实变红)。

### feat(config): 启动时校验配置 —— 拼错的键不再静默失效

配置此前**只做语法解析**: 键名拼错被 serde 静默忽略(用户永远不知道自己配了个寂寞),
引用了不存在的 outbound 也毫无提示。`api.secret` 那个"设了却零作用"的 footgun 正是这类的产物。

- **未知字段检测**: 借 `serde_ignored` 逐个报出被忽略的键并**带嵌套路径**
  (如 `routing.defalut_outbound`)。不手维护字段名清单 —— 那种清单必然与结构体漂移,
  比没有更糟。新增依赖仅 `serde_ignored`(传递依赖只有 `serde_core`)。
- **语义校验**(语法合法但逻辑不成立):
  - `routing.default_outbound` / 每条 `routing.rules[].outbound` 引用的出站必须存在;
  - selector/urltest/fallback 的成员必须存在、组不能为空、不能自引用;
  - outbound / inbound 的 tag 重复定义;
  - mirage 出站的 `server`/`server_port`/`password` 非空; inbound `port` 非 0;
  - `mirage_server` 入站空密码(任何人都能连)。
- **刻意不致命**: 全部走 WARN, 不阻止启动。配置里多一个字段就让网关起不来, 代价远大于
  收益(升级二进制时尤其危险)。校验的价值是"让你看见", 不是"拦住你" —— 与 `api.secret`
  当初"保留字段 + WARN"的处理一致。无问题时打一行"配置校验通过"。

验证: 11 个测试覆盖每一类问题(含嵌套路径未知字段、自引用、空组等)。
另拿仓库内真实配置回归确认**零误报**(`config.json` / `sandbox_config.json` 均干净)。

> 📌 顺带发现(**未修**, 非本次引入): 仓库里的 `transparent_config.json` 用的是旧 schema
> (`outbounds` 写成带 `default` 的 map 而非扁平数组 + `routing.default_outbound`),
> **原有解析器同样解析失败**, 且全仓库无人引用 —— 是个陈旧样例文件。

### feat(install): 服务端配置可自动搜索同 ASN 伪装域名 (`f48a78a`)

`config_server` 问伪装 SNI 前新增**可选(默认否)**的自动搜索: 调 `tools/find_camouflage.py`
扫本机 /24 的 :443, 从证书 SAN 找出真实托管在同 ASN 的域名, 让 SNI 与目的 IP 名实相符,
削弱"SNI 归属 ASN vs 目的 IP ASN"一致性检查这个被动暴露面。搜到的域名作为**默认值**喂给
原有 `ask_camouflage_host`, TLS1.3 探测 + 人工确认流程不变。

- 不在 install.sh 内复制那 240 行逻辑: 本地仓库副本优先, 否则按 `MIRAGE_TAG` 从
  raw.githubusercontent 拉 (适配 `curl | bash`), 避免两处漂移。
- **刻意不自动采用推荐值**: 廉价机房同段邻居很可能本身也是代理/空壳站, 须人工过目。
- 全路径优雅降级回落手动输入: 缺 python3/openssl、IP 无效、下载失败、扫描超时(300s)、用户留空。

### feat(tools): `find_camouflage.py` —— 零 API key 找 SNI/IP 一致的伪装站 (`42b402d`)

RIPEstat(keyless) 查 IP→ASN/前缀, 扫段抓 :443 证书读 SAN 得"域名↔所在 IP", 再校验解析回本前缀 +
TLS1.3 + HTTP 可达并打分排序。**ASN/前缀级**一致(打掉常见 NGFW 检查), 非精确 IP 绑定。

### feat(udp): 透明 UDP uplink 机会式合帧 (`4f5b299`)

原来每个 UDP 数据报 1:1 封成一条 TLS 记录, QUIC 满 MTU 时记录众数卡在 ~1372B, 与真 bulk
HTTPS-over-TCP 塞满 16KB 记录的尺寸签名不同 = 长度指纹。改为 `send_data` 前用 `try_recv`
非阻塞榨干已排队的突发包合进同一条记录 (`UPLINK_COALESCE_CAP=16KB`)。只合并本已在 channel
里的包 → **近零新增延迟**; 服务端 reassembler 本就支持一条记录内多帧, **无协议/服务端改动**。

### feat(net-monitor): netlink 变更过滤, 收窄误 flush (`8dd0159`)

链路自愈原来收到任何 LINK/ADDR/ROUTE 通知就清空重建连接池, 忙机 (BGP/大量具体路由增删) 上会被
路由抖动频繁误 flush。新增 `should_bump` 解析 RTM_* 类型: LINK (载波 up/down)、ADDR (源地址
增删/续租) 一律触发, ROUTE **只认默认路由** (`rtmsg.rtm_dst_len==0`)。ENOBUFS (溢出无法解析)
保守仍触发。6 单测 + 变异验证。

> 注: 收尾一份工作区遗留 WIP。该 WIP 只认默认路由、**漏掉 LINK/ADDR** → "换源 IP 但网关不变"
> (DHCP 续租常见) 只发 `RTM_NEWADDR` 会被漏刷, 隧道绑旧源 IP。本次补回。

### fix(geo): `.dat` 解析两处健壮性 (`a935567`, `ceba36e`)

- **不再假设 protobuf 字段序**: 原代码只在 `code` 已知时才解析 entry, 若某 `.dat` 把 entries 排在
  code 之前, **整个国家的规则会被静默丢弃**。改为先收集 entries、与 code 收齐后再判定。
- **跳过 fixed32/fixed64 而非 break 截断**: wire-type 1/5 原落到 `else` 直接 break, 遇到 schema
  扩展或非标 `.dat` 会截断解析、丢掉其后内容。改为正确跳 8/4 字节继续。
- 两处均带回归测试并做过**变异验证**(退回旧逻辑测试如实变红)。

### docs(brain): 引入 Open Project Brain (`eb1b73d`)

落地 `BRAIN.md` + `brain/`(6 根页 + 15 个页面), 沉淀"代码里读不出来"的判断: eBPF 职责边界、
splice(2) 弃 sockmap 的反转、fake-IP 远端解析的前提、只对首 SYN sk_assign 的不变式、
auth 时间容差的 bootstrap 死锁、外部审计"真伪参半"的核实方法论(含**已证伪条目**防重复返工)。

### chore

- gitignore `__pycache__` (`6297a74`)。
- 移除 `memory-bank/`(v0.2–v0.3 期的本地知识残留, 已被 `brain/` 取代; 原本就被 gitignore 未入库),
  并清掉 `.gitignore` 中悬空的对应规则。

---

## [v0.6.0-alpha.1] - TLS 指纹多 profile 轮换 (2026-07-19)

单一 ClientHello 指纹意味着该出口所有连接共享一个 JA3/JA4, 便于聚类。改为按权重轮换三套
**字节级**仿真的真实客户端指纹, 稀释单一出口特征。各 profile 均取自真机抓包。

- **Firefox 152** (`be4e8be`): 无 cipher GREASE、固定扩展定序(17 个)、3 个 key_share
  (MLKEM768+X25519+P256)、`record_size_limit`、`delegated_credentials`。
- **OkHttp / Android Conscrypt** (`579e6b1`): 有 GREASE 但**无 MLKEM**(X25519/P256/P384)、
  TLS 1.3–1.0、8 个 sigalg、无 ECH/ALPS、padding 到 512。同时收敛服务端 ServerHello 曲线,
  使模板对三套 profile 通用。
- 加权选择 `pick_profile()`: Chromium ~60% / Firefox ~25% / OkHttp ~15%。
- **JA4 对照 harness** (`1aa4dd5`): `dump_tls --ja4 <hexfile>` 可算抓包的 JA4;
  `ja4_locks_all_profiles` 锁死三套指纹值防回归。

> ⚠️ 服务端与客户端**都需升级**到 0.6.0-alpha.1 才完整生效。

---

## [v0.5.0-alpha.8] - 审计加固 + dns_xdp 现代内核复活 (2026-07-18)

### harden: 外部审计中 4 处真实缺口 (`648579d`)

逐条对 HEAD 核实一份 7 项审计后只修其中真实的 4 条(其余证伪不动):
DNS `0xC00C` 自引用(构造包可让 `make_fake_ip_response` 生成自引用指针 → 加 `QDCOUNT>=1 &&
question_end>12` 门控 + 二道防线)、`dns_xdp` 补 `ihl != 5` 守卫、fake-IP flush `.tmp` 窄竞态
(加 `flush_lock`)、fake-IP 池未排除 `.0`/`.1`/广播。

### fix(xdp): dns_xdp 在内核 ≥6.1 上加载被拒 —— 且一直如此 (`0e3f47e`)

**即用户网关上 XDP 极速 DNS 从未生效**, 全靠用户态兜底。三个根因: ① `static inline` →
`__always_inline`(否则编成 BPF-to-BPF call, 传包指针验证器跟不住); ② `int off` → `__u32`
(符号扩展判负越界); ③ 10×63 嵌套 unroll → 单层扁平状态机(嵌套内联状态爆炸 E2BIG)。
重写的 `hash_domain` 与用户态 `update_dns_cache` **逐字节一致**。补 `verify_dns_xdp`
端到端 + 哈希一致性验证器 (`f2f7ffd`) 并接入 CI。

> ⚠️ 该路径对带 EDNS0 的查询处理仍不完整, `advanced_dns.xdp_interface` **默认不开也不建议开**。

---

## [v0.5.0-alpha.7] - auth 时钟容差 + UDP 快速拆流 (2026-07-18)

### fix(auth): 时钟偏差把客户端**永久锁死** (`3f0aa00`)

真机 e2e 第一步即撞上: 两端时钟差 >10s → 握手令牌时间戳被拒。**这是设计缺陷非数值问题** ——
首次握手用的是未经校正的裸系统时钟, 而 `TIME_SYNC` 帧**只在 auth 成功后**下发 → auth 卡在窗口上
→ TIME_SYNC 永远 bootstrap 不了 → 偏差大的机器永久锁死。且 auth 失败必须走 camouflage 转发,
不能回时间提示(否则破坏抗探测), 所以该窗口是首次握手唯一容错。

- `TOKEN_TS_TOLERANCE_SECS` → 服务端 config **`auth_ts_tolerance_secs`(默认 60)**, 旧 config 兼容。
- 重放缓存保留桶数从容差自动推导; 客户端"TIME_SYNC 解密失败"改一次性详细提示(查密码/时钟/NTP)。

> 💡 同一病灶群: **NTP 若走代理** → 隧道挂则 NTP 同步不了 → 时钟更偏 → 隧道更挂 死循环。
> 建议路由加 `{"outbound":"direct","port":[123]}`。

### feat(udp): 上游过滤 UDP 时快速拆流 + 诊断 (`3080a49`)

真机 e2e 暴露: 某些 VPS 过滤出向 UDP:443/QUIC 回包, 每条流白占一条隧道 60s。加
`FIRST_DOWNLINK_TIMEOUT=8s` 快速拆流 + 零下行时一次性 WARN"上游可能滤 UDP";
服务端 `udp_relay` 的 `send_to` 错误不再静默吞掉。

---

## [v0.5.0-alpha.6] - 孤儿 tc 过滤器黑洞 + 三个审计纰漏 (2026-07-17)

### fix: 孤儿 tc 过滤器把 LAN 打成黑洞 (`3eb675b`)

进程被 SIGKILL/停止后 tc 过滤器**仍挂在网卡上**(tc 持有 prog 引用), 而 `fwmark→local` 的
`ip rule` 由独立 service 装、只在卸载时删。两者叠加把每个已建流的包引到 local 表却无 socket
可收 → **整段非直连 TCP 黑洞**。修: 已建流打 mark **前**先 `bpf_sk_lookup_tcp` 探 listener,
不在就走正常转发 —— **代理没了顶多不加速, 不该断网**。同时补退出时显式 detach。
其余三条: guard 释放序、陈旧 resolv 备份、裸 IP 连接无超时。

### ci: netns eBPF 验证器接入 CI (`607d175`)

5 个验证器进 `ebpf-verify` job。**关键前提**: 它们原先只 println PASS/FAIL、从不返非零退出码
(是诊断工具不是测试), 直接进 CI 会永远绿灯 = **假信心比没 CI 更糟** → 先全改成 `exit(1)` 才接入。
故意跑在 ubuntu-22.04 / 内核 5.15 以检验 README 声称的"≥5.10 支持"。

> ⚠️ 孤儿过滤器验证器经多轮尝试后**仍从 CI 摘掉**(`b96ac23`): 5.15 上红的是**测试脚手架**竞态
> (`connect: Network is unreachable`, 根本没走到 sk_lookup), **产品已确认无恙**。脚本保留, 本地 ≥6.1 可跑。

---

## [v0.5.0-alpha.5] - 两个真实 footgun (2026-07-17)

### fix: `proxy_local` 停服导致整机丢 DNS (`2ad65fa`)

比预想更严重: `resolv.conf` 指向 127.0.0.1 是**安装时**做、只在**卸载时**还原, **完全没绑服务
生命周期** → **`systemctl stop` 就让机器彻底没 DNS**(不只 SIGKILL)。修: 新增
`/usr/local/sbin/mirage-resolv-guard {apply|restore}`, unit 加 `ExecStartPost`/`ExecStopPost` ——
systemd 即便主进程被 SIGKILL 也保证跑 `ExecStopPost`。5 场景实测(含"重复 apply 不冲掉备份")。

### fix: 废弃 stub 配置误导用户

`api.secret` 被解析但**零使用**、不提供任何鉴权(alpha.2 加了真 `gui.token` 后更易混淆)。
不静默删(设过的人永远不知被骗), 改为**保留字段检测 + 启动 WARN**; `advanced_dns.rules` 同样处理。

---

## [v0.5.0-alpha.4] - fake-IP 映射持久化 (2026-07-16)

`973c8b2`: opt-in 写专用缓存文件, 重启后 fake-IP↔域名映射不丢, 免得客户端持有的旧 fake-IP
失效导致代理连接断代。

## [v0.5.0-alpha.3] - DNS 响应缓存 (2026-07-16)

`a512689`: 接上原为 stub 的 `advanced_dns.cache`, 按 TTL 缓存上游响应。
抗审查路线是**远端解析 + 缓存**, 而非墙内不可靠的 DoH/DoT。

## [v0.5.0-alpha.2] - Web API bearer token 鉴权 (2026-07-16)

`395488d`: 原 `api/` 全 endpoint **无鉴权**, 绑 0.0.0.0 即泄漏日志/配置。新增 config `gui.token`
(可选, 不设=向后兼容), axum 中间件常量时间比较, token 三来源 (Bearer / cookie / `?token=`);
根路由带合法 `?token` 即种 HttpOnly+SameSite=Strict cookie。非 localhost 暴露且未设 token 时启动 WARN。
`install.sh` 选 0.0.0.0 自动生成 32 位 token。

## [v0.5.0-alpha.1] - 连接健康 / 链路自愈 (2026-07-16)

- **WarmPool 死链主动剔除** (`4c6848a`): `get()` 加 stale 探测, handler 首次写失败自动换隧道重试。
- **链路自愈** (`48b800e`): netlink 订阅 LINK/ADDR/ROUTE 变更, 网络一变 (Wi-Fi↔蜂窝 / 宽带续租 /
  载波变化) 就广播 epoch, WarmPool **清空整池**并用新路径并发重建 —— 毫秒级切换而非等超时。
  500ms 去抖合并一次切换产生的十几条消息。

---

## [v0.4.5] - DNS 抗风暴 + 全量审计 + 日志滚动 (2026-07-15)

**0.4.5 收尾版** (final, 去 `-alpha` 标记版本完成)。汇总 alpha.21 → final 的改动。
**后续开发从 `v0.5.0` 版本号开始。**

### feat: 抗 DNS 查询风暴 (根治开网页时 ~11s 卡顿)

真机定位: 两次 curl 间隔 <1s 快、>1s 就 11s。根因是 fake-IP 响应 TTL 过短 + 空答复
无负缓存, 导致客户端 (Windows) 反复重查网关 DNS, 查询量被 grass.io/遥测放大数百倍 →
网关 DNS 偶发丢包 → Windows 重传累积 ~11s。

- **fake-IP A 记录 TTL 1s → 300s** (alpha.33): fake-IP 映射本就稳定 (一域名固定一 IP,
  池 131071 淘汰极罕见), 1s 短 TTL 纯属自造风暴。提到 300s 查询频率降数百倍。
- **AAAA / type65(HTTPS) 空答复带合成 SOA 负缓存** (alpha.34): 原空答复 NSCOUNT=0 无 SOA,
  按 RFC 2308 客户端不做负缓存 → `getaddrinfo` 每次并发重查 AAAA/type65 (残留风暴源)。
  现 authority 段带一条最小 SOA (owner/MNAME/RNAME 均压缩指针 0xC00C, TTL/MINIMUM=300),
  客户端缓存 NODATA 5 分钟。dnspython 校验 wire 合法。

### feat(dns): 国内域名上游解析加重传 + 多上游并行兜底 (alpha.35)

国内/直连域名走真实上游 (`udp_query` → cn_dns)。旧实现**单上游单发不重传**: 上游 (114/223
公共 DNS 高峰偶发丢包/限速) 丢一个 UDP 包就返 None → 网关不回 → 客户端自身重传累积 ~11s
(国外走 fake-IP 不碰上游故不暴露)。

- `udp_query` 重写为**多上游并行 + 重传**: 每轮向所有上游各发一份, 等 800ms, 无匹配则重传,
  最多 3 轮 (总上限 2.4s ≪ 11s)。响应一到就返回 (健康时仍几十毫秒), 只有真丢包才重传/换上游。
  校验 tx_id + QR + ≥12B 头, 丢串扰/迟到包。
- `cached_cn_dns: Option<SocketAddr>` → `Vec<SocketAddr>`, 收集**全部** `tag=cn/direct` resolver。
  尊重配置不掺公共 DNS (免污染内网视图); 一个都没配才默认双公共兜底 (114 + 223)。
- `install.sh` 透明网关模式新增"备用直连 DNS"询问, 默认生成双 direct 上游。

### feat(log): 文件日志按大小自动滚动 + gzip 压缩归档 (final)

`config.log_file` 此前无限 append 单文件, 长跑网关会撑爆磁盘。

- 单文件超 **10MB** 滚动: 归档号后移 (.1.gz→.2.gz …), 当前日志改名后重开新文件, 后台线程
  gzip 临时文件为 .1.gz。保留最近 **10** 份压缩归档 (约 10:1 → 磁盘 ~10MB)。
- 压缩在后台线程, 不阻塞日志写入热路径; best-effort, 任一步失败只 eprintln 不影响记日志。
- 纯 Rust flate2 (miniz_oxide 后端, 无外部 gzip / C zlib 依赖)。

### fix: 全量代码审计 5 修 (alpha.34)

逐行审计 ~11K 行 Rust + 852 行 eBPF C, 修复:

- **F4** `sniff.rs::parse_tls_sni` `<43` off-by-one → `data[43]` 越界 panic (裸 IP 发恰好
  43B TLS 首段触发, tokio spawn 内被捕获但远程可刷 panic 日志)。改 `< 44`。
- **F7** `geo.rs` varint 两处整数溢出: `read_varint` 无 shift 上限 (shift≥64 溢出),
  `read_len_delim` 的 `*pos+length` 回绕使边界检查失效 → 切片 panic。畸形/损坏 geo.dat 可致
  `RouterEngine::new` panic。加 shift 上限 + 减法比较。
- **F8** `dns_xdp.c` 对带 EDNS0 (arcount≥1, 现代客户端近乎必带) 的 A 查询回畸形响应 (answer
  覆盖 OPT 记录、arcount 未清)。加 `ancount/nscount/arcount==0` 守卫, 这类查询交用户态。
- **F1** `hello_auth.rs` 重放缓存桶淘汰用"token 自身桶"作参考 → 重放旧 token 复活已淘汰桶
  漏检。改用单调 hwm (只增不减)。
- **F2** `pool.rs::update_brutal_rate` 收集裸 fd 后跨 await setsockopt → fd 关闭后复用竞态
  (brutal CC 误套无关 socket)。改持锁期间直接 setsockopt。

均带回归测试。死代码 (未清, 非 bug): `spawn_fallback_monitor` / `mss_clamp.elf` / `sockmap.c::extract_ip`。

### fix: 真机部署踩坑修复 (alpha.27-31)

- **透明 listener EINVAL 根治** (alpha.31): 真凶是 `nix::Backlog::new(1024)` —— nix 校验
  val < SOMAXCONN, 该内核 SOMAXCONN=128, 1024 直接 EINVAL (与 IP_TRANSPARENT/sockmap 无关)。
  改 `Backlog::MAXCONN`。此前三次误判一个 EINVAL 的教训: 逐 syscall 加 context 让日志说话。
- **透明网关 fake-IP TCP/UDP 真机端到端首次跑通** (alpha.30/31): 满屏 `[TPROXY]` google/bing/github。
- 本机流量走代理 (cgroup/connect4, alpha.19+, 默认关): connect4 改写 fake-IP 段目的 → 本地
  listener, sockops 存 srcport→origdst 供反查。

### 协议调整摘要 (v0.4 → v0.4.5)

- **DNS 空答复带合成 SOA** (RFC 2308 负缓存); **fake-IP A 记录 TTL 固定 300s**。
- 时间同步内嵌协议 (v0.4 起): 服务端 handshake 后经加密 channel 下发 `[0x01][ver][8B unix sec]`
  帧, 客户端写全局 offset, 0 外部依赖 / 0 探测指纹。
- ⚠️ 密码派生 info 常量 `pyrealiy-session` 是历史冻结值 (拼写错误), **切勿"修正"** —— 两端
  必须完全一致, 改了新旧版本密钥不兼容、静默解密失败。

---

## [v0.4.5-alpha.20] - UDP 透明代理 + Mirage-UDP 隧道腿 (2026-07-07)

真机测试里程碑版。alpha.19 以来 16 个 commit, 补齐 UDP 透明代理整条线。

### feat: UDP 透明代理 (sk_lookup + IP_TRANSPARENT)

- `transparent.c` 按 `ctx->protocol` 分流, UDP → 新 `mirage_udp_sk` sockmap
  (原来 UDP 被 assign 给 TCP socket 而丢, QUIC/HTTP3/DNS-over-UDP 走不了)。
- `transparent_udp.rs`: 主 socket IP_TRANSPARENT+IP_RECVORIGDSTADDR recvmsg 取
  (client, orig_dst); 反查域名 → 路由 Direct 直发 / Block 丢 / **Mirage 走加密
  隧道**; 回包经绑 fake-IP:port 的 IP_TRANSPARENT+FREEBIND reply socket 伪源发回。
- **Mirage-UDP 隧道腿**: FlowSink{Direct|Mirage} per-flow mpsc, 封帧 ATYP=3 域名
  让服务端远程解析, 帧格式对齐 mirage_server::udp_relay。
- 健壮性: FlowSlot::Setting 原子占位 (防突发重复建流), reply socket 引用计数 +
  FlowGuard RAII 保证清理, MAX_FLOWS=4096 总上限 + MAX_MIRAGE_UDP_FLOWS=256 子上限。
- **内核机制已在 kernel 6.1 隔离 netns 实测** (`examples/verify_udp_transparent.rs`):
  IP_ORIGDSTADDR 正确报 fake-IP, IP_TRANSPARENT 源伪造 ✅, 无需退回 TPROXY。

### feat(client): Direct 出口 UDP 转发 (SOCKS5 UDP ASSOCIATE)

- `handle_udp_associate_direct`: 直连出口 UDP 不再静默丢弃。

### fix: 并发/资源 bug (用户 review)

- [高危] handler.rs Mirage TCP relay 300s "绝对墙钟寿命" → 空闲超时 (长连接不再
  满 5 分钟必断)。
- [泄漏] 客户端 SOCKS UDP handle_udp_associate spawn 后 select! 无 abort → 僵尸
  泄漏 UDP socket, 补 abort。
- reply socket FD 泄漏 / 建流竞态 / 锁跨 await / reply refcount 虚漏 (transparent_udp)。

### fix(camouflage): 抗识别时序

- 暖池 SYN 阶梯延迟改抖动 (200→200~500ms, 消除机械节拍)。
- camouflage 暖连接随机寿命 15~27s (消除 8-SYN 集体过期脉冲)。

### install.sh

- 识别 32 位架构 (i686/armv7); 二进制更新选项 (版本比对); 显示服务端节点配置;
  节点串移除 brutal (单边加速服务端专属)。

### ⚠️ 未竟

- IPv6 (Direct/透明 UDP 仍 v4-only); 真机整链路端到端冒烟未做; SNI 伪装身份取舍
  (speedtest QoS vs 被动隐蔽)。见 known_issues。

## [v0.4.5-alpha.19] - Release CI 增加 32 位构建目标 (2026-07-06)

### ci(release): i686 + armv7 (gnu/musl, 纯用户态)

**背景**: 面向老式 x86 软路由与 ARMv7 路由器 (OpenWrt/树莓派). 这类设备内核多
<5.9, sk_lookup 透明代理不可用, 故新目标**不含 ebpf feature** (纯用户态 SOCKS/
上游代理).

**新增 4 个 release 产物**:

- `mirage-rs-i386`       — i686-unknown-linux-gnu
- `mirage-rs-i386-musl`  — i686-unknown-linux-musl (静态)
- `mirage-rs-armv7`      — armv7-unknown-linux-gnueabihf
- `mirage-rs-armv7-musl` — armv7-unknown-linux-musleabihf (静态)

**实现**: matrix 每行加 `ebpf` 布尔字段; BPF 编译与嵌入校验两步 `if: matrix.ebpf`;
构建命令按 `ebpf` 字段条件注入 `--features ebpf`; 补 i686/armv7 gnu 交叉工具链与
armv7 LINKER env; musl 目标复用现有 cross-rs 分支. `build.rs` 缺 clang 时回退已
提交的 `ebpf-src/*.elf`, 且 `include_bytes!` 受 `#[cfg(feature=ebpf)]` 门控, 故
无 ebpf 构建在 cross 容器内不会因缺 clang 失败.

### 影响面

- 仅 CI/发布产物; 无源码/协议/配置变化

## [v0.4.5-alpha.18] - GUI 面板闪烁 + 日志方块修复 (2026-07-06)

### fix(gui): eBPF/Brutal/Tunnels 面板闪烁 (try_lock → lock().await)

**问题**: GUI 的 "Active BPF Tunnels" / "eBPF Engine" / "Brutal CC" 状态时有时无
闪烁. 根因: `overview` + `bpf_tunnels` handler 用 `engine.try_lock()` 读 BPF map,
锁被 sampler (每秒读 stats) / brutal 动态速率 (读 RTT) 短暂占用那一帧 try_lock
失败 → 返回 engine_online=false / tunnel_count=0 / brutal_cc_active=false / 空
tunnel 列表 → 面板消失; 下一帧拿到锁又出现.

**修复**: 两个 handler 改 `engine.lock().await`. handler 是 async, 锁只被持有
~µs (读内核 map), await 等一下即可, 消除闪烁. (accept loop 的 try_lock 保留 —
那里不能阻塞 accept.)

### fix(log): GUI/文件日志 ANSI 颜色码渲染成方块

**问题**: GUI 日志面板 (和 log_file) 满屏方块. 根因: tracing fmt subscriber 默认
开 ANSI 颜色, 同一 formatter 的带颜色码字节同时写 stdout + GUI MemoryLogger +
文件, GUI/文件把 ESC 转义码渲染成方块 (mojibake).

**修复**: subscriber 加 `.with_ansi(false)`. 服务端 daemon 不需要终端颜色, 纯文本
全通道 (stdout/GUI/文件) 干净且 grep 友好.

### 影响面

- 仅 GUI/日志展示; 非破坏性, 无协议/配置变化

## [v0.4.5-alpha.17] - 客户端握手放弃超时随机化 (消除时序指纹) (2026-07-06)

### security(client): read_server_handshake 超时随机化

**背景**: 握手审计残余项. 客户端读服务端 ServerHello flight 时用两个**固定**放弃
超时: 12s (等 ServerHello 前) / 1.5s (CCS 后等加密 flight). 正常情况客户端看到
0x17 立即返回不等超时, 但 GFW 若**主动操纵服务端响应时序** (拦截/延迟 ServerHello)
测客户端恒定的放弃时间 (恒 12s / 恒 1.5s), 可识别为 Mirage 客户端 (真实浏览器
超时行为各异).

**修复**: 每连接各随机一次 (非每轮循环, 保持单次握手内一致), 围绕原值抖动:
- pre-CCS: 10~14s (原 12s)
- post-CCS: 1.2~1.8s (原 1.5s)

仍足够宽容真实慢链路, 但放弃阈值不再恒定.

### 影响面

- 仅客户端; 客户端行为非主防御面 (GFW 主要观察服务端), 低危补漏
- 非破坏性, 无协议/配置变化

## [v0.4.5-alpha.16] - UDP DNS 缓存/限流 + 时钟回拨 panic 兜底 (2026-07-06)

### fix(server): UDP 转发 DNS 走缓存 + 并发限流 (防阻塞池饿死)

**问题**: `mirage_server/udp_relay.rs` 对每个域名类型 (ATYP=3) 的 UDP 包**裸调
`tokio::net::lookup_host`**, 完全绕过 resolver.rs 的 60s DNS 缓存. UDP 无连接,
高频 QUIC/HTTP3 (网页瞬间数百包) 或恶意唯一域名洪泛 (每包随机 `*.invalid`) 会瞬间
向 tokio spawn_blocking 阻塞池 (默认 512 线程) 发起海量 getaddrinfo, 打满阻塞池
饿死其他异步任务 (文件 IO / 其他 TCP 解析).

**修复**:
- `resolver.rs` 新增 `pub(crate) resolve_first(host, port) -> SocketAddr`: IP 字面量
  直接构造; 域名走 60s 缓存 + IPv4 优先. UDP relay 改用它.
- `resolver.rs` 加**全局 DNS 并发信号量** (128 permit): resolve_cached 实际
  lookup_host 前先拿 permit, 唯一域名洪泛时新解析排队而非无限 spawn, 给阻塞池留
  384 线程. 缓存命中不占 permit. 同时保护 TCP connect_smart + UDP resolve_first.

### fix: 时钟 < UNIX_EPOCH 时的 panic 兜底 (嵌入式/软路由)

**问题**: OpenWRT 路由器/无 RTC 软路由开机未同步 NTP 时, 系统时钟可能 < UNIX_EPOCH,
`SystemTime::now().duration_since(UNIX_EPOCH)` 返回 Err, `.unwrap()` 直接 panic 崩溃
整个进程. 排查发现 **3 处生产 + 1 处测试** 同类隐患 (报告只提了 control.rs 一处,
最致命的是核心时间基准 `now_sec`):
- `time_sync::now_sec` (全代码库时间基准, token/replay 都用) 🔴
- `time_sync::set_offset_from_server_time` (客户端 offset 计算)
- `mirage_server/control.rs` TIME_SYNC 帧 (报告指出的)
- `time_sync` test helper

全部 `.unwrap()` → `.unwrap_or_default()`: 时钟异常回落 0 (epoch), NTP 同步后自动
恢复, 服务端 TIME_SYNC 也纠正客户端 offset. 绝不在核心协议时间运算里 panic.

### 影响面

- 仅服务端 (UDP relay) + 全平台 (时钟兜底); 非破坏性, 无协议/配置变化

## [v0.4.5-alpha.15] - handshake_cache 启动主动预热 (消除冷启动窗口) (2026-07-06)

### security(server): HandshakeCache 服务端启动时主动预热

**背景**: 旧版 HandshakeCache 是**懒预热** —— 首个连接调 get_server_hello 时才
fetch 真实模板. 造成冷启动窗口: 服务端重启后头几个连接明显更慢 (触发/等待 fetch)
或拿到 fallback. GFW 探针在重启窗口打过来能捕获这个时序异常, 识别差别对待.

**修复**:
- 新增 `handshake_cache::prewarm(camouflage_host)`: 抢先拉真实模板填充 cache +
  启动 30min 刷新任务.
- `mirage_server::start_server` 在 **accept loop 之前 await prewarm** —— 首个连接
  到来时 cache 已就绪, 无冷启动窗口.
- camouflage 不可达时 prewarm 最多阻塞 ~5s (fetch 内建超时) 后放行, cache 留空由
  懒路径在首连接兜底, 不长期挂起启动.

### refactor: 去重 warmup 逻辑

抽出 `fetch_batch` (并发拉 5 模板) + `spawn_refresh_task` (幂等, REFRESH_SPAWNED
守卫全局只一个刷新任务) + `cache()` helper. prewarm 与懒路径共用, 消除原
get_server_hello 里内联重复的 fetch-loop + refresh-spawn.

### 影响面

- 仅服务端; 启动多 ~1 RTT (camouflage 可达时) 或 ~5s (不可达时) 换取无冷启动窗口
- 非破坏性, 无协议/配置变化. 懒预热路径保留作兜底

## [v0.4.5-alpha.14] - fallback 合成 ServerHello 质量提升 (2026-07-06)

### fix(crypto): handshake_cache fallback 合成模板结构合法化

**背景**: camouflage_host 从启动起不可达时, get_server_hello 回落
`fallback_server_hello` 合成模板. 旧版有三处破绽:
- **key_share 畸形**: `0033 0004 001d 0017` 声明 X25519 key 长 23B 但后面 0 字节
  → 真实 TLS 解析直接报错
- **加密 flight 仅 21B**: 真实 TLS 1.3 的 EncryptedExtensions+Certificate+
  CertVerify+Finished flight 约 2-5KB (证书链主导), 21B 一眼假
- **cipher 硬编码 0x1301**: 不看 ClientHello 是否提供

**修复**:
- key_share 改合法: `0033 0024 001d 0020` + 真实 32B X25519 随机公钥
- `pick_cipher`: 从 ClientHello 解析并选客户端**确实提供**的 TLS 1.3 cipher
  (偏好 AES256>AES128>ChaCha)
- 加密 flight 改 ~2.8-4.2KB 随机 (单条 ApplicationData record), 模拟真实证书
  flight 尺寸

### ⚠️ 根本限制 (诚实声明)

fallback 无真实后端, 无法产出有效证书/CertVerify/Finished. 完成完整握手的**深度
探针必然识破** (推导密钥解密加密 flight → MAC 失败). 本次改进只骗过被动观测 +
浅层探针 (只读 ServerHello 不完成握手). **真正的解**: 保持 camouflage 可达 /
多域名备份 —— fallback 是最后回落, 不是主防线.

### test

新增 handshake_cache 单元测试: pick_cipher 从提供列表选中 / fallback ServerHello
结构合法 (key_share X25519 32B、supported_versions TLS1.3、flight 尺寸、长度自洽).

## [v0.4.5-alpha.13] - auth-succ/fail 时序对齐 (消除差别对待侧信道) (2026-07-06)

### security(server): auth-succ 注入匹配延迟消除时序侧信道

**背景**: camouflage 系列最后一个时序侧信道.
- auth-**成功** (真实用户): 本地缓存模板回放, 首字节 ~0-1ms
- auth-**失败** (探针): 预热池转发到 camouflage_host, 首字节 ~1 RTT

真实服务器对所有连接延迟一致. Mirage 对认证/未认证**差别对待** (快/慢) → GFW
关联"真实用户秒回、我的探针慢回" → 识破服务器区别对待 = 暴露 Reality 式代理.

**为何只能延后 auth-succ**: auth-fail 无法变快 —— 探针要完成**真实 TLS 握手**,
必须转发到真站 (回放缓存模板过不了探针的真实 TLS 校验, 见 alpha.11 的教训). 所以
在 auth-succ 注入等量延迟, 使两路时序一致.

**实现**:
- `CamouflagePool`: 补给连接时测 TCP 3-way 耗时 (≈1 网络 RTT ≈ auth-fail 转发
  延迟), EWMA 平滑 (1/8 新样本) 存入 `rtt_us` atomic, 上限 1s 防毛刺.
- `handshake.rs` auth-succ: 发模板前 `sleep(rtt × [75%,125%])`. ±25% 抖动模拟
  网络方差 (固定延迟太规整反成特征).
- rtt=0 (camouflage 未测到/不可达) 时不注入, 不影响降级路径.

**代价**: 每次 tunnel build 服务端多 ~1 RTT. WarmPool 客户端预建吸收, **用户
无感** (池里有现成 tunnel).

**残余** (v2): 注入用均匀 ±25% 抖动, 真实网络抖动是右偏分布. 深度分析抖动分布
形状理论上可区分, 但需海量样本 + 分布分析, 远超当前 GFW 能力. 一阶信号 (均值差)
已消除.

### 部署建议

即使有时序对齐, 仍建议 camouflage_host 选**网络就近** (同区域/同 CDN 回源) 的站,
让 auth-fail 转发的绝对延迟本身就小 —— 对齐是兜底, 就近是根本.

## [v0.4.5-alpha.12] - CamouflagePool 死连接检测 (探针一致性硬化) (2026-07-05)

### fix(server): camouflage 预热池探活 + 转发三级降级

**背景**: CamouflagePool (alpha.7) 预热的 TCP 连接可能被 camouflage_host 的 idle
timeout 提前关闭 (FIN/RST). 之前 acquire 直接交出, 转发写入立即失败, 探针收到
RST —— 与真实站点行为不一致, 反而暴露 camouflage (GFW 探针做后端一致性检测时可
识别).

**修复**:
- `camouflage_pool.rs::is_alive`: 非阻塞 `try_read` 探活. 未发 ClientHello 的预热
  连接健康态应无可读数据无 EOF → WouldBlock=活; Ok(0)=FIN 死; Ok(n)=意外数据
  不可用; 其他 Err=RST 死.
- `acquire()`: 逐条探活, 跳过并丢弃死连接, 返回首条存活的 (全死则 None).
- `maintain()` 清理: 过期条件加上 `is_alive`, 主动清死连接不只按 age.
- `camouflage.rs`: 三级降级 + 写失败探测 —— pooled (已探活) → 写失败则即时
  connect → 再失败才回落 HandshakeCache 模板. 堵住 acquire 后的微秒级 TOCTOU
  竞态 (拿到时活写入前刚关), 确保探针永远收到真实站点响应或干净降级, 不会收到
  死连接的 RST.

### 影响面

- 仅服务端 auth-fail (探针) 路径; 正常认证/数据转发不受影响
- 非破坏性, 无协议/配置变化

## [v0.4.5-alpha.11] - TLS 指纹 byte-exact 重写为真实 Chromium 150 (2026-07-05)

### ⚠️ 破坏性变更: client + server 必须同步升级

ClientHello 结构大改 (~550B → ~1786B). 无协议帧格式变化 (session_id token 机制
不变), 但强烈建议成对升级以保持行为一致.

### security(crypto): tls_raw.rs 重写 —— 旧三浏览器指纹全是 2019 年老货

**审计发现** (抓真实 Edge 150.0.4078 / Chrome 150.0.7871 字节 + JA4 交叉验证):
旧 build_chrome/firefox/safari 的 JA3/JA4 匹配不上任何真实浏览器 —— Chrome 缺
ChaCha20 (cca9/cca8)、有假 00ff cipher、缺 ML-KEM 后量子 key_share、缺 ECH/ALPS/
cert_compress/SCT, 大小仅 ~550B (真实 Chromium 150 因后量子 key_share 达 1786B).
即旧指纹相当于 Chrome 70, 反而成为**独有可识别特征**, 彻底违背 mimicry 初衷.

**重写为 byte-exact Chromium 150** (Chrome/Edge 同 Chromium, 一份模板通吃):
- 15 cipher (含 cca9/cca8), 删假 00ff
- **X25519MLKEM768 (0x11ec) 后量子 key_share** —— 2024+ Chromium 默认. ML-KEM-768
  ek 按 FIPS 203 生成合法系数 (768 系数取 [0,q=3329), 12-bit Kyber 打包), 通过真实
  服务器模数校验 (随机字节会被 illegal_parameter 拒绝). 每连接新生成避免固定 key
  成指纹.
- ECH GREASE (fe0d 250B) / ALPS (44cd) / cert_compress brotli (001b) / SCT (0012)
- 扩展中段每连接 Fisher-Yates 随机洗牌 (复刻 Chrome 110+), 首尾 GREASE 书挡且
  保证两值不同 (撞值会产生重复扩展 → 服务器拒绝)
- 动态: client_random / session_id (Poly1305 token) / SNI / key_share 公钥 /
  ECH enc / 各 GREASE 每连接随机

**验证**: 生成的 ClientHello JA4 = `t13d1516h2_8daaf6152771_806a8c22fdea`, 与真实
Chromium 150 完全一致; 实测被 cloudflare 等真实 TLS 服务器接受 (回 ServerHello).

### fix(crypto): handshake_cache fetch 校验首记录 0x16, 防 alert 毒化缓存

`fetch_real_server_hello` 之前不校验对端响应类型, 若 camouflage_host 拒绝
ClientHello 回 Alert (0x15), 会把 alert 当 ServerHello 模板缓存 → 所有客户端收到
alert 握手全挂. 现在首记录非 0x16 (Handshake) 即返回 Err → 上层回落
fallback_server_hello. (此 bug 由上面 ClientHello 变大偶发暴露, 属既有隐患根治.)

### test: 新增 tests/test_tls_fingerprint.rs

锁定 Chromium 150 JA4 决定成分: cipher 集合 / 扩展集合 / 无重复扩展 (200 次随机)
/ ML-KEM key_share 系数合法性 / CH 大小 ~1786B. 防未来改动静默破坏 mimicry.

### 后续 (记录)

- TODO(v2): 增加 Android OkHttp profile (稳定指纹 + SNI 灵活) 做客户端多样性.
- 扩展洗牌已做; GREASE 跨槽关联 (Chrome 确定性派生) 未复刻, 但 JA3/JA4 排除
  GREASE, 不影响指纹, 低优先.

## [v0.4.5-alpha.10] - UNAUTH 限流 IPv6 /64 归一 (逃逸修复) (2026-07-05)

### fix(server): UNAUTH 限流 key IPv6 归一到 /64

**背景**: 握手审计 #4. `handshake.rs` 的 auth-fail 每 IP 限流用完整 `peer_addr.ip()`
(IPv6 128 位) 做 key. 攻击者控制一个 /64 段 (家宽/VPS 常见分配) 可造 2^64 个"独立
IP", 每个用满 100 次, **完全逃逸单 IP 限流**, 把 camouflage 路径打到 GLOBAL_UNAUTH
5000 全局上限.

**修法**: 新增 `rate_limit_key(ip)`:
- IPv4 → 原样 (单地址已是最细粒度)
- IPv6 → 清零低 64 位, 归一到 /64 前缀

同一 /64 段的所有地址共享一个限流计数 → 攻击者一个 /64 只能发 100 次 auth-fail.
`IpSlotGuard` 持有归一后的 IP, Drop 时递减同一 key, 计数一致. 日志仍打印完整
`peer_addr` (定位真实来源不受影响).

/64 是 IPv6 最小终端分配单位 (RFC 6177), 按 /64 归一既拦得住段内洪泛, 又不会误伤
不同真实用户 (不同用户在不同 /64).

### 影响面

- 仅服务端 auth-fail 限流路径; 正常认证/客户端不受影响
- 非破坏性, 无协议/配置变化

## [v0.4.5-alpha.9] - 透明代理 fake-IP 本地路由自动管理 (网关拦截修复) (2026-07-04)

### fix(transparent): sk_lookup 网关/客户端拦截静默失效的根因修复

**审计发现**: sk_lookup 只在内核【本地投递路径】的 socket 查找时触发, 而路由
决策发生在它之前 (`ip_route_input` → `ip_local_deliver` vs `ip_forward`).
fake-IP (198.18.0.0/15) 在网关/客户端上默认**不是本机地址**:

- **网关转发场景**: LAN 设备发 fake-IP 包到网关 → 内核判定"转发" → 走 ip_forward
  → 绕过本地投递 → **sk_lookup 从不运行** → 包发往默认路由 → fake-IP 不可路由丢弃
- **客户端本机场景**: app connect(fake-IP) → 输出路由走默认 → 不回本地投递 →
  sk_lookup 同样不触发

即透明拦截**静默失效**. 之前若"能用"大概率是测试环境外部/手动加过 local 路由.

**根因**: 缺一条把 fake-IP 段标记为本机可投递的路由. 全仓库 (install.sh /
Rust / systemd / README) 都没有设置它.

### 修法: 自动管理 (`transparent_net.rs` 新增)

fake-IP 透明代理启用时 (`start_transparent` attach sk_lookup 成功后) 自动装:
```
ip route replace local <fakeip_net>/<prefix> dev lo
```
让内核把 fake-IP 段当本机可投递 → 包进 socket 查找路径 → sk_lookup 触发 →
bpf_sk_assign 到 mirage listener. 进程退出 (SIGTERM/ctrl_c) 时 `ip route del`
清理. **用户无感, 跟随 fake-IP 开关生命周期** (dae/sing-box/clash 同款做法).

- `ip route replace` 幂等 (已存在不报错)
- 装失败仅 warn 不 panic (提示需 CAP_NET_ADMIN)
- 退出清理 best-effort (失败无害: fake-IP 不可路由, mirage 停后 DNS 也不再下发)

### 只装严格必需的一条路由

- **不碰 rp_filter**: 它校验的是【源地址】(LAN 客户端合法可达), fake-IP 是目标
  地址, 不受影响 —— 之前审计报告里担心的 rp_filter/martian 实际不触发
- **不碰 ip_forward / NAT**: 那是直连流量转发的网关级配置, 与 sk_lookup 拦截
  无关, 由用户/install.sh 另行负责 (`sysctl net.ipv4.ip_forward=1` +
  `iptables MASQUERADE`)

### 影响面

- 只在透明代理 + fake-IP 启用时生效; SOCKS5/HTTP/Mixed 入站不受影响
- 需要进程有 CAP_NET_ADMIN (透明模式本来就要 root 跑 eBPF attach, 权限已具备)
- 非破坏性, 无协议变化, 无配置迁移

## [v0.4.5-alpha.8] - 直连 DNS 缓存 + IPv4 优先 (国内延迟修复) (2026-07-04)

### perf(proxy): connect_smart 替代裸 TcpStream::connect(域名)

**现网诊断** (客户端 Alpine musl):
```
getent hosts jra.jd.com   → 0.12s  (DNS 解析 120ms)
curl -4 connect            → 0.065s (拿到 IP 后连接快)
IPv6                       → 受限
```

**根因**: musl libc 无内建 DNS 缓存, Alpine 默认无 nscd/systemd-resolved.
`handler.rs` Direct 分支 `TcpStream::connect(域名)` 每连接走一次完整 getaddrinfo
(~120ms, GSLB/CDN 域名更慢). 一个网页 200 子请求, 未缓存域名各 +120ms → 累积
秒级延迟. 透明代理模式下浏览器自己缓存 DNS 所以感觉快, SOCKS5h 模式把域名甩给
mirage 现场解析, 压力堆在连接热路径.

此外 tokio `TcpStream::connect` 顺序试地址无 Happy-Eyeballs, 域名有 AAAA 记录 +
IPv6 受限时会 hang 在 v6 尝试.

### 实现 (`resolver.rs` 新增)

- **DNS 缓存**: 解析结果按 60s TTL 缓存, 重复访问 0 网络开销. 容量上限 8192,
  超限先清过期项, 仍超则整体清空 (有界)
- **IPv4 优先**: 解析结果 stable sort v4 在前, 受限 IPv6 网络不 hang 在 v6
- **每尝试 3s 超时**: 单个坏地址 (如不通的 v6) 不拖垮整体, 快速 fallback 下一个
- **IP 直连短路**: target 本身是 IP 字面量 (如 180.101.49.44:443) 直接连, 不解析
  不缓存, 保持原 6ms 快路径

只改 Direct 分支 (`handler.rs`), Mirage 隧道出站不受影响 (target 域名由服务端解析).

### 60s TTL 权衡

GSLB/CDN (如 *.gslb.qianxun.com) IP 会轮转, 60s 缓存平衡"重复访问加速"与"IP
新鲜度". 家用/网关域名基数下缓存表内存可忽略.

### 未覆盖 (记录)

- 服务端 `tcp_relay` 也 `TcpStream::connect(域名)`, 但服务端通常在机房 DNS 快,
  暂不加缓存. 若未来服务端也慢再补.
- 未做真 Happy-Eyeballs (v4/v6 并发赛跑). 当前"v4 优先 + 每尝试超时"对受限 IPv6
  场景已足够, 且更简单. 若未来遇到 v4 慢 v6 快的场景再升级.

## [v0.4.5-alpha.7] - Mirage 协议握手三项安全强化 (2026-07-04)

### ⚠️ 破坏性变更: 客户端 + 服务端必须同步升级到 alpha.7+

Fake Client Finished tail 尺寸从 63B → 64B (Body 52 → 53). 旧版客户端连接新版
服务端会被 read_exact 卡 5s 超时后 close, 反之亦然. 必须成对升级.

### fix(server): ClientHello 精确 5B header + body 分段读取

**背景**: 老版 `stream.read(&mut vec![0u8; 1024])` 一次性读最多 1024B, 遇到:
- iOS Safari 完整 ECH + Encrypted SNI 扩展 → ClientHello ~1300B
- Chrome 带 4 个 QUIC ALPN + PSK ticket → ~1200B
- 会被截断 → auth 校验虽然能过 (session_id 在前 76B), 但转发到 camouflage_host
  时是**残缺 ClientHello**, 触发对面回 TLS alert, camouflage 路径失败

**修法** (`handshake.rs`):
```rust
let mut header = [0u8; 5];
stream.read_exact(&mut header).await?;
let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
if record_len > 16384 { return; } // RFC 8446 §5.1 硬 cap 2^14
let mut body = vec![0u8; record_len];
stream.read_exact(&mut body).await?;
```

TLS 记录最大合法长度 16384 (2^14), 超出即恶意报文, 静默丢包不给 camouflage
消耗对面连接. `client_random` / `session_id` offset 全部从 `body` 相对偏移
重新推导, 边界更清晰.

### fix(crypto): Fake Client Finished tail body 52 → 53B

**背景**: `build_fake_client_tail()` 假 Finished 密文体固定 52B, 但真实 TLS 1.3
Client Finished (ChaCha20-Poly1305 + SHA-256 HMAC) 加密后 record body 是:
```
4B handshake header + 32B HMAC digest + 1B content_type + 16B AEAD tag = 53B
```

52 → 53 后跟主流浏览器 Client Finished record body 长度分布完全一致, 消除
DPI histogram 潜在识别特征.

### feat(server): CamouflagePool 预热连接池, 消除 auth-fail 分支时序侧信道

**问题**: auth-fail 分支需要 `TcpStream::connect(camouflage_host:443)` 新建 TCP,
1 个 RTT (5-100ms) vs auth-succ 分支的本地模板拷贝 (~0-1ms). GFW 用大量样本
统计首字节返程时间可分类为 mirage 服务器.

**修法** (`camouflage_pool.rs`):
- 后台 task 维护 8 条 pre-warmed TCP 连接到 camouflage_host:443
- 500ms 补给间隔, 10s max_age 淘汰 (camouflage_host 通常 30s idle timeout, 留余量)
- 3s connect 超时, 对面抖动时不 hammer
- auth-fail 时 `pool.acquire()` 抢一条已建 TCP → 无 3-way RTT
- 池空 fallback 到即时 connect (跟老版行为一致)

**残余时序差**: 仍有 1 个 RTT (camouflage_host 回 ServerHello) 无法消除. 完全对齐
需要 auth-succ 分支延迟注入, 权衡后**暂不做** — 会增加合法用户 WarmPool 补给
延迟, 且残余 RTT 差异对 GFW 需要成千上万样本才能识别, 单个用户不足以触发.

### fix(crypto): ReplayCache 满桶 fail-closed (拒绝) 而非 bypass (放行)

**攻击场景**: 老版满桶 (>100k) 时直接 `return true` 放行, 攻击者 DDoS 拉高
认证请求量填桶后, 就能**无限重放**截获的合法 token 直到桶回落到阈值以下.

**修法** (`hello_auth.rs`): 满桶 → `return false` (拒绝). 满桶期间合法 token 也会
被误判重放, 但同时攻击者的 replay 也被拦, 保守安全 > 可用性.

100k 桶 = 60s 内 10 万个不同 token, 正常业务不可能触发, 只有 DDoS 才可能碰到,
拒绝是对的.

### 未修的 (残余风险, 记录):

- **UNAUTH 限流对 IPv6 无效**: `map.entry(peer_addr.ip())` 用完整 IPv6 (128 位) 做
  key, 攻击者控制 /64 段可造 2^64 独立 IP 逃逸. IPv6 应按 /64 或 /48 归一.
  留 alpha.8+ 修.
- **auth-succ 路径残余 1 RTT 时序差**: 见上面 CamouflagePool 段末. 需要 config
  开关 + startup 测 camouflage RTT + auth-succ delay_injection. alpha.8+.
- **客户端 `read_server_handshake` 12s / 1.5s 固定超时**: 客户端行为指纹, GFW
  观察客户端断连时间可识别. 优先级低, 客户端行为不是主要防御面.

## [v0.4.5-alpha.6] - splice idle watchdog 时钟单调化 (NTP 前跳防御) (2026-07-04)

### fix(proxy): ActivityTracker 从 SystemTime 换成 Instant 单调时钟

**背景**: alpha.4 引入 `ActivityTracker` 时用 `SystemTime::now().duration_since(UNIX_EPOCH)`
拿墙钟秒数. `saturating_sub` 已经防了倒流下溢, 但**前跳**没防:

- **VM 启动 RTC 不准 → NTP 突然 +30 分钟同步**: watchdog 计算 `idle_secs =
  now(墙钟) - last_touch(旧墙钟) > 900s`, **所有活跃连接被瞬间误杀**
- **VM 从 suspend 恢复**: 墙钟跳过 suspend 时长, 同样触发误杀 (虽然此场景
  连接可能确实死了, 但决策不该建立在墙钟上)

### 实现

```rust
fn monotonic_secs() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_secs()
}
```

- 首次调用初始化 `ORIGIN = Instant::now()` (进程启动基准)
- 之后所有 `touch()` / `idle_secs()` 都读相对秒数
- Linux 底层 `CLOCK_MONOTONIC` — 免疫 NTP 前后跳

### 副作用 (合理不改)

Linux `CLOCK_MONOTONIC` **不计 suspend 时长** (kernel 4.17+ 明确). VM 从
suspend 恢复后:
- SystemTime 视角: 已过了 20 小时, 连接被认为 idle 20h → 误杀
- Instant 视角: elapsed() 只涨了 suspend 前的相对时间 → 连接被视为"刚活跃过"

后者更合理 — 恢复后用户的第一个请求正常, 之后 15 分钟无活动才被淘汰。若真
需要计入 suspend 时长, kernel 有 `CLOCK_BOOTTIME` 可用, 但 Rust std::Instant
用的是 `CLOCK_MONOTONIC`, 目前 stable API 无法切换, 也无必要。

### 影响面

- 只有 splice_relay 里的 idle watchdog 用 tracker, 无外部 API
- 无配置迁移, 无行为破坏 (只修 NTP 边界)
- 对于 RTC 稳定的机器 (物理服务器 / 校时准确的容器), 表现跟 alpha.4 完全一致

## [v0.4.5-alpha.5] - splice pipe pool + 详细 debug 日志 (2026-07-03)

### perf(proxy): 加 pipe pool 复用, 消除每连接 pipe2()+F_SETPIPE_SZ() syscall

学 dae `control/tcp_copy_linux.go::relaySplicePipePool`:

- `OnceLock<Mutex<VecDeque<Pipe>>>` 静态 pool, 容量 64
- `acquire_pipe()` 先 pop_front, 无则 fallback 到 `Pipe::new()` (含 pipe2 +
  F_SETPIPE_SZ 两次 syscall)
- `release_pipe()` 归池, 池满则 Drop 关 fd, 无上限阻塞
- `PipeGuard` RAII: 出错走 Drop 关 fd; 成功走 `finish()` 归池 (成功路径
  in_pipe 保证为 0, 无残留数据)
- POOL_HITS / POOL_MISSES 全局 atomic, 供 debug 日志读

**收益**: 高频短连接场景 (每连接 2 个 pipe) 从 4 次 pipe 相关 syscall 降到 0.
低频场景无变化 (fallback 到 new 路径). dae 用同样机制, 生产验证过。

### fix(proxy): byte accounting 从函数末尾移到 splice 内部

alpha.4 的 `crate::monitor::add_up(n)` 在 `splice_one_way` 返回 Ok 后统一
调用 — 出错时 partial 字节数丢失。改为每次 `pipe→dst` 成功后立即 `counter(m)`,
出错也保留已传输的 partial:

```rust
async fn splice_one_way(..., counter: fn(u64)) -> io::Result<u64> {
    ...
    counter(m as u64); // 每 chunk 立即上报, 无 buffered 丢失
    ...
}
```

`splice_relay` 传 `crate::monitor::add_up` / `add_down` 函数指针, 类型安全,
无 closure lifetime 复杂度。

### feat(proxy): Direct 分支 debug 日志加详细字段

从

```
Direct splice relay to <target> closed: up=<N>B down=<N>B
```

改成

```
splice open: peer=<addr> target=<host> initial=<N>B connect=<M>ms
             pool_hits=<H> pool_misses=<M>
splice close: peer=<addr> target=<host> up=<N>B down=<N>B relay=<M>ms
              total=<M>ms pool_hits=<H> pool_misses=<M> pool_idle=<L>
splice err: peer=<addr> target=<host> reason=<class> err='<msg>'
            relay=<M>ms total=<M>ms
```

`reason` 分类: `idle_timeout` | `timeout` | `conn_reset` | `conn_aborted` |
`unexpected_eof` | `broken_pipe` | `write_zero` | `other`。

网关运维观察点: peer_addr 定位客户端, pool_hits/misses 看池命中率是否合理,
duration 分布定位慢查询, reason 分布定位问题类型。

### 无 API/config 变化, 向前兼容

pipe pool 完全内部实现, splice_relay 签名不变。debug 日志格式改变但只有
运维人肉观察, 无自动化 parser 依赖。

## [v0.4.5-alpha.4] - splice_relay idle timeout (透明网关场景准备) (2026-07-03)

### feat(proxy): splice_relay 加双向共享 idle timeout

**背景**: alpha.3 上线后 splice_relay 无任何 idle timeout — SOCKS5 客户端本地
场景下 keepalive + 短会话足够, 但**下一阶段计划让 Mirage 承担透明代理网关**
角色, 网关场景下僵尸连接会啃 fd + 内核内存, 需要主动止损. 参考 dae 也有
`relayCore.forceClose()` 靠外层 SetReadDeadline(past) 主动打断.

### 设计

- `ActivityTracker` 一个 `AtomicU64` (epoch 秒), 双向共享
- 每次 `splice()` 成功 (n > 0) 后 `tracker.touch()` — 热路径无锁, 性能可忽略
- `idle_watchdog` 每 30s 检查一次, 双向都静默 > 15 分钟 → 返回 TimedOut
- `splice_relay` 用 `tokio::select!` 包 `try_join!(up, down)` + `watchdog`,
  watchdog 触发时立刻取消双向 futures, sockets 走 Drop, kernel fd 自动释放

### 为什么是"双向共享"而非"每向独立"

若每向独立, HTTP 大文件上传场景 (up 忙, down 静默 20 分钟) 会误杀 down 方向.
双向共享确保**任一方向活跃就整条连接不 idle**, 只有真正双向都死才回收.

### 权衡: 15 分钟阈值

- 传统 SSE 心跳: 30s-5 分钟 → 安全
- WebSocket ping frame: 一般 30s-60s → 安全
- HTTP long-poll: 通常 25-30s → 安全
- 严重卡的 API (罕见 batch 处理 > 15 分钟) → 会被误杀, 但这类 API 本就该
  改设计, 不算合理场景

超时阈值可以未来提到 config, 目前硬编码常量即可.

### 影响面

- Direct 分支的 SOCKS5 客户端场景: 短连接不受影响, 长连接会在 15 分钟静默
  后被强关 (以前会挂到内核 keepalive 2 小时超时)
- 未来透明网关: 直接受益, 网关连接密度高时特别重要
- 无 API 变化, 无配置迁移

### 未做的

- 硬 max_lifetime cap (例如 24h 强制关) — 目前不需要, idle 足够兜底
- 配置化超时阈值 — 硬编码常量, 上生产观察后再决定要不要暴露
- 分方向独立超时 — 前述反例排除

## [v0.4.5-alpha.3] - 直连零拷贝换用 splice(2)+pipe (参考 dae) (2026-07-03)

### fix(proxy): sockmap sk_skb 数据面全部删除, 改 splice(2)+pipe

**背景**: alpha.1 顺序修 + alpha.2 bpf_printk 诊断跑完后, 现网仍然复现 "verdict SK_PASS
4 次但 curl 0 字节". 参考 dae 源码 `control/kern/tproxy.c:178` 官方注释:

> "BPF_PROG_TYPE_SOCK_OPS + BPF_PROG_TYPE_SK_MSG (bpf_msg_redirect_hash) combination
>  has been proven to cause Kernel Panic. We use TC-based redirect instead."

dae 团队在 sk_msg 侧遇到 kernel panic, 明确放弃整套 sockmap redirect 家族; 我们的
sk_skb + `bpf_sk_redirect_hash` 共享同一 sk_psock 底层, 表现是"静默丢包"而不是 panic,
但本质是同类问题, kernel 6.x 上不可靠。

### 换掉的技术方案

dae 数据面真身 = `control/tcp_copy_linux.go::relaySpliceCopyExact`:
- `pipe2(O_CLOEXEC | O_NONBLOCK)` 建 pipe
- `fcntl(F_SETPIPE_SZ, 256KB)` 设 pipe 缓冲
- `splice(src_sock, pipe_w, SPLICE_F_MOVE | MORE | NONBLOCK)` — 从 src socket 搬 page 到 pipe
- `splice(pipe_r, dst_sock, ...)` — 从 pipe 搬 page 到 dst socket
- 无 userspace 中转, kernel 只搬 page 引用, **真正零拷贝**

Mirage 客户端 SOCKS5 场景不需要 dae 的 tc-bpf 路由 (客户端主动 opt-in), 只搬数据面
到 splice 就够了。

### 具体改动

- **删** `src/ebpf/mod.rs::register_splice()` (aya SockHash 一整套)
- **删** `src/ebpf/mod.rs::init()` 里 SkSkb attach + sockmap fd
- **删** `ebpf-src/sockmap.c::mirage_stream_verdict` (SEC sk_skb) + `mirage_sockmap` (SOCKHASH)
  + `mirage_bpf_stats` (PERCPU_ARRAY) + alpha.2 bpf_printk
- **删** `src/proxy/handler.rs::proxy_tcp_target` Direct 分支 alpha.1 的 register_splice
  顺序修 + epoll RDHUP 等待循环 (共 ~90 行)
- **新增** `src/proxy/splice.rs`: `splice_relay(local, target)` 双向 tokio::try_join,
  每方向独立 256KB pipe, `TcpStream::async_io` 处理 EAGAIN 重试
- `EbpfEngine::get_stats()` 保留签名返回 `Ok((0, 0))`, sampler.rs/GUI 图不用改, 显示
  稳定 0 (新架构下 BPF fast-path counter 无语义)

### 保留的 eBPF 功能 (未受影响)

- ✅ `mirage_sockops` + `mirage_rtt_map` + `mirage_target_ips` — Brutal CC 动态速率反馈
- ✅ XDP DNS 加速 (`dns_xdp.c`, `mirage_dns_cache`)
- ✅ 服务端 `sk_lookup` 透明代理 (跟 sockmap redirect 是完全不同的 API)

### 客户端配置

`install.sh` `ebpf_mode: "off"` (alpha.7 起的临时 workaround) 可以在 alpha.3 上手工
测试 OK 后恢复 `"auto"`, 因为 alpha.3 不再依赖 sockmap 数据面, sockops+RTT 是纯反馈,
安全。

### 测试计划

1. cachefly 100MB 下载 (alpha.25 基线 25.8Mbps) — 期望 splice(2) 至少等同
2. `curl -x socks5://127.0.0.1:3180 https://www.baidu.com -o /dev/null -m 30` — 期望
   200 状态码, 非 0 字节, 无 timeout
3. `curl ... https://api.m.jd.com/...` — .cn 直连域名, 期望正常
4. YouTube 4K 播放 — 期望缓冲流畅 (走 Mirage 隧道, 直连路径不影响它)

## [v0.4.5-alpha.2] - eBPF verdict trace_pipe 诊断 (临时调试, 非生产) (2026-07-03)

### debug(ebpf): sockmap.c verdict 加 bpf_printk

alpha.1 顺序修复上线后现网仍复现: `curl -x socks5://... https://baidu.com -m 5`
超时 0 字节. bpftool 读 mirage_bpf_stats 显示 key=0 (SK_PASS) = 4, key=2 (SK_DROP) = 0.
矛盾: verdict fire 且 redirect_hash 声明成功, 但数据一字节都不到 curl.

**加 bpf_printk 定位 cookie/len/ret 真实值**:
```c
bpf_printk("verdict: cookie=%llu len=%u ret=%d", cookie, len, ret);
```

诊断步骤:
1. 客户端 `sudo cat /sys/kernel/debug/tracing/trace_pipe`
2. 另开 shell `curl -x socks5://127.0.0.1:3180 https://www.baidu.com -o /dev/null -m 5`
3. trace_pipe 输出的 cookie 值对比 `eBPF SockMap: spliced local_cookie=X <-> remote_cookie=Y`
   - 如 verdict 里 cookie 完全不匹配 Rust 日志 → cookie 语义错
   - 如匹配但 ret=SK_PASS 但数据不通 → EGRESS 方向反了 (需切 BPF_F_INGRESS)
   - 如 len 为 0 → skb 是空包 (只 TCP 控制帧, ACK 之类)

**警告**: bpf_printk 有 buffer 抢锁 + string table 开销, 每次生产化前 remove.

## [v0.4.5-alpha.1] - eBPF SockMap 零拷贝直连修复 (P0 长期未解 bug 根治) (2026-07-02)

### fix(ebpf): register_splice 顺序竞态修复

**背景**: alpha.7 (2026-06-24) 起 install.sh 客户端默认 `"ebpf_mode":
"off"` 因为发现 SockMap 直连零拷贝转发不工作: `register_splice()` 声
明"activated"但数据永远不流动, 浏览器超时。alpha.7 只是临时禁用整
个 BPF 客户端功能作为 workaround, 真正 root cause 未修. 影响:
- 直连 (.cn 域名) 走用户态 Tokio, 失去零拷贝加速
- 客户端 sockops RTT 反馈不可用, 动态 brutal CC 无法启用
- XDP DNS + sk_lookup 透明代理全部功能被停用

### 根因诊断

`src/proxy/handler.rs::proxy_tcp_target` 的 Direct 分支老顺序:
```
1. target_stream.write_all(&initial_payload)  ← 发到 target
2. (0-N ms 时间窗)                             ← 竞态窗口
3. register_splice(local, target_stream)      ← sk_psock 才安装到 target RX
4. epoll wait EPOLLRDHUP                      ← 只等 close
```

target (小 HTTP 请求场景, 如 .cn 门户站) 通常在 < 1ms 回响应, 响应
到达 target socket RX 队列时 sk_psock 还没安装, 数据被跳过 verdict
拦截. 然后 sk_psock 装好后已经在队列里的这段数据无人读 (handler
仅 epoll wait 不做 recv), 就永久卡在 kernel RX buffer 里. 客户端超
时后连接断开.

### 修复

`src/proxy/handler.rs:270-306` 交换 register_splice 和 write_all 顺序:
```
1. register_splice(local, target_stream)  ← 先装 sk_psock
2. target_stream.write_all(&initial_payload)  ← 用 target TX 路径, sk_psock 不拦
3. epoll wait                              ← target 响应到 RX 时 sk_psock 就位, verdict 立即 redirect
```

**为什么 write_all 在 register_splice 后仍能工作**: sk_skb/stream_verdict
BPF 程序只拦截 RX (received data) 路径, TX (send/write) 完全不受影响.
Tokio 的 `write_all` 走 tcp_sendmsg 直接送 kernel TX buffer, 与
sk_psock 的 RX 拦截正交.

### install.sh: 客户端 config 默认 ebpf_mode 改回 auto

`install.sh:754` 从 `"off"` 改回 `"auto"` (alpha.7 之前的原值). server
仍自动 skip BPF, 只有 client 启用. 新装用户直接享受零拷贝直连.

老用户 (config 里手动 `"ebpf_mode": "off"`) 升级后需要手动改成
`"auto"` 才生效:
```bash
sed -i 's/"ebpf_mode": "off"/"ebpf_mode": "auto"/' /etc/mirage-rs/config_client.json
sudo systemctl restart mirage-rs-client
```

或重跑 `install.sh` 让脚本重新生成 config.

### 影响 (再启用后恢复的功能)

- ★ 直连零拷贝 (Router 命中 direct outbound 时 kernel-side splice)
- sockops RTT_CB 收集 → 动态 brutal CC 速率调节 (客户端出站)
- XDP DNS 高速解析
- sk_lookup 透明代理 (kernel ≥ 5.9)

### 版本序列变化

v0.4.4-alpha (25 个 alpha 版本, 修了海量 bug + IO 性能) → **v0.4.5-alpha.1**
新序列开始, 主题是"eBPF 全栈重启用". 后续 alpha 若稳可能直接发 v0.4.5
stable.

## [v0.4.4-alpha.25] - 撤回 alpha.21 的显式 SO_SNDBUF/SO_RCVBUF (7× 回归元凶) (2026-07-01)

用户实测 alpha.21+ 相比 alpha.20 出现 **7× 吞吐回归** (Cloudflare 15
Mbps → 2 Mbps). 二分定位: alpha.22 已慢, 罪魁在 alpha.21 加的显式
`setsockopt(SO_SNDBUF/SO_RCVBUF = 8MB)`.

### 根因

Linux 上手动 `setsockopt(SO_SNDBUF/SO_RCVBUF)` 会**disable TCP window
auto-tuning**. auto-tune 会根据实际 BDP + 观测丢包动态调节窗口, 是
现代 Linux 的默认 (通常表现最优). 手动固定 8MB 反而在**高丢包链路**
(用户 iperf3 测出 7% 丢包) 造成 bufferbloat:

- 8MB 窗口 → TCP 允许 8MB in-flight
- 高丢包 → 大量重传排队在 8MB buffer 里
- BBR/brutal 都被拖垮, 有效吞吐掉 7×

alpha.20 没有这段代码, kernel auto-tune 智能调节, 因此稳定 15 Mbps.

### 修改

三处 socket 全撤回:
- `src/proxy/mirage_server/mod.rs`: server accept socket (server→client 方向)
- `src/proxy/mirage_server/tcp_relay.rs`: server upstream socket (server←YouTube)
- `src/proxy/pool.rs`: client outbound socket (client←server)

保留 alpha.21-24 的其他改动:
- server 读缓冲 16→64 KB (无副作用)
- alpha.22 header+body 合并 write_all (纯优化)
- alpha.23 CryptoWriter BufWriter + greedy try_read + 撤 mpsc
- alpha.24 BufWriter 容量 68KB 修算

### 教训

"手动置大值 disable auto-tune" 这种"性能优化"在**理论上正确, 实际上
灾难**. Linux TCP auto-tuning 是几十年优化沉淀的成果, 手动覆盖需要
非常精确的针对场景分析, 通用场景一律不动最好.

## [v0.4.4-alpha.24] - BufWriter 容量算错 22B×N 加密开销 (外部审计) (2026-07-01)

### fix(crypto): WRITER_BUF_CAPACITY 65536 → 68 * 1024 (69632)

外部审计精确定位: alpha.23 `WRITER_BUF_CAPACITY = 65536` **漏算了每
帧的 22 字节 AEAD/TLS 封装 overhead**, 满载时 syscall 不聚合.

### 数理推演 (逐位复核 aead.rs 源码)

单帧密文封装:
- 5 字节 TLS Header `[0x17, 0x03, 0x03, len_hi, len_lo]`
- chunk_len 字节明文
- 1 字节 inner content type `0x17` (encrypted with tag)
- 16 字节 Poly1305 tag (append after encrypt)

每帧 overhead: **22 字节**.

### Worst case 演练

上游 `tcp_relay::buf = vec![0u8; 65536]`, greedy 填满 65536 明文
后送 `send_data(65536)`. send_data 内部 chunk size 是 rng 三分桶
(50%=16384, 35%=8192, 15%=4096):

- 4 帧 16KB: 4 × 16406 = 65624 bytes (外部审计的例子)
- 16 帧 4KB (worst): 16 × 4118 = **65888 bytes** (更极端)

老 65536 容量:
- 前 3 帧 16KB 后 buffer 49218 已用
- 第 4 帧 16406 加入: 65624 > 65536 → BufWriter **flush 前 49218 一次
  syscall**, 剩 16406 buffer
- 末尾 `flush()`: 剩 16406 syscall 二次

**满载退化为 2 次 syscall**, 原本设计目标 1 次 syscall 打空.

### 修改

`const WRITER_BUF_CAPACITY: usize = 68 * 1024` (69632 bytes).

覆盖 65888 worst case + 3744 bytes headroom (未来提高 tcp_relay buf
到 65KB+ 也不必再改).

### 自审: 是否其他 send_data 调用点会超 65536

全项目 grep 确认:
- `src/proxy/mirage_server/tcp_relay.rs`: buf 65536 ✓ (主要用例)
- `src/proxy/handler.rs` upload: buf 16384 ✓ 远小
- `src/proxy/udp_relay.rs` (client): 小 UDP 帧 ✓
- `src/proxy/mirage_server/udp_relay.rs`: 小 UDP 包 ✓
- healthcheck / dns / control: 小控制帧 ✓

无其他大 send_data 输入, 68KB BufWriter 全覆盖.

## [v0.4.4-alpha.23] - BufWriter 内嵌 + server 贪婪 try_read + 客户端撤 mpsc (2026-07-01)

外部审计三方向剩余两项落地, 加上 alpha.21 客户端 mpsc 方案的撤回.

### feat(crypto): CryptoWriter 内嵌 tokio::io::BufWriter(64KB)

`src/crypto/aead.rs::CryptoWriter` 内部 `writer: W` 改为
`writer: BufWriter<W>`, 容量 64KB = 4× MAX_RECORD_SIZE.

send_data 处理一次 64KB plaintext 会内部拆 4 帧, 4× `write_all(framed)`
之前直接 4 次 syscall, 现在攒到 BufWriter 里, 末尾 flush() 一次
syscall 送出 64KB.

**关键: caller 契约完全不变**. send_data 尾部保留 flush() 主动 drain
BufWriter, healthcheck / dns / control / handler 所有 caller 全部无
需修改. BufWriter 的收益仅在 send_data 内部多帧写入时体现 (一次
send_data 处理大 plaintext), send_data 一次少 plaintext 时 flush 立即
drain 也不留任何数据.

### feat(server): tcp_relay download 用 try_read 贪婪收割 upstream

alpha.21 加大 read buf 到 64KB 只解决"能装多少", 没解决"每次装到多少":
tokio `read()` 只返回 kernel recv buffer 当前现成的数据, 剩下的等下
一轮 poll. 长 BDP 链路 kernel 里可能连续来了 64KB 但一次读只拿 8KB.

改法: blocking `read` 拿第一片后, 立刻 `try_read` 非阻塞收割 kernel
里剩余数据, 填满 64KB 或 WouldBlock 为止. 一次 `send_data(64KB)` 大
批送出 → CryptoWriter BufWriter 里 4 帧合成 1 syscall.

打破"读一片写一片"串行的碎片化.

### fix(handler): 撤回 alpha.21 的 mpsc channel 批量方案

外部审计明确指出: alpha.21 的 `mpsc::channel(32)` + producer/consumer
+ `try_recv` 攒 batch, 实际上被 tokio 抢占调度 立刻唤醒 consumer,
`try_recv` 大多找不到后续帧, 批量失效, 往往还是一帧一写.

alpha.23 撤回改回直连 `recv_data → write_all` 一对一 pattern. 简洁
+ 分析师验证无副作用. 真正的批量优化在服务端 CryptoWriter BufWriter
和 tcp_relay try_read 两处. 客户端接收侧因 CryptoReader 的 read_exact
语义无法安全加 try_recv (中途取消会丢帧半读), 保持一对一最稳.

### 综合预期

alpha.21 三方向 + alpha.22 concat + alpha.23 三处 联合起来:
- 服务端 syscall 数量: 每 64KB 从 9 次 (2 write + 1 flush × 3 帧) →
  1 次 (BufWriter 攒 3 帧 + flush drain)
- 服务端 read syscall 数量: 每 burst 从 4 次 (4 个 read) → 1 次
  (1 read + 3 try_read 非阻塞)
- 客户端复杂度: 撤 mpsc 后代码更简洁, 少 1 个 tokio task 少 1 个
  channel, 少内存占用

期望 rwnd_limited 从 alpha.22 的中间值 → 接近 POC 的 <5%.

## [v0.4.4-alpha.22] - CryptoWriter 单次 write_all 消除 3× syscall 碎片化 (2026-07-01)

外部审计指出核心 IO 瓶颈: `CryptoWriter::send_data` **每帧两次
`write_all` + `flush`**, 在 `TCP_NODELAY=on` 下 kernel 每次 `write_all`
都触发独立 segment 发送, 网络流量严重碎片化 (5B header + N KB body
分成两个 packet 各带 40B TCP header + IP header, per-byte 开销爆炸).

### 修改

- `CryptoWriter` 加 `framed: Vec<u8>` (预分配) 作出线组帧临时区
- `send_data` 每帧构造 `framed = [5B header, encrypted_body]`, 一次
  `write_all` 送出. Header 不再单独 `write_all`
- `send_close_notify` 同样合并 (但保留 flush, 因为终态需要立即刷网络层)

### 效果

单帧 syscall 数: `2× write_all + flush` → `1× write_all + flush`.
combined with TCP_NODELAY: kernel 每帧发一个 segment (16 KB), 而不是
两个 (5 B + 16 KB), 减少 TCP/IP header 开销, 提高 payload 占比.

### 未完成的分析师建议 (留 alpha.23)

分析师还提出:
- **方向一 Part 2**: 用 `tokio::io::BufWriter(64KB)` 内嵌 CryptoWriter,
  多帧写入自动聚合为一次 syscall (需重构 send_data flush 策略)
- **方向二**: 服务端 tcp_relay + 客户端 handler 用 `try_read` 贪婪收割
  kernel recv buffer 数据攒到 64KB 再一次 send. 打破"读一帧就等一帧"
  串行 (alpha.21 的 mpsc channel 方案分析师指出被 Tokio 调度器立即
  唤醒 consumer 导致批量失效)

先测本版单点改动效果, 再决定 alpha.23 深度重构范围.

## [v0.4.4-alpha.21] - IO 大缓冲 + producer/consumer 批量 (rwnd_limited 67% → 期望 <10%) (2026-07-01)

用户实测发现: 客户端 tcp 长连接 `rwnd_limited 67%` 卡住, brutal 有力
使不出. POC 版本同链路只有 2-5% rwnd_limited. 三方向系统性改造:

### 方向 1: server upstream 读缓冲 16KB → 64KB

`src/proxy/mirage_server/tcp_relay.rs:98`:
- 老 `let mut buf = [0u8; 16384];` — 单次 syscall 只搬 16KB
- 新 `let mut buf = vec![0u8; 65536];` — 一次搬 4× 数据, 减少 poll cycle 开销

用 vec! 而非 [_;N] 数组: tokio task 栈不大, 64KB 大对象放堆上更稳.

### 方向 3: 显式设 SO_SNDBUF / SO_RCVBUF = 8MB (三处 socket)

老代码只在 client outbound 设了 SO_SNDBUF=4MB, 其他 socket 完全靠
kernel auto-tune. Auto-tune 有慢启动, 长 BDP (200ms × 40Mbps ≈ 1MB)
链路起手 buffer 太小 → advertised window 撑不开 → rwnd_limited.

三处补 setsockopt (全 8MB):
1. **`src/proxy/mirage_server/mod.rs`** accept socket: SO_SNDBUF +
   SO_RCVBUF — server→client 视频下载主方向
2. **`src/proxy/mirage_server/tcp_relay.rs`** upstream socket:
   SO_SNDBUF + SO_RCVBUF — server 从 YouTube 等上游拉数据方向
3. **`src/proxy/pool.rs`** client outbound socket: SO_SNDBUF 从 4MB 抬到
   8MB, 新增 SO_RCVBUF = 8MB — server → client 视频下载客户端接收方向

8MB 匹配 install.sh `optimize_sysctl` 已经设的 `net.core.{rmem,wmem}_max
= 8388608`. kernel 内部会 clamp 到 cap, 代码有 getsockopt 校验实际值,
拿不到时 warn 一次提示用户重跑 install.sh 或手动 sysctl.

### 方向 2: client download 循环 producer/consumer + 64KB batching

`src/proxy/handler.rs` proxy_tcp_target 里 mirage outbound 的 download
分支:

- 老 `loop { recv_data().await → write_all().await }` 串行, 读到 1
  帧就得等 write 完再读下一帧, kernel recv buffer 排空慢
- 新: 单 task 读进 `mpsc::channel(capacity=32)`, consumer 从 channel
  拉多帧攒到 64KB 再一次 write_all

效果: TCP 层面读者持续排空 kernel recv buffer, advertised window 稳定
大. 应用层单次 write 搬 4 倍 payload, per-byte 开销 4× 降。

### 综合效果预期

服务端 ss -tipn 上 `rwnd_limited` 应从 67% → <10%. brutal pacing_rate
真正生效. 追平 Python POC 的应用层吞吐效率. `delivery_rate` 与
`pacing_rate` 比值从 30-40% 升到 90%+.

### 边缘 case + 兜底

- kernel clamp: 检查 getsockopt 返回值, capped 时 warn 一次
- producer panic: `unwrap_or_else(|_| panic!(...))` 静态防御, 实际
  recv_data 只返 Ok/Err 不 panic
- consumer timeout / 客户端断开: drop rx → producer tx.send Err → 循环
  正常退出, tunnel_reader 正确回收

## [v0.4.4-alpha.20] - WarmPool DEBUG 日志加当前状态快照 (2026-07-01)

### feat(pool): DEBUG 日志显示 idle / inflight / 即将过期 tunnel 数

之前的 Manager DEBUG 日志:
```
WarmPool Manager: target 2 → 3 (gets=6, wait=4 [66.7%], expired=0)
```
只在 target 变化时打, 缺当下时刻的池快照. 用户看到 wait_ratio 高时只
能猜: "是 pool 空? 是全在用? 还是全在过期挤波谷?"

改成每周期 (5s) 都打一行:
```
WarmPool: target=10 [idle=8 inflight=2 exp<10s=1] gets=15 wait=0(0.0%) expired=3
WarmPool: target=10→12 [idle=5 inflight=5 exp<10s=1] gets=30 wait=10(33.3%) expired=1
```

新字段:
- `idle`: 队列里现存可用 tunnel 数
- `inflight`: 已被 handler 借走的 tunnel 数 (in_flight AtomicUsize)
- `exp<10s`: 剩余寿命 < 10 秒的 tunnel 数 (即将波谷指示器)

诊断价值:
- wait_ratio 高 + inflight >> pool_size 想扩 pool_size
- wait_ratio 高 + idle 已经满 想查 handler 泄漏 (借走没还)
- wait_ratio 高 + exp<10s 很多 = 波谷, 想加 max_age_sec 减 refresh 频率
- wait_ratio 0 + idle 满 + expired 高 = 过供给, 可以缩 pool_size

只 DEBUG 级别, INFO 用户不受影响. 每 5s 一行, DEBUG 用户 12 行/分.
每周期 queue 遍历 O(pool_size) 微秒级. `saturating_sub` 防 elapsed
> max_age_sec 边界下溢.

## [v0.4.4-alpha.19] - 清理死字段 + README 大更新 (2026-07-01)

### chore(config): 清理 TuningConfig 里两个 dead field

- `decision_cache_max_entries: Option<usize>` — 定义了但**从没被任何代码路径引用**
- `tcp_keepalive: Option<u64>` — 同上, dead field

老用户 config 里如果写了这两个字段, serde 默认忽略未知字段, 不会
break 现有部署. 删掉是为了避免用户以为配了这两个就有效果, 属于 schema
诚实性修正.

### docs(README): 全面更新到 v0.4.4-alpha.18 现状

原 README 大量过时:
- 版本 badge 还是 v0.2.3
- 配置示例用老的 `listen_host` / `gui_listen` 单字段
- brutal 推荐值 "8-10 Mbps 上限 10" 是 alpha.4 时代的错误理解, alpha.10+
  实测正确值应该是"链路带宽 30-50%"
- 缺 install.sh / log_file / 节点 URI 导出 / 卸载 章节
- 缺"版本演进"章节让用户快速把握 alpha 系列变化

改动:
- 版本 badge 改 v0.4.4-alpha
- 装机流程首推 install.sh, 手动部署放次位
- 配置示例改成 install.sh 实际输出的结构 (schema_version + inbounds[]
  + gui 结构化 + tuning.ebpf_mode = "off" + via=proxy 等)
- brutal 章节按 alpha.5-11 苦学出的新哲学重写 (30-50% 链路带宽 /
  跨洲专线可到 150-200%, `ss -tipn` 观察 retrans 决策 rate)
- 加节点 URI 导出/导入 + 卸载章节
- 结尾加 alpha 版本演进表

保持原 README 结构 + Neon Dashboard / eBPF / Alpine 兼容性等章节不动.

## [v0.4.4-alpha.18] - alpha.17 遗留边界修复 (tuning 删除 + update_days=0) (2026-07-01)

外部审计 + 自查发现 alpha.17 方案 C 的两个边界:

### fix(config_watcher): 用户删除整个 tuning 块 (外部审计发现)

`extract_updater_state` 老实现:
```rust
let tuning = config.tuning?;   // ⚠️ 早退 None
```
用户运行中删除整个 `"tuning"` 块 (想放弃 geo) → `config.tuning` 为 None
→ 函数返 None → ConfigWatcher `if let Some(new_updater)` 跳过 update()
→ **updater 继续持有旧快照**, 每 7 天照样悄悄拉 GitHub, 违反用户意图.

修: `match config.tuning` 显式处理 None 分支, 视为空 sources, 返
`Some(UpdaterState{sources: vec![]})`. updater 收到后进入 idle 阻塞
在 `wake.notified()` 上, 不再周期性访问 GitHub.

### fix(pool ecosystem): geo_update_days = 0 tight-loop 防御 (自查发现)

顺着上面思路自查, `Duration::from_secs(update_days as u64 * 86_400)`
在 `update_days = 0` 时变成 `Duration::from_secs(0)`. tokio select! 里
`sleep(Duration::from_secs(0))` 立刻 ready → 循环无 sleep → tight loop
把 CPU 打满 + **每秒往 GitHub 猛拉直接被 IP-ban**.

老代码 (alpha.17 之前) 也有这个隐雷但没触发过, 因为默认值 7 且用户很少
误输 0. alpha.17 加了 wake 之后, sleep(0) 会立刻被 wake 覆盖后立刻醒
的组合 → tight loop 触发概率反而更高.

3 层防御 (belt+suspenders):
- L1 `src/lib.rs` 冷启动: `if d == 0 { warn + clamp 1 }`
- L2 `src/config_watcher.rs::extract_updater_state`: `MIN_UPDATE_DAYS = 1`
- L3 `src/router/geo_updater.rs` 循环: `snap.update_days.max(1)` 防守

3 层里任何一层都足够消除风险, 但也不冗余到伤脑. 未来新增其他 UpdaterState
构造路径不必额外记忆 clamp.

### 自查结论 — TuningConfig 剩下的字段都不构成类似陷阱
- `decision_cache_max_entries` / `tcp_keepalive`: 定义了但从没被用 (dead
  field, 不影响)
- `geodata_dir` / `ebpf_mode`: 非数值, 无 clamp 需求
- `geo_sources`: 空是合法状态 (updater 进 idle wait)

## [v0.4.4-alpha.17] - 外部审计 4 处纰漏修复 (2026-07-01)

外部代码审计发现 4 个真实问题, 全部修:

### fix(router): singbox JSON geosite 分支也不再静默吞错 (纰漏 1)

alpha.14 修 Issue 3 (geo integrity) 时改了 4 处 v2ray .dat load 站点,
**唯独遗漏了 `src/router/mod.rs:282` 的 geosite singbox JSON 分支**.
用户配 `"geosite": ["cn.json"]` 时若文件损坏或缺失, 依然静默跳过, 所
有依赖该 tag 的规则失效. 改成 match + tracing::error! 显式报错.

### fix(pool): WarmPool::get() timeout 分支补 wait_events (纰漏 2)

指标失真 + 反馈算法逻辑倒挂:
- 入口: `total_gets.fetch_add(1)` 一定加
- 队列拿到 tunnel 且等待 > 50ms: `wait_events.fetch_add(1)` 加
- **10s timeout 分支返 Err 时: 之前不加!**

100 请求全饿死超时 → total_gets=100 wait_events=0 → wait_ratio=0.0
→ Manager 判定"供给完美", 不但不扩容还可能触发缩容. 反馈算法在池
饿死时反而告诉自己"没问题". timeout 到这里意味着实际等了 10s 全被
阻塞, 显式计一次修 wait_events 语义.

### fix(lib): IPv6 SOCKS5 URL 加 RFC 3986 [] 包裹 (纰漏 3)

`src/lib.rs:129-130` 拼 socks5:// URL 时不区分 IPv4/IPv6:
```rust
format!("socks5://{}:{}", host, port)
```
用户配 `"listen": "::1"` → URL 变 `socks5://::1:37683` → 多个未包裹
冒号 → reqwest::Proxy::all() InvalidUrl → geo_updater 的 proxy 通
道直接崩. RFC 3986: URL 里 IPv6 主机必须 `[::1]` 包裹. `host.contains(':')
&& !starts_with('[')` 时自动加 `[...]`. 同时 `::` 通配符规范化到 `::1`
(loopback), 跟 `0.0.0.0` → `127.0.0.1` 对齐.

### feat(geo_updater, config_watcher): geo_sources 真正热更新 (纰漏 4, 方案 C)

老架构: `spawn_updater` 只在 `start_proxy` 时基于冷启动配置调一次,
task 内 sources / update_days 是 `move` 进闭包的死值. 后果:
1. 冷启动无 geo → 热改 config 加 geo → updater 永远未 spawn
2. 热改 tuning.geo_sources / geo_update_days → updater 循环用旧值

方案 C (完整热更新):
- 新增 `UpdaterState` (geodata_dir / sources / update_days / proxy_url)
- 新增 `UpdaterHandle { state: Arc<ArcSwap<UpdaterState>>, wake: Arc<Notify> }`
- `spawn_updater(handle)` 每次循环 `state.load_full()` 拿当前快照
- sources 空: 阻塞在 `wake.notified().await` 不空转
- 循环 sleep 用 `select!` 与 wake 争抢, 热改配置 100% ms 级响应
- 冷启动**无条件** spawn updater (不再有 `if !sources.is_empty()` 门)
- `ConfigWatcher` 接 `UpdaterHandle` clone. 文件变化时用
  `extract_updater_state` 重解析 tuning, 调 `handle.update(new)` 一次性
  Arc swap + notify_one. proxy_url 保留旧值 (inbounds 不热更新, 同步无意义)
- 全字段 update 幂等 (不做部分差分, 避免漏字段 bug)

行为对齐 CoreState hot-reload: 用户改 config 秒生效, 无需 restart.

### 自我审计通过项

- 0 编译警告 (default + ebpf feature 都通过)
- 18 tests 全过 (含 pool feedback + time_sync 全套)
- Rust borrow 检查通过 (NLL 保证 arc_swap Guard 生命周期)
- notify_one 语义正确 (permit-based, 顺序无关)

## [v0.4.4-alpha.16] - reload log 显示纠正 + ArcSwap guard 提前释放 (Issue 6 + drop) (2026-07-01)

### fix(config_watcher): reload log 显示真正触发 reload 的路径 (Issue 6)

之前用 `paths.first()` 取事件里第一个路径打日志:
```
INFO Watched path /etc/mirage-rs/geosite/geoip.dat.tmp changed. Attempting hot-reload...
```

但 notify 在 rename 事件里 paths 可能 `.tmp` 在前 `.dat` 在后, 而实际
的 reload 触发预测是 `.dat` (`.tmp` 被 predicate 过滤掉). log 显示的
路径跟真正被认可的路径不一致, 用户可能疑惑"是不是没原子 rename?".

修改 `src/config_watcher.rs::watch_config`:
- `paths.first()` → `paths.iter().find(<same predicate as trigger>)`
- 保证 log 显示的是真正满足 trigger 的 `.dat` 或 config 文件路径

不动 reload 触发逻辑本身, 只改 log 输出。

### perf(handler,dns): ArcSwap guard 提前 `drop()`, 让 hot-reload 后旧 state 立即可回收

3 处 (`src/dns/server.rs`, `src/proxy/handler.rs` 两处) 在提取 `Arc<OutboundNode>`
后立即 `drop(guard)`:

```rust
let leaf = outbound.resolve_leaf();
drop(current_state);  // ← 新增, guard 到此为止
match &*leaf {
    OutboundNode::Mirage { pool, .. } => {
        // 长期占用连接的 await, 此时不再引用旧 CoreState
    }
    ...
}
```

之前 guard 一直活到整个 `handle_client / proxy_tcp_target / DNS 转发`
结束 (几秒到几分钟). 期间 hot-reload swap 新 CoreState 时旧的**内存不
能立即回收**, 内存里存的是"用户所有 activeconnection 都放了 guard 才
能 drop 旧配置".

改后 guard 提取完 leaf 立刻释放, hot-reload 旧 state 内存能马上被 Arc
的 strong_count 降到 0 从而回收. 功能行为完全不变.

Rust NLL 保证 borrow 检查通过: `outbound` 引用在 `resolve_leaf()` 后
就不再使用, lifetime 已结束, `drop(current_state)` 合法.

### 影响
- Issue 6: 纯 log 显示问题, 无运行时行为改变
- drop: hot-reload 场景内存回收更快, 无功能变化
- 编译: 18 tests 全过, default + ebpf feature 都无 warning

## [v0.4.4-alpha.15] - geo_updater 30s 超时 + 空 body 拦截 (2026-07-01)

### fix(geo_updater): 补 alpha.14 审计出的 2 处纰漏

自查 alpha.14 后发现 2 个 alpha.14 引入或没解决的问题:

1. **reqwest client 无 timeout**: `build_client()` 用 `Client::builder().build()`,
   默认 timeout=None. proxy 抽风或服务端出网卡住时 `send()` 无限阻塞,
   fetch_with_fallback 里的 direct 重试永远等不到, updater 整个循环
   卡死. 加 `FETCH_TIMEOUT = 30s` 覆盖 connect + TLS + body 全流程.

2. **`bytes.len() == 0` 也会覆盖旧 .dat**: 服务端返回 200 但 body 空
   (中间 CDN 缓存 miss / 部署过程中的短暂空窗) 时, alpha.14 的
   `do_fetch` 会把 empty 字节写入 tmp 再 rename 覆盖旧 geosite.dat.
   下次 load 就报错, 全部规则失效. 加 `MIN_VALID_BYTES = 1024` 阈值,
   小于这个的 body 判定为异常, 不覆盖旧文件.

真实的 dlc.dat / geoip.dat 都 >= 1 MB, 1 KB 阈值宽松防误伤边缘 case
(理论上没有 legit 场景 < 1 KB).

## [v0.4.4-alpha.14] - log_file / geo 完整性 / geo proxy fallback (Issue 2/3/5) (2026-07-01)

### feat(log): 配置 log_file 字段生效 + log_level 真的读了 (Issue 2)

之前 `log_level` 字段 config 里定义了但**代码 hardcode `Level::DEBUG`**,
用户改 config 完全无效. `log_file` 字段甚至连 schema 都没有, install.sh
建的 /var/log/mirage-rs 目录闲置.

修改:
- `config.rs::Config` 加 `log_file: Option<String>` 字段
- `lib.rs::start_proxy` subscriber 初始化前主动读 config, 取:
  - `log_level` (info/warn/debug/error/trace, 严格 lowercase)
  - `log_file` (可选文件路径)
- 若 log_file 有效: append 打开, 用 `monitor::FileLogger` (Arc<Mutex<File>>
  + Clone + Write) 作 tracing MakeWriter, 同时保留 stdout + GLOBAL_LOGGER
  (GUI 内存 buffer). systemd journalctl 仍能抓 stdout 副本.
- 文件打开失败: eprintln + 降级到 stdout only, 不阻塞启动.
- install.sh: server 和 client config 默认写入
  `"log_file": "${LOG_DIR}/{server,client}.log"`

### fix(router): geo .dat load 失败静默 → error! 显式报错 (Issue 3)

`src/router/mod.rs` 5 处 `if let Ok(domains) = load_geosite_dat(...)` /
`load_geoip_dat` / `load_singbox_json` 静默吞错. 用户 geo 文件损坏时规
则集体消失, 无任何提示. 改成显式 `match` + `tracing::error!` 打出:
- 引用的 tag 名
- 完整文件路径
- 底层错误信息
- 提示 "Rules referencing this tag will match nothing"

方便用户知道"我这规则为啥不生效"是文件问题.

### feat(geo_updater): via=Proxy 失败真 fallback direct + install.sh 默认 via=proxy (Issue 5)

之前:
- install.sh 默认 `"via": "direct"`, 大陆用户 GitHub 直连超时/被墙,
  geo 数据永远拉不到, 路由规则全 fallback 到 default_outbound.
- geo_updater 里 via=Proxy 只在 proxy_url=None 时 fallback direct.
  实际 send/HTTP 失败**不 fallback**, 直接 return Err.

修改:
- `install.sh`: 两处 `"via": "direct"` → `"via": "proxy"`
- `geo_updater::update_one`: 拆成 `do_fetch` + `fetch_with_fallback`.
  via=Proxy 失败时自动重试 Direct 一次, info! 记录 fallback 成功.
  两次都失败 → error! 告知用户 "both proxy and direct fetch failed".

### 升级路径
现有 client 部署重装 (`sudo bash install.sh`) → 新 config 自动写
`log_file` + `via=proxy`. 手动 config 用户:
```json
"log_file": "/var/log/mirage-rs/client.log",
...
"geo_sources": [
  {"name": "geosite", "kind": "geosite", "url": "...", "via": "proxy"},
  {"name": "geoip",   "kind": "geoip",   "url": "...", "via": "proxy"}
]
```

## [v0.4.4-alpha.13] - TIME_SYNC 日志降噪 (Issue 1) (2026-07-01)

### fix(time_sync): |Δ| < 3s 的小抖动降到 DEBUG 级

Issue 1 修复. 之前 `set_offset_from_server_time` 只要 old != offset
就打 INFO, 但客户端系统时钟正常 jitter 通常 ±1s, 每条 WarmPool tunnel
建立都触发一次:

```
INFO TIME_SYNC: offset updated 0s → -1s (Δ -1s) from server...
INFO TIME_SYNC: offset updated -1s → 0s (Δ 1s) from server...
INFO TIME_SYNC: offset updated 0s → -1s (Δ -1s) from server...
```

pool_size=10 时启动就 10 行, 之后每次 tunnel refresh 又来一次, INFO
级别用户被淹没却看不到有意义的时钟事件.

修改 `src/time_sync.rs::set_offset_from_server_time`:
- `SIGNIFICANT_DELTA = 3` 秒阈值
- `|Δ| ≥ 3s`: INFO (真实时钟不同步, 用户需要知道)
- `0 < |Δ| < 3s`: DEBUG "minor drift" (小抖动, 想看细节可以调 log 级)
- `Δ == 0`: DEBUG "offset maintained" (保持原语义)

不改变 offset 存储行为, 7 项 time_sync 单测全过.

## [v0.4.4-alpha.12] - WarmPool 初始 target 修复 (alpha.11 遗漏) (2026-07-01)

### fix(pool): 初始 target 也应用 MIN_TARGET_FLOOR (alpha.11 遗漏)

alpha.11 把 decide_new_target 的缩容底线从 2 提到 10, 但**忘了改初始
化**. 用户实测日志:

```
02:23:43  WarmPool Manager: target 2 → 3 (gets=2, wait=2 [100.0%])
```

初始 target=2 (硬编码), 启动后前 2 个请求就 wait build, decide_new_target
5s 后才发现要扩, 每周期 +1 慢慢爬到 floor=10. 启动前几秒仍然卡.

修改 `src/proxy/pool.rs:331`:
- 之前: `AtomicUsize::new(2)`
- 现在: `AtomicUsize::new(MIN_TARGET_FLOOR.min(cfg.pool_size))`

现在客户端启动瞬间就有 10 (或 pool_size, 取较小者) 条常温 tunnel, 突发
真正无 wait.

## [v0.4.4-alpha.11] - WarmPool 缩容底线 2 → 10 (突发无 wait) (2026-07-01)

### fix(pool): 提高 idle 期最低 tunnel 数, 解决突发并发 66% wait build

用户实测 alpha.10 后发现:

|场景|POC (rate=10 × 多流)|mirage-rs (rate=40 单流)|
|---|---|---|
|YouTube 视频|流畅|流畅但 CPU 更低|
|突发多标签开页|流畅|明显卡顿|

client 日志确认原因:
```
WarmPool Manager: target 2 → 3 (gets=6, wait=4 [66.7%], expired=0)
```

浏览器突发 6 个 SOCKS5 CONNECT 时, adaptive pool 已缩到 target=2, 只
有 2 条 tunnel 现成, 剩 4 条得等 build (770-2000ms 每条握手), **66%
的请求实际排队**. POC 因 pool_size=20 固定不缩, 6 并发时 6 条 tunnel
立刻各分一条, 每条 rate=10 也够 → 用户感受"多流并行"很流畅.

### 修改
`src/proxy/pool.rs::decide_new_target` — 缩容底线从 2 提到 10:
- `const MIN_TARGET_FLOOR: usize = 10;`
- 实际 floor = `MIN_TARGET_FLOOR.min(max_size)`, pool_size < 10 时自动
  降为 max_size (小 pool 场景不会被卡死)

### 效果
- idle 期至少保 10 条常温 tunnel (BDP × 10 × TLS ≈ 5-10 MB RAM, 可接受)
- 常见浏览器最大并发 (Chrome/Firefox 每 host 6-8) 都能立刻分到 tunnel
- 突发 wait_ratio 应从 66% 降到 0-10%
- 高峰后 idle 仍会缩容, 只是不缩到 2 而已 (不影响资源节省的主旨)

### 用户行动
本版无需改 config, 直接部署 alpha.11 即享受. 浏览器多标签开页会明显
不卡, 突发 wait 日志应几乎消失.

未来 (alpha.12+) 可考虑加 tuning.pool_min_floor 配置字段, 让重内存
环境的用户按需调低. 本版先固定 10 观察实测.

## [v0.4.4-alpha.10] - cwnd_gain 20 → 15 跟 POC 对齐 (2026-07-01)

### perf(brutal): cwnd_gain 改回 15, 跟 Python POC 实测一致

alpha.9 砍了 autofallback 后 brutal 真的全程在跑了, 但实测速度仍不
及 Python POC. 全面对比两边 setsockopt 序列发现仅剩两处差异:

|项|POC|Rust alpha.9|备注|
|---|---|---|---|
|brutal cwnd_gain|**15**|20|本版改|
|TCP_NODELAY|未设|set_nodelay(true)|握手期间降低首包延迟, 数据阶段无影响|
|SO_KEEPALIVE|开启|未设|仅死连接检测, 无吞吐影响|

POC `_DEFAULT_CWND_GAIN = 15` 注释写"对齐参考实现". 我在 alpha.5 改成
20 是基于"apernet 内核默认 20"的判断, 但实测 POC 的 15 反而更快.
推测原因: cwnd_gain=2.0× BDP 在高丢包链路上会放大重传成本 — 同时在
途的包多了, 单个丢包会拖累更多窗口前进, 净吞吐反不如 1.5× 紧凑.

修改 (3 处必须同步, 否则 BPF 反馈环会用旧值覆盖):
- `src/proxy/brutal.rs:78`  (set_brutal_rate, accepted socket)
- `src/proxy/brutal.rs:161` (apply_brutal, client outbound)
- `src/proxy/pool.rs:608`   (update_brutal_rate, 动态调节)

不动 NODELAY: 它在 TLS 握手期间是必要的 (小包不被 Nagle 拖延首包延迟).
数据传输阶段, Mirage 应用层 AEAD send 都是大块 (≥ MSS), Nagle 本就不
会缓存它们, NODELAY 设不设没区别. POC 没设只是没人写而已, 不是因为
跟 brutal 冲突.

### alpha.5 → alpha.10 brutal 排错全表 (汇总)

|alpha|改动|结果|
|---|---|---|
|.5|cwnd_gain 15 → 20 (误判 apernet 默认)|无效, 反而是错的|
|.6|加 autofallback (5% 阈值)|本意安全网, 实测误杀 brutal|
|.7|client 关 BPF|跟 brutal 无关, 解 direct outbound 卡死|
|.8|listener 预设算法 (POC 对齐)|关键修复, 让 brutal 真生效|
|.9|砍 autofallback|brutal 全程跑, 不再被切走|
|.10|cwnd_gain 20 → 15 (POC 对齐)|**本版**, 期望追平 POC 速度|

跟 POC 还剩的不影响吞吐的小差异: SO_KEEPALIVE (仅死连接检测). 后续
有需要再加.

## [v0.4.4-alpha.9] - 砍掉 Brutal autofallback, 跟 POC 行为对齐 (2026-06-30)

### fix(brutal): 不再自动从 brutal 切回 BBR

alpha.8 修对了 brutal 应用时机 (listener 预设算法), 实测 brutal 真的
在跑, 但**速度仍达不到 Python POC 水平**. 服务端日志铁证:

```
09:00:17.066  brutal 连接建立, pacing_rate 10 Mbps, cwnd 308
09:00:27.474  WARN Brutal CC unsuitable... retrans 16.3% in 10s window.
              Auto-fallback to BBR.
```

只跑 10 秒, alpha.6 加的 autofallback 监测就因 retrans > 5% 把 brutal
切掉了. 这恰恰违反了 brutal CC 的设计哲学:

> **brutal 的工作原理就是"丢包是噪声, 死磕设定速率, 让上层应用见到稳
> 定吞吐"**. 高 retrans 是 brutal 工作过程中**正常现象**, 不是"不适合"
> 的信号. POC 实测可用就证明这条链路是 brutal-friendly 的, 重传是预期
> 的代价, 净吞吐仍优于 BBR.

修复 (src/proxy/mirage_server/mod.rs:78-93):
- 移除 accept 循环里的 `spawn_fallback_monitor(fd)` 调用
- `set_brutal_rate(fd, rate)` 保留, listener 预设算法名机制不变
- 行为现在 100% 跟 POC 对齐: 设了 brutal_rate_mbps 就硬跑到连接关闭

`spawn_fallback_monitor` 函数本身保留在 brutal.rs (含 TcpInfoExt
struct + getsockopt 包装), 留作未来 `tuning.brutal_autofallback = true`
opt-in 高级选项. 默认不调用, 代码也不删, 因为这套基础设施做对了
(SO_COOKIE 防 fd 复用 / Linux 3.15+ ABI 完整结构), 留着不浪费.

### 用户行动建议
- 不适合 brutal 的链路: 把 config 里 `"brutal_rate_mbps"` 改 0 或删掉
  字段 (server 端会自动 fallback 到系统默认 CC = BBR)
- 适合 brutal 的链路: 默认行为就是对的, 不必动

### alpha.5 → alpha.9 整段 brutal 排错总结

|alpha|改动|结论|
|---|---|---|
|.5|cwnd_gain 15 → 20|对的, 跟 apernet 默认对齐, 保留|
|.6|加 autofallback|本意是安全网, **实际是误杀 brutal**, 本版砍|
|.7|client 关 BPF|跟 brutal 无关, 解 direct outbound 卡死|
|.8|listener 预设算法 (POC 对齐)|关键修复, 让 brutal 真生效|
|.9|砍 autofallback|本版, **正式跟 POC 行为对齐**|

## [v0.4.4-alpha.8] - Brutal CC 应用时机修正 (匹配 Python POC) (2026-06-26)

### fix(brutal): listener 上预设算法名, accepted socket 只补速率

跟 Python POC (/opt/claude/mirage/server.py:349-360) 对比发现关键
应用时序差异:

Python POC:
  1. listener socket 上 setsockopt(TCP_CONGESTION, "brutal")
  2. accept → 子 socket 自动继承 brutal 算法名
  3. accepted socket 上仅 setsockopt(TCP_BRUTAL_PARAMS, rate, ...)

Rust (alpha.7 之前):
  1. listener socket 上不设, 用 kernel 默认 CC (bbr/cubic)
  2. accept → 子 socket = bbr
  3. accepted socket 上 setsockopt(TCP_CONGESTION, "brutal") 中途切换
  4. 然后 setsockopt(TCP_BRUTAL_PARAMS, rate, ...)

中途切换 CC 在 Linux 是合法的, 但 brutal kernel 模块的 init/pacing
状态过渡可能不干净 — 子 socket 已 ESTABLISHED, kernel 默认 pacing
路径已激活, 切到 brutal 后 sk_pacing_status 转换 + brutal 自己的
pacer 之间状态可能不一致, 导致实测吞吐塌方. POC 子 socket 从 SYN-ACK
起就在 brutal 算法下, kernel 状态干净, 跑得很顺.

修复 (src/proxy/brutal.rs + mirage_server/mod.rs):
- 新增 `set_brutal_on_listener(fd)` — 仅设算法名, 在 bind 后第一次
  accept 前调用一次
- 新增 `set_brutal_rate(fd, rate)` — 仅设 TCP_BRUTAL_PARAMS, 给每个
  accepted socket 用
- 保留旧 `apply_brutal(fd, rate)` 给 pool.rs (客户端出站) — 客户端
  是主动 connect, 无 listener 可继承, 只能在 connect 后 apply

### 验证方法

部署后:
```bash
sudo journalctl -u mirage-server --since "2 min ago" | grep "Brutal CC pre-set"
```
应有一行 "Brutal CC pre-set on listener fd=X (will be inherited by
accepted sockets)".

然后 ss -tipn 看 cwnd 走向 — 跟 POC 在同链路上跑应该数据相近.

cwnd_gain 仍保持 20 (apernet 默认), 不改成 Python 的 15 是因为
alpha.4 (15) 和 alpha.5/6 (20) 实测都慢, 真正瓶颈是算法应用时序,
不是 cwnd_gain 取值.

## [v0.4.4-alpha.7] - eBPF SockMap 直连转发问题临时禁用 (2026-06-26)

### fix(install): 客户端 config 默认 ebpf_mode = "off"

实测发现: 客户端访问 direct outbound 网站 (如 .cn 域名走直连) 时,
日志显示 "eBPF SockMap: spliced ... (Zero-copy bypass activated)",
但浏览器无响应, 5-15s 后超时重连, 周而复始。

根因 (代码层): `src/proxy/handler.rs:258-312` 的 direct outbound 路径
里, `EbpfEngine::register_splice()` 把两个 socket 的 cookie 插入
SockHash, 然后 handler 进入 epoll 等 EPOLLRDHUP, **完全不再 Tokio
读写**。问题:
  1. `register_splice()` 的 Ok() 仅代表 map.insert 成功
  2. 不代表 BPF stream_verdict 程序在数据到达时真能正确转发
  3. 一旦 BPF redirect 静默失败 (cookie 时序、kernel 版本 ABI 差异、
     sk_psock 初始化竞争等), 数据全静默丢, 也不会 fallback 回 Tokio

实测确认: 客户端 config 加 `"tuning": { "ebpf_mode": "off" }` 后
direct 立即正常。

短期方案 (本版): install.sh 客户端 config 默认 `ebpf_mode = "off"`,
让用户开箱即用。
长期方案 (待调研): 根治 SockMap stream_verdict 不可靠转发, 可能需要
在 register_splice 后做"健康探测"才标记 ebpf_spliced = true, 或改成
Tokio + BPF 双路监听 (BPF 接管成功则 Tokio 退出, 否则 BPF 旁路只做
统计)。

### 影响
- 本版客户端不享受 BPF zero-copy direct outbound 加速 (但 direct 走
  Tokio 性能也完全够用, 一般用户感知不到差别)
- BPF sock_ops RTT_CB / XDP DNS 等其他 BPF 功能也被一并停用 (它们都
  在 ebpf_mode 总开关下), 客户端动态 brutal 调节失效。但客户端 brutal
  默认本来就关闭, 影响面 ≈ 0
- 服务端不受影响 (服务端本就 auto-skip BPF)

## [v0.4.4-alpha.6] - Brutal CC 自适应回落 + install.sh 文本修正 (2026-06-25)

### feat(brutal): retrans 率超阈值自动 setsockopt 切回 BBR

alpha.5 把 cwnd_gain 从 15 改到 20 之后实测仍慢, ss -tipn 数据显示问
题不在 cwnd_gain 而在链路本身:

- RTT 162-190ms (跨洲)
- retrans 12-15% (链路真在丢包, 不是噪声)
- pacing_rate 5 Mbps (brutal 在按 config 走), delivery_rate 0.5 Mbps
- BBR 在同一链路上能跑满 5 Mbps 因为它感知到 RTT/loss 主动收敛

brutal CC 的设计哲学 ("丢包是噪声, 死磕速率") 与高丢包链路冲突, 死磕
导致重传放大反而吃光带宽. 这是算法本质, 不是 bug.

但服务端不能因此就放弃 brutal — 高 RTT 低丢包的跨洲专线场景 brutal
仍然胜 BBR. 取舍解法: **保留默认开启, 同时跑运行时自适应监测**.

实现 (src/proxy/brutal.rs::spawn_fallback_monitor):
- 每条 brutal-enabled accept socket 起一个轻量 tokio task
- 每 10s 调 getsockopt(TCP_INFO) 读 total_retrans / segs_out
- 单窗口 retrans > 5% 且 segs > 500 (流量足够判断) → setsockopt
  TCP_CONGESTION=bbr 立即切走, log warn 解释原因
- 连续 6 个窗口正常 (1 分钟) 认为链路稳定, 停止监测省 CPU
- 最长 3 分钟无定论也停止
- 用 SO_COOKIE 防 fd 复用错认 (socket 关闭后 fd 可能立即被新连接拿
  到, 仅靠 fd 监测会误改无关 socket)

libc 0.2.186 的 tcp_info 只到 tcpi_total_retrans, 没暴露 segs_out
等 Linux 3.15+ 字段. 自定义 TcpInfoExt 完整 struct (144 字节,
segs_out offset 136, 匹配 Linux upstream ABI), getsockopt 长度匹配,
老内核场景下尾部字段保 0, MIN_SEGS_PER_WINDOW 阈值自然兜底, 安全
降级不需特殊处理.

### fix(install): 误导的 brutal_rate 建议值

旧文本推荐 8-10 Mbps/单连接, 实际是给 100M/1G 链路设的过保守值,
单流 YouTube 直接被 cap. 新文本基于"链路带宽 30-50%"建议, 100M
出口 → 30-50 Mbps, 1G → 300-500. 自适应 fallback 兜底, 设过头
也不会比 BBR 差.

### 升级影响
- 服务端无需手改 config, 重启即享受自适应 brutal
- 用户在不合适的链路 (跨洲 CDN / 国内移动) 部署也不会比 BBR 慢
- 高 RTT 低丢包链路 (跨洲专线) brutal 加速依然有效

## [v0.4.4-alpha.5] - Brutal cwnd_gain 修正 (2026-06-25)

### perf(brutal): cwnd_gain 15 → 20 (匹配 apernet 内核默认)

实际部署反馈, 服务端启用 brutal 后 YouTube 等场景下连接速度反而比关
闭 brutal 慢. 7 组 A/B 对照表 (brutal=0/2/8/20/50, pool=1/5/50) 显示:

- pool 越大越慢 (50 > 5 > 1 → 不是 N 流互挤, 因为单视频流只占 1-2 条)
- E (rate=20, pool=5) ≈ F (rate=50, pool=5) — **rate 不是瓶颈**
- 所有 brutal 启用配置都 < 无 brutal (C)

诊断结论: cwnd_gain 是瓶颈. brutal cwnd = BDP × cwnd_gain / 10. 我们之前
代码里硬塞 `CWND_GAIN_X10 = 15` (= 1.5× BDP), 在低 RTT/高带宽链路 (国
内访问海外 CDN 经常 < 50ms) cwnd 偏紧, ACK 还没回 cwnd 就满, 实际吞
吐 < 设定 rate, 表现就是 E ≈ F (都被 cwnd 卡同一上限). apernet/tcp-brutal
内核模块默认是 `CWND_GAIN_DEFAULT 20` (= 2.0× BDP), 我们对齐.

修改:
- `src/proxy/brutal.rs:73`  CWND_GAIN_X10 15 → 20  (静态 apply_brutal)
- `src/proxy/pool.rs:608`   CWND_GAIN_X10 15 → 20  (动态 update_brutal_rate)

两处必须同步, 否则客户端 BPF 反馈 loop (lib.rs:250-318) 跑起来后会用
旧值覆盖. 此 alpha 仅一行实质改动, 待用户验证后再决定是否进一步暴露
为 advanced 可调字段.

## [v0.4.4-alpha.4] - 安装体验 + 版本治理 (2026-06-24)

### feat(install): 节点 URI 导出 / 导入
- 服务端配置完成后询问公网地址, 生成 `mirage://<url-encoded-pwd>@<host>:<port>?sni=<sni>[&brutal=<mbps>]` 单行节点串, 存到 `/etc/mirage-rs/node-export.txt` (chmod 600) 并在终端打印. 装了 `qrencode` 同时出 UTF8 二维码.
- 客户端 `config_client` 启动加 "粘贴 URI 自动填" / "手动输入" 分支. 同机部署 mode 3 时, URI 默认自动填入本机刚生成的, 一回车复用.
- URL 编解码 UTF-8 安全 (中文密码可用), 6 类非法 URI (空 / 错协议 / 缺端口 / 非数字端口 / 空 SNI / 残缺) 全拒. 不支持 `[::1]` 形 IPv6 主机 (regex 限制), 这种走手动模式.

### feat(install): 监听端口占用检测
- 服务端 port + 客户端 inbound_port 接 `ask_port()` (基于 `ss -tlnH`). 占用即 warn + 显示占用进程名, 用户可选 force-continue. `ss` 不可用 (HAVE_SS=0) 自动跳过, 不阻塞流程.

### chore(version): 三层同步 binary 版本信息
- **L1**: `Cargo.toml` 0.2.3 → 0.4.4-alpha.4. 历史欠账 — 该字段从未更新, 5 个 tag 以来 `mirage --version` 一直输出 "0.2.3".
- **L2**: `build.rs` 跑 `git describe --tags --always --dirty` 注入 `MIRAGE_GIT` env, `src/bin/mirage.rs` 用 `concat!(CARGO_PKG_VERSION, " (", MIRAGE_GIT, ")")` 作为 clap version. 现在输出:
  ```
  mirage-rs 0.4.4-alpha.4 (v0.4.4-alpha.4)
  ```
  dev build 自带 `-dirty`. rerun 钩子 watch `.git/HEAD/refs/heads/refs/tags/index`, commit/staged 都触发 rebuild.
- **L3**: `release.yml` 加 sanity check, tag vXYZ 与 Cargo.toml XYZ 不一致 CI 立刻 fail 并提示先 bump. checkout 加 `fetch-depth: 0` 让 git describe 拿全 tag 历史.

### chore(test): 综合 bug 验证脚本 `scripts/test_bugfixes.sh`
- 覆盖 v0.4.4-alpha.x 6 个 bug (pool 缩容锁死 / Geo 启动时序 / TCP 僵尸 / UDP cancel-safety / DJB2 panic / pool 雪崩). 3 种模式: `quick` 全自动 3 个 / `all` 全套需手动配合 / 指定 bug 号. 末尾自动 PASS/FAIL/SKIP 汇总.

### 升级影响
- 无代码层 bug 修复 (alpha.3 已修齐). 本版纯 DX/UX. 已部署 alpha.3 没有 OOM/panic 实战问题的不必急升.
- 升级后 `mirage --version` 会反映真实版本; 之后的 alpha.5/alpha.6 不会再静默输出 alpha.3 hash.

## [v0.4.4-alpha.3] - 2 个隐蔽生产 bug 修复 (2026-06-23)

### Critical Fixes
- **fix(ebpf): DJB2 哈希算法 Rust 溢出 panic (恶意域名远程崩溃)** — `src/ebpf/mod.rs::update_dns_cache` 的 DJB2 哈希 `hash = ((hash << 5) + hash).wrapping_add(b as u64)` 末尾 wrapping 是对的, 但前面的 `+ hash` 是普通加. Rust debug build (含任何启用 `overflow-checks = true` 的 release) 一旦 u64 溢出就 panic. **攻击者可构造超长恶意域名通过 XDP 触发, 精准 panic 用户态管控平面**. 修复: 改为 `(hash << 5).wrapping_add(hash).wrapping_add(b as u64)`, 全部 wrapping 跟 C 端 dns_xdp.c 的 u64 + 截断语义一致.
- **fix(pool): WarmPool.get() 无超时导致雪崩 OOM** — 旧签名 `pub async fn get(&self) -> Tunnel` infallible, 池子空 + builder 反复连接上游失败时只 log + sleep 1s, **永不调用 notify_one**. 每个 pool.get() 死等, 浏览器请求堆积成百上千 → FD 耗尽 → OOM 进程被 OS 强杀. 修复: 改成 `Result<Tunnel>` + 内部 10s `tokio::time::timeout`. 4 个调用点 (handler/dns/healthcheck/udp_relay) 全部更新, Err 时 log + 优雅 return.

### 实际部署影响
v0.4.4-alpha.2 也带这两个 bug:
- DJB2 panic: 配置了 fakeip + XDP 的客户端, 攻击者发恶意域名 XDP 触发崩溃
- pool 雪崩: 客户端上游服务器宕机 / 网络抽风时, 浏览器多个 tab 同时使用代理 → FD 在分钟级别耗尽

强烈建议从任何 v0.4.x 升 alpha.3.

## [v0.4.4-alpha.2] - 4 个生产级 bug 修复 (2026-06-23)

### Critical Fixes
- **fix(pool): WarmPool 空闲期缩容锁死 (资源燃烧)** — `decide_new_target` 的 `total_gets > 0` 守护误把"高峰后回到 idle"的缩容路径禁用. 高峰把 target 涨到 max_size=40 后用户睡觉流量归零 → target 永久钉死 → builder 维持 40 个 idle TLS 连接 → max_age 到期 sweeper 杀 → builder 又建 → 一整夜烧 CPU 握手. `cur_target > 2` 已是 floor 保护, 删守护即可. 删 2 个误测试, 加 3 个新测试 (含 drain-to-floor 回归).
- **fix(watcher): GeoUpdater 与 ConfigWatcher 启动时序空隙** — `spawn_watcher` 只 watch `config_path`, geo_updater 30s 后下载的 .dat 落地不触发 Router 重建, 所有 geosite/geoip 规则 silent no-op → 用户访问全部 fall back 到 `default_outbound`, 必须手动改 config.json 才能修复. 修复: 同时 watch `geodata_dir`, 不存在时主动 `create_dir_all`. 事件过滤只对 config 文件或 `.dat` 文件触发 reload (避免 .tmp 抖动).
- **fix(tcp_relay): 服务端 TCP 转发僵尸任务泄露 (30 分钟资源燃烧)** — `tokio::join!(upload, download)` 在客户端断网时只让 upload 立刻退出, download 阻塞在 `up_read.read()` 等上游响应直到 1800s 超时. 弱网环境频繁闪断重连 → FD + tokio 协程泄露累积 → 耗尽内存. 修复: 两方共享 `Arc<AtomicI32>(upstream_fd)`, 任一方退出 swap -1 并 `libc::shutdown(SHUT_RDWR)` 强制关闭 upstream socket, 另一方 read/write 立即返回 Err 退出. 不用 select!/abort 是为了避免 cancel mid-write 损坏 AEAD 帧 (见下).
- **fix(udp_relay): tokio::select! cancel-safety 导致 AEAD 帧损坏** — UDP relay 的 `tokio::select!(tunnel_uplink, tunnel_downlink)` 一方完成时暴力 drop 另一方, 若 downlink 正在 `writer.send_data` 半截 (TLS 5B header 已发出去, payload 没写完), 之后外层 `send_close_notify` 又写 alert → 客户端拼接半截帧 + alert 触发 AEAD MAC 校验崩, "bad record mac". 修复: 改用 watch 频道做协作式停止信号, 两 task 都 join (不 select!), select! 仅围绕 cancel-safe 的 read 点 (recv_data / rx.recv), AEAD 写在 select! 外永远不被中途打断.

### 实际部署影响
v0.4.4-alpha.1 的 4 个 bug 都已实际部署可触发:
- pool 缩容锁死: 任何启用 brutal + 流量有早晚峰差异的客户端
- geo 启动时序: 任何首次部署 + 配了 geo 规则的客户端 (重启过的也复现)
- tcp 僵尸泄露: 任何服务端在弱网客户端场景下 (移动用户 / WiFi 不稳)
- udp cancel-safety: 任何启用 UDP relay 的部署 (DNS/QUIC 等)

强烈建议从 v0.4.4-alpha.1 升 alpha.2.

## [v0.4.4-alpha.1] - Active BPF Tunnels Dashboard + BPF struct 扩展 (2026-06-22)

### feat(gui): Active BPF Tunnels 表格 + Brutal CC 指示灯
- Neon Dashboard 新增 "Active BPF Tunnels" 面板, 实时展示每条 BPF 跟踪的 TCP tunnel: Remote 地址 / RTT (ms, < 50 绿 / < 150 黄 / > 150 红) / Retrans 重传 / 趋势箭头 (↑↓→, JS 5 点滚动窗口跟前次比 ±10%).
- 行可点击展开详情: cookie 16-hex / cwnd / data_segs (调试视角).
- 1Hz 轮询 `/api/bpf/tunnels`. LRU 淘汰的 cookie 自动从前端历史 Map GC.
- 顶部状态条新增 "Brutal CC: ACTIVE/STATIC" 指示灯 (跟 eBPF ENGINE 并列). ACTIVE = 任一 tunnel `srtt_us > 0` (sock_ops RTT_CB 已生效).

### BPF struct 扩展 (sockmap.c::tcp_state)
- 加 `remote_ip[4]` (IPv4 在 `[0]`, IPv6 全 4 个 u32) + `remote_port` (u16) + `family` (u16). size: 16 → 36 字节.
- Rust `TcpState` 严格对齐, C/Rust offset_of! 实测一致, sizeof 均 36.
- `mirage_sockops` 沿用"ctx 字段全部 prefetch 到 locals"防御写法 (避免 v0.4.0 那个 verifier "modified ctx ptr" 坑). llvm-objdump 字节码确认无 modified ctx ptr 模式.

### API
- `/api/bpf/tunnels` 新增 `remote` 字段: 格式化成 `"192.0.2.5:443"` / `"[2001:db8::1]:443"` / `"?:?"`. IPv4 字节序: 内核 network byte order u32, 小端机加载后 `b0 = raw & 0xff` 即第一个 octet, 验证 1.2.3.4 解码无误.
- `cookie` 字段从 JSON Number 改成 JSON String 序列化, 避开 JS Number 2^53 精度上限 (理论纰漏, 物理不可触发但 belt-and-suspenders).

### 设计权衡声明 (重要)
当前 BPF `target_ips` 白名单仅登记: 客户端 → mirage 服务器 IP / 服务端 ← 客户端 IP. **不跟踪 upstream 业务连接** (github.com / youtube 等). 因此 Active Tunnels 表格里:
- 客户端: 全部 N 行 remote = mirage 服务器 IP (反映 WarmPool 健康度)
- 服务端: 各客户端 IP (反映谁在连接)

想展示业务目标域名需新增"服务端给每个 upstream 连接也注册 target_ips + 反向关联 cookie"那套, 单独立项.

## [v0.4.3-alpha.1] - 多源 Geo + 骨架重构 + 反馈算法 (2026-06-22)

### ⚠️ Breaking Schema Change (alpha 期硬升级, 无向后兼容)
- **`tuning.geosite_url` + `tuning.geoip_url` 已删除**, 改为 `tuning.geo_sources` 数组. 旧 config 启动会被 serde 拒绝 (unknown field). **必须迁移**, 迁移示例见 README "客户端配置示例".

### feat(geo): 多源 Geo 下载 + via=direct/proxy + 自定义命名
- `tuning.geo_sources: [{name, kind, url, via}]` 数组. 每个 source 独立配置:
  - `name`: 文件保存为 `<name>.dat`, 必须在 sources 内唯一 (重复直接 ERROR 不启动).
  - `kind`: `"geosite"` (域名) 或 `"geoip"` (IP CIDR).
  - `via`: `"direct"` (默认) 或 `"proxy"` (走客户端本地 socks/mixed inbound).
- 国内服务器拉 GitHub 受阻时全部设 `"via": "proxy"` 即可走代理出口.
- 配合 `routing.geo_alias` 起短名: `"geo_alias": {"ls": "loyalsoldier.dat"}` → 规则写 `"geosite": ["ls:cn"]` 自动解析.
- 新增 `tuning.geo_update_days` 配置 (默认 7 天).
- `Cargo.toml`: reqwest features 加 `"socks"`.

### refactor: 骨架重构 (严格行为等价, 0 warning)
- **`src/proxy/mirage_server.rs` (470 行 monolith) → 6 个职责单一子模块** (`mod / handshake / camouflage / control / tcp_relay / udp_relay`). 详见 commit 909cf4e.
- **`src/gui/` → `src/api/` 改名 + `mod.rs` (313 行) 拆 9 个文件** (`mod / state / sampler / handlers/{overview,bpf_tunnels,history,logs,proxies,rules}`). 匹配"API 作为独立模块"的设计意向. 详见 commit e0db37c.
- 后续功能演进 (DNS 转发器完善 / 多源 Geo per-source 配置 / 等) 都能在更清晰的模块边界上扩展.

### feat(pool): WarmPool 反馈式弹性算法 (替代 RPS*3+2 开环)
- 旧算法直接由 RPS 推 target, 高 RPS 时 pool 堆积 → 频繁裁剪触发 close_notify 噪音.
- 新算法 AIAD 闭环, 测三个指标 (wait_events / total_gets / expired_unused) 决策扩缩容.
- 不再做硬裁剪, target 只控制 builder 建货节奏, queue 自然到 max_age 被 sweeper 收掉.
- Manager 周期 2s → 5s. 详见 commit e80adb7.

### feat(ebpf): 服务端自动跳过 eBPF + ebpf_mode 三态配置
- 新增 `tuning.ebpf_mode`: `"auto"` (默认, 跟 CLI 子命令走) / `"force"` / `"off"`.
- 服务端跑 BPF 全部子系统都无价值, auto 模式服务端自动跳过. Alpine 服务端不再需要 `CONFIG_CGROUP_BPF` 内核重编. 详见 commit 1a63838.

### docs(brutal): brutal_rate_mbps 设计哲学
- install.sh 加 23 行教育性提示 + 默认 100 → 8 Mbps. README 新增 "brutal_rate_mbps 的设计哲学" 章节 (取值对比表 1G/100M × 8/10/50/100 Mbps).

## [v0.4.2-alpha.1] - 服务端 eBPF 自动跳过 + WarmPool 反馈算法 (2026-06-22)

### feat(pool): WarmPool 反馈式弹性算法
- 旧 `target = RPS*3+2` 开环算法存在"建-裁震荡"问题, 高 RPS 时频繁裁剪触发 close_notify 噪音.
- 新算法基于实际指标 (wait_events / total_gets / expired_unused) 做 AIAD 闭环:
  - `wait_ratio > 0.2` AND target < max → 扩 20% (最少 +1)
  - `wait_ratio == 0` AND `expired ≥ gets/2` AND target > 2 → 缓慢缩 -1
  - 否则维持
- **不再做硬裁剪** (删除旧 `q.len() > target+2` 那段). target 只控制 builder 建货节奏, queue 自然在 max_age 到期被 sweeper 收掉. close_notify 频率大幅下降.
- Manager 周期 2s → 5s (减噪 + 指标聚合更稳).
- decide_new_target 提取为纯函数, 新增 8 个 unit test 覆盖 idle/pressure/clamp/floor/priority/no-traffic 场景. 总测试数 32 → 40.

### feat(ebpf): 服务端自动跳过 eBPF + ebpf_mode 三态配置
- 服务端跑 eBPF 全部子系统都无价值: sockmap splice 要明文 (服务端入站加密), sockops RTT 没人消费, XDP DNS 只对本地应用有意义, sk_lookup 只劫持本地流量. 之前服务端无条件加载浪费内存/CPU, 还卡 Alpine 用户的 CGROUP_BPF 内核要求.
- CLI 子命令 server/client → `is_server` 参数透传到 `start_proxy`. 服务端默认 (auto 模式) 跳过 eBPF.
- 新增 `tuning.ebpf_mode` 三态:
  - `"auto"` (默认): client 启用, server 跳过
  - `"force"`: 任何情况强制加载 (调试)
  - `"off"`: 任何情况不加载
- README Alpine 章节同步: 服务端 stock `linux-lts` / `linux-virt` 内核可直接用, 不再需要重编内核.

### docs(brutal): brutal_rate_mbps 设计哲学
- 用户反馈默认值 100 Mbps 与 Brutal CC 设计理念背道而驰 — Brutal 是为单连接全速设计, WarmPool 并发多条 brutal 连接各自独立打满设定值, 100 配 pool_size=50 实际需求 5 Gbps, 严重过载.
- install.sh 加 23 行教育性提示 + 默认 100 → 8 Mbps + 超 10 Mbps 时 WARN.
- README 新增 "brutal_rate_mbps 的设计哲学" 章节: 含取值对比表 (8/10/50/100 Mbps × 1G/100M 链路).

## [v0.4.1-alpha.2] - Brutal CC 真·能用了 — TCP_BRUTAL_PARAMS opt 号修正 (2026-06-22)

### Critical Fix (REAL root cause)
- **`TCP_BRUTAL_PARAMS` 常量 23 → 23301**. 标准 Linux 的 `23 = TCP_FASTOPEN`, 内核协议栈先吃掉 setsockopt 不让 brutal 模块看到, TCP_FASTOPEN 在 ESTABLISHED 状态直接返 `-EINVAL`. 实测 `apernet/tcp-brutal` 上游源码确认正确值 `23301` (官方就是为避开 Linux 标准 opt 冲突). 修复两处 (`brutal.rs` + `pool.rs` 动态调节循环).
- **`struct BrutalParams` revert 回 `#[repr(C, packed)]`** (12 字节). 上一版 alpha.1 基于第三方误判把它改成 `#[repr(C)]` (16 字节), 实测拿 `brutal.c` 上游源码确认内核 `struct brutal_params { ... } __packed;` 本就是 packed, sizeof=12. Alpha.1 的"对齐修复"方向错了, alpha.2 一起还原.

### 历史诚实声明
- v0.4.0-alpha.1 ~ v0.4.1-alpha.1 任何启用 `brutal_rate_mbps` 的部署都**从未真正生效**, 因为 opt 号撞 TCP_FASTOPEN. 装了 hysteria-tcp-brutal-dkms 也白装. 静默退回 BBR/Cubic. 用户没发现是因为 `install.sh` 默认 `brutal_rate_mbps=0` 没启用过.
- alpha.2 修完之后, brutal CC 才**真正**第一次工作.

## [v0.4.1-alpha.1] - Fix BrutalParams FFI Alignment + Misleading Log Cleanup (2026-06-22)

### Critical Fix — Brutal CC 从未真正生效过
- **`src/proxy/brutal.rs` + `src/proxy/pool.rs`: `#[repr(C, packed)]` → `#[repr(C)]`**.
  Rust 这边 packed 让 `size_of::<BrutalParams>() = 12`, 但内核 apernet/tcp-brutal 模块的裸 C struct 自然 8 字节对齐 (u64 + u32 + 4B 尾部 padding) → `sizeof = 16`. `setsockopt(optlen=12)` 命中内核 `optlen < sizeof(params) → -EINVAL` 校验, 静默回退到 BBR/Cubic.
- 影响: 任何启用了 `brutal_rate_mbps` 的部署都没真正用上 Brutal CC. 装了 hysteria-tcp-brutal-dkms 模块也白装. 之前用户没报 "TCP_BRUTAL_PARAMS failed" 是因为没人真启用过 (install.sh 默认 0).

### Quality / Log Noise
- 服务端 `first_chunk` 阶段的 `close_notify` 错误降级为 DEBUG (这是 WarmPool Manager 弹性裁剪触发的客户端主动优雅关闭, 不是真错).
- 服务端 `first_chunk` 阶段的 `recv_data timed out!` 降级为 DEBUG (idle warmup 60s reap, 是预期清理).
- WarmPool Manager 主动 evict 过期 tunnel (每 2s 扫一次), 配合客户端 max_age 30-50s 不再等服务端 60s reap.
- GUI: `eBPF ENGINE: ONLINE/OFFLINE` 判定从只看 XDP 改成看 sockmap+sockops 加载状态. 服务端不挂 XDP 但有 sockmap, 之前永远 OFFLINE 误导用户.

## [v0.4.0-alpha.3] - Fix Dead Tunnel Hangs (2026-06-21)

### Critical Fix
- **修复 mixed inbound 走代理"无响应、5 分钟后超时"的诡异 bug**: 服务端 `first_chunk` 超时 5s 和客户端 `Tunnel::max_age_sec` 120-180s 严重错位 → pool 经常发出"客户端以为活着、服务端已 reap"的死 tunnel → handler send_data 写本地 TCP buffer 假成功 → tunnel_reader 永远等不到响应 → 300s 后 handler timeout "gracefully closed".
- 修复: 服务端 5s → **60s**, 客户端 max_age 120-180s → **30-50s 随机**. 两个值必须严格 max_age < first_chunk_timeout, 保证 pool 永不发死 tunnel.
- DOS 论证: first_chunk path 在 token + Poly1305 握手通过后才进入, 60s 不构成 unauth 资源放大; unauth 时段仍由 5s `read_exact tail` 把关.

### Refactor / Test
- `src/proxy/brutal.rs` 共用 helper, pool.rs 删 ~50 行重复 setsockopt 代码 (P1-1 自审项).
- `set_offset_from_server_time` 补 7 个 unit test, 覆盖正/负 offset / 边界 86400 / 异常值不冲掉已有合法值 (P1-2 自审项, 测试 25→32).

## [v0.4.0-alpha.2] - Server-side Brutal CC Actually Works (2026-06-21)

### Fix
- **服务端 brutal_rate_mbps 真接通**: 之前 `InboundConfig::MirageServer` 漏声明这个字段, install.sh 模板里填的值被 serde 静默忽略 → 服务端 accept 的 socket 从未设过 brutal CC. TCP_CONGESTION 是 per-socket per-direction 机制, 服务端这一侧决定下载速度, 比客户端 outbound 重要得多, 之前等于完全没用上.
- 新增 `src/proxy/brutal.rs` 共用 helper, mirage_server 在 accept 后 apply_brutal, 启动时 INFO `Brutal CC enabled for downloads (server→client): N Mbps`.
- 客户端 pool.rs 的动态速率调节保持不动, 后续可再迁服务端.

### Required Action
- 服务端 `config_server.json` 的 `mirage_server` inbound 块需要加 `"brutal_rate_mbps": N` (N 为期望的下载上限, Mbps). 0 或缺省 = 不启用 brutal.
- 服务端机器需装 `hysteria-tcp-brutal-dkms` 内核模块. 没装会 WARN 一次但不影响代理功能 (退回 BBR/Cubic).

## [v0.4.0-alpha.1] - In-band Time Sync + GUI BPF Tunnels API (2026-06-21)

### ⚠️ Breaking Protocol Change (v0.3 ↔ v0.4 不兼容)
- v0.4 服务端会在 crypto channel 建立后立即下发一帧 TIME_SYNC `[0x01][0x01][8B u64 BE]`. v0.3 客户端会把它误读为数据 → 必然挂. **两端必须同时升级**.
- v0.4 客户端撞 v0.3 服务端: 优雅降级 — 3s 超时后 INFO 一条 "proceeding with local time", 仍能工作.

### Protocol: In-band Time Sync (替代 NTP/HTTP 探测)
- 服务端 handshake 完成后通过加密 channel 主动下发自己的 Unix 时间, 客户端写入全局 `TIME_OFFSET`. 0 外部依赖 + 0 指纹 + 自动校正漂移.
- 删除 `src/time_sync.rs` 的 NTP/HTTP 探测代码 (~100 行) 和 `start_time_sync` 后台协程.
- 删除 `chrono` 依赖 (仅旧 HTTP Date 解析用过).
- Token 容忍 ±60s → **±10s**; ReplayCache 桶 5×60s=300s → **3×10s=30s** 窗口.

### GUI: BPF Active Tunnels API
- 新增 `/api/bpf/tunnels` endpoint, 返回 mirage_rtt_map 所有活跃 cookie 的 RTT/cwnd/重传/数据段数.
- `/api/overview` 新增 `tunnel_count` + `brutal_cc_active` 字段.
- 服务端 `mirage_server::start_server` accept 时把客户端 IP 登记到 BPF mirage_target_ips 白名单, 否则 RTT_CB 永远不写 map.

### Deployment Fixes
- **BPF ELF 对齐**: `aya::include_bytes_aligned!` 替代 `include_bytes!` (修 deployment "error parsing ELF data" 三处全部覆盖).
- **CI 加固**: release.yml pin `ubuntu-22.04` (锁 glibc 2.35); 全 target BPF 编译硬验证 (file/readelf/size + post-build ELF magic).
- **sockmap.c verifier 拒绝修复**: extract_ip 把 ctx 字段访问前置到直线代码, 避免 clang 分支合并优化产出 "dereference of modified ctx ptr" 模式.

### UX / Quality
- 服务端不下载 25MB geo 数据 (按 routing.rules 是否引用 geosite/geoip 条件化).
- TCP brutal CC 默认关闭, 配置了 `brutal_rate_mbps` 才尝试启用 (消除大多数用户启动时的 WARN 噪音).
- SockOps 失败时输出具体步骤 (program lookup → type cast → load → cgroup attach), 不再用 catch-all WARN 掩盖真因.
- 非 root 跑客户端时 RTT WARN 降级 INFO + 提示 setcap.
- README 加入内核 ≥ 5.10 兼容性矩阵 + Alpine 内核配置章节 (CGROUP_BPF 等).
- install.sh 客户端默认 `mixed` inbound + 监听 `0.0.0.0`.
- 测试 5 → 25 (新增 tests/test_fake_ip.rs + tests/test_sniff.rs).

## [v0.2.3-alpha] - XDP DNS Acceleration & Fine-Grained CC (2026-06-17)

### XDP DNS Acceleration (Zero-Copy Bypass)
- **NIC-Level Interception**: XDP program (`dns_xdp.c`) binds directly to the NIC via `xdp_interface` config. It hashes incoming DNS QNAMEs (DJB2) and checks an eBPF LRU Cache map.
- **Microsecond Fake-IP Response**: On cache hit, the XDP program modifies MAC/IP/UDP headers and directly injects the Fake-IP answer into the packet via `bpf_xdp_adjust_tail`, calling `XDP_TX` to return the response instantly without traversing the kernel network stack.
- **Decoupled Cache Sync**: XdpEngine has an independent mutex, isolating DNS cache updates from the EbpfEngine's hot paths (sk_skb / sockops / rtt polling). `EbpfEngine` and `XdpEngine` mutexes have been fully decoupled.
- **Fallback Resilience**: Attaches in `DRV_MODE` (native) and gracefully falls back to `SKB_MODE` (generic) for incompatible interfaces (e.g., virtio_net).

### Congestion Control Enhancements
- **Cumulative Loss Rate Mitigation**: Adjusted initial polling of `data_segs_out` with a `u64::MAX` sentinel value to prevent phantom TCP slow-start spikes from triggering unwarranted congestion avoidance drops.
- **Refined Triggers**: Brutal CC congestion mode now exclusively trips when actual packet loss occurs (`loss_rate > 1%`) or significant queuing delay arises (`RTT > 1.5× base`).
- **Configuration Clarity**: `brutal_rate_bps` has been semantically corrected to `brutal_rate_bytes_per_sec` (inclusive of serde alias for backward compatibility).
- **Automated Reproducibility**: `build.rs` natively tracks and compiles `dns_xdp.c` alongside existing map tools.

## [0.3.0-alpha] - 2026-06-18
### ⚠️ Breaking Changes
- `brutal_rate_bps` 和 `brutal_rate_bytes_per_sec` 字段已**移除**。请改用 `brutal_rate_mbps`（单位：Mbps，例如 8 Mbps 配 `"brutal_rate_mbps": 8`）。v0.2.x 配置文件若包含旧字段名将被静默忽略，这会导致 Brutal CC 失效，请务必手动迁移！

### New Features
- **eBPF Transparent Proxy**: Implemented native `sk_lookup` based transparent proxy for kernels >= 5.9.
- **Protocol Sniffing**: TLS SNI and HTTP Host extraction with 2s timeout from transparently hijacked TCP streams without consuming the byte stream.
- **Transparent Inbound**: Added `Transparent` inbound config type that intercepts traffic targeting `fake-ip` blocks directly from the kernel network stack to the user space router.

## [v0.2.2-alpha] - True BDP + Active Tunnel Rate Adjustment (2026-06-17)

### Network-Reactive Brutal CC v2
- **Active Tunnel Brutal Rate Update**: pool maintains `active_fds: HashSet<i32>` of in-flight Pyreality tunnels. RTT-driven dynamic rate adjustment now safely updates **both idle and active tunnels** via batched `spawn_blocking` setsockopt, completely free of RAII-violating async locks to prevent cross-process FD leaks during task aborts.
- **BDP-Derived Congestion Backoff**: dynamic rate correctly uses `cwnd × MSS / RTT` (true BDP estimation in `bytes/sec`) when congestion is detected (RTT > 1.5× base or retrans delta > 0); smooth multiplicative-increase recovery is utilized otherwise.
- **Retransmission-Triggered Backoff**: `total_retrans` increment between polls now flawlessly triggers congestion mode independently of RTT.

## [v0.2.1-alpha] - Network-Reactive Brutal CC (2026-06-17)

### Network-Reactive Brutal CC
- **BPF SOCK_OPS RTT_CB Real-Time Monitoring**: Per-connection SRTT/cwnd/retrans captured via `BPF_SOCK_OPS_RTT_CB_FLAG` in kernel hot path.
- **Dynamic Brutal Rate Adjustment**: User-configurable `brutal_base_rtt_ms` per outbound; pool's idle tunnels dynamically update their TCP_BRUTAL_PARAMS via spawn_blocking when RTT changes significantly, enabling dynamic BDP calculation.
- **IPv4 & IPv6 Sockops Support**: Target IPs elegantly handled with unified family tags in eBPF memory maps.
- **Cgroup Self-Attach Isolation**: Reads `/proc/self/cgroup` to bind `sockops` exclusively to the proxy's own cgroup, preventing system-wide TCP noise and increasing polling speed.

### Known Limitations (v0.2.1)
- Dynamic Brutal rate update currently only applies to idle/new tunnels in the pool; active tunnels keep their initial rate until reconnect.
- Default `brutal_base_rtt_ms` assumes same-city deployment (fallback 50ms); transcontinental nodes should be configured explicitly.

---

## [v0.1.0] - First Official Release (2026-06-15)

### Core Features
- **Pyreality Protocol Implementation**: Fully implemented the Pyreality AEAD protocol with advanced stealth mechanisms (`hello_auth`, timestamp anti-replay, hidden length tags).
- **WarmPool TCP Connection Pool**: Elastic auto-scaling connection pool with SYN-stagger anti-fingerprinting and per-tunnel jitter (120-180s TTL) to prevent thundering-herd reconnect.

### Router Engine (Routing & Diversion)
- **Advanced Conditional Matching**: Added support for advanced logic modes (`mode: "or"`, `mode: "and"`).
- **L2/L3 Routing**: Support for routing via Source MAC Address (`mac`) and Layer-4 Protocol (`protocol: "tcp" | "udp"`).
- **GeoIP / GeoSite Parsing**: High-performance binary parsing for V2Ray `geosite.dat` and `geoip.dat`.
- **Alias Support**: Geodata domain lists now support custom alias naming conventions (e.g., `"geosite:category-ads-all"`).
- **Dynamic Hot-Reloading**: Uses `notify` backend to detect `config.json` changes and swap routing tables instantly via `ArcSwap` without dropping existing TCP streams.

### Web GUI (Built-in Management Panel)
- **Zero Dependency**: The entire frontend SPA (HTML/CSS/JS) is embedded into the Rust binary at compile time via `include_str!`. No external web server needed.
- **Real-Time Traffic Monitor**: Sub-millisecond latency bandwidth monitoring globally tracking upstream and downstream speeds via custom Tokio `AsyncRead` wrapper (`MonitoredReader`).
- **Log Streaming Interface**: Intercepts `tracing` backend logs and exposes them via REST API to a web-based terminal simulator.
- **Node Selection & Status**: Supports parsing `Selector` and `UrlTest` node groups. Fetches and displays median Ping latency dynamically measured by health-check threads.
- **Direct Router Rule Editor**: Web-based raw JSON editor interacting securely with `config.json`, triggering instantaneous engine reloads upon save.

### CI/CD & Build System
- **GitHub Actions Integration**: Cross-compilation scripts established targeting Linux `x86_64` and `aarch64` architectures using `musl` toolchains for standalone static binaries.
- **Cross-Compilation Scripting**: Includes `build_release.sh` using `cross`.

---
## [v0.1.1] - Security & Stability Patch (2026-06-15)

### Security Fixes
- **Slow-loris DDoS Mitigation**: Moved `GLOBAL_UNAUTH` and `IpSlotGuard` rate-limit checks to the very beginning of the unauthenticated connection handler, and enforced a 5-second `timeout` on the fallback `write_all` to prevent zero-window FD exhaustion attacks.
- **CSRF Privilege Escalation Prevention**: Fortified GUI API endpoints by enforcing strict `X-Requested-With: XMLHttpRequest` checks and strictly rejecting requests missing an `Origin` header (unless explicitly identified as CLI tools), closing a critical CSRF vulnerability vector.
- **Constant-Time HMAC Comparison**: Refactored the `poly1305` tag verification in `verify_session_token` to use bitwise XOR accumulation, eliminating theoretical timing attack vectors.

### Stability & Protocol Fixes
- **Double ServerHello Elimination**: Replaced unconditional caching template playback with "Scheme A" (Pure Forwarding). Unauthenticated connections now purely forward the true Apple `ServerHello` from `camouflage_host`, and only fall back to the `HandshakeCache` template if the true host is unreachable. This prevents TLS state-machine violations (unexpected_message RST) when interacting with strict GFW probes.
- **TCP Half-Close Optimization (P2-2)**: Moved `stream.shutdown().await` in `fetch_real_server_hello` to immediately follow the request transmission. This forces the upstream server to send a FIN packet immediately after its response, completely eliminating the 2-second timeout delay previously observed on LAN/loopback environments.
- **TokenReplayCache Optimization**: Replaced `O(N)` bucket removal with `retain()` using a symmetric 300s timestamp sliding window, successfully patching the "backward clock jump" bug. Added `tracing::warn!` logging when bypassing replay checks under extreme DDoS saturation.
- **Telemetry Direction Semantics**: Standardized `is_initiator` tracking in `CryptoReader`/`CryptoWriter` to accurately account for up/down traffic. Documented double-counting behavior on mixed client/server relay nodes.
- **Resource Management**: Implemented `IpSlotGuard` (RAII) to guarantee unauth connection slot cleanup even on sudden task cancellation.
- **Cleanups**: Renamed misleading `BrutalPool` to `WarmPool`. Removed dead `direct_server` config field. Deleted empty Clash API placeholder module.

### Performance & eBPF
- **SIMD Cryptography**: Migrated from RustCrypto `chacha20poly1305` to `ring` for AVX2/SSSE3 hardware acceleration, yielding 2-3x single-core encryption throughput. Also replaced global `rand` lock with `fastrand` thread-local RNG instances.
- **Zero-Copy eBPF Bypass (opt-in)**: eBPF sockmap stream-verdict routing implemented behind `--features ebpf` (kernel ≥ 5.10, default off). Only optimizes Direct outbound paths; Pyreality (encrypted) main flow unaffected. PERCPU_ARRAY stats map, nested epoll(EPOLLRDHUP) for FIN detection, reproducible BPF compilation via `build.rs`.
- **Brutal Congestion Control**: Complete integration of `tcp_brutal` kernel module API (Hysteria2 style). Supports custom `brutal_rate_bps`, explicitly sets `TCP_BRUTAL_PARAMS` (fallback safe via `TCP_CONGESTION` double-verification), and forces 4MB `SO_SNDBUF` with smart `wmem_max` detection.
- **Connection Pool Anti-Thundering-Herd**: Introduced global randomness (Jitter) uniformly distributed between 0-60s on TCP Tunnel TTL expirations to prevent synchronized tunnel teardowns.

*Engineered by Antigravity AI*
