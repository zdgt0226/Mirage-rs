# Mirage macOS 客户端设计手册（v1.0 — 最终定稿版）

> 本文已整合全部产品、架构与视觉决策，并结合 [`Mirage-rs`](../Cargo.toml)（协议基线 `v0.17.12`）与 Mirage-android 源码完成实证核对，作为后续研发的权威规格基线。

---

## 1. 定稿基线总览

| 维度 | 最终结论 |
| :--- | :--- |
| **工程位置** | 位于 `Mirage-rs` 子目录（`crates/mirage-apple/` + `apple/`），直连上游协议栈零漂移 |
| **系统与架构** | **macOS 13 (Ventura)+**，主攻 **Apple Silicon (`aarch64-apple-darwin`)** |
| **签名与分发前提** | **无付费 Apple Developer 账号**（支持本机 Xcode 编译 / Ad-hoc 签名 / 开源 DMG 分发） |
| **核心内核形态** | **嵌入式 Rust 静态库（`libmirage_apple.a`）**，SwiftUI + AppKit 主进程直连，零外部 Sidecar 进程管理成本 |
| **代理与 TUN 路线** | **v0.1**：本地 Mixed HTTP/SOCKS5 + macOS 系统代理（带原子快照回滚）+ 终端一键代理；**v0.2**：轻量特权 Helper + 原生 `utun`（无需付费 NE 证书即可实现全流量 TUN），并保留未来切 `NEPacketTunnelProvider` 的抽象接口 |
| **图形外观方向** | **原生毛玻璃海蓝（Native Translucent Deep Sea）**，纯 SwiftUI + AppKit，延续 Mirage 品牌深海蓝系 |
| **v0.1 最高优先级亮点** | **实时活动连接表 + 点击任意连接直达规则编辑/覆盖 + 路由热重载与单连接即时断开生效** |

---

## 2. 无开发者账号下的架构修正（实证可行方案）

### 2.1 为什么不强绑 `NEPacketTunnelProvider`？
苹果系统硬性要求：`NEPacketTunnelProvider`（无论是 System Extension 还是 App Extension）必须由付费 Apple Developer Program 账号（$99/年）签发 `com.apple.developer.networking.networkextension` Provisioning Profile；免费个人 Apple ID 或 Ad-hoc 签名无法被 macOS 加载。

因此，我们采用 **「吸收 SFM 架构精髓 + 绕开付费 NE 阻塞」** 的务实架构：

```mermaid
flowchart LR
    subgraph App["Mirage.app (SwiftUI + AppKit · Ad-hoc/个人签名直接运行)"]
        Menu["菜单栏毛玻璃 Popover"]
        Win["原生毛玻璃主窗口<br/>(概览 / 节点 / 规则 / 实时连接 / 日志 / 设置)"]
        SysProxy["系统代理管理器<br/>(SCDynamicStore + 快照看门狗)"]
        FFI["libmirage_apple.a<br/>(Rust 嵌入式静态库)"]
        Core["mirage-rs 内核<br/>(Mixed HTTP/SOCKS5 + Router 热重载<br/>+ ConnRegistry + macOS libproc + PFS/QUIC)"]
    end

    subgraph Helper["v0.2 可选: mirage-tun-helper (轻量 root Helper)"]
        Utun["macOS 原生 utun<br/>(无需 NE 付费证书)"]
    end

    Menu & Win <-->|"C ABI / Swift 桥接"| FFI
    FFI --- Core
    SysProxy -.->|"自动接管与异常回滚"| Core
    Utun <-->|"v0.2 TUN 包通道 (UDS)"| FFI
```

1. **v0.1（零密码弹窗、零付费账号、开箱即用）**：
   - 嵌入式 Rust 核心直接启动本地 `Mixed (HTTP + SOCKS5)` 入站（默认 `127.0.0.1:7890`）；
   - Swift 侧通过 `SCDynamicStore` / `networksetup` 接管 macOS 系统代理（自动写入默认 Bypass 列表：`127.0.0.1`、`localhost`、`*.local`、`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）；
   - **防断网双保险**：开启前持久化保存原始代理快照；正常退出、`SIGTERM`/`SIGINT` 退出、休眠切换以及下次冷启动自检时自动清理残留系统代理；
   - 提供「一键复制终端代理命令」（适配 `zsh` / `bash` / `fish`）。
2. **v0.2（零付费账号可真正跑通的增强 TUN）**：
   - 借鉴 Clash Verge / Mihomo Party 成熟方案：独立轻量 `mirage-tun-helper`（首次开启 TUN 时请求一次 macOS 管理员密码注册 `launchd` Daemon），创建原生 `utun`（`com.apple.net.utun_control`）与系统路由，经 UDS 把数据包交给嵌入式 Rust `smoltcp` 引擎，实现**全量 TCP/UDP + Fake-IP + IPv6 透明接管**；
   - Rust 侧 `TunBackend` trait 同时抽象 `UtunSocket` 与 `PacketSource`，未来若购入 Apple Developer 账号或拓展 iOS，**零改动核心代码即可挂接 `NEPacketTunnelProvider`**。

> [!NOTE]
> **分发提示**：无 Developer ID 公证时，本机 Xcode 编译直接运行零阻碍；拷贝给其他 Mac 使用时仅需执行一次 `xattr -dr com.apple.quarantine /Applications/Mirage.app`（开源 macOS 客户端常规流程）。

---

## 3. v0.1 核心亮点深度设计：实时活动连接表 + 点击连接直达规则编辑

这是桌面客户端相比移动端最具生产力的能力，已核查上游源码并制定精确落地路径。

### 3.1 上游 `Mirage-rs` 源码实证与最小增量改造

经核查现行源码：
1. **[`src/monitor.rs`](../src/monitor.rs)** 已经内置了用户态连接登记表 `REGISTRY`（含活跃 `live: HashMap<u64, Arc<ConnInfo>>` 与 300 条最近关闭 `closed: VecDeque<ConnSnapshot>`），已有字段：`id`、`target`（域名:端口或 IP:端口）、`inbound`、`outbound`、`proto`、`process`、`age_ms`、`up`、`down`、`closed`。
   - **需补充的 2 个极小字段**：
     - `matched_rule: Option<String>`（记录命中的具体规则标识/摘要，缺省为 `"default"`）；
     - 每连接取消通道（`tokio::sync::watch`，挂载到 relay 循环，支持**按 `conn_id` 精准秒断单条连接**，也支持按域名/全部一键断开）。
2. **[`src/proxy/proc_lookup.rs`](../src/proxy/proc_lookup.rs)** 目前仅实现了 Linux `/proc/net/tcp{,6}` + `/proc/*/fd` 反查，在 macOS 下会静默返回 `None`。
   - **需补充 macOS 原生实现（`#[cfg(target_os = "macos")]`）**：使用标准系统 `<libproc.h>`（`proc_listpids` + `proc_pidinfo(PROC_PIDLISTFDS)` + `proc_pidfdinfo(PROC_PIDFDSOCKETINFO)` + `proc_pidpath`），复用现有的 `PROC_SCAN_SEM` 并发闸；**查询当前用户发起的本地 loopback 连接无需 root 权限**，可直接拿到精确 App/CLI 进程名（如 `Safari`、`curl`、`git`、`Code`）！
3. **路由热重载（不断开无关连接）**：
   - `CoreState` 已使用 `ArcSwap` 管理路由表，规则保存后原子替换新 `Router`；新连接立刻走新规则，仅对用户勾选的目标连接触发 `cancel_connection(id)`（或同域名连接），体验无感丝滑。

### 3.2 「实时连接表 → 点击规则编辑」完整交互流

```mermaid
flowchart LR
    Table["实时活动连接表<br/>(搜索 / 筛选 / 活跃与已关闭)"] -->|"单击/双击某条连接<br/>或点行尾 [+规则]"| Sheet["毛玻璃右侧抽屉 / Sheet<br/>「连接详情与规则编辑」"]
    Sheet --> HasRule{"当前是否命中<br/>已有自定义规则?"}
    HasRule -->|"是 (命中 Rule #N)"| BranchA["① 直接编辑该命中规则<br/>② 新建更高优先级规则插在 #N 前"]
    HasRule -->|"否 (走默认兜底/Geo)"| BranchB["快捷建规: 一键勾选提取的条件芯片<br/>(根域名 / 精确域名 / IP / 端口 / 进程)"]
    BranchA & BranchB --> Action["选择动作: 代理 / 直连 / 拒绝<br/>☑ 保存后立即断开该连接以生效"]
    Action --> Apply["原子热重载路由表 + 持久化配置<br/>(可选同步断开受影响连接)"]
```

#### 实时连接表字段与操作
- **顶部工具栏**：搜索框（模糊匹配域名、IP、进程名、命中规则）、状态胶囊（`活跃` / `最近关闭` / `全部`）、出站过滤（`全部` / `代理` / `直连` / `拒绝`）、实时统计（`活跃 18 · ↓ 2.1 MB/s ↑ 140 KB/s`）、`断开全部` 按钮。
- **原生 SwiftUI `Table` 列**（等宽数字、支持按速率/流量/时长/目标排序）：
  `状态点` | `目标（域名/IP:端口）` | `进程` | `命中规则` | `出站动作` | `↓ / ↑ 流量` | `时长` | `操作（建规则 / 断开）`
- **高频快捷动作**：
  - **单击行**：右侧展开「连接详情与规则速建」面板（Inspector）；
  - **右键菜单**：一键「对该域名走直连」「对该域名走代理」「拒绝该域名」「编辑命中规则」「复制目标域名」「断开此连接」。

#### 「点击连接 → 规则编辑」抽屉智能预填设计
点击例如一条 `api.assets.example.com:443`（来源进程 `Safari`，当前命中 `Default -> Proxy`）的连接时，编辑抽屉自动生成可一键勾选的条件卡片：
- **智能提取条件芯片**（支持多选组合 `AND` / `OR`，底层 100% 兼容 Android Backup v3 复合规则 Schema）：
  - `☑ 域名后缀：example.com`（智能提取主域，默认推荐勾选）
  - `☐ 精确域名：api.assets.example.com`
  - `☐ 目标端口：443`
  - `☐ 来源进程：Safari`（macOS 独有高频维度）
  - `☐ 目标 IP / 网段`（若目标为 IP 或已解析出目标 IP）
- **若连接已命中某条自定义规则**：顶部高亮显示命中规则卡，支持一键切换「修改原规则」或「在原规则之前插入覆盖规则」（避免新手把新规则加到列表末尾导致永远被旧规则截胡！）。
- **生效控制**：默认勾选 `☑ 保存后断开当前连接（及同目标活跃连接）以立即生效`，点击「保存并应用」后 50ms 内热更新路由，页面刷新立即生效。

---

## 4. 图形外观规范：原生毛玻璃海蓝（Native Translucent Deep Sea）

### 4.1 材质与窗口布局
- **主窗口（默认 `920 × 620 pt`，最小 `760 × 520 pt`）**：
  - 左侧：`NavigationSplitView` + `.ultraThinMaterial` 原生毛玻璃侧边栏，隐藏厚重标题栏（Unified Toolbar），5 个精简导航项：**概览 / 节点 / 实时连接 / 规则 / 日志与设置**；
  - 右侧：纯净画布 + 1px 柔和描边圆角卡片；在「实时连接」页点击任意行时，右侧以原生 `inspector`（macOS 14+）或平滑分栏抽屉（兼容 macOS 13）滑出规则编辑面板，不遮挡连接列表上下文。
- **菜单栏 Popover（`320 × 440 pt`，`.popover` 磨砂玻璃）**：
  - 顶部节点名 + 延迟 + `[↗]` 打开主窗口；
  - 海蓝/翠绿状态大胶囊 + 等宽实时速率；
  - 3 段出站模式胶囊（`规则 / 全局 / 直连`）；
  - 折叠节点速切 + 系统代理开关 + 底部「复制终端代理 / 自检 / 退出」。
- **常驻行为**：支持「关闭主窗口后隐藏 Dock 图标，仅常驻菜单栏」（默认开启，设置可切换）；菜单栏默认仅显示矢量状态图标（防 MacBook Pro 刘海屏裁切），实时速率文字可手动开启。

### 4.2 色彩与排版系统（延续 Mirage 家族视觉）
- **浅色**：画布 `#F5F7FA` · 卡片 `#FFFFFF`（描边 `#E3E7EB`）· 主强调 `#2481CC` · 正常 `#34C759` · 警告 `#D97706` · 错误 `#FF3B30` · 强调浅底 `#E8F2FA`。
- **深色**：画布 `#0B1720`（深海蓝黑）· 卡片 `#152430`（描边 `#2C4A60`）· 主强调 `#2CB5FF` · 正常 `#33C377` · 警告 `#FFB84D` · 错误 `#FF6961` · 强调浅底 `#1B3348`。
- **字体**：正文 `SF Pro` + `PingFang SC`；所有速率、延迟、端口、IP、字节量、时长强制 `.monospacedDigit()`，日志与技术字段使用 `SF Mono`。

### 4.3 「实时连接 + 点击编规则」主窗草图
```text
┌────────────────┬──────────────────────────────────────────┬─────────────────────────┐
│ ● ● ●          │ [🔍 搜索域名/进程/规则] [活跃▾] [全部出站▾] │  规则快速编辑       [✕]  │
├────────────────┼──────────────────────────────────────────┼─────────────────────────┤
│  ◉ 概览        │ 目标               进程    规则   出站  流量│ 目标: api.example.com   │
│  ◎ 节点   (6)  │ ● api.example.com  Safari  默认   代理  1.2M│ 当前命中: 默认策略(代理) │
│▸ ◎ 实时连接(18)│ ● cdn.test.cn      WeChat  CN直连 直连  480K│ ─────────────────────── │
│  ◎ 规则   (12) │ ● github.com:443   git     代理池 代理  6.8M│ 匹配条件 (AND / OR):    │
│  ◎ 日志        │ ○ img.example.net  Chrome  默认   代理  210K│ [✓] 后缀 example.com    │
│                │                                          │ [ ] 精确 api.example.com│
│ ────────────── │                                          │ [ ] 进程 Safari         │
│  ⚙ 设置        │                                          │ [ ] 端口 443            │
│                │                                          │ 动作: [代理|直连|拒绝]   │
│ ● Tokyo · 42ms │                                          │ 位置: [置于列表顶部 ▾]   │
│ ↓2.1M  ↑140K   │                                          │ [✓] 立即断开该连接生效   │
│                │                                          │    [ 取消 ]  [ 保存应用 ]│
└────────────────┴──────────────────────────────────────────┴─────────────────────────┘
```

---

## 5. 目录结构蓝图（`Mirage-rs` 子目录）

```text
Mirage-rs/
├── Cargo.toml                  # 根 crate（保持现有 Linux/CLI 100% 兼容）
├── src/
│   ├── monitor.rs              # [小增] ConnInfo 补 matched_rule + cancel_connection 单连接断开
│   └── proxy/proc_lookup.rs    # [小增] #[cfg(target_os = "macos")] libproc 进程名反查
├── crates/
│   └── mirage-apple/           # [NEW] 嵌入式 Apple 静态库 crate (staticlib + C ABI)
│       ├── Cargo.toml          # 依赖 path = "../.."，裁剪 Linux 专属特性
│       ├── src/
│       │   ├── lib.rs          # MirageAppleEngine 启停 / 路由热重载 / 单连接断开 / 测速 / 自检
│       │   ├── backup_v3.rs    # Backup v3 复合规则解析与 Click-to-Rule 覆盖/编辑
│       │   ├── connections.rs  # 实时连接快照序列化 & 断连控制
│       │   ├── diagnostics.rs  # 节点测速 / 4 步连通性自检 / 脱敏日志导出
│       │   ├── tun_backend.rs  # 平台无关 TunBackend (v0.2 Utun / 未来 NEPacketTunnel)
│       │   └── ffi.rs          # 零 panic C ABI 导出 + 内存释放契约
│       └── include/mirage_apple.h
└── apple/                      # [NEW] macOS 13+ Apple Silicon 原生应用 (XcodeGen 管理)
    ├── project.yml             # 生成 Mirage.xcodeproj（零 pbxproj 冲突）
    └── MirageMac/
        ├── App/                # 入口、MenuBarController、Dock 显隐、休眠唤醒自愈
        ├── Bridge/             # Swift 封装 MirageCore C ABI + SystemProxyManager(带回滚)
        ├── Models/             # NodeItem / CompositeRule (Backup v3 互通) / LiveConnection
        ├── Theme/              # MirageColors / 毛玻璃容器修饰器 / 等宽排版
        └── Views/
            ├── Overview/       # 概览仪表卡 + Swift Charts 实时速率 + 4步自检
            ├── Nodes/          # 节点表 + 测速排序 + 批量导入 + 原生 QR 分享
            ├── Connections/    # [核心] 实时活动连接表 + 点击连接规则编辑 Inspector
            ├── Rules/          # 复合规则编辑器 + Geo 数据库管理
            ├── Logs/           # 实时日志流 + 脱敏导出
            └── Settings/       # 端口/系统代理 Bypass/DNS/开机自启/Backup v3 导入导出
```

---

## 6. 分阶段交付计划（v0.1 → v0.2）

| 阶段 | 交付内容 | 验证与验收标准 |
| :--- | :--- | :--- |
| **Phase 1：Rust 嵌入式核心与可观测底座**（Linux 即可完整开发与测试） | ① `monitor.rs` 补 `matched_rule` 与按 `conn_id` 精准断连；② `proc_lookup.rs` 补 macOS `libproc` 实现与条件编译；③ 新建 `crates/mirage-apple`（`MirageAppleEngine` 多次启停安全、Mixed HTTP/SOCKS5、路由原子热重载、实时连接快照 JSON、节点延迟探针、4 步自检、C ABI 头文件） | `cargo fmt`、`cargo clippy -D warnings`、`cargo test` 全绿；原有 Linux CLI/服务端行为零回归；覆盖单连接断开、规则热重载、FFI 边界单测 |
| **Phase 2：macOS 13+ 原生毛玻璃客户端 (v0.1 MVP)** | ① `apple/` XcodeGen 工程与 `MirageCore` Swift 桥接；② 原生毛玻璃主窗 + 菜单栏 Popover + 关窗隐 Dock；③ **实时活动连接表 + 点击连接规则编辑/覆盖 + 立即断开生效**；④ 节点管理（`mirage://`、测速排序、QR 分享）、复合规则编辑、Backup v3 与 Android 双向互通；⑤ 系统代理自动接管与异常快照回滚、终端代理一键复制、休眠唤醒清池自愈 | 在 macOS 13+ Apple Silicon 上零付费证书编译运行；点击连接改规则 < 100ms 热生效；Android 导出 v3 JSON 导入 Mac 100% 还原；异常强杀重启后系统代理自动恢复 |
| **Phase 3：无付费账号增强 TUN 与进阶打磨 (v0.2)** | ① 轻量 `mirage-tun-helper` + 原生 `utun` 透明代理（全量 TCP/UDP + Fake-IP + IPv6）；② `⌘K` 快捷命令面板；③ 菜单栏速率文字开关；④ QUIC 实验传输与高级连接池调优开关 | 首次授权后 TUN 开关零弹窗；高负载常驻内存 < 50 MB；空闲 CPU < 0.5% |

> **跨端环境提醒**：Phase 1（Rust 侧全部核心代码与单测）与 Phase 2 的 SwiftUI/XcodeGen 工程源码均可在本机 Linux 直接编写与静态检查；Swift/Xcode 最终编译、打包与真机验证需在 Apple Silicon Mac（或 GitHub Actions `macos-14` runner）上执行。
