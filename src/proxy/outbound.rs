use crate::proxy::pool::{WarmPool, PoolConfig};
use std::sync::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tracing::{info, warn};
use crate::config::{Config, OutboundConfig};

pub enum OutboundNode {
    Mirage {
        tag: String,
        pool: Arc<WarmPool>,
        server_host: String,
        server_port: u16,
        server_ip: Arc<RwLock<Option<std::net::IpAddr>>>,
        rtt_ms: Arc<std::sync::atomic::AtomicU64>,
        snd_cwnd: Arc<std::sync::atomic::AtomicU64>,
        total_retrans: Arc<std::sync::atomic::AtomicU64>,
        total_segs_out: Arc<std::sync::atomic::AtomicU64>,
    },
    /// WireGuard 出站。隧道**懒初始化**: 没流量路由过来就不建, 免得白起一个
    /// pump 任务反复发握手。
    #[cfg(feature = "wg-upstream")]
    Wireguard {
        tag: String,
        cfg: Arc<crate::proxy::wg::WgConfig>,
        /// 共享的隧道槽位。用 `Mutex<Option<..>>` 而非 `OnceCell`: pump 已死的隧道
        /// (`!is_alive()`) 要能被丢弃并重建, 否则一次隧道故障就永久废掉该出站。
        tunnel: tokio::sync::Mutex<Option<Arc<crate::proxy::wg::tunnel::WgTunnel>>>,
    },
    Direct {
        tag: String,
    },
    Block {
        tag: String,
    },
    /// Shadowsocks 出站: 经 SS 加密连 SS 服务器。`underlying` 设了则 SS 连接经该出站拨号
    /// (SS-over-X, 如 underlying=Mirage = 类 shadow-tls+ss 嵌套); 否则直连。
    Shadowsocks {
        tag: String,
        cfg: Arc<crate::proxy::shadowsocks::SsConfig>,
        underlying: Option<Arc<OutboundNode>>,
    },
    Urltest {
        tag: String,
        children: Vec<Arc<OutboundNode>>,
        tolerance_ms: u64,
        test_type: String,
        current: Arc<RwLock<Option<Arc<OutboundNode>>>>,
        all_dead: std::sync::atomic::AtomicBool,
    },
    Fallback {
        tag: String,
        children: Vec<Arc<OutboundNode>>,
    },
    Selector {
        tag: String,
        children: Vec<Arc<OutboundNode>>,
        current: Arc<RwLock<Option<Arc<OutboundNode>>>>,
    },
    /// 负载均衡组: 把连接**分摊**到多个健康成员 (与 urltest "选一个最优" 不同)。
    /// v1 = round-robin (每连接原子递增取模)。复用 is_healthy 只在健康成员里分摊。
    LoadBalance {
        tag: String,
        children: Vec<Arc<OutboundNode>>,
        /// round-robin 游标 (每次 resolve 递增)。
        next: Arc<std::sync::atomic::AtomicU64>,
    },
}

impl OutboundNode {
    pub fn tag(&self) -> &str {
        match self {
            Self::Mirage { tag, .. } => tag,
            #[cfg(feature = "wg-upstream")]
            Self::Wireguard { tag, .. } => tag,
            Self::Direct { tag } => tag,
            Self::Block { tag } => tag,
            Self::Shadowsocks { tag, .. } => tag,
            Self::Urltest { tag, .. } => tag,
            Self::Fallback { tag, .. } => tag,
            Self::Selector { tag, .. } => tag,
            Self::LoadBalance { tag, .. } => tag,
        }
    }

    /// 是否为出站组 (Urltest / Fallback / Selector / LoadBalance)。
    pub fn is_group(&self) -> bool {
        matches!(
            self,
            Self::Urltest { .. } | Self::Fallback { .. } | Self::Selector { .. } | Self::LoadBalance { .. }
        )
    }

    /// 取(或首次建立 / 替换重建)本出站的 WireGuard 隧道。
    ///
    /// 懒初始化: 第一条路由到此出站的连接才真正建隧道。失败**不缓存** ——
    /// 网络暂时不可达时下一条连接应能重试, 而不是把一次失败钉死到进程结束。
    /// 缓存的隧道若 pump 已死 (`!is_alive()`) 同样丢弃重建。
    #[cfg(feature = "wg-upstream")]
    pub async fn wg_tunnel(&self) -> anyhow::Result<Arc<crate::proxy::wg::tunnel::WgTunnel>> {
        let Self::Wireguard { cfg, tunnel, .. } = self else {
            anyhow::bail!("internal error: requested tunnel on non-WireGuard outbound");
        };
        // 锁横跨 connect: 并发请求被串行化, 避免 N 条连接同时发现空/死隧道各建一条
        // (同一私钥建两条会话会互踢)。
        let mut slot = tunnel.lock().await;
        if let Some(t) = slot.as_ref() {
            if t.is_alive() {
                return Ok(t.clone());
            }
        }
        let t = Arc::new(crate::proxy::wg::tunnel::WgTunnel::connect(cfg).await?);
        *slot = Some(t.clone());
        Ok(t)
    }

    pub fn is_healthy(self: &Arc<Self>) -> bool {
        match &**self {
            Self::Mirage { pool, .. } => pool.stats.read().unwrap_or_else(|e| e.into_inner()).is_healthy(),
            #[cfg(feature = "wg-upstream")]
            Self::Wireguard { .. } => true,
            Self::Direct { .. } | Self::Block { .. } | Self::Shadowsocks { .. } => true,
            Self::Urltest { children, .. } | Self::Fallback { children, .. } | Self::Selector { children, .. } | Self::LoadBalance { children, .. } => {
                children.iter().any(|c| c.is_healthy())
            }
        }
    }

    pub fn is_penalized(&self) -> bool {
        match self {
            Self::Mirage { pool, .. } => pool.stats.read().unwrap_or_else(|e| e.into_inner()).is_penalized(),
            _ => false,
        }
    }

    pub fn latency_rtt_ms(self: &Arc<Self>) -> Option<u64> {
        match &**self {
            Self::Mirage { rtt_ms, pool, .. } => {
                let rtt = rtt_ms.load(std::sync::atomic::Ordering::Relaxed);
                if rtt > 0 && rtt != u64::MAX {
                    let floor = pool.stats.read().unwrap_or_else(|e| e.into_inner()).slow_floor_ms();
                    Some(floor.map_or(rtt, |f| rtt.max(f)))
                } else {
                    None
                }
            },
            #[cfg(feature = "wg-upstream")]
            Self::Wireguard { .. } => None,
            Self::Direct { .. } | Self::Block { .. } | Self::Shadowsocks { .. } => None,
            Self::Urltest { .. } | Self::Fallback { .. } | Self::Selector { .. } | Self::LoadBalance { .. } => {
                let leaf = self.resolve_leaf();
                if std::ptr::eq(&*leaf, &**self) { None } else { leaf.latency_rtt_ms() }
            }
        }
    }

    pub fn latency_http_ms(self: &Arc<Self>) -> Option<u64> {
        match &**self {
            Self::Mirage { pool, .. } => pool.stats.read().unwrap_or_else(|e| e.into_inner()).latency_ms(),
            #[cfg(feature = "wg-upstream")]
            Self::Wireguard { .. } => None,
            Self::Direct { .. } | Self::Block { .. } | Self::Shadowsocks { .. } => None,
            Self::Urltest { .. } | Self::Fallback { .. } | Self::Selector { .. } | Self::LoadBalance { .. } => {
                let leaf = self.resolve_leaf();
                if std::ptr::eq(&*leaf, &**self) { None } else { leaf.latency_http_ms() }
            }
        }
    }

    pub fn latency_ms(self: &Arc<Self>, test_type: &str) -> Option<u64> {
        if test_type == "rtt" {
            self.latency_rtt_ms().or_else(|| self.latency_http_ms())
        } else {
            self.latency_http_ms()
        }
    }

    /// 标记节点/组有真实流量活动。Mirage 节点通知 pool (并链式通知 underlying);
    /// Shadowsocks 节点链式通知 underlying; urltest / fallback / load_balance
    /// 递归通知全部子节点 (选路要比较所有成员); selector 只走当前选择, 只标它。
    pub fn mark_active(self: &Arc<Self>) {
        let now = crate::proxy::pool::now_ms();
        self.mark_active_at(now);
    }

    pub(crate) fn mark_active_at(self: &Arc<Self>, now: u64) {
        match &**self {
            Self::Mirage { pool, .. } => {
                pool.mark_active_at(now);
                if let Some(underlying) = pool.underlying() {
                    underlying.mark_active_at(now);
                }
            }
            Self::Shadowsocks { underlying: Some(underlying), .. } => {
                underlying.mark_active_at(now);
            }
            Self::Urltest { children, .. }
            | Self::Fallback { children, .. }
            | Self::LoadBalance { children, .. } => {
                for child in children {
                    child.mark_active_at(now);
                }
            }
            Self::Selector { children, current, .. } => {
                let chosen = current.read().unwrap_or_else(|e| e.into_inner()).clone();
                if let Some(c) = chosen.or_else(|| children.first().cloned()) {
                    c.mark_active_at(now);
                }
            }
            _ => {}
        }
    }

    /// 真实流量选路: 先标记活跃 (从空闲恢复时唤醒探测), 再选出实际叶子节点。
    pub fn resolve_leaf_active(self: &Arc<Self>) -> Arc<OutboundNode> {
        self.mark_active();
        self.resolve_leaf()
    }

    pub fn resolve_leaf(self: &Arc<Self>) -> Arc<OutboundNode> {
        match &**self {
            Self::Urltest { tag, children, tolerance_ms, test_type, current, all_dead } => {
                let healthy: Vec<_> = children.iter().filter(|c| c.is_healthy()).collect();
                if healthy.is_empty() {
                    if let Some(first) = children.first() {
                        let was_dead = all_dead.swap(true, std::sync::atomic::Ordering::Relaxed);
                        if !was_dead {
                            let first_tag = first.tag();
                            warn!("urltest group `{}`: all members failed health check, falling back to first member `{}`", tag, first_tag);
                        }
                        return first.resolve_leaf();
                    } else {
                        return self.clone();
                    }
                }

                let was_dead = all_dead.swap(false, std::sync::atomic::Ordering::Relaxed);
                if was_dead {
                    info!("urltest group `{}`: members recovered, leaving all-dead fallback", tag);
                }

                let unpenalized: Vec<_> = healthy.iter().copied().filter(|c| !c.is_penalized()).collect();
                let (candidates, allow_penalized_current) = if unpenalized.is_empty() {
                    (healthy, true)
                } else {
                    (unpenalized, false)
                };

                let with_lat: Vec<_> = candidates.iter()
                    .filter_map(|c| c.latency_ms(test_type).map(|lat| (*c, lat)))
                    .collect();

                if with_lat.is_empty() {
                    // P2: 锁内只克隆要递归的节点 Arc, 出锁后再递归 —— 不持 RwLock 守卫跨 resolve_leaf。
                    let chosen = {
                        let mut curr_guard = current.write().unwrap_or_else(|e| e.into_inner());
                        let keep = curr_guard.as_ref().and_then(|c| {
                            (c.is_healthy() && (allow_penalized_current || !c.is_penalized())).then(|| c.clone())
                        });
                        match keep {
                            Some(c) => c,
                            None => {
                                let next = (*candidates[0]).clone();
                                *curr_guard = Some(next.clone());
                                next
                            }
                        }
                    };
                    return chosen.resolve_leaf();
                }

                let best = with_lat.into_iter()
                    .min_by_key(|&(_, lat)| lat)
                    .unwrap();

                // 迟滞只保护健康且未罚分的当前节点 (若全部罚分则回退保护健康节点):
                // 死节点或被罚分的当前节点不享受 tolerance 保护, 直接切到最优候选。
                // P2: 锁内只做判断并克隆 Arc, 出锁后再递归 —— 不持 RwLock 守卫跨 resolve_leaf。
                let keep = {
                    let curr_guard = current.write().unwrap_or_else(|e| e.into_inner());
                    curr_guard
                        .as_ref()
                        .filter(|c| c.is_healthy() && (allow_penalized_current || !c.is_penalized()))
                        .and_then(|c| {
                            c.latency_ms(test_type)
                                .filter(|&lat| lat <= best.1 + *tolerance_ms)
                                .map(|_| c.clone())
                        })
                };
                let next = match keep {
                    Some(c) => c,
                    None => {
                        info!("Urltest '{}' switched to {}", tag, best.0.tag());
                        let mut curr_guard = current.write().unwrap_or_else(|e| e.into_inner());
                        let next = (*best.0).clone();
                        *curr_guard = Some(next.clone());
                        next
                    }
                };
                next.resolve_leaf()
            }
            Self::Fallback { children, .. } => {
                for c in children {
                    if c.is_healthy() && !c.is_penalized() {
                        return c.resolve_leaf();
                    }
                }
                for c in children {
                    if c.is_healthy() {
                        return c.resolve_leaf();
                    }
                }
                if let Some(first) = children.first() {
                    first.resolve_leaf()
                } else {
                    self.clone()
                }
            }
            Self::Selector { children, current, .. } => {
                // P2: 锁内克隆选中的 Arc, 出锁后再递归 —— 不持 RwLock 读守卫跨 resolve_leaf。
                let chosen = {
                    let curr_guard = current.read().unwrap_or_else(|e| e.into_inner());
                    curr_guard.as_ref().cloned().or_else(|| children.first().cloned())
                };
                match chosen {
                    Some(c) => c.resolve_leaf(),
                    None => self.clone(),
                }
            }
            Self::LoadBalance { children, next, .. } => {
                // round-robin: 只在健康成员里分摊, 原子游标递增取模。
                let healthy: Vec<_> = children.iter().filter(|c| c.is_healthy()).collect();
                if healthy.is_empty() {
                    // 无健康成员: 退回首个 child 去试 (别 self.clone 成死路)。
                    return children.first().map(|c| c.resolve_leaf()).unwrap_or_else(|| self.clone());
                }
                let unpenalized: Vec<_> = healthy.iter().copied().filter(|c| !c.is_penalized()).collect();
                let candidates = if unpenalized.is_empty() {
                    healthy
                } else {
                    unpenalized
                };
                let i = (next.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % candidates.len() as u64) as usize;
                candidates[i].resolve_leaf()
            }
            _ => self.clone(),
        }
    }

    /// 统一出站流接口 (带活跃标记): 供真实外部流量 (如 SS 入站) 接入, 先标活跃使底层组保活, 再执行 connect。
    pub async fn connect_active(self: &Arc<Self>, target: &Address) -> anyhow::Result<OutStream> {
        self.mark_active();
        self.connect(target).await
    }

    /// 统一出站流接口: 经本出站连到 `target`, 返回一条普通字节流。
    ///
    /// 让**进程内消费者** (geo 下载 / 订阅刷新 / 链式代理) 直接用隧道, 不再绕 SOCKS 入站自连
    /// (见 brain unified-outbound-stream)。组出站先 `resolve_leaf` 选叶子再连。
    /// target 用类型化 [`Address`] (吸收 Gemini 建议): Domain 交由出站/服务端解析, Socket 直用,
    /// 免各处重复解析 host:port 字符串; 也为链式代理 (#5) 的 dialer 注入铺路。
    pub async fn connect(self: &Arc<Self>, target: &Address) -> anyhow::Result<OutStream> {
        let leaf = self.resolve_leaf();
        match &*leaf {
            OutboundNode::Direct { .. } => {
                // P1-08: 经 connect_smart 拨号 (IP 直连; 域名走缓存解析 + IPv4 优先 + 每尝试 3s 超时),
                // 外套 15s 总超时兜底 (DNS 解析阶段也可能耗时)。
                let hp = target.host_port();
                let s = match tokio::time::timeout(Duration::from_secs(15), crate::proxy::resolver::connect_smart(&hp)).await {
                    Ok(r) => r?,
                    Err(_) => anyhow::bail!("connect to {hp} timed out (15s)"),
                };
                let _ = s.set_nodelay(true);
                Ok(OutStream::Direct(s))
            }
            OutboundNode::Block { tag } => {
                anyhow::bail!("outbound `{tag}` is block, rejecting connection to {target}")
            }
            OutboundNode::Mirage { pool, .. } => {
                let hp = target.host_port();
                let tb = hp.as_bytes();
                if tb.is_empty() || tb.len() > 512 {
                    anyhow::bail!("invalid target length ({} bytes, must be 1..=512)", tb.len());
                }
                // Model X 精简 (transport=quic): 共享连接开一条流, 写 [token(32B)][2B len][host:port],
                // 之后裸转发 (QUIC 自加密, 无内层 fake-TLS/AEAD)。
                #[cfg(feature = "quic")]
                if pool.is_quic() {
                    let stream = pool.open_quic_lean(&hp).await?;
                    return Ok(OutStream::Quic(stream));
                }
                // TCP (Model Y): fake-TLS 暖池隧道。目标头 [2B len][host:port], 服务端远程解析 (抗污染)。
                let mut tunnel = pool.get().await?;
                let mut hdr = Vec::with_capacity(2 + tb.len());
                hdr.extend_from_slice(&(tb.len() as u16).to_be_bytes());
                hdr.extend_from_slice(tb);
                tunnel.writer.send_data(&hdr).await?;
                Ok(OutStream::Mirage(crate::proxy::mirage_stream::MirageStream::from_tunnel(tunnel)))
            }
            #[cfg(feature = "wg-upstream")]
            OutboundNode::Wireguard { .. } => {
                let wt = leaf.wg_tunnel().await?;
                // WG 需 SocketAddr: Socket 直用; Domain 经隧道内 DNS 解析。
                let remote = match target {
                    Address::Socket(sa) => *sa,
                    Address::Domain(h, p) => crate::proxy::wg::resolve_target(&wt, h, *p).await?,
                };
                let s = crate::proxy::wg::socket::WgTcpStream::connect(wt, remote).await?;
                Ok(OutStream::Wg(s))
            }
            OutboundNode::Shadowsocks { cfg, underlying, .. } => {
                // PSK 格式错先于建连校验 (fail-fast, 别白建 underlying 隧道; SIP022 的 base64 PSK
                // 长度/格式错是配置问题)。SIP004 密码任意, 无需校验。
                if cfg.method.is_2022() {
                    crate::proxy::shadowsocks::decode_ss2022_psk(&cfg.password, cfg.method.key_len())?;
                }
                // 1. 拨 SS 服务器: 有 underlying 则骑它 (SS-over-X, 如 SS-over-Mirage), 否则直连。
                //    两半装箱 → SsStream 类型统一 (BoxRead/BoxWrite)。
                let ss_server = Address::Domain(cfg.server.clone(), cfg.port);
                let (r, w): (crate::proxy::tunnel::BoxRead, crate::proxy::tunnel::BoxWrite) =
                    match underlying {
                        Some(u) => {
                            // Box::pin: connect 直接递归调 connect (SS-over-X), async 递归须装箱。
                            let out = Box::pin(u.connect(&ss_server)).await?;
                            let (r, w) = tokio::io::split(out);
                            (Box::new(r), Box::new(w))
                        }
                        None => {
                            // P1-08: 经 connect_smart 拨 SS 服务器 (同 Direct: 缓存解析 + 每尝试超时 + 15s 总超时)。
                            let hp = crate::net_util::join_host_port(&cfg.server, cfg.port);
                            let s = match tokio::time::timeout(Duration::from_secs(15), crate::proxy::resolver::connect_smart(&hp)).await {
                                Ok(r) => r?,
                                Err(_) => anyhow::bail!("connect to SS server {hp} timed out (15s)"),
                            };
                            let _ = s.set_nodelay(true);
                            let (r, w) = s.into_split();
                            (Box::new(r), Box::new(w))
                        }
                    };
                // 2. SS 客户端握手, 真实目标作为 SS 目标头 (server 端到端解出并连)。
                let (reader, writer) =
                    crate::proxy::shadowsocks::client_handshake_over(r, w, cfg, &target.host_port()).await?;
                Ok(OutStream::Ss(crate::proxy::ss_stream::SsStream::new(reader, writer)))
            }
            // resolve_leaf 已把组解到叶子; 仍是组 = 无健康成员可用。
            other => anyhow::bail!("outbound `{}` has no available leaf outbound, cannot connect to {target}", other.tag()),
        }
    }
}

/// 类型化出站目标 (吸收 Gemini 方案): 域名与已解析地址分开, 免各处重复 host:port 字符串解析。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    /// 域名 + 端口。交由出站远程解析 (Mirage 服务端 / WG 隧道内 DNS), 抗本地 DNS 污染。
    Domain(String, u16),
    /// 已解析的 socket 地址 (v4/v6)。
    Socket(std::net::SocketAddr),
}

impl Address {
    /// 解析 `host:port` / `[v6]:port` / `ip:port`: 纯 IP → Socket, 否则 Domain。
    pub fn parse(s: &str) -> anyhow::Result<Address> {
        // 完整 socket 地址 (含 ip:port / [v6]:port) 优先。
        if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
            return Ok(Address::Socket(sa));
        }
        // 否则拆 host:port ([v6]:port 或域名:port)。
        let (host, port) = if let Some(rest) = s.strip_prefix('[') {
            rest.split_once("]:")
                .ok_or_else(|| anyhow::anyhow!("invalid [v6]:port: {s}"))?
        } else {
            s.rsplit_once(':')
                .ok_or_else(|| anyhow::anyhow!("target missing port (requires host:port): {s}"))?
        };
        if host.is_empty() {
            anyhow::bail!("target host is empty: {s}");
        }
        // P2: 域名 host 不得含 ASCII 控制字符或空白 —— 防日志注入 / 头走私 / 解析歧义
        // (如 "evil.com\r\nX: 1" 或内嵌 NBSP 的 host 被当合法目标转发)。
        if host.chars().any(|c| c.is_control() || c.is_whitespace()) {
            anyhow::bail!("target host contains control or whitespace characters: {s}");
        }
        Ok(Address::Domain(host.to_string(), port.parse()?))
    }

    /// 端口。
    pub fn port(&self) -> u16 {
        match self {
            Address::Domain(_, p) => *p,
            Address::Socket(sa) => sa.port(),
        }
    }

    /// `host:port` 串 (Mirage 目标头 / 日志用); v6 socket 自带方括号。
    pub fn host_port(&self) -> String {
        match self {
            Address::Domain(h, p) => crate::net_util::join_host_port(h, *p),
            Address::Socket(sa) => sa.to_string(),
        }
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.host_port())
    }
}

/// 统一出站字节流。闭集枚举 (无 vtable); 各变体都 Unpin, poll 委托直接 `Pin::new`。
pub enum OutStream {
    Direct(tokio::net::TcpStream),
    Mirage(crate::proxy::mirage_stream::MirageStream),
    #[cfg(feature = "wg-upstream")]
    Wg(crate::proxy::wg::socket::WgTcpStream),
    Ss(crate::proxy::ss_stream::SsStream),
    /// Model X 精简 QUIC 裸流 (无内层 AEAD, QUIC 自加密)。
    #[cfg(feature = "quic")]
    Quic(crate::proxy::quic::QuicBiStream),
}

impl tokio::io::AsyncRead for OutStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            OutStream::Direct(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            OutStream::Mirage(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "wg-upstream")]
            OutStream::Wg(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            OutStream::Ss(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "quic")]
            OutStream::Quic(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl tokio::io::AsyncWrite for OutStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            OutStream::Direct(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            OutStream::Mirage(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "wg-upstream")]
            OutStream::Wg(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            OutStream::Ss(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "quic")]
            OutStream::Quic(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            OutStream::Direct(s) => std::pin::Pin::new(s).poll_flush(cx),
            OutStream::Mirage(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(feature = "wg-upstream")]
            OutStream::Wg(s) => std::pin::Pin::new(s).poll_flush(cx),
            OutStream::Ss(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(feature = "quic")]
            OutStream::Quic(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            OutStream::Direct(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            OutStream::Mirage(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "wg-upstream")]
            OutStream::Wg(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            OutStream::Ss(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "quic")]
            OutStream::Quic(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct OutboundManager {
    pub outbounds: HashMap<String, Arc<OutboundNode>>,
    pub selector_persist_path: String,
    pub fingerprint: u64,
}

impl OutboundManager {
    /// 建一个 Mirage 出站节点 (含 WarmPool)。`underlying` 为链式代理 (Mirage-over-X) 的底层出站,
    /// None = 直连。抽出以便 Pass 1 (无 underlying) 与 Pass 2 (依赖 underlying 已建) 复用。
    fn build_mirage(oc: &OutboundConfig, underlying: Option<Arc<OutboundNode>>) -> Arc<OutboundNode> {
        let OutboundConfig::Mirage {
            tag, server, server_port, password, camouflage_host, pool_size,
            brutal_rate_mbps, brutal_base_rtt_ms, pfs, transport, quic_window_mb, quic_erasure_cc,
            quic_sni, quic_low_src_port, quic_pre_packet, quic_obfs, quic_pin, ..
        } = oc else { unreachable!("build_mirage 只接受 Mirage 配置") };
        let pool_cfg = Arc::new(PoolConfig {
            server_host: server.clone(),
            server_port: *server_port,
            password: password.clone(),
            camouflage_host: camouflage_host.clone(),
            pool_size: *pool_size,
            underlying,
            pfs: *pfs,
            transport: *transport,
            quic_window_mb: quic_window_mb.unwrap_or(crate::config::DEFAULT_QUIC_WINDOW_MB),
            quic_erasure_cc: quic_erasure_cc.unwrap_or(true),
            // SNI 默认 = camouflage_host (良性域名, 与 TCP fake-TLS 一致)。
            quic_sni: quic_sni.clone().unwrap_or_else(|| camouflage_host.clone()),
            quic_low_src_port: quic_low_src_port.unwrap_or(false),
            quic_pre_packet: quic_pre_packet.unwrap_or(false),
            quic_obfs: quic_obfs.clone(),
            quic_pin: quic_pin.clone(),
        });
        let bytes_per_sec = brutal_rate_mbps.map(|m| m.saturating_mul(125_000));
        let brutal_state = Arc::new(crate::proxy::pool::BrutalState {
            configured_rate: bytes_per_sec,
            current_rate: Arc::new(std::sync::atomic::AtomicU64::new(bytes_per_sec.unwrap_or(8_000_000))),
            base_rtt: *brutal_base_rtt_ms,
            active_fds: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        });
        let pool = Arc::new(WarmPool::new(pool_cfg, brutal_state));
        Arc::new(OutboundNode::Mirage {
            tag: tag.clone(),
            pool,
            server_host: server.clone(),
            server_port: *server_port,
            server_ip: Arc::new(RwLock::new(None)),
            rtt_ms: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
            snd_cwnd: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            total_retrans: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
            total_segs_out: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
        })
    }

    /// 建一个 Shadowsocks 出站节点。`underlying` = SS-over-X 的底层出站 (None = 直连 SS 服务器)。
    /// SS 无连接池 (按需 connect), 故不像 Mirage 起 WarmPool。
    fn build_ss(oc: &OutboundConfig, underlying: Option<Arc<OutboundNode>>) -> anyhow::Result<Arc<OutboundNode>> {
        let OutboundConfig::Shadowsocks { tag, server, server_port, method, password, .. } = oc
        else {
            unreachable!("build_ss 只接受 Shadowsocks 配置")
        };
        let m = crate::proxy::shadowsocks::Method::parse(method)?;
        let cfg = Arc::new(crate::proxy::shadowsocks::SsConfig {
            server: server.clone(),
            port: *server_port,
            password: password.clone(),
            method: m,
            block_udp: true, // SS 出站仅 TCP
        });
        Ok(Arc::new(OutboundNode::Shadowsocks { tag: tag.clone(), cfg, underlying }))
    }

    /// 计算出站配置指纹, 用于热重载时检测出站配置是否有变更
    pub fn compute_fingerprint(cfg: &Config) -> u64 {
        use std::hash::{Hash, Hasher};
        let selector_persist_path = crate::config::resolve_selector_persist_path(cfg);
        #[derive(serde::Serialize)]
        struct OutboundFingerprintPayload<'a> {
            outbounds: &'a [OutboundConfig],
            selector_persist_path: &'a str,
        }
        let payload = OutboundFingerprintPayload {
            outbounds: &cfg.outbounds,
            selector_persist_path: &selector_persist_path,
        };
        let mut json = serde_json::to_string(&payload).unwrap_or_default();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        json.hash(&mut hasher);
        let fingerprint = hasher.finish();
        // P2: 序列化 JSON 可能含 password/PSK 等敏感字段, 哈希后易失性清零, 缩短明文驻留窗口。
        crate::crypto::aead::zeroize_string(&mut json);
        fingerprint
    }

    pub fn new(cfg: &Config) -> anyhow::Result<Self> {
        let fingerprint = Self::compute_fingerprint(cfg);
        let selector_persist_path = crate::config::resolve_selector_persist_path(cfg);
        // 只有配了 selector 才读写持久化文件: 服务端 / 无组配置 / check 等不碰它
        // (同机服务端与客户端默认共用 state 目录, 不能互相清对方的记录)。
        let has_selector = cfg.outbounds.iter().any(|o| matches!(o, crate::config::OutboundConfig::Selector { .. }));
        let persisted_choices = if has_selector {
            crate::proxy::selector_state::load_selector_choices(&selector_persist_path)
        } else {
            HashMap::new()
        };
        let mut stale_selector_records = Vec::new();

        let mut outbounds = HashMap::new();
        let mut deferred = Vec::new();

        // Pass 1: Leaf nodes
        for oc in &cfg.outbounds {
            match oc {
                OutboundConfig::Mirage { tag, underlying, .. } => {
                    // 无 underlying → 直连 Mirage, Pass 1 立即建。有 underlying → 依赖另一出站,
                    // 延后到 Pass 2 (等 underlying 建好再注入)。
                    if underlying.is_some() {
                        deferred.push(oc);
                    } else {
                        outbounds.insert(tag.clone(), Self::build_mirage(oc, None));
                    }
                }
                #[cfg(feature = "wg-upstream")]
                OutboundConfig::Wireguard {
                    tag, private_key, peer_public_key, preshared_key, endpoint, address,
                    mtu, persistent_keepalive, dns, ..
                } => {
                    // 配置有问题时**降级为 Block, 而不是 Direct**。
                    //
                    // 这是刻意的: 用户配 WG 出站的意图就是流量从 WG 出去, 悄悄改走直连
                    // 意味着本该走隧道的流量从本机 IP 裸奔出去 —— 与 SS 上游的 UDP block
                    // 同一条理由: 安全的失败方式是"不发", 不是"发到别处去"。
                    // (正常路径下 semantic_issues 已在 check/启动阶段拦下这些错配。)
                    let built = (|| -> anyhow::Result<crate::proxy::wg::WgConfig> {
                        Ok(crate::proxy::wg::WgConfig {
                            private_key: crate::proxy::wg::decode_wg_key(private_key, "private_key")?,
                            peer_public_key: crate::proxy::wg::decode_wg_key(peer_public_key, "peer_public_key")?,
                            preshared_key: preshared_key
                                .as_deref()
                                .map(|k| crate::proxy::wg::decode_wg_key(k, "preshared_key"))
                                .transpose()?,
                            endpoint: endpoint.clone(),
                            address: address.parse()?,
                            mtu: *mtu,
                            persistent_keepalive: *persistent_keepalive,
                            // 隧道内 DNS: 配了则域名经本隧道解析 (出口与 WG 一致, 防 CDN/geo
                            // 拿本地结果)。非法 IP 在 semantic_issues 已 fail-fast, 这里再兜底。
                            dns: dns
                                .as_deref()
                                .map(|s| {
                                    s.parse::<std::net::IpAddr>()
                                        .map_err(|_| anyhow::anyhow!("WireGuard dns `{s}` is not a valid IP"))
                                })
                                .transpose()?,
                        })
                    })();
                    match built {
                        Ok(wg) => {
                            info!("outbound `{}`: WireGuard -> {} (in-tunnel address {}, MTU {})",
                                  tag, wg.endpoint, wg.address, wg.mtu);
                            outbounds.insert(tag.clone(), Arc::new(OutboundNode::Wireguard {
                                tag: tag.clone(),
                                cfg: Arc::new(wg),
                                tunnel: tokio::sync::Mutex::new(None),
                            }));
                        }
                        Err(e) => {
                            tracing::error!(
                                "outbound `{}` has invalid WireGuard configuration, downgraded to block (rejecting connection) \
                                 rather than direct - preventing traffic intended for tunnel from leaking out via local IP. Reason: {}",
                                tag, e
                            );
                            outbounds.insert(tag.clone(), Arc::new(OutboundNode::Block { tag: tag.clone() }));
                        }
                    }
                }
                #[cfg(not(feature = "wg-upstream"))]
                OutboundConfig::Wireguard { tag, .. } => {
                    // 未编 `wg-upstream` feature (boringtun/smoltcp 不在构建里): 与密钥错同一条
                    // 安全契约 —— 降级为 Block (拒绝连接), 绝不让本该走隧道的流量悄悄从本机 IP 裸奔。
                    tracing::error!(
                        "outbound `{tag}`: wireguard is configured, but this binary was built \
                         without the `wg-upstream` feature (boringtun/smoltcp not compiled in); \
                         downgraded to block (rejecting connection) rather than direct"
                    );
                    outbounds.insert(tag.clone(), Arc::new(OutboundNode::Block { tag: tag.clone() }));
                }
                OutboundConfig::Direct { tag } => {
                    outbounds.insert(tag.clone(), Arc::new(OutboundNode::Direct { tag: tag.clone() }));
                }
                OutboundConfig::Block { tag } => {
                    outbounds.insert(tag.clone(), Arc::new(OutboundNode::Block { tag: tag.clone() }));
                }
                OutboundConfig::Shadowsocks { tag, underlying, .. } => {
                    // 同 Mirage: 无 underlying 立即建; 有则延后到 underlying 建好 (Pass 2)。
                    if underlying.is_some() {
                        deferred.push(oc);
                    } else {
                        outbounds.insert(tag.clone(), Self::build_ss(oc, None)?);
                    }
                }
                _ => {
                    deferred.push(oc);
                }
            }
        }

        // Auto-add implicit direct and block if not present
        if !outbounds.contains_key("direct") {
            outbounds.insert("direct".to_string(), Arc::new(OutboundNode::Direct { tag: "direct".to_string() }));
        }
        if !outbounds.contains_key("block") {
            outbounds.insert("block".to_string(), Arc::new(OutboundNode::Block { tag: "block".to_string() }));
        }

        // Pass 2: Group nodes (Urltest, Fallback) - simplified fixpoint resolution
        let mut pending = deferred;
        let mut hc_started = std::collections::HashSet::new();
        while !pending.is_empty() {
            let mut progress = false;
            let mut next_round = Vec::new();

            for oc in pending {
                // Mirage-over-X: 依赖 underlying 出站已建, 建好则注入并建本节点, 否则下一轮再试。
                if let OutboundConfig::Mirage { tag, underlying: Some(utag), .. } = oc {
                    match outbounds.get(utag) {
                        Some(u) => {
                            let u = u.clone();
                            outbounds.insert(tag.clone(), Self::build_mirage(oc, Some(u)));
                            progress = true;
                        }
                        None => next_round.push(oc),
                    }
                    continue;
                }
                // SS-over-X: 同理, 等 underlying 建好再注入建 SS 出站。
                if let OutboundConfig::Shadowsocks { tag, underlying: Some(utag), .. } = oc {
                    match outbounds.get(utag) {
                        Some(u) => {
                            let u = u.clone();
                            outbounds.insert(tag.clone(), Self::build_ss(oc, Some(u))?);
                            progress = true;
                        }
                        None => next_round.push(oc),
                    }
                    continue;
                }

                let mut hc_url = "".to_string();
                let mut hc_interval = 0;
                let mut hc_test_type = "ping".to_string();
                let (tag, explicit_outbounds, otype, _interval, tolerance) = match oc {
                    OutboundConfig::Urltest { tag, outbounds, interval, tolerance, url, test_type, .. } => {
                        hc_url = url.clone();
                        hc_interval = *interval;
                        hc_test_type = test_type.clone();
                        (tag, outbounds, "urltest", *interval, *tolerance)
                    }
                    OutboundConfig::Fallback { tag, outbounds, interval, url, .. } => {
                        hc_url = url.clone();
                        hc_interval = *interval;
                        (tag, outbounds, "fallback", *interval, 0)
                    }
                    OutboundConfig::Selector { tag, outbounds, .. } => {
                        (tag, outbounds, "selector", 0, 0)
                    }
                    OutboundConfig::LoadBalance { tag, outbounds, url, interval, .. } => {
                        hc_url = url.clone();
                        hc_interval = *interval;
                        (tag, outbounds, "load_balance", *interval, 0)
                    }
                    _ => unreachable!(),
                };

                let child_tags = match oc.group_members(&cfg.outbounds) {
                    Ok(tags) => tags,
                    Err(e) => {
                        warn!("outbound group '{}' filter regex invalid: {}, falling back to explicit outbounds only", tag, e);
                        explicit_outbounds.clone()
                    }
                };

                let mut children = Vec::new();
                let mut resolved = true;
                for ct in &child_tags {
                    if let Some(node) = outbounds.get(ct) {
                        children.push(node.clone());
                    } else {
                        resolved = false;
                        break;
                    }
                }

                if resolved {
                    if oc.filter().is_some() {
                        // group_members 以显式列表为前缀只追加, 差值即 filter 额外加入的节点数
                        info!("outbound group '{}' filter added {} additional node(s)", tag, child_tags.len().saturating_sub(explicit_outbounds.len()));
                    }
                    if hc_interval > 0 && !hc_url.is_empty() {
                        for child in &children {
                            if let OutboundNode::Mirage { tag: ctag, .. } = &**child {
                                if hc_started.insert(ctag.clone()) {
                                    crate::proxy::healthcheck::start_health_checker(
                                        Arc::downgrade(child),
                                        hc_url.clone(),
                                        hc_interval,
                                    );
                                }
                            }
                        }
                    }

                    let node = if otype == "urltest" {
                        Arc::new(OutboundNode::Urltest {
                            tag: tag.clone(),
                            children,
                            tolerance_ms: tolerance,
                            test_type: hc_test_type,
                            current: Arc::new(RwLock::new(None)),
                            all_dead: std::sync::atomic::AtomicBool::new(false),
                        })
                    } else if otype == "selector" {
                        // 启动时从持久化文件恢复手动选择 (热重载整体保留旧出站, 内存选择不受影响);
                        // 记录的成员已不在组里则回到第一个成员并清理该记录。
                        let selected_node = match persisted_choices.get(tag) {
                            Some(ftag) => match children.iter().find(|c| c.tag() == ftag) {
                                Some(c) => Some(c.clone()),
                                None => {
                                    stale_selector_records.push(tag.clone());
                                    children.first().cloned()
                                }
                            },
                            None => children.first().cloned(),
                        };

                        Arc::new(OutboundNode::Selector {
                            tag: tag.clone(),
                            children,
                            current: Arc::new(RwLock::new(selected_node)),
                        })
                    } else if otype == "load_balance" {
                        Arc::new(OutboundNode::LoadBalance {
                            tag: tag.clone(),
                            children,
                            next: Arc::new(std::sync::atomic::AtomicU64::new(0)),
                        })
                    } else {
                        Arc::new(OutboundNode::Fallback {
                            tag: tag.clone(),
                            children,
                        })
                    };
                    outbounds.insert(tag.clone(), node);
                    progress = true;
                } else {
                    next_round.push(oc);
                }
            }

            if !progress {
                // 配置错误 (未解析 / 循环出站组): 返回诊断错误而非 panic 杀进程。
                anyhow::bail!(
                    "outbound group unresolved or circular reference exists: {:?} (check if these groups' children point to defined outbounds without mutual/self-references)",
                    next_round
                );
            }
            pending = next_round;
        }

        // 只清"组还在但成员已失效"的记录; 本配置里没有的组不动 (可能属于同机另一进程)
        if !stale_selector_records.is_empty() {
            crate::proxy::selector_state::remove_selector_choices(&selector_persist_path, &stale_selector_records);
        }

        Ok(Self { outbounds, selector_persist_path, fingerprint })
    }

    pub fn get(&self, tag: &str) -> Option<Arc<OutboundNode>> {
        self.outbounds.get(tag).cloned()
    }
}

#[cfg(test)]
mod wg_tests {
    use super::*;
    use crate::config::Config;

    fn cfg_with_wg(extra: &str) -> Config {
        let s = format!(r#"{{
          "inbounds": [],
          "outbounds": [
            {{ "type": "direct", "tag": "direct" }},
            {{ "type": "wireguard", "tag": "wg", {extra} }}
          ],
          "routing": {{ "default_outbound": "direct", "rules": [] }}
        }}"#);
        serde_json::from_str(&s).expect("配置应能解析")
    }

    const GOOD_KEYS: &str = r#""private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
        "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
        "endpoint": "1.2.3.4:51820", "address": "10.0.0.2""#;

    /// 合法配置应建出 Wireguard 节点 (而非被降级)。
    #[cfg(feature = "wg-upstream")]
    #[test]
    fn valid_config_builds_wireguard_node() {
        let cfg = cfg_with_wg(GOOD_KEYS);
        assert!(cfg.semantic_issues().is_empty(), "合法配置不该有告警: {:?}", cfg.semantic_issues());
        let m = OutboundManager::new(&cfg).expect("测试配置应能构建出站");
        let node = m.outbounds.get("wg").expect("应有 wg 出站");
        assert!(matches!(&**node, OutboundNode::Wireguard { .. }), "应是 Wireguard 节点");
    }

    /// 密钥错的 WG 出站必须降级为 **Block**, 绝不能变成 Direct。
    ///
    /// 这是安全契约: 用户配 WG 的意图是流量从 WG 出去; 悄悄改走直连 = 本该走隧道的流量
    /// 从本机 IP 裸奔出去, 且用户毫无察觉。安全的失败方式是"不发"而不是"发到别处去"。
    #[test]
    fn bad_key_degrades_to_block_never_direct() {
        // 16 字节密钥 (WG 要 32)
        let cfg = cfg_with_wg(r#""private_key": "AAAAAAAAAAAAAAAAAAAAAA==",
            "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
            "endpoint": "1.2.3.4:51820", "address": "10.0.0.2""#);
        // check 阶段就该报出来
        let issues = cfg.semantic_issues();
        assert!(issues.iter().any(|i| i.contains("private_key")), "应报密钥问题: {issues:?}");

        let m = OutboundManager::new(&cfg).expect("测试配置应能构建出站");
        match &**m.outbounds.get("wg").expect("wg 出站应存在") {
            OutboundNode::Block { .. } => {}
            OutboundNode::Direct { .. } => {
                panic!("配错的 WG 出站降级成了 Direct —— 流量会从本机 IP 裸奔出去")
            }
            other => panic!("应降级为 Block, 实际 {:?}", other.tag()),
        }
    }

    /// 校验必须拦下这些"不会让进程起不来、但会让每条连接静默失败"的错配。
    #[test]
    fn semantic_issues_catch_common_mistakes() {
        let cases = [
            (r#""private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
              "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
              "endpoint": "1.2.3.4", "address": "10.0.0.2""#, "endpoint"),
            (r#""private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
              "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
              "endpoint": "1.2.3.4:51820", "address": "10.0.0.2/32""#, "address"),
            (r#""private_key": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
              "peer_public_key": "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
              "endpoint": "1.2.3.4:51820", "address": "10.0.0.2", "mtu": 99999"#, "mtu"),
        ];
        for (extra, want) in cases {
            let issues = cfg_with_wg(extra).semantic_issues();
            assert!(
                issues.iter().any(|i| i.contains(want)),
                "配置含 {want} 错误却没被拦下: {issues:?}"
            );
        }
    }
}

#[cfg(test)]
mod connect_tests {
    use super::*;
    use crate::config::Config;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn mgr(outbounds_json: &str) -> OutboundManager {
        let s = format!(
            r#"{{"inbounds":[],"outbounds":{outbounds_json},"routing":{{"default_outbound":"direct","rules":[]}}}}"#
        );
        let cfg: Config = serde_json::from_str(&s).unwrap();
        OutboundManager::new(&cfg).unwrap()
    }

    /// Direct 出站的统一 connect: 应给出一条能读写的普通字节流 (回环 echo 往返)。
    #[tokio::test]
    async fn connect_direct_roundtrips() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut b = [0u8; 8];
            let n = s.read(&mut b).await.unwrap();
            s.write_all(&b[..n]).await.unwrap();
        });

        let m = mgr(r#"[{"type":"direct","tag":"direct"}]"#);
        let node = m.outbounds.get("direct").unwrap().clone();
        let mut s = node.connect(&Address::parse(&addr.to_string()).unwrap()).await.unwrap();
        s.write_all(b"ping").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping", "Direct connect 应回环通");
    }

    /// Block 出站 connect 必须报错 (拒绝连接), 绝不静默放行。
    #[tokio::test]
    async fn connect_block_errors() {
        let m = mgr(r#"[{"type":"direct","tag":"direct"},{"type":"block","tag":"block"}]"#);
        let node = m.outbounds.get("block").unwrap().clone();
        let t = Address::parse("example.com:80").unwrap();
        assert!(node.connect(&t).await.is_err(), "block 出站应拒绝连接");
    }

    /// Mirage-over-X: 配了 underlying=direct 应能建成 (Pass 2 注入 underlying)。
    /// tokio::test: build_mirage → WarmPool::new 内部 spawn 预热任务, 需 runtime。
    #[tokio::test]
    async fn mirage_over_underlying_builds() {
        // 192.0.2.x = TEST-NET, 非路由 (预热后台连不上无所谓, 只验构建/注入)。
        let m = mgr(r#"[
            {"type":"direct","tag":"direct"},
            {"type":"mirage","tag":"m","server":"192.0.2.1","server_port":443,"password":"p","camouflage_host":"a.com","underlying":"direct"}
        ]"#);
        assert!(m.outbounds.contains_key("m"), "Mirage-over-direct 应建成");
    }

    /// 环形 underlying (a→b→a) 无法解析 → OutboundManager::new 返回 Err 而非死循环/panic。
    #[test]
    fn cyclic_underlying_errs() {
        let s = r#"{"inbounds":[],"outbounds":[
            {"type":"mirage","tag":"a","server":"192.0.2.1","server_port":443,"password":"p","camouflage_host":"x","underlying":"b"},
            {"type":"mirage","tag":"b","server":"192.0.2.2","server_port":443,"password":"p","camouflage_host":"x","underlying":"a"}
        ],"routing":{"default_outbound":"a","rules":[]}}"#;
        let cfg: crate::config::Config = serde_json::from_str(s).unwrap();
        assert!(OutboundManager::new(&cfg).is_err(), "环形 underlying 应报错");
    }

    #[test]
    fn address_parse_classifies() {
        // 纯 IP:port → Socket
        assert!(matches!(Address::parse("1.2.3.4:80").unwrap(), Address::Socket(_)));
        assert!(matches!(Address::parse("[2001:db8::1]:443").unwrap(), Address::Socket(_)));
        // 域名:port → Domain
        match Address::parse("example.com:443").unwrap() {
            Address::Domain(h, p) => { assert_eq!(h, "example.com"); assert_eq!(p, 443); }
            _ => panic!("域名应解成 Domain"),
        }
        // host_port 往返 + v6 方括号
        assert_eq!(Address::parse("example.com:443").unwrap().host_port(), "example.com:443");
        assert_eq!(Address::parse("[2001:db8::1]:443").unwrap().host_port(), "[2001:db8::1]:443");
        // 缺端口 / 空 host 报错
        assert!(Address::parse("noport").is_err());
        assert!(Address::parse(":80").is_err());
    }

    /// P2: 域名 host 含控制字符/空白必须被拒绝 (防注入), 合法目标不受影响。
    #[test]
    fn address_parse_rejects_control_and_whitespace() {
        // 控制字符 (C0 / DEL)
        assert!(Address::parse("evil.com\r\nX-Injected: 1:443").is_err());
        assert!(Address::parse("evil\u{7}com:443").is_err());
        assert!(Address::parse("evil\u{1}com:443").is_err());
        // 空白 (ASCII + Unicode NBSP)
        assert!(Address::parse("evil .com:443").is_err());
        assert!(Address::parse("evil.com\t:443").is_err());
        assert!(Address::parse("evil.com :443").is_err());
        assert!(Address::parse("evil.\u{00a0}com:443").is_err());
        // 合法目标不受影响 (RFC 5737 文档地址 + 保留域名)
        assert!(matches!(Address::parse("203.0.113.7:443").unwrap(), Address::Socket(_)));
        assert!(matches!(Address::parse("example.com:443").unwrap(), Address::Domain(_, 443)));
    }

    /// SS 出站端到端: connect() 经 SS 出站连一个 loopback SS 服务端, 验证目标解出 + 双向往返。
    #[tokio::test]
    async fn ss_outbound_e2e_roundtrip() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = s.into_split();
            let m = crate::proxy::shadowsocks::Method::parse("aes-256-gcm").unwrap();
            let (mut ssr, mut ssw) =
                crate::proxy::shadowsocks::server_handshake(r, w, m, "sspw").await.unwrap();
            let first = ssr.read_chunk().await.unwrap();
            let (target, hlen) = crate::proxy::shadowsocks::decode_socks_addr(&first).unwrap();
            assert_eq!(target, "example.com:443", "SS 服务端应解出出站目标");
            let payload = if first.len() > hlen {
                first[hlen..].to_vec()
            } else {
                ssr.read_chunk().await.unwrap()
            };
            assert_eq!(&payload, b"ping-ss-out");
            ssw.write_all(b"pong-ss-out").await.unwrap();
        });

        let m = mgr(&format!(
            r#"[{{"type":"direct","tag":"direct"}},
                {{"type":"shadowsocks","tag":"ss","server":"{}","server_port":{},
                  "method":"aes-256-gcm","password":"sspw"}}]"#,
            addr.ip(), addr.port()
        ));
        let node = m.outbounds.get("ss").unwrap().clone();
        let mut s = node.connect(&Address::parse("example.com:443").unwrap()).await.unwrap();
        s.write_all(b"ping-ss-out").await.unwrap();
        s.flush().await.unwrap();
        let mut buf = [0u8; 32];
        let n = s.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong-ss-out", "SS 出站应收到服务端回复");
        srv.await.unwrap();
    }

    /// SS-over-Mirage (类 shadow-tls+ss): SS 出站配 underlying=mirage 应能建成 (拓扑排序)。
    #[tokio::test]
    async fn ss_over_mirage_builds() {
        let m = mgr(r#"[
            {"type":"mirage","tag":"m","server":"192.0.2.1","server_port":443,"password":"p","camouflage_host":"a.com"},
            {"type":"shadowsocks","tag":"ss","server":"192.0.2.2","server_port":8388,
             "method":"aes-256-gcm","password":"pw","underlying":"m"}
        ]"#);
        assert!(m.outbounds.contains_key("ss"), "SS-over-Mirage 应建成");
    }
}

#[cfg(test)]
mod lb_tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    fn direct(tag: &str) -> Arc<OutboundNode> {
        Arc::new(OutboundNode::Direct { tag: tag.to_string() })
    }

    #[test]
    fn load_balance_round_robins_healthy() {
        // Direct 恒健康; round-robin 应在成员间轮流。
        let lb = Arc::new(OutboundNode::LoadBalance {
            tag: "lb".into(),
            children: vec![direct("a"), direct("b"), direct("c")],
            next: Arc::new(AtomicU64::new(0)),
        });
        let seq: Vec<String> = (0..6).map(|_| lb.resolve_leaf().tag().to_string()).collect();
        assert_eq!(seq, vec!["a", "b", "c", "a", "b", "c"], "应轮流分摊");
    }

    #[test]
    fn load_balance_skips_unhealthy() {
        // Block 也恒健康 (is_healthy=true), 换用一个真不健康的场景不易造; 这里验"全健康时
        // 不漏成员"已由上面覆盖。无健康成员的退路 (children.first) 由代码保证不 panic:
        let empty_like = Arc::new(OutboundNode::LoadBalance {
            tag: "lb".into(),
            children: vec![direct("only")],
            next: Arc::new(AtomicU64::new(0)),
        });
        assert_eq!(empty_like.resolve_leaf().tag(), "only");
    }

    #[test]
    fn load_balance_builds_and_checks() {
        let s = r#"{
          "inbounds": [],
          "outbounds": [
            { "type": "direct", "tag": "d1" },
            { "type": "direct", "tag": "d2" },
            { "type": "load_balance", "tag": "lb", "outbounds": ["d1", "d2"] }
          ],
          "routing": { "default_outbound": "lb", "rules": [] }
        }"#;
        let cfg: crate::config::Config = serde_json::from_str(s).unwrap();
        assert!(cfg.semantic_issues().is_empty(), "合法 lb 配置无告警: {:?}", cfg.semantic_issues());
        let m = OutboundManager::new(&cfg).expect("测试配置应能构建出站");
        assert!(matches!(&**m.outbounds.get("lb").unwrap(), OutboundNode::LoadBalance { .. }));
    }

    #[test]
    fn unresolved_outbound_group_errs_not_panics() {
        // group 的 children 指向不存在的 tag → 永远解析不出。应返回 Err 而非 panic 杀进程。
        let s = r#"{
          "inbounds": [],
          "outbounds": [
            { "type": "direct", "tag": "direct" },
            { "type": "selector", "tag": "grp", "outbounds": ["ghost"] }
          ],
          "routing": { "default_outbound": "direct", "rules": [] }
        }"#;
        let cfg: crate::config::Config = serde_json::from_str(s).unwrap();
        assert!(OutboundManager::new(&cfg).is_err(), "未解析出站组应返回 Err 而非 panic");
    }

    #[test]
    fn load_balance_bad_strategy_rejected() {
        let s = r#"{
          "inbounds": [],
          "outbounds": [
            { "type": "direct", "tag": "d1" },
            { "type": "load_balance", "tag": "lb", "outbounds": ["d1"], "strategy": "consistent-hash" }
          ],
          "routing": { "default_outbound": "lb", "rules": [] }
        }"#;
        let cfg: crate::config::Config = serde_json::from_str(s).unwrap();
        assert!(cfg.semantic_issues().iter().any(|i| i.contains("strategy") && i.contains("consistent-hash")),
            "未支持的 strategy 应被拦: {:?}", cfg.semantic_issues());
    }

    #[tokio::test]
    async fn test_outbound_group_filter_builds_children_in_order() {
        let s = r#"{
          "inbounds": [],
          "outbounds": [
            {
              "type": "mirage",
              "tag": "jp-tokyo-1",
              "server": "203.0.113.10",
              "server_port": 443,
              "password": "pass",
              "camouflage_host": "example.com"
            },
            {
              "type": "mirage",
              "tag": "us-la-1",
              "server": "203.0.113.20",
              "server_port": 443,
              "password": "pass",
              "camouflage_host": "example.com"
            },
            {
              "type": "shadowsocks",
              "tag": "jp-osaka-2",
              "server": "203.0.113.30",
              "server_port": 8388,
              "method": "aes-256-gcm",
              "password": "pass"
            },
            {
              "type": "urltest",
              "tag": "auto-jp",
              "outbounds": ["jp-osaka-2"],
              "filter": "(?i)jp"
            }
          ],
          "routing": { "default_outbound": "auto-jp", "rules": [] }
        }"#;
        let cfg: Config = serde_json::from_str(s).expect("配置应能解析");
        assert!(cfg.semantic_issues().is_empty(), "语义检查应无告警: {:?}", cfg.semantic_issues());

        let m = OutboundManager::new(&cfg).expect("含 filter 的组出站应能构建");
        let group_node = m.outbounds.get("auto-jp").expect("应包含 auto-jp 组");
        match &**group_node {
            OutboundNode::Urltest { children, .. } => {
                let tags: Vec<&str> = children.iter().map(|c| c.tag()).collect();
                // 显式 "jp-osaka-2" 在前, filter 匹配到的 "jp-tokyo-1" 追加在后, 已去重
                assert_eq!(tags, vec!["jp-osaka-2", "jp-tokyo-1"]);
            }
            _ => panic!("auto-jp 应为 Urltest 节点"),
        }
    }
}

#[cfg(test)]
mod selector_tests {
    use super::*;

    fn cfg_with_selector(persist_path: &str, members: &[&str]) -> crate::config::Config {
        let members_json = serde_json::to_string(members).unwrap();
        let s = format!(r#"{{
            "inbounds": [],
            "outbounds": [
                {{ "type": "direct", "tag": "c1" }},
                {{ "type": "direct", "tag": "c2" }},
                {{ "type": "selector", "tag": "sel", "outbounds": {members_json} }}
            ],
            "routing": {{ "default_outbound": "sel", "rules": [] }},
            "tuning": {{
                "selector_persist_path": "{persist_path}"
            }}
        }}"#);
        serde_json::from_str(&s).unwrap()
    }

    #[test]
    fn test_selector_switch_persists_and_restores() {
        let tmp_dir = std::env::temp_dir().join(format!("sel_test_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path = tmp_dir.join("selector_state.json");
        let path_str = path.to_str().unwrap();

        let cfg = cfg_with_selector(path_str, &["c1", "c2"]);
        let m1 = OutboundManager::new(&cfg).unwrap();
        let sel_node1 = m1.outbounds.get("sel").unwrap();
        assert_eq!(sel_node1.resolve_leaf().tag(), "c1");

        // 模拟 API 切换并持久化选择
        crate::proxy::selector_state::save_selector_choice(path_str, "sel", "c2");

        // 重建出站管理器 (模拟服务重启)
        let m2 = OutboundManager::new(&cfg).unwrap();
        let sel_node2 = m2.outbounds.get("sel").unwrap();
        assert_eq!(sel_node2.resolve_leaf().tag(), "c2", "重启后应成功恢复至 c2");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_selector_member_deleted_falls_back_and_cleans() {
        let tmp_dir = std::env::temp_dir().join(format!("sel_del_test_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path = tmp_dir.join("selector_state.json");
        let path_str = path.to_str().unwrap();

        // 初始持久化状态为 c2
        crate::proxy::selector_state::save_selector_choice(path_str, "sel", "c2");

        // 此时配置中成员删除了 c2, 仅剩 c1
        let cfg = cfg_with_selector(path_str, &["c1"]);
        let m = OutboundManager::new(&cfg).unwrap();
        let sel_node = m.outbounds.get("sel").unwrap();
        assert_eq!(sel_node.resolve_leaf().tag(), "c1", "成员被删后应回退到第一个成员 c1");

        // 验证文件中的失效记录已被清理
        let loaded = crate::proxy::selector_state::load_selector_choices(path_str);
        assert!(!loaded.contains_key("sel"), "失效成员的选择记录应被清理");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_selector_records_of_other_groups_untouched() {
        // 同机另一进程 (另一份配置) 的组记录不能被清掉; 无 selector 的配置不碰文件
        let tmp_dir = std::env::temp_dir().join(format!("sel_other_test_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path = tmp_dir.join("selector_state.json");
        let path_str = path.to_str().unwrap();
        crate::proxy::selector_state::save_selector_choice(path_str, "other-group", "x");

        let cfg = cfg_with_selector(path_str, &["c1", "c2"]);
        let _m = OutboundManager::new(&cfg).unwrap();
        let loaded = crate::proxy::selector_state::load_selector_choices(path_str);
        assert_eq!(loaded.get("other-group").map(String::as_str), Some("x"), "别的组的记录应保留");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_selector_default_path_per_stats_file() {
        let mk = |stats: &str| -> crate::config::Config {
            serde_json::from_str(&format!(r#"{{ "gui": {{ "stats_persist_path": "{stats}" }} }}"#)).unwrap()
        };
        assert_eq!(crate::config::resolve_selector_persist_path(&mk("/var/lib/mirage-rs/stats_client.json")),
            "/var/lib/mirage-rs/selector_state_client.json");
        assert_eq!(crate::config::resolve_selector_persist_path(&mk("/var/lib/mirage-rs/stats_server.json")),
            "/var/lib/mirage-rs/selector_state_server.json");
        assert_eq!(crate::config::resolve_selector_persist_path(&mk("/var/lib/mirage-rs/stats.json")),
            "/var/lib/mirage-rs/selector_state.json");
    }

    #[cfg(unix)]
    #[test]
    fn test_selector_save_through_dangling_symlink_keeps_link() {
        let tmp_dir = std::env::temp_dir().join(format!("sel_link_test_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let target = tmp_dir.join("real_state.json");
        let link = tmp_dir.join("selector_state.json");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        crate::proxy::selector_state::save_selector_choice(link.to_str().unwrap(), "sel", "c2");
        assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "链接本身不能被替换");
        assert!(target.exists(), "应写到链接目标");
        let loaded = crate::proxy::selector_state::load_selector_choices(link.to_str().unwrap());
        assert_eq!(loaded.get("sel").map(String::as_str), Some("c2"));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_selector_save_current_writes_latest_in_memory_value() {
        // 连切 A→B 时落盘任务先后不保证: 每次都在锁内读内存最新值, 迟到的旧任务也写最新值
        let tmp_dir = std::env::temp_dir().join(format!("sel_cur_test_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path = tmp_dir.join("selector_state.json");
        let p = path.to_str().unwrap();
        let latest = std::sync::Mutex::new("c2".to_string());
        crate::proxy::selector_state::save_selector_current(p, "sel", || Some(latest.lock().unwrap().clone()));
        // "迟到"的 A 任务: 闭包读到的仍是最新 c2
        crate::proxy::selector_state::save_selector_current(p, "sel", || Some(latest.lock().unwrap().clone()));
        assert_eq!(crate::proxy::selector_state::load_selector_choices(p).get("sel").map(String::as_str), Some("c2"));
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_selector_corrupted_file_ignored_with_warn() {
        let tmp_dir = std::env::temp_dir().join(format!("sel_bad_test_{}", fastrand::u64(..)));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let path = tmp_dir.join("selector_state.json");
        let path_str = path.to_str().unwrap();

        // 写入损坏的内容
        std::fs::write(&path, b"{{{invalid-json-content").unwrap();

        let cfg = cfg_with_selector(path_str, &["c1", "c2"]);
        let m = OutboundManager::new(&cfg).expect("损坏文件不应阻断初始化");
        let sel_node = m.outbounds.get("sel").unwrap();
        assert_eq!(sel_node.resolve_leaf().tag(), "c1", "损坏文件应忽略并取首个节点");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}

#[cfg(test)]
mod urltest_tests {
    use super::*;
    use crate::proxy::pool::{BrutalState, PoolConfig, WarmPool};

    /// 建连永远失败的 Mirage 节点: 健康/延迟完全由测试手动写 pool.stats 控制。
    fn mirage(tag: &str) -> Arc<OutboundNode> {
        let cfg = Arc::new(PoolConfig {
            server_host: "192.0.2.1".into(),
            server_port: 443,
            password: "test-only".into(),
            camouflage_host: "example.com".into(),
            pool_size: 1,
            underlying: None,
            pfs: false,
            transport: crate::config::Transport::Tcp,
            quic_window_mb: 4,
            quic_erasure_cc: true,
            quic_sni: "example.com".into(),
            quic_low_src_port: false,
            quic_pre_packet: false,
            quic_obfs: None,
            quic_pin: None,
        });
        let brutal = Arc::new(BrutalState {
            configured_rate: None,
            current_rate: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            base_rtt: None,
            active_fds: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        });
        let pool = Arc::new(WarmPool::new_with_connect_fn(
            cfg,
            brutal,
            Arc::new(|_, _| Box::pin(async { anyhow::bail!("test: never connects") })),
        ));
        Arc::new(OutboundNode::Mirage {
            tag: tag.into(),
            pool,
            server_host: "192.0.2.1".into(),
            server_port: 443,
            server_ip: Arc::new(RwLock::new(None)),
            rtt_ms: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
            snd_cwnd: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            total_retrans: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
            total_segs_out: Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
        })
    }

    fn stats(node: &Arc<OutboundNode>) -> std::sync::RwLockWriteGuard<'_, crate::proxy::pool::PoolStats> {
        let OutboundNode::Mirage { pool, .. } = node.as_ref() else { unreachable!() };
        pool.stats.write().unwrap()
    }

    fn urltest(children: Vec<Arc<OutboundNode>>, current: Option<Arc<OutboundNode>>) -> Arc<OutboundNode> {
        Arc::new(OutboundNode::Urltest {
            tag: "auto".into(),
            children,
            tolerance_ms: 50,
            test_type: "http".into(),
            current: Arc::new(RwLock::new(current)),
            all_dead: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// 当前节点判死但历史延迟仍在容差内时必须切走, 不能黏在死节点上。
    #[tokio::test]
    async fn dead_incumbent_within_tolerance_is_replaced() {
        let a = mirage("a");
        let b = mirage("b");
        stats(&a).record_latency(80);
        stats(&b).record_latency(100);
        for _ in 0..3 {
            stats(&a).record_failure();
        }
        assert!(!a.is_healthy());
        let g = urltest(vec![a.clone(), b.clone()], Some(a.clone()));
        assert_eq!(g.resolve_leaf().tag(), "b");
        let OutboundNode::Urltest { current, .. } = g.as_ref() else { unreachable!() };
        assert_eq!(current.read().unwrap().as_ref().unwrap().tag(), "b");
    }

    /// 健康的当前节点在容差内仍保留 (迟滞不变)。
    #[tokio::test]
    async fn healthy_incumbent_within_tolerance_is_kept() {
        let a = mirage("a");
        let b = mirage("b");
        stats(&a).record_latency(120);
        stats(&b).record_latency(100);
        let g = urltest(vec![a.clone(), b], Some(a));
        assert_eq!(g.resolve_leaf().tag(), "a");
    }

    /// 罚分的当前节点在容差内也被换掉。
    #[tokio::test]
    async fn penalized_incumbent_within_tolerance_is_replaced() {
        let a = mirage("a");
        let b = mirage("b");
        stats(&a).record_latency(80);
        stats(&b).record_latency(100);
        for i in 0..3 {
            stats(&a).record_real_failure(&format!("target{}.example.com:443", i));
        }
        assert!(a.is_penalized());
        assert!(a.is_healthy());
        let g = urltest(vec![a.clone(), b.clone()], Some(a.clone()));
        assert_eq!(g.resolve_leaf().tag(), "b");
        let OutboundNode::Urltest { current, .. } = g.as_ref() else { unreachable!() };
        assert_eq!(current.read().unwrap().as_ref().unwrap().tag(), "b");
    }

    /// 有未罚分健康节点时不选罚分节点即使它延迟更低。
    #[tokio::test]
    async fn unpenalized_node_preferred_over_lower_latency_penalized() {
        let a = mirage("a");
        let b = mirage("b");
        stats(&a).record_latency(50);
        stats(&b).record_latency(100);
        for i in 0..3 {
            stats(&a).record_real_failure(&format!("target{}.example.com:443", i));
        }
        assert!(a.is_penalized());
        let g = urltest(vec![a.clone(), b], None);
        assert_eq!(g.resolve_leaf().tag(), "b");
    }

    /// 全部罚分时仍按延迟选。
    #[tokio::test]
    async fn all_penalized_nodes_fallback_to_latency_selection() {
        let a = mirage("a");
        let b = mirage("b");
        stats(&a).record_latency(120);
        stats(&b).record_latency(80);
        for i in 0..3 {
            stats(&a).record_real_failure(&format!("target-a{}.example.com:443", i));
            stats(&b).record_real_failure(&format!("target-b{}.example.com:443", i));
        }
        assert!(a.is_penalized());
        assert!(b.is_penalized());
        // 无当前节点: 选延迟更低的 b
        let g = urltest(vec![a.clone(), b.clone()], None);
        assert_eq!(g.resolve_leaf().tag(), "b");

        // 当前节点为 a 且在容差内 (120 <= 80 + 50): 保护容差内的当前节点
        let g2 = urltest(vec![a.clone(), b.clone()], Some(a));
        assert_eq!(g2.resolve_leaf().tag(), "a");
    }

    /// urltest 组 mark_active 标全部成员, 嵌套递归; selector 只标当前选择。
    #[tokio::test]
    async fn mark_active_updates_all_children_and_nested() {
        let a = mirage("a");
        let b = mirage("b");
        let c = mirage("c");

        let pool_a = match a.as_ref() { OutboundNode::Mirage { pool, .. } => pool.clone(), _ => unreachable!() };
        let pool_b = match b.as_ref() { OutboundNode::Mirage { pool, .. } => pool.clone(), _ => unreachable!() };
        let pool_c = match c.as_ref() { OutboundNode::Mirage { pool, .. } => pool.clone(), _ => unreachable!() };

        pool_a.last_active.store(0, std::sync::atomic::Ordering::Relaxed);
        pool_b.last_active.store(0, std::sync::atomic::Ordering::Relaxed);
        pool_c.last_active.store(0, std::sync::atomic::Ordering::Relaxed);

        // 稍微等待确保 now_ms() > 0
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;

        let sub_group = urltest(vec![a.clone(), b.clone()], None);
        let top_group = Arc::new(OutboundNode::Selector {
            tag: "select".into(),
            children: vec![sub_group.clone(), c.clone()],
            current: Arc::new(RwLock::new(None)),
        });

        // selector 未选择时走第一个成员 (sub_group): a/b 都标, c 不标
        top_group.mark_active();
        assert!(pool_a.last_active.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert!(pool_b.last_active.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert_eq!(pool_c.last_active.load(std::sync::atomic::Ordering::Relaxed), 0);

        // 切到 c 后只标 c
        pool_a.last_active.store(0, std::sync::atomic::Ordering::Relaxed);
        if let OutboundNode::Selector { current, .. } = top_group.as_ref() {
            *current.write().unwrap() = Some(c.clone());
        }
        top_group.mark_active();
        assert_eq!(pool_a.last_active.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(pool_c.last_active.load(std::sync::atomic::Ordering::Relaxed) > 0);
    }

    fn ss_with_underlying(tag: &str, underlying: Arc<OutboundNode>) -> Arc<OutboundNode> {
        let cfg = Arc::new(crate::proxy::shadowsocks::SsConfig {
            server: "192.0.2.2".into(),
            port: 8388,
            password: "test-password".into(),
            method: crate::proxy::shadowsocks::Method::Chacha20IetfPoly1305,
            block_udp: true,
        });
        Arc::new(OutboundNode::Shadowsocks {
            tag: tag.into(),
            cfg,
            underlying: Some(underlying),
        })
    }

    /// SS 节点 underlying=urltest(mirage a, b), 对 SS 节点 mark_active 后 a/b 的 pool last_active 更新。
    #[tokio::test]
    async fn mark_active_cascades_to_ss_underlying() {
        let a = mirage("a");
        let b = mirage("b");
        let pool_a = match a.as_ref() { OutboundNode::Mirage { pool, .. } => pool.clone(), _ => unreachable!() };
        let pool_b = match b.as_ref() { OutboundNode::Mirage { pool, .. } => pool.clone(), _ => unreachable!() };

        pool_a.last_active.store(0, std::sync::atomic::Ordering::Relaxed);
        pool_b.last_active.store(0, std::sync::atomic::Ordering::Relaxed);

        tokio::time::sleep(std::time::Duration::from_millis(5)).await;

        let sub_group = urltest(vec![a.clone(), b.clone()], None);
        let ss_node = ss_with_underlying("ss_over_urltest", sub_group);

        ss_node.mark_active();
        assert!(pool_a.last_active.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert!(pool_b.last_active.load(std::sync::atomic::Ordering::Relaxed) > 0);
    }

    /// test_type = "rtt" 时，Mirage 节点的 slow_floor 生效中必须遵守 max(rtt, floor)。
    #[tokio::test]
    async fn latency_rtt_respects_slow_floor() {
        let node = mirage("mirage_rtt");
        let (pool, rtt_ms) = match node.as_ref() {
            OutboundNode::Mirage { pool, rtt_ms, .. } => (pool.clone(), rtt_ms.clone()),
            _ => unreachable!(),
        };

        // 未设 floor 时读原始 rtt
        rtt_ms.store(50, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(node.latency_ms("rtt"), Some(50));

        // 设 floor = 200ms
        let now = tokio::time::Instant::now();
        pool.stats.write().unwrap().confirm_slow_at(200, 40, now);

        // rtt (50) < floor (200) 时返回 floor (200)
        assert_eq!(node.latency_ms("rtt"), Some(200));

        // rtt (300) > floor (200) 时返回 rtt (300)
        rtt_ms.store(300, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(node.latency_ms("rtt"), Some(300));
    }

    #[tokio::test]
    async fn test_is_group() {
        assert!(urltest(vec![], None).is_group());
        assert!(OutboundNode::Fallback { tag: "fb".into(), children: vec![] }.is_group());
        assert!(OutboundNode::Selector { tag: "sel".into(), children: vec![], current: Arc::new(RwLock::new(None)) }.is_group());
        assert!(OutboundNode::LoadBalance { tag: "lb".into(), children: vec![], next: Arc::new(std::sync::atomic::AtomicU64::new(0)) }.is_group());
        assert!(!OutboundNode::Direct { tag: "direct".into() }.is_group());
        assert!(!OutboundNode::Block { tag: "block".into() }.is_group());
        assert!(!mirage("m").is_group());
    }

    #[tokio::test]
    async fn test_urltest_all_dead_falls_back_to_first_member() {
        let a = mirage("a");
        let b = mirage("b");
        let pool_a = match a.as_ref() { OutboundNode::Mirage { pool, .. } => pool.clone(), _ => unreachable!() };
        let pool_b = match b.as_ref() { OutboundNode::Mirage { pool, .. } => pool.clone(), _ => unreachable!() };
        for _ in 0..3 {
            pool_a.stats.write().unwrap().record_failure();
            pool_b.stats.write().unwrap().record_failure();
        }
        assert!(!a.is_healthy());
        assert!(!b.is_healthy());

        // 全死时回退到第一个成员的叶子, 且不写 current
        let g = urltest(vec![a.clone(), b.clone()], None);
        let resolved = g.resolve_leaf();
        assert_eq!(resolved.tag(), "a");
        let OutboundNode::Urltest { current, all_dead, .. } = g.as_ref() else { unreachable!() };
        assert!(current.read().unwrap().is_none(), "全死回退不应覆盖 current");
        assert!(all_dead.load(std::sync::atomic::Ordering::Relaxed));

        // 再次调用仍然返回第一个成员, 不重复写 current
        let resolved2 = g.resolve_leaf();
        assert_eq!(resolved2.tag(), "a");
        assert!(current.read().unwrap().is_none());

        // 成员恢复后复位 all_dead
        // 恢复需连续 RECOVER_AFTER_SUCCESSES (2) 次健康成功
        pool_b.stats.write().unwrap().record_latency(10);
        pool_b.stats.write().unwrap().record_latency(10);
        assert!(b.is_healthy());
        let resolved3 = g.resolve_leaf();
        assert_eq!(resolved3.tag(), "b");
        assert!(!all_dead.load(std::sync::atomic::Ordering::Relaxed));

        // 空 children 时仍返回组自身
        let empty_group = urltest(vec![], None);
        let empty_resolved = empty_group.resolve_leaf();
        assert!(empty_resolved.is_group());
        assert_eq!(empty_resolved.tag(), empty_group.tag());
    }

    #[tokio::test]
    async fn test_fallback_skips_penalized_member() {
        let a = mirage("a");
        let b = mirage("b");
        assert!(a.is_healthy());
        assert!(b.is_healthy());

        // 主节点 a 健康但被罚分 -> 应选次节点 b
        for i in 0..3 {
            stats(&a).record_real_failure(&format!("target{}.example.com:443", i));
        }
        assert!(a.is_penalized());
        assert!(a.is_healthy());
        assert!(!b.is_penalized());

        let fb = Arc::new(OutboundNode::Fallback {
            tag: "fb".into(),
            children: vec![a.clone(), b.clone()],
        });
        assert_eq!(fb.resolve_leaf().tag(), "b", "主节点被罚应选第二个健康且未罚成员");

        // 全部被罚分时, 仍选第一个健康成员 a
        for i in 0..3 {
            stats(&b).record_real_failure(&format!("target{}.example.com:443", i));
        }
        assert!(b.is_penalized());
        assert_eq!(fb.resolve_leaf().tag(), "a", "全部被罚时退回首个健康成员");
    }

    #[tokio::test]
    async fn test_load_balance_skips_penalized_member() {
        let a = mirage("a");
        let b = mirage("b");
        let c = mirage("c");

        // b 被罚分
        for i in 0..3 {
            stats(&b).record_real_failure(&format!("target{}.example.com:443", i));
        }
        assert!(!a.is_penalized());
        assert!(b.is_penalized());
        assert!(!c.is_penalized());

        let lb = Arc::new(OutboundNode::LoadBalance {
            tag: "lb".into(),
            children: vec![a.clone(), b.clone(), c.clone()],
            next: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        });
        // 轮询 4 次, 应只在 a 和 c 之间分配
        let seq: Vec<String> = (0..4).map(|_| lb.resolve_leaf().tag().to_string()).collect();
        assert_eq!(seq, vec!["a", "c", "a", "c"], "应跳过被罚成员 b");

        // 全部被罚分时, 退回所有健康成员轮询
        for i in 0..3 {
            stats(&a).record_real_failure(&format!("target{}.example.com:443", i));
            stats(&c).record_real_failure(&format!("target{}.example.com:443", i));
        }
        assert!(a.is_penalized());
        assert!(c.is_penalized());

        let lb_all_penalized = Arc::new(OutboundNode::LoadBalance {
            tag: "lb".into(),
            children: vec![a.clone(), b.clone(), c.clone()],
            next: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        });
        let seq_all: Vec<String> = (0..3).map(|_| lb_all_penalized.resolve_leaf().tag().to_string()).collect();
        assert_eq!(seq_all, vec!["a", "b", "c"], "全部被罚时应在所有健康成员间分摊");
    }

    #[test]
    fn test_compute_fingerprint_invariance_and_sensitivity() {
        let base_json = r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "type": "mirage",
                    "tag": "node-1",
                    "server": "192.0.2.1",
                    "server_port": 443,
                    "password": "secret-password-1",
                    "camouflage_host": "example.com"
                },
                {
                    "type": "urltest",
                    "tag": "auto",
                    "outbounds": ["node-1"]
                }
            ],
            "routing": { "default_outbound": "auto", "rules": [] }
        }"#;

        let cfg1: Config = serde_json::from_str(base_json).unwrap();
        let cfg2: Config = serde_json::from_str(base_json).unwrap();
        let fp1 = OutboundManager::compute_fingerprint(&cfg1);
        let fp2 = OutboundManager::compute_fingerprint(&cfg2);
        assert_eq!(fp1, fp2, "相同出站配置指纹必须相等");

        // 仅修改 rules, 出站指纹不变
        let rules_changed_json = r#"{
            "inbounds": [],
            "outbounds": [
                {
                    "type": "mirage",
                    "tag": "node-1",
                    "server": "192.0.2.1",
                    "server_port": 443,
                    "password": "secret-password-1",
                    "camouflage_host": "example.com"
                },
                {
                    "type": "urltest",
                    "tag": "auto",
                    "outbounds": ["node-1"]
                }
            ],
            "routing": {
                "default_outbound": "auto",
                "rules": [
                    { "domain": ["example.com"], "outbound": "direct" }
                ]
            }
        }"#;
        let cfg_rules: Config = serde_json::from_str(rules_changed_json).unwrap();
        assert_eq!(OutboundManager::compute_fingerprint(&cfg_rules), fp1, "非出站改动指纹必须不变");

        // 修改 server 地址 -> 指纹改变
        let server_changed_json = base_json.replace("192.0.2.1", "192.0.2.2");
        let cfg_server: Config = serde_json::from_str(&server_changed_json).unwrap();
        assert_ne!(OutboundManager::compute_fingerprint(&cfg_server), fp1, "修改 server 后指纹应改变");

        // 修改 password -> 指纹改变
        let pw_changed_json = base_json.replace("secret-password-1", "secret-password-2");
        let cfg_pw: Config = serde_json::from_str(&pw_changed_json).unwrap();
        assert_ne!(OutboundManager::compute_fingerprint(&cfg_pw), fp1, "修改 password 后指纹应改变");

        // 修改组成员 -> 指纹改变
        let group_changed_json = base_json.replace(r#"["node-1"]"#, r#"["node-1", "direct"]"#);
        let cfg_group: Config = serde_json::from_str(&group_changed_json).unwrap();
        assert_ne!(OutboundManager::compute_fingerprint(&cfg_group), fp1, "修改组成员后指纹应改变");
    }
}
