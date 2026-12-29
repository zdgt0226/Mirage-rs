use anyhow::Context;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

pub struct FakeIpMapper {
    network: u32,
    mask: u32,
    prefix_len: u8,
    next_ip: RwLock<u32>,
    /// 槽位时间戳的单调发号器 (fetch_add+1 产出全局唯一 ts, 存放在 ip_to_domain 条目内,
    /// 稀疏按活跃条目分配 —— /8 零 upfront 内存开销且无大范围线性扫描)。
    use_seq: AtomicU64,
    domain_to_ip: RwLock<HashMap<String, Ipv4Addr>>,
    ip_to_domain: RwLock<HashMap<Ipv4Addr, (String, AtomicU64)>>,
    /// 持久化文件路径 (None = 纯内存)。
    persist_path: Option<PathBuf>,
    /// 有新分配就置 true; flush 后清。避免无变化时空写盘。
    dirty: AtomicBool,
    /// 串行化落盘: dirty.swap 只挡"无变化空写", 挡不住"周期 flush 写 .tmp 途中新分配置脏、
    /// 关服 flush 又过了 dirty.swap"这种两个 flush 同写一个 .tmp 的窄竞态 → 文件交错损坏。
    /// 落盘全程持此锁, 两个 flush 各自完整写+rename, 不交错。
    flush_lock: std::sync::Mutex<()>,
    /// fake-ip 排除域名匹配器 (suffix/keyword/regex/full)。命中者不分配 fake-IP, DNS 走真实解析 (见 dns::server)。
    /// ArcSwap: 配置热重载 (lib.rs reload hook → [`FakeIpMapper::update_exclude`]) 原子换新,
    /// 读路径无锁。
    exclude: ArcSwap<crate::dns::domain_match::DomainMatcher>,
}

impl FakeIpMapper {
    pub fn new(cidr: &str) -> anyhow::Result<Self> {
        Self::with_persist(cidr, None)
    }

    /// 带持久化: persist_path 设了则启动尝试加载已有映射 (缺失/损坏则空启动)。
    pub fn with_persist(cidr: &str, persist_path: Option<String>) -> anyhow::Result<Self> {
        // Simple CIDR parsing like "198.18.0.0/16"
        let parts: Vec<&str> = cidr.split('/').collect();
        if parts.len() != 2 {
            return Err(anyhow::anyhow!("Invalid CIDR format"));
        }
        let ip: Ipv4Addr = parts[0].parse()?;
        let prefix: u32 = parts[1].parse()?;

        // 上界: fake-ip 段需至少 3 个主机位 (跳过 .0/.1/broadcast 后仍有可分配空间),
        // /30-/32 会发出范围外 IP → prefix <= 29。下界: 至少 /8。
        if !(8..=29).contains(&prefix) {
            return Err(anyhow::anyhow!(
                "fake-ip CIDR prefix /{prefix} out of range (must be /8../29)"
            ));
        }

        let mask = !0u32 << (32 - prefix);
        let network = u32::from(ip) & mask;

        let mapper = Self {
            network,
            mask,
            prefix_len: prefix as u8,
            next_ip: RwLock::new(network + 2), // Start at .2
            domain_to_ip: RwLock::new(HashMap::new()),
            ip_to_domain: RwLock::new(HashMap::new()),
            use_seq: AtomicU64::new(0),
            persist_path: persist_path.map(PathBuf::from),
            dirty: AtomicBool::new(false),
            flush_lock: std::sync::Mutex::new(()),
            exclude: ArcSwap::from_pointee(crate::dns::domain_match::DomainMatcher::default()),
        };

        if let Some(p) = &mapper.persist_path {
            if p.exists() {
                if let Err(e) = mapper.load(p) {
                    tracing::warn!("[FAKEIP] failed to load persist cache {} ({}), starting empty", p.display(), e);
                }
            }
        }
        Ok(mapper)
    }

    /// 链式设排除名单 (config `fakeip.exclude`, 结构化 domain/suffix/keyword/regex),
    /// 见 [`crate::dns::domain_match::DomainMatcher`]。
    pub fn with_exclude(self, exclude: &crate::config::DomainRuleSet) -> Self {
        self.exclude
            .store(Arc::new(crate::dns::domain_match::DomainMatcher::from_ruleset(exclude)));
        self
    }

    /// 热重载更新排除名单 (lib.rs reload hook 在配置变化后调用)。整个匹配器原子换新,
    /// 不阻塞并发查询/分配; 传空名单 = 清空排除。
    pub fn update_exclude(&self, exclude: &crate::config::DomainRuleSet) {
        self.exclude
            .store(Arc::new(crate::dns::domain_match::DomainMatcher::from_ruleset(exclude)));
    }

    /// 域名是否在 fake-ip 排除名单 (domain/suffix/keyword/regex 任一命中)。命中者不给 fake-IP,
    /// DNS 返真实解析 (见 dns::server::process_query)。
    pub fn is_excluded(&self, domain: &str) -> bool {
        self.exclude.load().matches(domain)
    }

    /// 从持久化文件恢复映射 + next_ip。行格式: `next_ip=<u32>` 或 `<ip> <domain>`。
    /// 只接受落在本 range 的 IP (换过 fakeip 网段的旧缓存自动丢弃)。best-effort 解析。
    ///
    /// 域名经 [`normalize_domain`] 规整 (去尾点/小写), 含 ASCII 控制字符的行拒绝 ——
    /// 防被篡改的缓存用 `\n`/`\r` 伪造行破坏行式持久化。重复/冲突行按"后行胜出"修复,
    /// 始终保持 d2i/i2d 严格双射 (见循环内 fixup)。
    fn load(&self, path: &Path) -> anyhow::Result<()> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read fake-ip persist file: {}", path.display()))?;
        let mut d2i = self.domain_to_ip.write().unwrap_or_else(|e| e.into_inner());
        let mut i2d = self.ip_to_domain.write().unwrap_or_else(|e| e.into_inner());
        let mut loaded_next: Option<u32> = None;
        let mut count = 0usize;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(v) = line.strip_prefix("next_ip=") {
                loaded_next = v.trim().parse().ok();
                continue;
            }
            let mut it = line.splitn(2, ' ');
            let (ip_s, dom) = match (it.next(), it.next()) {
                (Some(a), Some(b)) if !b.is_empty() => (a, b),
                _ => continue,
            };
            let ip: Ipv4Addr = match ip_s.parse() {
                Ok(i) => i,
                Err(_) => continue,
            };
            if (u32::from(ip) & self.mask) != self.network {
                continue; // 不在本 range, 丢弃 (换过网段)
            }
            // 排除网络号(.0)/.1/广播: 分配器本就从 network+2 起、跳过这三个 (见 lookup_or_assign),
            // 合法缓存不会有; 被篡改的缓存若含它们, 拒之 (卫生, 免把保留地址映射给域名)。
            let host = u32::from(ip) & !self.mask;
            if host < 2 || host == (!self.mask) {
                continue;
            }
            let dom = match normalize_domain(dom) {
                Some(d) => d,
                None => continue, // 控制字符/空域名 → 拒 (防伪造行破坏持久化)
            };
            // 双射 fixup (后行胜出): 该 IP 已被旧域名占 → 先删旧域名的正向映射;
            // 该域名已有旧 IP → 先删旧 IP 的反向映射。否则双 map 会留下 stale 条目。
            // LRU 时间戳按文件行序递增 (越靠后越"新")。
            let ts = self.use_seq.fetch_add(1, Ordering::Relaxed) + 1;
            if let Some((old_dom, _)) = i2d.insert(ip, (dom.clone(), AtomicU64::new(ts))) {
                if old_dom != dom {
                    d2i.remove(&old_dom);
                }
            }
            if let Some(old_ip) = d2i.insert(dom.clone(), ip) {
                if old_ip != ip {
                    i2d.remove(&old_ip);
                }
            }
            count += 1;
        }
        if let Some(n) = loaded_next {
            // next_ip 必须落在 range 内、主机位 >= 2 (跳过 .0 网络/.1 网关) 且非广播,
            // 否则保留默认 network+2
            let host = n & !self.mask;
            if (n & self.mask) == self.network && host >= 2 && host != !self.mask {
                *self.next_ip.write().unwrap_or_else(|e| e.into_inner()) = n;
            }
        }
        tracing::info!("[FAKEIP] restored {} mappings from {}", count, path.display());
        Ok(())
    }

    /// 落盘 (仅 dirty 时)。先写 .tmp 再原子 rename。best-effort, 失败恢复 dirty 下轮重试。
    pub fn flush(&self) {
        let Some(path) = &self.persist_path else {
            return;
        };
        if !self.dirty.swap(false, Ordering::SeqCst) {
            return;
        }
        // 串行化真正的写盘 (见 flush_lock 注释)。持锁全程含 .tmp 写 + rename。
        let _flush_guard = self.flush_lock.lock().unwrap_or_else(|e| e.into_inner());
        // 短暂持读锁快照 (域名, IP), 出锁再格式化 —— 不长时间阻塞新分配。
        // 按域名排序: 持久化文件确定性 (同映射集 → 同文件, 可 diff/可测), 且恢复时
        // LRU 时间戳按稳定字典序重建 (HashMap 迭代序随机, 不排序则重载后淘汰顺序不可测)。
        let mut snapshot: Vec<(String, Ipv4Addr)> = {
            let d2i = self.domain_to_ip.read().unwrap_or_else(|e| e.into_inner());
            d2i.iter().map(|(d, ip)| (d.clone(), *ip)).collect()
        };
        snapshot.sort();
        let next = *self.next_ip.read().unwrap_or_else(|e| e.into_inner());

        let mut out = String::with_capacity(snapshot.len() * 32 + 64);
        out.push_str("# mirage-rs fake-ip persist v1\n");
        out.push_str(&format!("next_ip={}\n", next));
        for (dom, ip) in &snapshot {
            out.push_str(&format!("{} {}\n", ip, dom));
        }

        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent); // 目录不存在则建 (best-effort)
        }
        // 唯一 .tmp 文件名 (pid+纳秒): 跨进程/跨实例不互踩临时文件; 写盘走
        // 0600 + O_CREAT|O_EXCL|O_NOFOLLOW + sync_all (见 [`write_persist_file`])。
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let tmp_name = format!(
            ".{}.{}.{}.tmp",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id(),
            nanos
        );
        let tmp = path.with_file_name(tmp_name);
        if let Err(e) = write_persist_file(&tmp, out.as_bytes()) {
            tracing::warn!("[FAKEIP] failed to write temp cache {}: {}", tmp.display(), e);
            self.dirty.store(true, Ordering::SeqCst); // 恢复 dirty
            return;
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            tracing::warn!("[FAKEIP] failed to rename cache {}: {}", path.display(), e);
            let _ = std::fs::remove_file(&tmp);
            self.dirty.store(true, Ordering::SeqCst);
            return;
        }
        tracing::debug!("[FAKEIP] persisted {} mappings -> {}", snapshot.len(), path.display());
    }

    /// 启动周期落盘后台任务 (每 60s, 仅 dirty 才写)。持久化未启用则 no-op。
    pub fn spawn_flusher(self: Arc<Self>) {
        if self.persist_path.is_none() {
            return;
        }
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                // flush() 是同步磁盘写 (std::fs::write + rename)。丢 spawn_blocking, 否则每 60s
                // 会卡住承载它的 tokio worker 数毫秒~数秒 (机械盘/软路由闪存尤甚)。
                let mapper = self.clone();
                let _ = tokio::task::spawn_blocking(move || mapper.flush()).await;
            }
        });
    }

    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    pub fn lookup_or_assign(&self, domain: &str) -> Ipv4Addr {
        self.lookup_or_assign_with_eviction(domain).0
    }

    /// 查询或分配 fake-IP, 若触发槽位复用 (LRU 淘汰), 同时返回被淘汰的旧域名 (供上层
    /// 清理 XDP 缓存等)。
    ///
    /// 域名规整: 去 FQDN 尾点 + 小写 ("a.com." 与 "a.com" 命中同一条目)。
    /// 含 ASCII 控制字符 (\r \n \0 等) 的域名被拒绝: 不入映射、不落盘 (行式持久化
    /// 会被伪造行破坏)。签名不能返 None (server.rs 调用方直接消费 Ipv4Addr), 故返回
    /// **网段外哨兵 0.0.0.0**: is_fake_ip=false → 透明代理路径 fail-closed drop,
    /// 客户端亦无法连到该地址 —— 干净拒绝, 不占槽、不落盘、不产生跨域串味。
    pub fn lookup_or_assign_with_eviction(&self, domain: &str) -> (Ipv4Addr, Option<String>) {
        let domain = match normalize_domain(domain) {
            Some(d) => d,
            None => return (Ipv4Addr::UNSPECIFIED, None),
        };

        // 1. 快路径: 读锁命中 (常见). 只做一次原子 store 更新 LRU 时间戳, 不取任何写锁。
        {
            let d2i = self.domain_to_ip.read().unwrap_or_else(|e| e.into_inner());
            if let Some(&ip) = d2i.get(&domain) {
                let ts = self.use_seq.fetch_add(1, Ordering::Relaxed) + 1;
                if let Some((_, slot_ts)) = self
                    .ip_to_domain
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&ip)
                {
                    slot_ts.store(ts, Ordering::Relaxed);
                }
                return (ip, None);
            }
        }

        // 2. 慢路径: 分配新 IP. 持 domain_to_ip 写锁全程, 双检防两个并发同域名各占
        //    一个 IP. 槽位推进: next_ip 找空槽; range 满后走稀疏 LRU 淘汰 ——
        //    复用"最近使用"时间戳最早的已分配 IP (覆盖所有 usable 槽位, 无 off-by-one),
        //    并刷新新分配条目的时间戳 (空槽与复用槽统一赋新 ts)。
        let mut d2i = self.domain_to_ip.write().unwrap_or_else(|e| e.into_inner());
        if let Some(&ip) = d2i.get(&domain) {
            return (ip, None); // 双检: 慢路径拿锁期间别的线程已分配
        }

        let mut i2d = self.ip_to_domain.write().unwrap_or_else(|e| e.into_inner());
        let mut next = self.next_ip.write().unwrap_or_else(|e| e.into_inner());
        let usable = (!self.mask).saturating_sub(2) as usize; // 可分配主机数 (2..=!mask-1)

        let (ip_u32, mut evicted) = if i2d.len() >= usable {
            // range 满 → LRU 选中"最近使用"时间戳最早的已分配槽位 (覆盖全部 usable 槽位)
            let victim_ip = i2d
                .iter()
                .min_by_key(|(&ip, (_, ts))| (ts.load(Ordering::Relaxed), u32::from(ip)))
                .map(|(&ip, _)| u32::from(ip))
                .unwrap_or(self.network + 2);
            (victim_ip, None)
        } else {
            // 未充满 → next_ip 推进找空槽. 有界扫描跳过已占槽位.
            let mut cur = *next;
            let mut steps = 0;
            while i2d.contains_key(&Ipv4Addr::from(cur)) && steps < usable {
                cur = self.advance_next_ip(cur);
                steps += 1;
            }
            debug_assert!(
                !i2d.contains_key(&Ipv4Addr::from(cur)),
                "未充满时必有空槽, 有界扫描必命中"
            );
            (cur, None)
        };
        *next = self.advance_next_ip(ip_u32);

        let ip = Ipv4Addr::from(ip_u32);
        let ts = self.use_seq.fetch_add(1, Ordering::Relaxed) + 1;
        // 统一占用槽位: 若该 IP 之前被别的域名占着 (LRU 复用), 删掉旧域名的正向映射.
        if let Some((old_domain, _)) = i2d.insert(ip, (domain.clone(), AtomicU64::new(ts))) {
            if old_domain != domain {
                d2i.remove(&old_domain);
                tracing::debug!("[FAKEIP] {} slot LRU-evicted -> old domain [{}]", ip, old_domain);
                evicted = Some(old_domain);
            }
        }
        tracing::debug!("[FAKEIP] assign [{}] -> {} (used {}/~{})", domain, ip, d2i.len() + 1, usable);
        d2i.insert(domain, ip);
        self.dirty.store(true, Ordering::Relaxed); // 新分配 → 待落盘

        (ip, evicted)
    }

    /// next_ip 推进: +1, 主机位到广播 (!mask) 时回绕 network+2 (跳过 .0/.1/broadcast).
    fn advance_next_ip(&self, ip_u32: u32) -> u32 {
        let mut n = ip_u32 + 1;
        if (n & !self.mask) == !self.mask {
            n = self.network + 2;
        }
        n
    }

    pub fn lookup_domain(&self, ip: &Ipv4Addr) -> Option<String> {
        self.ip_to_domain
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(ip)
            .map(|(d, _)| d.clone())
    }

    pub fn is_fake_ip(&self, ip: &Ipv4Addr) -> bool {
        let ip_u32 = u32::from(*ip);
        (ip_u32 & self.mask) == self.network
    }
}

/// 域名规整 + 校验: 去 FQDN 尾点 (`.`)、转小写; 规整后为空或含 ASCII 控制字符
/// (`\r` `\n` `\0` 等, `char::is_control()`) 一律拒绝 (None) —— 持久化是行式格式
/// (`<ip> <domain>`), 控制字符会伪造行/破坏文件; 空域名会写出空行.
fn normalize_domain(domain: &str) -> Option<String> {
    let d = domain.trim_end_matches('.').to_lowercase();
    if d.is_empty() || d.chars().any(|c| c.is_control()) {
        None
    } else {
        Some(d)
    }
}

/// 写持久化临时文件: 0600 (域映射清单, 防其他用户读取) + O_CREAT|O_EXCL (已存在即拒,
/// 含预创建符号链接) + O_NOFOLLOW (防符号链接重定向写他人文件) + sync_all (rename 前
/// 落盘, 断电不残留半截文件)。调用方随后原子 rename。
#[cfg(unix)]
fn write_persist_file(tmp: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true)
        .create_new(true) // O_CREAT | O_EXCL
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW);
    let mut f = opts.open(tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// 非 Unix 回退: 普通写入 (无独占创建/权限位语义; rename 仍原子).
#[cfg(not(unix))]
fn write_persist_file(tmp: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(tmp, data)
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    #[test]
    fn rejects_too_small_prefix() {
        // /30-/32 主机位不足 (会发出范围外 IP) → 构造即拒; /29 是最小可用
        for p in [30u8, 31, 32] {
            assert!(FakeIpMapper::new(&format!("10.0.0.0/{p}")).is_err(), "/{p} 应被拒");
        }
        assert!(FakeIpMapper::new("10.0.0.0/29").is_ok(), "/29 应可用");
        assert!(FakeIpMapper::new("198.18.0.0/16").is_ok());
    }

    #[test]
    fn round_robin_bounds_both_maps_and_evicts_oldest() {
        // /29: 主机位 3, 可用 .2 .3 .4 .5 .6 (5 个, .7 广播回绕到 .2)
        let m = FakeIpMapper::new("10.0.0.0/29").unwrap();
        for i in 0..100 {
            m.lookup_or_assign(&format!("d{i}.example.com"));
        }
        let d2i = m.domain_to_ip.read().unwrap().len();
        let i2d = m.ip_to_domain.read().unwrap().len();
        // 两 map 都封顶在 range 容量 (5), 绝不是 100
        assert!(d2i <= 5, "domain_to_ip 必须有界 (round-robin 淘汰), 实际 {d2i}");
        assert_eq!(d2i, i2d, "两 map 一致 (无 stale 正向映射)");
        // 最老域名 d0 应已被淘汰
        assert!(
            m.domain_to_ip.read().unwrap().get("d0.example.com").is_none(),
            "最老域名 d0 应被 round-robin 淘汰"
        );
        // 最近域名 d99 应仍在, 且反查一致
        let ip99 = *m.domain_to_ip.read().unwrap().get("d99.example.com").unwrap();
        assert_eq!(
            m.lookup_domain(&ip99).as_deref(),
            Some("d99.example.com"),
            "最近域名正反映射一致"
        );
    }

    #[test]
    fn eviction_returns_old_domain() {
        // /29: 可用 5 个 IP (.2, .3, .4, .5, .6)
        let m = FakeIpMapper::new("10.0.0.0/29").unwrap();
        for i in 0..5 {
            let (_, evicted) = m.lookup_or_assign_with_eviction(&format!("d{i}.com"));
            assert_eq!(evicted, None, "前 5 个不应淘汰");
        }
        // 第 6 个触发复用 .2 (d0.com 的槽位)
        let (_, evicted) = m.lookup_or_assign_with_eviction("d5.com");
        assert_eq!(evicted.as_deref(), Some("d0.com"), "应淘汰 d0.com");
        assert_eq!(m.lookup_domain(&"10.0.0.2".parse().unwrap()).as_deref(), Some("d5.com"), "槽位已归新域名");
    }

    #[test]
    fn same_domain_stable_ip() {
        let m = FakeIpMapper::new("198.18.0.0/16").unwrap();
        let a = m.lookup_or_assign("stable.com");
        let b = m.lookup_or_assign("stable.com");
        assert_eq!(a, b, "同域名多次查询返回同一 fake-IP");
    }
}

#[cfg(test)]
mod persist_tests {
    use super::*;

    fn tmp_path(name: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("mirage_fakeip_{}_{}", nanos, name))
    }

    #[test]
    fn roundtrip_restores_mappings_and_next_ip() {
        let path = tmp_path("rt");
        let ps = path.to_str().unwrap().to_string();
        let (ip_a, ip_b);
        {
            let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(ps.clone())).unwrap();
            ip_a = m.lookup_or_assign("a.com");
            ip_b = m.lookup_or_assign("b.com");
            assert_ne!(ip_a, ip_b);
            m.flush();
        }
        // 新 mapper 从同路径恢复
        let m2 = FakeIpMapper::with_persist("198.18.0.0/16", Some(ps)).unwrap();
        assert_eq!(m2.lookup_or_assign("a.com"), ip_a, "恢复后 a.com 应同 IP");
        assert_eq!(m2.lookup_domain(&ip_a).as_deref(), Some("a.com"), "反查恢复");
        // next_ip 恢复 → 新域名不撞已恢复的 IP
        let ip_c = m2.lookup_or_assign("c.com");
        assert_ne!(ip_c, ip_a);
        assert_ne!(ip_c, ip_b);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn out_of_range_entries_dropped_on_load() {
        let path = tmp_path("range");
        // 10.0.0.5 不在 198.18/16, 应丢弃; 198.18.0.9 保留
        std::fs::write(&path, "# hdr\nnext_ip=999\n10.0.0.5 x.com\n198.18.0.9 y.com\n").unwrap();
        let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(path.to_str().unwrap().to_string())).unwrap();
        assert_eq!(m.lookup_domain(&"198.18.0.9".parse().unwrap()).as_deref(), Some("y.com"), "range 内保留");
        assert!(m.lookup_domain(&"10.0.0.5".parse().unwrap()).is_none(), "range 外丢弃");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_skips_network_gateway_broadcast() {
        let path = tmp_path("reserved");
        // .0(网络号) / .1(网关) / .255.255(广播) 应被拒; .2 正常保留。
        std::fs::write(
            &path,
            "198.18.0.0 net.com\n198.18.0.1 gw.com\n198.18.255.255 bc.com\n198.18.0.2 ok.com\n",
        )
        .unwrap();
        let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(path.to_str().unwrap().to_string())).unwrap();
        assert!(m.lookup_domain(&"198.18.0.0".parse().unwrap()).is_none(), ".0 网络号应拒");
        assert!(m.lookup_domain(&"198.18.0.1".parse().unwrap()).is_none(), ".1 网关应拒");
        assert!(m.lookup_domain(&"198.18.255.255".parse().unwrap()).is_none(), "广播应拒");
        assert_eq!(m.lookup_domain(&"198.18.0.2".parse().unwrap()).as_deref(), Some("ok.com"), ".2 正常保留");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn corrupt_file_does_not_panic() {
        let path = tmp_path("corrupt");
        std::fs::write(&path, b"not\xffutf8 garbage\nnext_ip=abc\n\n").unwrap();
        // 损坏 (非法 UTF-8) → load Err → warn 但 with_persist 返回 Ok (空启动)
        let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(path.to_str().unwrap().to_string()));
        assert!(m.is_ok(), "损坏文件不应致 panic/失败");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn no_persist_path_is_pure_memory() {
        let m = FakeIpMapper::with_persist("198.18.0.0/16", None).unwrap();
        m.lookup_or_assign("x.com");
        m.flush(); // 无路径 → no-op, 不 panic
    }
}

#[cfg(test)]
mod hardening_tests {
    use super::*;

    fn tmp_path(name: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("mirage_fakeip_{}_{}", nanos, name))
    }

    #[test]
    fn prefix_lt_8_rejected() {
        // 下界 /8: /0-/7 对 fake-ip 过宽, 且每槽位 LRU 时间戳表会爆炸 → 构造即拒
        for p in [0u8, 1, 4, 7] {
            assert!(FakeIpMapper::new(&format!("10.0.0.0/{p}")).is_err(), "/{p} 应被拒");
        }
        assert!(FakeIpMapper::new("10.0.0.0/8").is_ok(), "/8 边界应可用");
        assert!(FakeIpMapper::new("192.0.2.0/8").is_ok());
    }

    #[test]
    fn trailing_dot_normalized_to_same_entry() {
        // FQDN 尾点剥离: "a.example." 与 "a.example" 必须命中同一条目
        let m = FakeIpMapper::new("198.18.0.0/16").unwrap();
        let a = m.lookup_or_assign("trailing.example.");
        let b = m.lookup_or_assign("trailing.example");
        assert_eq!(a, b, "尾点应被剥离, 同域名同 IP");
        assert_eq!(
            m.lookup_domain(&a).as_deref(),
            Some("trailing.example"),
            "反查应为规整后域名 (无尾点)"
        );
        assert_eq!(m.domain_to_ip.read().unwrap().len(), 1, "不应产生两条映射");
    }

    #[test]
    fn control_char_domain_rejected_with_out_of_range_sentinel() {
        // 控制字符域名: 拒绝 —— 不入映射/不占槽, 返回网段外哨兵 (is_fake_ip=false,
        // 调用方 fail-closed), 且确定性 (同输入同输出)
        let m = FakeIpMapper::new("198.18.0.0/16").unwrap();
        let good = m.lookup_or_assign("good.example");
        let bad = m.lookup_or_assign("bad\r\ninjected.example");
        assert!(!m.is_fake_ip(&bad), "非法域名应得网段外哨兵, 不是 fake-IP");
        assert_eq!(bad, Ipv4Addr::UNSPECIFIED);
        assert_eq!(m.lookup_domain(&bad), None, "哨兵 IP 不得有反查映射");
        assert_eq!(
            m.lookup_or_assign("bad\r\ninjected.example"),
            bad,
            "同非法域名重复查询应得同一哨兵 (确定性)"
        );
        assert_eq!(m.domain_to_ip.read().unwrap().len(), 1, "非法域名不得进映射表");
        assert_eq!(good, Ipv4Addr::new(198, 18, 0, 2), "合法域名分配不受影响");
        // 纯尾点 (规整后为空) 同样拒绝
        assert_eq!(m.lookup_or_assign("."), Ipv4Addr::UNSPECIFIED);
        assert_eq!(m.domain_to_ip.read().unwrap().len(), 1);
    }

    #[test]
    fn control_char_domain_not_persisted() {
        // 落盘完整性: 控制字符域名不得污染行式持久化文件 (不能伪造行)
        let path = tmp_path("ctl");
        let ps = path.to_str().unwrap().to_string();
        let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(ps.clone())).unwrap();
        m.lookup_or_assign("ok.example");
        m.lookup_or_assign("evil\r\n198.18.0.9 forged.example"); // 试图注入第二行
        m.flush();
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(!content.contains('\r'), "持久化文件不得含 \\r");
        assert!(
            !content.contains("forged"),
            "控制字符域名不得出现在持久化文件"
        );
        let mapping_lines: Vec<&str> = content
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("next_ip="))
            .collect();
        assert_eq!(mapping_lines.len(), 1, "只应有合法的那一条映射行");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_maintains_bijection_on_duplicate_and_conflicting_lines() {
        let path = tmp_path("bij");
        // 同 IP 被两域名争 (后行胜出, 删 stale 正向映射); 同域名指向两 IP (后行胜出,
        // 删 stale 反向映射); 尾点行规整后入库
        std::fs::write(
            &path,
            "198.18.0.2 a.example\n198.18.0.2 b.example\n198.18.0.4 d.example\n198.18.0.5 d.example\n198.18.0.6 dot.example.\n",
        )
        .unwrap();
        let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(path.to_str().unwrap().to_string())).unwrap();
        let d2i = m.domain_to_ip.read().unwrap();
        let i2d = m.ip_to_domain.read().unwrap();
        // .2 归 b (后行胜出), a 的 stale 正向映射已删
        assert_eq!(i2d.get(&"198.18.0.2".parse().unwrap()).map(|(d, _)| d.as_str()), Some("b.example"));
        assert!(d2i.get("a.example").is_none(), "stale 正向映射应被移除");
        // d 后行胜出 (.5), .4 的 stale 反向映射已删
        assert_eq!(d2i.get("d.example"), Some(&"198.18.0.5".parse().unwrap()));
        assert!(i2d.get(&"198.18.0.4".parse().unwrap()).is_none(), "stale 反向映射应被移除");
        // 尾点规整
        assert_eq!(d2i.get("dot.example"), Some(&"198.18.0.6".parse().unwrap()));
        assert!(d2i.get("dot.example.").is_none(), "存储键应无尾点");
        // 全局双射: 两 map 一致且同长度
        assert_eq!(d2i.len(), i2d.len());
        for (dom, ip) in d2i.iter() {
            assert_eq!(i2d.get(ip).map(|(d, _)| d.as_str()), Some(dom.as_str()), "双射破坏: {dom}");
        }
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_rejects_control_char_domain_lines() {
        let path = tmp_path("ctlload");
        std::fs::write(&path, "198.18.0.7 evil\rname.example\n198.18.0.8 clean.example\n").unwrap();
        let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(path.to_str().unwrap().to_string())).unwrap();
        assert!(m.lookup_domain(&"198.18.0.7".parse().unwrap()).is_none(), "含 \\r 的域名行应拒");
        assert_eq!(
            m.lookup_domain(&"198.18.0.8".parse().unwrap()).as_deref(),
            Some("clean.example"),
            "合法行正常恢复"
        );
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn load_next_ip_skips_network_and_gateway() {
        let net0 = u32::from(Ipv4Addr::new(198, 18, 0, 0));
        // next_ip = .0 (网络号) / .1 (网关) → 拒收, 保留默认 network+2 (.2)
        for bad in [net0, net0 + 1] {
            let path = tmp_path("nextip");
            std::fs::write(&path, format!("next_ip={bad}\n")).unwrap();
            let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(path.to_str().unwrap().to_string())).unwrap();
            assert_eq!(
                m.lookup_or_assign("x.example"),
                Ipv4Addr::new(198, 18, 0, 2),
                "next_ip={bad} (host<2) 应被拒, 从 .2 起分配"
            );
            std::fs::remove_file(&path).ok();
        }
        // 合法 next_ip (host>=2) 仍被尊重: 恢复后首个分配直接用该槽位 (net0+7 = .7)
        let path = tmp_path("nextip_ok");
        std::fs::write(&path, format!("next_ip={}\n", net0 + 7)).unwrap();
        let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(path.to_str().unwrap().to_string())).unwrap();
        assert_eq!(
            m.lookup_or_assign("z.example"),
            Ipv4Addr::new(198, 18, 0, 7),
            "合法 next_ip 应恢复并使用"
        );
        std::fs::remove_file(&path).ok();
    }

    #[cfg(unix)]
    #[test]
    fn persisted_file_is_mode_0600_and_no_tmp_leftover() {
        use std::os::unix::fs::MetadataExt;
        let path = tmp_path("mode");
        let m = FakeIpMapper::with_persist("198.18.0.0/16", Some(path.to_str().unwrap().to_string())).unwrap();
        m.lookup_or_assign("mode.example");
        m.flush();
        let mode = std::fs::metadata(&path).unwrap().mode();
        assert_eq!(mode & 0o777, 0o600, "持久化文件应为 0600 (域映射清单)");
        // rename 后不得残留 .tmp 临时文件
        let dir = path.parent().unwrap();
        let stem = path.file_name().unwrap().to_string_lossy().to_string();
        let leftovers: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(&format!(".{stem}.")))
            .collect();
        assert!(leftovers.is_empty(), "flush 后不得残留临时文件");
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn lru_eviction_protects_recently_used_over_unused() {
        // /29: 5 个可分配槽位 (.2-.6)
        let m = FakeIpMapper::new("10.0.0.0/29").unwrap();
        for i in 0..5 {
            m.lookup_or_assign(&format!("d{i}.example"));
        }
        // 重新命中 d0 → 其 LRU 时间戳刷新, 应受保护; 下一个分配应淘汰最久未用的 d1
        let ip0 = m.lookup_or_assign("d0.example");
        let (_, evicted) = m.lookup_or_assign_with_eviction("d5.example");
        assert_eq!(evicted.as_deref(), Some("d1.example"), "LRU 应淘汰最久未使用的 d1 (非 d0)");
        assert_eq!(
            m.lookup_domain(&ip0).as_deref(),
            Some("d0.example"),
            "最近使用的 d0 应被保护"
        );
        // 继续充满: 依次淘汰 d2, d3, d4; d0 仍安全
        let (_, evicted) = m.lookup_or_assign_with_eviction("d6.example");
        assert_eq!(evicted.as_deref(), Some("d2.example"), "第二次淘汰应轮到 d2");
        assert_eq!(m.lookup_domain(&ip0).as_deref(), Some("d0.example"));
        // 两 map 双射一致
        let d2i = m.domain_to_ip.read().unwrap();
        let i2d = m.ip_to_domain.read().unwrap();
        assert_eq!(d2i.len(), i2d.len());
        for (dom, ip) in d2i.iter() {
            assert_eq!(i2d.get(ip).map(|(d, _)| d.as_str()), Some(dom.as_str()), "双射破坏: {dom}");
        }
    }

    #[test]
    fn lru_survives_flush_reload_with_timestamps() {
        // 持久化恢复后 LRU 时间戳按行序重建 → 后加载的行更"新", 淘汰顺序正确
        let path = tmp_path("lru_rt");
        let ps = path.to_str().unwrap().to_string();
        {
            let m = FakeIpMapper::with_persist("10.0.0.0/29", Some(ps.clone())).unwrap();
            for i in 0..5 {
                m.lookup_or_assign(&format!("d{i}.example"));
            }
            m.flush();
        }
        let m = FakeIpMapper::with_persist("10.0.0.0/29", Some(ps)).unwrap();
        // 行序即加载序: d4 最后写入 → 最"新"; 淘汰应先从 d0 开始
        let (_, evicted) = m.lookup_or_assign_with_eviction("d5.example");
        assert_eq!(evicted.as_deref(), Some("d0.example"), "恢复后 LRU 应按加载行序淘汰 d0");
        std::fs::remove_file(&path).ok();
    }
}

#[cfg(test)]
mod exclude_tests {
    use super::FakeIpMapper;

    #[test]
    fn exclude_via_ruleset() {
        let rs = crate::config::DomainRuleSet {
            domain: vec![],
            domain_suffix: vec!["Apple.com".into(), ".example.org".into(), "*.lan".into(), "  ".into()],
            domain_keyword: vec![],
            domain_regex: vec![],
        };
        let m = FakeIpMapper::new("198.18.0.0/16").unwrap().with_exclude(&rs);
        // `*.lan` 通配前缀规整为根域 `lan` → 匹配 lan 及其子域
        assert!(m.is_excluded("nas.lan"));
        assert!(m.is_excluded("lan"));
        // 后缀 + 大小写不敏感 + 子域
        assert!(m.is_excluded("apple.com"));
        assert!(m.is_excluded("APPLE.COM"));
        assert!(m.is_excluded("gateway.icloud.apple.com"));
        assert!(m.is_excluded("www.example.org"));
        assert!(m.is_excluded("apple.com.")); // FQDN 尾点
        // 非命中
        assert!(!m.is_excluded("apple.com.evil.net"));
        assert!(!m.is_excluded("notapple.com"));
        assert!(!m.is_excluded("google.com"));
        // 空名单不误伤
        let empty = FakeIpMapper::new("198.18.0.0/16").unwrap();
        assert!(!empty.is_excluded("apple.com"));
    }
}
