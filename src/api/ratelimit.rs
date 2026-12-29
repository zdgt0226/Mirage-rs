//! 看板 API 认证失败限流 (防 token 字典暴力猜解)。
//!
//! 按**客户端 IP** 计失败次数: 窗口内失败超阈 → 锁定该 IP 一段冷却期 (期间一律 429),
//! 成功认证清零。IP 来自 TCP 连接 (ConnectInfo), 不可伪造, 故 per-IP 无"伪造源把合法用户
//! 锁死"的 DoS 隐患。map 有容量上限, 满时清理**非锁定中**的条目防无界增长:
//! 锁定中的条目受保护不被淘汰 (淘汰等于解锁, 否则攻击者可用海量垃圾源 IP 挤掉正在
//! 被暴力猜解 IP 的锁定); 若全部槽位都在锁定期内 → fail-closed: 新源 IP 不再记录、
//! 一律按锁定处理 (429), 而非放行无限新源绕过限流。淘汰用插入序队列摊还 O(1) 取候选,
//! 避免满表时每次插入都 O(N) 全表扫描 (Mutex 下尤其致命)。
//! IPv6 按 `/64` 聚合计数 (地址低 64 位清零, 见 `rate_limit_key`): 同一 /64 内通常分配给
//! 同一用户, 防攻击者轮换主机地址绕过 MAX_FAILURES 锁定。
//!
//! token 本身已是常量时间比较 (见 `ct_eq`), 挡住时序侧信道; 本限流补上"字典/暴力面"。

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// 窗口内允许的最大认证失败次数, 超过即锁定。
pub const MAX_FAILURES: u32 = 10;
/// 失败计数窗口: 超过此时长无新失败则计数重置。
pub const WINDOW: Duration = Duration::from_secs(60);
/// 锁定冷却期: 触发锁定后此时长内该 IP 一律拒绝。
pub const LOCKOUT: Duration = Duration::from_secs(300);
/// map 条目上限, 满时清理过期条目 (防恶意海量源 IP 撑爆内存)。
pub const MAP_CAP: usize = 10_000;
/// 定期全表清扫间隔: is_locked (每请求必调) 驱动的摊还式清理, 距上次清扫超此时长就清一次。
/// 让已冷却的条目在常态下 (map 未满) 也能被及时回收, 而非一直留到 MAP_CAP 才清。
pub const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// 单次 evict 最多检查的候选数 (从插入序队列头部弹出): 给满表时的最坏工作量封顶,
/// 避免 Mutex 下每次插入都 O(N) 全表扫描。找不到可淘汰条目时调用方标记饱和并
/// fail-closed (而非做无界扫描或淘汰锁定中的攻击者)。
const EVICT_SCAN_BOUND: usize = 64;

/// 限流计数键: 先把 IPv4-mapped IPv6 (`::ffff:a.b.c.d`) 收敛为 IPv4; 纯 IPv6 则把低 64 位
/// 清零 (按 `/64` 聚合)。攻击者在同一 /64 内轮换主机地址无法绕过 MAX_FAILURES 锁定 ——
/// 一个 /64 内的所有地址通常分配给同一用户。
fn rate_limit_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(std::net::Ipv6Addr::from(u128::from(v6) & !0xffff_ffff_ffff_ffff))
            }
        }
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[derive(Clone)]
struct FailRecord {
    fails: u32,
    /// 当前计数窗口起点 (首次失败或窗口重置时)。
    window_start: Instant,
    /// 锁定到期时刻; None = 未锁定。
    locked_until: Option<Instant>,
    /// 插入代际: 每次新建记录递增, 用于识别插入序队列里的陈旧项
    /// (条目被删后重新插入 → 旧队列项 gen 不匹配, 弹出时跳过)。
    gen: u64,
}

/// 认证失败限流状态表 (per-IP)。放进 AppState, 全局共享。
pub struct RateLimiter {
    map: HashMap<IpAddr, FailRecord>,
    /// 淘汰序队列 (插入序, 惰性校验): 新键插入时 push, evict 从队头弹候选。
    /// 条目被 note_success/sweep 移除后队列项变陈旧 (gen 不匹配), 弹出时跳过,
    /// 并由定期清扫批量回收 (防队列无界增长) —— 这样 evict 无需 O(N) 全表扫描。
    order: VecDeque<(IpAddr, u64)>,
    /// 单调递增的代际计数器 (见 FailRecord::gen)。
    next_gen: u64,
    /// map 已满且腾不出空间 (全部条目都在锁定期内) 时的 fail-closed 标志: 新源 IP
    /// 无法记录 → is_locked 对未记录的源 IP 返回 true (429), 而非放行无限新源绕过限流。
    /// 定期清扫腾出空间 / note_success / 成功插入新键时清除。
    saturated: bool,
    /// 上次全表清扫时刻; is_locked 驱动的摊还式定期清理用 (见 SWEEP_INTERVAL)。
    last_sweep: Instant,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            next_gen: 0,
            saturated: false,
            last_sweep: Instant::now(),
        }
    }

    /// 认证**前**调用: 该 IP 当前是否处于锁定期。
    ///
    /// 每请求必经此处, 顺带驱动**摊还式定期清理**: 距上次清扫超 SWEEP_INTERVAL 就全表 retain
    /// 一次已过期条目 (常态下也回收冷却完的 IP, 不必等 map 满)。O(n) 但每 60s 至多一次。
    pub fn is_locked(&mut self, ip: IpAddr, now: Instant) -> bool {
        if now.duration_since(self.last_sweep) >= SWEEP_INTERVAL {
            self.sweep_expired(now);
            self.last_sweep = now;
            if self.map.len() < MAP_CAP {
                self.saturated = false;
            }
        }
        match self.map.get(&rate_limit_key(ip)) {
            Some(r) => r.locked_until.is_some_and(|until| now < until),
            // fail-closed: map 满且全部锁定中时新源 IP 无法记录 (见 note_failure),
            // 对未记录的源 IP 一律按锁定处理 —— 拒绝服务而非放行。
            None => self.saturated,
        }
    }

    /// 认证**失败**后调用: 记一次失败; 窗口内累计超阈则设置锁定。
    pub fn note_failure(&mut self, ip: IpAddr, now: Instant) {
        let key = rate_limit_key(ip);
        let is_new = !self.map.contains_key(&key);
        // 插入新键前若已到上限, 先尝试腾空间; 腾不出 (全部条目都在锁定期内, 不可淘汰)
        // → fail-closed: 不记录、标记饱和, 该源的 is_locked 返回 true。
        if is_new && self.map.len() >= MAP_CAP && !self.evict(now) {
            self.saturated = true;
            return;
        }
        if is_new {
            self.next_gen += 1;
            let gen = self.next_gen;
            self.order.push_back((key, gen));
            self.map.insert(
                key,
                FailRecord { fails: 0, window_start: now, locked_until: None, gen },
            );
        }
        let rec = self.map.get_mut(&key).expect("键已插入或本就存在");
        // 窗口过期 → 计数从头开始 (跨窗口的累计不叠加)。
        if now.duration_since(rec.window_start) > WINDOW {
            rec.fails = 0;
            rec.window_start = now;
            rec.locked_until = None;
        }
        rec.fails += 1;
        if rec.fails >= MAX_FAILURES {
            rec.locked_until = Some(now + LOCKOUT);
        }
        if is_new {
            // 成功接纳新键 → 不再处于饱和态。
            self.saturated = false;
        }
    }

    /// 认证**成功**后调用: 清除该 IP 的失败记录。
    pub fn note_success(&mut self, ip: IpAddr) {
        if self.map.remove(&rate_limit_key(ip)).is_some() && self.map.len() < MAP_CAP {
            self.saturated = false;
        }
    }

    /// 删所有已完全过期的条目: 锁定期已过 **且** 计数窗口已过 (二者都不活跃)。
    /// 由 is_locked (每 SWEEP_INTERVAL) 驱动; 同时批量回收插入序队列里的陈旧项。
    fn sweep_expired(&mut self, now: Instant) {
        self.map.retain(|_, r| {
            let lock_active = r.locked_until.is_some_and(|until| now < until);
            let window_active = now.duration_since(r.window_start) <= WINDOW;
            lock_active || window_active
        });
        self.order
            .retain(|(ip, gen)| self.map.get(ip).is_some_and(|r| r.gen == *gen));
    }

    /// 硬封顶: 为新条目腾出空间, 返回是否成功。
    /// **只淘汰"已过期或未处于锁定期"的条目** —— 锁定中的条目受保护, 弹出后回插队尾
    /// 避免从 order 中永久丢失。若前 EVICT_SCAN_BOUND 项全为锁定中条目, 先做一次
    /// sweep_expired 回收已过期条目; 若仍满再按 map 找任意未锁定条目兜底 (防止 64 个
    /// 队头锁定 IP + 9936 个未锁定探测触发全局 429 DoS), 仅在全表均为活跃锁定时返 false。
    fn evict(&mut self, now: Instant) -> bool {
        let mut locked_requeue = Vec::new();
        for _ in 0..EVICT_SCAN_BOUND {
            let Some((ip, gen)) = self.order.pop_front() else {
                break;
            };
            let Some(rec) = self.map.get(&ip).filter(|r| r.gen == gen) else {
                continue; // 陈旧队列项 (条目已被移除或重新插入), 跳过。
            };
            if rec.locked_until.is_some_and(|until| now < until) {
                locked_requeue.push((ip, gen)); // 锁定中: 保护并移至队尾
                continue;
            }
            self.map.remove(&ip);
            self.order.extend(locked_requeue);
            return true;
        }
        self.order.extend(locked_requeue);

        // 快路径未找到可淘汰槽位: 清理已过期条目后复查空间。
        self.sweep_expired(now);
        if self.map.len() < MAP_CAP {
            return true;
        }
        // 全表无过期条目但可能仍存在未锁定条目 (64 队头全锁定绕过场景): 兜底回收最早未锁定项。
        let victim = self
            .map
            .iter()
            .filter(|(_, r)| r.locked_until.is_none_or(|until| now >= until))
            .min_by_key(|(_, r)| r.window_start)
            .map(|(&ip, _)| ip);
        if let Some(ip) = victim {
            self.map.remove(&ip);
            return true;
        }
        false
    }

    /// 当前记录条目数 (测试/诊断用)。
    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn under_threshold_not_locked() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        for _ in 0..(MAX_FAILURES - 1) {
            rl.note_failure(ip(1), t);
        }
        assert!(!rl.is_locked(ip(1), t), "未到阈值不应锁定");
    }

    #[test]
    fn reaching_threshold_locks() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        for _ in 0..MAX_FAILURES {
            rl.note_failure(ip(1), t);
        }
        assert!(rl.is_locked(ip(1), t), "达到阈值应锁定");
    }

    #[test]
    fn lockout_expires_after_cooldown() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        for _ in 0..MAX_FAILURES {
            rl.note_failure(ip(1), t);
        }
        assert!(rl.is_locked(ip(1), t));
        // 冷却期后解锁
        let later = t + LOCKOUT + Duration::from_secs(1);
        assert!(!rl.is_locked(ip(1), later), "冷却期过应解锁");
    }

    #[test]
    fn success_resets_counter() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        for _ in 0..(MAX_FAILURES - 1) {
            rl.note_failure(ip(1), t);
        }
        rl.note_success(ip(1));
        // 重置后再来一次失败不应锁定
        rl.note_failure(ip(1), t);
        assert!(!rl.is_locked(ip(1), t), "成功清零后单次失败不该锁定");
    }

    #[test]
    fn window_expiry_resets_before_locking() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        // 差一次到阈值
        for _ in 0..(MAX_FAILURES - 1) {
            rl.note_failure(ip(1), t);
        }
        // 窗口过后再失败一次 → 计数应从窗口过期重置, 不触发锁定
        let later = t + WINDOW + Duration::from_secs(1);
        rl.note_failure(ip(1), later);
        assert!(!rl.is_locked(ip(1), later), "窗口过期后计数重置, 不应因累计跨窗口锁定");
    }

    #[test]
    fn independent_ips_dont_interfere() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        for _ in 0..MAX_FAILURES {
            rl.note_failure(ip(1), t);
        }
        assert!(rl.is_locked(ip(1), t));
        assert!(!rl.is_locked(ip(2), t), "另一个 IP 不受牵连");
    }

    #[test]
    fn ipv6_same_over_64_rotation_locks_out() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        // 失败分散在 2001:db8:1:2::1..=::10 (同一 /64 内的不同主机地址)。
        for i in 1..=MAX_FAILURES as u16 {
            rl.note_failure(format!("2001:db8:1:2::{}", i).parse().unwrap(), t);
        }
        // /64 聚合后共享同一计数 → 该段内任意地址都被锁定。
        assert!(
            rl.is_locked("2001:db8:1:2::ffff".parse().unwrap(), t),
            "同一 /64 内轮换主机地址不应绕过锁定"
        );
        // 不同 /64 不受牵连。
        assert!(!rl.is_locked("2001:db8:1:3::1".parse().unwrap(), t));
        assert!(!rl.is_locked("2001:db8:1:3::ffff".parse().unwrap(), t));
    }

    #[test]
    fn ipv4_mapped_v6_collapses_to_v4() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        // 同一目标的映射形式 (::ffff:192.0.2.7) 反复失败。
        for _ in 0..MAX_FAILURES {
            rl.note_failure("::ffff:192.0.2.7".parse().unwrap(), t);
        }
        // 收敛为原生 IPv4 192.0.2.7 后应命中同一计数。
        assert!(rl.is_locked(IpAddr::from([192, 0, 2, 7]), t), "映射地址应与原生 IPv4 聚合");
        assert!(rl.is_locked("::ffff:192.0.2.7".parse().unwrap(), t));
        assert!(!rl.is_locked(IpAddr::from([192, 0, 2, 8]), t), "不同 IPv4 地址不受牵连");
    }

    #[test]
    fn map_capacity_bounded_under_flood() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        // 插入远超上限数量的**存活**不同源 IP (模拟大规模分布式暴力), 强制淘汰:
        // len 必须始终 <= MAP_CAP, 即便这些条目都没过期 (靠淘汰最旧, 非只清过期)。
        let total = MAP_CAP as u32 + 500;
        for i in 0..total {
            let o = i.to_be_bytes();
            rl.note_failure(IpAddr::from([o[0], o[1], o[2], o[3]]), t);
        }
        assert!(rl.len() <= MAP_CAP, "map 必须硬封顶 <= MAP_CAP (当前 {})", rl.len());
    }

    #[test]
    fn periodic_sweep_reclaims_expired_entries() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        for n in 1..=5 {
            rl.note_failure(ip(n), t); // 各一次失败, 未锁定, 窗口 60s
        }
        assert_eq!(rl.len(), 5);
        // 不到清扫间隔: is_locked 不清扫, 条目仍在。
        let _ = rl.is_locked(ip(9), t + Duration::from_secs(30));
        assert_eq!(rl.len(), 5, "未到 SWEEP_INTERVAL 不应清");
        // 超过清扫间隔且条目已过期 (窗口过 + 未锁定): is_locked 摊还式清扫回收。
        let later = t + WINDOW + SWEEP_INTERVAL + Duration::from_secs(1);
        let _ = rl.is_locked(ip(9), later);
        assert_eq!(rl.len(), 0, "过期条目应被摊还式清扫回收");
    }

    #[test]
    fn periodic_sweep_keeps_active_lockouts() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        for _ in 0..MAX_FAILURES {
            rl.note_failure(ip(1), t); // 锁定 ip(1) 300s
        }
        assert!(rl.is_locked(ip(1), t));
        // 过了清扫间隔但仍在锁定期内: 清扫不能误删锁定中的条目。
        let mid = t + SWEEP_INTERVAL + Duration::from_secs(1);
        assert!(rl.is_locked(ip(1), mid), "锁定期内即使触发清扫也不应解锁");
        assert_eq!(rl.len(), 1, "锁定中的条目不应被清扫回收");
    }

    #[test]
    fn map_cap_flood_preserves_active_lockouts_and_fails_closed() {
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        let flood_ip = |n: u32| {
            let o = n.to_be_bytes();
            IpAddr::from([o[0], o[1], o[2], o[3]])
        };

        // 1) 用 MAP_CAP 个**锁定中**的源 IP 填满 map (每个失败 MAX_FAILURES 次 → 锁定 300s)。
        for i in 0..MAP_CAP as u32 {
            let ipaddr = flood_ip(i);
            for _ in 0..MAX_FAILURES {
                rl.note_failure(ipaddr, t);
            }
        }
        assert_eq!(rl.len(), MAP_CAP);

        // 2) 海量新源 IP 涌入: 淘汰不得碰锁定中的条目 (淘汰 = 解锁, 等于给攻击者
        //    送解锁); map 硬封顶不超。
        for i in 0..500u32 {
            rl.note_failure(flood_ip(MAP_CAP as u32 + i), t);
        }
        assert!(rl.len() <= MAP_CAP, "map 必须硬封顶 <= MAP_CAP (当前 {})", rl.len());
        for i in 0..MAP_CAP as u32 {
            assert!(
                rl.is_locked(flood_ip(i), t),
                "锁定中的条目不得被淘汰/解锁 (i={i})"
            );
        }

        // 3) fail-closed: map 满且全锁定 → 新源 IP 无法记录, 一律按锁定处理 (429),
        //    而非放行无限新源绕过限流。
        assert!(
            rl.is_locked(flood_ip(MAP_CAP as u32 + 999), t),
            "饱和状态下未记录的新源 IP 应 fail-closed"
        );

        // 4) 锁定期过后 (清扫回收) → 饱和解除, 新源 IP 恢复正常。
        let later = t + LOCKOUT + WINDOW + Duration::from_secs(1);
        assert!(!rl.is_locked(flood_ip(0), later), "冷却期过后应解锁");
        assert_eq!(rl.len(), 0, "全部过期后清扫应回收");
        assert!(
            !rl.is_locked(flood_ip(MAP_CAP as u32 + 999), later),
            "清扫腾出空间后新源 IP 不应再被 fail-closed 拦截"
        );
    }

    #[test]
    fn eviction_skips_locked_but_reclaims_unlocked_when_full() {
        // map 满且队列头部是锁定中的条目, 但后面有未锁定的: 淘汰应跳过锁定中的,
        // 挑未锁定的腾空间, 新源 IP 仍能记录 (不 fail-closed)。
        let mut rl = RateLimiter::new();
        let t = Instant::now();
        let flood_ip = |n: u32| {
            let o = n.to_be_bytes();
            IpAddr::from([o[0], o[1], o[2], o[3]])
        };
        // 50 个锁定 (先插入 → 位于淘汰队列头部) + MAP_CAP-50 个仅失败一次的: 填满 map。
        for i in 0..50u32 {
            for _ in 0..MAX_FAILURES {
                rl.note_failure(flood_ip(i), t);
            }
        }
        for i in 50..MAP_CAP as u32 {
            rl.note_failure(flood_ip(i), t);
        }
        assert_eq!(rl.len(), MAP_CAP);
        // 新源 IP 仍可插入: evict 跳过队列头部 50 个锁定中的, 淘汰一个未锁定的腾空间。
        rl.note_failure(flood_ip(MAP_CAP as u32), t);
        assert!(rl.len() <= MAP_CAP);
        assert!(rl.is_locked(flood_ip(0), t), "锁定中的条目不得被新插入挤掉");
        assert!(rl.is_locked(flood_ip(49), t), "锁定中的条目不得被新插入挤掉");
        assert!(!rl.is_locked(flood_ip(MAP_CAP as u32), t), "新插入的未达阈值源 IP 不应被锁");
    }
}
