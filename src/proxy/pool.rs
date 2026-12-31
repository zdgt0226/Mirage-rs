use crate::crypto::aead::{create_crypto_pair, create_crypto_pair_pfs, CryptoReader, CryptoWriter};
use crate::proxy::tunnel::{Tunnel, TunnelRead, TunnelWrite};
use crate::proxy::outbound::{Address, OutboundNode};
use anyhow::Result;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::{Mutex, Notify};
use std::sync::RwLock;
use tracing::{debug, error, info, warn};
use tokio::time::Instant;

pub struct PoolConfig {
    pub server_host: String,
    pub server_port: u16,
    pub password: String,
    pub camouflage_host: String,
    pub pool_size: usize,
    /// 链式代理: 有则本 Mirage 隧道对 server 的连接经此出站拨号 (Mirage-over-X), 而非物理 TCP。
    /// OutboundManager 构建时解析 config 的 `underlying` tag 注入。None = 直连 (默认)。
    pub underlying: Option<Arc<OutboundNode>>,
    /// 前向保密: 握手做一次性 X25519 ECDH (见 crypto::pfs)。须与服务端 pfs 同开。默认 false。
    pub pfs: bool,
    /// 底层传输 (tcp 默认 / quic 实验)。quic 时忽略 underlying; brutal_rate_mbps 改作 QUIC 定速 CC 的上行速率。
    pub transport: crate::config::Transport,
    /// QUIC 流控窗口 (MB, 默认见 config::DEFAULT_QUIC_WINDOW_MB); erasure CC 开关 (默认 true)。仅 transport=quic 生效。
    pub quic_window_mb: u64,
    pub quic_erasure_cc: bool,
    /// QUIC ClientHello SNI (良性域名, 默认 = camouflage_host)。GFW 按 SNI 封 QUIC, 用良性 SNI 规避。
    pub quic_sni: String,
    /// 尝试源端口 ≤ 目标端口 (GFW src-port QUIC 规避, best-effort, 默认 false)。
    pub quic_low_src_port: bool,
    /// QUIC 握手前发随机 UDP 包 (GFW 四元组 desync, 默认 false)。
    pub quic_pre_packet: bool,
    /// QUIC Salamander 混淆密码 (Some=藏成随机 UDP, 两端须一致)。默认 None。
    pub quic_obfs: Option<String>,
    /// QUIC 服务端证书 SPKI 指纹 (43 字符 base64url)。transport=quic 必填。
    pub quic_pin: Option<String>,
}

/// 服务器标识 (host:port, IPv6 自动加括号): 每服务器时钟偏移隔离的键
/// (见 time_sync::TimeOffsetStore / set_offset_from_server_time_for)。
fn cfg_server_key(cfg: &PoolConfig) -> String {
    crate::net_util::join_host_port(&cfg.server_host, cfg.server_port)
}

/**
 * [Brutal 拥塞控制状态机]
 * 维护每个节点出站连接的动态拥塞控制参数。
 * 它根据 eBPF 提取的 TCP RTT 和丢包情况动态调节传输速率（BDP 算法）。
 */
pub struct BrutalState {
    pub configured_rate: Option<u64>,
    pub current_rate: Arc<std::sync::atomic::AtomicU64>, // 当前动态调整的发送速率
    pub base_rtt: Option<u64>,                           // 连接池基准 RTT (测得的最快延迟)
    pub active_fds: Arc<std::sync::Mutex<std::collections::HashSet<i32>>>, // 正在传输数据的套接字文件描述符集合
}

/**
 * [活跃连接守卫 (RAII Guard)]
 * 用于自动管理 active_fds 集合的生命周期。
 * 创建时外部将其 FD 加入集合；当作用域结束（Guard 销毁）时，利用 Drop trait 自动将 FD 移出集合。
 * 这是防止死 FD 泄漏并干扰拥塞控制算法的核心安全机制。
 */
pub struct ActiveFdGuard {
    state: Arc<BrutalState>,
    fd: i32,
}

impl Drop for ActiveFdGuard {
    fn drop(&mut self) {
        if let Ok(mut lock) = self.state.active_fds.lock() {
            lock.remove(&self.fd);
        }
    }
}

pub const DEAD_AFTER_FAILURES: u32 = 3;
pub const RECOVER_AFTER_SUCCESSES: u32 = 2;
pub const PENALIZE_AFTER_FAILURES: u32 = 3;
pub const PENALTY_CLEAR_SUCCESSES: u32 = 2;
pub const PENALTY_DURATION: Duration = Duration::from_secs(300);
pub const SLOW_TRIGGER_COUNT: u32 = 3;
pub const PROBE_TRIGGER_COOLDOWN: Duration = Duration::from_secs(60);
/// 补测确认变慢后延迟下限的有效期 (期间普通探测恢复正常则提前解除)。
pub const SLOW_FLOOR_DURATION: Duration = Duration::from_secs(300);
pub const GROUP_IDLE_PAUSE: Duration = Duration::from_secs(1800);

static EPOCH: OnceLock<Instant> = OnceLock::new();

pub(crate) fn now_ms() -> u64 {
    let epoch = EPOCH.get_or_init(Instant::now);
    Instant::now().saturating_duration_since(*epoch).as_millis() as u64
}

pub fn idle_elapsed(last_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(last_ms) >= GROUP_IDLE_PAUSE.as_millis() as u64
}

/// 以当前时刻判定空闲 (WarmPool::is_idle 与 builder 空闲停建闸口共用)。
pub(crate) fn idle_at(last_ms: u64) -> bool {
    idle_elapsed(last_ms, now_ms())
}

/// 补测确认变慢后的延迟下限: urltest 看到的延迟取 max(中位, rtt)。
/// 不直接改样本: 暖池每建一条隧道都记一个握手样本, 服务端出口慢时握手照样快, 中位很快被拉回。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlowFloor {
    pub rtt: u64,
    pub baseline: u64,
    pub until: Instant,
}

#[derive(Debug)]
pub struct PoolStats {
    pub latency_samples: VecDeque<u64>,
    pub consecutive_failures: u32,
    pub consecutive_successes: u32,
    pub dead: bool,
    pub last_sample_time: Option<Instant>,
    pub last_failure_time: Option<Instant>,
    pub real_failures: u32,
    pub real_successes: u32,
    pub penalized_until: Option<Instant>,
    pub recent_fail_targets: VecDeque<String>,
    pub slow_count: u32,
    pub recent_slow_targets: VecDeque<String>,
    pub last_probe_trigger: Option<Instant>,
    pub probe_baseline: Option<u64>,
    pub slow_floor: Option<SlowFloor>,
}

impl Default for PoolStats {
    fn default() -> Self {
        Self::new()
    }
}

impl PoolStats {
    pub fn new() -> Self {
        Self {
            latency_samples: VecDeque::with_capacity(10),
            consecutive_failures: 0,
            consecutive_successes: 0,
            dead: false,
            last_sample_time: None,
            last_failure_time: None,
            real_failures: 0,
            real_successes: 0,
            penalized_until: None,
            recent_fail_targets: VecDeque::with_capacity(3),
            slow_count: 0,
            recent_slow_targets: VecDeque::with_capacity(3),
            last_probe_trigger: None,
            probe_baseline: None,
            slow_floor: None,
        }
    }

    pub fn record_latency(&mut self, ms: u64) {
        if self.latency_samples.len() == 10 {
            self.latency_samples.pop_front();
        }
        self.latency_samples.push_back(ms);
        self.last_sample_time = Some(Instant::now());
        self.consecutive_failures = 0;
        self.last_failure_time = None;
        self.consecutive_successes = self.consecutive_successes.saturating_add(1);
        if self.dead && self.consecutive_successes >= RECOVER_AFTER_SUCCESSES {
            self.dead = false;
        }
    }

    pub fn record_failure(&mut self) {
        self.consecutive_failures += 1;
        self.last_failure_time = Some(Instant::now());
        self.consecutive_successes = 0;
        if self.consecutive_failures >= DEAD_AFTER_FAILURES {
            self.dead = true;
        }
    }

    /// 记一次真实连接失败。返回 true 表示本次刚进入降级 (调用方据此打带节点名的日志)。
    pub fn record_real_failure(&mut self, target: &str) -> bool {
        self.record_real_failure_at(target, Instant::now())
    }

    pub fn record_real_failure_at(&mut self, target: &str, now: Instant) -> bool {
        if self.penalized_until.is_some() && !self.is_penalized_at(now) {
            self.real_failures = 0;
            self.recent_fail_targets.clear();
            self.real_successes = 0;
            self.penalized_until = None;
        }
        self.real_successes = 0;
        if self.recent_fail_targets.iter().any(|t| t == target) {
            return false;
        }
        if self.recent_fail_targets.len() >= 3 {
            self.recent_fail_targets.pop_front();
        }
        self.recent_fail_targets.push_back(target.to_string());
        self.real_failures += 1;
        if self.real_failures >= PENALIZE_AFTER_FAILURES {
            let was_penalized = self.is_penalized_at(now);
            self.penalized_until = Some(now + PENALTY_DURATION);
            return !was_penalized;
        }
        false
    }

    pub fn record_real_success(&mut self) {
        self.record_real_success_at(Instant::now());
    }

    pub fn record_real_success_at(&mut self, now: Instant) {
        self.real_failures = 0;
        self.recent_fail_targets.clear();
        if self.is_penalized_at(now) {
            self.real_successes += 1;
            if self.real_successes >= PENALTY_CLEAR_SUCCESSES {
                self.penalized_until = None;
                self.real_successes = 0;
            }
        } else {
            self.penalized_until = None;
            self.real_successes = 0;
        }
    }

    /// 记一次真实连接偏慢。达到 3 个不同目标且满足 60s 冷却时触发补测, 返回 true。
    pub fn record_real_slow(&mut self, target: &str) -> bool {
        self.record_real_slow_at(target, Instant::now())
    }

    pub fn record_real_slow_at(&mut self, target: &str, now: Instant) -> bool {
        if self.recent_slow_targets.iter().any(|t| t == target) {
            return false;
        }
        if self.recent_slow_targets.len() >= SLOW_TRIGGER_COUNT as usize {
            self.recent_slow_targets.pop_front();
        }
        self.recent_slow_targets.push_back(target.to_string());
        self.slow_count += 1;
        if self.slow_count >= SLOW_TRIGGER_COUNT {
            let cooled_down = match self.last_probe_trigger {
                Some(last) => now >= last + PROBE_TRIGGER_COOLDOWN,
                None => true,
            };
            if cooled_down {
                self.last_probe_trigger = Some(now);
                self.probe_baseline = self.median_latency_ms();
                self.slow_count = 0;
                self.recent_slow_targets.clear();
                return true;
            }
        }
        false
    }

    /// 记一次真实连接耗时正常 (未慢), 清零连续变慢计数与近期慢目标。
    pub fn record_real_fast(&mut self) {
        self.slow_count = 0;
        self.recent_slow_targets.clear();
    }

    /// 补测确认变慢: 设延迟下限 SLOW_FLOOR_DURATION, 并照常记样本。
    pub fn confirm_slow_at(&mut self, rtt: u64, baseline: u64, now: Instant) {
        self.record_latency(rtt);
        self.slow_floor = Some(SlowFloor { rtt, baseline, until: now + SLOW_FLOOR_DURATION });
    }

    /// 普通探测成功: 下限生效中且本次 rtt 相对原基线不再算慢 → 提前解除。返回是否解除。
    pub fn maybe_clear_slow_floor_at(&mut self, rtt: u64, now: Instant) -> bool {
        match self.slow_floor {
            Some(f) if now < f.until => {
                if is_slow_ttfb(rtt, Some(f.baseline)) == Some(false) {
                    self.slow_floor = None;
                    return true;
                }
                false
            }
            Some(_) => {
                self.slow_floor = None;
                false
            }
            None => false,
        }
    }

    pub fn is_penalized(&self) -> bool {
        self.is_penalized_at(Instant::now())
    }

    pub fn is_penalized_at(&self, now: Instant) -> bool {
        match self.penalized_until {
            Some(until) => now < until,
            None => false,
        }
    }

    /// 补测确认变慢的下限值 (生效中返回 Some(rtt), 过期或未设返回 None)。
    pub fn slow_floor_ms(&self) -> Option<u64> {
        self.slow_floor_ms_at(Instant::now())
    }

    pub fn slow_floor_ms_at(&self, now: Instant) -> Option<u64> {
        match self.slow_floor {
            Some(f) if now < f.until => Some(f.rtt),
            _ => None,
        }
    }

    /// urltest 选路用的延迟: 中位数, 补测确认变慢的下限生效期内取 max(中位, 下限)。
    pub fn latency_ms(&self) -> Option<u64> {
        self.latency_ms_at(Instant::now())
    }

    pub fn latency_ms_at(&self, now: Instant) -> Option<u64> {
        let median = self.median_latency_ms()?;
        match self.slow_floor_ms_at(now) {
            Some(floor) => Some(median.max(floor)),
            None => Some(median),
        }
    }

    /// 样本中位数 (不含变慢下限), 作判慢基线。
    pub fn median_latency_ms(&self) -> Option<u64> {
        if self.latency_samples.is_empty() {
            return None;
        }
        let mut sorted: Vec<u64> = self.latency_samples.iter().copied().collect();
        sorted.sort_unstable();
        Some(sorted[sorted.len() / 2])
    }

    pub fn is_healthy(&self) -> bool {
        !self.dead
    }

    pub fn on_network_change(&mut self) {
        self.consecutive_failures = 0;
        self.last_failure_time = None;
        if self.dead {
            self.consecutive_successes = RECOVER_AFTER_SUCCESSES.saturating_sub(1);
        }
        self.real_failures = 0;
        self.real_successes = 0;
        self.penalized_until = None;
        self.recent_fail_targets.clear();
        self.slow_count = 0;
        self.recent_slow_targets.clear();
        self.probe_baseline = None;
        self.slow_floor = None;
    }
}

/// 判断首字节耗时是否明显慢于基准延迟。
/// baseline 为 None 返回 None; 慢 = ttfb_ms > max(baseline * 4, baseline + 1500); 否则 Some(false)。
pub fn is_slow_ttfb(ttfb_ms: u64, baseline_ms: Option<u64>) -> Option<bool> {
    let baseline = baseline_ms?;
    let threshold = baseline.saturating_mul(4).max(baseline.saturating_add(1500));
    Some(ttfb_ms > threshold)
}

/// 计算连续失败 `consecutive_failures` 次后的基础指数退避时长 (未加抖动).
///
/// 规则: 连续失败 n 次后额外等待 min(1s * 2^(n-1), 30s); n=0 时为 0.
/// 大 n 不溢出 (上限 30s).
pub(crate) fn backoff_delay(consecutive_failures: u32) -> Duration {
    if consecutive_failures == 0 {
        return Duration::ZERO;
    }
    let exp = (consecutive_failures - 1).min(31);
    let secs = 1u64.checked_shl(exp).unwrap_or(u64::MAX).min(30);
    Duration::from_secs(secs)
}

/// 连续失败第 n 次时的日志级别: 第 1 次 ERROR (带错误原文), 之后只在 n 为 2 的幂时 WARN,
/// 其余 DEBUG —— 认证失败等持续性错误不刷屏。
pub(crate) fn failure_log_level(consecutive_failures: u32) -> tracing::Level {
    if consecutive_failures <= 1 {
        tracing::Level::ERROR
    } else if consecutive_failures.is_power_of_two() {
        tracing::Level::WARN
    } else {
        tracing::Level::DEBUG
    }
}

/// 为指定基础时长叠加 ±20% 抖动 (因子范围 [-0.20, 0.20]).
pub(crate) fn apply_jitter_with_factor(delay: Duration, factor: f64) -> Duration {
    if delay.is_zero() {
        return Duration::ZERO;
    }
    let factor = factor.clamp(-0.20, 0.20);
    let ms = delay.as_millis() as f64;
    let jittered_ms = (ms * (1.0 + factor)).round().max(0.0) as u64;
    Duration::from_millis(jittered_ms)
}

/// 生产环境计算连续失败后的退避时长 (基础指数退避叠加 ±20% 随机抖动).
pub(crate) fn jittered_backoff_delay(consecutive_failures: u32) -> Duration {
    let base = backoff_delay(consecutive_failures);
    if base.is_zero() {
        return Duration::ZERO;
    }
    let permille = fastrand::i32(-200..=200);
    let factor = permille as f64 / 1000.0;
    apply_jitter_with_factor(base, factor)
}

/// WarmPool 反馈式弹性算法的运行时指标 (v0.4.2+).
///
/// 替代旧的 `RPS * 3 + 2` 开环算法. 每 5 秒由 Manager task 读取并归零,
/// 根据 (wait_ratio, expired/total_gets) 做 AIAD 调节. 详见 decide_new_target.
pub struct PoolMetrics {
    /// pool.get() 等待 > 50ms 才拿到 tunnel 的次数. 反映"供给不足"压力.
    pub wait_events: AtomicU64,
    /// pool.get() 总调用数 (周期内).
    pub total_gets: AtomicU64,
    /// Sweeper 在 max_age 到期前没被 get 用过的 tunnel 数. 反映"建多了没人用".
    pub expired_unused: AtomicU64,
}

impl PoolMetrics {
    fn new() -> Self {
        Self {
            wait_events: AtomicU64::new(0),
            total_gets: AtomicU64::new(0),
            expired_unused: AtomicU64::new(0),
        }
    }
}

/// 反馈式 target 决策 — 纯函数, 便于单元测试.
///
/// AIAD (additive increase, additive decrease) 控制:
/// - 上一周期有 > 20% 的 get 经历过 50ms+ 等待 → target 加 20% (最少 +1)
/// - 上一周期 0 个 wait_event AND 过期未用 ≥ 一半使用数 → target 减 1
/// - 否则维持
///
/// 不做硬裁剪 (旧版 q.len() > target+2 那段已删), target 只控制 builder 建货
/// 节奏, queue 自然在 max_age 到期被 sweeper 收掉.
/// WarmPool 缩容底线 (常规档)。突发 N 并发请求时 pool 至少要有 N 条常温 tunnel,
/// 否则 N-target 条会 wait build (770-2000ms 每条), 用户感受"卡顿"。
///
/// alpha.10 之前是 2, 实测浏览器 YouTube 突发经常 6 并发, 66% wait.
/// 提到 10 = 常见浏览器并发上限, 突发时立刻各分 1 条 tunnel 无 wait.
///
/// v0.18.x 起 floor 不再写死: 低流量/空闲时动态降到 [`LOW_TRAFFIC_FLOOR`],
/// `low_end` 预设恒为它 (见 decide_new_target); pool_size 不足时 floor 自动降为
/// max_size (下面 .min(max_size)), 避免 pool 永远缩不动.
const MIN_TARGET_FLOOR: usize = 10;

/// 低流量/空闲判定的窗口内 gets 阈值 (N-1): 5s 窗口内 total_gets < 此值且无等待
/// → 视为低流量, floor 降为 [`LOW_TRAFFIC_FLOOR`]。
const LOW_TRAFFIC_GETS: u64 = 4;
/// 低流量/空闲档 floor (N-1): 从 10 降到 2 —— 少养 idle 隧道 (每条都是周期性
/// fake-TLS 握手 + 内存), 有流量/突发时再抬回 10 防卡顿。
const LOW_TRAFFIC_FLOOR: usize = 2;

/// 反馈式 target 决策 — 纯函数, 便于单元测试.
///
/// AIAD (additive increase, additive decrease) 控制:
/// - 上一周期有 > 20% 的 get 经历过 50ms+ 等待 → target 加 20% (最少 +1)
/// - 上一周期 0 个 wait_event AND 过期未用 ≥ 一半使用数 → target 减 1
/// - 否则维持
///
/// 不做硬裁剪 (旧版 q.len() > target+2 那段已删), target 只控制 builder 建货
/// 节奏, queue 自然在 max_age 到期被 sweeper 收掉.
///
/// `low_end` = 低端设备预设 (`tuning.low_end`): floor 恒为 [`LOW_TRAFFIC_FLOOR`],
/// 不看流量 —— 低性能设备少养 idle 隧道优先。
pub(crate) fn decide_new_target(
    cur_target: usize,
    wait_events: u64,
    total_gets: u64,
    expired_unused: u64,
    max_size: usize,
    low_end: bool,
) -> usize {
    let wait_ratio = if total_gets == 0 {
        0.0
    } else {
        wait_events as f64 / total_gets as f64
    };
    // 动态 floor (N-1): 低流量/空闲 (窗口内无等待且 gets < 4) → 2;
    // 出现并发活跃/突发 (有等待或 gets ≥ 4) → 抬回 10 (防突发 wait-build 卡顿);
    // low_end 预设恒为 2。
    let floor = if low_end || (wait_events == 0 && total_gets < LOW_TRAFFIC_GETS) {
        LOW_TRAFFIC_FLOOR.min(max_size)
    } else {
        MIN_TARGET_FLOOR.min(max_size)
    };

    if wait_ratio > 0.2 && cur_target < max_size {
        let increment = (cur_target / 5).max(1);
        (cur_target + increment).min(max_size)
    } else if wait_ratio == 0.0
        && expired_unused >= total_gets / 2
        && cur_target > floor
    {
        // 缩容触发条件:
        // - 无任何等待 (wait_ratio = 0): 池子供给充足
        // - expired ≥ gets/2: 建货量远超消费 (或纯 idle 期 gets=0, expired ≥ 0 恒成立)
        // - cur_target > floor: 保留最低 idle floor (动态 floor, 见 decide_new_target 头部)
        //
        // 注意: 不能加 `total_gets > 0` 守护! 否则高峰期池子涨到 40 后用户睡觉
        // 流量归零 → total_gets=0 → 跳过缩容 → builder 永远维持 40 个 idle 连接
        // → max_age 到期 sweeper 杀 → builder 又建 → 一整夜烧 CPU 握手.
        // 由 cur_target > floor 兜底, 不需要额外的 traffic 守护.
        cur_target - 1
    } else {
        cur_target
    }
}

#[cfg(test)]
mod feedback_tests {
    use super::*;

    #[test]
    fn idle_at_floor_stays() {
        // 完全无流量 + cur_target 已在低流量 floor=2: 不动 (floor 保护)
        assert_eq!(decide_new_target(2, 0, 0, 0, 50, false), 2);
        // floor 在 pool_size < floor 时降为 max_size, 已到 max_size 也不动
        assert_eq!(decide_new_target(2, 0, 0, 0, 2, false), 2);
    }

    #[test]
    fn idle_above_floor_drains() {
        // 完全无流量 + cur_target > floor: 缓慢缩容 (每周期 -1) 直到动态 floor (低流量=2).
        // 修复 #2 (前版 buggy 加了 total_gets > 0 守护, 导致高峰后池子锁死).
        assert_eq!(decide_new_target(15, 0, 0, 0, 50, false), 14);
        // 到 floor+1 再缩最后一次到 floor:
        assert_eq!(decide_new_target(11, 0, 0, 0, 50, false), 10);
        // 低流量 floor=2: 缩到 2 后就不再缩:
        assert_eq!(decide_new_target(3, 0, 0, 0, 50, false), 2);
        assert_eq!(decide_new_target(2, 0, 0, 0, 50, false), 2);
    }

    #[test]
    fn low_traffic_floor_two() {
        // N-1: 窗口内 gets < 4 且无等待 → floor 降为 2, 能缩到 2。
        assert_eq!(decide_new_target(5, 0, 2, 1, 50, false), 4);
        assert_eq!(decide_new_target(3, 0, 3, 2, 50, false), 2);
        assert_eq!(decide_new_target(2, 0, 0, 0, 50, false), 2, "已到 floor=2 不再缩");
    }

    #[test]
    fn burst_raises_floor_back_to_ten() {
        // N-1: 出现并发活跃/突发 → floor 抬回 10, 不再往 2 缩。
        // 有等待 (wait=1): floor=10 且 wait_ratio 小 → 不缩
        assert_eq!(decide_new_target(10, 1, 100, 0, 50, false), 10);
        // gets=4 (≥ 4) 且无等待: floor=10; expired(0) < gets/2(2) → 不缩
        assert_eq!(decide_new_target(10, 0, 4, 0, 50, false), 10);
        // gets=3 (<4) 且无等待 + expired 够: floor=2 → 可缩
        assert_eq!(decide_new_target(4, 0, 3, 2, 50, false), 3);
    }

    #[test]
    fn low_end_preset_floor_always_two() {
        // N-1 low_end 预设: floor 恒为 2 —— 有流量也向 2 缩 (除非等待压力触发扩容分支)。
        assert_eq!(decide_new_target(10, 0, 100, 50, 50, true), 9);
        assert_eq!(decide_new_target(2, 0, 100, 50, 50, true), 2);
        // 突发仍走扩容分支 (wait_ratio > 0.2), floor 不拦扩容
        assert_eq!(decide_new_target(2, 3, 10, 0, 50, true), 3);
    }

    #[test]
    fn pressure_scales_up() {
        // wait_ratio > 0.2: 扩
        // 3/10 = 0.3 > 0.2, target 5 + max(1, 5/5)=1 = 6
        assert_eq!(decide_new_target(5, 3, 10, 0, 50, false), 6);
        // 大 target 时 +20%: 10 + 2 = 12
        assert_eq!(decide_new_target(10, 3, 10, 0, 50, false), 12);
    }

    #[test]
    fn pressure_clamped_by_max() {
        // 已到上限不扩
        assert_eq!(decide_new_target(50, 5, 10, 0, 50, false), 50);
        // 增长后超上限被夹住
        assert_eq!(decide_new_target(48, 5, 10, 0, 50, false), 50);
    }

    #[test]
    fn over_provision_scales_down() {
        // 0 wait, expired=6 ≥ gets/2=5 → 缩 1. cur=15 > floor=10 (gets=10≥4) 才能缩
        assert_eq!(decide_new_target(15, 0, 10, 6, 50, false), 14);
    }

    #[test]
    fn over_provision_floor_at_floor() {
        // cur=floor=10 (gets=10≥4 → floor=10), 即便 expired 全部, 也不再缩
        assert_eq!(decide_new_target(10, 0, 10, 10, 50, false), 10);
    }

    #[test]
    fn waiting_blocks_shrinking() {
        // 既有 wait 又有 expired: wait 优先, 扩而不是缩
        assert_eq!(decide_new_target(10, 3, 10, 5, 50, false), 12);
    }

    #[test]
    fn no_traffic_with_expired_drains() {
        // 无流量 + 有 expired (高峰后池子滞留, idle 期 max_age 到期被 sweeper 收掉):
        // 应该立刻缩容 -1, 之后多周期收敛到低流量 floor=2. 修复 #2: 资源燃烧 bug.
        assert_eq!(decide_new_target(20, 0, 0, 10, 50, false), 19);
    }

    #[test]
    fn moderate_use_no_change() {
        // 10% wait_ratio (< 20%) AND 不到 expired 阈值: 不动 (gets=10≥4 → floor=10)
        assert_eq!(decide_new_target(10, 1, 10, 2, 50, false), 10);
    }
}

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

/// 客户端伪装握手产物: client_random + server_random + 可选 PFS ECDH 共享秘密。
pub(crate) struct ClientHandshake {
    pub(crate) client_random: [u8; 32],
    pub(crate) server_random: [u8; 32],
    /// PFS 开时 = 与服务端临时公钥 ECDH 出的共享秘密; 关时 None。
    pub(crate) ecdh: Option<[u8; 32]>,
}

/// 客户端伪装 TLS 握手原语 (发带 token 的 ClientHello / 读 server flight / 发假 Finished tail)。
/// 返回 client_random 与 server_random (会话密钥派生的 64B salt) + 可选 ecdh (PFS 开时)。
/// 对任意字节流生效 (物理 TCP / underlying 流)。暖池 (WarmPool) 与节点探测 (probe) 共用,
/// 避免两处握手逻辑复制漂移。
///
/// `server_key`: 多服务器客户端的每服务器时钟偏移隔离键 (host:port); None = 进程全局偏移。
/// `pfs`: 开时 ClientHello.random = 客户端一次性 X25519 公钥, 握手后与服务端临时公钥 ECDH。
pub(crate) async fn perform_fake_tls_handshake<Rd, Wr>(
    rh: &mut Rd,
    wh: &mut Wr,
    password: &str,
    camouflage_host: &str,
    server_key: Option<&str>,
    pfs: bool,
) -> Result<ClientHandshake>
where
    Rd: tokio::io::AsyncRead + Unpin,
    Wr: tokio::io::AsyncWrite + Unpin,
{
    // 先确定 ClientHello.random (PFS 时是临时公钥), 再用它作 bind 生成 token。
    let (ephemeral, client_random) = if pfs {
        let e = crate::crypto::pfs::Ephemeral::generate()?;
        let pk = e.public;
        (Some(e), pk)
    } else {
        let mut r = [0u8; 32];
        rand::fill(&mut r);
        (None, r)
    };
    let token = crate::crypto::hello_auth::make_session_token_for(password, &client_random, server_key);
    let hello_bytes =
        crate::crypto::tls_raw::build_client_hello_with_random(camouflage_host, &token, &client_random);
    wh.write_all(&hello_bytes).await?;
    wh.flush().await?;
    let handshake = read_server_handshake(rh).await?;
    if handshake.server_random == [0u8; 32] {
        anyhow::bail!("未能从服务端 ServerHello 捕获到 server_random (全 0), 握手失败断开 (fail-closed)");
    }
    let tail_bytes = crate::crypto::tls_raw::build_fake_client_tail(handshake.cipher_suite);
    wh.write_all(&tail_bytes).await?;
    wh.flush().await?;
    let server_random = handshake.server_random;
    // PFS: 与服务端临时公钥 (= server_random) 做 ECDH 得共享秘密。
    let ecdh = match ephemeral {
        Some(e) => Some(e.agree(&server_random)?),
        None => None,
    };
    Ok(ClientHandshake { client_random, server_random, ecdh })
}

/// 服务端握手返回的元数据: 包含 ServerHello.random 与协商出的 cipher_suite。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerHandshake {
    pub server_random: [u8; 32],
    pub cipher_suite: u16,
}

/// 单条握手记录长度上限: TLS 明文记录最大 2^14 (16384) + 256B padding 余量。
/// P1-08: 超过即协议违反 —— 在分配 body 缓冲**之前**拦截, 防恶意长度字段诱发巨量分配。
const MAX_HANDSHAKE_RECORD_LEN: usize = 16384 + 256;
/// 握手记录数上限: 正常 flight 仅 3 条 (ServerHello + CCS + 首条加密记录), 32 已极宽裕。
/// P1-08: 防对端用小记录海量化拖延握手 (与共享总 deadline 双重兜底)。
const MAX_HANDSHAKE_RECORDS: usize = 32;
/// P1-08: 全部记录共享的握手总 deadline —— 单条 pre/post-CCS 超时可被"每条都贴着
/// 超时上限喂数据"无限拉长, 总 deadline 保证握手不可能超过该预算。合法最坏路径
/// ≈ pre-CCS 14s + post-CCS 1.8s, 20s 留足余量不误伤真实慢链路。
const TOTAL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// 客户端等待加密控制帧 (TIME_SYNC / CIPHER_ACK) 的超时基准 (10s) 及每连接抖动范围 (8~12s)。
/// 原 3s 是 v0.4 兼容 v0.3 服务端快速降级的历史遗留 (v0.15 起已 fail-closed),
/// 在移动网 4G/5G 切换 + 2~3 次 TCP RTO + 高 RTT 下极易误杀, 且短于服务端 tail 等待预算。
/// 中心 10s 覆盖 3 次连续 RTO (1+2+4=7s) 与移动网峰值抖动, 不超过 `TUNNEL_TCP_USER_TIMEOUT_MS`
/// (12s); ±2s 抖动承袭 v0.4.5-alpha.17 消除固定放弃超时指纹。
pub(crate) const CONTROL_FRAME_TIMEOUT_BASE: Duration = Duration::from_secs(10);
const CONTROL_FRAME_TIMEOUT_MIN_MS: u64 = 8_000;
const CONTROL_FRAME_TIMEOUT_JITTER_MS: u64 = 4_000; // 8_000..=12_000ms

fn control_frame_timeout() -> Duration {
    Duration::from_millis(
        CONTROL_FRAME_TIMEOUT_MIN_MS + fastrand::u64(0..=CONTROL_FRAME_TIMEOUT_JITTER_MS),
    )
}

/// 读服务端 flight (ServerHello + CCS + 加密段), 返回捕获的 **ServerHello.random** 与 **cipher_suite**。
///
/// PFS 下 server_random = 服务端临时 X25519 公钥 (见 crypto::pfs); 非 PFS 下参与会话密钥派生。
/// 仍要求集齐 0x16+0x14+0x17 三型才成功 (见 handshake-template-completeness)。若 server_random
/// 全 0 则必须 fail-closed 报错断开。
pub async fn read_server_handshake<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> Result<ServerHandshake> {
    // P1-08: 所有记录共享同一总 deadline (见 TOTAL_HANDSHAKE_TIMEOUT)。
    match timeout(TOTAL_HANDSHAKE_TIMEOUT, read_server_handshake_inner(stream)).await {
        Ok(res) => res,
        Err(_) => Err(anyhow::anyhow!(
            "Server handshake exceeded total deadline ({}s)",
            TOTAL_HANDSHAKE_TIMEOUT.as_secs()
        )),
    }
}

async fn read_server_handshake_inner<R: tokio::io::AsyncRead + Unpin>(stream: &mut R) -> Result<ServerHandshake> {
    // v0.4.5-alpha.17: 放弃超时随机化, 消除固定 12s/1.5s 阈值的客户端时序指纹.
    // GFW 若主动操纵服务端响应时序 (拦截/延迟 ServerHello) 测客户端恒定放弃时间可
    // 识别 Mirage 客户端. 每连接各随机一次 (非每轮, 保持单次握手内一致), 围绕原值
    // 抖动: pre-CCS 10~14s, post-CCS 1.2~1.8s —— 仍足够宽容真实慢链路, 但不再恒定.
    let pre_ccs_timeout = Duration::from_millis(10_000 + fastrand::u64(0..=4_000));
    let post_ccs_timeout = Duration::from_millis(1_200 + fastrand::u64(0..=600));

    let mut saw_sh = false;
    let mut saw_ccs = false;
    let mut saw_enc = false;
    // P1-08: 已读记录计数 (上限 MAX_HANDSHAKE_RECORDS)。
    let mut record_count = 0usize;
    // ServerHello.random (record body[6..38]): PFS 下即服务端临时公钥。首个 0x16 时捕获。
    let mut server_random = [0u8; 32];
    let mut cipher_suite = 0x1301u16;

    loop {
        // P1-08: 记录数上限 —— 防记录海量化拖延握手 (总 deadline 之外的第二道闸)。
        record_count += 1;
        if record_count > MAX_HANDSHAKE_RECORDS {
            return Err(anyhow::anyhow!(
                "Server sent too many handshake records (> {})",
                MAX_HANDSHAKE_RECORDS
            ));
        }
        let t = if saw_ccs { post_ccs_timeout } else { pre_ccs_timeout };
        let mut header = [0u8; 5];
        match timeout(t, stream.read_exact(&mut header)).await {
            Ok(Ok(_)) => {
                let ct = header[0];
                let length = u16::from_be_bytes([header[3], header[4]]) as usize;
                // P1-08: 先限长再分配 —— 畸形/恶意超长记录不得触发大缓冲分配。
                if length > MAX_HANDSHAKE_RECORD_LEN {
                    return Err(anyhow::anyhow!(
                        "Handshake record too large: {} bytes (cap {})",
                        length,
                        MAX_HANDSHAKE_RECORD_LEN
                    ));
                }
                let mut body = vec![0u8; length];
                match timeout(t, stream.read_exact(&mut body)).await {
                    Ok(Ok(_)) => {
                        if ct == 0x15 {
                            return Err(anyhow::anyhow!("Server sent TLS alert"));
                        } else if ct == 0x16 {
                            // 首个 ServerHello: 捕获 random (body[6..38]) 与 cipher_suite。ServerHello body 布局:
                            // [0x02 type][3B len][2B version][32B random][1B sid_len][sid][2B cipher]...
                            if !saw_sh && body.first() == Some(&0x02) && body.len() >= 38 {
                                server_random.copy_from_slice(&body[6..38]);
                                if body.len() >= 39 {
                                    let sid_len = body[38] as usize;
                                    if body.len() >= 39 + sid_len + 2 {
                                        cipher_suite = u16::from_be_bytes([
                                            body[39 + sid_len],
                                            body[40 + sid_len],
                                        ]);
                                    }
                                }
                                saw_sh = true;
                            }
                        } else if ct == 0x14 {
                            saw_ccs = true;
                        } else if ct == 0x17 {
                            saw_enc = true;
                        }

                        if saw_sh && saw_ccs && saw_enc {
                            if server_random == [0u8; 32] {
                                return Err(anyhow::anyhow!("未能捕获有效的 ServerHello.random (全 0), 握手失败断开 (fail-closed)"));
                            }
                            return Ok(ServerHandshake {
                                server_random,
                                cipher_suite,
                            });
                        }
                    }
                    Ok(Err(e)) => return Err(anyhow::anyhow!("Incomplete body: {}", e)),
                    Err(_) => return Err(anyhow::anyhow!("Timeout reading body")),
                }
            }
            Ok(Err(e)) => return Err(anyhow::anyhow!("Incomplete header: {}", e)),
            Err(_) => {
                if !saw_ccs {
                    return Err(anyhow::anyhow!("Timeout before CCS"));
                }
                break; // normal exit after timeout if we saw CCS
            }
        }
    }

    if !saw_sh || !saw_ccs || !saw_enc {
        return Err(anyhow::anyhow!("Incomplete flight: sh={}, ccs={}, enc={}", saw_sh, saw_ccs, saw_enc));
    }
    if server_random == [0u8; 32] {
        return Err(anyhow::anyhow!("未能捕获有效的 ServerHello.random (全 0), 握手失败断开 (fail-closed)"));
    }
    Ok(ServerHandshake {
        server_random,
        cipher_suite,
    })
}

/// 隧道 TCP 写端未确认超时 (毫秒): Linux/Android 在发送缓冲非空时 SO_KEEPALIVE
/// 会停止触发, 半开连接(如 NAT 静默掉表/网络切换)可能卡死到 tcp_retries2 (13-30min)。
/// 设 12s TCP_USER_TIMEOUT 让内核及时以 ETIMEDOUT 失败, 由上层快速切新隧道重试。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) const TUNNEL_TCP_USER_TIMEOUT_MS: u32 = 12_000;

/// 为上游隧道 TCP socket 设置 TCP KeepAlive (15s/5s/3次) 与 TCP_USER_TIMEOUT (12s),
/// 防止空闲半开或发送未确认连接长时间挂死。
#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) fn apply_tunnel_tcp_timeouts(fd: std::os::unix::io::RawFd) {
    unsafe {
        let on: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &on as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let idle: libc::c_int = 15;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            &idle as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let intvl: libc::c_int = 5;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            &intvl as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let cnt: libc::c_int = 3;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPCNT,
            &cnt as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let user_timeout: libc::c_uint = TUNNEL_TCP_USER_TIMEOUT_MS;
        let _ = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            &user_timeout as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );
    }
}

/// [弹性预热连接池 (WarmPool)]
/// Mirage 的核心性能组件，用于零延迟转发。
///
/// 工作原理：
/// 1. 后台异步维护一个处于 TLS 握手完毕状态的空闲隧道队列。
/// 2. 客户端请求到达时，直接从池中取出一个已经建好握手的 Tunnel。
/// 3. 并发不足时弹性扩容，支持高并发无缝爆发。
pub struct WarmPool {
    queue: Arc<Mutex<VecDeque<Tunnel>>>,      // 空闲可用的隧道队列
    notify: Arc<Notify>,                      // 阻塞唤醒器（当没有连接时挂起请求）
    demand_notify: Arc<Notify>,               // 需求唤醒器 (get() 在队列空挂起时叫醒退避中的 builder)
    builder_shutdown_notify: Arc<Notify>,     // 停机唤醒器 (Drop 时快速叫醒退避/SYN抖动中的 builder)
    probe_notify: Arc<Notify>,                // 补测唤醒器 (真实连接连续变慢时唤醒 health checker 立即探测)
    pub stats: Arc<RwLock<PoolStats>>,        // 连接池的延迟统计和健康检查
    pub brutal_state: Arc<BrutalState>,       // 该连接池绑定的拥塞控制状态
    metrics: Arc<PoolMetrics>,                // 反馈式弹性算法的运行时指标
    cfg: Arc<PoolConfig>,                     // 保留 config (transport/password/quic_sni 等, 供 Model X)
    shutdown: Arc<AtomicBool>,                // 停机标志位 (Drop / 关闭时优雅停止后台协程)
    net_shutdown_notify: Arc<Notify>,         // 专用网络变更 watcher 停机通知 (不与 notify 混用)
    pub last_active: Arc<AtomicU64>,          // 上次活动时刻 (毫秒, 进程内相对 EPOCH); Arc 共享给 builder 协程做空闲停建判断
    // Model X: transport=quic 时的共享 QUIC mux。connect() 直接在其上开精简流 (绕过 fake-TLS Tunnel)。
    #[cfg(feature = "quic")]
    quic_mux: Option<Arc<crate::proxy::quic::QuicMux>>,
}

#[cfg(test)]
pub(crate) type TestConnectFn = Arc<
    dyn Fn(&PoolConfig, &BrutalState) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Tunnel>> + Send>>
        + Send
        + Sync,
>;

impl WarmPool {
    /// transport=quic 走 Model X (connect() 直接开精简流, 不经 fake-TLS 暖池)。
    pub fn is_quic(&self) -> bool {
        self.cfg.transport == crate::config::Transport::Quic
    }
    /// transport=quic 不支持 UDP 中继 (Model X 精简流只承载 TCP, 暖池也不建 fake-TLS 隧道 →
    /// `get()` 只会 10s 超时)。是 QUIC 则告警 (进程内首次 warn, 之后 debug) 并返回 true, 调用方直接丢弃。
    pub fn udp_unsupported(&self) -> bool {
        if !self.is_quic() {
            return false;
        }
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            warn!("transport=quic 暂不支持 UDP 中继, UDP 流量被丢弃; 需要 UDP 请为该出站使用 transport=tcp 或用路由规则把 UDP 分到其它出站");
        } else {
            debug!("transport=quic 暂不支持 UDP 中继, UDP 流量被丢弃");
        }
        true
    }
    pub fn password(&self) -> &str { &self.cfg.password }
    /// 本池对应服务器的标识 (host:port): token 签名与 TIME_SYNC 偏移的每服务器键。
    pub fn server_key(&self) -> String {
        cfg_server_key(&self.cfg)
    }
    pub fn underlying(&self) -> Option<Arc<OutboundNode>> { self.cfg.underlying.clone() }
    #[cfg(feature = "quic")]
    pub fn quic_mux(&self) -> Option<&Arc<crate::proxy::quic::QuicMux>> { self.quic_mux.as_ref() }

    /// transport=quic (Model X lean): 在共享 QUIC 连接上开一条精简流, 写
    /// [token(32B)][2B len][host:port] 头, 之后可裸流转发。含 u16 长度守卫。
    #[cfg(feature = "quic")]
    pub async fn open_quic_lean(&self, host_port: &str) -> anyhow::Result<crate::proxy::quic::QuicBiStream> {
        let tb = host_port.as_bytes();
        if tb.is_empty() || tb.len() > 512 {
            anyhow::bail!("target 长度非法 (须 1..=512 字节): {} 字节", tb.len());
        }
        let mux = self.quic_mux().ok_or_else(|| anyhow::anyhow!("quic mux 未初始化"))?;
        let (send, recv) = mux.open_stream().await?;
        let token = crate::crypto::hello_auth::make_session_token_for(
            self.password(),
            crate::crypto::hello_auth::QUIC_LEAN_BIND,
            Some(&self.server_key()),
        );
        let mut hdr = Vec::with_capacity(32 + 2 + tb.len());
        hdr.extend_from_slice(&token);
        hdr.extend_from_slice(&(tb.len() as u16).to_be_bytes());
        hdr.extend_from_slice(tb);
        let mut stream = crate::proxy::quic::QuicBiStream::new(send, recv);
        use tokio::io::AsyncWriteExt;
        stream.write_all(&hdr).await?;
        Ok(stream)
    }

    /// 唤醒健康检查任务立即执行一次补测。
    pub fn trigger_probe(&self) {
        self.probe_notify.notify_one();
    }

    /// 标记节点发生真实流量活动。若旧值距今 ≥ GROUP_IDLE_PAUSE (刚从空闲恢复),
    /// 触发立即探测并打印日志。
    pub fn mark_active_at(&self, now: u64) {
        let old = self.last_active.swap(now, Ordering::Relaxed);
        // P1-08: 真实流量唤醒 —— builder 可能正挂在空闲停建的等待上, 立即叫醒恢复补货。
        self.demand_notify.notify_one();
        if idle_elapsed(old, now) {
            debug!("WarmPool: 从空闲恢复活动, 触发立即探测");
            self.trigger_probe();
        }
    }

    pub fn mark_active(&self) {
        self.mark_active_at(now_ms());
    }

    /// 是否空闲 (距上次活动 ≥ GROUP_IDLE_PAUSE)。
    pub fn is_idle(&self) -> bool {
        idle_at(self.last_active.load(Ordering::Relaxed))
    }

    /// 获取补测通知器的 Arc 克隆。
    pub fn probe_notify(&self) -> Arc<tokio::sync::Notify> {
        self.probe_notify.clone()
    }

    pub fn new(cfg: Arc<PoolConfig>, brutal_state: Arc<BrutalState>) -> Self {
        #[cfg(test)]
        {
            Self::new_internal(cfg, brutal_state, None)
        }
        #[cfg(not(test))]
        {
            Self::new_internal(cfg, brutal_state)
        }
    }

    #[cfg(test)]
    pub(crate) fn new_with_connect_fn(
        cfg: Arc<PoolConfig>,
        brutal_state: Arc<BrutalState>,
        connect_fn: TestConnectFn,
    ) -> Self {
        Self::new_internal(cfg, brutal_state, Some(connect_fn))
    }

    fn new_internal(
        cfg: Arc<PoolConfig>,
        brutal_state: Arc<BrutalState>,
        #[cfg(test)] test_connect_fn: Option<TestConnectFn>,
    ) -> Self {
        let queue = Arc::new(Mutex::new(VecDeque::with_capacity(cfg.pool_size)));
        let notify = Arc::new(Notify::new());
        let demand_notify = Arc::new(Notify::new());
        let builder_shutdown_notify = Arc::new(Notify::new());
        let probe_notify = Arc::new(Notify::new());
        let stats = Arc::new(RwLock::new(PoolStats::new()));
        let metrics = Arc::new(PoolMetrics::new());
        let shutdown = Arc::new(AtomicBool::new(false));
        let net_shutdown_notify = Arc::new(Notify::new());

        // mux 架构: transport=quic 时建一个共享 QUIC mux (一个连接开多流)。TCP 路径无。
        #[cfg(feature = "quic")]
        let quic_mux = if cfg.transport == crate::config::Transport::Quic {
            Some(crate::proxy::quic::QuicMux::new(
                &cfg.server_host,
                cfg.server_port,
                &cfg.quic_sni,
                cfg.quic_low_src_port,
                cfg.quic_pre_packet,
                cfg.quic_obfs.clone(),
                cfg.quic_window_mb,
                crate::proxy::quic::QuicCc::from_config(cfg.quic_erasure_cc, brutal_state.configured_rate),
                cfg.quic_pin.clone(),
            ))
        } else {
            None
        };

        let pool = Self {
            queue: queue.clone(),
            notify: notify.clone(),
            demand_notify: demand_notify.clone(),
            builder_shutdown_notify: builder_shutdown_notify.clone(),
            probe_notify: probe_notify.clone(),
            stats: stats.clone(),
            brutal_state: brutal_state.clone(),
            metrics: metrics.clone(),
            cfg: cfg.clone(),
            shutdown: shutdown.clone(),
            net_shutdown_notify: net_shutdown_notify.clone(),
            last_active: Arc::new(AtomicU64::new(now_ms())),
            #[cfg(feature = "quic")]
            quic_mux: quic_mux.clone(),
        };

        // 链路自愈: 启动 netlink 网络变更监听 (幂等, 仅首个 WarmPool 真正启动线程;
        // 服务端无 WarmPool 自然不启动)。网络路径切换时下面的 flush task 被唤醒清空整池。
        crate::net_monitor::spawn_monitor();
        // 订阅网络变更 → 清空池, builder 会用新路径并发重建。旧隧道绑在旧源地址/路由上
        // 已失效, 直接 clear 让 Drop 关 fd (不 close_notify, 网络已变多半发不出去)。
        {
            let flush_q = queue.clone();
            let flush_stats = stats.clone();
            let flush_demand = demand_notify.clone();
            let flush_probe = probe_notify.clone();
            #[cfg(feature = "quic")]
            let flush_quic_mux = quic_mux.clone();
            let mut net_rx = crate::net_monitor::subscribe();
            let shutdown_net = shutdown.clone();
            let net_exit = net_shutdown_notify.clone();
            tokio::spawn(async move {
                // changed() 只对订阅后的未来变更就绪, 启动瞬间不会误 flush。
                // 监听 net_exit: WarmPool drop 时退出, 避免热重载每个 Mirage 出站泄漏任务直到下次网络变更。
                loop {
                    if shutdown_net.load(Ordering::Relaxed) {
                        break;
                    }
                    tokio::select! {
                        _ = net_exit.notified() => {
                            break;
                        }
                        res = net_rx.changed() => {
                            if res.is_err() || shutdown_net.load(Ordering::Relaxed) {
                                break;
                            }
                            // QUIC 共享长连接绑在旧接口/源地址上: 网络切换后主动重置,
                            // 下一次 open_stream() 立即在新接口上重新拨号 (不等闲置超时/拒绝冷却)。
                            #[cfg(feature = "quic")]
                            if let Some(mux) = &flush_quic_mux {
                                mux.reset_on_network_change();
                            }
                            let mut q = flush_q.lock().await;
                            let n = q.len();
                            q.clear();
                            drop(q);
                            if n > 0 {
                                info!("WarmPool: 检测到网络变更, 清空 {} 条旧隧道, builder 将用新路径重建", n);
                            }
                            {
                                let mut s = flush_stats.write().unwrap_or_else(|e| e.into_inner());
                                s.on_network_change();
                            }
                            flush_probe.notify_one();
                            flush_demand.notify_one();
                        }
                    }
                }
            });
        }

        // 初始 target = floor (跟 decide_new_target 的缩容底线一致), 保证客户端
        // 启动瞬间就能承接常见浏览器并发, 突发不用 wait build. floor 定义见
        // MIN_TARGET_FLOOR (=10); low_end 预设从低流量 floor (=2) 起步 (低性能
        // 设备少养 idle 隧道). pool_size < floor 时降到 pool_size.
        let initial_floor = if crate::config::low_end() {
            LOW_TRAFFIC_FLOOR
        } else {
            MIN_TARGET_FLOOR
        };
        let initial_target = initial_floor.min(cfg.pool_size);
        let target_size = Arc::new(AtomicUsize::new(initial_target));
        let in_flight = Arc::new(AtomicUsize::new(0));

        // 弹性监控协程 (Manager Task) — 反馈式 v0.4.2+
        // 每 5s 读 metrics 决定 target 调整 + 顺手清理 max_age 过期连接.
        // 不再做硬裁剪 (旧版 q.len() > target+2 那段), 让 target 只影响 builder
        // 建货节奏, queue 自然到 max_age 被 sweeper 收掉.
        let metrics_clone = metrics.clone();
        let target_clone = target_size.clone();
        let q_clone = queue.clone();
        let in_flight_clone_mgr = in_flight.clone();
        let max_size = cfg.pool_size;
        let shutdown_mgr = shutdown.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                if shutdown_mgr.load(Ordering::Relaxed) {
                    break;
                }

                // 读三个计数器并归零, 进入下一周期
                let wait = metrics_clone.wait_events.swap(0, Ordering::Relaxed);
                let gets = metrics_clone.total_gets.swap(0, Ordering::Relaxed);

                // expired_unused 在 sweeper 内累加, 这里读后归零
                // (sweeper 即下方 q.drain 部分, 同一 task 内顺序执行无并发问题)
                let cur_target = target_clone.load(Ordering::Relaxed);

                // 清理 max_age 过期的 tunnel (顺手 close_notify), 同时统计 expired_unused
                let mut q = q_clone.lock().await;
                let mut to_drop = Vec::new();
                let mut alive = std::collections::VecDeque::with_capacity(q.len());
                for tunnel in q.drain(..) {
                    if tunnel.created_at.elapsed().as_secs() > tunnel.max_age_sec {
                        to_drop.push(tunnel);
                    } else {
                        alive.push_back(tunnel);
                    }
                }
                *q = alive;
                let expired_now = to_drop.len() as u64;
                metrics_clone.expired_unused.fetch_add(expired_now, Ordering::Relaxed);
                let expired_total = metrics_clone.expired_unused.swap(0, Ordering::Relaxed);

                // 快照 pool 当前状态 (idle 数 + 即将过期 tunnel 数), 供 DEBUG log 用.
                // idle = 队列里现存可用 tunnel; expiring_soon = 队列里剩余寿命 < 10s
                // 的条数 (max_age_sec - elapsed < 10 视为即将波谷). in_flight 通过
                // in_flight_clone_mgr.load 拿, 表示 handler 借走还没归还的 tunnel 数.
                const EXPIRING_THRESHOLD_SEC: u64 = 10;
                let idle_count = q.len();
                let expiring_soon = q.iter().filter(|t| {
                    let elapsed = t.created_at.elapsed().as_secs();
                    let remaining = t.max_age_sec.saturating_sub(elapsed);
                    remaining < EXPIRING_THRESHOLD_SEC
                }).count();
                drop(q);
                let in_flight_now = in_flight_clone_mgr.load(Ordering::Relaxed);

                for mut tunnel in to_drop {
                    tokio::spawn(async move {
                        let _ = tunnel.writer.send_close_notify().await;
                        debug!("WarmPool Manager: Closed max_age-expired tunnel.");
                    });
                }

                // 反馈式 target 决策 (纯函数; low_end 预设每周期现读, 热重载自然生效)
                let new_target =
                    decide_new_target(cur_target, wait, gets, expired_total, max_size, crate::config::low_end());
                if new_target != cur_target {
                    target_clone.store(new_target, Ordering::Relaxed);
                }
                let wait_ratio = if gets == 0 { 0.0 } else { wait as f64 / gets as f64 };
                let target_display = if new_target != cur_target {
                    format!("{}→{}", cur_target, new_target)
                } else {
                    format!("{}", cur_target)
                };
                debug!(
                    "WarmPool: target={} [idle={} inflight={} exp<{}s={}] gets={} wait={}({:.1}%) expired={}",
                    target_display,
                    idle_count,
                    in_flight_now,
                    EXPIRING_THRESHOLD_SEC,
                    expiring_soon,
                    gets,
                    wait,
                    wait_ratio * 100.0,
                    expired_total
                );
            }
        });

        // 连接补充协程 (Builder Task)
        let q_clone_builder = queue.clone();
        let n_clone_builder = notify.clone();
        let cfg_clone = cfg.clone();
        let in_flight_clone = in_flight.clone();
        let target_clone_builder = target_size.clone();
        let stats_builder = stats.clone();
        let brutal_state_builder = brutal_state.clone();
        let shutdown_builder = shutdown.clone();
        let demand_builder = demand_notify.clone();
        let builder_shutdown_builder = builder_shutdown_notify.clone();
        // P1-08: builder 共享 last_active, 空闲期停建 (见循环内 idle 闸口)。
        let last_active_builder = pool.last_active.clone();
        let task_done_notify = Arc::new(Notify::new());
        let task_done_builder = task_done_notify.clone();
        #[cfg(test)]
        let test_connect_fn_builder = test_connect_fn.clone();

        tokio::spawn(async move {
            info!("WarmPool (Elastic) initialized. Max capacity: {}", cfg_clone.pool_size);
            // Model X: QUIC 走精简路 (connect() 直接开流), 不预热 fake-TLS 隧道。
            if cfg_clone.transport == crate::config::Transport::Quic {
                info!("WarmPool: transport=quic (Model X), 跳过 fake-TLS 暖池");
                return;
            }
            let mut next_build_at = Instant::now();

            loop {
                if shutdown_builder.load(Ordering::Relaxed) {
                    break;
                }
                let current_target = target_clone_builder.load(Ordering::Relaxed);
                let current_idle = q_clone_builder.lock().await.len();
                let current_in_flight = in_flight_clone.load(Ordering::Relaxed);

                // 判断是否需要补充连接：闲置 + 正在建连的 < 目标，且没有触碰总上限
                if current_idle + current_in_flight >= current_target || current_idle + current_in_flight >= cfg_clone.pool_size {
                    // 等待消费者拿走连接，或者Manager提升目标值
                    tokio::select! {
                        _ = builder_shutdown_builder.notified() => { break; }
                        _ = demand_builder.notified() => {}
                        _ = task_done_builder.notified() => {}
                        _ = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                    continue;
                }

                let (failures, last_failure_time) = {
                    let guard = stats_builder.read().unwrap_or_else(|e| e.into_inner());
                    (guard.consecutive_failures, guard.last_failure_time)
                };

                // 退避期间只允许单连接试探，若已有连接在途则等待它完成
                if failures > 0 && current_in_flight > 0 {
                    tokio::select! {
                        _ = builder_shutdown_builder.notified() => { break; }
                        _ = task_done_builder.notified() => {}
                    }
                    continue;
                }

                // 连续失败退避 (指数退避 min(1s * 2^(n-1), 30s) ± 20% 抖动)
                if failures > 0 {
                    let jittered_delay = jittered_backoff_delay(failures);
                    let mut woken_by_demand = false;

                    tokio::select! {
                        _ = builder_shutdown_builder.notified() => {
                            break;
                        }
                        _ = tokio::time::sleep(jittered_delay) => {}
                        _ = demand_builder.notified() => {
                            woken_by_demand = true;
                        }
                    }

                    if shutdown_builder.load(Ordering::Relaxed) {
                        break;
                    }

                    // 需求唤醒: 允许提前尝试建连, 但距上次失败至少间隔 2s
                    if woken_by_demand {
                        if let Some(fail_time) = last_failure_time {
                            let min_interval = Duration::from_secs(2);
                            let elapsed = fail_time.elapsed();
                            if elapsed < min_interval {
                                let remain = min_interval - elapsed;
                                let capped = remain.min(jittered_delay);
                                if !capped.is_zero() {
                                    tokio::select! {
                                        _ = builder_shutdown_builder.notified() => { break; }
                                        _ = tokio::time::sleep(capped) => {}
                                    }
                                    if shutdown_builder.load(Ordering::Relaxed) {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                // P1-08: 空闲期停建闸口 —— 距上次真实流量 ≥ GROUP_IDLE_PAUSE 时不再补货,
                // 避免 7×24 空转建连 (带宽/指纹浪费 + max_age 到期无意义 churn)。停建期间
                // 已入队隧道仍可正常取用; 流量到来经 get() → mark_active() → demand_notify
                // 立即唤醒本协程恢复建连。60s 兜底轮询防极端竞态下永久挂起。
                if idle_at(last_active_builder.load(Ordering::Relaxed)) {
                    tokio::select! {
                        _ = builder_shutdown_builder.notified() => { break; }
                        _ = demand_builder.notified() => {}
                        _ = tokio::time::sleep(Duration::from_secs(60)) => {}
                    }
                    continue;
                }

                in_flight_clone.fetch_add(1, Ordering::Relaxed);

                // SYN Staggering: 阶梯延迟防止暖池一次性喷 SYN (突发本身是特征)。
                // 用抖动区间 200~500ms 而非固定 200ms —— 固定间隔会形成精确节拍器,
                // 时序图谱分析能识别为定时器调度; 抖动把尖峰打散成宽带分布。
                let now = Instant::now();
                if next_build_at > now {
                    tokio::select! {
                        _ = builder_shutdown_builder.notified() => {
                            in_flight_clone.fetch_sub(1, Ordering::Relaxed);
                            break;
                        }
                        _ = tokio::time::sleep_until(next_build_at) => {}
                    }
                    if shutdown_builder.load(Ordering::Relaxed) {
                        in_flight_clone.fetch_sub(1, Ordering::Relaxed);
                        break;
                    }
                }
                next_build_at = Instant::now() + Duration::from_millis(200 + fastrand::u64(0..=300));

                let cfg_task = cfg_clone.clone();
                let q_task = q_clone_builder.clone();
                let n_task = n_clone_builder.clone();
                let in_flight_task = in_flight_clone.clone();
                let stats_task = stats_builder.clone();
                let bs_task = brutal_state_builder.clone();
                let task_done_task = task_done_builder.clone();
                #[cfg(test)]
                let test_connect_fn_task = test_connect_fn_builder.clone();

                tokio::spawn(async move {
                    let start = Instant::now();
                    #[cfg(test)]
                    let conn_res = if let Some(ref f) = test_connect_fn_task {
                        f(&cfg_task, &bs_task).await
                    } else {
                        Self::connect_upstream(&cfg_task, &bs_task).await
                    };
                    #[cfg(not(test))]
                    let conn_res = Self::connect_upstream(&cfg_task, &bs_task).await;

                    match conn_res {
                        Ok(tunnel) => {
                            let elapsed = start.elapsed().as_millis() as u64;
                            let prev_failures = {
                                let mut stats = stats_task.write().unwrap_or_else(|e| e.into_inner());
                                let prev = stats.consecutive_failures;
                                stats.record_latency(elapsed);
                                prev
                            };
                            if prev_failures > 0 {
                                info!("WarmPool: 上游恢复, 此前连续失败 {} 次", prev_failures);
                            }
                            
                            q_task.lock().await.push_back(tunnel);
                            n_task.notify_one();
                            in_flight_task.fetch_sub(1, Ordering::Relaxed);
                            task_done_task.notify_one();
                            debug!("WarmPool: 预热连接就绪 ({}ms)", elapsed);
                        }
                        Err(e) => {
                            let failures = {
                                let mut stats = stats_task.write().unwrap_or_else(|e| e.into_inner());
                                stats.record_failure();
                                stats.consecutive_failures
                            };
                            in_flight_task.fetch_sub(1, Ordering::Relaxed);
                            task_done_task.notify_one();

                            match failure_log_level(failures) {
                                tracing::Level::ERROR => error!("WarmPool: 上游连接失败: {:?}", e),
                                tracing::Level::WARN => warn!(
                                    "WarmPool: 上游连接失败: 已连续失败 {} 次, 下次重试间隔 {} s: {:?}",
                                    failures,
                                    backoff_delay(failures).as_secs(),
                                    e
                                ),
                                _ => debug!("WarmPool: 上游连接失败 (已连续失败 {} 次): {:?}", failures, e),
                            }
                        }
                    }
                });
            }
        });

        pool
    }

    /// 核心握手逻辑：建立 TCP 并包装 AEAD Crypto 层
    async fn connect_upstream(
        cfg: &PoolConfig,
        brutal_state: &BrutalState,
    ) -> Result<Tunnel> {
        // 建连 + 伪装握手 + 派生密钥: 默认物理 TCP; 配了 underlying 则经该出站拨号 (Mirage-over-X)。
        // transport=quic 走 Model X 精简路 (OutboundNode::connect 直接开流), 不经暖池 → 不到这里。
        let (mut crypto_reader, mut crypto_writer) = match cfg.transport {
            crate::config::Transport::Quic => {
                anyhow::bail!("transport=quic 走 Model X 精简路 (connect 直连开流), 不应进 connect_upstream")
            }
            crate::config::Transport::Tcp => match &cfg.underlying {
                Some(u) => Self::handshake_over_underlying(cfg, u).await?,
                None => Self::handshake_over_tcp(cfg, brutal_state).await?,
            },
        };

        // 5. v0.4+ 协议: 收 server 主动下发的 TIME_SYNC 帧, 写入**本服务器**的每服务器
        //    TIME_OFFSET 分区 (server_key = host:port, 见 time_sync::set_offset_from_server_time_for) ——
        //    多服务器客户端下 A 的 offset 不会投毒 B。
        //    帧格式: [0x01 type][0x01/0x02 ver][8B u64 BE server unix sec] = 10 字节
        //    v0.15 改为 fail-closed: v0.15 服务端恒发 TIME_SYNC, 超时 / 解密失败 / 非预期帧
        //    均直接返回错误放弃该连接。杜绝迟到的 TIME_SYNC 帧污染上层数据、认证失败连接
        //    (被转伪装站) 误入连接池等问题。
        // proto_ver 0x02 = 服务端开了 cipher agility; >= 0x03 = 服务端开了 Class 1 统一能力协商。
        let time_sync_timeout = control_frame_timeout();
        let time_sync_mode = match recv_exact_control_frame(&mut crypto_reader, 10, time_sync_timeout).await {
            Ok(data) => process_time_sync_frame_for(&data, Some(&cfg_server_key(cfg)))?,
            Err(RecvControlError::Reader(e)) => {
                // 解密失败 = 服务端很可能拒了本次认证、把连接转发到了伪装站, 我们却在用
                // 密码派生的会话密钥去解伪装站的 TLS 流量 → 解不开。这是"认证没过"的信号。
                // 池子每次补货都会撞到, 故只详细提示一次 (避免刷屏)。
                static HINTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
                if !HINTED.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    // 统一诊断文案 (与服务端 control.rs 共用, 见 hello_auth::session_decrypt_failure_hint)。
                    tracing::warn!(
                        "隧道认证疑似失败 (TIME_SYNC 解密失败: {:?})。{}",
                        e,
                        crate::crypto::hello_auth::session_decrypt_failure_hint()
                    );
                } else {
                    tracing::debug!("TIME_SYNC: recv failed: {:?}", e);
                }
                anyhow::bail!("TIME_SYNC 接收/解密失败: {:?}", e);
            }
            Err(RecvControlError::Timeout) => {
                let secs = time_sync_timeout.as_secs_f32();
                tracing::warn!("TIME_SYNC: 等待服务端时间帧超时 ({secs:.1}s), 放弃建连 (fail-closed)");
                anyhow::bail!("TIME_SYNC 等待超时 ({secs:.1}s)");
            }
            Err(RecvControlError::Format(m)) => {
                tracing::warn!("TIME_SYNC: 帧格式异常: {m}");
                anyhow::bail!("TIME_SYNC 帧格式异常: {m}");
            }
        };

        // 6. 控制阶段按 proto_ver 分派: Legacy 无协商; Agility 走旧 CIPHER_NEGO/CIPHER_ACK;
        //    Cap (>= 0x03) 走单轮 CAP_REQ/CAP_ACK 统一协商 (客户端无条件支持, 无需开关)。
        //    协商均在加密 ChaCha20 信道内完成, ClientHello 未动 (指纹不变)。
        //    v0.15 fail-closed: 已发协商帧后, ACK 超时 / 格式异常 / recv 错误 / agreed 非子集
        //    均直接报错断开, 避免两端密钥或密码套件状态不同步导致死隧道入池。
        let mut negotiated_max_age: Option<u64> = None;
        match time_sync_mode {
            TimeSyncMode::Legacy => {}
            TimeSyncMode::Agility => {
                let nego = crate::crypto::cipher::build_cipher_nego(crate::crypto::cipher::local_supports_aes());
                crypto_writer.send_data(&nego).await
                    .map_err(|e| anyhow::anyhow!("cipher agility: 发送 CIPHER_NEGO 失败: {e}"))?;
                let cipher_ack_timeout = control_frame_timeout();
                let ack = match recv_exact_control_frame(&mut crypto_reader, 2, cipher_ack_timeout).await {
                    Ok(ack) => ack,
                    Err(RecvControlError::Reader(e)) => {
                        tracing::warn!("cipher agility: 接收 CIPHER_ACK 失败: {e}");
                        anyhow::bail!("cipher agility: 接收 CIPHER_ACK 失败: {e}");
                    }
                    Err(RecvControlError::Timeout) => {
                        let secs = cipher_ack_timeout.as_secs_f32();
                        tracing::warn!("cipher agility: 等待 CIPHER_ACK 超时 ({secs:.1}s)");
                        anyhow::bail!("cipher agility: 等待 CIPHER_ACK 超时 ({secs:.1}s)");
                    }
                    Err(RecvControlError::Format(m)) => {
                        tracing::warn!("cipher agility: CIPHER_ACK 格式异常: {m}");
                        anyhow::bail!("cipher agility: CIPHER_ACK 格式异常");
                    }
                };
                if let Some(final_cipher) = crate::crypto::cipher::parse_cipher_ack(&ack) {
                    if final_cipher != crypto_writer.cipher() {
                        // 审计 P2: rekey fail-closed (二次调用/已清零会报错), 出错即中止建连,
                        // 不得带着不同步的密钥入池。
                        crypto_writer
                            .rekey(final_cipher)
                            .map_err(|e| anyhow::anyhow!("cipher agility: writer rekey 失败: {e}"))?;
                        crypto_reader
                            .rekey(final_cipher)
                            .map_err(|e| anyhow::anyhow!("cipher agility: reader rekey 失败: {e}"))?;
                    }
                    tracing::debug!("cipher agility 协商为 {:?}", final_cipher);
                } else {
                    tracing::warn!("cipher agility: CIPHER_ACK 格式异常");
                    anyhow::bail!("cipher agility: CIPHER_ACK 格式异常");
                }
            }
            TimeSyncMode::Cap => {
                negotiated_max_age = negotiate_cap(&mut crypto_reader, &mut crypto_writer).await?;
            }
        }

        // 7. 客户端版本识别 (两端 tuning.client_info 同开时): 在加密信道内、target 之前发一帧
        //    CLIENT_INFO(本机版本)。服务端读到即记 IP→版本。ClientHello 未动, 零指纹影响。
        //    (Cap 协商路径已把版本合并在 CAP_REQ 的 TLV_CLIENT_VERSION 内, 不再发独立帧。)
        if time_sync_mode != TimeSyncMode::Cap && crate::client_info::enabled() {
            let frame = crate::client_info::build_frame(crate::client_info::own_version());
            if let Err(e) = crypto_writer.send_data(&frame).await {
                tracing::debug!("client_info: 发送版本帧失败 (不影响连接): {:?}", e);
            }
        }

        let mut tunnel = Tunnel::new(crypto_reader, crypto_writer);
        if let Some(age) = negotiated_max_age {
            tunnel.set_max_age_sec(age);
        }
        Ok(tunnel)
    }

    /// 物理 TCP 建连 + 伪装握手 + 派生密钥 (默认路径; 带 brutal/nodelay/裸 fd 快路径, Tcp 变体)。
    async fn handshake_over_tcp(
        cfg: &PoolConfig,
        brutal_state: &BrutalState,
    ) -> Result<(CryptoReader<TunnelRead>, CryptoWriter<TunnelWrite>)> {
        let addr = crate::net_util::join_host_port(&cfg.server_host, cfg.server_port);
        // 8s 超时: 黑洞路由 (丢 SYN 不回 RST) 下 connect 会挂到内核 tcp_syn_retries (~127s)。
        // P1-08: 改经 connect_smart (IP 直连; 域名缓存解析 + IPv4 优先 + 每尝试 3s 超时), 总预算仍 8s。
        let stream = timeout(Duration::from_secs(8), crate::proxy::resolver::connect_smart(&addr))
            .await
            .map_err(|_| anyhow::anyhow!("connect to {} timed out (8s, 黑洞路由?)", addr))??;

        // Brutal 拥塞控制 (仅 config 配了 brutal_rate_mbps 时): 直接对裸 fd 设置。
        use std::os::unix::io::AsRawFd;
        let fd = stream.as_raw_fd();
        if brutal_state.configured_rate.is_some() {
            let current_rate = brutal_state.current_rate.load(std::sync::atomic::Ordering::Relaxed);
            crate::proxy::brutal::apply_brutal(fd, current_rate);
        }
        stream.set_nodelay(true)?; // 关 Nagle, 降首包延迟
        crate::net_util::set_tcp_notsent_lowat(fd, crate::net_util::TUNNEL_TCP_NOTSENT_LOWAT);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        apply_tunnel_tcp_timeouts(fd);

        let (mut read_half, mut write_half) = stream.into_split();
        let hs = Self::do_fake_tls(&mut read_half, &mut write_half, cfg).await?;
        // 恒 Tcp 变体 (保留 try_read 探活 + 裸 fd 调 brutal)。PFS 开时走 ecdh 派生。
        Ok(match hs.ecdh {
            Some(ecdh) => create_crypto_pair_pfs(
                TunnelRead::Tcp(read_half),
                TunnelWrite::Tcp(write_half),
                &cfg.password,
                &hs.client_random,
                &hs.server_random,
                &ecdh,
                true,
            ),
            None => create_crypto_pair(
                TunnelRead::Tcp(read_half),
                TunnelWrite::Tcp(write_half),
                &cfg.password,
                &hs.client_random,
                &hs.server_random,
                true,
            ),
        })
    }

    /// 经 underlying 出站拨号 server:port (Mirage-over-X 链式): 无裸 fd → 无 brutal/nodelay,
    /// 底层拥塞控制由 underlying 出站负责。返回 Boxed 变体隧道。
    async fn handshake_over_underlying(
        cfg: &PoolConfig,
        underlying: &Arc<OutboundNode>,
    ) -> Result<(CryptoReader<TunnelRead>, CryptoWriter<TunnelWrite>)> {
        let target = Address::Domain(cfg.server_host.clone(), cfg.server_port);
        let out = timeout(Duration::from_secs(15), underlying.connect(&target))
            .await
            .map_err(|_| {
                anyhow::anyhow!("经 underlying 连 {}:{} 超时 (15s)", cfg.server_host, cfg.server_port)
            })??;
        let (mut read_half, mut write_half) = tokio::io::split(out);
        let hs = Self::do_fake_tls(&mut read_half, &mut write_half, cfg).await?;
        Ok(match hs.ecdh {
            Some(ecdh) => create_crypto_pair_pfs(
                TunnelRead::Boxed(Box::new(read_half)),
                TunnelWrite::Boxed(Box::new(write_half)),
                &cfg.password,
                &hs.client_random,
                &hs.server_random,
                &ecdh,
                true,
            ),
            None => create_crypto_pair(
                TunnelRead::Boxed(Box::new(read_half)),
                TunnelWrite::Boxed(Box::new(write_half)),
                &cfg.password,
                &hs.client_random,
                &hs.server_random,
                true,
            ),
        })
    }


    /// 伪装 TLS 握手 (发带 token 的 ClientHello / 读 server flight / 发假 Finished tail)。
    /// 委托模块级共享原语 [`perform_fake_tls_handshake`] (暖池与节点探测共用, 消除复制漂移)。
    async fn do_fake_tls<Rd, Wr>(rh: &mut Rd, wh: &mut Wr, cfg: &PoolConfig) -> Result<ClientHandshake>
    where
        Rd: tokio::io::AsyncRead + Unpin,
        Wr: tokio::io::AsyncWrite + Unpin,
    {
        perform_fake_tls_handshake(
            rh,
            wh,
            &cfg.password,
            &cfg.camouflage_host,
            Some(&cfg_server_key(cfg)),
            cfg.pfs,
        )
        .await
    }

    /// O(1) 复杂度提取连接.
    ///
    /// 如果队列有现成连接, 0 延迟返回. 队列空时挂起等待 `notify` 唤醒.
    ///
    /// ★ 10s 超时硬上限 (修 bug: 雪崩) — 之前签名是 `-> Tunnel` infallible,
    /// builder 上游死后只 log + sleep 重试, 永不调 notify_one. 每个 pool.get()
    /// 死等, 浏览器请求堆积成百上千 → FD 耗尽 OOM. 现在返回 `Result<Tunnel>`,
    /// 10s 还拿不到就报错让调用方放弃这次请求, 不堆积.
    ///
    /// 反馈式弹性 (v0.4.2+) 仪表化: 入口记录开始时间, 拿到 tunnel 后若总耗时
    /// > 50ms 计一次 wait_event. Manager task 用此比率决定下周期 target 调整.
    pub async fn get(&self) -> Result<Tunnel> {
        if self.shutdown.load(Ordering::Relaxed) {
            anyhow::bail!("WarmPool has been shut down");
        }
        self.metrics.total_gets.fetch_add(1, Ordering::Relaxed);
        // P1-08: 取连接即真实流量 —— 标活跃并唤醒可能空闲停建中的 builder, 立即恢复补货。
        self.mark_active();
        let wait_start = Instant::now();

        let result = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if self.shutdown.load(Ordering::Relaxed) {
                    return None;
                }
                // 先获取通知句柄（关键：避免检查队列为空和发生通知之间的竞态条件 Race Condition）
                let notified = self.notify.notified();

                // LIFO (pop_back): 优先派发最新鲜 (最近入队) 的隧道。队列最老一条已接近
                // max_age 过期边缘, 易被 NAT/防火墙静默掉表; 新隧道预期寿命更长, 老隧道留给
                // sweeper 按 max_age 回收。pop 后立即释放 queue 锁, 避免跨 syscall/spawn 串行化。
                let popped = self.queue.lock().await.pop_back();
                if let Some(tunnel) = popped {
                    if tunnel.created_at.elapsed().as_secs() > tunnel.max_age_sec {
                        tracing::debug!("Tunnel reached max age ({}s), gracefully closing",
                            tunnel.created_at.elapsed().as_secs());
                        tokio::spawn(async move {
                            let mut t = tunnel;
                            let _ = t.writer.send_close_notify().await;
                        });
                        continue;
                    }
                    // 死链主动剔除 (stale detection): 隧道在池里空闲期间可能被 RST/FIN
                    // (GFW 主动断 / 路由跳变 / 服务端 reap), 此时 max_age 还没到但连接已死。
                    // 派发前非阻塞探测一次, 脏则丢弃取下一条 —— 避免把死隧道交给下游导致
                    // 首个请求报废。所有 pool.get() caller (handler / dns / udp_relay) 自动受益。
                    // 注: 只缩窄竞态窗口 (探测→派发→使用之间仍可能死), handler 侧另有首次
                    // 写失败重试兜底闭环。
                    if tunnel.is_stale() {
                        tracing::debug!("WarmPool: discarded stale tunnel (FIN/RST before dispatch)");
                        tokio::spawn(async move {
                            let mut t = tunnel;
                            let _ = t.writer.send_close_notify().await;
                        });
                        continue;
                    }
                    // 拿到可用 tunnel, 看是否经历过显著等待
                    if wait_start.elapsed() > Duration::from_millis(50) {
                        self.metrics.wait_events.fetch_add(1, Ordering::Relaxed);
                    }
                    return Some(tunnel);
                }

                // 队列真的空了，唤醒处于退避中的 builder 提前尝试建连，并挂起当前协程等待补货
                self.demand_notify.notify_one();
                notified.await;
            }
        }).await;

        // 修 Issue 2: 老版本 timeout 分支只 total_gets++ 没 wait_events++.
        // 池饿死 100 个请求全 10s timeout → total=100 wait=0 → wait_ratio=0.0
        // → Manager 认为"供给完美"甚至触发缩容, 反馈算法逻辑倒挂. timeout 到
        // 这里意味着确实等了 10s 全被阻塞过, 显式计一次.
        match result {
            Ok(Some(tunnel)) => Ok(tunnel),
            Ok(None) => anyhow::bail!("WarmPool was shut down while waiting for tunnel"),
            Err(_) => {
                self.metrics.wait_events.fetch_add(1, Ordering::Relaxed);
                anyhow::bail!("pool.get() timed out after 10s — upstream likely unreachable");
            }
        }
    }

    pub async fn update_brutal_rate(&self, new_rate: u64) {
        self.brutal_state.current_rate.store(new_rate, std::sync::atomic::Ordering::Relaxed);

        // ⚠️ 修 F2 (fd 复用竞态): 旧实现先把裸 fd 收集进 Vec、出锁后再 spawn_blocking
        // setsockopt。快照与 syscall 之间, idle tunnel 可能被 get() 弹出并 Drop(关 fd)、
        // 或 active tunnel 的 ActiveFdGuard Drop 移除 → fd 号被内核回收给**另一条**连接,
        // setsockopt 把 brutal CC 误套到无关 socket 上。
        //
        // 修法: 持锁期间直接 setsockopt。①持 queue 锁时 idle tunnel 无法被 get() 弹出关闭;
        // ②持 active_fds 锁时 ActiveFdGuard::drop (同锁 remove) 被阻塞 → handler 卡在
        // drop(_guard) 无法继续 drop tunnel → fd 保持存活。setsockopt 是 µs 级非阻塞
        // syscall, update_brutal_rate 仅 RTT 反馈循环 >5% 变化时触发 (秒级, 且 brutal
        // 默认关), 持锁批量执行开销可忽略, 无跨 .await 持锁。
        let mut total = 0usize;
        {
            let q = self.queue.lock().await;
            for t in q.iter() {
                // 物理 TCP 隧道 → Some(fd) 调 brutal。嵌套 (Mirage-over-X, Boxed) 隧道也在池里但
                // 无裸 fd → None → 跳过 brutal (其拥塞控制由 underlying 出站的物理层负责)。
                if let Some(fd) = t.get_raw_fd() {
                    // 客户端出站不分组 (group_id=0, per-socket)。brutal 只在服务端部署,
                    // 分组是服务端按客户端归一组的事; 客户端侧保持 v1 per-socket 语义。
                    crate::proxy::brutal::set_brutal_rate(fd, new_rate, 0);
                }
                total += 1;
            }
        }
        if let Ok(actives) = self.brutal_state.active_fds.lock() {
            for &fd in actives.iter() {
                crate::proxy::brutal::set_brutal_rate(fd, new_rate, 0); // 客户端出站不分组
                total += 1;
            }
        }
        tracing::debug!("Updated Brutal rate to {} bps for {} tunnels (idle + active)", new_rate, total);
    }

    pub fn active_fd_guard(&self, fd: i32) -> ActiveFdGuard {
        if let Ok(mut lock) = self.brutal_state.active_fds.lock() {
            lock.insert(fd);
        }
        ActiveFdGuard {
            state: self.brutal_state.clone(),
            fd,
        }
    }
}

impl Drop for WarmPool {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.notify.notify_waiters();
        self.demand_notify.notify_waiters();
        // notify_one: builder 此刻若不在 await (两次检查 shutdown 之间), notify_waiters 会丢,
        // 它随后进入最长 30s 的退避才发现停机; notify_one 留 permit, 下一次等待立即返回。
        self.builder_shutdown_notify.notify_one();
        // notify_one 而非 notify_waiters: 无等待者时存一个 permit —— watcher 若尚未首次 poll 或正处在
        // 网络变更分支体内, 下一次 notified() 仍会立即完成, 不会漏唤醒而泄漏任务。
        self.net_shutdown_notify.notify_one();
        if let Ok(mut q) = self.queue.try_lock() {
            q.clear();
        }
    }
}

/// 控制帧接收错误 (TIME_SYNC / CIPHER_ACK): 区分超时、reader 错误与协议格式错误,
/// 让调用方保留各自的诊断文案。
#[derive(Debug)]
pub(crate) enum RecvControlError {
    /// 共享超时到期。
    Timeout,
    /// `recv_data` 报错 (解密失败 / 对端断开等)。
    Reader(anyhow::Error),
    /// 记录流长度与期望不符 (超长帧 = 协议违反)。
    Format(String),
}

/// P1-08: 连续空内容记录 (padding 整形) 上限 —— 超过即视为协议违反/滥用, fail-closed。
/// 正常整形不会连续出现十几条空记录; 无此闸时空记录洪流可在 deadline 内无限空转。
const MAX_EMPTY_PADDING_RECORDS: usize = 16;

/// 在共享 deadline 内收满 `expected_len` 字节的控制帧: `tls_padding` 开启时一帧可能被拆成
/// 多条 TLS 记录 (甚至前导 target=1 的空内容记录), 须跳过空记录、逐条累积到满为止。
/// 累积后仍不等于 expected_len (超长帧) → 协议格式错误 (fail-closed, 不解析)。
/// 连续空记录超过 [`MAX_EMPTY_PADDING_RECORDS`] 条同样按格式错误 fail-closed (P1-08)。
/// 超时 / reader 错误 / 格式错误分开返回, 调用方据此保留各自诊断文案。
async fn recv_exact_control_frame<R: AsyncReadExt + Unpin>(
    reader: &mut CryptoReader<R>,
    expected_len: usize,
    total_timeout: Duration,
) -> Result<Vec<u8>, RecvControlError> {
    recv_exact_control_frame_deadline(reader, expected_len, Instant::now() + total_timeout).await
}

/// 同 [`recv_exact_control_frame`], 但用**共享 deadline** (而非各自起新超时): CAP_ACK
/// 两段精确读 (8B 头 + tlv_len 体) 共用同一份 8–12s 抖动预算, 不被拆成双倍等待。
async fn recv_exact_control_frame_deadline<R: AsyncReadExt + Unpin>(
    reader: &mut CryptoReader<R>,
    expected_len: usize,
    deadline: Instant,
) -> Result<Vec<u8>, RecvControlError> {
    let mut buf = Vec::new();
    let mut empty_streak = 0usize;
    while buf.len() < expected_len {
        match tokio::time::timeout_at(deadline, reader.recv_data()).await {
            Ok(Ok(v)) if v.is_empty() => {
                // 空内容记录 (padding 整形), 跳过; 连续条数设上限防滥用。
                empty_streak += 1;
                if empty_streak > MAX_EMPTY_PADDING_RECORDS {
                    return Err(RecvControlError::Format(format!(
                        "too many consecutive empty padding records (> {})",
                        MAX_EMPTY_PADDING_RECORDS
                    )));
                }
                continue;
            }
            Ok(Ok(v)) => {
                empty_streak = 0;
                buf.extend_from_slice(&v);
            }
            Ok(Err(e)) => return Err(RecvControlError::Reader(e)),
            Err(_) => return Err(RecvControlError::Timeout),
        }
    }
    if buf.len() != expected_len {
        return Err(RecvControlError::Format(format!(
            "control frame length {} != expected {}",
            buf.len(),
            expected_len
        )));
    }
    Ok(buf)
}

/// Class 1 统一能力协商 (客户端, proto_ver >= 0x03): 构造 client_caps + TLVs → 发 CAP_REQ →
/// 两段精确读 CAP_ACK (8B 头 + tlv_len 体, 共用一份 `control_frame_timeout()` 8–12s 抖动
/// 预算) → 校验 agreed 子集 → 按确定性顺序切状态。返回协商出的 `max_age_sec` (IDLE_HINT
/// 未命中或 ACK 无 reap TLV 时为 None)。任何 fail-closed 点 (非法哨兵/版本、超长 TLV、
/// 截断、agreed 非子集、rekey 失败) 均报错, 调用方中止建连。
async fn negotiate_cap<R: AsyncReadExt + Unpin, W: tokio::io::AsyncWrite + Unpin>(
    reader: &mut CryptoReader<R>,
    writer: &mut CryptoWriter<W>,
) -> Result<Option<u64>> {
    use crate::crypto::cap;

    // 1. client_caps: AES 需本机硬件加速; tls_padding (收端恒剥零 + 发端支持动态开启) 与
    //    IDLE_HINT 无条件置位。未知能力位不会被服务端认可 (交集铁律)。
    let mut client_caps = cap::CAP_TLS_PADDING | cap::CAP_IDLE_HINT;
    if crate::crypto::cipher::local_supports_aes() {
        client_caps |= cap::CAP_AES256GCM;
    }
    // 2. TLVs: low_end/low_memory 期望 reap 放宽到 180s (消除冷重建), 否则 60s;
    //    client_info 开启时版本串合并在 TLV 内 (取代独立 0xC1 帧)。
    let desired_reap = if crate::config::low_end() || crate::config::low_memory() {
        cap::LOW_END_DESIRED_REAP_SECS
    } else {
        cap::DEFAULT_IDLE_REAP_SECS
    };
    let mut tlvs: Vec<(u8, Vec<u8>)> =
        vec![(cap::TLV_IDLE_REAP_SECS, desired_reap.to_be_bytes().to_vec())];
    if crate::client_info::enabled() {
        tlvs.push((
            cap::TLV_CLIENT_VERSION,
            crate::client_info::own_version().as_bytes().to_vec(),
        ));
    }
    // 随机填充 TLV (0x00, 预算允许时追加): 散布 CAP_REQ 密文长度, 消灭定长指纹;
    // 服务端按未知 TLV type 静默忽略 (仍校验边界)。
    if let Some(pad) = cap::make_padding_tlv(cap::MAX_CAP_TLV_LEN.saturating_sub(cap::encoded_tlvs_len(&tlvs))) {
        tlvs.push(pad);
    }
    let req = cap::encode_cap_req(client_caps, &tlvs)
        .map_err(|e| anyhow::anyhow!("cap negotiation: 构造 CAP_REQ 失败: {e}"))?;
    writer
        .send_data(&req)
        .await
        .map_err(|e| anyhow::anyhow!("cap negotiation: 发送 CAP_REQ 失败: {e}"))?;

    // 3. 流式读 CAP_ACK (记录边界无关: 无论单记录、多记录还是 1B padding 碎片均兼容):
    //    先累积至 >= 8B 解析头 (校验哨兵/ver/tlv_len ≤ 512), 再累积至精确 8 + tlv_len。
    let ctl_deadline = Instant::now() + control_frame_timeout();
    let (agreed_caps, ack_tlvs) = recv_cap_ack_frame(reader, ctl_deadline)
        .await
        .map_err(|e| cap_control_err("CAP_ACK", e))?;

    // 4. fail-closed: agreed_caps 必须是 client_caps 的子集。
    cap::validate_agreed_caps(client_caps, agreed_caps)
        .map_err(|e| anyhow::anyhow!("cap negotiation: {e}"))?;

    // 5. 确定性状态切换 (与服务端同序): rekey → padding → max_age。
    if agreed_caps & cap::CAP_AES256GCM != 0 {
        writer
            .rekey(crate::crypto::cipher::Cipher::Aes256Gcm)
            .map_err(|e| anyhow::anyhow!("cap negotiation: writer rekey 失败: {e}"))?;
        reader
            .rekey(crate::crypto::cipher::Cipher::Aes256Gcm)
            .map_err(|e| anyhow::anyhow!("cap negotiation: reader rekey 失败: {e}"))?;
    }
    if agreed_caps & cap::CAP_TLS_PADDING != 0 {
        writer.set_padding(true);
        debug!("cap negotiation: tls_padding enabled for subsequent data frames");
    }
    let max_age = if agreed_caps & cap::CAP_IDLE_HINT != 0 {
        ack_tlvs.idle_reap_secs.map(cap::client_max_age_from_reap)
    } else {
        None
    };
    debug!(
        "cap negotiation: agreed_caps={agreed_caps:#x} reap={:?} max_age={max_age:?}",
        ack_tlvs.idle_reap_secs
    );
    Ok(max_age)
}

/// 跨记录流式接收 `CAP_ACK` (记录边界无关):
/// - 支持服务端单次 `send_data(&ack)` 发整帧, 也支持 `tls_padding` 拆成任意 1B 碎片 + 空记录;
/// - 连续空记录上限 16 条, 帧总长硬封顶 `8 + MAX_CAP_TLV_LEN`, 多余尾字节 fail-closed。
async fn recv_cap_ack_frame<R: AsyncReadExt + Unpin>(
    reader: &mut CryptoReader<R>,
    deadline: Instant,
) -> std::result::Result<(u32, crate::crypto::cap::ParsedTlvs), RecvControlError> {
    use crate::crypto::cap;

    const MAX_CONSECUTIVE_EMPTY: usize = 16;
    let max_frame_len = cap::CAP_HEADER_LEN + cap::MAX_CAP_TLV_LEN;
    let mut buf = Vec::with_capacity(cap::CAP_HEADER_LEN + 16);
    let mut consecutive_empty = 0usize;
    let mut parsed_header: Option<(u32, usize)> = None;

    loop {
        if parsed_header.is_none() && buf.len() >= cap::CAP_HEADER_LEN {
            let hdr8: [u8; cap::CAP_HEADER_LEN] = buf[..cap::CAP_HEADER_LEN].try_into().unwrap();
            let (caps, tlv_len) = cap::parse_cap_header(&hdr8, cap::CAP_ACK_SENTINEL)
                .map_err(|e| RecvControlError::Format(e.to_string()))?;
            let expected_len = cap::CAP_HEADER_LEN + tlv_len;
            if buf.len() > expected_len {
                return Err(RecvControlError::Format(format!(
                    "CAP_ACK trailing bytes: got {}, expected {expected_len}",
                    buf.len()
                )));
            }
            parsed_header = Some((caps, expected_len));
        }

        if let Some((caps, expected_len)) = parsed_header {
            if buf.len() == expected_len {
                let tlvs = cap::parse_cap_tlvs(&buf[cap::CAP_HEADER_LEN..expected_len])
                    .map_err(|e| RecvControlError::Format(e.to_string()))?;
                return Ok((caps, tlvs));
            }
        }

        let target_limit = parsed_header.map_or(max_frame_len, |(_, exp)| exp);
        match tokio::time::timeout_at(deadline, reader.recv_data()).await {
            Ok(Ok(v)) if v.is_empty() => {
                consecutive_empty += 1;
                if consecutive_empty > MAX_CONSECUTIVE_EMPTY {
                    return Err(RecvControlError::Format(format!(
                        "too many consecutive empty padding records (>{MAX_CONSECUTIVE_EMPTY})"
                    )));
                }
            }
            Ok(Ok(v)) => {
                consecutive_empty = 0;
                if buf.len() + v.len() > target_limit {
                    return Err(RecvControlError::Format(format!(
                        "CAP_ACK oversized: got {} bytes, limit {target_limit}",
                        buf.len() + v.len()
                    )));
                }
                buf.extend_from_slice(&v);
            }
            Ok(Err(e)) => return Err(RecvControlError::Reader(e)),
            Err(_) => return Err(RecvControlError::Timeout),
        }
    }
}

/// 控制帧接收错误 → anyhow (保留超时/reader/格式各自的语义文案)。
fn cap_control_err(stage: &str, e: RecvControlError) -> anyhow::Error {
    match e {
        RecvControlError::Timeout => anyhow::anyhow!("cap negotiation: 等待 {stage} 超时"),
        RecvControlError::Reader(err) => anyhow::anyhow!("cap negotiation: 接收 {stage} 失败: {err}"),
        RecvControlError::Format(m) => anyhow::anyhow!("cap negotiation: {stage} 格式异常: {m}"),
    }
}

/// TIME_SYNC `proto_ver` 分派出的控制阶段模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeSyncMode {
    /// `0x01`: 无协商, 首帧直进业务 (老/默认)。
    Legacy,
    /// `0x02`: 旧 cipher_agility 协商 (CIPHER_NEGO / CIPHER_ACK)。
    Agility,
    /// `>= 0x03`: Class 1 统一能力协商 (CAP_REQ / CAP_ACK, 见 crypto::cap)。
    Cap,
}

/// 处理接收到的 TIME_SYNC 帧数据, 按 proto_ver 分派控制阶段模式。抽成独立函数便于
/// 单元测试 (不依赖网络 IO)。仅测试入口: 生产路径 (`connect_upstream`) 走带 server_key
/// 的 `process_time_sync_frame_for`。
#[cfg(test)]
pub(crate) fn process_time_sync_frame(data: &[u8]) -> anyhow::Result<TimeSyncMode> {
    process_time_sync_frame_for(data, None)
}

/// 同 [`process_time_sync_frame`], 但把 offset 写入**指定服务器**的每服务器分区
/// (`server_key` = host:port; None = 旧版进程全局 TIME_OFFSET, 保留给单测)。
/// 非法长度 / type / proto_ver (含 0x00) → Err (fail-closed, 不静默回落)。
pub(crate) fn process_time_sync_frame_for(
    data: &[u8],
    server_key: Option<&str>,
) -> anyhow::Result<TimeSyncMode> {
    if data.len() == 10 && data[0] == 0x01 && data[1] != 0x00 {
        // 新客户端无条件支持 0x01 / 0x02 / >= 0x03 (零断代向后兼容)。
        let mode = match data[1] {
            crate::crypto::cipher::PROTO_VER_LEGACY => TimeSyncMode::Legacy,
            crate::crypto::cipher::PROTO_VER_AGILITY => TimeSyncMode::Agility,
            v if v >= crate::crypto::cap::PROTO_VER_CAP => TimeSyncMode::Cap,
            _ => anyhow::bail!("TIME_SYNC 非法 proto_ver: {:#04x}", data[1]),
        };
        let server_time = u64::from_be_bytes(data[2..10].try_into().unwrap());
        match server_key {
            Some(key) => crate::time_sync::set_offset_from_server_time_for(key, server_time),
            None => crate::time_sync::set_offset_from_server_time(server_time),
        }
        Ok(mode)
    } else {
        tracing::warn!(
            "TIME_SYNC: unexpected frame (len={}, type={:?})",
            data.len(),
            data.first()
        );
        anyhow::bail!(
            "TIME_SYNC 非预期帧 (len={}, type={:?})",
            data.len(),
            data.first()
        )
    }
}

#[cfg(test)]
mod pool_handshake_tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn process_time_sync_frame_dispatches_all_proto_vers() {
        let _g = crate::time_sync::tests::TEST_LOCK.lock().unwrap();
        let _restore = crate::time_sync::tests::OffsetGuard;
        crate::time_sync::tests::reset_offset();

        let now = crate::time_sync::local_now_sec();
        let make_frame = |ver: u8, ts: u64| -> [u8; 10] {
            let mut f = [0u8; 10];
            f[0] = 0x01;
            f[1] = ver;
            f[2..10].copy_from_slice(&ts.to_be_bytes());
            f
        };

        // 1. Legacy (0x01)
        let res = process_time_sync_frame(&make_frame(crate::crypto::cipher::PROTO_VER_LEGACY, now + 10));
        assert!(res.is_ok());
        assert_eq!(res.unwrap(), TimeSyncMode::Legacy, "Legacy proto_ver 0x01");

        // 2. Agility (0x02)
        let res = process_time_sync_frame(&make_frame(crate::crypto::cipher::PROTO_VER_AGILITY, now + 20));
        assert!(res.is_ok());
        assert_eq!(res.unwrap(), TimeSyncMode::Agility, "Agility proto_ver 0x02");

        // 3. Cap (0x03) 及未来版本 (0x04+): 新客户端无条件支持。
        for ver in [crate::crypto::cap::PROTO_VER_CAP, 0x04, 0xFF] {
            let res = process_time_sync_frame(&make_frame(ver, now + 30));
            assert!(res.is_ok(), "proto_ver {ver:#04x} 必须被接受");
            assert_eq!(res.unwrap(), TimeSyncMode::Cap, "proto_ver >= 0x03 必须分派 Cap");
        }
    }

    #[test]
    fn process_time_sync_frame_fails_closed_on_malformed_frame() {
        // 长度不足
        assert!(process_time_sync_frame(&[0x01, 0x01]).is_err());
        // 长度过长
        assert!(process_time_sync_frame(&[0x01; 11]).is_err());
        // 错误帧类型 (type != 0x01)
        let mut bad_type = [0x01u8; 10];
        bad_type[0] = 0x02;
        assert!(process_time_sync_frame(&bad_type).is_err());
        // 非法 proto_ver 0x00
        let mut bad_ver = [0x01u8; 10];
        bad_ver[1] = 0x00;
        assert!(process_time_sync_frame(&bad_ver).is_err(), "proto_ver 0x00 必须 fail-closed");
    }

    fn build_mock_server_flight(server_random: &[u8; 32], cipher: u16) -> Vec<u8> {
        let mut flight = Vec::new();
        // 1. ServerHello: 0x16, 0x03, 0x03, len, 0x02, hs_len(3B), 0x03, 0x03, random(32B), sid_len=0, ciphers...
        let mut hs_body = vec![0x03, 0x03]; // TLS 1.2
        hs_body.extend_from_slice(server_random);
        hs_body.push(0); // session_id len
        hs_body.extend_from_slice(&cipher.to_be_bytes()); // cipher
        hs_body.push(0); // compression
        hs_body.extend_from_slice(&[0x00, 0x00]); // extensions len = 0

        let hs_len = hs_body.len() as u32;
        let mut hs = vec![0x02]; // ServerHello
        hs.extend_from_slice(&hs_len.to_be_bytes()[1..4]);
        hs.extend_from_slice(&hs_body);

        flight.extend_from_slice(&[0x16, 0x03, 0x03]);
        flight.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        flight.extend_from_slice(&hs);

        // 2. ChangeCipherSpec: 0x14
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

        // 3. EncryptedExtensions / AppData: 0x17
        flight.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x10]);
        flight.extend_from_slice(&[0xaa; 16]);

        flight
    }

    #[tokio::test]
    async fn read_server_handshake_fails_closed_on_all_zero_random() {
        let flight = build_mock_server_flight(&[0u8; 32], 0x1301);
        let mut cursor = Cursor::new(flight);
        let res = read_server_handshake(&mut cursor).await;
        assert!(res.is_err(), "server_random 为全 0 时必须 fail-closed 断开");
    }

    #[tokio::test]
    async fn read_server_handshake_succeeds_on_valid_random() {
        let expected_random = [0x5au8; 32];
        let flight = build_mock_server_flight(&expected_random, 0x1302);
        let mut cursor = Cursor::new(flight);
        let res = read_server_handshake(&mut cursor).await;
        assert!(res.is_ok(), "有效 server_random 应成功捕获");
        let hs = res.unwrap();
        assert_eq!(hs.server_random, expected_random);
        assert_eq!(hs.cipher_suite, 0x1302);
    }

    /// P1-08: 单条记录长度超过上限 (16384+256) → 在分配前报错 fail-closed。
    #[tokio::test]
    async fn read_server_handshake_rejects_oversized_record() {
        // 5B 头: ct=0x16, ver=0x03 0x03, len=16384+256+1 (> 上限)。
        let mut flight = vec![0x16u8, 0x03, 0x03];
        flight.extend_from_slice(&((16384 + 256 + 1) as u16).to_be_bytes());
        let mut cursor = Cursor::new(flight);
        let err = read_server_handshake(&mut cursor).await.unwrap_err();
        assert!(
            err.to_string().contains("record too large"),
            "超长记录必须报长度超限错误, 实际: {err}"
        );
    }

    /// P1-08: 记录数超过上限 (32) → 报错, 不得无限读下去。
    #[tokio::test]
    async fn read_server_handshake_rejects_excessive_record_count() {
        // 33 条 CCS 记录 (> 上限 32): 第 33 条触发计数错误。
        let mut flight = Vec::new();
        for _ in 0..=32 {
            flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        }
        let mut cursor = Cursor::new(flight);
        let err = read_server_handshake(&mut cursor).await.unwrap_err();
        assert!(
            err.to_string().contains("too many handshake records"),
            "记录数超限必须报错, 实际: {err}"
        );
    }

    /// PC-009: ~1210B X25519MLKEM768 (0x11ec) ServerHello flight 必须无障碍解析 ——
    /// 服务端模板池双路拉取后, 伪装站支持 ML-KEM 时客户端会收到 ~1210B ServerHello
    /// (record ~1215B << MAX_HANDSHAKE_RECORD_LEN = 16640), 不得被任何常量误杀。
    #[tokio::test]
    async fn read_server_handshake_parses_large_mlkem_serverhello() {
        let random = [0x5au8; 32];
        // ServerHello body: version/random/sid(32B)/cipher/compression + key_share(0x11ec, 1120B)。
        let mut hs_body = vec![0x03, 0x03];
        hs_body.extend_from_slice(&random);
        hs_body.push(32); // session_id len
        hs_body.extend_from_slice(&[0x99u8; 32]);
        hs_body.extend_from_slice(&0x1301u16.to_be_bytes());
        hs_body.push(0); // compression
        const KLEN: usize = 1088 + 32; // ML-KEM-768 ct + X25519 pk
        let mut exts = Vec::new();
        exts.extend_from_slice(&[0x00, 0x33]);
        exts.extend_from_slice(&((4 + KLEN) as u16).to_be_bytes());
        exts.extend_from_slice(&[0x11, 0xec]);
        exts.extend_from_slice(&(KLEN as u16).to_be_bytes());
        exts.extend_from_slice(&[0x77; KLEN]);
        hs_body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        hs_body.extend_from_slice(&exts);

        let mut flight = Vec::new();
        let mut hs = vec![0x02u8];
        hs.extend_from_slice(&(hs_body.len() as u32).to_be_bytes()[1..4]);
        hs.extend_from_slice(&hs_body);
        flight.extend_from_slice(&[0x16, 0x03, 0x03]);
        flight.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        flight.extend_from_slice(&hs);
        assert!(
            (1200..=1250).contains(&flight.len()),
            "0x11ec ServerHello record 应 ~1210B, 实际 {}",
            flight.len()
        );
        // CCS + 首条加密记录。
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        flight.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x10]);
        flight.extend_from_slice(&[0xaa; 16]);

        let mut cursor = Cursor::new(flight);
        let handshake = read_server_handshake(&mut cursor)
            .await
            .expect("~1210B 0x11ec ServerHello flight 必须无障碍解析");
        assert_eq!(handshake.server_random, random);
        assert_eq!(handshake.cipher_suite, 0x1301);
    }
}

#[cfg(test)]
mod backoff_tests {
    use super::*;

    #[test]
    fn test_backoff_delay_pure_function() {
        // 0 次 = 0
        assert_eq!(backoff_delay(0), Duration::ZERO);
        // 1 次 = 1s
        assert_eq!(backoff_delay(1), Duration::from_secs(1));
        // 2 次 = 2s
        assert_eq!(backoff_delay(2), Duration::from_secs(2));
        // 3 次 = 4s
        assert_eq!(backoff_delay(3), Duration::from_secs(4));
        // 4 次 = 8s
        assert_eq!(backoff_delay(4), Duration::from_secs(8));
        // 5 次 = 16s
        assert_eq!(backoff_delay(5), Duration::from_secs(16));
        // 6 次 = 30s (min(32s, 30s))
        assert_eq!(backoff_delay(6), Duration::from_secs(30));
        // 上限 30s
        assert_eq!(backoff_delay(7), Duration::from_secs(30));
        assert_eq!(backoff_delay(10), Duration::from_secs(30));
        assert_eq!(backoff_delay(100), Duration::from_secs(30));
        // 大 n 不溢出
        assert_eq!(backoff_delay(u32::MAX), Duration::from_secs(30));

        // 递增性: 1..=6 严格单调递增
        for n in 2..=6 {
            assert!(
                backoff_delay(n) > backoff_delay(n - 1),
                "backoff_delay({}) 必须大于 backoff_delay({})",
                n,
                n - 1
            );
        }
    }

    #[test]
    fn test_apply_jitter_with_factor() {
        let base = Duration::from_secs(10);
        // -20% 抖动
        assert_eq!(apply_jitter_with_factor(base, -0.20), Duration::from_secs(8));
        // +20% 抖动
        assert_eq!(apply_jitter_with_factor(base, 0.20), Duration::from_secs(12));
        // 0% 抖动
        assert_eq!(apply_jitter_with_factor(base, 0.0), Duration::from_secs(10));
        // 超出范围被 clamp
        assert_eq!(apply_jitter_with_factor(base, -0.50), Duration::from_secs(8));
        assert_eq!(apply_jitter_with_factor(base, 0.50), Duration::from_secs(12));
        // 0 延迟始终为 0
        assert_eq!(apply_jitter_with_factor(Duration::ZERO, 0.20), Duration::ZERO);

        // 验证生产随机抖动函数落在 [0.8*base, 1.2*base] 区间内
        for _ in 0..100 {
            let j = jittered_backoff_delay(1);
            assert!(j >= Duration::from_millis(800) && j <= Duration::from_millis(1200));
            let j6 = jittered_backoff_delay(6);
            assert!(j6 >= Duration::from_secs(24) && j6 <= Duration::from_secs(36));
        }
    }

    #[test]
    fn test_log_rate_limiting_rules() {
        use tracing::Level;
        let at = |lv: Level| (1u32..=35).filter(|n| failure_log_level(*n) == lv).collect::<Vec<_>>();
        // 第 1 次打 error
        assert_eq!(at(Level::ERROR), vec![1]);
        // 之后只在 2 的幂次打 warn
        assert_eq!(at(Level::WARN), vec![2, 4, 8, 16, 32]);
        // 其余走 debug, 不刷屏
        assert_eq!(at(Level::DEBUG).len(), 35 - 6);

        // 成功恢复测试: record_latency 清零 consecutive_failures 并重置 last_failure_time
        let mut stats = PoolStats::new();
        stats.record_failure();
        stats.record_failure();
        assert_eq!(stats.consecutive_failures, 2);
        assert!(stats.last_failure_time.is_some());

        stats.record_latency(42);
        assert_eq!(stats.consecutive_failures, 0);
        assert!(stats.last_failure_time.is_none());
    }

    #[test]
    fn test_pool_stats_health_hysteresis() {
        let mut stats = PoolStats::new();
        // 初始健康
        assert!(stats.is_healthy());
        assert!(!stats.dead);
        assert_eq!(stats.consecutive_successes, 0);

        // 连续失败 2 次仍健康, 第 3 次判死
        stats.record_failure();
        assert!(stats.is_healthy());
        assert!(!stats.dead);
        stats.record_failure();
        assert!(stats.is_healthy());
        assert!(!stats.dead);
        stats.record_failure();
        assert!(!stats.is_healthy());
        assert!(stats.dead);

        // 判死后成功 1 次仍不健康, 连续成功 2 次恢复
        stats.record_latency(10);
        assert_eq!(stats.consecutive_successes, 1);
        assert!(!stats.is_healthy());
        assert!(stats.dead);
        stats.record_latency(10);
        assert_eq!(stats.consecutive_successes, 2);
        assert!(stats.is_healthy());
        assert!(!stats.dead);

        // 判死后 成功-失败-成功 交替不恢复 (失败会把 consecutive_successes 清零)
        stats.record_failure();
        stats.record_failure();
        stats.record_failure();
        assert!(stats.dead);
        assert!(!stats.is_healthy());

        stats.record_latency(10);
        assert_eq!(stats.consecutive_successes, 1);
        assert!(!stats.is_healthy());
        assert!(stats.dead);

        stats.record_failure();
        assert_eq!(stats.consecutive_successes, 0);
        assert!(!stats.is_healthy());
        assert!(stats.dead);

        stats.record_latency(10);
        assert_eq!(stats.consecutive_successes, 1);
        assert!(!stats.is_healthy());
        assert!(stats.dead);
    }

    #[test]
    fn test_pool_stats_on_network_change() {
        // 判死后调用 on_network_change: consecutive_failures == 0、last_failure_time.is_none()、仍 dead, 之后成功 1 次即恢复
        let mut stats = PoolStats::new();
        for _ in 0..DEAD_AFTER_FAILURES {
            stats.record_failure();
        }
        assert!(stats.dead);
        assert!(!stats.is_healthy());
        assert_eq!(stats.consecutive_failures, 3);
        assert!(stats.last_failure_time.is_some());

        stats.on_network_change();
        assert_eq!(stats.consecutive_failures, 0);
        assert!(stats.last_failure_time.is_none());
        assert!(stats.dead);
        assert!(!stats.is_healthy());
        assert_eq!(stats.consecutive_successes, RECOVER_AFTER_SUCCESSES - 1);

        // 之后成功 1 次即恢复
        stats.record_latency(15);
        assert!(stats.is_healthy());
        assert!(!stats.dead);

        // 健康节点调用 on_network_change 不影响健康, consecutive_successes 不被改动
        let mut healthy = PoolStats::new();
        assert!(healthy.is_healthy());
        assert_eq!(healthy.consecutive_successes, 0);

        healthy.record_latency(20);
        assert_eq!(healthy.consecutive_successes, 1);
        assert!(healthy.is_healthy());

        healthy.on_network_change();
        assert!(healthy.is_healthy());
        assert!(!healthy.dead);
        assert_eq!(healthy.consecutive_successes, 1);
        assert_eq!(healthy.consecutive_failures, 0);
        assert!(healthy.last_failure_time.is_none());
    }

    fn test_pool_config() -> Arc<PoolConfig> {
        Arc::new(PoolConfig {
            server_host: "127.0.0.1".into(),
            server_port: 8080,
            password: "test_password".into(),
            camouflage_host: "example.com".into(),
            pool_size: 10,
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
        })
    }

    fn test_brutal_state() -> Arc<BrutalState> {
        Arc::new(BrutalState {
            configured_rate: None,
            current_rate: Arc::new(AtomicU64::new(0)),
            base_rtt: None,
            active_fds: Arc::new(std::sync::Mutex::new(std::collections::HashSet::new())),
        })
    }

    #[tokio::test]
    async fn test_builder_exponential_backoff_and_demand_wakeup() {
        tokio::time::pause();

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = attempts.clone();

        let connect_fn: TestConnectFn = Arc::new(move |_cfg, _bs| {
            attempts_clone.fetch_add(1, Ordering::Relaxed);
            Box::pin(async {
                Err(anyhow::anyhow!("simulated connection failure for test"))
            })
        });

        let pool = Arc::new(WarmPool::new_with_connect_fn(
            test_pool_config(),
            test_brutal_state(),
            connect_fn,
        ));

        // 初始让 builder 启动并完成第 1 次建连尝试
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(50)).await;
        tokio::task::yield_now().await;

        assert_eq!(attempts.load(Ordering::Relaxed), 1, "启动后应发起第 1 次建连");
        assert_eq!(pool.stats.read().unwrap().consecutive_failures, 1);

        // 推进 10 秒 (按秒推进以驱动连续建连与退避链):
        // 无退避时, 每 200~500ms 重试一次, 10s 内会发生 20~50 次握手;
        // 有指数退避时:
        // 失败 1: 额外退避 ~1s
        // 失败 2: 额外退避 ~2s
        // 失败 3: 额外退避 ~4s
        // 失败 4: 额外退避 ~8s
        // 10s 内总尝试次数应被严格约束在 3~5 次 (远少于 20~50 次)
        for _ in 0..10 {
            tokio::time::advance(Duration::from_secs(1)).await;
            tokio::task::yield_now().await;
        }

        let attempt_count = attempts.load(Ordering::Relaxed);
        assert!(
            attempt_count <= 5,
            "10秒内建连尝试次数受退避约束, 实际尝试 {} 次 (远少于无退避时的 20~50 次)",
            attempt_count
        );
        assert!(
            attempt_count >= 3,
            "10秒内应有至少 3 次建连尝试, 实际 {} 次",
            attempt_count
        );

        // 推进虚拟时间让其进入更长阶梯的退避 (例如失败 5 次后退避 16s)
        tokio::time::advance(Duration::from_secs(20)).await;
        tokio::task::yield_now().await;

        let current_failures = pool.stats.read().unwrap().consecutive_failures;
        assert!(current_failures >= 5, "应已累积至少 5 次连续失败");
        let last_attempts = attempts.load(Ordering::Relaxed);

        // 推进 500ms, 此时距离上次失败仅 0.5s (< 2s)
        tokio::time::advance(Duration::from_millis(500)).await;
        tokio::task::yield_now().await;

        // 此时发起 pool.get(), 触发需求唤醒
        let pool_for_get = pool.clone();
        let get_task = tokio::spawn(async move {
            let _ = pool_for_get.get().await;
        });

        // 让 get() 运行并执行 self.demand_notify.notify_one()
        tokio::task::yield_now().await;

        // 推进 1000ms: 距离上次失败共 1.5s (< 2s 最小安全间隔)
        // 断言: 需求唤醒不得早于 2s 发起重试
        tokio::time::advance(Duration::from_millis(1000)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            last_attempts,
            "需求唤醒在距离上次失败不足 2s 时不得提前发起重试"
        );

        // 再推进 1000ms (距离上次失败已满 2.5s > 2s)
        // 此时应成功提前触发重试, 而不用等满 16s / 30s 退避
        tokio::time::advance(Duration::from_millis(1000)).await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            last_attempts + 1,
            "需求唤醒在满足 2s 间隔后应立即提前触发建连重试"
        );

        get_task.abort();
    }

    #[tokio::test]
    async fn test_builder_shutdown_responsiveness() {
        tokio::time::pause();

        let connect_fn: TestConnectFn = Arc::new(|_cfg, _bs| {
            Box::pin(async {
                Err(anyhow::anyhow!("always fail"))
            })
        });

        let pool = Arc::new(WarmPool::new_with_connect_fn(
            test_pool_config(),
            test_brutal_state(),
            connect_fn,
        ));

        // 让失败累积到至少 6 次, 此时退避长达 30s
        for _ in 0..5 {
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(35)).await;
            tokio::task::yield_now().await;
        }

        assert!(pool.stats.read().unwrap().consecutive_failures >= 6);

        // 现在处于 30s 退避休眠中, 执行停机 (Drop)
        let shutdown_start = Instant::now();
        drop(pool);

        // 验证无需等待 30s, shutdown 能够立即使后台协程退出
        tokio::task::yield_now().await;
        assert!(shutdown_start.elapsed() < Duration::from_secs(1), "Drop 应立刻唤醒退避中的 builder 退出");
    }

    /// P1-08: 空闲期 (距上次真实流量 ≥ GROUP_IDLE_PAUSE) builder 应停建,
    /// 流量唤醒 (mark_active → demand_notify) 后立即恢复建连。
    #[tokio::test]
    async fn test_builder_pauses_when_idle_and_resumes_on_demand() {
        tokio::time::pause();

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = attempts.clone();
        let connect_fn: TestConnectFn = Arc::new(move |_cfg, _bs| {
            attempts_clone.fetch_add(1, Ordering::Relaxed);
            Box::pin(async { Err(anyhow::anyhow!("simulated failure")) })
        });

        let pool = Arc::new(WarmPool::new_with_connect_fn(
            test_pool_config(),
            test_brutal_state(),
            connect_fn,
        ));

        // 池创建即非空闲: builder 应发起第 1 次建连尝试。
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(50)).await;
        tokio::task::yield_now().await;
        assert!(attempts.load(Ordering::Relaxed) >= 1, "启动时 (非空闲) 应发起第 1 次建连尝试");

        // 推进虚拟时间 1800s+1ms → now_ms() 距池创建 ≥ GROUP_IDLE_PAUSE → 进入空闲。
        // 注: now_ms() 基于 tokio::time::Instant, pause() 下走虚拟时钟。空闲前已过闸口、
        // 正在 SYN 错峰 sleep 中的那轮会再漏出一条建连, 多 yield 几轮让它跑完停建后再读数。
        tokio::time::advance(Duration::from_millis(GROUP_IDLE_PAUSE.as_millis() as u64 + 1)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        let first = attempts.load(Ordering::Relaxed);

        // 空闲期: 再推进 50s (远小于停建兜底的 60s), builder 应停建。
        for _ in 0..10 {
            tokio::time::advance(Duration::from_secs(5)).await;
            tokio::task::yield_now().await;
        }
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            first,
            "空闲期 builder 应停止建连 (不再 7×24 空转)"
        );

        // 模拟真实流量: mark_active (get() 内部同动作) → demand 唤醒 → 恢复建连。
        pool.mark_active();
        // 先 yield 让 builder 从停建中醒来、进入失败退避等待 (注册 sleep), 再推进虚拟时间
        // 跨过退避时长 (≤2.4s) 与失败后 2s 最小安全间隔 —— 顺序反了的话 sleep 会在
        // advance 之后才注册, 永远等不到到期。
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(2500)).await;
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            first + 1,
            "流量唤醒后 builder 应立即恢复建连"
        );
    }

    #[test]
    fn test_pool_stats_real_failure_penalty_three_distinct_targets() {
        let mut stats = PoolStats::new();
        assert!(!stats.is_penalized());

        stats.record_real_failure("t1.example.com:443");
        assert_eq!(stats.real_failures, 1);
        assert!(!stats.is_penalized());

        stats.record_real_failure("t2.example.com:443");
        assert_eq!(stats.real_failures, 2);
        assert!(!stats.is_penalized());

        stats.record_real_failure("t3.example.com:443");
        assert_eq!(stats.real_failures, 3);
        assert!(stats.is_penalized());
        // 罚分不影响健康状态
        assert!(stats.is_healthy());
    }

    #[test]
    fn test_pool_stats_real_failure_same_target_five_times_no_penalty() {
        let mut stats = PoolStats::new();
        for _ in 0..5 {
            stats.record_real_failure("same.example.com:443");
        }
        assert_eq!(stats.real_failures, 1);
        assert!(!stats.is_penalized());
    }

    #[test]
    fn test_pool_stats_penalty_clear_after_two_successes() {
        let mut stats = PoolStats::new();
        stats.record_real_failure("t1.example.com:443");
        stats.record_real_failure("t2.example.com:443");
        stats.record_real_failure("t3.example.com:443");
        assert!(stats.is_penalized());

        // 成功 1 次: 仍处于罚分中
        stats.record_real_success();
        assert_eq!(stats.real_successes, 1);
        assert!(stats.is_penalized());

        // 成功 2 次: 清除罚分
        stats.record_real_success();
        assert_eq!(stats.real_successes, 0);
        assert!(!stats.is_penalized());
        assert!(stats.penalized_until.is_none());
    }

    #[test]
    fn test_pool_stats_success_resets_failure_count_before_penalty() {
        let mut stats = PoolStats::new();
        stats.record_real_failure("t1.example.com:443");
        stats.record_real_failure("t2.example.com:443");
        assert_eq!(stats.real_failures, 2);

        // 穿插成功: 计数清零
        stats.record_real_success();
        assert_eq!(stats.real_failures, 0);
        assert!(stats.recent_fail_targets.is_empty());

        // 再失败 1 次不会罚分
        stats.record_real_failure("t3.example.com:443");
        assert_eq!(stats.real_failures, 1);
        assert!(!stats.is_penalized());
    }

    #[test]
    fn test_pool_stats_penalty_expires() {
        let mut stats = PoolStats::new();
        let now = Instant::now();
        stats.record_real_failure_at("t1.example.com:443", now);
        stats.record_real_failure_at("t2.example.com:443", now);
        stats.record_real_failure_at("t3.example.com:443", now);
        assert!(stats.is_penalized_at(now));
        assert!(stats.is_penalized_at(now + Duration::from_secs(299)));
        assert!(!stats.is_penalized_at(now + Duration::from_secs(300)));
        assert!(!stats.is_penalized_at(now + Duration::from_secs(301)));
    }

    #[test]
    fn test_pool_stats_failure_counter_resets_after_penalty_expires() {
        let mut stats = PoolStats::new();
        let now = Instant::now();
        stats.record_real_failure_at("t1.example.com:443", now);
        stats.record_real_failure_at("t2.example.com:443", now);
        assert!(stats.record_real_failure_at("t3.example.com:443", now));
        assert!(stats.is_penalized_at(now));

        // 推进 300s (罚分到期)
        let later = now + Duration::from_secs(300);
        assert!(!stats.is_penalized_at(later));

        // 到期后第 1 次新目标失败: 不罚 (返回 false, is_penalized false)
        let penalized = stats.record_real_failure_at("t4.example.com:443", later);
        assert!(!penalized);
        assert!(!stats.is_penalized_at(later));
        assert_eq!(stats.real_failures, 1);

        // 再 2 个不同目标失败: 满 3 次, 重新罚分
        assert!(!stats.record_real_failure_at("t5.example.com:443", later));
        assert!(stats.record_real_failure_at("t6.example.com:443", later));
        assert!(stats.is_penalized_at(later));
    }

    #[test]
    fn test_pool_stats_on_network_change_clears_penalty() {
        let mut stats = PoolStats::new();
        stats.record_real_failure("t1.example.com:443");
        stats.record_real_failure("t2.example.com:443");
        stats.record_real_failure("t3.example.com:443");
        assert!(stats.is_penalized());

        stats.on_network_change();
        assert_eq!(stats.real_failures, 0);
        assert_eq!(stats.real_successes, 0);
        assert!(stats.penalized_until.is_none());
        assert!(stats.recent_fail_targets.is_empty());
        assert!(!stats.is_penalized());
    }

    #[test]
    fn test_is_slow_ttfb_boundaries() {
        // baseline 为 None
        assert_eq!(is_slow_ttfb(1000, None), None);

        // baseline = 100: 4倍 = 400, +1500 = 1600. 门槛取 1600 (+1500 大)
        assert_eq!(is_slow_ttfb(1599, Some(100)), Some(false));
        // 恰好等于不算慢
        assert_eq!(is_slow_ttfb(1600, Some(100)), Some(false));
        // 大于门槛算慢
        assert_eq!(is_slow_ttfb(1601, Some(100)), Some(true));

        // baseline = 1000: 4倍 = 4000, +1500 = 2500. 门槛取 4000 (4倍大)
        assert_eq!(is_slow_ttfb(3999, Some(1000)), Some(false));
        // 恰好等于不算慢
        assert_eq!(is_slow_ttfb(4000, Some(1000)), Some(false));
        // 大于门槛算慢
        assert_eq!(is_slow_ttfb(4001, Some(1000)), Some(true));

        // 两者相等: baseline = 500: 4*500=2000, 500+1500=2000
        assert_eq!(is_slow_ttfb(2000, Some(500)), Some(false));
        assert_eq!(is_slow_ttfb(2001, Some(500)), Some(true));
    }

    #[test]
    fn test_pool_stats_real_slow_three_distinct_targets_triggers() {
        let mut stats = PoolStats::new();
        stats.record_latency(100);
        let now = Instant::now();

        assert!(!stats.record_real_slow_at("t1.example.com:443", now));
        assert_eq!(stats.slow_count, 1);
        assert_eq!(stats.recent_slow_targets.len(), 1);

        assert!(!stats.record_real_slow_at("t2.example.com:443", now));
        assert_eq!(stats.slow_count, 2);
        assert_eq!(stats.recent_slow_targets.len(), 2);

        // 第 3 个不同目标: 触发补测, 计数与列表清零, 记录基线
        assert!(stats.record_real_slow_at("t3.example.com:443", now));
        assert_eq!(stats.slow_count, 0);
        assert!(stats.recent_slow_targets.is_empty());
        assert_eq!(stats.last_probe_trigger, Some(now));
        assert_eq!(stats.probe_baseline, Some(100));
    }

    #[test]
    fn test_pool_stats_real_slow_same_target_five_times_no_trigger() {
        let mut stats = PoolStats::new();
        for _ in 0..5 {
            assert!(!stats.record_real_slow("same.example.com:443"));
        }
        assert_eq!(stats.slow_count, 1);
        assert_eq!(stats.recent_slow_targets.len(), 1);
        assert_eq!(stats.last_probe_trigger, None);
    }

    #[test]
    fn test_pool_stats_real_slow_interleaved_fast_resets() {
        let mut stats = PoolStats::new();
        stats.record_real_slow("t1.example.com:443");
        stats.record_real_slow("t2.example.com:443");
        assert_eq!(stats.slow_count, 2);

        // 穿插 fast: 清零
        stats.record_real_fast();
        assert_eq!(stats.slow_count, 0);
        assert!(stats.recent_slow_targets.is_empty());

        // 再来 2 个目标不会触发
        stats.record_real_slow("t3.example.com:443");
        stats.record_real_slow("t4.example.com:443");
        assert_eq!(stats.slow_count, 2);
        assert_eq!(stats.last_probe_trigger, None);
    }

    #[test]
    fn test_pool_stats_real_slow_cooldown_60s() {
        let mut stats = PoolStats::new();
        stats.record_latency(100);
        let t0 = Instant::now();

        // 首次 3 个目标: 触发
        assert!(!stats.record_real_slow_at("t1.example.com:443", t0));
        assert!(!stats.record_real_slow_at("t2.example.com:443", t0));
        assert!(stats.record_real_slow_at("t3.example.com:443", t0));
        assert_eq!(stats.last_probe_trigger, Some(t0));

        // 60s 内 (如 30s): 达到 3 个不触发, 计数保留
        let t30 = t0 + Duration::from_secs(30);
        assert!(!stats.record_real_slow_at("t4.example.com:443", t30));
        assert!(!stats.record_real_slow_at("t5.example.com:443", t30));
        assert!(!stats.record_real_slow_at("t6.example.com:443", t30));
        assert_eq!(stats.slow_count, 3);
        assert_eq!(stats.last_probe_trigger, Some(t0));

        // 60s 后 (如 61s): 新目标进入触发
        let t61 = t0 + Duration::from_secs(61);
        assert!(stats.record_real_slow_at("t7.example.com:443", t61));
        assert_eq!(stats.slow_count, 0);
        assert!(stats.recent_slow_targets.is_empty());
        assert_eq!(stats.last_probe_trigger, Some(t61));
    }

    #[test]
    fn test_pool_stats_slow_floor() {
        let mut stats = PoolStats::new();
        stats.record_latency(100);
        let t0 = Instant::now();
        stats.confirm_slow_at(2000, 100, t0);
        // 下限生效: 之后来再多快样本, 选路延迟仍取下限
        for _ in 0..9 {
            stats.record_latency(100);
        }
        assert_eq!(stats.median_latency_ms(), Some(100));
        assert_eq!(stats.latency_ms_at(t0), Some(2000));
        // 普通探测仍慢: 不解除
        assert!(!stats.maybe_clear_slow_floor_at(1700, t0));
        assert_eq!(stats.latency_ms_at(t0), Some(2000));
        // 到期后自动失效
        assert_eq!(stats.latency_ms_at(t0 + SLOW_FLOOR_DURATION), Some(100));
        // 普通探测恢复正常: 提前解除
        assert!(stats.maybe_clear_slow_floor_at(150, t0 + Duration::from_secs(10)));
        assert_eq!(stats.slow_floor, None);
        assert_eq!(stats.latency_ms_at(t0), Some(100));
    }

    #[test]
    fn test_pool_stats_on_network_change_clears_slow_state_except_last_probe_trigger() {
        let mut stats = PoolStats::new();
        let now = Instant::now();
        stats.last_probe_trigger = Some(now);
        stats.probe_baseline = Some(100);
        stats.slow_floor = Some(SlowFloor { rtt: 2000, baseline: 100, until: now + SLOW_FLOOR_DURATION });
        stats.slow_count = 2;
        stats.recent_slow_targets.push_back("t1.example.com:443".to_string());
        stats.recent_slow_targets.push_back("t2.example.com:443".to_string());

        stats.on_network_change();
        assert_eq!(stats.slow_count, 0);
        assert!(stats.recent_slow_targets.is_empty());
        assert_eq!(stats.probe_baseline, None);
        assert_eq!(stats.slow_floor, None);
        // last_probe_trigger 不清
        assert_eq!(stats.last_probe_trigger, Some(now));
    }

    #[test]
    fn test_idle_elapsed_boundaries() {
        let base = 10_000_000u64;
        // 差 1799999ms -> false
        assert!(!idle_elapsed(base, base + 1_799_999));
        // 差 1800000ms -> true
        assert!(idle_elapsed(base, base + 1_800_000));
        // 差 1800001ms -> true
        assert!(idle_elapsed(base, base + 1_800_001));
        // last > now -> false
        assert!(!idle_elapsed(base + 100, base));
    }

    #[tokio::test]
    async fn test_new_warm_pool_is_not_idle() {
        let pool = WarmPool::new(test_pool_config(), test_brutal_state());
        assert!(!pool.is_idle());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    async fn tunnel_tcp_user_timeout_applied_to_real_socket() {
        use std::os::unix::io::AsRawFd;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let fd = stream.as_raw_fd();
        apply_tunnel_tcp_timeouts(fd);

        let mut val: libc::c_uint = 0;
        let mut len = std::mem::size_of::<libc::c_uint>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                &mut val as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt(TCP_USER_TIMEOUT) 应成功");
        assert_eq!(val, TUNNEL_TCP_USER_TIMEOUT_MS);
    }

    #[tokio::test]
    async fn warm_pool_dispatches_freshest_tunnel_lifo() {
        let pool = WarmPool::new(test_pool_config(), test_brutal_state());
        let make_tunnel = |age_secs: u64| {
            let (a, _b) = tokio::io::duplex(64);
            let (rh, wh) = tokio::io::split(a);
            let (reader, writer) = create_crypto_pair(
                TunnelRead::Boxed(Box::new(rh)),
                TunnelWrite::Boxed(Box::new(wh)),
                "pw",
                &[1u8; 32],
                &[2u8; 32],
                true,
            );
            let mut t = Tunnel::new(reader, writer);
            t.created_at = std::time::Instant::now() - Duration::from_secs(age_secs);
            t.max_age_sec = 60;
            t
        };
        {
            let mut q = pool.queue.lock().await;
            q.push_back(make_tunnel(20)); // 最老
            q.push_back(make_tunnel(1));  // 最新
        }
        let got = pool.get().await.expect("应成功取出隧道");
        assert!(
            got.created_at.elapsed() < Duration::from_secs(10),
            "LIFO 应优先派发最新隧道而非 20s 老隧道"
        );
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // 串行化共享 process-global EPOCH_TX 的测试, 同 net_monitor::tests
    async fn test_network_change_triggers_probe_notify() {
        let _g = crate::net_monitor::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let pool = WarmPool::new_with_connect_fn(
            test_pool_config(),
            test_brutal_state(),
            Arc::new(|_, _| Box::pin(async { anyhow::bail!("test") })),
        );
        let probe = pool.probe_notify();
        tokio::task::yield_now().await;
        crate::net_monitor::bump_for_test();
        let notified = tokio::time::timeout(Duration::from_secs(1), probe.notified()).await;
        assert!(notified.is_ok(), "网络变更应立即唤醒 probe_notify");
    }
}

#[cfg(test)]
mod control_frame_tests {
    use super::*;
    use tokio::io::duplex;

    /// 构造开了 padding + 指定整形方案的 CryptoWriter。
    /// PAD_TEST_LOCK 护住全局 scheme 改动 (CryptoWriter::new 快照方案, 故只在构造期持锁)。
    fn padded_writer<W: tokio::io::AsyncWrite + Unpin>(
        w: W,
        master: &[u8; 32],
        scheme: Vec<(usize, usize)>,
    ) -> CryptoWriter<W> {
        let _g = crate::crypto::cipher::PAD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        crate::crypto::cipher::set_padding_scheme(scheme);
        let mut writer = CryptoWriter::new(w, master, true);
        crate::crypto::cipher::set_padding_scheme(vec![]); // 复位默认方案, 不污染并行测试
        writer.set_padding(true);
        writer
    }

    /// TIME_SYNC (10B) 被 padding 拆成 空 + 4B + 6B 三条记录: recv_exact_control_frame
    /// 须跳过空记录、累积到满, 且帧能被 process_time_sync_frame 干净解析。
    #[tokio::test]
    async fn time_sync_split_across_records_reassembles() {
        let master = [31u8; 32];
        let (a, b) = duplex(64 * 1024);
        // (1,1)→空记录, (5,5)→4B, (7,7)→6B: 10B TIME_SYNC 帧拆成三条记录。
        let mut writer = padded_writer(a, &master, vec![(1, 1), (5, 5), (7, 7)]);
        let mut reader = CryptoReader::new(b, &master, false);

        let mut frame = [0u8; 10];
        frame[0] = 0x01; // type = TIME_SYNC
        frame[1] = crate::crypto::cipher::PROTO_VER_LEGACY;
        frame[2..10].copy_from_slice(&1_700_000_000u64.to_be_bytes());
        writer.send_data(&frame).await.unwrap();

        let got = recv_exact_control_frame(&mut reader, 10, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(got, frame);
        // 端到端: 重组帧可被解析 (守护全局 TIME_OFFSET, 避免与并行测试竞态)。
        let _g = crate::time_sync::tests::TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _restore = crate::time_sync::tests::OffsetGuard;
        crate::time_sync::tests::reset_offset();
        assert!(process_time_sync_frame(&got).is_ok());
    }

    /// CIPHER_ACK (2B) 被 padding 拆成 空 + 1B + 1B 三条记录: 须跳过空记录、累积到满。
    #[tokio::test]
    async fn cipher_ack_split_across_records_reassembles() {
        let master = [32u8; 32];
        let (a, b) = duplex(64 * 1024);
        // (1,1)→空, (2,2)→1B, (2,2)→1B。
        let mut writer = padded_writer(a, &master, vec![(1, 1), (2, 2), (2, 2)]);
        let mut reader = CryptoReader::new(b, &master, false);

        let ack = crate::crypto::cipher::build_cipher_ack(crate::crypto::cipher::Cipher::ChaCha20Poly1305);
        writer.send_data(&ack).await.unwrap();

        let got = recv_exact_control_frame(&mut reader, 2, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(
            crate::crypto::cipher::parse_cipher_ack(&got),
            Some(crate::crypto::cipher::Cipher::ChaCha20Poly1305)
        );
    }

    /// Class 1 CAP_ACK 记录边界无关测试:
    /// 1) 服务端单次 `send_data(&ack)` 发整帧;
    /// 2) `tls_padding` 拆成 2 条空记录 + 13 条 1B 碎片;
    /// 3) 带多余尾字节 → fail-closed。
    #[tokio::test]
    async fn cap_ack_stream_reassembly_single_and_fragmented() {
        use crate::crypto::cap;
        let ack = cap::encode_cap_ack(
            cap::CAP_TLS_PADDING | cap::CAP_IDLE_HINT,
            &[(cap::TLV_IDLE_REAP_SECS, 180u16.to_be_bytes().to_vec())],
        )
        .unwrap();
        assert_eq!(ack.len(), cap::CAP_HEADER_LEN + 5);

        // 1. 单记录整帧发送 (生产默认路径, 零记录边界耦合)。
        {
            let master = [33u8; 32];
            let (a, b) = duplex(64 * 1024);
            let mut writer = CryptoWriter::new(a, &master, false);
            let mut reader = CryptoReader::new(b, &master, true);
            writer.send_data(&ack).await.unwrap();
            let (caps, tlvs) =
                recv_cap_ack_frame(&mut reader, Instant::now() + Duration::from_secs(3))
                    .await
                    .unwrap();
            assert_eq!(caps, cap::CAP_TLS_PADDING | cap::CAP_IDLE_HINT);
            assert_eq!(tlvs.idle_reap_secs, Some(180));
        }

        // 2. 空记录 + 1B 碎片拆包重组 (8B 头 + 5B 体 = 13B 全拆 1B)。
        {
            let master = [34u8; 32];
            let (a, b) = duplex(64 * 1024);
            let mut scheme = vec![(1, 1), (1, 1)];
            scheme.extend(std::iter::repeat_n((2, 2), 13));
            let mut writer = padded_writer(a, &master, scheme);
            let mut reader = CryptoReader::new(b, &master, false);
            writer.send_data(&ack).await.unwrap();
            let (caps, tlvs) =
                recv_cap_ack_frame(&mut reader, Instant::now() + Duration::from_secs(3))
                    .await
                    .unwrap();
            assert_eq!(caps, cap::CAP_TLS_PADDING | cap::CAP_IDLE_HINT);
            assert_eq!(tlvs.idle_reap_secs, Some(180));
        }

        // 3. 单记录夹带多余尾字节 → fail-closed。
        {
            let master = [35u8; 32];
            let (a, b) = duplex(64 * 1024);
            let mut writer = CryptoWriter::new(a, &master, false);
            let mut reader = CryptoReader::new(b, &master, true);
            let mut bad = ack.clone();
            bad.push(0x99);
            writer.send_data(&bad).await.unwrap();
            let err = recv_cap_ack_frame(&mut reader, Instant::now() + Duration::from_secs(3))
                .await
                .unwrap_err();
            assert!(matches!(err, RecvControlError::Format(_)), "多余尾字节必须 fail-closed, 实际: {err:?}");
        }
    }

    /// 超长帧 (期望 10B 收到 12B) 或超时 → fail-closed。
    #[tokio::test]
    async fn oversized_frame_and_timeout_fail_closed() {
        let master = [33u8; 32];
        // 超长: 单记录 12B > 期望 10B (不开 padding, 一帧即一条记录)。
        let (a, b) = duplex(64 * 1024);
        let mut writer = CryptoWriter::new(a, &master, true);
        let mut reader = CryptoReader::new(b, &master, false);
        writer.send_data(&[0u8; 12]).await.unwrap();
        let err = recv_exact_control_frame(&mut reader, 10, Duration::from_secs(3))
            .await
            .unwrap_err();
        assert!(
            matches!(err, RecvControlError::Format(_)),
            "超长帧必须报 Format 错误, 实际: {err:?}"
        );

        // 超时: 对端一字节不发, 共享超时到期 → fail-closed。
        let (a, b) = duplex(64 * 1024);
        let _writer = CryptoWriter::new(a, &master, true); // 持有写半程, 避免 EOF 干扰超时断言
        let mut reader = CryptoReader::new(b, &master, false);
        let err = recv_exact_control_frame(&mut reader, 10, Duration::from_millis(100))
            .await
            .unwrap_err();
        assert!(matches!(err, RecvControlError::Timeout), "必须报 Timeout 错误, 实际: {err:?}");
    }

    /// P1-08: 连续空 padding 记录超过上限 (16) → Format 错误 fail-closed。
    #[tokio::test]
    async fn too_many_consecutive_empty_records_rejected() {
        let master = [34u8; 32];
        let (a, b) = duplex(64 * 1024);
        // 17 条 (1,1) → 17 条连续空记录 (> 上限 16), 之后才是数据记录。
        let mut writer = padded_writer(a, &master, vec![(1, 1); 17]);
        let mut reader = CryptoReader::new(b, &master, false);

        let mut frame = [0u8; 10];
        frame[0] = 0x01; // type = TIME_SYNC
        frame[1] = crate::crypto::cipher::PROTO_VER_LEGACY;
        frame[2..10].copy_from_slice(&1_700_000_000u64.to_be_bytes());
        writer.send_data(&frame).await.unwrap();

        let err = recv_exact_control_frame(&mut reader, 10, Duration::from_secs(3))
            .await
            .unwrap_err();
        assert!(
            matches!(err, RecvControlError::Format(_)),
            ">16 条连续空记录必须报 Format 错误, 实际: {err:?}"
        );
    }

    /// 边界: 恰好 16 条连续空记录 (上限内) + 数据记录 → 应正常重组成功。
    #[tokio::test]
    async fn exactly_16_consecutive_empty_records_ok() {
        let master = [35u8; 32];
        let (a, b) = duplex(64 * 1024);
        let mut writer = padded_writer(a, &master, vec![(1, 1); 16]);
        let mut reader = CryptoReader::new(b, &master, false);

        let mut frame = [0u8; 10];
        frame[0] = 0x01; // type = TIME_SYNC
        frame[1] = crate::crypto::cipher::PROTO_VER_LEGACY;
        frame[2..10].copy_from_slice(&1_700_000_000u64.to_be_bytes());
        writer.send_data(&frame).await.unwrap();

        let got = recv_exact_control_frame(&mut reader, 10, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(got, frame);
    }

    #[test]
    fn control_frame_timeout_jitter_within_8_to_12s_and_covers_server_tail() {
        let min = Duration::from_millis(CONTROL_FRAME_TIMEOUT_MIN_MS);
        let max = Duration::from_millis(CONTROL_FRAME_TIMEOUT_MIN_MS + CONTROL_FRAME_TIMEOUT_JITTER_MS);
        assert_eq!(CONTROL_FRAME_TIMEOUT_BASE, Duration::from_secs(10));
        assert_eq!(min, Duration::from_secs(8));
        assert_eq!(max, Duration::from_secs(12));
        // 关键不变量: 客户端等待 TIME_SYNC 的下界不得短于服务端认证后等 fake tail 的预算,
        // 杜绝旧版 (客户端 3s < 服务端 5s) 在弱网下客户端先放弃的倒挂。
        assert!(
            min >= crate::proxy::mirage_server::FAKE_CLIENT_TAIL_TIMEOUT,
            "client TIME_SYNC min ({min:?}) must cover server tail timeout"
        );
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let d = control_frame_timeout();
            assert!(d >= min && d <= max, "timeout out of range: {d:?}");
            seen.insert(d.as_millis());
        }
        assert!(seen.len() > 1, "control_frame_timeout should jitter across connections");
    }
}
