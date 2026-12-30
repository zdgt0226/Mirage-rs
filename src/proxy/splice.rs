//! 直连 TCP 零拷贝转发 — 学 dae/control/tcp_copy_linux.go
//!
//! 用 splice(2) + pipe 做真正的 kernel 零拷贝 (SPLICE_F_MOVE 只搬 page 引用,
//! 数据一字节不进 userspace). 每方向一个 64KB pipe, 双向并行 tokio::try_join.
//!
//! 为什么不用 sockmap: kernel 6.x 的 sk_skb/stream_verdict + bpf_sk_redirect_hash
//! 组合会静默丢包 (dae 团队也在 sk_msg 侧遇到 kernel panic, 明确放弃整套
//! sockmap redirect). splice(2) 从 kernel 3.x 稳定, 无 sk_psock 家族的坑.
//!
//! Idle timeout (P1-14): 双向共享 ActivityTracker, 两向共同静默达 `relay_idle()`
//! (默认 30min, env MIRAGE_RELAY_IDLE) → watchdog 报 TimedOut 关连接; 单向 EOF
//! (半关) 后幸存方向只给 `DRAIN_IDLE` (30s) 无进展即关, 不再滞留 15 分钟.
//!
//! 并发上限 (P1-14): 活跃 splice 连接数封顶 MAX_SPLICE_CONCURRENCY (内核 pipe 是
//! 不可交换内存), 超限自动回退 userspace copy_bidirectional_with_drain.
//!
//! Pipe pool (alpha.5): 64 容量 pool 复用 pipe (学 dae relaySplicePipePool).
//! 避免每连接一次 pipe2()+F_SETPIPE_SZ() 两次 syscall. 出错 pipe 走 Drop 关 fd,
//! 成功归池 (成功路径 in_pipe 保证为 0, 无残留).
//!
//! Byte accounting: 每次 splice→dst 成功后 counter(m) 立即更新 GLOBAL_UP/DOWN 与
//! 可选的 per-conn ConnCounter (实时统计, 含出错时已传的 partial bytes),
//! 不在函数末尾统一 add (会丢 partial).

#[cfg(target_os = "linux")]
use std::collections::VecDeque;
use std::io;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(target_os = "linux")]
use std::sync::{Mutex, OnceLock};
#[cfg(target_os = "linux")]
use std::time::{Duration, Instant};
#[cfg(target_os = "linux")]
use tokio::io::Interest;
use tokio::net::TcpStream;

#[cfg(target_os = "linux")]
mod linux_splice {
use super::*;

/// P1-14: 256KB → 64KB. 内核 pipe 缓冲是不可交换内存, 每连接 2 个 pipe;
/// 缩小默认尺寸降低高并发下的内核内存放大 (吞吐由 pool 复用 + 多 pipe 弥补).
const PIPE_SIZE: usize = 64 * 1024;
/// P2: 不再设 SPLICE_F_MORE —— 该 flag 提示内核"后续还有数据"以触发 cork 合批,
/// 但 splice 无法预知是否最后一批, 小写尾包被 cork 会引入 ~200ms 延迟.
/// 保留 MOVE (搬 page 引用) 与 NONBLOCK (配合 async_io).
const SPLICE_FLAGS: libc::c_uint =
    (libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK) as libc::c_uint;

/// P1-14: 活跃 splice 并发上限. 超限的新连接回退 userspace 拷贝 (功能等价,
/// 只是多一次 userspace 拷贝), 防止内核 pipe 内存与 fd 随并发无上限增长.
const MAX_SPLICE_CONCURRENCY: usize = 256;
static SPLICE_ACTIVE: AtomicUsize = AtomicUsize::new(0);
static SPLICE_FALLBACKS: AtomicU64 = AtomicU64::new(0);

/// 因并发上限回退 userspace 拷贝的 splice 次数 (测试/观测用).
pub fn splice_fallbacks() -> u64 {
    SPLICE_FALLBACKS.load(Ordering::Relaxed)
}

/// 尝试占用一个 splice 槽位; 已满则回滚并返 false.
fn acquire_splice_slot() -> bool {
    if SPLICE_ACTIVE.fetch_add(1, Ordering::Relaxed) < MAX_SPLICE_CONCURRENCY {
        true
    } else {
        release_splice_slot();
        false
    }
}

fn release_splice_slot() {
    // saturating_sub: 测试 hook 重置槽位后, 在飞 splice 完成时不会下溢成天文数字.
    // 新版 Rust (1.100+) 将 fetch_update 改名 try_update 并标记弃用; 保留旧名以兼容旧工具链。
    #[allow(deprecated)]
    let _ = SPLICE_ACTIVE.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(1))
    });
}

#[cfg(test)]
pub(super) fn force_fill_splice_slots() {
    SPLICE_ACTIVE.store(MAX_SPLICE_CONCURRENCY, Ordering::Relaxed);
}
#[cfg(test)]
pub(super) fn reset_splice_slots() {
    SPLICE_ACTIVE.store(0, Ordering::Relaxed);
}

/// pipe pool 容量. dae 也是 64. 高并发瞬时开新 pipe 是 fallback, 无上限阻塞.
const POOL_CAPACITY: usize = 64;

pub(crate) struct Pipe {
    pub(crate) r: OwnedFd,
    pub(crate) w: OwnedFd,
}

impl Pipe {
    fn new() -> io::Result<Self> {
        let mut fds = [0i32; 2];
        let ret = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
        if ret < 0 {
            return Err(io::Error::last_os_error());
        }
        // F_SETPIPE_SZ 是 best-effort: 拿不到 CAP_SYS_RESOURCE 或超过 /proc/sys/fs/pipe-max-size
        // 会失败, 但 pipe 仍能用默认 64KB 跑, 不影响正确性只影响吞吐.
        unsafe {
            libc::fcntl(fds[0], libc::F_SETPIPE_SZ, PIPE_SIZE as libc::c_int);
        }
        Ok(Self {
            r: unsafe { OwnedFd::from_raw_fd(fds[0]) },
            w: unsafe { OwnedFd::from_raw_fd(fds[1]) },
        })
    }
}

fn pipe_pool() -> &'static Mutex<VecDeque<Pipe>> {
    // TODO(perf): 若火焰图显示 Mutex::lock 占 CPU > 1% (估计需 50K+ conn/sec 且
    // 32+ 核并发), 换 crossbeam_queue::ArrayQueue 无锁池化. 当前锁持有 ~30ns vs
    // 工作时间 ms 级, 竞争概率 ≈ 0, 家用/SOHO/SME 网关不换也罢. dae 用 Go
    // buffered channel (底层 mutex+condvar) 生产验证过不是瓶颈.
    static POOL: OnceLock<Mutex<VecDeque<Pipe>>> = OnceLock::new();
    POOL.get_or_init(|| Mutex::new(VecDeque::with_capacity(POOL_CAPACITY)))
}

static POOL_HITS: AtomicU64 = AtomicU64::new(0);
static POOL_MISSES: AtomicU64 = AtomicU64::new(0);

pub(super) fn acquire_pipe() -> io::Result<Pipe> {
    if let Ok(mut pool) = pipe_pool().lock() {
        if let Some(pipe) = pool.pop_front() {
            POOL_HITS.fetch_add(1, Ordering::Relaxed);
            return Ok(pipe);
        }
    }
    POOL_MISSES.fetch_add(1, Ordering::Relaxed);
    Pipe::new()
}

pub(super) fn release_pipe(pipe: Pipe) {
    if let Ok(mut pool) = pipe_pool().lock() {
        if pool.len() < POOL_CAPACITY {
            pool.push_back(pipe);
            return;
        }
    }
    // pool 满 / lock poisoned — pipe 走 Drop, OwnedFd 关 fd, 无泄漏.
    drop(pipe);
}

/// 当前 (hits, misses, in_use_estimate) 供 debug/GUI 用. in_use 是启动至今
/// misses - hits + pool_len 的粗略估计 (不精确, 但足够 debug).
pub fn pool_stats() -> (u64, u64, usize) {
    let hits = POOL_HITS.load(Ordering::Relaxed);
    let misses = POOL_MISSES.load(Ordering::Relaxed);
    let pool_len = pipe_pool().lock().map(|p| p.len()).unwrap_or(0);
    (hits, misses, pool_len)
}

/// 双向共享的活动时间戳. 任一方向 splice 成功就 touch(), watchdog 只读它判断
/// 是否 idle. 用 AtomicU64 (自进程启动后单调递增毫秒) 而不是 Mutex<Instant>,
/// 因为热路径 (每次 splice 后) 会 touch, 无锁最省事.
///
/// alpha.6: 从 SystemTime epoch 换成 Instant 单调时钟 (Linux CLOCK_MONOTONIC).
/// 免疫 NTP 前跳误杀 — 之前用 SystemTime, 虚拟机 RTC 不准 + NTP 突然 +30 min
/// 会让所有连接瞬间被 watchdog 报 idle. Instant 是单调时钟不会前跳.
/// (副作用: Linux CLOCK_MONOTONIC 不计 suspend 时长, VM 从 suspend 恢复后
/// 连接被视为"刚活跃过", 第一个请求正常, 之后才按 idle 淘汰. 合理.)
/// P1-14: 精度从秒提升到毫秒, 以支持 DRAIN_IDLE (测试下 500ms) 级别的排空超时.
struct ActivityTracker(AtomicU64);

impl ActivityTracker {
    fn new() -> Self {
        Self(AtomicU64::new(monotonic_ms()))
    }
    fn touch(&self) {
        self.0.store(monotonic_ms(), Ordering::Relaxed);
    }
    fn idle_ms(&self) -> u64 {
        monotonic_ms().saturating_sub(self.0.load(Ordering::Relaxed))
    }
}

/// 自进程启动 (首次调用 monotonic_ms) 起的单调递增毫秒数. OnceLock 保证
/// ORIGIN 只被第一次调用初始化一次, 之后所有调用都读 elapsed(). Instant
/// 底层是 CLOCK_MONOTONIC, 免疫 NTP 前后跳.
fn monotonic_ms() -> u64 {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed().as_millis() as u64
}

/// RAII: 成功走 release_pipe (归池), 出错走 Drop (关 fd).
/// 通过 finish() 显式转移 pipe 到 pool; 如 finish 未调用 (提前 return / panic),
/// Drop 兜底关 fd.
struct PipeGuard(Option<Pipe>);

impl PipeGuard {
    fn new(pipe: Pipe) -> Self {
        Self(Some(pipe))
    }
    fn as_fds(&self) -> (RawFd, RawFd) {
        let pipe = self.0.as_ref().unwrap();
        (pipe.r.as_raw_fd(), pipe.w.as_raw_fd())
    }
    fn finish(mut self) {
        if let Some(pipe) = self.0.take() {
            release_pipe(pipe);
        }
    }
}

/// 单方向 splice: src socket → pipe → dst socket 循环, 直到 src EOF.
/// src EOF 后主动 shutdown(dst, SHUT_WR) 让对端知道我方已关, 并在 eof_dirs 计数
/// (watchdog 据此把剩余方向的超时从 relay_idle 收紧到 DRAIN_IDLE).
///
/// global_add: 每次 pipe→dst 成功后调用, 用于 GLOBAL_UP/DOWN 计数.
/// counter (P1-14): 可选 per-conn 实时计数 (WebUI), 与 global_add 同步更新;
/// 出错时已传输的 partial bytes 均已通过二者上报, 不丢.
async fn splice_one_way(
    src: &TcpStream,
    dst: &TcpStream,
    tracker: &ActivityTracker,
    counter: Option<&crate::monitor::ConnCounter>,
    global_add: fn(u64),
    is_upload: bool,
    eof_dirs: &AtomicUsize,
    eof_notify: &tokio::sync::Notify,
) -> io::Result<u64> {
    let pipe_guard = PipeGuard::new(acquire_pipe()?);
    let (pipe_r, pipe_w) = pipe_guard.as_fds();
    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();

    let mut total: u64 = 0;
    let mut in_pipe: usize = 0;

    loop {
        if in_pipe == 0 {
            let n = src
                .async_io(Interest::READABLE, || {
                    let r = unsafe {
                        libc::splice(
                            src_fd,
                            std::ptr::null_mut(),
                            pipe_w,
                            std::ptr::null_mut(),
                            PIPE_SIZE,
                            SPLICE_FLAGS,
                        )
                    };
                    if r < 0 {
                        let err = io::Error::last_os_error();
                        // EINTR 也当 WouldBlock 让 async_io 重试
                        if err.raw_os_error() == Some(libc::EINTR) {
                            return Err(io::Error::new(io::ErrorKind::WouldBlock, "EINTR"));
                        }
                        return Err(err);
                    }
                    Ok(r as usize)
                })
                .await?;

            if n == 0 {
                // src 半关. 通知 dst 我方已经不再发数据, 并唤醒 watchdog 立即收紧超时为 DRAIN_IDLE.
                unsafe {
                    libc::shutdown(dst_fd, libc::SHUT_WR);
                }
                eof_dirs.fetch_add(1, Ordering::Relaxed);
                eof_notify.notify_one();
                break;
            }
            in_pipe = n;
            tracker.touch();
        }

        while in_pipe > 0 {
            let m = dst
                .async_io(Interest::WRITABLE, || {
                    let r = unsafe {
                        libc::splice(
                            pipe_r,
                            std::ptr::null_mut(),
                            dst_fd,
                            std::ptr::null_mut(),
                            in_pipe,
                            SPLICE_FLAGS,
                        )
                    };
                    if r < 0 {
                        let err = io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            return Err(io::Error::new(io::ErrorKind::WouldBlock, "EINTR"));
                        }
                        return Err(err);
                    }
                    Ok(r as usize)
                })
                .await?;

            if m == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "splice returned 0"));
            }
            in_pipe -= m;
            total += m as u64;
            global_add(m as u64);
            if let Some(c) = counter {
                if is_upload {
                    c.up(m as u64);
                } else {
                    c.down(m as u64);
                }
            }
            tracker.touch();
        }
    }

    // 成功路径: in_pipe == 0 (loop 出口条件), pipe 无残留, 归池复用.
    pipe_guard.finish();
    Ok(total)
}

/// RAII 槽位守卫: Drop 时自动归还活跃 splice 槽位, 防止 Future 被取消时永久泄漏槽位。
struct SpliceSlotGuard;
impl Drop for SpliceSlotGuard {
    fn drop(&mut self) {
        release_splice_slot();
    }
}

/// idle 守望: 周期性读 tracker, 累计静默超阈即返回 TimedOut error.
/// P1-14 阈值语义: 两向都未 EOF 时按 `relay_idle()` (默认 30min, 双向共同静默才断);
/// 任一方向已 EOF (半关) 后立即经 eof_notify 唤醒并收紧为 `DRAIN_IDLE` (30s, 测试 500ms) ——
/// 避免在 10min 的 check sleep 中滞留。
async fn idle_watchdog(
    tracker: &ActivityTracker,
    eof_dirs: &AtomicUsize,
    eof_notify: &tokio::sync::Notify,
) -> io::Error {
    loop {
        let limit = if eof_dirs.load(Ordering::Relaxed) > 0 {
            crate::proxy::DRAIN_IDLE
        } else {
            crate::proxy::relay_idle()
        };
        // 检查频率 = 阈值的 1/3 (下限 50ms); 若半关发生, eof_notify 立刻打断长 sleep 重算 limit.
        let check = (limit / 3).max(Duration::from_millis(50));
        tokio::select! {
            _ = tokio::time::sleep(check) => {}
            _ = eof_notify.notified() => {}
        }
        let current_limit = if eof_dirs.load(Ordering::Relaxed) > 0 {
            crate::proxy::DRAIN_IDLE
        } else {
            crate::proxy::relay_idle()
        };
        if (tracker.idle_ms() as u128) > current_limit.as_millis() {
            return io::Error::new(
                io::ErrorKind::TimedOut,
                format!("splice relay idle > {:?}", current_limit),
            );
        }
    }
}

/// 双向零拷贝 relay. 返回 (up_bytes, down_bytes).
///
/// counter (P1-14): 提供时做 per-conn 实时字节计数 (含出错时已传的 partial
/// bytes), 供 WebUI 活跃连接统计; GLOBAL_UP/DOWN 始终累加.
///
/// 半关行为: 客户端 FIN → up 方向 splice 返回 0 → shutdown(target, WR), 但
/// target 可能仍在发数据, down 方向照跑到 target FIN 后才结束. 此时 up_fut
/// 已 Ok, try_join! 会等 down_fut 一起完成; watchdog 在任一向 EOF 后把超时
/// 收紧为 DRAIN_IDLE, 幸存方向无进展即关.
///
/// 错误行为: 任一方向报错 (ECONNRESET/ETIMEDOUT/Idle Watchdog TimedOut) → 立刻
/// 取消另一方向 Future 并返回 Err → sockets Drop → kernel fd 释放, 无泄漏.
/// partial 字节数已通过 counter 上报到 GLOBAL_UP/DOWN 与 per-conn 计数, 不丢.
///
/// idle 语义: 见文件头注释与 idle_watchdog.
pub async fn splice_relay(
    local: TcpStream,
    target: TcpStream,
    counter: Option<crate::monitor::ConnCounter>,
) -> io::Result<(u64, u64)> {
    // P1-14: 并发槽位已满 → 回退 userspace 拷贝 (带同样的 idle/drain 语义).
    if !acquire_splice_slot() {
        SPLICE_FALLBACKS.fetch_add(1, Ordering::Relaxed);
        return userspace_relay(local, target, counter).await;
    }
    let _slot_guard = SpliceSlotGuard;
    splice_relay_kernel(local, target, counter).await
}

/// userspace 回退路径: 普通双向异步拷贝 + relay_idle()/DRAIN_IDLE 超时防护.
async fn userspace_relay(
    local: TcpStream,
    target: TcpStream,
    counter: Option<crate::monitor::ConnCounter>,
) -> io::Result<(u64, u64)> {
    let mut local = local;
    let mut target = target;
    let (up, down) = crate::proxy::copy_bidirectional_with_drain(
        &mut local,
        &mut target,
        crate::proxy::relay_idle(),
        crate::proxy::DRAIN_IDLE,
    )
    .await?;
    crate::monitor::add_up(up);
    crate::monitor::add_down(down);
    if let Some(c) = &counter {
        c.up(up);
        c.down(down);
    }
    Ok((up, down))
}

/// kernel splice 路径 (已占槽位).
async fn splice_relay_kernel(
    local: TcpStream,
    target: TcpStream,
    counter: Option<crate::monitor::ConnCounter>,
) -> io::Result<(u64, u64)> {
    let tracker = ActivityTracker::new();
    let eof_dirs = AtomicUsize::new(0);
    let eof_notify = tokio::sync::Notify::new();

    let up_fut = splice_one_way(
        &local,
        &target,
        &tracker,
        counter.as_ref(),
        crate::monitor::add_up,
        true,
        &eof_dirs,
        &eof_notify,
    );
    let down_fut = splice_one_way(
        &target,
        &local,
        &tracker,
        counter.as_ref(),
        crate::monitor::add_down,
        false,
        &eof_dirs,
        &eof_notify,
    );
    let watchdog_fut = idle_watchdog(&tracker, &eof_dirs, &eof_notify);

    tokio::select! {
        r = async { tokio::try_join!(up_fut, down_fut) } => r,
        e = watchdog_fut => Err(e),
    }
}
} // mod linux_splice

#[cfg(target_os = "linux")]
pub use linux_splice::{pool_stats, splice_fallbacks, splice_relay};

#[cfg(not(target_os = "linux"))]
pub fn pool_stats() -> (u64, u64, usize) {
    (0, 0, 0)
}

#[cfg(not(target_os = "linux"))]
pub fn splice_fallbacks() -> u64 {
    0
}

#[cfg(not(target_os = "linux"))]
pub async fn splice_relay(
    mut local: TcpStream,
    mut target: TcpStream,
    counter: Option<crate::monitor::ConnCounter>,
) -> io::Result<(u64, u64)> {
    // P2: 非 Linux 回退也接入 relay_idle()/DRAIN_IDLE 超时防护
    // (旧版裸 copy_bidirectional 无任何超时, 半关/静默连接会永久挂住).
    let (up, down) = crate::proxy::copy_bidirectional_with_drain(
        &mut local,
        &mut target,
        crate::proxy::relay_idle(),
        crate::proxy::DRAIN_IDLE,
    )
    .await?;
    crate::monitor::add_up(up);
    crate::monitor::add_down(down);
    if let Some(c) = &counter {
        c.up(up);
        c.down(down);
    }
    Ok((up, down))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::linux_splice::{acquire_pipe, force_fill_splice_slots, release_pipe, reset_splice_slots};
    use super::{pool_stats, splice_fallbacks, splice_relay};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// 串行化操作全局 splice 槽位的测试 (cap 测试会占满槽位, 与实时计数测试互斥)。
    static CAP_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    /// pipe 池: acquire → release 后池中应有可复用 pipe (基本归还语义)。
    #[test]
    fn pipe_pool_release_returns_to_pool() {
        let p = acquire_pipe().expect("acquire pipe");
        release_pipe(p);
        let (_created, _reused, pooled) = pool_stats();
        assert!(pooled >= 1, "release 后池中应至少 1 个可复用 pipe, 实际 {pooled}");
    }

    /// splice 直连快路径端到端: local ↔ splice_relay ↔ target(echo)。
    /// 证明零拷贝双向中继在回环上真的通 + 返回的收发字节数正确。这是"每个直连连接都走"的
    /// 核心路径, 此前 0 测试。
    #[tokio::test]
    async fn splice_relay_bidirectional_loopback() {
        // echo 服务 (target 侧目标)
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_lis.accept().await {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // local 对: client ↔ local_stream
        let local_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_lis.local_addr().unwrap();
        let mut client = TcpStream::connect(local_addr).await.unwrap();
        let (local_stream, _) = local_lis.accept().await.unwrap();
        // target: 连 echo
        let target = TcpStream::connect(echo_addr).await.unwrap();

        // splice 中继 (不带 per-conn counter)
        let relay = tokio::spawn(async move { splice_relay(local_stream, target, None).await });

        // client 发 → 经 splice up → echo → 经 splice down → client 收
        let msg = b"splice-fast-path";
        client.write_all(msg).await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], msg, "splice 双向回环应原样返回");

        // 关 client 写端 → up EOF → echo EOF → down EOF → relay 返回
        client.shutdown().await.unwrap();
        let (up, down) = relay.await.unwrap().expect("splice_relay 应正常结束");
        assert_eq!(up as usize, msg.len(), "up 字节数应 = 发送长度");
        assert_eq!(down as usize, msg.len(), "down 字节数应 = 回显长度");
    }

    /// P1-14: splice 并发槽位满时自动回退 userspace 拷贝, 转发功能不受影响.
    #[tokio::test]
    async fn splice_concurrency_cap_falls_back_to_userspace() {
        let _cap_lock = CAP_TEST_LOCK.lock().await;
        // echo 服务 (target 侧目标)
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_lis.accept().await {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        // 占满全部 splice 槽位 → 下一次 splice_relay 必走回退路径
        force_fill_splice_slots();
        let fallbacks_before = splice_fallbacks();

        let local_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_lis.local_addr().unwrap();
        let mut client = TcpStream::connect(local_addr).await.unwrap();
        let (local_stream, _) = local_lis.accept().await.unwrap();
        let target = TcpStream::connect(echo_addr).await.unwrap();

        let relay = tokio::spawn(async move { splice_relay(local_stream, target, None).await });

        let msg = b"fallback-path-works";
        client.write_all(msg).await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], msg, "回退路径仍应双向透传");

        client.shutdown().await.unwrap();
        let (up, down) = tokio::time::timeout(std::time::Duration::from_secs(10), relay)
            .await
            .expect("回退 relay 不应挂起")
            .unwrap()
            .expect("回退 relay 应正常结束");
        assert_eq!(up as usize, msg.len());
        assert_eq!(down as usize, msg.len());
        assert!(
            splice_fallbacks() > fallbacks_before,
            "槽位满时应记录至少一次回退"
        );

        reset_splice_slots();
    }

    /// P1-14: 传入 ConnCounter 时应实时计入 per-conn 字节数 (含回显下行).
    #[tokio::test]
    async fn splice_relay_reports_conn_counter() {
        let _cap_lock = CAP_TEST_LOCK.lock().await;
        // 确保走 kernel splice 路径 (槽位空闲), 实时计数断言才成立
        reset_splice_slots();
        let echo_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_lis.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_lis.accept().await {
                let mut buf = [0u8; 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });

        let local_lis = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local_lis.local_addr().unwrap();
        let mut client = TcpStream::connect(local_addr).await.unwrap();
        let (local_stream, _) = local_lis.accept().await.unwrap();
        let target = TcpStream::connect(echo_addr).await.unwrap();

        let guard = crate::monitor::register(
            "counter-test".to_string(),
            "-".to_string(),
            "-".to_string(),
            "tcp",
            None,
            None,
            None,
        );
        let conn = guard.counter();
        let relay = tokio::spawn(async move { splice_relay(local_stream, target, Some(conn)).await });

        let msg = b"conn-counter-live";
        client.write_all(msg).await.unwrap();
        let mut buf = [0u8; 64];
        let n = client.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], msg);
        // 回显已回到客户端 → 此刻 up/down 应已实时计入 (非关闭后补总量)
        let (up_now, down_now) = guard.counter().bytes();
        assert!(up_now >= msg.len() as u64, "up 应实时计入, 实得 {up_now}");
        assert!(down_now >= msg.len() as u64, "down 应实时计入, 实得 {down_now}");

        client.shutdown().await.unwrap();
        let (_up, _down) = relay.await.unwrap().expect("splice_relay 应正常结束");
    }
}
