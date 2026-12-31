pub mod brutal;
#[cfg(feature = "quic")]
pub mod quic;
#[cfg(feature = "quic")]
pub mod quic_cc;
#[cfg(feature = "quic")]
pub mod quic_obfs;
pub mod pool;
pub mod tunnel;
pub mod tls_capture;
pub mod mirage_stream;
pub mod internal_socks;
pub mod ss_inbound;
pub mod ss_stream;
pub mod socks5;
pub mod handler;
pub mod udp_relay;
pub mod outbound;
pub mod mirage_server;
pub mod mixed;
pub mod healthcheck;
pub mod transparent;
pub mod transparent_udp;
pub mod udp_mux;
pub mod sniff;
pub mod splice;
pub mod resolver;
pub mod shadowsocks;
pub mod upstream;
pub mod wg;
pub mod transparent_net;
pub mod probe;
pub mod proc_lookup;
pub mod rate_limit;
pub mod relay_buf;
pub mod user_limits;
pub mod selector_state;

/// Mirage **TCP 隧道 relay 的空闲超时** (双向共同静默满此值才断, 非单向亦非绝对寿命)。
/// 默认 1800s (30min, 给 SSH/视频/大下载/长连接留余量), 可用环境变量 `MIRAGE_RELAY_IDLE` (秒)
/// 覆盖。资源受限或高频短连接场景 (软路由 / 低配 VPS / 移动端) 可调小防僵尸连接钉住 task+缓冲
/// (移动端实测 300s 更稳)。客户端 (`handler`) 与服务端 (`mirage_server::tcp_relay`) 共用此值 ——
/// **两端须同设**才保持"一致不互相早关"。解析失败/非数字回落 1800; 下限 5s (防病态 0 无限斩断)。
/// 进程内只读一次 env (缓存)。
pub(crate) fn relay_idle() -> std::time::Duration {
    use std::sync::OnceLock;
    static V: OnceLock<std::time::Duration> = OnceLock::new();
    *V.get_or_init(|| {
        let secs = std::env::var("MIRAGE_RELAY_IDLE")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .map(|s| s.max(5))
            .unwrap_or(1800);
        std::time::Duration::from_secs(secs)
    })
}

/// 一条 relay 两个方向共享的最后活跃时间。
pub(crate) struct IdleClock {
    base: tokio::time::Instant,
    last_active_ms: std::sync::atomic::AtomicU64,
}

impl IdleClock {
    pub(crate) fn new() -> Self {
        Self {
            base: tokio::time::Instant::now(),
            last_active_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// 任一方向有数据时调用
    #[inline]
    pub(crate) fn touch(&self) {
        let ms = tokio::time::Instant::now().saturating_duration_since(self.base).as_millis() as u64;
        self.last_active_ms.fetch_max(ms, std::sync::atomic::Ordering::Relaxed);
    }

    #[inline]
    pub(crate) fn elapsed_since_active(&self) -> std::time::Duration {
        let now_ms = tokio::time::Instant::now().saturating_duration_since(self.base).as_millis() as u64;
        let last_ms = self.last_active_ms.load(std::sync::atomic::Ordering::Relaxed);
        std::time::Duration::from_millis(now_ms.saturating_sub(last_ms))
    }
}

/// `idle_timeout` 到期 (两个方向共同静默达 idle)。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IdleElapsed;

/// TCP relay drain 阶段的空闲超时 (单侧半关闭后, 剩余方向连续无字节进展满此值即两端都关)。
/// 生产环境 30s (给慢速下载/大传输留余量, 同时防止对端崩溃/丢状态导致 CLOSE-WAIT 协程泄漏);
/// 测试环境下缩短为 500ms (同 honk 写法)。
pub(crate) const DRAIN_IDLE: std::time::Duration = if cfg!(test) {
    std::time::Duration::from_millis(500)
} else {
    std::time::Duration::from_secs(30)
};

/// 拷贝单方向运行结果
#[derive(Debug)]
pub(crate) enum CopyResult {
    Finished(u64),
    Idle,
    Err(std::io::Error),
}

/// 等待幸存方向在排空阶段完成。
/// 仅当连续 `drain` 时长无任何字节进展时才终止并返回已转发的字节数 (不当作错误)。
/// 若幸存方向在此期间有字节流动, 则重置无进展计时器。
pub(crate) async fn drain_wait<F>(
    mut fut: F,
    progress: &std::sync::atomic::AtomicU64,
    drain: std::time::Duration,
) -> std::io::Result<u64>
where
    F: std::future::Future<Output = CopyResult> + Unpin,
{
    let check = std::time::Duration::from_millis(100)
        .min(drain / 10)
        .max(std::time::Duration::from_millis(1));
    let mut last = progress.load(std::sync::atomic::Ordering::Relaxed);
    let mut stalled = std::time::Duration::ZERO;
    loop {
        tokio::select! {
            r = &mut fut => match r {
                CopyResult::Finished(n) => return Ok(n),
                CopyResult::Idle => {
                    tracing::debug!("relay drain idle timeout; closing survivor");
                    return Ok(progress.load(std::sync::atomic::Ordering::Relaxed));
                }
                CopyResult::Err(e) => return Err(e),
            },
            _ = tokio::time::sleep(check) => {
                let now = progress.load(std::sync::atomic::Ordering::Relaxed);
                if now != last {
                    last = now;
                    stalled = std::time::Duration::ZERO;
                } else {
                    stalled += check;
                    if stalled >= drain {
                        tracing::debug!("relay drain stalled ({:?}); closing survivor", drain);
                        return Ok(now);
                    }
                }
            }
        }
    }
}

/// 单层展平的写操作超时组合子: 底层写错误与超时统一收敛为 `std::io::Result<T>`
/// (超时映射为 `ErrorKind::TimedOut`), 从类型上杜绝双层 `Result<Result<()>>` 误吞内层写错。
pub(crate) async fn write_timeout<T, E>(
    dur: std::time::Duration,
    fut: impl std::future::Future<Output = std::result::Result<T, E>>,
) -> std::io::Result<T>
where
    E: Into<anyhow::Error>,
{
    match tokio::time::timeout(dur, fut).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(std::io::Error::other(e.into())),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("write timed out after {}ms", dur.as_millis()),
        )),
    }
}

/// 对 `Mutex<T>` 获取写锁并在 `dur` 预算内执行异步写闭包: 锁等待与实际写共享同一截止点
/// (整体严格不超过 `dur`, 不会像"锁一段 + 写一段各 `dur`"那样变成两倍), 展平返回单层
/// `std::io::Result<R>` (收敛语义同 [`write_timeout`])。
pub(crate) async fn lock_write_timeout<T, R, E, F>(
    dur: std::time::Duration,
    mu: &tokio::sync::Mutex<T>,
    f: F,
) -> std::io::Result<R>
where
    F: for<'a> FnOnce(
        &'a mut T,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = std::result::Result<R, E>> + Send + 'a>>,
    E: Into<anyhow::Error>,
{
    write_timeout(dur, async move {
        let mut guard = mu.lock().await;
        f(&mut guard).await
    })
    .await
}

/// 空闲读超时的显式结果: 命名枚举一眼区分"内层 future 正常完成"与"空闲到期",
/// 杜绝把空闲到期误当普通错误 `Err(_) => continue` (或反之) 的写法。
#[derive(Debug, PartialEq, Eq)]
#[must_use = "handle IdleOutcome::Idle explicitly; do not silently ignore idle timeouts"]
pub(crate) enum IdleOutcome<T> {
    /// `dur` 内 inner future 完成, 携带其自身结果。
    Value(T),
    /// `dur` 到期且 inner future 仍未完成 (空闲到期)。
    Idle,
}

/// 读空闲超时组合子: `dur` 内 inner future 完成则 [`IdleOutcome::Value`], 否则
/// [`IdleOutcome::Idle`]。空闲到期不是错误值, 调用方须在 match 中显式两分支处理。
pub(crate) async fn idle_read_timeout<T>(
    dur: std::time::Duration,
    fut: impl std::future::Future<Output = T>,
) -> IdleOutcome<T> {
    match tokio::time::timeout(dur, fut).await {
        Ok(v) => IdleOutcome::Value(v),
        Err(_) => IdleOutcome::Idle,
    }
}

async fn copy_one_direction<R, W>(
    mut rd: R,
    mut wr: W,
    clock: &IdleClock,
    idle: std::time::Duration,
    progress: &std::sync::atomic::AtomicU64,
    bucket: Option<&crate::proxy::rate_limit::TokenBucket>,
) -> CopyResult
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let res = idle_timeout(clock, idle, async {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = rd.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            // P1-08: 限速整形 —— 写前消费令牌, 不足则 await 等待 → TCP 背压拖慢对端。
            // consume 前后各 touch 一次: 限速等待本身也是连接活跃 (避免慢速大传输被 idle 误杀)。
            if let Some(b) = bucket {
                clock.touch();
                b.consume(n).await;
            }
            wr.write_all(&buf[..n]).await?;
            clock.touch();
            progress.fetch_add(n as u64, Ordering::Relaxed);
        }
        wr.flush().await?;
        wr.shutdown().await?;
        Ok::<(), std::io::Error>(())
    })
    .await;

    match res {
        Ok(Ok(())) => CopyResult::Finished(progress.load(Ordering::Relaxed)),
        Ok(Err(e)) => CopyResult::Err(e),
        Err(IdleElapsed) => CopyResult::Idle,
    }
}

/// 双向异步拷贝并带超时防护与半关闭排空守望:
/// - 整体空闲超时 `idle`: 双向共同静默达 `idle` 结束 (不当作错误, 返回 Ok 和实际转发字节数)。
/// - 半关闭传递: 一侧读到 EOF (0 字节) 后, 先 flush + shutdown 对端写半程, 然后进入 drain 守望。
/// - 排空超时 `drain`: 剩余方向若连续 `drain` 时长无任何字节进展即关闭 (不当作错误, 返回 Ok 和实际转发字节数);
///   若有数据持续流动则重置计时器, 不打断慢速大传输。
/// - 任一方向发生 I/O 错误则立即返回 Err (语义对齐 tokio `copy_bidirectional`)。
pub(crate) async fn copy_bidirectional_with_drain<A, B>(
    a: &mut A,
    b: &mut B,
    idle: std::time::Duration,
    drain: std::time::Duration,
) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    copy_bidirectional_with_drain_buckets(a, b, idle, drain, None).await
}

/// 同 `copy_bidirectional_with_drain`, 另加按方向的令牌桶限速 (P1-08/P1-14)。
/// 方向语义与 handler 各出站路径一致: a→b 消费 `buckets.up` (客户端上传),
/// b→a 消费 `buckets.down` (下行)。`None` = 不限速 (与无限速设备行为一致)。
/// 配了 `rate_limit_kbps` 的设备走这里而非 splice 零拷贝 (splice 绕过令牌桶)。
pub(crate) async fn copy_bidirectional_with_drain_buckets<A, B>(
    a: &mut A,
    b: &mut B,
    idle: std::time::Duration,
    drain: std::time::Duration,
    buckets: Option<&crate::proxy::rate_limit::DeviceBuckets>,
) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use std::sync::atomic::{AtomicU64, Ordering};

    let (mut a_r, mut a_w) = tokio::io::split(a);
    let (mut b_r, mut b_w) = tokio::io::split(b);

    let clock = IdleClock::new();
    let a2b_progress = AtomicU64::new(0);
    let b2a_progress = AtomicU64::new(0);

    let a2b = copy_one_direction(
        &mut a_r,
        &mut b_w,
        &clock,
        idle,
        &a2b_progress,
        buckets.map(|b| &b.up),
    );
    let b2a = copy_one_direction(
        &mut b_r,
        &mut a_w,
        &clock,
        idle,
        &b2a_progress,
        buckets.map(|b| &b.down),
    );

    tokio::pin!(a2b);
    tokio::pin!(b2a);

    tokio::select! {
        r = &mut a2b => match r {
            CopyResult::Err(e) => Err(e),
            CopyResult::Idle => {
                tracing::debug!("relay idle timeout ({:?}); closing both directions", idle);
                Ok((a2b_progress.load(Ordering::Relaxed), b2a_progress.load(Ordering::Relaxed)))
            }
            CopyResult::Finished(a_n) => {
                let b_n = drain_wait(&mut b2a, &b2a_progress, drain).await?;
                Ok((a_n, b_n))
            }
        },
        r = &mut b2a => match r {
            CopyResult::Err(e) => Err(e),
            CopyResult::Idle => {
                tracing::debug!("relay idle timeout ({:?}); closing both directions", idle);
                Ok((a2b_progress.load(Ordering::Relaxed), b2a_progress.load(Ordering::Relaxed)))
            }
            CopyResult::Finished(b_n) => {
                let a_n = drain_wait(&mut a2b, &a2b_progress, drain).await?;
                Ok((a_n, b_n))
            }
        },
    }
}

/// 等 fut 完成; 仅当两个方向共同静默达 idle 时返回 Err。
/// 本方向等待中若另一方向 touch 过, 按剩余时间继续等 (不是重新计满 idle), 保证总空闲上界 = idle。
pub(crate) async fn idle_timeout<F: std::future::Future>(
    clock: &IdleClock,
    idle: std::time::Duration,
    fut: F,
) -> Result<F::Output, IdleElapsed> {
    tokio::pin!(fut);
    loop {
        let idle_so_far = clock.elapsed_since_active();
        let remaining = match idle.checked_sub(idle_so_far) {
            Some(rem) if !rem.is_zero() => rem,
            // 到期前再 poll 一次: 本方向可能刚从长时间写阻塞 / 限速中回来, 缓冲里已有数据。
            _ => {
                return tokio::select! {
                    biased;
                    res = &mut fut => Ok(res),
                    _ = std::future::ready(()) => Err(IdleElapsed),
                };
            }
        };
        tokio::select! {
            biased;
            res = &mut fut => return Ok(res),
            _ = tokio::time::sleep(remaining) => {}
        }
    }
}

/// 一条 relay 某方向"已结束"的信号: drain 守望方据此把超时从 idle 收紧到 drain。
/// `set` 同时唤醒正在等待的 `idle_timeout_drain`, 对侧未结束时等待方不做周期轮询 (零额外唤醒)。
pub(crate) struct PeerDone {
    done: std::sync::atomic::AtomicBool,
    notify: tokio::sync::Notify,
}

impl PeerDone {
    pub(crate) fn new() -> Self {
        Self { done: std::sync::atomic::AtomicBool::new(false), notify: tokio::sync::Notify::new() }
    }

    pub(crate) fn set(&self) {
        self.done.store(true, std::sync::atomic::Ordering::Release);
        self.notify.notify_waiters();
    }

    pub(crate) fn is_set(&self) -> bool {
        self.done.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// 同 `idle_timeout`, 另加 drain: 对侧方向已结束 (`peer` 已 set) 后, 共享 clock 连续 `drain`
/// 无进展即返回 Err。对侧结束时应先 `clock.touch()` 再 `set`, 使 drain 从结束那刻起算。
/// 对侧未结束时只按 `idle` 睡眠, 并在 `peer.set()` 时被唤醒重算 (不做周期轮询)。
pub(crate) async fn idle_timeout_drain<F: std::future::Future>(
    clock: &IdleClock,
    idle: std::time::Duration,
    drain: std::time::Duration,
    peer: &PeerDone,
    fut: F,
) -> Result<F::Output, IdleElapsed> {
    tokio::pin!(fut);
    loop {
        // 先登记唤醒再读标志, 避免 set 落在两者之间丢唤醒 (notify_waiters 不存许可)。
        let notified = peer.notify.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let peer_done = peer.is_set();
        let limit = if peer_done { drain.min(idle) } else { idle };
        let remaining = match limit.checked_sub(clock.elapsed_since_active()) {
            Some(rem) if !rem.is_zero() => rem,
            // 到期前再 poll 一次 (同 idle_timeout)
            _ => {
                return tokio::select! {
                    biased;
                    res = &mut fut => Ok(res),
                    _ = std::future::ready(()) => Err(IdleElapsed),
                };
            }
        };
        if peer_done {
            tokio::select! {
                biased;
                res = &mut fut => return Ok(res),
                _ = tokio::time::sleep(remaining) => {}
            }
        } else {
            tokio::select! {
                biased;
                res = &mut fut => return Ok(res),
                _ = tokio::time::sleep(remaining) => {}
                _ = &mut notified => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn test_idle_timeout_sustained_by_other_direction() {
        let clock = Arc::new(IdleClock::new());
        let idle = Duration::from_secs(10);
        let other_clock = clock.clone();

        // 另一方向持续 touch: 每 idle/2 (5s) 一次, 共持续 35s (> 3 * idle)
        tokio::spawn(async move {
            for _ in 0..7 {
                tokio::time::sleep(Duration::from_secs(5)).await;
                other_clock.touch();
            }
        });

        // 本方向 fut 在 35s 后完成
        let fut = async {
            tokio::time::sleep(Duration::from_secs(35)).await;
            42
        };

        let start = tokio::time::Instant::now();
        let res = idle_timeout(&clock, idle, fut).await;
        let elapsed = start.elapsed();

        assert_eq!(res, Ok(42));
        assert_eq!(elapsed, Duration::from_secs(35));
    }

    #[tokio::test(start_paused = true)]
    async fn test_idle_timeout_both_silent() {
        let clock = IdleClock::new();
        let idle = Duration::from_secs(10);

        // 两边都静默, fut 远长于 idle (100s)
        let fut = async {
            tokio::time::sleep(Duration::from_secs(100)).await;
            42
        };

        let start = tokio::time::Instant::now();
        let res = idle_timeout(&clock, idle, fut).await;
        let elapsed = start.elapsed();

        assert_eq!(res, Err(IdleElapsed));
        assert_eq!(elapsed, Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn test_idle_timeout_touch_once_remaining_wait() {
        let clock = Arc::new(IdleClock::new());
        let idle = Duration::from_secs(10);
        let other_clock = clock.clone();

        // 另一方向在 t = idle - 1s (9s) touch 一次后静默
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(9)).await;
            other_clock.touch();
        });

        let fut = async {
            tokio::time::sleep(Duration::from_secs(100)).await;
            42
        };

        let start = tokio::time::Instant::now();
        let res = idle_timeout(&clock, idle, fut).await;
        let elapsed = start.elapsed();

        assert_eq!(res, Err(IdleElapsed));
        let expected = 2 * idle - Duration::from_secs(1); // 19s
        assert_eq!(elapsed, expected);
    }

    #[tokio::test]
    async fn test_copy_bidirectional_with_drain_normal() {
        let (mut client_user, mut client_relay) = tokio::io::duplex(64);
        let (mut remote_relay, mut remote_user) = tokio::io::duplex(64);

        let relay = tokio::spawn(async move {
            copy_bidirectional_with_drain(
                &mut client_relay,
                &mut remote_relay,
                Duration::from_secs(10),
                DRAIN_IDLE,
            )
            .await
        });

        let client_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            client_user.write_all(b"ping from client").await.unwrap();
            client_user.shutdown().await.unwrap();
            let mut resp = Vec::new();
            client_user.read_to_end(&mut resp).await.unwrap();
            resp
        });

        let remote_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut req = Vec::new();
            let mut buf = vec![0u8; 32];
            loop {
                let n = remote_user.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                req.extend_from_slice(&buf[..n]);
            }
            remote_user.write_all(b"pong from remote").await.unwrap();
            remote_user.shutdown().await.unwrap();
            req
        });

        let (c_res, r_res) = tokio::join!(client_task, remote_task);
        assert_eq!(r_res.unwrap(), b"ping from client");
        assert_eq!(c_res.unwrap(), b"pong from remote");

        let (up, down) = relay.await.unwrap().unwrap();
        assert_eq!(up, b"ping from client".len() as u64);
        assert_eq!(down, b"pong from remote".len() as u64);
    }

    #[tokio::test]
    async fn test_copy_bidirectional_with_drain_slow_survivor_not_interrupted() {
        let (mut client_user, mut client_relay) = tokio::io::duplex(1024);
        let (mut remote_relay, mut remote_user) = tokio::io::duplex(1024);

        let drain = DRAIN_IDLE; // 500ms in test
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_drain(
                &mut client_relay,
                &mut remote_relay,
                Duration::from_secs(10),
                drain,
            )
            .await
        });

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client_user.write_all(b"client hello").await.unwrap();
        client_user.shutdown().await.unwrap();

        let mut req = [0u8; 16];
        let n = remote_user.read(&mut req).await.unwrap();
        assert_eq!(&req[..n], b"client hello");
        let n_eof = remote_user.read(&mut req).await.unwrap();
        assert_eq!(n_eof, 0);

        let total_chunks = 18;
        let chunk = b"chunk_data_";
        let mut expected_bytes = Vec::new();
        let remote_writer = tokio::spawn(async move {
            for _ in 0..total_chunks {
                tokio::time::sleep(Duration::from_millis(100)).await;
                remote_user.write_all(chunk).await.unwrap();
            }
            remote_user.shutdown().await.unwrap();
        });

        let client_reader = tokio::spawn(async move {
            let mut all = Vec::new();
            client_user.read_to_end(&mut all).await.unwrap();
            all
        });

        remote_writer.await.unwrap();
        let received = client_reader.await.unwrap();
        for _ in 0..total_chunks {
            expected_bytes.extend_from_slice(chunk);
        }
        assert_eq!(received, expected_bytes);

        let (up, down) = relay.await.unwrap().unwrap();
        assert_eq!(up, b"client hello".len() as u64);
        assert_eq!(down, expected_bytes.len() as u64);
    }

    #[tokio::test]
    async fn test_copy_bidirectional_with_drain_survivor_stalled_closes_after_drain() {
        let (mut client_user, mut client_relay) = tokio::io::duplex(64);
        let (mut remote_relay, mut remote_user) = tokio::io::duplex(64);

        let drain = DRAIN_IDLE; // 500ms in test
        let start = tokio::time::Instant::now();
        let relay = tokio::spawn(async move {
            copy_bidirectional_with_drain(
                &mut client_relay,
                &mut remote_relay,
                Duration::from_secs(10),
                drain,
            )
            .await
        });

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client_user.shutdown().await.unwrap();

        let mut buf = [0u8; 8];
        let n = remote_user.read(&mut buf).await.unwrap();
        assert_eq!(n, 0);

        let res = tokio::time::timeout(Duration::from_secs(5), relay).await;
        assert!(res.is_ok(), "relay did not finish within 5s");
        let (up, down) = res.unwrap().unwrap().unwrap();
        let elapsed = start.elapsed();
        assert_eq!(up, 0);
        assert_eq!(down, 0);
        assert!(elapsed >= Duration::from_millis(450), "elapsed {:?} should be around drain (500ms)", elapsed);
        assert!(elapsed < Duration::from_secs(2), "elapsed {:?} should not be stalled indefinitely", elapsed);
    }

    #[tokio::test]
    async fn test_copy_bidirectional_with_drain_both_silent_returns_on_idle() {
        let (_client_user, mut client_relay) = tokio::io::duplex(64);
        let (_remote_relay_user, mut remote_relay) = tokio::io::duplex(64);

        let idle = Duration::from_millis(300);
        let drain = Duration::from_millis(500);
        let start = tokio::time::Instant::now();

        let res = copy_bidirectional_with_drain(
            &mut client_relay,
            &mut remote_relay,
            idle,
            drain,
        )
        .await;

        let elapsed = start.elapsed();
        let (up, down) = res.unwrap();
        assert_eq!(up, 0);
        assert_eq!(down, 0);
        assert!(elapsed >= Duration::from_millis(270), "elapsed {:?} should be >= idle (300ms)", elapsed);
        assert!(elapsed < Duration::from_millis(600), "elapsed {:?} should be around idle (300ms)", elapsed);
    }

    #[tokio::test]
    async fn test_copy_bidirectional_with_drain_half_close_propagated() {
        let (mut client_user, mut client_relay) = tokio::io::duplex(64);
        let (mut remote_relay, mut remote_user) = tokio::io::duplex(64);

        let relay = tokio::spawn(async move {
            copy_bidirectional_with_drain(
                &mut client_relay,
                &mut remote_relay,
                Duration::from_secs(10),
                DRAIN_IDLE,
            )
            .await
        });

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        client_user.write_all(b"half close test").await.unwrap();
        client_user.shutdown().await.unwrap();

        let mut buf = vec![0u8; 32];
        let n = remote_user.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"half close test");
        let eof = remote_user.read(&mut buf).await.unwrap();
        assert_eq!(eof, 0, "remote_user must observe EOF after client half-closes");

        remote_user.write_all(b"ack").await.unwrap();
        remote_user.shutdown().await.unwrap();

        let mut resp = Vec::new();
        client_user.read_to_end(&mut resp).await.unwrap();
        assert_eq!(resp, b"ack");

        let (up, down) = relay.await.unwrap().unwrap();
        assert_eq!(up, b"half close test".len() as u64);
        assert_eq!(down, b"ack".len() as u64);
    }

    #[tokio::test(start_paused = true)]
    async fn test_idle_timeout_drain_peer_not_done_times_out_on_idle() {
        let clock = IdleClock::new();
        let peer_done = PeerDone::new();
        let idle = Duration::from_secs(10);
        let drain = Duration::from_secs(2);

        let fut = async {
            tokio::time::sleep(Duration::from_secs(100)).await;
            42
        };

        let start = tokio::time::Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(15),
            idle_timeout_drain(&clock, idle, drain, &peer_done, fut),
        )
        .await
        .expect("不应挂起");
        let elapsed = start.elapsed();

        assert_eq!(res, Err(IdleElapsed));
        assert_eq!(elapsed, idle);
    }

    #[tokio::test(start_paused = true)]
    async fn test_idle_timeout_drain_peer_done_sustained_touch() {
        let clock = Arc::new(IdleClock::new());
        let peer_done = PeerDone::new();
        peer_done.set();
        let idle = Duration::from_secs(20);
        let drain = Duration::from_secs(1);
        let other_clock = clock.clone();

        // 持续 touch (每 100ms), 超过 3*drain (3s), 持续 3.5s
        tokio::spawn(async move {
            for _ in 0..35 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                other_clock.touch();
            }
        });

        let fut = async {
            tokio::time::sleep(Duration::from_millis(3500)).await;
            42
        };

        let start = tokio::time::Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            idle_timeout_drain(&clock, idle, drain, &peer_done, fut),
        )
        .await
        .expect("不应挂起");
        let elapsed = start.elapsed();

        assert_eq!(res, Ok(42));
        assert_eq!(elapsed, Duration::from_millis(3500));
    }

    #[tokio::test(start_paused = true)]
    async fn test_idle_timeout_drain_peer_done_drain_timeout() {
        let clock = IdleClock::new();
        let peer_done = PeerDone::new();
        peer_done.set();
        let idle = Duration::from_secs(20);
        let drain = Duration::from_secs(2);

        let fut = async {
            tokio::time::sleep(Duration::from_secs(100)).await;
            42
        };

        let start = tokio::time::Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(5),
            idle_timeout_drain(&clock, idle, drain, &peer_done, fut),
        )
        .await
        .expect("不应挂起");
        let elapsed = start.elapsed();

        assert_eq!(res, Err(IdleElapsed));
        assert_eq!(elapsed, drain);
    }

    #[tokio::test(start_paused = true)]
    async fn test_idle_timeout_drain_wakes_when_peer_sets_mid_wait() {
        let clock = Arc::new(IdleClock::new());
        let peer_done = Arc::new(PeerDone::new());
        let idle = Duration::from_secs(1800);
        let drain = Duration::from_secs(2);
        let (c2, p2) = (clock.clone(), peer_done.clone());
        // 对侧 5s 后结束: 先 touch 再 set, drain 从此刻起算
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            c2.touch();
            p2.set();
        });
        let fut = async {
            tokio::time::sleep(Duration::from_secs(1000)).await;
            42
        };
        let start = tokio::time::Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(60),
            idle_timeout_drain(&clock, idle, drain, &peer_done, fut),
        )
        .await
        .expect("对侧结束后应在 drain 内返回, 不应等到 idle");
        assert_eq!(res, Err(IdleElapsed));
        assert_eq!(start.elapsed(), Duration::from_secs(7));
    }

    #[tokio::test(start_paused = true)]
    async fn write_timeout_flattens_ok_inner_err_and_elapsed() {
        // 内层 Ok: 透传值
        let ok = write_timeout(Duration::from_secs(5), async { Ok::<u32, std::io::Error>(7) }).await;
        assert_eq!(ok.unwrap(), 7);

        // 内层 Err (非 TimedOut): 收敛为 io::Error, 不得误映射为超时
        let inner = write_timeout(Duration::from_secs(5), async {
            Err::<(), _>(std::io::Error::new(std::io::ErrorKind::BrokenPipe, "boom"))
        })
        .await;
        let inner = inner.unwrap_err();
        assert_ne!(inner.kind(), std::io::ErrorKind::TimedOut);
        assert!(inner.to_string().contains("boom"));

        // 超时: ErrorKind::TimedOut
        let timed_out = write_timeout(
            Duration::from_millis(50),
            async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                Ok::<(), std::io::Error>(())
            },
        )
        .await;
        assert_eq!(timed_out.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    #[tokio::test(start_paused = true)]
    async fn lock_write_timeout_enforces_deadline_when_mutex_held() {
        let mu = tokio::sync::Mutex::new(0u32);
        // 持锁不放: 锁等待耗尽 dur 预算 → TimedOut (闭包未执行)
        let held = mu.lock().await;
        let timed_out = lock_write_timeout(
            Duration::from_millis(50),
            &mu,
            |g| {
                Box::pin(async move {
                    *g += 1;
                    Ok::<(), std::io::Error>(())
                })
            },
        )
        .await;
        assert_eq!(timed_out.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        drop(held);
        // 释放锁后: 正常成功且闭包生效
        let ok = lock_write_timeout(
            Duration::from_secs(5),
            &mu,
            |g| {
                Box::pin(async move {
                    *g += 1;
                    Ok::<(), std::io::Error>(())
                })
            },
        )
        .await;
        assert!(ok.is_ok());
        assert_eq!(*mu.lock().await, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn idle_read_timeout_distinguishes_value_and_idle() {
        // dur 内完成 → Value
        let v = idle_read_timeout(Duration::from_secs(5), async { 42u32 }).await;
        assert_eq!(v, IdleOutcome::Value(42));
        // dur 到期 → Idle
        let idle = idle_read_timeout(
            Duration::from_millis(50),
            async {
                tokio::time::sleep(Duration::from_secs(10)).await;
                42u32
            },
        )
        .await;
        assert_eq!(idle, IdleOutcome::Idle);
    }
}
