// 协议内嵌时间同步.
//
// 旧版本 (v0.3.x) 用 NTP/HTTP 主动探测服务器拿时间, 但 Mirage 服务器
// 只听代理端口, 永远拿不到 → time_sync 100% 失败 + 探测流量本身就是
// 可识别指纹. 现在改为 v0.4 协议: 每条 pool 连接的 handshake 结束后,
// 服务端通过加密 channel 主动下发一帧 [0x01][version][u64 BE time],
// 客户端解出后写 TIME_OFFSET. 完全 0 外部依赖, 0 指纹.
//
// 实现: src/proxy/mirage_server.rs (server 端发) + src/proxy/pool.rs
// (client 端收 + 调本模块 set_offset_from_server_time).

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{LazyLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// 每服务器偏移表上限。多服务器客户端 (Urltest/Selector/Fallback) 的 server 数有限,
/// 超限时整体清空 (与 DNS 缓存同策略, 粗暴但有界)。
const MAX_SERVER_OFFSETS: usize = 512;

/// 时钟偏移存储 (P1-6 可注入测试接缝): 封装全局偏移 (秒, server_time = local_time
/// + offset) 与按服务器键 (host:port) 分区的偏移表。生产单例见 [`GLOBAL_TIME_STORE`]。
///
/// 单测可用 [`TimeOffsetStore::new()`] 建独立实例, 彻底避免并行测试互相污染全局表。
///
/// 分区表修的 bug: 全局偏移被 server A (+100s 偏差) 写大后, 时钟准的 server B 会拒收
/// B 的 auth token (>±60s 容差) 且永发不出 TIME_SYNC → B 被永久锁死。
/// 分区后 A 的偏移只影响 A 自己的 token 签名与校验。
pub(crate) struct TimeOffsetStore {
    global: AtomicI64,
    per_server: RwLock<HashMap<String, i64>>,
}

impl TimeOffsetStore {
    pub(crate) fn new() -> Self {
        Self {
            global: AtomicI64::new(0),
            per_server: RwLock::new(HashMap::new()),
        }
    }

    /// 当前生效的偏移 (秒): Some(key) 查分区表 (**未同步过的服务器一律从 0 偏移
    /// (本地时钟) 起步**, 绝不回落到全局偏移 —— 否则别的服务器的 offset 会投毒它);
    /// None 返回全局偏移。
    pub(crate) fn offset_for(&self, server_key: Option<&str>) -> i64 {
        match server_key {
            Some(key) => self
                .per_server
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .get(key)
                .copied()
                .unwrap_or(0),
            None => self.global.load(Ordering::Relaxed),
        }
    }

    /// 获取经过**指定服务器**偏移校正的当前 Unix 秒时间戳 (`local_now` 显式注入, 纯计算)。
    pub(crate) fn now_sec_at(&self, local_now: u64, server_key: Option<&str>) -> u64 {
        let offset = self.offset_for(server_key);
        (local_now as i64 + offset).max(0) as u64
    }

    /// 客户端从 server 收到 TIME_SYNC 帧后调用, 计算并存储 offset (`local_now` 显式注入)。
    /// 防御异常值: offset 绝对值 > 1 天视为攻击/异常, 拒绝.
    pub(crate) fn set_offset_from_server_time_at(
        &self,
        local_now: u64,
        server_key: Option<&str>,
        server_time: u64,
    ) {
        let local = local_now as i64;
        let offset = (server_time as i64) - local;

        if offset.abs() > 86400 {
            match server_key {
                Some(server_key) => tracing::warn!(
                    "TIME_SYNC[{server_key}]: server offset {}s > 1 day, ignoring (possible attack or system clock corrupt)",
                    offset
                ),
                None => tracing::warn!(
                    "TIME_SYNC: server offset {}s > 1 day, ignoring (possible attack or system clock corrupt)",
                    offset
                ),
            }
            return;
        }

        // 只在 |Δ| ≥ SIGNIFICANT_DELTA 时打 INFO. 系统时钟正常 jitter 通常 ≤ 1s,
        // 每条 WarmPool tunnel 建立就 flip ±1s 会淹没 log. 真正的时钟不同步 (NTP
        // 缺失 / VM 时钟漂移) 通常一次性纠 ≥ 3s, 用户需要看到.
        // ⚠️ TIME_SYNC 每条 pool 连接握手都跑一次 → 池频繁补货时"没变化/微抖动"两种情况
        // 会刷屏。它们无诊断价值 (Δ==0 啥也没变; <3s 是正常系统 jitter), 故降到 trace,
        // debug 级也清爽; 真时钟跳变 (≥3s, 值得关注) 仍走 INFO。
        const SIGNIFICANT_DELTA: i64 = 3;
        match server_key {
            None => {
                let old = self.global.swap(offset, Ordering::Relaxed);
                let delta = offset - old;
                if delta.abs() >= SIGNIFICANT_DELTA {
                    tracing::info!(
                        "TIME_SYNC: offset updated {}s -> {}s (delta {}s) from server's encrypted handshake",
                        old, offset, delta
                    );
                } else if delta != 0 {
                    tracing::trace!(
                        "TIME_SYNC: minor drift {}s -> {}s (delta {}s, < {}s threshold)",
                        old, offset, delta, SIGNIFICANT_DELTA
                    );
                } else {
                    tracing::trace!("TIME_SYNC: offset maintained at {}s", offset);
                }
            }
            Some(server_key) => {
                let mut map = self
                    .per_server
                    .write()
                    .unwrap_or_else(|e| e.into_inner());
                // 有界: 满表且是新键 → 整体清空再插 (与 DNS 缓存同策略)。
                if map.len() >= MAX_SERVER_OFFSETS && !map.contains_key(server_key) {
                    map.clear();
                }
                let old = map.insert(server_key.to_string(), offset);
                let delta = offset - old.unwrap_or(0);
                // 日志策略与全局版一致: |Δ| ≥ 3s 才 INFO (真时钟不同步), 其余 trace。
                if delta.abs() >= SIGNIFICANT_DELTA {
                    tracing::info!(
                        "TIME_SYNC[{server_key}]: offset updated {:?}s -> {}s (delta {}s) from server's encrypted handshake",
                        old, offset, delta
                    );
                } else if delta != 0 {
                    tracing::trace!(
                        "TIME_SYNC[{server_key}]: minor drift {:?}s -> {}s (delta {}s, < {}s threshold)",
                        old, offset, delta, SIGNIFICANT_DELTA
                    );
                } else {
                    tracing::trace!("TIME_SYNC[{server_key}]: offset maintained at {}s", offset);
                }
            }
        }
    }
}

/// 进程级全局时钟偏移单例 (生产路径)。测试请用独立 [`TimeOffsetStore::new()`] 实例。
static GLOBAL_TIME_STORE: LazyLock<TimeOffsetStore> = LazyLock::new(TimeOffsetStore::new);

/// 获取本地当前 Unix 秒时间戳 (纯本地时钟, 不加 TIME_OFFSET 校正)。
///
/// 服务端作为时间权威 (校验 session token、发送 TIME_SYNC 下发时间等) 时使用,
/// 避免同一进程内作为客户端出站时学到的 TIME_OFFSET 污染服务端的权威时间。
pub fn local_now_sec() -> u64 {
    // unwrap_or_default: 嵌入式/软路由开机未同步 NTP 时时钟可能 < UNIX_EPOCH,
    // 绝不在核心时间基准里 panic, 回落到 0。
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// 获取经过校正的当前 Unix 秒时间戳.
/// auth token、replay cache 等所有协议层时间运算都用这个, 不要直接
/// SystemTime::now() 否则会绕过同步.
pub fn now_sec() -> u64 {
    GLOBAL_TIME_STORE.now_sec_at(local_now_sec(), None)
}

/// 获取经过**指定服务器**偏移校正的当前 Unix 秒时间戳.
///
/// - `Some(key)`: 查每服务器分区表 (`TimeOffsetStore::per_server`); **未同步过的服务器一律从 0 偏移 (本地时钟) 起步**,
///   绝不回落到全局 TIME_OFFSET —— 否则别的服务器的 offset 会投毒它 (多服务器隔离的核心)。
/// - `None`: 回落旧版全局 TIME_OFFSET (等价 `now_sec()`), 保持单服务器/测试语义不变。
pub fn now_sec_for(server_key: Option<&str>) -> u64 {
    GLOBAL_TIME_STORE.now_sec_at(local_now_sec(), server_key)
}

/// 客户端从 server 收到 TIME_SYNC 帧后调用, 计算并存储 offset.
/// 防御异常值: offset 绝对值 > 1 天视为攻击/异常, 拒绝.
pub fn set_offset_from_server_time(server_time: u64) {
    GLOBAL_TIME_STORE.set_offset_from_server_time_at(local_now_sec(), None, server_time);
}

/// 同 [`set_offset_from_server_time`], 但把 offset 写入**指定服务器**的分区
/// (server_key = host:port)。防御/限频/有界策略与全局版完全一致。
pub fn set_offset_from_server_time_for(server_key: &str, server_time: u64) {
    GLOBAL_TIME_STORE.set_offset_from_server_time_at(local_now_sec(), Some(server_key), server_time);
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    // 全局偏移 (GLOBAL_TIME_STORE.global) 是 process-global atomic, 并行测试会互相覆盖.
    // 拿 Mutex 串行化, 每个测试运行期间独占 atomic.
    pub(crate) static TEST_LOCK: Mutex<()> = Mutex::new(());

    fn local_now() -> u64 {
        local_now_sec()
    }

    pub(crate) fn reset_offset() {
        GLOBAL_TIME_STORE.global.store(0, Ordering::Relaxed);
    }

    /// 清空每服务器偏移表 (测试隔离用: 该表是进程全局的)。
    fn reset_server_offsets() {
        GLOBAL_TIME_STORE
            .per_server
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// 测完工后还原, 避免污染下一个测试 (即便它在隔壁文件).
    pub(crate) struct OffsetGuard;
    impl Drop for OffsetGuard {
        fn drop(&mut self) {
            GLOBAL_TIME_STORE.global.store(0, Ordering::Relaxed);
        }
    }

    #[test]
    fn local_now_sec_ignores_offset() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();

        let local_before = local_now_sec();
        set_offset_from_server_time(local_before + 100);

        let local_after = local_now_sec();
        // 两次读本地时钟可能跨秒边界, 容 1s; 关键是没被 +100 的 offset 带走。
        assert!(local_after - local_before <= 1, "local_now_sec 不应受 offset 影响");
        assert!((99..=101).contains(&(now_sec() as i64 - local_after as i64)));
    }

    #[test]
    fn positive_offset_accepted() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();

        let local = local_now();
        set_offset_from_server_time(local + 5);

        let diff = now_sec() as i64 - local_now() as i64;
        assert!((4..=6).contains(&diff), "expected ~5s offset, got {}", diff);
    }

    #[test]
    fn negative_offset_accepted() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();

        let local = local_now();
        set_offset_from_server_time(local - 5);

        let diff = now_sec() as i64 - local_now() as i64;
        assert!((-6..=-4).contains(&diff), "expected ~-5s offset, got {}", diff);
    }

    #[test]
    fn excessive_positive_offset_rejected() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();

        let local = local_now();
        // > 1 day (86400s) → 被防御逻辑拒绝, offset 应保持 0
        set_offset_from_server_time(local + 86401);

        let diff = now_sec() as i64 - local_now() as i64;
        assert!(diff.abs() <= 1, "offset should stay near 0 (rejected), got {}", diff);
    }

    #[test]
    fn excessive_negative_offset_rejected() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();

        let local = local_now();
        set_offset_from_server_time(local - 86401);

        let diff = now_sec() as i64 - local_now() as i64;
        assert!(diff.abs() <= 1, "offset should stay near 0 (rejected), got {}", diff);
    }

    #[test]
    fn boundary_86400_accepted() {
        // 边界值: offset == 86400 (exactly 1 day) 应该接受 (代码用 > 而非 >=)
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();

        let local = local_now();
        set_offset_from_server_time(local + 86400);

        let diff = now_sec() as i64 - local_now() as i64;
        assert!((86399..=86401).contains(&diff),
                "boundary 86400 should be accepted, got {}", diff);
    }

    #[test]
    fn offset_overwrites_previous() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();

        let local = local_now();
        set_offset_from_server_time(local + 10);
        // 第二次同步应该覆盖第一次, 不是累加
        set_offset_from_server_time(local + 20);

        let diff = now_sec() as i64 - local_now() as i64;
        assert!((19..=21).contains(&diff),
                "expected ~20s after overwrite, got {}", diff);
    }

    #[test]
    fn rejected_offset_preserves_previous_valid() {
        // 已经同步到 +5s, 然后收到一个异常值 (>1 day), 应保留 +5s 不被冲掉
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();

        let local = local_now();
        set_offset_from_server_time(local + 5);
        set_offset_from_server_time(local + 200_000); // rejected

        let diff = now_sec() as i64 - local_now() as i64;
        assert!((4..=6).contains(&diff),
                "rejected offset must not clobber prior valid +5s, got {}", diff);
    }

    #[test]
    fn per_server_offset_does_not_poison_other_servers() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();
        reset_server_offsets();

        let local = local_now();
        // server-a 时钟快 100s, 同步后只应影响 server-a 自己。
        set_offset_from_server_time_for("server-a:443", local + 100);

        let diff_a = now_sec_for(Some("server-a:443")) as i64 - local_now() as i64;
        assert!((99..=101).contains(&diff_a),
                "server-a 应反映 +100s offset, got {}", diff_a);

        // server-b 从未同步 → 必须从本地时钟 (0 偏移) 起步, 绝不被 A 的 +100s 投毒。
        let diff_b = now_sec_for(Some("server-b:443")) as i64 - local_now() as i64;
        assert!(diff_b.abs() <= 1,
                "未知 server-b 不得被 server-a 的 offset 污染, got {}", diff_b);

        // 全局 now_sec (None) 仍不受每服务器表影响。
        let diff_global = now_sec() as i64 - local_now() as i64;
        assert!(diff_global.abs() <= 1, "全局 offset 应保持 0, got {}", diff_global);

        reset_server_offsets();
    }

    #[test]
    fn per_server_rejected_offset_preserves_prior_valid() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();
        reset_server_offsets();

        let local = local_now();
        set_offset_from_server_time_for("s:443", local + 5);
        set_offset_from_server_time_for("s:443", local + 200_000); // > 1 day, rejected

        let diff = now_sec_for(Some("s:443")) as i64 - local_now() as i64;
        assert!((4..=6).contains(&diff),
                "rejected offset must not clobber prior valid +5s for this server, got {}", diff);

        reset_server_offsets();
    }

    #[test]
    fn per_server_table_stays_bounded() {
        let _g = TEST_LOCK.lock().unwrap();
        let _restore = OffsetGuard;
        reset_offset();
        reset_server_offsets();

        let local = local_now();
        // 灌满 MAX_SERVER_OFFSETS 个不同键。
        for i in 0..MAX_SERVER_OFFSETS {
            set_offset_from_server_time_for(&format!("host{i}.example.com:443"), local);
        }
        assert_eq!(GLOBAL_TIME_STORE.per_server.read().unwrap().len(), MAX_SERVER_OFFSETS);

        // 重设已有键: 不得触发清空 (contains_key 分支)。
        set_offset_from_server_time_for("host0.example.com:443", local + 1);
        assert_eq!(GLOBAL_TIME_STORE.per_server.read().unwrap().len(), MAX_SERVER_OFFSETS);

        // 新键 + 满表: 整体清空后再插, 表仍有界。
        set_offset_from_server_time_for("host-new.example.com:443", local);
        let len = GLOBAL_TIME_STORE.per_server.read().unwrap().len();
        assert!(len <= MAX_SERVER_OFFSETS, "表必须有界, got {len}");

        reset_server_offsets();
    }

    // ── P1-6: 基于独立 TimeOffsetStore 实例的隔离单测 (完全不碰 GLOBAL_TIME_STORE) ──

    #[test]
    fn store_instance_multi_server_isolation() {
        let store = TimeOffsetStore::new();
        let local = 1_000_000u64;
        // server-a 时钟快 100s, 同步后只应影响 server-a 自己。
        store.set_offset_from_server_time_at(local, Some("server-a:443"), local + 100);

        assert_eq!(store.offset_for(Some("server-a:443")), 100);
        // server-b 从未同步 → 必须从 0 偏移起步, 绝不被 A 的 +100s 投毒。
        assert_eq!(store.offset_for(Some("server-b:443")), 0);
        // 全局偏移不受分区表影响。
        assert_eq!(store.offset_for(None), 0);

        assert_eq!(store.now_sec_at(local, Some("server-a:443")), local + 100);
        assert_eq!(store.now_sec_at(local, Some("server-b:443")), local);
        assert_eq!(store.now_sec_at(local, None), local);
    }

    #[test]
    fn store_instance_rejects_excessive_offset() {
        let store = TimeOffsetStore::new();
        let local = 1_000_000u64;
        // > 1 day (86400s) → 拒绝, 全局与分区偏移都保持 0。
        store.set_offset_from_server_time_at(local, None, local + 86401);
        assert_eq!(store.offset_for(None), 0);
        store.set_offset_from_server_time_at(local, Some("s:443"), local - 86401);
        assert_eq!(store.offset_for(Some("s:443")), 0);
        // 边界值: offset == 86400 (恰好 1 天) 应接受 (代码用 > 而非 >=)。
        store.set_offset_from_server_time_at(local, None, local + 86400);
        assert_eq!(store.offset_for(None), 86400);
        // 被拒的异常值不得冲掉先前的有效值。
        store.set_offset_from_server_time_at(local, Some("s:443"), local + 5);
        store.set_offset_from_server_time_at(local, Some("s:443"), local + 200_000);
        assert_eq!(store.offset_for(Some("s:443")), 5);
    }

    #[test]
    fn store_instance_table_stays_bounded() {
        let store = TimeOffsetStore::new();
        let local = 1_000_000u64;
        // 灌满 MAX_SERVER_OFFSETS 个不同键。
        for i in 0..MAX_SERVER_OFFSETS {
            store.set_offset_from_server_time_at(
                local,
                Some(&format!("host{i}.example.com:443")),
                local,
            );
        }
        assert_eq!(store.per_server.read().unwrap().len(), MAX_SERVER_OFFSETS);

        // 重设已有键: 不得触发清空 (contains_key 分支)。
        store.set_offset_from_server_time_at(local, Some("host0.example.com:443"), local + 1);
        assert_eq!(store.per_server.read().unwrap().len(), MAX_SERVER_OFFSETS);

        // 新键 + 满表: 整体清空后再插, 表仍有界。
        store.set_offset_from_server_time_at(local, Some("host-new.example.com:443"), local);
        let len = store.per_server.read().unwrap().len();
        assert!(len <= MAX_SERVER_OFFSETS, "表必须有界, got {len}");
    }
}
