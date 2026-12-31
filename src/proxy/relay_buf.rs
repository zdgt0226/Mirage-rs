//! 阶梯式 relay 缓冲 (N-1): 初始 16KB, 连续满读后升至 64KB; 低内存模式
//! (`tuning.low_memory`) 封顶 16KB 不扩容。
//!
//! 动机: relay 循环原先每连接固定 `vec![0u8; 65536]` —— 对短连接/小传输
//! (多数连接: 绝大多数连接传输量 < 64KB) 而言, 64KB 分配后即丢弃, 低内存/
//! 高并发场景浪费; 但纯 16KB 又牺牲大传输吞吐 (贪婪 try_read 收割窗口缩 4 倍,
//! 单 send_data 合成的帧变小)。阶梯式: 先 16KB, 内核确实有足量数据 (连续满读)
//! 再升 64KB —— 小连接保持小, 大连接长大, 两全。
//!
//! 用法: `let mut buf = TieredBuf::new();` 之后与 `Vec<u8>` 一样用
//! (`buf[..n]` / `buf.len()` / `read(&mut buf)` 经 Deref 自动适配), 每次读完
//! 调 [`TieredBuf::note_read`] 记录读到的字节数即可驱动扩容。

/// 初始容量: 16KB。
pub const RELAY_BUF_INITIAL: usize = 16 * 1024;
/// 容量上限: 64KB (与原固定缓冲一致, 大传输吞吐不回退)。
pub const RELAY_BUF_MAX: usize = 64 * 1024;
/// 连续满读多少次后扩容 (单次偶发满读不升, 避免误判)。
const FULL_READS_TO_GROW: u8 = 2;

/// 阶梯自适应 relay 缓冲。Deref 到 `[u8]`, 既有 `buf[..n]` / `buf.len()` /
/// `read(&mut buf)` 调用点无需改动; 每次读完成后调 [`TieredBuf::note_read`]。
pub struct TieredBuf {
    buf: Vec<u8>,
    max: usize,
    consecutive_full: u8,
}

impl TieredBuf {
    /// 默认阶梯档: 初始 16KB, 上限 64KB; 低内存模式 (`tuning.low_memory`) 上限
    /// 锁在 16KB (不扩容)。每连接一个, 全局开关只在建缓冲时读一次。
    pub fn new() -> Self {
        let max = if crate::config::low_memory() {
            RELAY_BUF_INITIAL
        } else {
            RELAY_BUF_MAX
        };
        Self::with_max(max)
    }

    /// 指定上限创建 (单元测试/特殊场景用): 初始容量 = min(RELAY_BUF_INITIAL, max)。
    pub fn with_max(max: usize) -> Self {
        let initial = RELAY_BUF_INITIAL.min(max.max(1));
        Self {
            buf: vec![0u8; initial],
            max: max.max(initial),
            consecutive_full: 0,
        }
    }

    /// 当前可用容量 (== `len()`)。
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// 是否为空 (clippy::len_without_is_empty 配套)。
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// 每次读完 `n` 字节后调用: 当前缓冲被**连续** `FULL_READS_TO_GROW` 次读满
    /// 且未达上限时, 扩容到 `max`。部分读 (n < len) 重置连续计数。
    pub fn note_read(&mut self, n: usize) {
        if n == self.buf.len() {
            self.consecutive_full = self.consecutive_full.saturating_add(1);
            if self.consecutive_full >= FULL_READS_TO_GROW && self.buf.len() < self.max {
                self.buf.resize(self.max, 0);
                self.consecutive_full = 0;
            }
        } else {
            self.consecutive_full = 0;
        }
    }
}

impl Default for TieredBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl std::ops::Deref for TieredBuf {
    type Target = [u8];
    fn deref(&self) -> &Self::Target {
        &self.buf
    }
}

impl std::ops::DerefMut for TieredBuf {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_at_16kb() {
        let b = TieredBuf::with_max(RELAY_BUF_MAX);
        assert_eq!(b.len(), RELAY_BUF_INITIAL);
        assert_eq!(b.len(), 16_384);
        // 默认档 (低内存全局默认关) 同样以 16KB 起步
        assert_eq!(TieredBuf::new().len(), RELAY_BUF_INITIAL);
    }

    #[test]
    fn partial_read_never_grows() {
        let mut b = TieredBuf::with_max(RELAY_BUF_MAX);
        b.note_read(100);
        b.note_read(100);
        b.note_read(RELAY_BUF_INITIAL - 1); // 差 1 字节不满读
        assert_eq!(b.len(), RELAY_BUF_INITIAL, "非满读不得扩容");
    }

    #[test]
    fn two_consecutive_full_reads_grow_to_64kb() {
        let mut b = TieredBuf::with_max(RELAY_BUF_MAX);
        b.note_read(RELAY_BUF_INITIAL); // 第 1 次满读: 暂不扩 (需连续)
        assert_eq!(b.len(), RELAY_BUF_INITIAL);
        b.note_read(RELAY_BUF_INITIAL); // 第 2 次连续满读: 扩容
        assert_eq!(b.len(), RELAY_BUF_MAX);
        assert_eq!(b.len(), 65_536);
    }

    #[test]
    fn capped_at_max_never_grows_further() {
        let mut b = TieredBuf::with_max(RELAY_BUF_MAX);
        for _ in 0..10 {
            b.note_read(b.len());
        }
        assert_eq!(b.len(), RELAY_BUF_MAX, "封顶后不得再扩容");
    }

    #[test]
    fn low_memory_cap_stays_16kb() {
        // 低内存档: 上限锁 16KB —— 连续满读也不扩容。
        let mut b = TieredBuf::with_max(RELAY_BUF_INITIAL);
        for _ in 0..5 {
            b.note_read(RELAY_BUF_INITIAL);
        }
        assert_eq!(b.len(), RELAY_BUF_INITIAL);
    }

    #[test]
    fn full_read_counter_resets_on_partial() {
        let mut b = TieredBuf::with_max(RELAY_BUF_MAX);
        b.note_read(RELAY_BUF_INITIAL); // 满读 1 次
        b.note_read(10); // 部分读 → 计数清零
        b.note_read(RELAY_BUF_INITIAL); // 满读 (连续第 1 次)
        assert_eq!(b.len(), RELAY_BUF_INITIAL, "部分读必须重置连续计数");
        b.note_read(RELAY_BUF_INITIAL); // 连续第 2 次满读 → 扩容
        assert_eq!(b.len(), RELAY_BUF_MAX);
    }

    #[test]
    fn deref_gives_slice_access() {
        let mut b = TieredBuf::with_max(RELAY_BUF_MAX);
        for x in b.iter_mut() {
            *x = 7u8; // DerefMut → 切片方法可用
        }
        assert_eq!(b[0], 7);
        assert_eq!(b.len(), 16_384);
    }
}
