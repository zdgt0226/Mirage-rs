//! Brutal CC per-socket setup helper.
//!
//! TCP_CONGESTION 是 per-socket per-direction 的内核机制 — setsockopt 只控
//! 制这个 socket 的"发送方向". 代理场景里:
//!
//!   - 服务端在 accept 的 socket 上设 brutal → 控制 server→client 速率
//!     (即客户端的下载速度, 大多数代理用户最关心的方向)
//!   - 客户端在 outbound socket 上设 brutal → 控制 client→server 速率
//!     (上传速度)
//!
//! 两端各自管自己, 无需任何协议层协商. 一端没装 tcp_brutal 内核模块
//! 只影响这一端的发送方向, 自动回退到 BBR/Cubic, 不影响对端.
//!
//! 当前 helper 只做静态 setsockopt; 客户端的动态速率调节 (基于 BPF RTT
//! 反馈) 仍在 src/proxy/pool.rs 里独立维护.

#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
#[cfg(target_os = "linux")]
use std::time::Duration;

// 自适应回落参数. 服务端默认启用 brutal, 但部分链路 (国内访问跨洲 CDN 等)
// 实际丢包率高, brutal 死磕设定速率会引爆重传, 净吞吐反不如 BBR. 设计:
// 每条 brutal-enabled 连接起一个 monitor task, 周期性读 TCP_INFO, 重传率
// 超阈值 → setsockopt TCP_CONGESTION=bbr 切回, 让 kernel 自适应.
#[cfg(target_os = "linux")]
const MONITOR_INTERVAL: Duration = Duration::from_secs(10);
#[cfg(target_os = "linux")]
const MIN_SEGS_PER_WINDOW: u32 = 500;        // 不到 500 包不评估 (流量太少噪声大)
#[cfg(target_os = "linux")]
const RETRANS_THRESHOLD_PCT: f64 = 5.0;      // 单窗口 retrans 比 > 5% 判定不适合
#[cfg(target_os = "linux")]
const MAX_MONITOR_CHECKS: usize = 18;        // 3 分钟 (18 × 10s) 后停止监测
#[cfg(target_os = "linux")]
const STABLE_OK_CHECKS: usize = 6;           // 连续 6 个窗口正常即认定该链路稳定

/// 仅在 LISTENER fd 上设 TCP_CONGESTION = "brutal", accept 出来的子 socket
/// 自动继承算法名. 这样子 socket 从 SYN-ACK 起就是 brutal, kernel pacing
/// 状态干净, 避免中途从 BBR/cubic 切换到 brutal 时 pacing 状态过渡不一致
/// 导致的吞吐塌方 (alpha.5/alpha.6 的根因, 跟 Python POC 实测对比发现).
///
/// 必须在 bind 后, 第一次 accept 前调用一次.
#[cfg(target_os = "linux")]
pub fn set_brutal_on_listener(fd: i32) {
    static CC_WARNED: AtomicBool = AtomicBool::new(false);
    unsafe {
        let brutal = b"brutal\0";
        let ret = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            brutal.as_ptr() as *const libc::c_void,
            7,
        );
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if !CC_WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "brutal CC unavailable on listener ({}). Install tcp-brutal kernel module \
                     or remove brutal_rate_mbps from config.",
                    err
                );
            }
        } else {
            tracing::info!("Brutal CC pre-set on listener fd={} (will be inherited by accepted sockets)", fd);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn set_brutal_on_listener(_fd: i32) {}

/// tcp-brutal 内核模块版本 (getsockopt TCP_BRUTAL_VERSION=23302 → major<<16|minor<<8|patch)。
/// 全局探测一次并缓存。返回 0 = 探测失败 / v1 模块无此 getsockopt (即无 groups 支持)。
#[cfg(target_os = "linux")]
fn brutal_module_version(fd: i32) -> u32 {
    static VER: AtomicU32 = AtomicU32::new(u32::MAX);
    const TCP_BRUTAL_VERSION: libc::c_int = 23302;
    let cached = VER.load(Ordering::Relaxed);
    if cached != u32::MAX {
        return cached;
    }
    let mut v: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_BRUTAL_VERSION,
            &mut v as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if r == 0 {
        VER.store(v, Ordering::Relaxed); // 只缓存成功探测的真实版本
        v
    } else {
        // 多模型审计 (sonnet P3): **不缓存失败**。首条 accept 连接可能 CC 尚未 install →
        // getsockopt(23302) 落到 tcp_prot 返 -ENOPROTOOPT 的瞬时失败; 若把它永久缓存成 0,
        // 会把真 2.0 模块误钉成 v1, 整进程静默退回 per-socket (重现 N× 超发)。留 u32::MAX 让
        // 下条连接重探; 真 v1 模块每连接各失败一次 (µs 级可忽略), 但绝不把 v2 误判成 v1。
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                "brutal version probe failed (getsockopt TCP_BRUTAL_VERSION), treating this connection as v1 per-socket, \
                 subsequent connections will retry. Normal if module is indeed v1; if v2.0, this connection will not be grouped."
            );
        }
        0 // 本次按 v1 处理, 不写缓存
    }
}

/// 客户端身份与速率 → brutal group_id (源 IP 与速率联合 hash, 非零)。tcp-brutal 2.0: 同 group_id 的连接
/// **共享一个总速率**, 故服务端把一个客户端的所有连接归一组 → 该客户端下载总量 = brutal_rate
/// (而非每连接各 rate 并发聚合 N× 超发)。见 tcp-brutal 2.0 README「groups」。
///
/// ⚠️ **跨入站隔离 (P3)**: group_id 同时哈希 `(ip, rate_bytes_per_sec)`。服务端若配多个入站且
/// `brutal_rate_mbps` 不同, 同一客户端 IP 同时连不同入站时归入不同 group, 避免后设的 rate
/// 覆盖整组导致速率串扰; 同速率的入站仍归一组, 保持"每客户端下载总量 = brutal_rate"语义。
///
/// ⚠️ **已知取舍 (多模型审计 sonnet P2)**: 握手前只有源 IP 可用作身份。CGNAT / 校园-办公 NAT 下
/// 多个互不相关的真实客户端共享同一出口 IP 会被并入**同一 group**, 聚合总量被压到单份 `brutal_rate`
/// 配额。这是"用 IP 近似身份"的固有代价, 非 bug —— Mirage 服务端 brutal_rate 本就是全局单值 (非
/// 每客户端配置), 且 brutal 定位是好链路性能腿; 真需按真实身份分组须移到握手后按 token 分, 当前不做。
pub fn group_id_for(ip: std::net::IpAddr, rate_bytes_per_sec: u64) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    ip.hash(&mut h);
    rate_bytes_per_sec.hash(&mut h);
    let id = h.finish();
    if id == 0 { 1 } else { id } // group_id 必须非零 (0 = per-socket v1 语义)
}

/// 在已 accept 的 TCP socket 上只设 TCP_BRUTAL_PARAMS (速率 + cwnd_gain [+ group_id]).
/// 不再重设 TCP_CONGESTION — 算法名通过 listener 继承.
///
/// `rate_bytes_per_sec` = config 里 `brutal_rate_mbps * 125_000`.
/// `group_id`: 非零且内核模块 ≥ 2.0 时, 把本连接并入该 group (同组共享一个总速率); 0 或
/// v1 模块 → per-socket 速率 (老行为, 发 12B v1 struct)。服务端传 [`group_id_for`] 按客户端
/// 分组; 客户端出站传 0。
#[cfg(target_os = "linux")]
pub fn set_brutal_rate(fd: i32, rate_bytes_per_sec: u64, group_id: u64) {
    static PARAMS_WARNED: AtomicBool = AtomicBool::new(false);
    unsafe {
        const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
        // v2 struct (20B packed): 内核 `u64 rate; u32 cwnd_gain; u64 group_id;` __packed。
        // v1 模块只认前 12B (BRUTAL_PARAMS_V1_SIZE = offsetof(group_id)); 按版本裁 setsockopt len。
        #[repr(C, packed)]
        struct BrutalParams {
            rate: u64,
            cwnd_gain: u32,
            group_id: u64,
        }
        const BRUTAL_PARAMS_V1_SIZE: usize = 12; // = offsetof(group_id): rate(8)+cwnd_gain(4)
        // X10 编码: 15 = 1.5× BDP. 跟 Python POC 一致 (实测吞吐显著高于 20).
        const CWND_GAIN_X10: u32 = 15;

        // group 仅在内核模块 ≥ 2.0 且给了非零 group_id 时启用; 否则回落 v1 per-socket (12B)。
        let use_group = group_id != 0 && brutal_module_version(fd) >= 0x0002_0000;
        let params = BrutalParams {
            rate: rate_bytes_per_sec,
            cwnd_gain: CWND_GAIN_X10,
            group_id,
        };
        let len = if use_group {
            std::mem::size_of::<BrutalParams>()
        } else {
            BRUTAL_PARAMS_V1_SIZE
        };
        let pret = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            &params as *const _ as *const libc::c_void,
            len as libc::socklen_t,
        );
        if pret < 0 {
            let err = std::io::Error::last_os_error();
            if !PARAMS_WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "brutal TCP_BRUTAL_PARAMS failed ({}). Possible tcp-brutal \
                     module version mismatch.",
                    err
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn set_brutal_rate(_fd: i32, _rate_bytes_per_sec: u64, _group_id: u64) {}

/// 给已建立的 TCP socket 应用 Brutal CC + 速率.
///
/// `rate_bytes_per_sec` = config 里 `brutal_rate_mbps * 125_000`.
///
/// 失败 (内核模块没装等) 仅 WARN 一次 (per-process), socket 仍可用
/// (内核自动回退到默认 CC). 不返回错误是故意的 — Brutal 是优化项不是必需项.
///
/// 注: 服务端入站建议改用 set_brutal_on_listener + set_brutal_rate 组合,
/// 避免中途从默认 CC 切换到 brutal 导致 kernel pacing 状态过渡问题.
/// 本函数仅给客户端出站 (pool.rs) 用 — 客户端 outbound 是主动 connect,
/// 没有可继承的 listener, 只能在 connect 后 apply.
#[cfg(target_os = "linux")]
pub fn apply_brutal(fd: i32, rate_bytes_per_sec: u64) {
    static CC_WARNED: AtomicBool = AtomicBool::new(false);
    static PARAMS_WARNED: AtomicBool = AtomicBool::new(false);

    unsafe {
        // 1. TCP_CONGESTION = "brutal"
        let brutal = b"brutal\0";
        let ret = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            brutal.as_ptr() as *const libc::c_void,
            7,
        );
        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if !CC_WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "brutal CC unavailable ({}). Install hysteria-tcp-brutal-dkms \
                     or remove brutal_rate_mbps from config.",
                    err
                );
            }
            return;
        }

        // 2. TCP_BRUTAL_PARAMS — 注意两件事:
        //
        // (a) 常量值 = 23301, 不是 23. 23 是 Linux 标准 TCP_FASTOPEN, 内核协议
        //     栈会先吃掉这个 opt, 我们的 brutal 模块根本看不到. TCP_FASTOPEN
        //     在 ESTABLISHED 状态下直接返 -EINVAL → 之前 v0.x 的 brutal CC
        //     全部 100% 静默失败. apernet/tcp-brutal 官方源码定义为 23301
        //     以避开冲突. 实测验证 https://github.com/apernet/tcp-brutal.
        //
        // (b) struct 必须 #[repr(C, packed)] (12 字节, 不是 16). 内核源码
        //     struct brutal_params { u64 rate; u32 cwnd_gain; } __packed;
        //     sizeof = 12. 我们这边 Rust 也要 packed 才完全对齐. 之前
        //     v0.4.1-alpha.1 把 packed 去掉是基于第三方分析的误判, 实测
        //     拿 brutal.c 上游源码确认内核确实 __packed.
        const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
        #[repr(C, packed)]
        struct BrutalParams {
            rate: u64,
            cwnd_gain: u32,
        }
        // X10 编码: 15 = 1.5× BDP. 跟 Python POC 对齐 (实测吞吐显著优于 20).
        // 之前 alpha.5 改成 20 是基于 "apernet 默认 20" 误判, 实测 POC=15 更快.
        const CWND_GAIN_X10: u32 = 15;
        let params = BrutalParams {
            rate: rate_bytes_per_sec,
            cwnd_gain: CWND_GAIN_X10,
        };
        let pret = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_BRUTAL_PARAMS,
            &params as *const _ as *const libc::c_void,
            std::mem::size_of::<BrutalParams>() as libc::socklen_t,
        );
        if pret < 0 {
            let err = std::io::Error::last_os_error();
            if !PARAMS_WARNED.swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    "brutal TCP_BRUTAL_PARAMS failed ({}). Possible tcp-brutal \
                     module version mismatch.",
                    err
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn apply_brutal(_fd: i32, _rate_bytes_per_sec: u64) {}

// ── 自适应回落 ──────────────────────────────────────────────────────

// libc 0.2.186 的 tcp_info 只到 tcpi_total_retrans (2.6.27 时代字段).
// 我们要 tcpi_segs_out 来算 retrans 率, 自定义完整 struct (匹配 Linux
// 上游 include/uapi/linux/tcp.h, 是 append-only ABI 稳定). 不引新依赖.
// kernel 返回长度小于本 struct 时尾部字段保留 0, 老内核场景下 segs_out=0
// 自然就跳过判断 (MIN_SEGS_PER_WINDOW 检查兜底), 安全降级.
#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct TcpInfoExt {
    state: u8,
    ca_state: u8,
    retransmits: u8,
    probes: u8,
    backoff: u8,
    options: u8,
    wscale: u8,
    delivery_flags: u8,
    rto: u32,
    ato: u32,
    snd_mss: u32,
    rcv_mss: u32,
    unacked: u32,
    sacked: u32,
    lost: u32,
    retrans: u32,
    fackets: u32,
    last_data_sent: u32,
    last_ack_sent: u32,
    last_data_recv: u32,
    last_ack_recv: u32,
    pmtu: u32,
    rcv_ssthresh: u32,
    rtt: u32,
    rttvar: u32,
    snd_ssthresh: u32,
    snd_cwnd: u32,
    advmss: u32,
    reordering: u32,
    rcv_rtt: u32,
    rcv_space: u32,
    total_retrans: u32,
    // Linux 3.15+ extensions
    pacing_rate: u64,
    max_pacing_rate: u64,
    bytes_acked: u64,
    bytes_received: u64,
    segs_out: u32,
    segs_in: u32,
}

#[cfg(target_os = "linux")]
fn get_tcp_info(fd: i32) -> std::io::Result<TcpInfoExt> {
    let mut info = TcpInfoExt::default();
    let mut len: libc::socklen_t = std::mem::size_of::<TcpInfoExt>() as _;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            &mut info as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(info)
    }
}

#[cfg(target_os = "linux")]
fn get_socket_cookie(fd: i32) -> std::io::Result<u64> {
    let mut cookie: u64 = 0;
    let mut len: libc::socklen_t = std::mem::size_of::<u64>() as _;
    let ret = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_COOKIE,
            &mut cookie as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(cookie)
    }
}

#[cfg(target_os = "linux")]
fn switch_to_bbr(fd: i32) -> std::io::Result<()> {
    let bbr = b"bbr\0";
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_CONGESTION,
            bbr.as_ptr() as *const libc::c_void,
            4,
        )
    };
    if ret < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// 监测 brutal-enabled 连接的 retrans 率, 超阈值自动 setsockopt 切回 BBR.
///
/// 用 SO_COOKIE 防 fd 复用错认 (socket 被回收后内核可能复用同一 fd 给新连接,
/// 仅靠 fd 监测会误操作无关 socket). cookie 不变才继续判断.
///
/// 连续 STABLE_OK_CHECKS 个窗口正常 (1 分钟) 或 MAX_MONITOR_CHECKS 次后停止,
/// 避免长连接永远轮询.
#[cfg(target_os = "linux")]
pub fn spawn_fallback_monitor(fd: i32) {
    let initial_cookie = match get_socket_cookie(fd) {
        Ok(c) => c,
        Err(_) => return, // 拿不到 cookie 就放弃监测 (内核太旧 / fd 已无效)
    };

    tokio::spawn(async move {
        let mut prev_retrans: u32 = 0;
        let mut prev_segs: u32 = 0;
        let mut consecutive_ok: usize = 0;
        let mut first_sample = true;

        for _check_idx in 0..MAX_MONITOR_CHECKS {
            tokio::time::sleep(MONITOR_INTERVAL).await;

            // 防 fd 复用: cookie 变了说明原 socket 已死, 新 fd 不归我们管.
            match get_socket_cookie(fd) {
                Ok(c) if c == initial_cookie => {}
                _ => return,
            }

            let info = match get_tcp_info(fd) {
                Ok(i) => i,
                Err(_) => return, // socket 关闭
            };

            let cur_retrans = info.total_retrans;
            let cur_segs = info.segs_out;

            if first_sample {
                prev_retrans = cur_retrans;
                prev_segs = cur_segs;
                first_sample = false;
                continue;
            }

            let delta_retrans = cur_retrans.saturating_sub(prev_retrans);
            let delta_segs = cur_segs.saturating_sub(prev_segs);
            prev_retrans = cur_retrans;
            prev_segs = cur_segs;

            // 流量不够无法判断
            if delta_segs < MIN_SEGS_PER_WINDOW {
                continue;
            }

            let retrans_pct = (delta_retrans as f64 / delta_segs as f64) * 100.0;

            if retrans_pct > RETRANS_THRESHOLD_PCT {
                // 不适合 brutal — 切回 BBR
                match switch_to_bbr(fd) {
                    Ok(_) => tracing::warn!(
                        "Brutal CC unsuitable for this link (fd={}, retrans {:.1}% in 10s window). \
                         Auto-fallback to BBR.",
                        fd, retrans_pct
                    ),
                    Err(e) => tracing::warn!(
                        "Brutal CC retrans high ({:.1}%) but BBR fallback failed: {}",
                        retrans_pct, e
                    ),
                }
                return;
            }

            consecutive_ok += 1;
            if consecutive_ok >= STABLE_OK_CHECKS {
                // 链路稳定, 不必再监测
                tracing::debug!(
                    "Brutal CC stable on fd={} ({} OK windows), stopping monitor",
                    fd, consecutive_ok
                );
                return;
            }
        }
    });
}

#[cfg(not(target_os = "linux"))]
pub fn spawn_fallback_monitor(_fd: i32) {}

/// Brutal 动态调速决策 (P3.1): 从一次采样窗口的 TCP 指标算出新目标速率。
///
/// **纯函数**, 无 IO/锁/syscall —— 好单测。判据 (与内联旧逻辑逐字一致):
/// - `rtt_ms == 0`: 无有效样本 → None (不调)。
/// - 拥塞 (rtt > 1.5×base **或** 真实丢包率 > 1%): 回退到实测 BDP (`cwnd×MSS / rtt`),
///   下限 `base_rate/10`。
/// - 未拥塞: 向配置速率恢复 (`current×1.1`)。
/// - 一律不超过 `base_rate`。
/// - 仅当相对当前变化 > 5% 才返回 Some(新速率), 否则 None (免抖动式频繁改)。
///
/// `delta_segs`/`delta_retrans` 是相邻窗口的增量; `delta_segs<=0` 时丢包率取 0 (防除零)。
pub fn decide_brutal_rate(
    rtt_ms: u32,
    base_rtt_ms: u64,
    cwnd_pkts: u64,
    delta_retrans: i64,
    delta_segs: i64,
    base_rate: u64,
    current_rate: u64,
) -> Option<u64> {
    const MSS_BYTES: f64 = 1440.0;
    if rtt_ms == 0 {
        return None;
    }
    // 真实丢包率 (增量重传 / 增量发送段); delta_segs<=0 时取 0 防除零。
    let loss_rate = if delta_segs > 0 {
        delta_retrans as f64 / delta_segs as f64
    } else {
        0.0
    };
    let mut dynamic_rate = if rtt_ms > (base_rtt_ms as f64 * 1.5) as u32 || loss_rate > 0.01 {
        // 拥塞: 回退到实测 BDP, 下限 base_rate/10。
        let estimated_bdp = (cwnd_pkts as f64 * MSS_BYTES) / (rtt_ms as f64 / 1000.0);
        (estimated_bdp as u64).max(base_rate / 10)
    } else {
        // 未拥塞: 向配置速率恢复。
        (current_rate as f64 * 1.1) as u64
    };
    dynamic_rate = dynamic_rate.min(base_rate);
    // 仅显著变化 (>5%) 才调, 免抖动。
    if (dynamic_rate as i64 - current_rate as i64).abs() > (current_rate / 20) as i64 {
        Some(dynamic_rate)
    } else {
        None
    }
}

#[cfg(test)]
mod decide_tests {
    use super::decide_brutal_rate;

    // base_rate=100Mbps 级 (bytes/s), base_rtt=50ms, cwnd=100 pkt。
    const BASE_RATE: u64 = 12_500_000; // 100 Mbps
    const BASE_RTT: u64 = 50;

    #[test]
    fn zero_rtt_no_decision() {
        assert_eq!(decide_brutal_rate(0, BASE_RTT, 100, 0, 1000, BASE_RATE, BASE_RATE), None);
    }

    #[test]
    fn congested_by_high_rtt_backs_off() {
        // rtt=100 > 1.5*50=75 → 拥塞 → 回退到 BDP。当前满速, 变化应显著 → Some 且 < base_rate。
        let r = decide_brutal_rate(100, BASE_RTT, 100, 0, 1000, BASE_RATE, BASE_RATE);
        let rate = r.expect("拥塞应产出新速率");
        assert!(rate < BASE_RATE, "拥塞应回退到低于满速; got {rate}");
    }

    #[test]
    fn congested_by_loss_backs_off() {
        // rtt 正常但丢包率 = 20/1000 = 2% > 1% → 拥塞。
        let r = decide_brutal_rate(50, BASE_RTT, 100, 20, 1000, BASE_RATE, BASE_RATE);
        assert!(r.is_some(), "丢包超阈应触发回退");
        assert!(r.unwrap() < BASE_RATE);
    }

    #[test]
    fn healthy_recovers_toward_base() {
        // 未拥塞 (rtt=50 不超 75, 丢包 0), 当前被压到 base/2 → 应向上恢复 (current*1.1)。
        let current = BASE_RATE / 2;
        let r = decide_brutal_rate(50, BASE_RTT, 100, 0, 1000, BASE_RATE, current);
        let rate = r.expect("恢复应产出新速率");
        assert!(rate > current, "健康应向上恢复; got {rate} vs current {current}");
        assert!(rate <= BASE_RATE, "不得超过 base_rate");
    }

    #[test]
    fn capped_at_base_rate() {
        // 已接近满速的健康态: current*1.1 会超 base → 必须封顶到 base。
        let current = BASE_RATE; // 已满速
        let r = decide_brutal_rate(50, BASE_RTT, 100, 0, 1000, BASE_RATE, current);
        // current*1.1 > base → capped to base → 与 current 相等 → 变化 0 → None
        assert_eq!(r, None, "满速健康态无显著变化, 不该调");
    }

    #[test]
    fn small_change_below_5pct_no_update() {
        // 未拥塞健康态, current = base*99%: 恢复目标 current*1.1 被 cap 到 base,
        // 差值 = base-current = 1% of base < current/20 (≈5%) → 变化不显著 → None。
        let current = BASE_RATE * 99 / 100;
        let r = decide_brutal_rate(50, BASE_RTT, 100, 0, 1000, BASE_RATE, current);
        assert_eq!(r, None, "变化不足 5% 阈值, 不该调");
    }

    #[test]
    fn loss_rate_zero_when_no_segs() {
        // delta_segs=0 不能除零 panic; rtt 正常 → 未拥塞 → 走恢复分支。
        let current = BASE_RATE / 2;
        let r = decide_brutal_rate(50, BASE_RTT, 100, 5, 0, BASE_RATE, current);
        assert!(r.is_some(), "delta_segs=0 应安全 (丢包率取 0), 走恢复");
    }

    /// 相对基准哨兵 (多 tick 收敛, 确定性无计时): 驱动 decide_brutal_rate 走"满速→拥塞→恢复"
    /// 全程, 钉住算法**整体收敛轨迹**相对 BDP / base_rate 的正确性。单决策测覆盖不到"跨 tick 是否
    /// 真收敛 / 回得来"; 改坏迭代逻辑 (恢复不再爬、回退不再瞄 BDP) 会在此暴露。
    #[test]
    fn scenario_congestion_converges_to_bdp_then_recovers() {
        // 拥塞态 (rtt=100 > 1.5*50) 的实测 BDP = cwnd*MSS / rtt_s = 100*1440 / 0.1 = 1_440_000 B/s。
        let bdp = (100.0 * 1440.0 / (100.0 / 1000.0)) as u64;

        // 阶段1 满速健康: 应稳定不抖。
        assert_eq!(
            decide_brutal_rate(50, BASE_RTT, 100, 0, 1000, BASE_RATE, BASE_RATE),
            None,
            "满速健康态应稳定不抖"
        );

        // 阶段2 拥塞: 迭代应收敛到 ~BDP (远低于满速)。
        let mut rate = BASE_RATE;
        for _ in 0..10 {
            if let Some(nr) = decide_brutal_rate(100, BASE_RTT, 100, 0, 1000, BASE_RATE, rate) {
                rate = nr;
            }
        }
        assert!(rate < BASE_RATE, "拥塞后应远低于满速; got {rate}");
        assert!(
            (rate as i64 - bdp as i64).unsigned_abs() <= bdp / 5,
            "拥塞态应收敛到 BDP±20% ({bdp}); got {rate}"
        );
        let congested = rate;

        // 阶段3 恢复: 清洁 tick 迭代应爬回接近满速。
        for _ in 0..40 {
            if let Some(nr) = decide_brutal_rate(50, BASE_RTT, 100, 0, 1000, BASE_RATE, rate) {
                rate = nr;
            }
        }
        assert!(rate > congested, "恢复应爬升: {rate} > {congested}");
        assert!(
            rate >= BASE_RATE * 9 / 10,
            "足够清洁 tick 后应恢复到 ≥90% 满速; got {rate} / base {BASE_RATE}"
        );
    }
}

#[cfg(test)]
mod group_tests {
    use super::group_id_for;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn group_id_deterministic_nonzero_distinct() {
        let a = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let b = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let rate1 = 12_500_000; // 100 Mbps
        let rate2 = 37_500_000; // 300 Mbps

        // 确定性: 同 IP 同 rate → 相同 (保持该客户端下载总量 = brutal_rate 语义)
        assert_eq!(group_id_for(a, rate1), group_id_for(a, rate1));
        // 非零 (0 = per-socket v1 语义, group 必须非零)
        assert_ne!(group_id_for(a, rate1), 0);
        assert_ne!(group_id_for(IpAddr::V6(Ipv6Addr::LOCALHOST), rate1), 0);
        assert_ne!(group_id_for(a, rate2), 0);
        // 同 IP 不同 rate → 不同 (跨入站互不串扰覆盖)
        assert_ne!(group_id_for(a, rate1), group_id_for(a, rate2));
        // 不同客户端同 rate → 不同 (各自独享配额)
        assert_ne!(group_id_for(a, rate1), group_id_for(b, rate1));
    }
}
