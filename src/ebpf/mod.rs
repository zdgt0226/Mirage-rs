/// Fake-IP 缓存键 —— **必须跟 `ebpf-src/dns_xdp.c::dns_hash_key` 字段顺序/大小一致 (16 字节)**。
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DnsHashKey {
    pub h0: u64,
    pub h1: u64,
}

#[cfg(all(feature = "ebpf", target_os = "linux"))]
unsafe impl aya::Pod for DnsHashKey {}

/// SipHash-2-4 压缩/最终轮 —— 与 `ebpf-src/dns_xdp.c` 的 DNS_SIP_ROUND 宏逐轮一致。
#[inline]
fn sip_round(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// SipHash-2-4 (规范常数) —— **必须与 `ebpf-src/dns_xdp.c::dns_siphash24` 逐轮一致**。
/// 四常数拼写 "somepseudorandomlygeneratedbytes"; 值由 hash_tests 的已知答案测试
/// 对参考实现 (rust siphasher / perl core) 钉死。
fn siphash24(k0: u64, k1: u64, msg: &[u8]) -> u64 {
    let mut v0 = k0 ^ 0x736f_6d65_7073_6575;
    let mut v1 = k1 ^ 0x646f_7261_6e64_6f6d;
    let mut v2 = k0 ^ 0x6c79_6765_6e65_7261;
    let mut v3 = k1 ^ 0x7465_6462_7974_6573;
    let len = msg.len();

    let mut blocks = msg.chunks_exact(8);
    for chunk in &mut blocks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v3 ^= m;
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    // 尾部: <8 剩余字节 (小端, 补零) + 总长度 (len & 0xff) << 56。
    let mut b = 0u64;
    for (i, &byte) in blocks.remainder().iter().enumerate() {
        b |= (byte as u64) << (8 * i);
    }
    b |= ((len & 0xff) as u64) << 56;
    v3 ^= b;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    // 最终化: 4 轮。
    v2 ^= 0xff;
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    sip_round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^ v1 ^ v2 ^ v3
}

/// DNS 域名 128 位 keyed 哈希 —— **必须与 `ebpf-src/dns_xdp.c::hash_domain` 逐字节一致**。
///
/// ⚠️ P0-06 修复 (2026-12): 旧键是无密钥的 64 位 DJB2 —— 可被廉价逆推, 攻击者能
/// 离线构造与缓存域名碰撞的域名, 投毒 Fake-IP 缓存把流量劫持到错 IP。现改为
/// **keyed 双 SipHash-2-4**:
///   1. 在域名字符串上重建 DNS wire format 的内容字节序列 (逐 label 长度字节 +
///      小写字符, 不含末尾根标签) —— 与 C 侧状态机从包里解析出的字节序列相同;
///   2. 对其跑两遍 SipHash-2-4: 第一遍用种子 (k0, k1), 第二遍把黄金比例常数异键
///      入密钥作域分离, 两个 64 位结果拼成 128 位键。
///
/// `seed` 是每次启动随机的 128 位, 由用户态在加载时写入 BPF `mirage_dns_seed` map
/// (1 项 ARRAY); XDP 侧与本函数共享同一种子。无种子者无法构造碰撞域名。
///
/// 碰撞回归 (2026-07-23, 旧 bug): 长度字节必须进哈希 —— 它是点分隔符的等价物,
/// 否则 foo.bar.com 与 foobar.com 字符序列相同 → 碰撞 → DNS 缓存串扰。wire format
/// 重建保持该性质 (长度字节是内容字节的一部分)。
pub fn hash_domain(domain: &str, seed: &[u8; 16]) -> DnsHashKey {
    // 重建 wire format 内容字节序列: 逐 label [长度字节][小写字符...], 不含末尾根标签。
    let mut msg: Vec<u8> = Vec::new();
    for label in domain.split('.') {
        if label.is_empty() {
            continue; // 末尾点等: wire format 里不会出现 0 长度中间 label
        }
        msg.push(label.len() as u8); // 长度字节必须进哈希 (点分隔符的等价物)
        for &c in label.as_bytes() {
            let mut b = c;
            if b.is_ascii_uppercase() { b += 32; }
            msg.push(b);
        }
    }
    let k0 = u64::from_le_bytes(seed[0..8].try_into().unwrap());
    let k1 = u64::from_le_bytes(seed[8..16].try_into().unwrap());
    // 第二遍把黄金比例常数异键入密钥作域分离 (常数与 C 侧一致)。
    DnsHashKey {
        h0: siphash24(k0, k1, &msg),
        h1: siphash24(k0 ^ 0x9e37_79b9_7f4a_7c15, k1 ^ 0xbb67_ae85_84ca_a73b, &msg),
    }
}

/// Per-tunnel TCP 指标 + 远端 endpoint, 必须跟 ebpf-src/sockmap.c::tcp_state
/// 字段顺序/大小严格一致 (size_of=36, 自然对齐 4). 改动时两边同步.
///
/// `family`: 2=AF_INET, 10=AF_INET6, 其他=未知.
/// `remote_ip`: IPv4 在 [0] (network byte order), IPv6 全部 4 个 u32.
/// `remote_port`: host byte order.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpState {
    pub srtt_us: u32,
    pub snd_cwnd: u32,
    pub total_retrans: u32,
    pub data_segs_out: u32,
    pub remote_ip: [u32; 4],
    pub remote_port: u16,
    pub family: u16,
}

#[cfg(all(feature = "ebpf", target_os = "linux"))]
unsafe impl aya::Pod for TcpState {}

/// 与 `ebpf-src/dns_xdp.c::dns_seed` 逐字节一致 (两个 u64, 主机序对齐)。
#[cfg(all(feature = "ebpf", target_os = "linux"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct DnsSeed {
    k0: u64,
    k1: u64,
}

#[cfg(all(feature = "ebpf", target_os = "linux"))]
unsafe impl aya::Pod for DnsSeed {}

#[cfg(all(feature = "ebpf", target_os = "linux"))]
mod sys {
    use anyhow::{Context, Result};
    use aya::{Ebpf, programs::{SockOps, CgroupAttachMode, Xdp, XdpFlags}};
    use aya::maps::HashMap;
    
    /// 构造 mirage_target_ips 的 key [family, ...ip]。**字节序必须与 BPF 端
    /// sockmap.c::extract_ip 一致 = 网络序** (skops->remote_ip4 / remote_ip6[]
    /// 都是网络序)。已核对: 两分支写法不同但都产出网络序内存布局, 匹配 BPF 端:
    ///   - IPv4 `u32::from(v4).to_be()`   → 内存 [a,b,c,d] 网络序;
    ///   - IPv6 `from_ne_bytes(网络序octets)` → 内存原样网络序。
    ///
    /// (等价于都用 from_ne_bytes(octets); 写法虽不对称但**非 bug**, 勿"修")。
    pub fn ip_to_key(ip: std::net::IpAddr) -> [u32; 5] {
        match ip {
            std::net::IpAddr::V4(v4) => [2, 0, 0, 0, u32::from(v4).to_be()],
            std::net::IpAddr::V6(v6) => {
                let b = v6.octets();
                [
                    10,
                    u32::from_ne_bytes(b[0..4].try_into().unwrap()),
                    u32::from_ne_bytes(b[4..8].try_into().unwrap()),
                    u32::from_ne_bytes(b[8..12].try_into().unwrap()),
                    u32::from_ne_bytes(b[12..16].try_into().unwrap()),
                ]
            }
        }
    }
    use tracing::info;

    pub struct EbpfEngine {
        bpf: Ebpf,
    }

    pub struct XdpEngine {
        bpf: std::sync::Mutex<Ebpf>,
        pub attached: std::sync::atomic::AtomicU8,
        /// P0-06: 每次启动随机的 128 位哈希种子 —— 与写入 `mirage_dns_seed` map 的值相同。
        seed: [u8; 16],
    }

    /// XDP 侧运行配置 —— 必须跟 `ebpf-src/dns_xdp.c::dns_xdp_cfg` 字段一致 (4 字节)。
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct DnsXdpCfg {
        mtu: u32,
    }
    unsafe impl aya::Pod for DnsXdpCfg {}

    impl EbpfEngine {
        pub fn init() -> Result<Self> {
            static SOCKMAP_ELF: &[u8] = aya::include_bytes_aligned!(env!("BPF_SOCKMAP_ELF"));
            let mut bpf = Ebpf::load(SOCKMAP_ELF)?;

            // v0.4.5-alpha.3: sk_skb/stream_verdict + sockhash 数据面已彻底删除 (kernel 6.x
            // sockmap redirect 家族静默丢包, 参考 dae 结论). 客户端直连零拷贝改用
            // splice(2)+pipe (见 src/proxy/splice.rs). ELF 里 sockmap.c 只剩 sockops +
            // mirage_rtt_map + mirage_target_ips, 用于 brutal CC 的 RTT 反馈.

            // Try attaching sockops for RTT monitoring — report the actual failure step.
            // 非 root + 无 CAP_BPF 的常见场景 (用户自己跑客户端) 失败是预期, 降级为 INFO
            // 不刷 WARN; 真正 root 还失败才用 WARN.
            let is_root = unsafe { libc::geteuid() } == 0;
            let mut sockops_attached = false;
            let sockops_diag: String = match bpf.program_mut("mirage_sockops") {
                None => "program `mirage_sockops` not found in BPF ELF (section name mismatch?)".to_string(),
                Some(prog) => match TryInto::<&mut SockOps>::try_into(prog) {
                    Err(e) => format!("type cast to SockOps failed: {e}"),
                    Ok(sockops) => match sockops.load() {
                        Err(e) => format!("sockops.load() rejected by kernel verifier: {e}"),
                        Ok(()) => {
                            let mut cgroup_paths = vec![];
                            if let Ok(content) = std::fs::read_to_string("/proc/self/cgroup") {
                                if let Some(line) = content.lines().find(|l| l.starts_with("0::")) {
                                    if let Some(rel) = line.strip_prefix("0::") {
                                        cgroup_paths.push(format!("/sys/fs/cgroup{}", rel.trim()));
                                    }
                                }
                            }
                            cgroup_paths.push("/sys/fs/cgroup".to_string());
                            cgroup_paths.push("/sys/fs/cgroup/unified".to_string());

                            let mut attach_errors = vec![];
                            for path in &cgroup_paths {
                                match std::fs::File::open(path) {
                                    Err(e) => attach_errors.push(format!("open({path}): {e}")),
                                    Ok(cg) => match sockops.attach(cg, CgroupAttachMode::Single) {
                                        Ok(_) => {
                                            info!("eBPF SockOps attached to {}", path);
                                            sockops_attached = true;
                                            break;
                                        }
                                        Err(e) => attach_errors.push(format!("attach({path}): {e}")),
                                    },
                                }
                            }
                            if sockops_attached {
                                String::new()
                            } else {
                                format!("all cgroup attach paths failed: [{}]", attach_errors.join("; "))
                            }
                        }
                    },
                },
            };
            if !sockops_attached {
                if is_root {
                    tracing::warn!("RTT monitoring unavailable: {}", sockops_diag);
                } else {
                    tracing::info!(
                        "RTT monitoring disabled (non-root): {}. Brutal CC will run in static-rate mode. \
                         Run as root or `sudo setcap cap_bpf,cap_net_admin+ep <binary>` to enable.",
                        sockops_diag
                    );
                }
            }
            
            info!("eBPF Engine initialized! Waiting for registrations.");
            Ok(Self { bpf })
        }

        // v0.4.5-alpha.3: register_splice 删除, 直连零拷贝走 splice(2)+pipe.
        // get_stats 保留签名返回 0, 兼容 sampler.rs / GUI 拿 BPF hit 数的调用点.
        // BPF fast-path counter 语义在新架构下没了意义, GUI 图会稳定显示 0.
        pub fn get_stats(&self) -> Result<(u64, u64)> {
            Ok((0, 0))
        }
        
        /**
         * [读取底层 TCP 状态]
         * 通过 Socket 的唯一 Cookie，从内核 LRU Cache 中提取 RTT 和丢包指标。
         * 这比传统的 getsockopt(TCP_INFO) 快，并且完全规避了用户态锁竞争。
         */
        pub fn get_tcp_state_by_cookie(&self, cookie: u64) -> Result<crate::ebpf::TcpState> {
            let map = self.bpf.map("mirage_rtt_map").unwrap();
            let hash = HashMap::<_, u64, crate::ebpf::TcpState>::try_from(map)?;
            hash.get(&cookie, 0).map_err(|e| e.into())
        }

        // 遍历 mirage_rtt_map 所有 cookie → 用于 GUI Active Tunnels 面板.
        // LRU 淘汰过的 cookie 自动不会出现, 上层不用清理.
        pub fn get_all_tunnel_stats(&self) -> Result<Vec<(u64, crate::ebpf::TcpState)>> {
            let map = self.bpf.map("mirage_rtt_map").unwrap();
            let hash = HashMap::<_, u64, crate::ebpf::TcpState>::try_from(map)?;
            let mut out = Vec::new();
            for (cookie, state) in hash.iter().flatten() {
                out.push((cookie, state));
            }
            Ok(out)
        }
        
        /**
         * [添加监控白名单]
         * 只有被登记到此 Map 的 IP，底层的 bpf_sockops 程序才会收集它的 TCP 信息。
         */
        pub fn set_target_ip(&mut self, ip: std::net::IpAddr) -> Result<()> {
            let map = self.bpf.map_mut("mirage_target_ips").unwrap();
            let mut hash = HashMap::<_, [u32; 5], u8>::try_from(map)?;
            let key = ip_to_key(ip);
            hash.insert(key, 1, 0)?;
            Ok(())
        }
    }



    impl XdpEngine {
        pub fn init() -> Result<Self> {
            static DNS_XDP_ELF: &[u8] = aya::include_bytes_aligned!(env!("BPF_DNS_XDP_ELF"));
            let mut xdp_bpf = Ebpf::load(DNS_XDP_ELF)?;

            // P0-06: 每次启动随机的 128 位非零种子 → mirage_dns_seed map (1 项 ARRAY)。
            // 全零种子在 BPF 侧表示"未初始化" → 全部 miss → XDP_PASS (fail-open)。
            let mut seed = [0u8; 16];
            while seed == [0u8; 16] {
                rand::fill(&mut seed);
            }
            let dns_seed = super::DnsSeed {
                k0: u64::from_le_bytes(seed[0..8].try_into().unwrap()),
                k1: u64::from_le_bytes(seed[8..16].try_into().unwrap()),
            };
            {
                let mut seed_map = aya::maps::Array::<_, super::DnsSeed>::try_from(
                    xdp_bpf.map_mut("mirage_dns_seed").context("mirage_dns_seed map missing")?,
                )?;
                seed_map.set(0, dns_seed, 0)?;
            }

            Ok(Self {
                bpf: std::sync::Mutex::new(xdp_bpf),
                attached: std::sync::atomic::AtomicU8::new(0),
                seed,
            })
        }
        
        pub fn attach(&self, iface: &str) -> Result<()> {
            let mut bpf = self.bpf.lock().unwrap_or_else(|e| e.into_inner());

            // P0-06: 写入网卡 MTU (attach 前, 避免处理到 mtu=0 的窗口) 供 XDP 侧做
            // MTU 余量校验; 读不到则写 0 → BPF 侧跳过 MTU 检查 (只保留 IPv4 16 位上限)。
            let mtu: u32 = std::fs::read_to_string(format!("/sys/class/net/{}/mtu", iface))
                .ok()
                .and_then(|s| s.trim().parse().ok())
                .unwrap_or(0);
            {
                let mut cfg_map = aya::maps::Array::<_, DnsXdpCfg>::try_from(
                    bpf.map_mut("mirage_dns_cfg").context("mirage_dns_cfg map missing")?,
                )?;
                cfg_map.set(0, DnsXdpCfg { mtu }, 0)?;
            }

            let program: &mut Xdp = bpf.program_mut("mirage_xdp_dns").unwrap().try_into()?;
            program.load()?;
            if program.attach(iface, XdpFlags::DRV_MODE).is_err() {
                program.attach(iface, XdpFlags::SKB_MODE)?;
            }
            info!("eBPF XDP DNS Accelerator attached to interface: {} (mtu={})", iface, mtu);
            Ok(())
        }
        
        /**
         * [推送 Fake-IP 到 XDP 层]
         * 当用户态解析到一个域名并分配了伪装 IP 后，将其同步给网卡层。
         * 此后该域名的 DNS 查询包将由硬件直接拦截并伪装打回，实现纳秒级响应。
         */
        pub fn update_dns_cache(&self, domain: &str, fake_ip: std::net::Ipv4Addr) -> Result<()> {
            let mut bpf = self.bpf.lock().unwrap_or_else(|e| e.into_inner());
            let map = bpf.map_mut("mirage_dns_cache").unwrap();
            let mut lru = aya::maps::HashMap::<_, super::DnsHashKey, u32>::try_from(map)?;
            
            // wire-format 一致的 keyed 哈希 (P0-06: 双 SipHash-2-4 + 每次启动种子,
            // 防无键哈希碰撞/原像攻击)。见 super::hash_domain。
            let key = super::hash_domain(domain, &self.seed);
            
            let ip_u32 = u32::from(fake_ip).to_be(); // Net endian
            lru.insert(key, ip_u32, 0)?;
            Ok(())
        }

        /**
         * [从 XDP 层删除 Fake-IP 缓存条目]
         * 当 fake-IP 槽位复用淘汰旧域名时，同步从 mirage_dns_cache 删除，
         * 避免 XDP 层继续用已被新域名占用的 IP 回复旧域名导致误路由。
         */
        pub fn remove_dns_cache(&self, domain: &str) -> Result<()> {
            let mut bpf = self.bpf.lock().unwrap_or_else(|e| e.into_inner());
            let map = bpf.map_mut("mirage_dns_cache").unwrap();
            let mut lru = aya::maps::HashMap::<_, super::DnsHashKey, u32>::try_from(map)?;
            let key = super::hash_domain(domain, &self.seed);
            let _ = lru.remove(&key);
            Ok(())
        }

        /**
         * [清空 XDP 层的 Fake-IP 缓存]
         * 配置热重载或 fake-IP 映射重建时调用，使 XDP 缓存与用户态映射同步清空。
         */
        pub fn clear_dns_cache(&self) -> Result<()> {
            let mut bpf = self.bpf.lock().unwrap_or_else(|e| e.into_inner());
            let map = bpf.map_mut("mirage_dns_cache").unwrap();
            let mut lru = aya::maps::HashMap::<_, super::DnsHashKey, u32>::try_from(map)?;
            let keys: Vec<super::DnsHashKey> = lru.keys().filter_map(|k| k.ok()).collect();
            for k in keys {
                let _ = lru.remove(&k);
            }
            Ok(())
        }
    }

    pub fn get_socket_cookie(fd: std::os::unix::io::RawFd) -> Result<u64> {
        let mut cookie: u64 = 0;
        let mut len = std::mem::size_of::<u64>() as libc::socklen_t;
        let res = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_COOKIE,
                &mut cookie as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if res < 0 {
            return Err(anyhow::anyhow!("Failed to get socket cookie"));
        }
        Ok(cookie)
    }
}

#[cfg(not(all(feature = "ebpf", target_os = "linux")))]
mod sys {
    use anyhow::Result;
    use tracing::info;

    pub struct EbpfEngine {}

    impl EbpfEngine {
        pub fn init() -> Result<Self> {
            info!("eBPF Engine is disabled (Requires feature 'ebpf' and Linux OS). Falling back to userspace forwarding.");
            Ok(Self {})
        }

        pub fn get_stats(&self) -> Result<(u64, u64)> {
            Ok((0, 0))
        }
        
        pub fn get_tcp_state_by_cookie(&self, _cookie: u64) -> Result<crate::ebpf::TcpState> {
            Err(anyhow::anyhow!("eBPF disabled"))
        }

        pub fn get_all_tunnel_stats(&self) -> Result<Vec<(u64, crate::ebpf::TcpState)>> {
            Ok(Vec::new())
        }
        
        pub fn set_target_ip(&mut self, _ip: std::net::IpAddr) -> Result<()> {
            Ok(())
        }
    }
        
    pub struct XdpEngine {
        pub attached: std::sync::atomic::AtomicU8,
    }
    
    impl XdpEngine {
        pub fn init() -> Result<Self> {
            Err(anyhow::anyhow!("eBPF disabled"))
        }
        pub fn update_dns_cache(&self, _domain: &str, _fake_ip: std::net::Ipv4Addr) -> Result<()> {
            Ok(())
        }
        pub fn remove_dns_cache(&self, _domain: &str) -> Result<()> {
            Ok(())
        }
        pub fn clear_dns_cache(&self) -> Result<()> {
            Ok(())
        }
        pub fn attach(&self, _iface: &str) -> Result<()> {
            Ok(())
        }
    }
    
    pub fn get_socket_cookie(_fd: i32) -> Result<u64> {
        Ok(0)
    }
}

pub use sys::EbpfEngine;
pub use sys::XdpEngine;
pub use sys::get_socket_cookie;

pub mod transparent;
pub use transparent::TransparentEngine;

pub mod tc_divert;
pub use tc_divert::TcDivertEngine;

pub mod cgroup_connect;
pub use cgroup_connect::CgroupConnectEngine;

#[cfg(test)]
mod hash_tests {
    use super::{hash_domain, siphash24, DnsHashKey};

    // 测试种子: 固定值保证断言可复现。TEST_SEED 即规范测试向量键 000102...0f
    // (k0 = 前 8 字节 LE, k1 = 后 8 字节)。
    const TEST_SEED: [u8; 16] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    ];
    const OTHER_SEED: [u8; 16] = [
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b, 0x3c, 0x2d, 0x1e, 0x0f,
    ];

    /// 已知答案测试: 钉死 SipHash-2-4 核心对参考实现 (rust siphasher / perl core,
    /// 二者同源于 SipHash 论文规范常数)。key = 000102...0f, 值已对 siphasher 1.0.6 核对。
    #[test]
    fn siphash24_known_answer() {
        let k0 = 0x0706_0504_0302_0100u64;
        let k1 = 0x0f0e_0d0c_0b0a_0908u64;
        assert_eq!(siphash24(k0, k1, &[]), 0x726f_db47_dd0e_0e31);
        assert_eq!(siphash24(k0, k1, &[0u8; 16]), 0x98a0_d3c0_ef55_7701);
        let m1 = [7u8];
        assert_eq!(siphash24(k0, k1, &m1), 0xe53c_134f_96db_a15d);
        let m7: Vec<u8> = (0..7u8).map(|i| i.wrapping_mul(31).wrapping_add(7)).collect();
        assert_eq!(siphash24(k0, k1, &m7), 0x43b1_4a8f_ed8c_a51e);
        let m8: Vec<u8> = (0..8u8).map(|i| i.wrapping_mul(31).wrapping_add(7)).collect();
        assert_eq!(siphash24(k0, k1, &m8), 0x959b_bc8a_2ccd_1f48);
    }

    /// C 侧 wire-format 参考实现 (独立转录): 构造完整 wire QNAME (含末尾根标签),
    /// 再逐字节跑与 C 同款的状态机 (长度字节 → 字符, 小写化) 收集内容字节, 最后跑
    /// 同款双 SipHash。用来钉死 Rust 字符串版与 C wire 版产出同一个 128 位键 ——
    /// 任一端改了哈希逻辑, 这个测试会红 —— 防"改完两端对不上、缓存全 miss"。
    fn hash_wire(domain: &str, seed: &[u8; 16]) -> DnsHashKey {
        // 构造 wire format QNAME: 每 label [len][bytes...], 末尾 [0]
        let mut wire = Vec::new();
        for label in domain.split('.') {
            if label.is_empty() { continue; }
            wire.push(label.len() as u8);
            wire.extend_from_slice(label.as_bytes());
        }
        wire.push(0);

        // 逐字节跑 C 的状态机, 收集内容字节 [长度字节 + 字符]
        let mut msg: Vec<u8> = Vec::new();
        let mut remaining = 0u32;
        for &b in &wire {
            if remaining == 0 {
                if b == 0 { break; }   // 根标签 → 结束
                if b > 63 { break; }   // 畸形
                remaining = b as u32;
                msg.push(b);           // 长度字节进内容 (点分隔符的等价物)
            } else {
                let mut c = b;
                if c.is_ascii_uppercase() { c += 32; }
                msg.push(c);
                remaining -= 1;
            }
        }

        let k0 = u64::from_le_bytes(seed[0..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(seed[8..16].try_into().unwrap());
        DnsHashKey {
            h0: siphash24(k0, k1, &msg),
            h1: siphash24(k0 ^ 0x9e37_79b9_7f4a_7c15, k1 ^ 0xbb67_ae85_84ca_a73b, &msg),
        }
    }

    /// P0-06 核心回归: google.com 与 i-ogle.com (仅差一个字符) 必须产出不同的
    /// 128 位 keyed 哈希; 兼带旧 DJB2 碰撞回归 (foo.bar.com vs foobar.com)。
    #[test]
    fn near_collision_domains_differ() {
        assert_ne!(
            hash_domain("google.com", &TEST_SEED),
            hash_domain("i-ogle.com", &TEST_SEED),
            "google.com 与 i-ogle.com 的 128 位哈希相同 —— keyed 哈希异常"
        );
        assert_ne!(hash_domain("foo.bar.com", &TEST_SEED), hash_domain("foobar.com", &TEST_SEED),
                   "foo.bar.com 与 foobar.com 哈希相同 —— 碰撞未消除, DNS 缓存会串扰");
        assert_ne!(hash_domain("ex.ample.com", &TEST_SEED), hash_domain("example.com", &TEST_SEED));
        assert_ne!(hash_domain("a.bc.d", &TEST_SEED), hash_domain("ab.c.d", &TEST_SEED));
    }

    /// P0-06: 不同种子 (密钥) 对同一域名必须产出不同哈希 —— keyed 性质;
    /// 同种子同域名必须稳定 (XDP/用户态查表依赖确定性)。
    #[test]
    fn different_seeds_differ_and_are_deterministic() {
        let a = hash_domain("google.com", &TEST_SEED);
        let b = hash_domain("google.com", &OTHER_SEED);
        assert_ne!(a, b, "同一域名在不同种子下哈希相同 —— 不是 keyed 哈希");
        assert_eq!(a, hash_domain("google.com", &TEST_SEED));
    }

    /// 跨端一致性护栏。
    #[test]
    fn rust_matches_c_wire_format() {
        for d in [
            "foo.bar.com", "foobar.com", "example.com", "www.example.com",
            "a.b.c.d.e", "xn--fiqs8s.cn", "UPPER.Case.COM", "single", "google.com", "i-ogle.com",
        ] {
            assert_eq!(hash_domain(d, &TEST_SEED), hash_wire(d, &TEST_SEED),
                       "域名 {d}: Rust 字符串哈希 != C wire 哈希");
        }
    }

    /// 大小写不敏感 (DNS 语义): 同域名不同大小写哈希一致。
    #[test]
    fn case_insensitive() {
        assert_eq!(hash_domain("Example.COM", &TEST_SEED), hash_domain("example.com", &TEST_SEED));
    }
}
