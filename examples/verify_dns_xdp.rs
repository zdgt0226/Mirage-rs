//! 部署验证: XDP 极速 DNS (dns_xdp.c) 端到端功能 + **哈希一致性**。
//!
//! 为什么需要 (v0.5.0-alpha.8): dns_xdp 曾在内核 ≥6.1 上加载被拒 (符号扩展/BPF-to-BPF
//! call/嵌套 unroll 状态爆炸), 重写 hash_domain 修复后仅验了"能加载 + 读双方实现核对哈希",
//! 没做端到端。本验证器补上: 用户态按**域名字符串**算 128 位 keyed 哈希 (双 SipHash-2-4 +
//! 种子, P0-06) 灌 map, BPF 从**wire 查询**算同款哈希查表 —— 命中才回 fake-IP。两个哈希
//! 只要有一字节不一致 (或种子没灌), 这里就 miss → 测试失败。所以它同时证明: ①XDP 收包→改包→
//! XDP_TX 回包整条通; ②BPF/用户态哈希逐字节一致。
//!
//! serve 模式 (由 verify_dns_xdp.sh 在 ns_srv 跑): 灌种子+map + attach XDP 到 veth1, hold 住。
//! 客户端 (ns_cli) 发 test.mirage 的 A 查询, 期望收到 198.18.0.99。

use aya::maps::{Array as AyaArray, HashMap as AyaHashMap};
use aya::programs::{Xdp, XdpFlags};
use aya::Ebpf;
use std::net::Ipv4Addr;

const IFACE: &str = "veth1";
const DOMAIN: &str = "test.mirage";
const FAKE_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 99);

// 哈希直接调 mirage_rs::ebpf::hash_domain —— **不再本地拷贝**。
// 教训: 之前这里复制一份"为了独立", 结果修碰撞 bug 时漏掉这份, map 用旧哈希、C 用新哈希,
// 端到端直接 timeout。单一真相源, 验证器才真在验"生产哈希与 C 一致"。

fn main() -> anyhow::Result<()> {
    match std::env::args().nth(1).as_deref() {
        Some("serve") => {}
        _ => {
            eprintln!("usage: verify_dns_xdp serve");
            std::process::exit(2);
        }
    }

    static ELF: &[u8] = aya::include_bytes_aligned!(env!("BPF_DNS_XDP_ELF"));
    let mut bpf = Ebpf::load(ELF)?;

    // 1. 先灌每次启动的 128 位哈希种子 (P0-06): XDP 侧哈希是 keyed 的, 种子没灌
    //    BPF 侧就算不出正确的键 → 必 miss。与 XdpEngine::init 同款流程。
    let mut seed = [0u8; 16];
    rand::fill(&mut seed);
    {
        let mut seed_map =
            AyaArray::<_, [u8; 16]>::try_from(bpf.map_mut("mirage_dns_seed").unwrap())?;
        seed_map.set(0, seed, 0)?;
    }

    // 2. 灌 map: keyed-hash(域名字符串, 种子) → fake-IP (网络序 u32, 与 update_dns_cache 一致)。
    {
        let mut cache = AyaHashMap::<_, mirage_rs::ebpf::DnsHashKey, u32>::try_from(
            bpf.map_mut("mirage_dns_cache").unwrap(),
        )?;
        let key = mirage_rs::ebpf::hash_domain(DOMAIN, &seed);
        let val = u32::from(FAKE_IP).to_be();
        cache.insert(key, val, 0)?;
        println!("  [serve] map 灌入 hash({}, seed={:?})={:?} → {}", DOMAIN, &seed[..2], key, FAKE_IP);
    }

    // 3. attach XDP 到 veth1。**强制 SKB/generic 模式**: veth 上原生(DRV)XDP_TX 有已知怪癖
    //    (改包后 TX 不回对端), generic 走常规栈路径可靠。生产挂真实网卡用 DRV 无此问题,
    //    本验证器只为验逻辑/哈希, 用 SKB 即可。
    let prog: &mut Xdp = bpf.program_mut("mirage_xdp_dns").unwrap().try_into()?;
    prog.load()?;
    prog.attach(IFACE, XdpFlags::SKB_MODE)?;
    println!("  [serve] dns_xdp attached @ {} (等客户端发 {} 的 A 查询)", IFACE, DOMAIN);

    // hold 住 (维持 attach + map), 等 .sh 在测完后杀。
    loop {
        std::thread::sleep(std::time::Duration::from_secs(3600));
    }
}
