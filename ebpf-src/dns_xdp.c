#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/in.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

/**
 * [DNS Fake-IP 缓存 Map]
 * eBPF XDP 程序查询的主缓存。由 Rust 用户态维护，键是域名的 128 位 keyed 哈希
 * (双 SipHash-2-4, 见 hash_domain)，值是分配的 IPv4 伪装地址。
 *
 * P0-06: 旧键是无密钥的 64 位 DJB2 —— 可被廉价逆推, 攻击者能离线构造与缓存域名
 * 碰撞的域名投毒缓存、把流量劫持到错 IP。现改为 keyed 哈希: 种子是每次启动随机的
 * 128 位, 存于下方 mirage_dns_seed map, 由用户态在加载时写入; 无种子者无法构造
 * 碰撞域名。
 */
struct dns_hash_key {
    __u64 h0;
    __u64 h1;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct dns_hash_key); // 域名的 128 位 keyed 哈希 (双 SipHash-2-4)
    __type(value, __u32);             // Fake IPv4 地址
} mirage_dns_cache SEC(".maps");

/**
 * [每次启动的 128 位哈希种子] 1 项 ARRAY; XdpEngine::init 加载时写入随机 128 位。
 * 未写入时 hash_domain 返回 0 → 全部查表 miss → XDP_PASS (fail-open)。
 */
struct dns_seed {
    __u64 k0;
    __u64 k1;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct dns_seed);
} mirage_dns_seed SEC(".maps");

/**
 * [XDP 侧运行配置] mtu 由 XdpEngine::attach 写入 (网卡 MTU), 用于追加 answer 前的
 * MTU 余量校验。0 = 未知 (跳过 MTU 检查)。
 */
struct dns_xdp_cfg {
    __u32 mtu;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct dns_xdp_cfg);
} mirage_dns_cfg SEC(".maps");

struct dns_hdr {
    __u16 id;
    __u16 flags;
    __u16 qdcount;
    __u16 ancount;
    __u16 nscount;
    __u16 arcount;
};

/**
 * [128 位 keyed 哈希: 双 SipHash-2-4 (P0-06)]
 * 替代旧的无密钥 64 位 DJB2。DJB2 可被廉价逆推: 攻击者能离线对缓存域名集合构造
 * 碰撞/原像, 投毒 Fake-IP 缓存把流量劫持到错 IP。新方案以每次启动随机的 128 位
 * 种子 (mirage_dns_seed map, 用户态加载时写入) 为密钥 —— 无种子者无法构造碰撞域名。
 *
 * 流程 (与用户态 src/ebpf/mod.rs::hash_domain 逐字节一致):
 *   1. 解析 QNAME (状态机与旧版相同), 得到内容字节区间 [start, end): 逐 label 的
 *      长度字节 + 小写字符, 不含末尾根标签 —— 与旧版边走边哈希的字节序列相同;
 *   2. 对其跑两遍 SipHash-2-4 (规范常数; 四常数拼写 "somepseudorandomlygeneratedbytes"),
 *      第二遍把黄金比例常数异键入密钥作域分离, 两个 64 位结果拼成 128 位键。
 *
 * 三点必须一起, 否则加载被拒 (在内核 6.1 上逐一实测):
 *   ① __always_inline: 仅 `inline` 会被编成独立 BPF 子函数 (BPF-to-BPF call), 传包指针进
 *      子函数验证器跟不住边界 → "reg type unsupported for arg#0"。与 tc_divert.c 同款。
 *   ② __u32 off (无符号): 原 `int off` 经符号扩展后 `data+off` 可能被验证器判为负越界
 *      ("value -2147483648 makes pkt pointer out of bounds")。
 *   ③ 单层扁平循环: 原 10×63 嵌套 #pragma unroll 内联后状态爆炸 (>100 万指令 → E2BIG)。
 *      解析上界 256 (DNS wire 格式 QNAME 含根标签最长 255 字节); 哈希块循环上界 32
 *      (内容 ≤ 254 字节 → 至多 31 个整块 + 1 次边界 break)。
 * 返回值: 1 = 合法解析出 NUL 结尾的 QNAME 且哈希写入 *out; 0 = 截断 / 压缩指针 (0xC0) /
 * 非法 label 长度 / 256B 内未遇根标签 / 种子 map 缺失。返回 0 时调用方必须 XDP_PASS ——
 * 绝不能哈希半个域名: 部分哈希会与缓存中合法域名碰撞, 把流量劫持到错 IP。
 */
static __always_inline __u64 dns_rotl64(__u64 x, int n) {
    return (x << n) | (x >> (64 - n));
}

// SipHash-2-4 压缩/最终轮。与参考实现 (rust siphasher / perl core 同源) 逐轮一致。
#define DNS_SIP_ROUND()                                                              \
    do {                                                                              \
        v0 += v1; v1 = dns_rotl64(v1, 13); v1 ^= v0; v0 = dns_rotl64(v0, 32);         \
        v2 += v3; v3 = dns_rotl64(v3, 16); v3 ^= v2;                                  \
        v0 += v3; v3 = dns_rotl64(v3, 21); v3 ^= v0;                                  \
        v2 += v1; v1 = dns_rotl64(v1, 17); v1 ^= v2; v2 = dns_rotl64(v2, 32);         \
    } while (0)

static __always_inline __u8 dns_ascii_lower(__u8 c) {
    if (c >= 'A' && c <= 'Z')
        return c + 32;
    return c;
}

// 对包内内容字节区间 [start, end) 跑一遍 SipHash-2-4 (不展开循环, 避免 26K+ 指令膨胀)。
// 每个字节先做 ASCII 小写规整 (label 长度字节 <= 63, 与 'A'..'Z' 65..90 不交), 与用户态
// Rust hash_domain() 逐字节一致 (含 0x20 大小写混合查询)。
static __always_inline __u64 dns_siphash24(void *data, void *data_end,
                                           __u32 start, __u32 end,
                                           __u64 k0, __u64 k1) {
    __u64 v0 = k0 ^ 0x736f6d6570736575ULL;
    __u64 v1 = k1 ^ 0x646f72616e646f6dULL;
    __u64 v2 = k0 ^ 0x6c7967656e657261ULL;
    __u64 v3 = k1 ^ 0x7465646279746573ULL;
    __u32 off = start;

    // 整 8 字节块 (小端, ASCII 小写规整)。
    for (int i = 0; i < 32; i++) {
        if (off + 8 > end)
            break;
        if (data + off + 8 > data_end)
            return 0;
        __u8 *p = (__u8 *)(data + off);
        __u64 m = (__u64)dns_ascii_lower(p[0])
                | ((__u64)dns_ascii_lower(p[1]) << 8)
                | ((__u64)dns_ascii_lower(p[2]) << 16)
                | ((__u64)dns_ascii_lower(p[3]) << 24)
                | ((__u64)dns_ascii_lower(p[4]) << 32)
                | ((__u64)dns_ascii_lower(p[5]) << 40)
                | ((__u64)dns_ascii_lower(p[6]) << 48)
                | ((__u64)dns_ascii_lower(p[7]) << 56);
        v3 ^= m;
        DNS_SIP_ROUND();
        DNS_SIP_ROUND();
        v0 ^= m;
        off += 8;
    }

    // 尾部: 剩余 <8 字节 (小端, 补零) + 总长度 (len & 0xff) << 56。
    // 显式展开 7 步 + 编译器屏障, 彻底阻止 LLVM SCEV 生成非法的 `pkt_end += 1` 指令
    // (BPF verifier 严格禁止对 pkt_end 寄存器做任何指针算术)。
    __u64 b = 0;
    #define DNS_TAIL_BYTE(idx)                                                 \
        do {                                                                   \
            if (off + (__u32)(idx) < end) {                                    \
                __u8 *tp = (__u8 *)(data + off + (__u32)(idx));                \
                asm volatile("" : "+r"(tp));                                   \
                if ((void *)(tp + 1) > data_end)                               \
                    return 0;                                                  \
                b |= (__u64)dns_ascii_lower(*tp) << (8 * (idx));               \
            }                                                                  \
        } while (0)
    DNS_TAIL_BYTE(0);
    DNS_TAIL_BYTE(1);
    DNS_TAIL_BYTE(2);
    DNS_TAIL_BYTE(3);
    DNS_TAIL_BYTE(4);
    DNS_TAIL_BYTE(5);
    DNS_TAIL_BYTE(6);
    #undef DNS_TAIL_BYTE
    b |= (__u64)((end - start) & 0xff) << 56;
    v3 ^= b;
    DNS_SIP_ROUND();
    DNS_SIP_ROUND();
    v0 ^= b;

    // 最终化: 4 轮。
    v2 ^= 0xff;
    DNS_SIP_ROUND();
    DNS_SIP_ROUND();
    DNS_SIP_ROUND();
    DNS_SIP_ROUND();
    return v0 ^ v1 ^ v2 ^ v3;
}

static __always_inline int hash_domain(void *data, void *data_end, __u32 *offset,
                                       struct dns_hash_key *out) {
    __u32 zero = 0;
    const struct dns_seed *seed = bpf_map_lookup_elem(&mirage_dns_seed, &zero);
    // ARRAY 查表恒非空; 用全零种子判定"用户态尚未初始化种子" → fail-open XDP_PASS。
    if (!seed || (seed->k0 == 0 && seed->k1 == 0))
        return 0;

    __u32 off = *offset;
    const __u32 start = off;
    __u32 end = 0;
    __u32 remaining = 0; // 当前 label 还剩几个字符待读; 0 表示下一字节是长度字节
    int have_root = 0;

    // QNAME 解析: 有界循环 (不加 #pragma unroll, 避免 BPF 指令数膨胀至 26K+)。
    for (int i = 0; i < 256; i++) {
        if (data + off + 1 > data_end) return 0; // 截断: 无法确认 QNAME 终止
        __u8 b = *((__u8 *)(data + off));
        if (remaining == 0) {
            if (b == 0) {          // 根标签 → QNAME 合法结束
                end = off;
                have_root = 1;
                break;
            }
            if (b > 63) return 0;  // 压缩指针或非法 label 长度 → 中止, 绝不哈希半个名字
            remaining = b;          // 进入该 label 的字符
        } else {
            remaining -= 1;
        }
        off += 1;
    }
    if (!have_root)
        return 0; // 256B 内未遇根标签 (或 label 未读完) → 畸形 QNAME, 中止

    *offset = end + 1; // 越过根标签 (与旧版 *offset 语义一致)

    // 双 SipHash-2-4 → 128 位键。第二遍把黄金比例常数异键入密钥作域分离
    // (常数与用户态一致, 见 src/ebpf/mod.rs::hash_domain)。
    out->h0 = dns_siphash24(data, data_end, start, end, seed->k0, seed->k1);
    out->h1 = dns_siphash24(data, data_end, start, end,
                            seed->k0 ^ 0x9e3779b97f4a7c15ULL,
                            seed->k1 ^ 0xbb67ae8584caa73bULL);
    return 1;
}

/**
 * [XDP 挂载点：DNS 极速响应引擎]
 * 运行在网卡驱动层 (NIC Driver)，在内核协议栈甚至分配 SKB 之前截获数据包。
 * 核心逻辑：
 * 1. 深度解析以太网帧，寻找目标端口 53 的 UDP DNS 请求。
 * 2. 提取 QNAME 并计算 128 位 keyed 哈希 (双 SipHash-2-4, P0-06)。
 * 3. 查表 (mirage_dns_cache)，若命中则原地修改 MAC/IP/UDP 首部。
 * 4. 插入 DNS Answer 伪装记录，修改包尾指针。
 * 5. 零拷贝，直接调用 XDP_TX 原路由网卡打回给发送方（响应时间在微秒级）。
 */
SEC("xdp")
int mirage_xdp_dns(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;

    if (eth->h_proto != bpf_htons(ETH_P_IP)) return XDP_PASS;

    // P0-06: 组播/广播源 MAC → 异常帧, 放行。
    if ((eth->h_source[0] & 1) != 0) return XDP_PASS;

    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) return XDP_PASS;

    // 有 IP options (ihl>5) 则 (iph+1) 与后面硬编码 offset=54 都假设的 20B IP 头不成立,
    // udph 会错落进 options 区。这类包少见, 直接放行交内核 (与 tc_divert.c 同款守卫)。
    if (iph->ihl != 5) return XDP_PASS;

    // P0-06: 拒绝 IPv4 分片 (MF 标志置位或分片偏移非 0)。非首片没有完整 UDP 头/DNS
    // 报文, 对其哈希会把分片载荷当域名解析。
    if (iph->frag_off & bpf_htons(0x3fff)) return XDP_PASS;

    // P0-06: 拒绝非法源地址 —— 0.0.0.0 / 广播 / 组播 / 回环都不是合法查询源。
    __u32 saddr_h = bpf_ntohl(iph->saddr);
    if (saddr_h == 0 || saddr_h == 0xffffffff) return XDP_PASS;
    if ((saddr_h & 0xf0000000) == 0xe0000000) return XDP_PASS; // 224.0.0.0/4 组播
    if ((saddr_h & 0xff000000) == 0x7f000000) return XDP_PASS; // 127.0.0.0/8 回环

    if (iph->protocol != IPPROTO_UDP) return XDP_PASS;

    struct udphdr *udph = (void *)(iph + 1);
    if ((void *)(udph + 1) > data_end) return XDP_PASS;

    // Check if it's a DNS query (Port 53)
    if (udph->dest != bpf_htons(53)) return XDP_PASS;

    // P0-06: 源端口 53 → 这是响应包而非查询, 绝不改写响应。
    if (udph->source == bpf_htons(53)) return XDP_PASS;

    struct dns_hdr *dns = (void *)(udph + 1);
    if ((void *)(dns + 1) > data_end) return XDP_PASS;

    // Only process standard queries (qdcount == 1, flags query)
    if (dns->qdcount != bpf_htons(1) || (dns->flags & bpf_htons(0x8000))) return XDP_PASS;

    // P0-06: DNS Opcode 必须为 0 (标准查询); 非 0 (inverse query、STATUS 等) → 放行。
    if (dns->flags & bpf_htons(0x7800)) return XDP_PASS;

    // 只处理【无附加/权威段】的裸查询。带 EDNS0 OPT (arcount≥1, 现代客户端近乎必带)
    // 或权威段时, 本程序把 answer 追加在问题段之后会覆盖 OPT 记录、且不重排 arcount →
    // 回畸形响应致客户端 SERVFAIL/重试。这类查询交用户态 DNS server 正确处理。
    if (dns->ancount != 0 || dns->nscount != 0 || dns->arcount != 0) return XDP_PASS;

    // P0-06: 校验声明长度 —— tot_len/udph->len 必须自洽, 且 QNAME+QTYPE+QCLASS
    // (即 answer_offset) 必须落在声明的 IP 包内。否则长度在撒谎, 下方追加的 answer
    // 会写出包体或产出畸形响应。以太网最小帧填充 (<60B 帧) 只会让 data_end 更大,
    // 对 data_end 的检查天然满足。
    __u16 tot_len = bpf_ntohs(iph->tot_len);
    __u16 udp_len = bpf_ntohs(udph->len);
    if (tot_len < sizeof(*iph) + sizeof(*udph) + sizeof(*dns)) return XDP_PASS; // < 40
    if (udp_len < sizeof(*udph) + sizeof(*dns)) return XDP_PASS;                 // < 20
    if (tot_len != sizeof(*iph) + udp_len) return XDP_PASS;                      // IP 载荷长度须与 UDP 长度精确一致
    // 用标量差值 (data_end - data) 校验总长, 避免 tot_len 溢出栈后 data + tot_len 触发 BPF verifier 拒载
    if ((long)(data_end - data) < (long)(sizeof(*eth) + tot_len)) return XDP_PASS; // 声明 IP 包超出帧

    __u32 offset = sizeof(*eth) + sizeof(*iph) + sizeof(*udph) + sizeof(*dns);

    // Hash the QNAME. 解析失败 (截断/压缩指针/非法 label/种子缺失) 直接 XDP_PASS,
    // 绝不哈希半个名字, 避免与缓存中合法域名碰撞而劫持流量。
    struct dns_hash_key domain_hash = {0};
    if (!hash_domain(data, data_end, &offset, &domain_hash)) return XDP_PASS;

    // Check QTYPE and QCLASS
    if (data + offset + 4 > data_end) return XDP_PASS;
    __u16 qtype = bpf_ntohs(*((__u16 *)(data + offset)));
    __u16 qclass = bpf_ntohs(*((__u16 *)(data + offset + 2)));

    // Only intercept A records (QTYPE 1) in the IN class (QCLASS 1)
    if (qtype != 1 || qclass != 1) return XDP_PASS;

    // Lookup Fake-IP in BPF Map (128 位 keyed 哈希)
    __u32 *fake_ip = bpf_map_lookup_elem(&mirage_dns_cache, &domain_hash);
    if (!fake_ip) return XDP_PASS; // Cache miss, let userspace handle it

    // Cache hit! Construct DNS Response

    // 先快照 fake IP 并算好 answer 位置: bpf_xdp_adjust_tail 一旦失败, XDP_PASS
    // 必须把原始未改动的查询包交还内核, 所以尾部扩容成功之前不得改动任何
    // 头部字节 (MAC/IP/UDP/DNS flags)。
    __u32 ip_val = *fake_ip;
    __u32 answer_offset = offset + 4; // 越过 QTYPE(2) + QCLASS(2)

    // P0-06: answer 必须精确紧贴 UDP 问题段末尾 (排除尾部垃圾/EDNS 残片);
    // 且 +16B 后的 IP 包不得超过网卡 MTU。mtu=0 只保留 IPv4 16 位长度上限。
    if (answer_offset != sizeof(*eth) + sizeof(*iph) + udp_len) return XDP_PASS;
    __u32 zero = 0;
    const struct dns_xdp_cfg *xcfg = bpf_map_lookup_elem(&mirage_dns_cfg, &zero);
    if (xcfg && xcfg->mtu && (__u32)tot_len + 16 > xcfg->mtu) return XDP_PASS;
    if ((__u32)tot_len + 16 > 0xffff) return XDP_PASS;

    // 扩容 16 字节以容纳 answer 记录; 失败则原始查询干净放行。
    if (bpf_xdp_adjust_tail(ctx, 16)) return XDP_PASS;

    // adjust_tail 可能搬动缓冲区: 重新取 data/data_end 与全部头部指针。
    data = (void *)(long)ctx->data;
    data_end = (void *)(long)ctx->data_end;
    eth = data;
    iph = (void *)(eth + 1);
    udph = (void *)(iph + 1);
    dns = (void *)(udph + 1);

    // 动任何字节之前重新校验全部头部 + answer 区边界 —— 若某项越界, 此时
    // 包仍未被改动, XDP_PASS 安全。
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if ((void *)(iph + 1) > data_end) return XDP_PASS;
    if ((void *)(udph + 1) > data_end) return XDP_PASS;
    if ((void *)(dns + 1) > data_end) return XDP_PASS;
    // 跨 bpf_xdp_adjust_tail 调用后显式重声明 answer_offset 上界 (≤ 54 + 256 + 4 = 314),
    // 防止 verifier 对栈回载标量报 unbounded min/max value。
    if (answer_offset > 512) return XDP_PASS;
    if (data + answer_offset + 16 > data_end) return XDP_PASS;

    // 1. Swap MAC addresses
    __u8 tmp_mac[ETH_ALEN];
    __builtin_memcpy(tmp_mac, eth->h_source, ETH_ALEN);
    __builtin_memcpy(eth->h_source, eth->h_dest, ETH_ALEN);
    __builtin_memcpy(eth->h_dest, tmp_mac, ETH_ALEN);

    // 2. Swap IP addresses
    __u32 tmp_ip = iph->saddr;
    iph->saddr = iph->daddr;
    iph->daddr = tmp_ip;

    // 3. Swap UDP ports
    __u16 tmp_port = udph->source;
    udph->source = udph->dest;
    udph->dest = tmp_port;

    // 4. Modify DNS header (QR=1, RA=1, ANCOUNT=1; P0-06: 保留请求的 RD 位)
    dns->flags = bpf_htons(0x8080) | (dns->flags & bpf_htons(0x0100)); // Standard response, No error, echo RD
    dns->ancount = bpf_htons(1);

    // 5. Append Answer section
    // QNAME is already there, we append a pointer to it + Type + Class + TTL + RDLENGTH + RDATA
    // Write answer (16 bytes)
    // Name pointer (0xC00C) pointing to the QNAME
    *((__u16 *)(data + answer_offset)) = bpf_htons(0xC00C);
    // Type A (1)
    *((__u16 *)(data + answer_offset + 2)) = bpf_htons(1);
    // Class IN (1)
    *((__u16 *)(data + answer_offset + 4)) = bpf_htons(1);
    // TTL (60) — 与用户态 Fake-IP TTL 对齐; 不用 1s (1s 会引发 Windows DNS 查询风暴)
    *((__u32 *)(data + answer_offset + 6)) = bpf_htonl(60);
    // RDLENGTH (4)
    *((__u16 *)(data + answer_offset + 10)) = bpf_htons(4);
    // RDATA (Fake IP)
    *((__u32 *)(data + answer_offset + 12)) = ip_val;

    // 6. Update lengths and checksums (headers 已在 adjust_tail 后重新取值并校验边界)
    __u16 new_udp_len = bpf_ntohs(udph->len) + 16;
    udph->len = bpf_htons(new_udp_len);
    iph->tot_len = bpf_htons(bpf_ntohs(iph->tot_len) + 16);
    
    // UDP checksum=0 means "no checksum" per RFC 768 — legal for IPv4 UDP.
    // 实测在常见 Linux + 网卡组合下客户端能正确接收 (XDP_TX 通常直接回 NIC,
    // 不经过路径上的 NAT/防火墙). 但存在已知风险:
    //
    //   如果用户反馈 "tcpdump 能抓到 XDP 返回的 DNS 响应包, 但客户端解析
    //   失败/超时" → 大概率就是中间设备 (严格的企业防火墙 / 古怪 NAT) 丢
    //   弃了 checksum=0 的 UDP 包. 此时需要补上 RFC 768 的 UDP 增量校验
    //   和计算 (包括 IPv4 伪首部), 不能再用 0 偷懒.
    udph->check = 0;
    
    // Recalculate IP checksum (RFC 1071)
    iph->check = 0;
    __u32 csum = 0;
    __u16 *ptr = (__u16 *)iph;
    #pragma unroll
    for (__u32 i = 0; i < sizeof(*iph) / 2; i++) {
        csum += *ptr++;
    }
    csum = (csum & 0xffff) + (csum >> 16);
    iph->check = ~(__u16)(csum + (csum >> 16));

    return XDP_TX;
}

char _license[] SEC("license") = "GPL";
