// TC ingress 透明分流 (eBPF TPROXY, 无 iptables/nftables)
//
// 挂在 LAN 网卡 tc clsact ingress. sk_lookup 只在本地投递触发, 抓不到转发的
// 裸-IP 流量; 本程序在 tc 层用 bpf_sk_assign 把要代理的转发流量"偷"进本地透明
// 监听 socket (等价 iptables TPROXY target, 但纯 eBPF 程序化挂载、无感)。
//
// Step 1: 跳过私网/本地, 其余 TCP(SYN+已建)/UDP 全 assign 给监听口, 分流(代理
// vs 直连)暂交用户态 router。Step 2 会在此加 LPM trie 做 BPF 内分流。
//
// 关键: 监听 socket 必须 IP_TRANSPARENT (收非本地目的包); sk_assign 后原始目的
// 地由 IP_TRANSPARENT/IP_RECVORIGDSTADDR 保留, 无需改包、无需 conntrack。

#include <linux/bpf.h>
#include <stddef.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/in.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// linux/icmp.h 会拖进 linux/if.h → glibc sys/socket.h (需 stubs-32.h, BPF 编不了),
// 故不 include, 手动补需要的常量与最小 ICMP 头 (只用前 4 字节 type/code/checksum)。
#ifndef IPPROTO_ICMP
#define IPPROTO_ICMP 1
#endif
#define ICMP_ECHO 8
#define ICMP_ECHOREPLY 0
struct icmp_min_hdr {
    __u8 type;
    __u8 code;
    __be16 checksum;
};

// 同理不 include linux/ipv6.h (会拖进 glibc 依赖头), 手动补最小 IPv6 固定头
// (40 字节: v_tc_fl(4) + payload_len(2) + nexthdr(1) + hop_limit(1) + saddr(16) + daddr(16),
// 自然对齐无填充, 字段偏移与线协议一致)。只读判定用, 不改包。
#ifndef IPPROTO_ICMPV6
#define IPPROTO_ICMPV6 58
#endif
struct ipv6_min_hdr {
    __be32 v_tc_fl;     // version(4)+traffic class(8)+flow label(20)
    __be16 payload_len;
    __u8 nexthdr;
    __u8 hop_limit;
    __be32 saddr[4];    // 网络序
    __be32 daddr[4];    // 网络序
};

#define MIRAGE_FWMARK 0x1 // 被劫持包打此 mark, 配 ip rule fwmark→local 路由表

struct divert_cfg {
    __u32 listen_port; // 透明监听端口 (host order)
    __u32 mtu;         // MSS clamp: max_mss = mtu-40; 0 或 <68 表示关闭
    __be32 fakeip_net; // fake-IP 段网络地址 (网络序); 0 表示未启用 fake-IP
    __be32 fakeip_mask; // fake-IP 段掩码 (网络序); 0 关闭 ICMP echo 反射
    __u32 dns_hijack;  // P0-07: 0/1。启用时 TCP/UDP dport==53 强制分流 (在
                       // is_direct_dst/direct_cidr 之前检查, 私网/国内 DNS 无法绕过)
    __u32 ipv6_fail_closed; // H-4: 0/1。启用时非白名单 IPv6 转发流量 TC_ACT_SHOT;
                            // 默认 0 = 旧行为 (IPv6 一律放行), 向后兼容
};

// TCP SYN MSS clamp: 转发的 SYN/SYN-ACK 若 MSS 选项超 (mtu-40) 则钳制, 防小 MTU
// 路径 (PPPoE/隧道) 大段无法分片致大传输卡死。借鉴 landscape xdp_mss。
static __always_inline void clamp_tcp_mss(struct __sk_buff *skb, struct tcphdr *th,
                                          __u16 max_mss, void *data_end) {
    __u8 doff = th->doff * 4;
    if (doff <= 20)
        return;
    __u32 opt_base = ETH_HLEN + sizeof(struct iphdr) + 20; // 54 (ihl==5)
    __u32 csum_off = ETH_HLEN + sizeof(struct iphdr) + offsetof(struct tcphdr, check);
    __u8 *opt = (__u8 *)th + 20;
    __u32 opts_len = doff - 20;
    __u32 pos = 0;

#pragma unroll
    for (int i = 0; i < 10; i++) {
        if (pos + 2 > opts_len)
            break;
        if ((void *)(opt + 2) > data_end)
            break;
        __u8 kind = opt[0];
        if (kind == 0)
            break;
        if (kind == 1) {
            opt++;
            pos++;
            continue;
        }
        __u8 olen = opt[1];
        if (olen < 2)
            break;
        if (pos + olen > opts_len)
            break;
        if (kind == 2 && olen == 4) {
            if ((void *)(opt + 4) > data_end)
                break;
            __be16 old_mss = *(__be16 *)(opt + 2);
            if (bpf_ntohs(old_mss) > max_mss) {
                __be16 new_mss = bpf_htons(max_mss);
                bpf_l4_csum_replace(skb, csum_off, old_mss, new_mss, 2);
                bpf_skb_store_bytes(skb, opt_base + pos + 2, &new_mss, sizeof(new_mss), 0);
            }
            break;
        }
        pos += olen;
        opt += olen;
    }
}

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct divert_cfg);
} tc_divert_cfg SEC(".maps");

// 直连 CIDR 集 (用户态灌: 国内 geoip)。命中 → 不劫持, 交内核正常转发。
// 私网/本地/组播已由 is_direct_dst 硬编码兜底, 这里只放可加载的 geoip 段。
struct lpm_key {
    __u32 prefixlen;
    __be32 addr; // 网络序, 与 ip->daddr 同布局
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 65536);
    __type(key, struct lpm_key);
    __type(value, __u8);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} direct_cidr SEC(".maps");

// 私网/本地/组播/广播 → 不劫持 (交内核正常处理)
static __always_inline int is_direct_dst(__u32 daddr_be) {
    __u32 d = bpf_ntohl(daddr_be);
    if ((d & 0xff000000) == 0x0a000000) return 1; // 10.0.0.0/8
    if ((d & 0xfff00000) == 0xac100000) return 1; // 172.16.0.0/12
    if ((d & 0xffff0000) == 0xc0a80000) return 1; // 192.168.0.0/16
    if ((d & 0xffc00000) == 0x64400000) return 1; // 100.64.0.0/10 (CGNAT/Tailscale/mesh/K8s)
    if ((d & 0xffff0000) == 0xa9fe0000) return 1; // 169.254.0.0/16 (链路本地/云元数据)
    if ((d & 0xff000000) == 0x7f000000) return 1; // 127.0.0.0/8
    if ((d & 0xf0000000) == 0xe0000000) return 1; // 224.0.0.0/4 multicast
    if (d == 0xffffffff) return 1;                // 255.255.255.255
    return 0;
}

// ::1 判定: 12 零字节 + 末 4 字节网络序 00 00 00 01。
static __always_inline int is_v6_loopback(const __be32 *a) {
    return a[0] == 0 && a[1] == 0 && a[2] == 0 && bpf_ntohl(a[3]) == 1;
}

// ── IPv6 fail-closed (H-4) ──
// cfg->ipv6_fail_closed 开启时: 除白名单外, 转发的 IPv6 流量一律 TC_ACT_SHOT ——
// 防止全球单播 IPv6 绕过透明代理裸奔 (旧行为是无条件放行, 属旁路路径)。
// 白名单 (无条件放行, 防断网):
//   1. ICMPv6 (nexthdr=58): SLAAC / NDP / RA 命脉, 丢了网络瘫;
//   2. 链路本地 fe80::/10 (源或目的首字节 0xfe 且次字节 & 0xc0 == 0x80);
//   3. 组播 ff00::/8 (目的首字节 0xff): MLD/NDP 组播;
//   4. 环回 ::1 (源或目的)。
// 关闭 (默认) 时保持旧行为 TC_ACT_OK 放行, 完全向后兼容。
// verifier 约束: 只做一次固定头部越界检查 + 无循环的字节判定, 无 pkt_end 指针算术。
static __always_inline int ipv6_fail_closed_check(void *ip6_raw, void *data_end) {
    __u32 zero = 0;
    struct divert_cfg *cfg6 = bpf_map_lookup_elem(&tc_divert_cfg, &zero);
    if (!cfg6 || !cfg6->ipv6_fail_closed)
        return TC_ACT_OK; // 未启用: 保持旧放行行为

    struct ipv6_min_hdr *ip6 = ip6_raw;
    if ((void *)(ip6 + 1) > data_end)
        return TC_ACT_OK; // 头部不全: 放行, 不因解析失败误杀

    // ① ICMPv6: SLAAC/NDP/RA 命脉, 无条件放行
    if (ip6->nexthdr == IPPROTO_ICMPV6)
        return TC_ACT_OK;

    // ② 链路本地 fe80::/10: 源或目的首字节 0xfe 且次字节 & 0xc0 == 0x80
    //    (host order 判定: 高 10 bit == 0b1111111010)
    __u32 s0 = bpf_ntohl(ip6->saddr[0]);
    __u32 d0 = bpf_ntohl(ip6->daddr[0]);
    if ((s0 & 0xffc00000) == 0xfe800000 || (d0 & 0xffc00000) == 0xfe800000)
        return TC_ACT_OK;

    // ③ 组播 ff00::/8: 目的首字节 0xff
    if ((d0 & 0xff000000) == 0xff000000)
        return TC_ACT_OK;

    // ④ 环回 ::1: 源或目的
    if (is_v6_loopback(ip6->saddr) || is_v6_loopback(ip6->daddr))
        return TC_ACT_OK;

    // ⑤ 其余 (全球单播 2000::/3 等): fail-closed 丢弃, 防绕过透明代理
    return TC_ACT_SHOT;
}

// fake-IP ICMP echo 本地反射: LAN 客户端 ping 一个代理域名 (DNS 回的 fake-IP) 时,
// fake-IP 无真实主机, echo request 转发出去无路由被丢 → ping 超时。这里就地把
// Echo Request 翻成 Echo Reply 弹回客户端, 让 ping "通" (RTT 是本机假值, 真隧道 RTT
// 是后续 roadmap 项)。对齐 Clash/sing-box 的 fake-ip ping 体验。
//
// 变换: 交换 MAC、交换 IP src/dst (IP 校验和是各 16bit 字的反码和, 交换 src↔dst
// 不改总和, 保持有效)、type 8→0、ICMP 校验和增量修正 (只 type 字节变)。
// TTL 不动 (客户端直连一跳, 保持 IP 校验和有效)。redirect 回同网卡 egress。
static __always_inline int reflect_icmp_echo(struct __sk_buff *skb, struct ethhdr *eth,
                                             struct iphdr *ip, struct icmp_min_hdr *icmp) {
    // MAC 交换
    __u8 mac[6];
    __builtin_memcpy(mac, eth->h_dest, 6);
    __builtin_memcpy(eth->h_dest, eth->h_source, 6);
    __builtin_memcpy(eth->h_source, mac, 6);
    // IP src/dst 交换 (IP 校验和不变)
    __be32 t = ip->saddr;
    ip->saddr = ip->daddr;
    ip->daddr = t;
    // ICMP type 8→0: type/code 16bit 字由 0x0800 变 0x0000, 反码和减 0x0800,
    // 故校验和 (= ~和) 加 0x0800, 带环绕进位。
    __u32 c = bpf_ntohs(icmp->checksum) + 0x0800;
    c = (c & 0xffff) + (c >> 16);
    icmp->checksum = bpf_htons((__u16)c);
    icmp->type = ICMP_ECHOREPLY; // 0
    return bpf_redirect(skb->ifindex, 0); // 同网卡 egress 弹回 client
}

SEC("classifier")
int tc_divert(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // P0-07: 非线性 SKB (frag_list/分页) —— 仅当线性头部不足 94B (eth+IP+最大 TCP 头)
    // 且 skb 还有更多字节时调用 bpf_skb_pull_data, 避免对 pkt_end 做减法 (BPF verifier 风险)
    // 也避免对线性头已 >= 94B 的大包/GRO 包做多余拉取。
    if (data + ETH_HLEN + sizeof(struct iphdr) + 60 > data_end) {
        __u32 want = ETH_HLEN + sizeof(struct iphdr) + 60;
        if (want > skb->len)
            want = skb->len;
        if (want > 0 && bpf_skb_pull_data(skb, want))
            return TC_ACT_OK; // 拉取失败 (少见): 放行, 不阻断正常转发
        data = (void *)(long)skb->data;
        data_end = (void *)(long)skb->data_end;
    }

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;
    // H-4: IPv6 走独立分支 —— ipv6_fail_closed 关闭时保持旧行为 (放行), 开启时
    // 白名单外 fail-closed (见 ipv6_fail_closed_check)。放在 IPv4 判定之前。
    if (eth->h_proto == bpf_htons(ETH_P_IPV6))
        return ipv6_fail_closed_check((void *)(eth + 1), data_end);
    // ⚠️ 架构限制: tc_divert 的分流 (sk_assign) 仅处理 IPv4 —— 非 IPv4/IPv6 包一律
    // TC_ACT_OK 原样放行。这与 IPv4-only 的 fake-IP (dns_xdp.c 只匹配 ETH_P_IP)
    // 及 transparent.rs 的监听器保持一致。双栈 LAN 部署须知: IPv6 流量当前仍**不会**
    // 被透明分流; H-4 前 IPv6 一律放行 (旁路风险), 现在可经 `ipv6_fail_closed` 开启
    // 白名单外丢弃 (见上方分支)。SLAAC/NDP (ICMPv6) 在 fail-closed 下恒放行, 不会断网。
    if (eth->h_proto != bpf_htons(ETH_P_IP))
        return TC_ACT_OK;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return TC_ACT_OK;
    if (ip->ihl != 5) // 有 IP options 的少见, 简化跳过
        return TC_ACT_OK;
    // cfg 上移 (MSS clamp 需 mtu; listen_port 后面 assign 用)。
    __u32 zero = 0;
    struct divert_cfg *cfg = bpf_map_lookup_elem(&tc_divert_cfg, &zero);
    if (!cfg)
        return TC_ACT_OK;

    // P0-07: IPv4 分片检查 —— 置于任何 L4 头 cast 与分流判定之前。非首片 (偏移>0)
    // 或 MF 置位的包没有完整 L4 头: cast 成 tcphdr/udph 读端口会把分片载荷当头部
    // 误判。目的在 Fake-IP 段 → fail-closed 丢弃 (绝不泄漏到 WAN); 否则放行。
    if (ip->frag_off & bpf_htons(0x3fff)) {
        if (cfg->fakeip_mask && (ip->daddr & cfg->fakeip_mask) == cfg->fakeip_net)
            return TC_ACT_SHOT;
        return TC_ACT_OK;
    }

    // fake-IP ICMP echo 本地反射 (仅 fake-IP 段, 见 reflect_icmp_echo 注释)。
    // TCP/UDP 都不是 → 不影响下方分流路径; 只在 fakeip_mask 非 0 (启用 fake-IP) 时生效。
    if (ip->protocol == IPPROTO_ICMP) {
        if (cfg->fakeip_mask && (ip->daddr & cfg->fakeip_mask) == cfg->fakeip_net) {
            struct icmp_min_hdr *icmp = (void *)(ip + 1);
            if ((void *)(icmp + 1) > data_end)
                return TC_ACT_OK;
            if (icmp->type != ICMP_ECHO || icmp->code != 0)
                return TC_ACT_OK; // 只反射 Echo Request, 其余 (unreachable 等) 交内核
            return reflect_icmp_echo(skb, eth, ip, icmp);
        }
        return TC_ACT_OK;
    }

    // 转发 TCP SYN 钳 MSS: 放在分流判定前, 覆盖直连 (TC_ACT_OK) 路径 —— 直连转发的
    // 大段才是 PMTU 黑洞高发区。改包后指针失效, 重新取。
    if (cfg->mtu >= 68 && ip->protocol == IPPROTO_TCP) {
        struct tcphdr *th = (void *)(ip + 1);
        if ((void *)(th + 1) <= data_end && th->syn) {
            clamp_tcp_mss(skb, th, (__u16)(cfg->mtu - 40), data_end);
            data = (void *)(long)skb->data;
            data_end = (void *)(long)skb->data_end;
            eth = data;
            if ((void *)(eth + 1) > data_end)
                return TC_ACT_OK;
            ip = (void *)(eth + 1);
            if ((void *)(ip + 1) > data_end)
                return TC_ACT_OK;
        }
    }

    // ── P0-07: 检查顺序重排 (全部在 is_direct_dst / direct_cidr LPM 之前) ──
    // ① Fake-IP 段: fake-IP 地址无真实主机, 必须分流给 Mirage 监听; listener 不在
    //    时 fail-closed 丢弃 (见下方 !sk 分支), 绝不泄漏 Fake-IP 到 WAN。
    int in_fakeip = 0;
    if (cfg->fakeip_mask && (ip->daddr & cfg->fakeip_mask) == cfg->fakeip_net)
        in_fakeip = 1;

    // ② dns_hijack: TCP/UDP dport==53 (且非 sport==53 的响应) 强制分流 —— 在
    //    is_direct_dst/direct_cidr 之前检查, 私网/国内 DNS 段无法绕过 port-53 劫持。
    //    TCP/UDP 的 L4 头前 4 字节布局相同: sport(2)+dport(2) (ihl==5 已校验)。
    int hijack53 = 0;
    if (cfg->dns_hijack && (ip->protocol == IPPROTO_TCP || ip->protocol == IPPROTO_UDP)) {
        __u8 *l4 = (__u8 *)ip + sizeof(struct iphdr);
        if ((void *)(l4 + 4) <= data_end) {
            __be16 sport, dport;
            __builtin_memcpy(&sport, l4, 2);
            __builtin_memcpy(&dport, l4 + 2, 2);
            if (dport == bpf_htons(53) && sport != bpf_htons(53))
                hijack53 = 1;
        }
    }

    // ③ Fake-IP 的非 TCP/UDP 流量 (ICMP echo 已在上方反射): 无法 sk_assign 给
    //    SOCK listener → fail-closed 丢弃, 绝不泄漏到 WAN。
    if (in_fakeip && ip->protocol != IPPROTO_TCP && ip->protocol != IPPROTO_UDP)
        return TC_ACT_SHOT;

    // ④ 直连判定: Fake-IP / 被劫持流量跳过 (强制分流); 其余走私网 + geoip 直连段。
    if (!in_fakeip && !hijack53) {
        if (is_direct_dst(ip->daddr))
            return TC_ACT_OK;
        // 命中 geoip 直连段 → 不劫持
        struct lpm_key k = { .prefixlen = 32, .addr = ip->daddr };
        if (bpf_map_lookup_elem(&direct_cidr, &k))
            return TC_ACT_OK;
    }

    __be16 lport = bpf_htons((__u16)cfg->listen_port);

    struct bpf_sock *sk = 0;

    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *th = (void *)(ip + 1);
        if ((void *)(th + 1) > data_end)
            return TC_ACT_OK;

        // 只对新连接的首 SYN 做 sk_assign → 透明 listener。已建连接的后续包
        // (含完成握手的 3rd ACK, 此时内核侧是 NEW_SYN_RECV request_sock) 若也
        // sk_assign 会打断 tcp_check_req 把 child 入 accept 队列的正常流程 →
        // 握手悬死 + RST。对它们只打 fwmark 走本地投递, 让内核自身的 established
        // 查找命中 child (child 靠 IP_TRANSPARENT 绑非本地 foreign 目的)。
        if (th->syn && !th->ack) {
            struct bpf_sock_tuple lt = {};
            lt.ipv4.daddr = bpf_htonl(0x7f000001); // 通配匹配 0.0.0.0:lport
            lt.ipv4.dport = lport;
            sk = bpf_sk_lookup_tcp(skb, &lt, sizeof(lt.ipv4), BPF_F_CURRENT_NETNS, 0);
            if (!sk)
                return in_fakeip ? TC_ACT_SHOT : TC_ACT_OK; // P0-07: Fake-IP fail-closed
            goto assign;
        }
        // 已建流: 仅打 mark, 交内核本地投递 + established 查找。
        // 打 mark 前先探一下透明 listener 还在不在: 进程被 SIGKILL / 优雅停止后本
        // 程序仍挂在网卡上 (tc 过滤器持有 prog 引用, 不随进程消失), 而 fwmark→local
        // 路由表的 ip rule 由独立的 mirage-gw-nat.service 装、只在卸载时删。两者叠加
        // 会把 LAN 的每个已建流包引到 local 表却无 socket 可收 → 整段非直连 TCP 黑洞。
        // listener 不在就别打 mark, 让包走正常转发 —— 代理没了顶多不加速, 不该断网。
        struct bpf_sock_tuple lt = {};
        lt.ipv4.daddr = bpf_htonl(0x7f000001);
        lt.ipv4.dport = lport;
        sk = bpf_sk_lookup_tcp(skb, &lt, sizeof(lt.ipv4), BPF_F_CURRENT_NETNS, 0);
        if (!sk)
            return in_fakeip ? TC_ACT_SHOT : TC_ACT_OK; // P0-07: Fake-IP fail-closed
        bpf_sk_release(sk);
        skb->mark = MIRAGE_FWMARK;
        return TC_ACT_OK;
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *uh = (void *)(ip + 1);
        if ((void *)(uh + 1) > data_end)
            return TC_ACT_OK;

        // UDP: 直接 assign 给主监听 socket (它靠 IP_ORIGDSTADDR 逐包 demux)
        struct bpf_sock_tuple lt = {};
        lt.ipv4.daddr = bpf_htonl(0x7f000001);
        lt.ipv4.dport = lport;
        sk = bpf_sk_lookup_udp(skb, &lt, sizeof(lt.ipv4), BPF_F_CURRENT_NETNS, 0);
        if (!sk)
            return in_fakeip ? TC_ACT_SHOT : TC_ACT_OK; // P0-07: Fake-IP fail-closed
        goto assign;
    }
    return TC_ACT_OK;

assign:
    bpf_sk_assign(skb, sk, 0);
    // sk_assign 只设 skb->sk; 还需打 fwmark, 配 ip rule fwmark→local 路由表,
    // 否则外网目的 + ip_forward 会走转发路径, 不进 ip_local_deliver。
    skb->mark = MIRAGE_FWMARK;
    bpf_sk_release(sk);
    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";
