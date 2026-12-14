#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP     0x0800
#define ETH_P_IPV6   0x86DD
#define ETH_P_ARP    0x0806
#define ETH_P_8021Q  0x8100
#define ETH_P_8021AD 0x88A8

struct vlan_hdr_local {
    __be16 tci; // VLAN ID and priority information
    __be16 encapsulated_proto; // VLAN's actual protocol like IPv4
};

struct packet_headers {
    struct ethhdr *eth;
    struct iphdr *ip;
    struct tcphdr *tcp;
    struct udphdr *udp;
};

// Packet map for counter 
enum action {
    ACTION_PASS = 0,
    ACTION_DROP = 1,
    ACTION_TX = 2,
    ACTION_REDIRECT = 3,
    ACTION_MAX = 4,
};

// per cpu stats
struct packet_stats {
    __u64 packets;
    __u64 bytes;
};

// cpu map with its own action stats
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, ACTION_MAX);

    __type(key, __u32);
    // xdp entry here
    __type(value, struct packet_stats);

} action_stats SEC(".maps");

// record one packet against action
static __always_inline void record_action(
    struct xdp_md *ctx,
    __u32 action
)
{
    __u32 key = action;
    struct packet_stats *stats;
    stats = bpf_map_lookup_elem(&action_stats, &key);
    if (!stats)
        return;
    __u64 packet_size =
        (__u64)(ctx->data_end - ctx->data);
    stats->packets += 1;
    stats->bytes += packet_size;
}

static __always_inline int parse_ethhdr(void *data, void *data_end, struct packet_headers *hdr) {
    struct ethhdr *eth = data;
    // Is ethernet header available ?
    if ((void *)(eth + 1) > data_end)
        return -1;
    // read the ether type
    hdr->eth = eth;
    __u16 proto = bpf_ntohs(eth->h_proto);
    void *offset = (void *)(eth + 1);
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (proto != ETH_P_8021Q &&
            proto != ETH_P_8021AD)
            break;
        struct vlan_hdr_local *vlan = offset;
        if ((void *)(vlan + 1) > data_end)
            return -1;
        proto = bpf_ntohs(vlan->encapsulated_proto);
        offset = (void *)(vlan + 1);
    }
    return proto;
}

static __always_inline struct iphdr *parse_iphdr(void *offset, void *data_end) {
    struct iphdr *iph = offset;
    if ((void *)(iph + 1) > data_end)
        return NULL;
    if (iph->version != 4)
        return NULL;
    // invalid ipv4
    if (iph->ihl < 5)
        return NULL;
    __u32 ip_header_length = iph->ihl * 4;
    if ((void *)iph + ip_header_length > data_end)
        return NULL;
    return iph;
}

static __always_inline struct tcphdr *parse_tcphdr(struct iphdr *iph, void *data_end) {
    __u32 ip_header_length = iph->ihl * 4;
    struct tcphdr *tcp =
        (void *)iph + ip_header_length;
    if ((void *)(tcp + 1) > data_end)
        return NULL;
    if (tcp->doff < 5)
        return NULL;
    __u32 tcp_header_length = tcp->doff * 4;
    if ((void *)tcp + tcp_header_length > data_end)
        return NULL;
    return tcp;
}

static __always_inline struct udphdr *parse_udphdr(struct iphdr *iph, void *data_end) {
    __u32 ip_header_length = iph->ihl * 4;
    struct udphdr *udp =
        (void *)iph + ip_header_length;
    if ((void *)(udp + 1) > data_end)
        return NULL;
    return udp;
}

SEC("xdp")
int xdp_lb(struct xdp_md *ctx)
{
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct packet_headers hdr = {};
    int proto = parse_ethhdr(data, data_end, &hdr);
    if (proto < 0) return XDP_PASS;
    if (proto != ETH_P_IP) return XDP_PASS;
    void *ip_offset = (void *)(hdr.eth + 1);
    // skip VLAN headers to find IPv4
    if (bpf_ntohs(hdr.eth->h_proto) == ETH_P_8021Q || bpf_ntohs(hdr.eth->h_proto) == ETH_P_8021AD) {
        ip_offset = data + sizeof(struct ethhdr);
        #pragma unroll
        for (int i = 0; i < 2; i++) {
            struct vlan_hdr_local *vlan = ip_offset;
            if ((void *)(vlan + 1) > data_end) return XDP_PASS;
            __u16 vlan_proto = bpf_ntohs(vlan->encapsulated_proto);
            ip_offset = (void *)(vlan + 1);
            if (vlan_proto != ETH_P_8021Q && vlan_proto != ETH_P_8021AD) break;
        }
    }
    hdr.ip = parse_iphdr(ip_offset, data_end);
    if (!hdr.ip) return XDP_PASS;
    // non-initial IPv4 fragments have no l4 header here
    if (bpf_ntohs(hdr.ip->frag_off) & 0x1FFF) return XDP_PASS;
    if (hdr.ip->protocol == IPPROTO_TCP) {
        hdr.tcp = parse_tcphdr(hdr.ip, data_end);
        if (!hdr.tcp) return XDP_PASS;
        bpf_printk("TCP %pI4:%u -> %pI4:%u",&hdr.ip->saddr,bpf_ntohs(hdr.tcp->source),&hdr.ip->daddr,bpf_ntohs(hdr.tcp->dest));
    } else if (hdr.ip->protocol == IPPROTO_UDP) {
        hdr.udp = parse_udphdr(hdr.ip, data_end);
        if (!hdr.udp) return XDP_PASS;
        bpf_printk("UDP %pI4:%u -> %pI4:%u",&hdr.ip->saddr,bpf_ntohs(hdr.udp->source),&hdr.ip->daddr,bpf_ntohs(hdr.udp->dest));
    }
    record_action(ctx, ACTION_PASS);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "GPL";
