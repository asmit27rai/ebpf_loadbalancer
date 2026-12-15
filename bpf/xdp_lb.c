#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#define ETH_P_IP     0x0800
#define ETH_P_IPV6   0x86DD
#define ETH_P_ARP    0x0806
#define ETH_P_8021Q  0x8100
#define ETH_P_8021AD 0x88A8

#define MAX_BACKENDS     255
#define CLIENT_TX_SLOT   255

#define LB_MODE_NAT      0
#define LB_MODE_DSR      1

#define MAGLEV_SIZE 65537

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAGLEV_SIZE);
    __type(key, __u32);
    __type(value, __u32);
} maglev_A SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, MAGLEV_SIZE);
    __type(key, __u32);
    __type(value, __u32);
} maglev_B SEC(".maps");

// 0 = A active, 1 = B active
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} active_table_idx SEC(".maps");

// 1 = healthy, 0 = unhealthy
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} backend_health SEC(".maps");

// 0 = NAT will default, 1 = DSR IPIP encapsulation
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u32);
} lb_mode_map SEC(".maps");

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

// vip key having exactly 8 bytes (vip_ip->4, vip_port->2, proto->1, reserved->1)
struct vip_key {
    __be32 vip_ip;
    __be16 vip_port;
    __u8 proto;
    __u8 reserved;
};

// vip metadata having exactly 8 bytes (backend_start, backend_count)
struct vip_meta {
    __u32 backend_start;
    __u32 backend_count;
};

// backend val having exactly 28 bytes
struct backend_value {
    __be32 ip;
    __be16 port;
    __u8 mac[6];
    __u32 ifindex;
    __u8 lb_mac[6];
    __u16 reserved;
    __be32 lb_ip;
};

// reverse NAT key having exactly 16 bytes with zero hidden padding (4B -> 4B -> 2B -> 2B -> 1B -> 3B)
struct reverse_key {
    __be32 backend_ip;
    __be32 client_ip;
    __be16 backend_port;
    __be16 client_port;
    __u8 proto;
    __u8 reserved[3];
};

// reverse nat value having exactly 12 bytes with zero hidden padding
struct reverse_value {
    __be32 vip_ip;
    __be16 vip_port;
    __u8 client_mac[6];
};

struct mac_value {
    __u8 bytes[6];
};

enum ct_tcp_state {
    CT_NEW = 0,
    CT_ESTABLISHED = 1,
    CT_CLOSING = 2,
    CT_CLOSED = 3,
};

struct conntrack_key {
    __be32 src_ip;
    __be32 dst_ip;
    __be16 src_port;
    __be16 dst_port;
    __u8 proto;
    __u8 pad[3];
};

struct conntrack_value {
    __u64 last_seen_ns;
    __u32 backend_id;
    __u8 tcp_state;
    __u8 pad[3];
};

_Static_assert(sizeof(struct vip_key) == 8, "vip_key must be 8 bytes");
_Static_assert(sizeof(struct vip_meta) == 8, "vip_meta must be 8 bytes");
_Static_assert(sizeof(struct backend_value) == 28, "backend_value must be 28 bytes");
_Static_assert(sizeof(struct reverse_key) == 16, "reverse_key must be 16 bytes");
_Static_assert(sizeof(struct reverse_value) == 12, "reverse_value must be 12 bytes");
_Static_assert(sizeof(struct mac_value) == 6, "mac_value must be 6 bytes");
_Static_assert(sizeof(struct conntrack_key) == 16, "conntrack_key must be 16 bytes");
_Static_assert(sizeof(struct conntrack_value) == 16, "conntrack_value must be 16 bytes");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct vip_key);
    __type(value, struct vip_meta);
} vip_map SEC(".maps");
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, struct backend_value);
} backend_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(max_entries, 256);
    __type(key, __u32);
    __type(value, __u32);
} tx_ports SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct reverse_key);
    __type(value, struct reverse_value);
} reverse_map SEC(".maps");

// Stores lb's own client facing interface MAC
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct mac_value);
} lb_client_mac_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct conntrack_key);
    __type(value, struct conntrack_value);
} conntrack_map SEC(".maps");

static __always_inline __sum16 checksum_replace4(__sum16 checksum, __be32 old_value, __be32 new_value) {
    __u32 old_host = bpf_ntohl(old_value);
    __u32 new_host = bpf_ntohl(new_value);
    __u32 sum = (~bpf_ntohs(checksum)) & 0xFFFF;
    sum += (~(old_host >> 16)) & 0xFFFF;
    sum += (~old_host) & 0xFFFF;
    sum += (new_host >> 16) & 0xFFFF;
    sum += new_host & 0xFFFF;
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    return bpf_htons((__u16)(~sum));
}

static __always_inline __sum16 checksum_replace2(__sum16 checksum, __be16 old_value, __be16 new_value) {
    __u32 sum = (~bpf_ntohs(checksum)) & 0xFFFF;
    sum += (~bpf_ntohs(old_value)) & 0xFFFF;
    sum += bpf_ntohs(new_value) & 0xFFFF;
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    return bpf_htons((__u16)(~sum));
}

static __always_inline void update_ipv4_csum(struct iphdr *iph,__be32 old_addr,__be32 new_addr) {
    iph->check = checksum_replace4(iph->check,old_addr,new_addr);
}

static __always_inline int update_l4_csum(struct iphdr *iph,void *data_end,__be32 old_addr,__be32 new_addr) {
    __u32 ihl_bytes = iph->ihl * 4;
    void *l4_offset = (void *)iph + ihl_bytes;
    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = l4_offset;
        if ((void *)(tcp + 1) > data_end)
            return -1;
        if (tcp->doff < 5)
            return -1;
        if ((void *)tcp + tcp->doff * 4 > data_end)
            return -1;
        tcp->check = checksum_replace4(tcp->check,old_addr,new_addr);
        return 0;
    }
    if (iph->protocol == IPPROTO_UDP) {
        struct udphdr *udp = l4_offset;
        if ((void *)(udp + 1) > data_end)
            return -1;
        if (udp->check == 0) return 0;
        udp->check = checksum_replace4(udp->check,old_addr,new_addr);
        if (udp->check == 0) udp->check = bpf_htons(0xFFFF);
        return 0;
    }
    return -1;
}

static __always_inline int update_l4_port_csum(struct iphdr *iph, void *data_end, __be16 old_port, __be16 new_port, int source) {
    void *offset = (void *)iph + iph->ihl * 4;
    if (iph->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = offset;
        if ((void *)(tcp + 1) > data_end) return -1;
        if (tcp->doff < 5 || (void *)tcp + tcp->doff * 4 > data_end) return -1;
        tcp->check = checksum_replace2(tcp->check, old_port, new_port);
        if (source) tcp->source = new_port;
        else tcp->dest = new_port;
        return 0;
    }
    return -1;
}

// record one packet against xdp verdict
static __always_inline void record_action(struct xdp_md *ctx, __u32 action) {
    __u32 key = action;
    struct packet_stats *stats = bpf_map_lookup_elem(&action_stats, &key);
    if (!stats)
        return;
    __u64 packet_size = (__u64)(ctx->data_end - ctx->data);
    stats->packets += 1;
    stats->bytes += packet_size;
}

static __always_inline int record_and_return(struct xdp_md *ctx, int verdict) {
    switch (verdict) {
    case XDP_PASS:
        record_action(ctx, ACTION_PASS);
        break;
    case XDP_DROP:
        record_action(ctx, ACTION_DROP);
        break;
    case XDP_TX:
        record_action(ctx, ACTION_TX);
        break;
    case XDP_REDIRECT:
        record_action(ctx, ACTION_REDIRECT);
        break;
    default:
        record_action(ctx, ACTION_DROP);
        break;
    }
    return verdict;
}

static __always_inline int parse_ethhdr(void *data, void *data_end, struct packet_headers *hdr, void **next_hdr) {
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return -1;
    hdr->eth = eth;
    __u16 proto = bpf_ntohs(eth->h_proto);
    void *offset = (void *)(eth + 1);
    #pragma unroll
    for (int i = 0; i < 2; i++) {
        if (proto != ETH_P_8021Q && proto != ETH_P_8021AD)
            break;
        struct vlan_hdr_local *vlan = offset;
        if ((void *)(vlan + 1) > data_end)
            return -1;
        proto = bpf_ntohs(vlan->encapsulated_proto);
        offset = (void *)(vlan + 1);
    }
    *next_hdr = offset;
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
    if ((void *)iph + ip_header_length > data_end) return NULL;
    if (bpf_ntohs(iph->tot_len) < ip_header_length) return NULL;
    return iph;
}

static __always_inline struct tcphdr *parse_tcphdr(struct iphdr *iph, void *data_end) {
    __u32 ip_header_length = iph->ihl * 4;
    struct tcphdr *tcp = (void *)iph + ip_header_length;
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
    struct udphdr *udp = (void *)iph + ip_header_length;
    if ((void *)(udp + 1) > data_end) return NULL;
    if (bpf_ntohs(udp->len) < sizeof(struct udphdr))
        return NULL;
    return udp;
}

static __always_inline __u32 hash_word(__u32 hash, __u32 word) {
    #pragma unroll
    for (int i = 0; i < 4; i++) {
        hash ^= (word >> (i * 8)) & 0xff;
        hash *= 16777619U;
    }
    return hash;
}

static __always_inline __u32 flow_hash(struct iphdr *iph, __be16 src_port, __be16 dst_port) {
    __u32 hash = 2166136261U;
    hash = hash_word(hash, bpf_ntohl(iph->saddr));
    hash = hash_word(hash, bpf_ntohl(iph->daddr));
    hash = hash_word(hash, bpf_ntohs(src_port));
    hash = hash_word(hash, bpf_ntohs(dst_port));
    hash ^= iph->protocol;
    hash *= 16777619U;
    return hash;
}

static __always_inline __u8 next_tcp_state(struct tcphdr *tcp, __u8 cur_state) {
    if (tcp->rst)
        return CT_CLOSED;
    if (tcp->fin)
        return CT_CLOSING;
    if (tcp->syn && !tcp->ack)
        return CT_NEW;
    if (cur_state == CT_NEW || cur_state == CT_ESTABLISHED)
        return CT_ESTABLISHED;
    return cur_state;
}

static __always_inline __sum16 ipv4_csum(struct iphdr *iph) {
    iph->check = 0;
    __s64 csum = bpf_csum_diff(0, 0, (__be32 *)iph, sizeof(*iph), 0);
    if (csum < 0) return 0;
    __u32 sum = (__u32)csum;
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    return (__sum16)(~sum);
}

static __always_inline int is_dsr_mode(void) {
    __u32 zero = 0;
    __u32 *mode = bpf_map_lookup_elem(&lb_mode_map, &zero);
    return mode && *mode == LB_MODE_DSR;
}

static __always_inline int forward_dsr_ipip(struct xdp_md *ctx,struct iphdr *iph,__u32 backend_id,struct backend_value *backend) {
    __u16 inner_len = bpf_ntohs(iph->tot_len);
    __u8 inner_tos = iph->tos;
    __be16 inner_id = iph->id;
    __be32 outer_src = backend->lb_ip;
    __be32 outer_dst = backend->ip;
    __u8 dst_mac[6];
    __u8 src_mac[6];
    __builtin_memcpy(dst_mac, backend->mac, 6);
    __builtin_memcpy(src_mac, backend->lb_mac, 6);
    if (bpf_xdp_adjust_head(ctx, -(int)sizeof(struct iphdr)) < 0) return XDP_DROP;
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *new_eth = data;
    struct iphdr *outer_ip_dst = (void *)(new_eth + 1);
    if ((void *)(outer_ip_dst + 1) > data_end) return XDP_DROP;
    new_eth->h_proto = bpf_htons(ETH_P_IP);
    __builtin_memcpy(new_eth->h_dest, dst_mac, 6);
    __builtin_memcpy(new_eth->h_source, src_mac, 6);
    struct iphdr outer_ip = {
        .version = 4,
        .ihl = 5,
        .tos = inner_tos,
        .tot_len = bpf_htons(inner_len + (int)sizeof(struct iphdr)),
        .id = inner_id,
        .frag_off = 0,
        .ttl = 64,
        .protocol = IPPROTO_IPIP,
        .check = 0,
        .saddr = outer_src,
        .daddr = outer_dst,
    };
    outer_ip.check = ipv4_csum(&outer_ip);
    __builtin_memcpy(outer_ip_dst, &outer_ip, sizeof(outer_ip));
    return bpf_redirect_map(&tx_ports, backend_id, XDP_DROP);
}

static __always_inline int is_backend_healthy(__u32 backend_id) {
    __u32 *healthy = bpf_map_lookup_elem(&backend_health, &backend_id);
    return healthy && *healthy == 1;
}

static __always_inline __u32 *get_active_maglev_slot(__u32 slot) {
    __u32 zero = 0;
    __u32 *active = bpf_map_lookup_elem(&active_table_idx, &zero);
    if (!active) return NULL;
    __u32 table_idx = *active;
    if (table_idx == 0) return bpf_map_lookup_elem(&maglev_A, &slot);
    if (table_idx == 1) return bpf_map_lookup_elem(&maglev_B, &slot);
    return NULL;
}

static __always_inline int forward_to_backend(struct xdp_md *ctx,struct ethhdr *eth,struct iphdr *iph,struct tcphdr *tcp,struct vip_meta *vip) {
    void *data_end = (void *)(long)ctx->data_end;
    if (!vip || vip->backend_count == 0) return XDP_PASS;
    if (vip->backend_start + vip->backend_count > MAX_BACKENDS) return XDP_PASS;
    if (iph->ttl <= 1) return XDP_DROP;
    if (tcp->syn && (tcp->fin || tcp->rst)) return XDP_DROP;

    struct conntrack_key ct_key = {
        .src_ip = iph->saddr,
        .dst_ip = iph->daddr,
        .src_port = tcp->source,
        .dst_port = tcp->dest,
        .proto = IPPROTO_TCP,
        .pad = {0, 0, 0},
    };

    __u64 now_ns = bpf_ktime_get_ns();
    __u32 backend_id = 0;
    int is_new_syn = (tcp->syn && !tcp->ack);
    struct conntrack_value *ct = bpf_map_lookup_elem(&conntrack_map, &ct_key);

    if (ct && !is_new_syn && ct->tcp_state != CT_CLOSED && is_backend_healthy(ct->backend_id)) {
        backend_id = ct->backend_id;
        ct->last_seen_ns = now_ns;
        ct->tcp_state = next_tcp_state(tcp, ct->tcp_state);
    } else {
        __u32 hash = flow_hash(iph, tcp->source, tcp->dest);
        __u32 slot = hash % MAGLEV_SIZE;
        __u32 *selected_backend = get_active_maglev_slot(slot);
        if (!selected_backend) return XDP_DROP;
        backend_id = *selected_backend;
        if (backend_id < vip->backend_start || backend_id >= vip->backend_start + vip->backend_count) return XDP_DROP;
        if (!is_backend_healthy(backend_id)) return XDP_DROP;
        struct conntrack_value new_ct = {
            .last_seen_ns = now_ns,
            .backend_id = backend_id,
            .tcp_state = next_tcp_state(tcp, CT_NEW),
            .pad = {0, 0, 0},
        };
        if (bpf_map_update_elem(&conntrack_map, &ct_key, &new_ct, BPF_ANY) < 0) {
            return XDP_DROP;
        }
    }

    struct backend_value *backend = bpf_map_lookup_elem(&backend_map, &backend_id);
    if (!backend) return XDP_DROP;
    if (is_dsr_mode()) {
        return forward_dsr_ipip(ctx, iph, backend_id, backend);
    }
    __be32 old_ip = iph->daddr;
    __be16 old_port = tcp->dest;
    struct reverse_key key = {
        .backend_ip = backend->ip,
        .client_ip = iph->saddr,
        .backend_port = backend->port,
        .client_port = tcp->source,
        .proto = IPPROTO_TCP,
        .reserved = {0, 0, 0},
    };
    struct reverse_value value = {
        .vip_ip = old_ip,
        .vip_port = old_port,
    };
    __builtin_memcpy(value.client_mac, eth->h_source, 6);
    if (bpf_map_update_elem(&reverse_map, &key, &value, BPF_ANY) < 0) return XDP_DROP;
    if (update_l4_csum(iph, data_end, old_ip, backend->ip) < 0) return XDP_DROP;
    if (update_l4_port_csum(iph, data_end, old_port, backend->port, 0) < 0) return XDP_DROP;
    update_ipv4_csum(iph, old_ip, backend->ip);
    __u8 old_ttl = iph->ttl;
    iph->ttl--;
    __u16 old_word = ((__u16)old_ttl << 8) | iph->protocol;
    __u16 new_word = ((__u16)iph->ttl << 8) | iph->protocol;
    iph->check = checksum_replace2(iph->check, bpf_htons(old_word), bpf_htons(new_word));
    iph->daddr = backend->ip;
    __builtin_memcpy(eth->h_dest, backend->mac, 6);
    __builtin_memcpy(eth->h_source, backend->lb_mac, 6);
    return bpf_redirect_map(&tx_ports, backend_id, XDP_DROP);
}

static __always_inline int reverse_forward(struct xdp_md *ctx,struct ethhdr *eth,struct iphdr *iph,struct tcphdr *tcp) {
    void *data_end = (void *)(long)ctx->data_end;
    struct reverse_key key = {
        .backend_ip = iph->saddr,
        .client_ip = iph->daddr,
        .backend_port = tcp->source,
        .client_port = tcp->dest,
        .proto = IPPROTO_TCP,
        .reserved = {0, 0, 0},
    };
    struct reverse_value *rev = bpf_map_lookup_elem(&reverse_map, &key);
    if (!rev) return -1;
    if (iph->ttl <= 1) return XDP_DROP;

    struct conntrack_key ct_key = {
        .src_ip = iph->daddr,
        .dst_ip = rev->vip_ip,
        .src_port = tcp->dest,
        .dst_port = rev->vip_port,
        .proto = IPPROTO_TCP,
        .pad = {0, 0, 0},
    };
    struct conntrack_value *ct = bpf_map_lookup_elem(&conntrack_map, &ct_key);
    if (ct) {
        ct->last_seen_ns = bpf_ktime_get_ns();
        ct->tcp_state = next_tcp_state(tcp, ct->tcp_state);
    }
    __be32 old_ip = iph->saddr;
    __be16 old_port = tcp->source;
    if (update_l4_csum(iph, data_end, old_ip, rev->vip_ip) < 0) return XDP_DROP;
    if (update_l4_port_csum(iph, data_end, old_port, rev->vip_port, 1) < 0) return XDP_DROP;
    update_ipv4_csum(iph, old_ip, rev->vip_ip);
    __u8 old_ttl = iph->ttl;
    iph->ttl--;
    __u16 old_word = ((__u16)old_ttl << 8) | iph->protocol;
    __u16 new_word = ((__u16)iph->ttl << 8) | iph->protocol;
    iph->check = checksum_replace2(iph->check, bpf_htons(old_word), bpf_htons(new_word));
    iph->saddr = rev->vip_ip;
    __u32 zero = 0;
    struct mac_value *lb_mac = bpf_map_lookup_elem(&lb_client_mac_map, &zero);
    if (!lb_mac) return XDP_DROP;
    __builtin_memcpy(eth->h_dest, rev->client_mac, 6);
    __builtin_memcpy(eth->h_source, lb_mac->bytes, 6);
    __u32 client_key = CLIENT_TX_SLOT;
    return bpf_redirect_map(&tx_ports, client_key, XDP_DROP);
}

SEC("xdp")
int xdp_checksum_test(struct xdp_md *ctx){
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP) return XDP_PASS;
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end) return XDP_PASS;
    if (iph->version != 4 || iph->ihl < 5) return XDP_PASS;
    if ((void *)iph + iph->ihl * 4 > data_end) return XDP_PASS;
    if (bpf_ntohs(iph->frag_off) & 0x1FFF) return XDP_PASS;
    if (iph->protocol != IPPROTO_TCP && iph->protocol != IPPROTO_UDP) return XDP_PASS;
    __be32 old_dst = iph->daddr;
    __be32 new_dst = bpf_htonl(0x0A0A0B02);
    if (old_dst != bpf_htonl(0x0A0A0B64)) return XDP_PASS;
    if (update_l4_csum(iph, data_end, old_dst, new_dst) < 0) return XDP_PASS;
    update_ipv4_csum(iph, old_dst, new_dst);
    iph->daddr = new_dst;
    return XDP_PASS;
}

SEC("xdp")
int xdp_lb(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct packet_headers hdr = {};
    void *ip_offset = NULL;
    int proto = parse_ethhdr(data, data_end, &hdr, &ip_offset);
    if (proto < 0 || proto != ETH_P_IP) return record_and_return(ctx, XDP_PASS);

    hdr.ip = parse_iphdr(ip_offset, data_end);
    if (!hdr.ip) return record_and_return(ctx, XDP_PASS);

    // pass fragmented IPv4 packets
    if (bpf_ntohs(hdr.ip->frag_off) & 0x3FFF) return record_and_return(ctx, XDP_PASS);
    if (hdr.ip->protocol == IPPROTO_TCP) {
        hdr.tcp = parse_tcphdr(hdr.ip, data_end);
        if (!hdr.tcp) return record_and_return(ctx, XDP_PASS);
        int rev_verdict = reverse_forward(
            ctx, hdr.eth, hdr.ip, hdr.tcp
        );
        if (rev_verdict >= 0) return record_and_return(ctx, rev_verdict);
        struct vip_key vkey = {
            .vip_ip = hdr.ip->daddr,
            .vip_port = hdr.tcp->dest,
            .proto = IPPROTO_TCP,
            .reserved = 0,
        };
        struct vip_meta *vip = bpf_map_lookup_elem(&vip_map, &vkey);
        if (vip) {
            int verdict = forward_to_backend(ctx, hdr.eth, hdr.ip, hdr.tcp, vip);
            return record_and_return(ctx, verdict);
        }
        return record_and_return(ctx, XDP_PASS);
    }

    if (hdr.ip->protocol == IPPROTO_UDP) {
        hdr.udp = parse_udphdr(hdr.ip, data_end);
        if (!hdr.udp) return record_and_return(ctx, XDP_PASS);
    }

    return record_and_return(ctx, XDP_PASS);
}

char LICENSE[] SEC("license") = "GPL";
