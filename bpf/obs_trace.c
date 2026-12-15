#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

#define AF_INET 2

enum net_event_type {
    EVENT_TCP_RETRANSMIT = 1,
    EVENT_TCP_HANDSHAKE  = 2,
    EVENT_TCP_STATE      = 3,
};

struct net_event {
    __u64 timestamp_ns;
    __u64 latency_ns;
    __u32 src_ip;
    __u32 dst_ip;
    __u32 backend_id;
    __u16 src_port;
    __u16 dst_port;
    __u8 event_type;
    __u8 old_state;
    __u8 new_state;
    __u8 pad;
    __s32 err;
};

_Static_assert(sizeof(struct net_event) == 40, "net_event must be 40 bytes");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u64);
    __type(value, __u64);
} syn_ts_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} obs_dropped SEC(".maps");

static __always_inline void count_drop(void) {
    __u32 zero = 0;
    __u64 *cnt = bpf_map_lookup_elem(&obs_dropped, &zero);
    if (cnt)
        *cnt += 1;
}

static __always_inline __u32 bytes_to_u32(const __u8 addr[4]) {
    __u32 out = 0;
    __builtin_memcpy(&out, addr, 4);
    return out;
}

SEC("tracepoint/tcp/tcp_retransmit_skb")
int trace_tcp_retransmit(struct trace_event_raw_tcp_retransmit_skb *ctx) {
    if (ctx->family != AF_INET) return 0;
    struct net_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        count_drop();
        return 0;
    }
    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->latency_ns = 0;
    ev->src_ip = bytes_to_u32(ctx->saddr);
    ev->dst_ip = bytes_to_u32(ctx->daddr);
    ev->backend_id = 0xFFFFFFFFU;
    ev->src_port = ctx->sport;
    ev->dst_port = ctx->dport;
    ev->event_type = EVENT_TCP_RETRANSMIT;
    ev->old_state = (__u8)ctx->state;
    ev->new_state = (__u8)ctx->state;
    ev->pad = 0;
    ev->err = ctx->err;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/sock/inet_sock_set_state")
int trace_inet_sock_set_state(struct trace_event_raw_inet_sock_set_state *ctx) {
    if (ctx->family != AF_INET || ctx->protocol != IPPROTO_TCP) return 0;
    __u64 sk = (__u64)ctx->skaddr;
    __u64 now = bpf_ktime_get_ns();
    if (ctx->newstate == TCP_SYN_SENT) {
        bpf_map_update_elem(&syn_ts_map, &sk, &now, BPF_ANY);
        return 0;
    }
    __u8 ev_type = 0;
    __u64 rtt_ns = 0;
    if (ctx->oldstate == TCP_SYN_SENT && ctx->newstate == TCP_ESTABLISHED) {
        __u64 *start = bpf_map_lookup_elem(&syn_ts_map, &sk);
        if (start && now >= *start)
            rtt_ns = now - *start;
        bpf_map_delete_elem(&syn_ts_map, &sk);
        ev_type = EVENT_TCP_HANDSHAKE;
    } else if (ctx->newstate == TCP_CLOSE) {
        bpf_map_delete_elem(&syn_ts_map, &sk);
        ev_type = EVENT_TCP_STATE;
    } else {
        return 0;
    }
    struct net_event *ev = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!ev) {
        count_drop();
        return 0;
    }
    ev->timestamp_ns = now;
    ev->latency_ns = rtt_ns;
    ev->src_ip = bytes_to_u32(ctx->saddr);
    ev->dst_ip = bytes_to_u32(ctx->daddr);
    ev->backend_id = 0xFFFFFFFFU;
    ev->src_port = ctx->sport;
    ev->dst_port = ctx->dport;
    ev->event_type = ev_type;
    ev->old_state = (__u8)ctx->oldstate;
    ev->new_state = (__u8)ctx->newstate;
    ev->pad = 0;
    ev->err = 0;
    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";