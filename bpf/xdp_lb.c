#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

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

SEC("xdp")
int xdp_lb(struct xdp_md *ctx)
{
    record_action(ctx, ACTION_PASS);
    return XDP_PASS;
}


char LICENSE[] SEC("license") = "GPL";
