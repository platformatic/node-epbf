// SPDX-License-Identifier: GPL-2.0
// Simple XDP program that passes all packets and counts them
//
// Compile with:
//   clang -O2 -g -target bpf -c xdp_pass.bpf.c -o xdp_pass.bpf.o

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>

// XDP return values
#define XDP_ABORTED   0
#define XDP_DROP      1
#define XDP_PASS      2
#define XDP_TX        3
#define XDP_REDIRECT  4

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 5);  // One for each XDP action
    __type(key, __u32);
    __type(value, __u64);
} xdp_stats SEC(".maps");

SEC("xdp")
int xdp_pass_prog(struct xdp_md *ctx)
{
    __u32 action = XDP_PASS;
    __u64 *count;

    count = bpf_map_lookup_elem(&xdp_stats, &action);
    if (count) {
        __sync_fetch_and_add(count, 1);
    }

    return XDP_PASS;
}

SEC("xdp")
int xdp_drop_prog(struct xdp_md *ctx)
{
    __u32 action = XDP_DROP;
    __u64 *count;

    count = bpf_map_lookup_elem(&xdp_stats, &action);
    if (count) {
        __sync_fetch_and_add(count, 1);
    }

    return XDP_DROP;
}

char LICENSE[] SEC("license") = "GPL";
