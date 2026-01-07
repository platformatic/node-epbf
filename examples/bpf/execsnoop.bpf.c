// SPDX-License-Identifier: GPL-2.0
// Simple execsnoop - traces process executions
//
// Compile with:
//   clang -O2 -g -target bpf -c execsnoop.bpf.c -o execsnoop.bpf.o

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define TASK_COMM_LEN 16
#define MAX_ENTRIES 10240

struct event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    char comm[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct event);
} events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} exec_count SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_execve")
int tracepoint__syscalls__sys_enter_execve(void *ctx)
{
    struct event evt = {};
    __u32 pid = bpf_get_current_pid_tgid() >> 32;
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 zero = 0;

    evt.pid = pid;
    evt.ppid = 0;  // Would need task_struct access for real ppid
    evt.uid = bpf_get_current_uid_gid() & 0xFFFFFFFF;
    bpf_get_current_comm(&evt.comm, sizeof(evt.comm));

    // Store event
    bpf_map_update_elem(&events, &pid, &evt, BPF_ANY);

    // Increment counter
    __u64 *count = bpf_map_lookup_elem(&exec_count, &zero);
    if (count) {
        __sync_fetch_and_add(count, 1);
    }

    return 0;
}

char LICENSE[] SEC("license") = "GPL";
