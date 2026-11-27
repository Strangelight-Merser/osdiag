#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

struct counters {
    __u64 switches;
    __u64 unattributed;
};

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct counters);
} totals SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u32);
    __type(value, __u64);
} by_tid SEC(".maps");

// Count the incoming task. Idle threads share TID 0 across CPUs.
SEC("raw_tp/sched_switch")
int osdiag_switch(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *next = (void *)ctx->args[2];
    __u32 zero = 0, tid;
    __u64 one = 1;
    struct counters *c = bpf_map_lookup_elem(&totals, &zero);
    if (!c)
        return 0;
    c->switches++;
    if (bpf_core_read(&tid, sizeof(tid), &next->pid)) {
        c->unattributed++;
        return 0;
    }
    __u64 *count = bpf_map_lookup_elem(&by_tid, &tid);
    if (!count) {
        if (!bpf_map_update_elem(&by_tid, &tid, &one, BPF_NOEXIST))
            return 0;
        count = bpf_map_lookup_elem(&by_tid, &tid);
        if (!count) {
            c->unattributed++;
            return 0;
        }
    }
    __sync_fetch_and_add(count, 1);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
