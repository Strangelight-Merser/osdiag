// Deterministic fixture. The kernel variant runs the same transitions on a
// real BPF map. Timestamps below are simulated monotonic milliseconds.
#ifdef __BPF__
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#else
#include <linux/types.h>
#include <errno.h>
#define BPF_ANY 0
#define BPF_NOEXIST 1
#endif
struct pending { __u64 start; __u32 source, migrated, rewoken; };
struct counters { __u32 errors; };
#ifdef __BPF__
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 16);
    __type(key, __u32);
    __type(value, struct pending);
} pending SEC(".maps");
#else
static struct pending pending;
static int present;
static long bpf_map_update_elem(struct pending *map, __u32 *key, struct pending *value, int flags) {
    if (present && flags == BPF_NOEXIST) return -EEXIST;
    *map = *value;
    present = 1;
    return 0;
}
static struct pending *bpf_map_lookup_elem(struct pending *map, __u32 *key) {
    return present ? map : 0;
}
static void bpf_map_delete_elem(struct pending *map, __u32 *key) { present = 0; }
#endif
static __always_inline void update_error(struct counters *c, long err) { c->errors++; }
#include "runnable_pair.h"

#ifdef __BPF__
SEC("socket") int exercise(struct __sk_buff *skb)
#else
int main(void)
#endif
{
    __u32 tid = 42;
    struct counters c = {};
    begin(tid, 100, 1, &c);
    switch_out(tid, 110, 0, &c);
    if (bpf_map_lookup_elem(&pending, &tid)) return 1;
    begin(tid, 710, 1, &c);
    begin(tid, 715, 1, &c);
    struct pending *w = bpf_map_lookup_elem(&pending, &tid);
    if (!w || 720 - w->start != 10 || !w->rewoken || w->source != 1) return 2;
    switch_out(tid, 730, 3, &c);
    w = bpf_map_lookup_elem(&pending, &tid);
    if (!w || w->start != 730 || w->rewoken || w->source != 3) return 3;
    return c.errors;
}
#ifdef __BPF__
char LICENSE[] SEC("license") = "GPL";
#endif
