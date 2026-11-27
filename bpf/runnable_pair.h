static __always_inline void begin(__u32 tid, __u64 now, __u32 source, struct counters *c)
{
    struct pending p = { .start = now, .source = source };
    long err = bpf_map_update_elem(&pending, &tid, &p, source == 1 ? BPF_NOEXIST : BPF_ANY);
    if (err == -17 && source == 1) {
        struct pending *first = bpf_map_lookup_elem(&pending, &tid);
        if (first) first->rewoken = 1;
    }
    if (err && err != -17) // EEXIST: preserve the first runnable boundary
        update_error(c, err);
}
// Called for every authoritative target switch-out, even without I/O tracing.
static __always_inline void switch_out(__u32 tid, __u64 now, __u32 source, struct counters *c)
{
    if (source) begin(tid, now, source, c);
    else bpf_map_delete_elem(&pending, &tid);
}
