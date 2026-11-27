#include "reclaim_pair.h"

enum w2_kind { RECLAIM = 5, SYSCALL, FUTEX };
struct span_ns { __u64 start, end; };
struct w2_state {
    __u64 reclaim[2], enter, asleep;
    __u32 nr, wait, count, seen_enter;
    struct span_ns sleep[8];
};
TABLE(worker, BPF_MAP_TYPE_ARRAY, 1, struct w2_state);
TABLE(w2_quality, BPF_MAP_TYPE_PERCPU_ARRAY, 3, struct io_counts);
const volatile __u32 futex_nr;

static __always_inline struct w2_state *worker_state(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&worker, &zero);
}
static __always_inline void pair_error(__u32 kind, int missing)
{
    __u32 key = kind - RECLAIM;
    struct io_counts *c = bpf_map_lookup_elem(&w2_quality, &key);
    if (c) {
        if (missing) c->missing++;
        else c->lost++;
    }
}
static __always_inline void emit_span(__u64 start, __u64 end, __u32 kind, __u32 nr)
{
    struct osdiag_io_event e = {start, end, kind, nr};
    if (bpf_ringbuf_output(&events, &e, sizeof(e), 0)) pair_error(kind, 0);
}

// The controller opens a five-second window after repeated slow requests.
// Divide each 1.5s cycle into six 250ms slices. Each reason owns a slice;
// the sixth can be spent by any event. The global guard bounds cost even
// across slice boundaries; at least 150ms of each reserved slice is usable
// regardless of the preceding trigger. Timers belong to the selected TID,
// so migration cannot reset a budget.
#include "mapping.h"
enum sample_reason { SAMPLE_BACKGROUND, SYSCALL_SLEEP, FUTEX_SLEEP, PREAD_SLEEP, RECLAIM_SAMPLE, N_REASONS };
typedef __u64 stack_ips[32];
TABLE(stacks, BPF_MAP_TYPE_STACK_TRACE, 4096, stack_ips);
TABLE(stack_until, BPF_MAP_TYPE_ARRAY, 1, __u64);
struct sample_stats {
    __u64 last, ok, failed, lost;
    __u64 kernel_errno[134], user_errno[134];
};
TABLE(stack_stats, BPF_MAP_TYPE_ARRAY, 1, struct sample_stats);
struct stack_event {
    __u64 timestamp;
    __s32 kernel, user;
    __u32 reason;
    __s32 build_id, syscall_nr;
    __u32 pad;
};
_Static_assert(sizeof(struct stack_event) == 32, "stack record layout");
static __always_inline void sample(void *ctx, __u64 now, __u32 reason, struct w2_state *w)
{
    __u32 zero = 0;
    __u64 *until = bpf_map_lookup_elem(&stack_until, &zero);
    if (!until || now >= *until || reason >= N_REASONS) return;
    struct sample_stats *s = bpf_map_lookup_elem(&stack_stats, &zero);
    // Rotate the order every cycle so a periodic source does not always
    // see its reservation at the same phase of its workload.
    __u64 tick = now / 250000000ULL;
    __u32 slot = (tick + tick / (N_REASONS + 1)) % (N_REASONS + 1);
    if (slot != reason && slot != N_REASONS) return;
    if (!s || now - s->last < 100000000ULL) return;
    s->last = now;
    struct stack_event e = { .timestamp = now, .reason = reason,
                             .syscall_nr = w && w->enter ? (__s32)w->nr : -1 };
    e.kernel = bpf_get_stackid(ctx, &stacks, 0);
    e.user = bpf_get_stackid(ctx, &stacks, BPF_F_USER_STACK);
    e.build_id = bpf_get_stackid(ctx, &user_build_stacks, BPF_F_USER_STACK);
    s->ok += (e.kernel >= 0) + (e.user >= 0);
    s->failed += (e.kernel < 0) + (e.user < 0);
    __u32 k = -(__u32)e.kernel, u = -(__u32)e.user;
    if (e.kernel < 0 && k < 134) s->kernel_errno[k]++;
    if (e.user < 0 && u < 134) s->user_errno[u]++;
    if (bpf_ringbuf_output(&events, &e, sizeof(e), 0)) s->lost++;
}

// Global direct reclaim and memcg reclaim can nest. Keep independent pairs.
static __always_inline int reclaim_start(struct bpf_raw_tracepoint_args *ctx, __u32 memcg)
{
    if (!selected_thread()) return 0;
    struct w2_state *w = worker_state();
    __u64 now = bpf_ktime_get_ns();
    if (w && reclaim_begin(&w->reclaim[memcg], now)) pair_error(RECLAIM, 1);
    sample(ctx, now, RECLAIM_SAMPLE, w);
    return 0;
}
static __always_inline int reclaim_finish(__u32 memcg)
{
    if (!selected_thread()) return 0;
    struct w2_state *w = worker_state();
    if (!w) return 0;
    __u64 start = reclaim_end(&w->reclaim[memcg]);
    if (start) emit_span(start, bpf_ktime_get_ns(), RECLAIM, memcg);
    else pair_error(RECLAIM, 1);
    return 0;
}
SEC("raw_tp/mm_vmscan_direct_reclaim_begin")
int osdiag_reclaim_begin(struct bpf_raw_tracepoint_args *ctx) { return reclaim_start(ctx, 0); }
SEC("raw_tp/mm_vmscan_direct_reclaim_end")
int osdiag_reclaim_end(struct bpf_raw_tracepoint_args *ctx) { return reclaim_finish(0); }
SEC("raw_tp/mm_vmscan_memcg_reclaim_begin")
int osdiag_memcg_begin(struct bpf_raw_tracepoint_args *ctx) { return reclaim_start(ctx, 1); }
SEC("raw_tp/mm_vmscan_memcg_reclaim_end")
int osdiag_memcg_end(struct bpf_raw_tracepoint_args *ctx) { return reclaim_finish(1); }

// CO-RE resolves the native syscall's second argument on either 64-bit ABI.
struct pt_regs___x86 { unsigned long si; } __attribute__((preserve_access_index));
struct pt_regs___arm { unsigned long regs[31]; } __attribute__((preserve_access_index));
static __always_inline void sys_begin(struct bpf_raw_tracepoint_args *ctx, __u64 now)
{
    struct w2_state *w = worker_state();
    if (!w) return;
    if (w->enter) pair_error(SYSCALL, 1);
    w->enter = now;
    w->seen_enter = 1;
    w->nr = ctx->args[1];
    w->asleep = w->wait = w->count = 0;
    if (w->nr != futex_nr) return;
    void *regs = (void *)ctx->args[0];
    unsigned long op;
    long err;
    if (bpf_core_field_exists(((struct pt_regs___x86 *)regs)->si))
        err = BPF_CORE_READ_INTO(&op, (struct pt_regs___x86 *)regs, si);
    else
        err = BPF_CORE_READ_INTO(&op, (struct pt_regs___arm *)regs, regs[1]);
    if (err) { pair_error(FUTEX, 1); return; }
    op = (__u32)op & ~(128U | 256U); // PRIVATE and CLOCK_REALTIME
    w->wait = op == 0 || op == 9 || op == 11; // WAIT, WAIT_BITSET, WAIT_REQUEUE_PI
}
static __always_inline void sys_end(struct bpf_raw_tracepoint_args *ctx, __u64 now)
{
    struct w2_state *w = worker_state();
    if (!w) return;
    if (!w->enter) {
        // Attach can land inside an already-active syscall.
        if (w->seen_enter) pair_error(SYSCALL, 1);
        return;
    }
    if (now - w->enter >= 1000000) emit_span(w->enter, now, SYSCALL, w->nr);
    if (w->wait && (long)ctx->args[1] != -11) {
        for (int i = 0; i < 8; i++) {
            if (i >= w->count) break;
            emit_span(w->sleep[i].start, w->sleep[i].end, FUTEX, 0);
        }
    }
    w->wait = 0;
    w->enter = 0;
}
static __always_inline void futex_wake(__u64 now)
{
    struct w2_state *w = worker_state();
    if (!w || !w->wait || !w->asleep) return;
    __u32 i = w->count;
    if (i < 8) {
        w->sleep[i] = (struct span_ns){w->asleep, now};
        w->count = i + 1;
    } else pair_error(FUTEX, 0);
    w->asleep = 0;
}
