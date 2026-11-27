#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

const volatile __u32 target_pid, target_tid;
#define HISTORY 16
struct counters {
    __u64 switches, unattributed, map_full, read_err, lost_events;
    __u64 missing_pair, history_short, migrated, update_err;
};
struct pending { __u64 start; __u32 source, migrated, rewoken; };
struct slice { __u64 start, end; __u32 tid, pad; };
struct history { __u64 last; __u32 cursor, pad; struct slice run[HISTORY]; };
struct wait_event {
    __u64 start, end;
    __u32 tid, cpu, source, count, rewoken, pad;
    struct slice run[HISTORY];
};
_Static_assert(sizeof(struct wait_event) == 424, "wait record layout");
#define TABLE(name, kind, size, val) struct { \
    __uint(type, kind); __uint(max_entries, size); \
    __type(key, __u32); __type(value, val); } name SEC(".maps")
TABLE(totals, BPF_MAP_TYPE_PERCPU_ARRAY, 1, struct counters);
struct thread_count { __u64 generation, count; };
TABLE(by_tid, BPF_MAP_TYPE_LRU_HASH, 16384, struct thread_count);
TABLE(pending, BPF_MAP_TYPE_LRU_HASH, 16384, struct pending);
TABLE(history, BPF_MAP_TYPE_PERCPU_ARRAY, 1, struct history);
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 1 << 22); } events SEC(".maps");

static __always_inline struct counters *stats(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&totals, &zero);
}
// One selected serial reader. A second bio or request makes the whole read
// ambiguous. All identities expire at syscall exit, including unfinished I/O.
const volatile __u32 pread_nr;
struct read_state {
    __u64 enter, asleep, bio, rq, issue, complete;
    __u32 dev, bytes, ambiguous;
};
struct io_counts { __u64 lost, missing; };
TABLE(reading, BPF_MAP_TYPE_ARRAY, 1, struct read_state);
TABLE(io_quality, BPF_MAP_TYPE_PERCPU_ARRAY, 1, struct io_counts);
enum io_kind { READ_SPAN = 1, SLEEP_SPAN, BLOCK_SPAN, UNLINKED_SPAN };
struct osdiag_io_event { __u64 start, end; __u32 kind, dev; };
static __always_inline struct read_state *active(void)
{
    __u32 zero = 0;
    return bpf_map_lookup_elem(&reading, &zero);
}
static __always_inline void io_error(int missing)
{
    __u32 zero = 0;
    struct io_counts *c = bpf_map_lookup_elem(&io_quality, &zero);
    if (c) {
        if (missing) c->missing++;
        else c->lost++;
    }
}
static __always_inline void emit_io(__u64 start, __u64 end, __u32 kind, __u32 dev)
{
    struct osdiag_io_event e = {start, end, kind, dev};
    if (bpf_ringbuf_output(&events, &e, sizeof(e), 0)) io_error(0);
}
static __always_inline int selected_thread(void)
{
    __u64 id = bpf_get_current_pid_tgid();
    return (__u32)id == target_tid && (!target_pid || id >> 32 == target_pid);
}
#include "w2.h"
SEC("raw_tp/sys_enter")
int osdiag_enter(struct bpf_raw_tracepoint_args *ctx)
{
    if (!selected_thread()) return 0;
    __u64 now = bpf_ktime_get_ns();
    sys_begin(ctx, now);
    if (ctx->args[1] != pread_nr) return 0;
    struct read_state *r = active();
    if (r) *r = (struct read_state){.enter = now};
    return 0;
}
SEC("raw_tp/sys_exit")
int osdiag_exit(struct bpf_raw_tracepoint_args *ctx)
{
    if (!selected_thread()) return 0;
    __u64 now = bpf_ktime_get_ns();
    sys_end(ctx, now);
    struct read_state *r = active();
    if (!r || !r->enter) return 0;
    emit_io(r->enter, now, READ_SPAN, 0);
    if (!r->ambiguous && r->complete && r->dev && r->bytes && ctx->args[1] == r->bytes)
        emit_io(r->issue, r->complete, BLOCK_SPAN, r->dev);
    else
        emit_io(r->enter, now, UNLINKED_SPAN, 0);
    r->enter = 0;
    return 0;
}
SEC("raw_tp/block_bio_queue")
int osdiag_queue(struct bpf_raw_tracepoint_args *ctx)
{
    if (!selected_thread()) return 0;
    struct read_state *r = active();
    if (!r || !r->enter) return 0;
    struct bio *bio = (void *)ctx->args[0];
    if (r->bio || r->issue || (BPF_CORE_READ(bio, bi_opf) & 255) != 0) r->ambiguous = 1;
    r->bio = (__u64)bio;
    return 0;
}
SEC("raw_tp/block_rq_issue")
int osdiag_issue(struct bpf_raw_tracepoint_args *ctx)
{
    struct read_state *r = active();
    if (!r || !r->enter || !r->bio) return 0;
    struct request *rq = (void *)ctx->args[0];
    struct bio *bio = BPF_CORE_READ(rq, bio);
    if ((__u64)bio != r->bio) return 0;
    // Keep a known handoff distinct from a lost issue. Neither can produce
    // a block span, but only the latter increments missing_pair.
    if ((__u32)bpf_get_current_pid_tgid() != target_tid ||
        r->issue || bio != BPF_CORE_READ(rq, biotail))
        r->ambiguous = 1;
    r->rq = (__u64)rq;
    r->bytes = BPF_CORE_READ(rq, __data_len);
    r->dev = BPF_CORE_READ(bio, bi_bdev, bd_dev);
    r->issue = bpf_ktime_get_ns();
    return 0;
}
SEC("raw_tp/block_rq_complete")
int osdiag_complete(struct bpf_raw_tracepoint_args *ctx)
{
    struct read_state *r = active();
    if (!r || !r->enter || !r->bio) return 0;
    struct request *rq = (void *)ctx->args[0];
    if (BPF_CORE_READ(rq, bio) != (struct bio *)r->bio) return 0;
    if (r->rq != (__u64)rq || !r->issue) {
        io_error(1);
        r->ambiguous = 1;
    } else if (ctx->args[1] || ctx->args[2] != r->bytes || r->complete) {
        r->ambiguous = 1;
    } else {
        r->complete = bpf_ktime_get_ns();
    }
    // Retire the identity immediately, before the allocator can reuse it.
    r->bio = 0;
    return 0;
}
SEC("raw_tp/block_rq_requeue")
int osdiag_requeue(struct bpf_raw_tracepoint_args *ctx)
{
    struct read_state *r = active();
    if (r && r->enter && r->bio &&
        BPF_CORE_READ((struct request *)ctx->args[0], bio) == (struct bio *)r->bio)
        r->ambiguous = 1;
    return 0;
}
static __always_inline void end_sleep(__u32 tid, __u64 now)
{
    if (!pread_nr || tid != target_tid) return;
    futex_wake(now);
    struct read_state *r = active();
    if (r && r->enter && r->asleep) {
        emit_io(r->asleep, now, SLEEP_SPAN, 0);
        r->asleep = 0;
    }
}
static __always_inline void update_error(struct counters *c, long err)
{
    if (err == -7) // E2BIG: capacity failure. LRU eviction itself is successful.
        c->map_full++;
    else
        c->update_err++;
}
static __always_inline int matches(struct task_struct *p, __u32 tid, struct counters *c)
{
    if (!tid || (!target_pid && !target_tid) || (target_tid && tid != target_tid))
        return 0;
    if (!target_pid)
        return 1;
    __u32 pid;
    if (bpf_core_read(&pid, sizeof(pid), &p->tgid)) {
        c->read_err++;
        return 0;
    }
    return target_pid == pid;
}
static __always_inline void begin(__u32 tid, __u64 now, __u32 source, struct counters *c)
{
    struct pending p = { .start = now, .source = source };
    long err = bpf_map_update_elem(&pending, &tid, &p, BPF_NOEXIST);
    if (err == -17 && source == 1) {
        struct pending *first = bpf_map_lookup_elem(&pending, &tid);
        if (first) first->rewoken = 1;
    }
    if (err && err != -17) // EEXIST: preserve the first runnable boundary
        update_error(c, err);
}
static __always_inline int wake(struct task_struct *p)
{
    struct counters *c = stats();
    __u32 tid;
    if (!c || (!target_tid && !target_pid))
        return 0;
    if (bpf_core_read(&tid, sizeof(tid), &p->pid))
        c->read_err++;
    else if (matches(p, tid, c)) {
        __u64 now = bpf_ktime_get_ns();
        end_sleep(tid, now);
        begin(tid, now, 1, c);
    }
    return 0;
}
SEC("raw_tp/sched_wakeup")
int osdiag_wake(struct bpf_raw_tracepoint_args *ctx) { return wake((void *)ctx->args[0]); }
SEC("raw_tp/sched_wakeup_new")
int osdiag_wake_new(struct bpf_raw_tracepoint_args *ctx) { return wake((void *)ctx->args[0]); }

// Endpoint CPUs alone cannot detect a move away and back.
SEC("raw_tp/sched_migrate_task")
int osdiag_migrate(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *p = (void *)ctx->args[0];
    struct counters *c = stats();
    __u32 tid;
    if (!c || (!target_tid && !target_pid))
        return 0;
    if (bpf_core_read(&tid, sizeof(tid), &p->pid)) {
        c->read_err++;
        return 0;
    }
    struct pending *w = bpf_map_lookup_elem(&pending, &tid);
    if (w) w->migrated = 1;
    return 0;
}
static __always_inline void finish(__u32 tid, __u64 now, struct history *h, struct counters *c)
{
    struct pending *w = bpf_map_lookup_elem(&pending, &tid);
    if (!w) {
        c->missing_pair++;
        return;
    }
    struct wait_event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
    if (!e) {
        c->lost_events++;
    } else {
        __builtin_memset(e, 0, sizeof(*e));
        e->start = w->start;
        e->end = now;
        e->tid = tid;
        e->cpu = bpf_get_smp_processor_id();
        e->source = w->source;
        e->rewoken = w->rewoken;
        if (w->migrated) {
            c->migrated++;
        } else {
            __u64 covered = now;
            for (int i = 0; i < HISTORY; i++) {
                struct slice *s = &h->run[(h->cursor - 1 - i) & (HISTORY - 1)];
                if (s->end != covered || covered <= w->start)
                    break;
                covered = s->start;
                e->run[i] = *s;
                if (covered < w->start)
                    e->run[i].start = w->start;
                e->count = i + 1;
            }
            if (covered > w->start)
                c->history_short++;
        }
        bpf_ringbuf_submit(e, 0);
    }
    bpf_map_delete_elem(&pending, &tid);
}
struct task_struct___old { long state; } __attribute__((preserve_access_index));
static __always_inline int runnable(struct bpf_raw_tracepoint_args *ctx,
                                    struct task_struct *prev, struct counters *c)
{
    // preempt=true overrides a transient sleep state. The scheduler's
    // saved prev_state is authoritative for voluntary switches on 6.6/6.12.
    if (ctx->args[0]) return 1;
    if (ctx->args[3]) return 0;
    unsigned int state;
    if (bpf_core_field_exists(prev->__state)) {
        if (!bpf_core_read(&state, sizeof(state), &prev->__state))
            return state == 0;
    } else {
        long legacy;
        if (!bpf_core_read(&legacy, sizeof(legacy), &((struct task_struct___old *)prev)->state))
            return legacy == 0;
    }
    c->read_err++;
    return 0;
}
SEC("raw_tp/sched_switch")
int osdiag_switch(struct bpf_raw_tracepoint_args *ctx)
{
    struct task_struct *prev = (void *)ctx->args[1], *next = (void *)ctx->args[2];
    struct counters *c = stats();
    __u32 zero = 0, tid;
    if (!c) return 0;
    c->switches++;
    if (bpf_core_read(&tid, sizeof(tid), &next->pid)) {
        c->unattributed++;
        c->read_err++;
        tid = 0;
    } else {
        struct thread_count *n = bpf_map_lookup_elem(&by_tid, &tid);
        if (!n) {
            struct thread_count first = { .generation = bpf_ktime_get_ns(), .count = 1 };
            long err = bpf_map_update_elem(&by_tid, &tid, &first, BPF_NOEXIST);
            if (err == -17) n = bpf_map_lookup_elem(&by_tid, &tid);
            if (err && !n) {
                if (err != -17) update_error(c, err);
                c->unattributed++;
            }
        }
        if (n) __sync_fetch_and_add(&n->count, 1);
    }
    if (!target_tid && !target_pid) return 0;
    __u64 now = bpf_ktime_get_ns();
    __u32 out = bpf_get_current_pid_tgid();
    struct history *h = bpf_map_lookup_elem(&history, &zero);
    if (!h) return 0;
    h->run[h->cursor++ & (HISTORY - 1)] = (struct slice){h->last, now, out};
    h->last = now;
    if (matches(next, tid, c)) {
        if (pread_nr && tid == target_tid) {
            struct read_state *r = active();
            struct w2_state *w = worker_state();
            if (w && w->asleep) { w->asleep = 0; pair_error(FUTEX, 1); }
            // A switch-in without the matching wake cannot separate sleep
            // from runnable time. Discard the open interval.
            if (r && r->enter && r->asleep) {
                r->asleep = 0;
                io_error(1);
            }
        }
        finish(tid, now, h, c);
    }
    if (matches(prev, out, c)) {
        if (pread_nr && out == target_tid) sample(ctx, now);
        if (runnable(ctx, prev, c)) begin(out, now, ctx->args[0] ? 3 : 2, c);
        else if (pread_nr && out == target_tid) {
            struct read_state *r = active();
            if (r && r->enter) r->asleep = now;
            struct w2_state *w = worker_state();
            if (w && w->wait) w->asleep = now;
        }
    }
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
