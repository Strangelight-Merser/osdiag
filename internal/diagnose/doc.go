// Package diagnose attributes delays from recorded v1 evidence. Metric names
// below form the collector/replay vocabulary. Durations use microseconds.
// Apart from the baseline, cgroup counters and per-CPU exposure, timing records describe
// a continuous interval: samples=1 and value=end_us-start_us. Object is
// the measured thread, except for cpu_run where it is the scheduled thread.
// Request and baseline belong to the victim worker TID.
//
// Runnable intervals start at wakeup or a TASK_RUNNING switch-out and end at
// switch-in (split at migration, unknown CPU omitted). CPU run segments carry
// the observed CPU and measure scheduler occupancy in wall time, including IRQ,
// softirq and steal exposure. pread_sleep is actual off-CPU sleep inside pread64.
// block_sync_issue_complete denotes a full, identity-paired request issued
// synchronously by the active pread64 TID; Object retains the issuer, Peer
// identifies the device. Emit unlinked_io over the affected interval for
// unclear submission, partial completion or requeue; charge unmatched events
// to quality.missing_pair. Completion context is never the owner.
//
// direct_reclaim measures the victim's reclaim interval; syscall:<name> is
// an entry/exit pair with its name resolved by the collector on the recording
// architecture; futex_wait_sleep is actual sleep, excluding EAGAIN.
package diagnose

const (
	Baseline      = "baseline_p99_us"
	Request       = "request_duration"
	WakeWait      = "runnable_wakeup"
	PreemptWait   = "runnable_preempt"
	CPURun        = "cpu_run"
	Pread         = "pread64"
	Sleep         = "pread_sleep"
	Block         = "block_sync_issue_complete"
	Unlinked      = "unlinked_io"
	Reclaim       = "direct_reclaim"
	SyscallPrefix = "syscall:"
	Futex         = "futex_wait_sleep"
)
