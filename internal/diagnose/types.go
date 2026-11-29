package diagnose

const SchemaVersion = 1
const Ruleset = "v1"

type Span struct {
	StartUS int64 `json:"start_us"` // 相对录制起点的单调时钟微秒，区间 [StartUS, EndUS)
	EndUS   int64 `json:"end_us"`
}

type Object struct {
	CgroupID *uint64 `json:"cgroup_id,omitempty"`
	TGID     *uint32 `json:"tgid,omitempty"`
	TID      *uint32 `json:"tid,omitempty"`
	CPU      *uint32 `json:"cpu,omitempty"`    // CPU 0 合法，指针 nil 表示未知
	Device   string  `json:"device,omitempty"` // major:minor
}

type Evidence struct {
	TickUS  int64    `json:"tick_us,omitempty"` // resolution of each IRQ, softirq and steal counter
	Rewoken bool     `json:"rewoken,omitempty"`
	ID      string   `json:"id"`
	Object  Object   `json:"object"`
	Peer    *Object  `json:"peer,omitempty"` // 已验证的竞争线程或设备
	Window  Span     `json:"window"`
	Metric  string   `json:"metric"`
	Value   int64    `json:"value"`
	Unit    string   `json:"unit"` // us / count
	Samples uint32   `json:"samples"`
	Sources []string `json:"sources"` // 如 sched:sched_switch, block:block_rq_issue, lab:request
}

type StackSample struct {
	MappingStackID *int32 `json:"mapping_stack_id,omitempty"` // capture-time build-ID stack, negative on helper failure
	Reason         string `json:"reason,omitempty"`
	Syscall        string `json:"syscall,omitempty"`
	TimeUS         int64  `json:"time_us"`
	KernelID       int32  `json:"kernel_id"`
	UserID         int32  `json:"user_id"`
}

type CgroupCPU struct {
	Path        string `json:"path"`
	Max         string `json:"cpu_max,omitempty"`
	NrThrottled uint64 `json:"nr_throttled"`
	ThrottledUS uint64 `json:"throttled_usec"`
}

// Each cumulative snapshot was taken at an unknown instant inside its read bracket.
type CounterReads struct {
	Previous Span `json:"previous"`
	Current  Span `json:"current"`
}

func (b CounterReads) uncovered(w Span) int64 {
	if b.Previous.StartUS > b.Previous.EndUS || b.Previous.EndUS > b.Current.StartUS || b.Current.StartUS > b.Current.EndUS {
		return w.duration()
	}
	covered := w.intersect(Span{b.Previous.EndUS, b.Current.StartUS})
	return w.duration() - max(int64(0), covered.duration())
}

type Quality struct {
	CounterReads     *CounterReads  `json:"counter_reads,omitempty"`
	LateEvents       *uint64        `json:"late_events,omitempty"`
	Cgroups          []CgroupCPU    `json:"cgroups,omitempty"`
	KernelStackErrno map[int]uint64 `json:"kernel_stack_errno,omitempty"`
	UserStackErrno   map[int]uint64 `json:"user_stack_errno,omitempty"`
	ReadErr          *uint64        `json:"read_err,omitempty"`
	StackSuccess     *uint64        `json:"stack_success,omitempty"`
	StackFailure     *uint64        `json:"stack_failure,omitempty"`
	Scope            string         `json:"scope"`        // request, sched, block, reclaim, syscall, futex
	Status           string         `json:"status"`       // ok, partial, unavailable
	LostEvents       *uint64        `json:"lost_events"`  // 0=已测且为零，nil=不适用或不可测
	MapFull          *uint64        `json:"map_full"`     // 仅计确认因容量满失败的插入
	MissingPair      *uint64        `json:"missing_pair"` // 在途未完请求不立即计入
	Migrations       *uint64        `json:"migrations,omitempty"`
	Reasons          []string       `json:"reasons"`
}

type ThreadSwitches struct {
	TID   uint32 `json:"tid"`
	Count uint64 `json:"switches"`
}
type Scheduling struct {
	Switches uint64           `json:"switches"`
	Top      []ThreadSwitches `json:"top_tid"`
}
type ResolvedFrame struct {
	NearestSymbol string  `json:"nearest_symbol,omitempty"` // preceding label with unknown extent
	BuildID       string  `json:"build_id,omitempty"`       // captured ELF generation, checked against the opened image
	FileOffset    *uint64 `json:"file_offset,omitempty"`
	Symbol        string  `json:"symbol"`
	Module        string  `json:"module"`
	Offset        uint64  `json:"offset"`
	Status        string  `json:"status"`
}

// SamplingWindow records the successful stack-control map update on the
// recording monotonic clock. Epoch increments after each cooldown.
type SamplingWindow struct {
	Epoch uint64 `json:"epoch"`
	Span
}

type Facts struct {
	Sampling       *SamplingWindow          `json:"sampling,omitempty"`
	StackSymbols   map[string]ResolvedFrame `json:"stack_symbols,omitempty"`
	StackFrameKeys map[int32][]string       `json:"stack_frame_keys,omitempty"`
	StartTimeTicks *uint64                  `json:"target_starttime_ticks,omitempty"`
	TargetExited   bool                     `json:"target_exited,omitempty"`
	Scheduling     *Scheduling              `json:"scheduling,omitempty"`
	StackSamples   []StackSample            `json:"stack_samples,omitempty"`
	StackFrames    map[int32][]uint64       `json:"stack_frames,omitempty"`
	SchemaVersion  uint16                   `json:"schema_version"`
	Ruleset        string                   `json:"ruleset"`
	Origin         string                   `json:"origin"` // kernel_run 或 test_fixture
	Window         Span                     `json:"window"`
	Victim         Object                   `json:"victim"`
	Evidence       []Evidence               `json:"evidence"`
	DataQuality    []Quality                `json:"data_quality"`
}

type Report struct {
	WindowDurations []WindowDuration `json:"window_durations,omitempty"`
	Facts
	Status          string   `json:"status"` // normal | attributed | insufficient_evidence
	SuspectedCause  *string  `json:"suspected_cause"`
	RuleID          *string  `json:"rule_id"`
	EvidenceIDs     []string `json:"evidence_ids"`
	RejectionScopes []string `json:"rejection_scopes,omitempty"`
	Reasons         []string `json:"reasons"` // 降级稳定原因码：too_few_requests / unlinked_io / multiple_supported_causes 等
}

// BlindProjection exposes only the recorded input, including per-scope quality.
func BlindProjection(r Report) Facts { return r.Facts }
