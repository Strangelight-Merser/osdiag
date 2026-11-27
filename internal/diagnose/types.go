package diagnose

const SchemaVersion = 1
const Ruleset = "v1"

type Span struct {
	StartUS int64 `json:"start_us"` // 相对录制起点的单调时钟微秒，区间 [StartUS, EndUS)
	EndUS   int64 `json:"end_us"`
}

type Object struct {
	TGID   *uint32 `json:"tgid,omitempty"`
	TID    *uint32 `json:"tid,omitempty"`
	CPU    *uint32 `json:"cpu,omitempty"`    // CPU 0 合法，指针 nil 表示未知
	Device string  `json:"device,omitempty"` // major:minor
}

type Evidence struct {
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
	TimeUS   int64 `json:"time_us"`
	KernelID int32 `json:"kernel_id"`
	UserID   int32 `json:"user_id"`
}

type Quality struct {
	ReadErr      *uint64  `json:"read_err,omitempty"`
	StackSuccess *uint64  `json:"stack_success,omitempty"`
	StackFailure *uint64  `json:"stack_failure,omitempty"`
	Scope        string   `json:"scope"`        // request, sched, block, reclaim, syscall, futex
	Status       string   `json:"status"`       // ok, partial, unavailable
	LostEvents   *uint64  `json:"lost_events"`  // 0=已测且为零，nil=不适用或不可测
	MapFull      *uint64  `json:"map_full"`     // 仅计确认因容量满失败的插入
	MissingPair  *uint64  `json:"missing_pair"` // 在途未完请求不立即计入
	Reasons      []string `json:"reasons"`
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
	Symbol string `json:"symbol"`
	Module string `json:"module"`
	Offset uint64 `json:"offset"`
	Status string `json:"status"`
}

type Facts struct {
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
	Status         string   `json:"status"` // normal | attributed | insufficient_evidence
	SuspectedCause *string  `json:"suspected_cause"`
	RuleID         *string  `json:"rule_id"`
	EvidenceIDs    []string `json:"evidence_ids"`
	Reasons        []string `json:"reasons"` // 降级稳定原因码：too_few_requests / unlinked_io / multiple_supported_causes 等
}

// BlindProjection exposes only the recorded input, including per-scope quality.
func BlindProjection(r Report) Facts { return r.Facts }
