package web

import (
	"embed"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"osdiag/internal/diagnose"
	"osdiag/internal/explain"
)

//go:embed index.html
var assets embed.FS

// CaseInput describes one loaded recording served by the UI.
type CaseInput struct {
	ID         string
	Label      string
	TruthCause string
	Mode       string // "replay" or "live"
	Report     diagnose.Report
}

type Server struct {
	blind bool
	cases []CaseInput
	byID  map[string]CaseInput
}

type caseSummary struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Mode    string `json:"mode"`
	Ruleset string `json:"ruleset"`
	Origin  string `json:"origin"`
	Blind   bool   `json:"blind"`
}

type bucketStat struct {
	Index   int   `json:"index"`
	StartUS int64 `json:"start_us"`
	EndUS   int64 `json:"end_us"`
	Count   int   `json:"count"`
	P99US   int64 `json:"p99_us"`
	SlowCnt int   `json:"slow_count"`
}

type slowReqView struct {
	ID       string              `json:"id"`
	StartUS  int64               `json:"start_us"`
	EndUS    int64               `json:"end_us"`
	Duration int64               `json:"duration_us"`
	ExcessUS int64               `json:"excess_us"`
	Evidence []diagnose.Evidence `json:"evidence"`
}

type stackFrameView struct {
	Addr          string  `json:"addr"`
	Symbol        string  `json:"symbol,omitempty"`
	NearestSymbol string  `json:"nearest_symbol,omitempty"`
	Module        string  `json:"module,omitempty"`
	Offset        uint64  `json:"offset,omitempty"`
	BuildID       string  `json:"build_id,omitempty"`
	FileOffset    *uint64 `json:"file_offset,omitempty"`
	Status        string  `json:"status,omitempty"`
}

type stackPathView struct {
	KernelID     int32            `json:"kernel_id"`
	UserID       int32            `json:"user_id"`
	Count        int              `json:"count"`
	Reasons      map[string]int   `json:"reasons,omitempty"`
	TotalSamples int              `json:"total_samples"`
	KernelFrames []stackFrameView `json:"kernel_frames"`
	UserFrames   []stackFrameView `json:"user_frames"`
}

type stackSummaryView struct {
	TotalSamples   int             `json:"total_samples"`
	InRequestCount int             `json:"in_request_count"`
	InAnyWaitCount int             `json:"in_any_wait_count"`
	ByReason       map[string]int  `json:"by_reason,omitempty"`
	FirstUS        int64           `json:"first_us,omitempty"`
	LastUS         int64           `json:"last_us,omitempty"`
	Success        *uint64         `json:"success,omitempty"`
	Failure        *uint64         `json:"failure,omitempty"`
	TopPaths       []stackPathView `json:"top_paths"`
}

type causeStackCoverage struct {
	ValidCauseSamples   int    `json:"valid_cause_samples"`
	TotalSamples        int    `json:"total_samples"`
	CoveredIntervals    int    `json:"covered_intervals"`
	TotalCauseIntervals int    `json:"total_cause_intervals"`
	MatchedReason       string `json:"matched_reason,omitempty"`
}

type evidenceRelation struct {
	Chain string   `json:"chain"`
	IDs   []string `json:"ids"`
}

type verdictView struct {
	Status             string                    `json:"status"`
	SuspectedCause     *string                   `json:"suspected_cause"`
	RuleID             *string                   `json:"rule_id"`
	EvidenceIDs        []string                  `json:"evidence_ids"`
	Reasons            []string                  `json:"reasons"`
	RequiredRoles      []string                  `json:"required_roles"`
	ValidRelations     []evidenceRelation        `json:"valid_relations,omitempty"`
	DegradedScopes     []string                  `json:"degraded_scopes,omitempty"`
	CauseStackCoverage causeStackCoverage        `json:"cause_stack_coverage"`
	WindowDurations    []diagnose.WindowDuration `json:"window_durations,omitempty"`
	Markdown           string                    `json:"markdown"`
	Explanation        explain.Explanation       `json:"explanation"`
	TruthCause         string                    `json:"truth_cause,omitempty"`
}

type casePayload struct {
	ID              string             `json:"id"`
	Label           string             `json:"label"`
	Mode            string             `json:"mode"`
	Blind           bool               `json:"blind"`
	Origin          string             `json:"origin"`
	SchemaVersion   uint16             `json:"schema_version"`
	Ruleset         string             `json:"ruleset"`
	Window          diagnose.Span      `json:"window"`
	Victim          diagnose.Object    `json:"victim"`
	TotalRequests   int                `json:"total_requests"`
	BaselineP99US   int64              `json:"baseline_p99_us"`
	ObservedP99US   int64              `json:"observed_p99_us"`
	SlowThresholdUS int64              `json:"slow_threshold_us"`
	SlowCount       int                `json:"slow_count"`
	PageFaults      *int64             `json:"page_faults,omitempty"`
	Buckets         []bucketStat       `json:"buckets"`
	SlowRequests    []slowReqView      `json:"slow_requests"`
	Stacks          stackSummaryView   `json:"stacks"`
	DataQuality     []diagnose.Quality `json:"data_quality"`
	Verdict         *verdictView       `json:"verdict,omitempty"`
}

// LoadTruthMap reads an independent JSON mapping from recording filename to ground-truth cause.
func LoadTruthMap(path string) (map[string]string, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read truth file %s: %w", path, err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode truth file %s: %w", path, err)
	}
	return m, nil
}

// LoadFiles loads one or more JSON or JSONL recording files and runs diagnose.Decide on each record.
// Truth labels come strictly from truthOverride or independent truthMap (never guessed from filenames).
func LoadFiles(paths []string, blind bool, truthOverride string, truthMap map[string]string, shuffle bool) ([]CaseInput, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("at least one recording JSON/JSONL file is required")
	}
	var out []CaseInput
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			return nil, fmt.Errorf("open %s: %w", p, err)
		}
		fileName := filepath.Base(p)
		base := strings.TrimSuffix(fileName, filepath.Ext(fileName))
		truth := truthOverride
		if truth == "" && truthMap != nil {
			if v, ok := truthMap[fileName]; ok {
				truth = v
			} else if v, ok := truthMap[base]; ok {
				truth = v
			}
		}
		dec := json.NewDecoder(f)
		recIdx := 0
		for {
			var facts diagnose.Facts
			err = dec.Decode(&facts)
			if err == io.EOF {
				break
			}
			if err != nil {
				_ = f.Close()
				return nil, fmt.Errorf("decode %s record %d: %w", p, recIdx+1, err)
			}
			if code := diagnose.ValidateHeader(facts); code != "" {
				_ = f.Close()
				return nil, fmt.Errorf("%s record %d: %s", p, recIdx+1, code)
			}
			recIdx++
			label := base
			if recIdx > 1 {
				label = fmt.Sprintf("%s#%d", base, recIdx)
			}
			out = append(out, CaseInput{
				Label:      label,
				TruthCause: truth,
				Mode:       "replay",
				Report:     diagnose.Decide(facts),
			})
		}
		_ = f.Close()
		if recIdx == 0 {
			return nil, fmt.Errorf("%s: empty recording", p)
		}
	}
	if blind && shuffle && len(out) > 1 {
		rng := rand.New(rand.NewSource(time.Now().UnixNano()))
		rng.Shuffle(len(out), func(i, j int) { out[i], out[j] = out[j], out[i] })
	}
	for i := range out {
		out[i].ID = fmt.Sprintf("case-%d", i+1)
		if blind {
			out[i].Label = fmt.Sprintf("盲测样本 #%d", i+1)
		}
	}
	return out, nil
}

func NewServer(cases []CaseInput, blind bool) *Server {
	byID := make(map[string]CaseInput, len(cases))
	for _, c := range cases {
		byID[c.ID] = c
	}
	return &Server{blind: blind, cases: cases, byID: byID}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/api/cases", s.handleCases)
	mux.HandleFunc("/api/case/", s.handleCase)
	return mux
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := assets.ReadFile("index.html")
	if err != nil {
		http.Error(w, "missing embedded UI", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleCases(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	list := make([]caseSummary, 0, len(s.cases))
	for _, c := range s.cases {
		facts := diagnose.BlindProjection(c.Report)
		list = append(list, caseSummary{
			ID:      c.ID,
			Label:   c.Label,
			Mode:    c.Mode,
			Ruleset: facts.Ruleset,
			Origin:  facts.Origin,
			Blind:   s.blind,
		})
	}
	writeJSON(w, list)
}

func (s *Server) handleCase(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/case/")
	if strings.HasSuffix(rest, "/reveal") {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		id := strings.TrimSuffix(rest, "/reveal")
		c, ok := s.byID[id]
		if !ok {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, buildVerdict(c))
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	c, ok := s.byID[rest]
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, buildCasePayload(c, s.blind))
}

func requiredRolesFor(r diagnose.Report) []string {
	if r.Status == "normal" {
		return []string{}
	}
	if r.Status != "attributed" || r.SuspectedCause == nil {
		cited := make(map[string]bool, len(r.EvidenceIDs))
		for _, id := range r.EvidenceIDs {
			cited[id] = true
		}
		hasCitedMetric := func(m string) bool {
			for _, e := range r.Evidence {
				if cited[e.ID] && e.Metric == m {
					return true
				}
			}
			return false
		}
		for _, reason := range r.Reasons {
			switch reason {
			case "multiple_supported_causes":
				return []string{"multiple_causes"}
			case "cgroup_quota_confounded":
				roles := []string{"runnable", "cpu_run", "cgroup_throttled"}
				if hasCitedMetric(diagnose.IRQTime) || hasCitedMetric(diagnose.CPUExposure) {
					roles = append(roles, "irq_steal")
				}
				return roles
			case "irq_steal_confounded":
				roles := []string{"runnable", "cpu_run", "irq_steal"}
				if hasCitedMetric(diagnose.CgroupThrottled) {
					roles = append(roles, "cgroup_throttled")
				}
				return roles
			case "unlinked_io":
				return []string{"pread_or_sleep"}
			case "lost_events", "map_full", "missing_pair", "late_events",
				"quality_unavailable", "cgroup_unverified", "cpu_accounting_unverified":
				return []string{"degraded_quality"}
			}
		}
		return []string{"manual_review"}
	}
	switch *r.SuspectedCause {
	case "cgroup_throttle":
		return []string{"runnable", "cfs_throttle_span"}
	case "cpu_contention":
		return []string{"runnable", "cpu_run"}
	case "block_io":
		return []string{"pread_or_sleep", "block_io"}
	case "futex_wait":
		return []string{"futex_sleep"}
	case "slow_syscall":
		return []string{"syscall"}
	case "direct_reclaim":
		return []string{"reclaim"}
	default:
		return []string{"any_evidence"}
	}
}

func isCoreQualityScope(scope string) bool {
	switch scope {
	case "request", "sched", "block", "syscall", "futex", "reclaim", "collector", "cfs_throttle":
		return true
	default:
		return false
	}
}

// degradedScopes returns only decision-relevant degraded quality scopes for a rejection.
// It prefers the authoritative r.RejectionScopes emitted directly by diagnose.Decide().
func degradedScopes(r diagnose.Report) []string {
	if len(r.RejectionScopes) > 0 {
		out := make([]string, len(r.RejectionScopes))
		copy(out, r.RejectionScopes)
		return out
	}
	reasonSet := make(map[string]bool, len(r.Reasons))
	for _, rs := range r.Reasons {
		reasonSet[rs] = true
	}
	var out []string
	for _, q := range r.DataQuality {
		if q.Scope == "stack" {
			continue
		}
		match := false
		switch {
		case reasonSet["cgroup_unverified"]:
			match = q.Scope == "cgroup"
		case reasonSet["cpu_accounting_unverified"]:
			match = q.Scope == "cpu_accounting"
		case reasonSet["quality_unavailable"]:
			match = isCoreQualityScope(q.Scope) && q.Status != "ok"
		case reasonSet["lost_events"]:
			match = isCoreQualityScope(q.Scope) && q.LostEvents != nil && *q.LostEvents > 0
		case reasonSet["map_full"]:
			match = isCoreQualityScope(q.Scope) && q.MapFull != nil && *q.MapFull > 0
		case reasonSet["missing_pair"]:
			match = isCoreQualityScope(q.Scope) && q.MissingPair != nil && *q.MissingPair > 0
		case reasonSet["late_events"]:
			match = isCoreQualityScope(q.Scope) && q.LateEvents != nil && *q.LateEvents > 0
		default:
			match = isCoreQualityScope(q.Scope) && (q.Status != "ok" ||
				(q.LostEvents != nil && *q.LostEvents > 0) ||
				(q.MapFull != nil && *q.MapFull > 0) ||
				(q.MissingPair != nil && *q.MissingPair > 0) ||
				(q.ReadErr != nil && *q.ReadErr > 0) ||
				(q.LateEvents != nil && *q.LateEvents > 0) ||
				len(q.Reasons) > 0)
		}
		if match {
			out = append(out, q.Scope)
		}
	}
	return out
}

// computeCauseStackCoverage aligns strictly with attributed evidence IDs:
// sample reason matches the attributed cause, at least one stack (kernel or user) is non-empty,
// and sample time falls within an interval explicitly cited in r.EvidenceIDs.
func computeCauseStackCoverage(r diagnose.Report) causeStackCoverage {
	cov := causeStackCoverage{TotalSamples: len(r.StackSamples)}
	if r.Status != "attributed" || r.SuspectedCause == nil || len(r.StackSamples) == 0 {
		return cov
	}
	var wantReason string
	var matchMetric func(string) bool
	switch *r.SuspectedCause {
	case "futex_wait":
		wantReason = "futex_sleep"
		matchMetric = func(m string) bool { return m == diagnose.Futex }
	case "slow_syscall":
		wantReason = "syscall"
		matchMetric = func(m string) bool { return strings.HasPrefix(m, diagnose.SyscallPrefix) }
	case "direct_reclaim":
		wantReason = "reclaim"
		matchMetric = func(m string) bool { return m == diagnose.Reclaim }
	case "block_io":
		wantReason = "pread_sleep"
		matchMetric = func(m string) bool { return m == diagnose.Sleep || m == diagnose.Block }
	default:
		return cov
	}
	cov.MatchedReason = wantReason
	attributedIDs := make(map[string]bool, len(r.EvidenceIDs))
	for _, id := range r.EvidenceIDs {
		attributedIDs[id] = true
	}
	var spans []diagnose.Span
	for _, e := range r.Evidence {
		if !attributedIDs[e.ID] || !matchMetric(e.Metric) {
			continue
		}
		if r.Victim.TID != nil && (e.Object.TID == nil || *e.Object.TID != *r.Victim.TID) {
			continue
		}
		spans = append(spans, e.Window)
	}
	cov.TotalCauseIntervals = len(spans)
	covered := make(map[int]bool)
	for _, s := range r.StackSamples {
		if s.Reason != wantReason {
			continue
		}
		if len(r.StackFrames[s.KernelID]) == 0 && len(r.StackFrames[s.UserID]) == 0 {
			continue
		}
		hit := false
		for i, sp := range spans {
			if s.TimeUS >= sp.StartUS && s.TimeUS < sp.EndUS {
				hit = true
				covered[i] = true
			}
		}
		if hit {
			cov.ValidCauseSamples++
		}
	}
	cov.CoveredIntervals = len(covered)
	return cov
}

func spanIntersect(a, b diagnose.Span) diagnose.Span {
	s := max(a.StartUS, b.StartUS)
	e := min(a.EndUS, b.EndUS)
	if s >= e {
		return diagnose.Span{}
	}
	return diagnose.Span{StartUS: s, EndUS: e}
}

func spanUnion(spans []diagnose.Span) []diagnose.Span {
	var valid []diagnose.Span
	for _, s := range spans {
		if s.StartUS < s.EndUS {
			valid = append(valid, s)
		}
	}
	if len(valid) <= 1 {
		return valid
	}
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].StartUS == valid[j].StartUS {
			return valid[i].EndUS < valid[j].EndUS
		}
		return valid[i].StartUS < valid[j].StartUS
	})
	out := []diagnose.Span{valid[0]}
	for _, s := range valid[1:] {
		last := &out[len(out)-1]
		if s.StartUS <= last.EndUS {
			if s.EndUS > last.EndUS {
				last.EndUS = s.EndUS
			}
		} else {
			out = append(out, s)
		}
	}
	return out
}

func spanResidualPositive(a diagnose.Span, cut []diagnose.Span) bool {
	if a.StartUS >= a.EndUS {
		return false
	}
	cur := a.StartUS
	for _, c := range cut {
		if c.EndUS <= cur {
			continue
		}
		if c.StartUS >= a.EndUS {
			break
		}
		if c.StartUS > cur {
			return true
		}
		if c.EndUS > cur {
			cur = c.EndUS
		}
		if cur >= a.EndUS {
			return false
		}
	}
	return cur < a.EndUS
}

func victimOwned(v, o diagnose.Object) bool {
	if v.TID == nil || o.TID == nil || *v.TID != *o.TID {
		return false
	}
	if v.TGID != nil && o.TGID != nil && *v.TGID != *o.TGID {
		return false
	}
	return true
}

// computeValidRelations derives authoritative overlapping evidence relations directly
// from r.Evidence and r.EvidenceIDs so blind-test scoring cannot be bypassed with
// disjoint cited intervals that merely match metric roles.
func computeValidRelations(r diagnose.Report) []evidenceRelation {
	if len(r.EvidenceIDs) == 0 {
		return nil
	}
	cited := make(map[string]bool, len(r.EvidenceIDs))
	for _, id := range r.EvidenceIDs {
		cited[id] = true
	}

	// Authoritative CFS throttle spans per CPU (all victim-owned spans in Facts,
	// not only cited ones) so cpu relations verify positive unthrottled overlap.
	allThrottles := map[uint32][]diagnose.Span{}
	for _, e := range r.Evidence {
		if e.Metric == diagnose.CFSThrottleSpan && e.Object.CPU != nil && victimOwned(r.Victim, e.Object) {
			allThrottles[*e.Object.CPU] = append(allThrottles[*e.Object.CPU], e.Window)
		}
	}
	for cpu, spans := range allThrottles {
		allThrottles[cpu] = spanUnion(spans)
	}

	var scopes []diagnose.Span
	if r.Ruleset == diagnose.Ruleset {
		var baseUS int64
		for _, e := range r.Evidence {
			if e.Metric == diagnose.Baseline && victimOwned(r.Victim, e.Object) {
				baseUS = e.Value
				break
			}
		}
		for _, e := range r.Evidence {
			if e.Metric == diagnose.Request && victimOwned(r.Victim, e.Object) &&
				e.Window.EndUS > r.Window.StartUS && e.Window.EndUS <= r.Window.EndUS {
				if baseUS > 0 {
					delta := e.Value - baseUS
					if delta > baseUS && delta > 1000 {
						scopes = append(scopes, e.Window)
					}
				}
			}
		}
	}
	if len(scopes) == 0 {
		scopes = []diagnose.Span{r.Window}
	}

	seen := map[string]bool{}
	var out []evidenceRelation
	addRel := func(chain string, ids ...string) {
		key := chain + "\x00" + strings.Join(ids, "\x00")
		if seen[key] {
			return
		}
		seen[key] = true
		cp := make([]string, len(ids))
		copy(cp, ids)
		out = append(out, evidenceRelation{Chain: chain, IDs: cp})
	}

	for _, sc := range scopes {
		var waits, runs, throttles, preads, sleeps, blocks []diagnose.Evidence
		for _, e := range r.Evidence {
			if !cited[e.ID] {
				continue
			}
			ov := spanIntersect(sc, e.Window)
			if ov.StartUS >= ov.EndUS {
				continue
			}
			switch e.Metric {
			case diagnose.WakeWait, diagnose.PreemptWait:
				if victimOwned(r.Victim, e.Object) && e.Object.CPU != nil {
					waits = append(waits, e)
				}
			case diagnose.CPURun:
				if e.Object.CPU != nil && e.Object.TID != nil && *e.Object.TID != 0 &&
					(r.Victim.TID == nil || *e.Object.TID != *r.Victim.TID) {
					runs = append(runs, e)
				}
			case diagnose.CFSThrottleSpan:
				if victimOwned(r.Victim, e.Object) && e.Object.CPU != nil {
					throttles = append(throttles, e)
				}
			case diagnose.Pread:
				if victimOwned(r.Victim, e.Object) {
					preads = append(preads, e)
				}
			case diagnose.Sleep:
				if victimOwned(r.Victim, e.Object) {
					sleeps = append(sleeps, e)
				}
			case diagnose.Block:
				if victimOwned(r.Victim, e.Object) && e.Peer != nil && e.Peer.Device != "" {
					blocks = append(blocks, e)
				}
			case diagnose.Futex:
				if victimOwned(r.Victim, e.Object) {
					addRel("futex", e.ID)
				}
			case diagnose.Reclaim:
				if victimOwned(r.Victim, e.Object) {
					addRel("reclaim", e.ID)
				}
			default:
				if strings.HasPrefix(e.Metric, diagnose.SyscallPrefix) && len(e.Metric) > len(diagnose.SyscallPrefix) && victimOwned(r.Victim, e.Object) {
					addRel(e.Metric, e.ID)
				}
			}
		}

		for _, w := range waits {
			wCPU := *w.Object.CPU
			wSpan := spanIntersect(sc, w.Window)
			for _, t := range throttles {
				if *t.Object.CPU != wCPU {
					continue
				}
				if ov := spanIntersect(wSpan, t.Window); ov.StartUS < ov.EndUS {
					addRel("cgroup_throttle", w.ID, t.ID)
				}
			}
			for _, run := range runs {
				if *run.Object.CPU != wCPU {
					continue
				}
				if ov := spanIntersect(wSpan, run.Window); spanResidualPositive(ov, allThrottles[wCPU]) {
					addRel("cpu", w.ID, run.ID)
				}
			}
		}

		for _, rd := range preads {
			for _, blk := range blocks {
				if rd.Window.StartUS > blk.Window.StartUS || blk.Window.EndUS > rd.Window.EndUS {
					continue
				}
				rb := spanIntersect(sc, spanIntersect(rd.Window, blk.Window))
				if rb.StartUS >= rb.EndUS {
					continue
				}
				hasSleep := false
				for _, sl := range sleeps {
					if ov := spanIntersect(rb, sl.Window); ov.StartUS < ov.EndUS {
						hasSleep = true
						addRel("io", sl.ID, blk.ID)
					}
				}
				if hasSleep {
					addRel("io", rd.ID, blk.ID)
				}
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Chain != out[j].Chain {
			return out[i].Chain < out[j].Chain
		}
		return strings.Join(out[i].IDs, ",") < strings.Join(out[j].IDs, ",")
	})
	return out
}

func buildVerdict(c CaseInput) verdictView {
	r := c.Report
	return verdictView{
		Status:             r.Status,
		SuspectedCause:     r.SuspectedCause,
		RuleID:             r.RuleID,
		EvidenceIDs:        r.EvidenceIDs,
		Reasons:            r.Reasons,
		RequiredRoles:      requiredRolesFor(r),
		ValidRelations:     computeValidRelations(r),
		DegradedScopes:     degradedScopes(r),
		CauseStackCoverage: computeCauseStackCoverage(r),
		WindowDurations:    r.WindowDurations,
		Markdown:           diagnose.RenderMarkdown(r),
		Explanation:        explain.Offline(r),
		TruthCause:         c.TruthCause,
	}
}

func inAnySpan(t int64, spans []diagnose.Span) bool {
	for _, s := range spans {
		if t >= s.StartUS && t < s.EndUS {
			return true
		}
	}
	return false
}

func buildStackSummary(facts diagnose.Facts, reqSpans, anyWaitSpans []diagnose.Span) stackSummaryView {
	out := stackSummaryView{
		TotalSamples: len(facts.StackSamples),
		ByReason:     map[string]int{},
		TopPaths:     []stackPathView{},
	}
	for _, q := range facts.DataQuality {
		if q.Scope == "stack" {
			out.Success = q.StackSuccess
			out.Failure = q.StackFailure
			break
		}
	}
	if len(facts.StackSamples) == 0 {
		return out
	}
	type pair struct{ k, u int32 }
	counts := map[pair]int{}
	pathReasons := map[pair]map[string]int{}
	out.FirstUS = facts.StackSamples[0].TimeUS
	out.LastUS = facts.StackSamples[0].TimeUS
	for _, s := range facts.StackSamples {
		if s.TimeUS < out.FirstUS {
			out.FirstUS = s.TimeUS
		}
		if s.TimeUS > out.LastUS {
			out.LastUS = s.TimeUS
		}
		p := pair{s.KernelID, s.UserID}
		counts[p]++
		reason := s.Reason
		if reason == "" {
			reason = "unspecified"
		}
		out.ByReason[reason]++
		if pathReasons[p] == nil {
			pathReasons[p] = map[string]int{}
		}
		pathReasons[p][reason]++
		if inAnySpan(s.TimeUS, reqSpans) {
			out.InRequestCount++
		}
		if inAnySpan(s.TimeUS, anyWaitSpans) {
			out.InAnyWaitCount++
		}
	}
	type entry struct {
		p pair
		n int
	}
	var list []entry
	for p, n := range counts {
		list = append(list, entry{p: p, n: n})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		if list[i].p.k != list[j].p.k {
			return list[i].p.k < list[j].p.k
		}
		return list[i].p.u < list[j].p.u
	})
	limit := len(list)
	if limit > 5 {
		limit = 5
	}
	resolve := func(id int32) []stackFrameView {
		if id < 0 {
			return []stackFrameView{}
		}
		keys := facts.StackFrameKeys[id]
		ips := facts.StackFrames[id]
		n := len(ips)
		if len(keys) > n {
			n = len(keys)
		}
		frames := make([]stackFrameView, 0, n)
		for i := 0; i < n; i++ {
			hex := ""
			if i < len(keys) && keys[i] != "" {
				hex = keys[i]
			} else if i < len(ips) {
				hex = fmt.Sprintf("0x%x", ips[i])
			}
			fv := stackFrameView{Addr: hex}
			if sym, ok := facts.StackSymbols[hex]; ok {
				fv.Symbol = sym.Symbol
				fv.NearestSymbol = sym.NearestSymbol
				fv.Module = sym.Module
				fv.Offset = sym.Offset
				fv.BuildID = sym.BuildID
				fv.FileOffset = sym.FileOffset
				fv.Status = sym.Status
			} else {
				fv.Status = "raw_addr"
			}
			frames = append(frames, fv)
		}
		return frames
	}
	for _, e := range list[:limit] {
		out.TopPaths = append(out.TopPaths, stackPathView{
			KernelID:     e.p.k,
			UserID:       e.p.u,
			Count:        e.n,
			Reasons:      pathReasons[e.p],
			TotalSamples: out.TotalSamples,
			KernelFrames: resolve(e.p.k),
			UserFrames:   resolve(e.p.u),
		})
	}
	return out
}

func buildCasePayload(c CaseInput, blind bool) casePayload {
	// Blind mode strictly derives visible data from BlindProjection(report) only.
	facts := diagnose.BlindProjection(c.Report)
	var baseP99 int64
	var pageFaults *int64
	var reqs, timing []diagnose.Evidence
	var reqSpans, anyWaitSpans []diagnose.Span

	for _, e := range facts.Evidence {
		switch {
		case e.Metric == diagnose.Baseline:
			baseP99 = e.Value
		case e.Metric == "page_fault_count" || e.Unit == "count":
			if e.Metric == "page_fault_count" {
				v := e.Value
				if pageFaults == nil {
					pageFaults = &v
				} else {
					*pageFaults += v
				}
			}
		case e.Metric == diagnose.Request:
			if e.Window.EndUS > facts.Window.StartUS && e.Window.EndUS <= facts.Window.EndUS {
				reqs = append(reqs, e)
				reqSpans = append(reqSpans, e.Window)
			}
		default:
			if e.Unit == "us" && overlap(facts.Window, e.Window) {
				timing = append(timing, e)
				if e.Metric == diagnose.WakeWait || e.Metric == diagnose.PreemptWait ||
					e.Metric == diagnose.Block || e.Metric == diagnose.Sleep ||
					e.Metric == diagnose.Futex || e.Metric == diagnose.Reclaim ||
					strings.HasPrefix(e.Metric, diagnose.SyscallPrefix) {
					anyWaitSpans = append(anyWaitSpans, e.Window)
				}
			}
		}
	}

	slowThresh := baseP99 * 2
	if baseP99+1000 > slowThresh {
		slowThresh = baseP99 + 1000
	}

	var obsP99 int64
	if len(reqs) > 0 {
		durs := make([]int64, len(reqs))
		for i, req := range reqs {
			durs[i] = req.Value
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		obsP99 = durs[len(durs)-1-len(durs)/100]
	}

	buckets := make([]bucketStat, 10)
	winDur := facts.Window.EndUS - facts.Window.StartUS
	step := winDur / 10
	if step <= 0 {
		step = 100_000
	}
	bucketDurs := make([][]int64, 10)
	for i := 0; i < 10; i++ {
		buckets[i] = bucketStat{
			Index:   i,
			StartUS: facts.Window.StartUS + int64(i)*step,
			EndUS:   facts.Window.StartUS + int64(i+1)*step,
		}
	}
	var slowReqs []diagnose.Evidence
	for _, req := range reqs {
		idx := int((req.Window.EndUS - facts.Window.StartUS - 1) / step)
		if idx < 0 {
			idx = 0
		}
		if idx > 9 {
			idx = 9
		}
		buckets[idx].Count++
		bucketDurs[idx] = append(bucketDurs[idx], req.Value)
		if baseP99 > 0 && req.Value > slowThresh {
			buckets[idx].SlowCnt++
			slowReqs = append(slowReqs, req)
		}
	}
	for i := 0; i < 10; i++ {
		if len(bucketDurs[i]) > 0 {
			sort.Slice(bucketDurs[i], func(a, b int) bool { return bucketDurs[i][a] < bucketDurs[i][b] })
			buckets[i].P99US = bucketDurs[i][len(bucketDurs[i])-1-len(bucketDurs[i])/100]
		}
	}

	var slowViews []slowReqView
	if facts.Ruleset == "window.v1" && len(reqs) == 0 {
		sort.Slice(timing, func(i, j int) bool {
			if timing[i].Window.StartUS == timing[j].Window.StartUS {
				return timing[i].ID < timing[j].ID
			}
			return timing[i].Window.StartUS < timing[j].Window.StartUS
		})
		slowViews = []slowReqView{{
			ID:       "window",
			StartUS:  facts.Window.StartUS,
			EndUS:    facts.Window.EndUS,
			Duration: winDur,
			ExcessUS: 0,
			Evidence: timing,
		}}
	} else {
		sort.Slice(slowReqs, func(i, j int) bool {
			if slowReqs[i].Value == slowReqs[j].Value {
				return slowReqs[i].Window.StartUS < slowReqs[j].Window.StartUS
			}
			return slowReqs[i].Value > slowReqs[j].Value
		})
		limit := len(slowReqs)
		if limit > 25 {
			limit = 25
		}
		slowViews = make([]slowReqView, 0, limit)
		for _, req := range slowReqs[:limit] {
			var related []diagnose.Evidence
			for _, e := range timing {
				if overlap(req.Window, e.Window) {
					related = append(related, e)
				}
			}
			sort.Slice(related, func(i, j int) bool {
				if related[i].Window.StartUS == related[j].Window.StartUS {
					return related[i].ID < related[j].ID
				}
				return related[i].Window.StartUS < related[j].Window.StartUS
			})
			slowViews = append(slowViews, slowReqView{
				ID:       req.ID,
				StartUS:  req.Window.StartUS,
				EndUS:    req.Window.EndUS,
				Duration: req.Value,
				ExcessUS: req.Value - baseP99,
				Evidence: related,
			})
		}
	}

	p := casePayload{
		ID:              c.ID,
		Label:           c.Label,
		Mode:            c.Mode,
		Blind:           blind,
		Origin:          facts.Origin,
		SchemaVersion:   facts.SchemaVersion,
		Ruleset:         facts.Ruleset,
		Window:          facts.Window,
		Victim:          facts.Victim,
		TotalRequests:   len(reqs),
		BaselineP99US:   baseP99,
		ObservedP99US:   obsP99,
		SlowThresholdUS: slowThresh,
		SlowCount:       len(slowReqs),
		PageFaults:      pageFaults,
		Buckets:         buckets,
		SlowRequests:    slowViews,
		Stacks:          buildStackSummary(facts, reqSpans, anyWaitSpans),
		DataQuality:     facts.DataQuality,
	}
	if !blind {
		v := buildVerdict(c)
		p.Verdict = &v
	}
	return p
}

func overlap(a, b diagnose.Span) bool {
	return a.StartUS < b.EndUS && b.StartUS < a.EndUS
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(v)
}
