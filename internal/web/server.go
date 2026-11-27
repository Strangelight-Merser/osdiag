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
	Addr   string `json:"addr"`
	Symbol string `json:"symbol,omitempty"`
	Module string `json:"module,omitempty"`
	Offset uint64 `json:"offset,omitempty"`
	Status string `json:"status,omitempty"`
}

type stackPathView struct {
	KernelID     int32            `json:"kernel_id"`
	UserID       int32            `json:"user_id"`
	Count        int              `json:"count"`
	InCauseCount int              `json:"in_cause_count"`
	TotalSamples int              `json:"total_samples"`
	KernelFrames []stackFrameView `json:"kernel_frames"`
	UserFrames   []stackFrameView `json:"user_frames"`
}

type stackSummaryView struct {
	TotalSamples   int             `json:"total_samples"`
	InRequestCount int             `json:"in_request_count"`
	InCauseCount   int             `json:"in_cause_count"`
	FirstUS        int64           `json:"first_us,omitempty"`
	LastUS         int64           `json:"last_us,omitempty"`
	Success        *uint64         `json:"success,omitempty"`
	Failure        *uint64         `json:"failure,omitempty"`
	TopPaths       []stackPathView `json:"top_paths"`
}

type verdictView struct {
	Status          string                    `json:"status"`
	SuspectedCause  *string                   `json:"suspected_cause"`
	RuleID          *string                   `json:"rule_id"`
	EvidenceIDs     []string                  `json:"evidence_ids"`
	Reasons         []string                  `json:"reasons"`
	RequiredRoles   []string                  `json:"required_roles"`
	WindowDurations []diagnose.WindowDuration `json:"window_durations,omitempty"`
	Markdown        string                    `json:"markdown"`
	Explanation     explain.Explanation       `json:"explanation"`
	TruthCause      string                    `json:"truth_cause,omitempty"`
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
		return []string{"quality_or_reason"}
	}
	switch *r.SuspectedCause {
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
	case "cgroup_throttled":
		return []string{"cgroup_throttled"}
	default:
		return []string{"any_evidence"}
	}
}

func buildVerdict(c CaseInput) verdictView {
	r := c.Report
	return verdictView{
		Status:          r.Status,
		SuspectedCause:  r.SuspectedCause,
		RuleID:          r.RuleID,
		EvidenceIDs:     r.EvidenceIDs,
		Reasons:         r.Reasons,
		RequiredRoles:   requiredRolesFor(r),
		WindowDurations: r.WindowDurations,
		Markdown:        diagnose.RenderMarkdown(r),
		Explanation:     explain.Offline(r),
		TruthCause:      c.TruthCause,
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

func buildStackSummary(facts diagnose.Facts, reqSpans, causeSpans []diagnose.Span) stackSummaryView {
	out := stackSummaryView{
		TotalSamples: len(facts.StackSamples),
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
	inCause := map[pair]int{}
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
		if inAnySpan(s.TimeUS, reqSpans) {
			out.InRequestCount++
		}
		if inAnySpan(s.TimeUS, causeSpans) {
			out.InCauseCount++
			inCause[p]++
		}
	}
	type entry struct {
		p pair
		n int
		c int
	}
	var list []entry
	for p, n := range counts {
		list = append(list, entry{p: p, n: n, c: inCause[p]})
	}
	// Rank cause-overlapping stack paths first, then by total count.
	sort.Slice(list, func(i, j int) bool {
		if list[i].c != list[j].c {
			return list[i].c > list[j].c
		}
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
				fv.Module = sym.Module
				fv.Offset = sym.Offset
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
			InCauseCount: e.c,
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
	var reqSpans, causeSpans []diagnose.Span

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
					causeSpans = append(causeSpans, e.Window)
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
		// Thread-window mode: show the full observation window as one inspectable timeline item.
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
		Stacks:          buildStackSummary(facts, reqSpans, causeSpans),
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
