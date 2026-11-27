package web

import (
	"embed"
	"encoding/json"
	"fmt"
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

// SymbolInfo holds an optional symbolized frame produced at collection time.
type SymbolInfo struct {
	Symbol string `json:"symbol,omitempty"`
	Module string `json:"module,omitempty"`
	Offset string `json:"offset,omitempty"`
	Status string `json:"status,omitempty"`
}

// CaseInput describes one loaded recording served by the UI.
type CaseInput struct {
	ID           string
	Label        string
	TruthCause   string
	Mode         string // "replay" or "live"
	Report       diagnose.Report
	StackSymbols map[string]SymbolInfo
}

type Server struct {
	blind bool
	cases []CaseInput
	byID  map[string]CaseInput
}

type caseSummary struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Mode   string `json:"mode"`
	Origin string `json:"origin"`
	Blind  bool   `json:"blind"`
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
	Offset string `json:"offset,omitempty"`
	Status string `json:"status,omitempty"`
}

type stackPathView struct {
	KernelID     int32            `json:"kernel_id"`
	UserID       int32            `json:"user_id"`
	Count        int              `json:"count"`
	TotalSamples int              `json:"total_samples"`
	KernelFrames []stackFrameView `json:"kernel_frames"`
	UserFrames   []stackFrameView `json:"user_frames"`
}

type stackSummaryView struct {
	TotalSamples int             `json:"total_samples"`
	FirstUS      int64           `json:"first_us,omitempty"`
	LastUS       int64           `json:"last_us,omitempty"`
	Success      *uint64         `json:"success,omitempty"`
	Failure      *uint64         `json:"failure,omitempty"`
	TopPaths     []stackPathView `json:"top_paths"`
}

type verdictView struct {
	Status         string              `json:"status"`
	SuspectedCause *string             `json:"suspected_cause"`
	RuleID         *string             `json:"rule_id"`
	EvidenceIDs    []string            `json:"evidence_ids"`
	Reasons        []string            `json:"reasons"`
	Markdown       string              `json:"markdown"`
	Explanation    explain.Explanation `json:"explanation"`
	TruthCause     string              `json:"truth_cause,omitempty"`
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

// LoadFiles loads one or more recording JSON files and runs diagnose.Decide on each.
// Truth labels come strictly from truthOverride or independent truthMap (never guessed from filenames).
func LoadFiles(paths []string, blind bool, truthOverride string, truthMap map[string]string, shuffle bool) ([]CaseInput, error) {
	if len(paths) == 0 {
		return nil, fmt.Errorf("at least one recording JSON file is required")
	}
	var out []CaseInput
	for i, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p, err)
		}
		var facts diagnose.Facts
		if err := json.Unmarshal(raw, &facts); err != nil {
			return nil, fmt.Errorf("decode %s: %w", p, err)
		}
		if code := diagnose.ValidateHeader(facts); code != "" {
			return nil, fmt.Errorf("%s: %s", p, code)
		}
		// Extract optional collection-time stack_symbols without coupling to diagnose.Facts struct changes.
		var extra struct {
			StackSymbols map[string]SymbolInfo `json:"stack_symbols"`
		}
		_ = json.Unmarshal(raw, &extra)

		rep := diagnose.Decide(facts)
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
		out = append(out, CaseInput{
			ID:           fmt.Sprintf("case-%d", i+1),
			Label:        base,
			TruthCause:   truth,
			Mode:         "replay",
			Report:       rep,
			StackSymbols: extra.StackSymbols,
		})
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
			ID:     c.ID,
			Label:  c.Label,
			Mode:   c.Mode,
			Origin: facts.Origin,
			Blind:  s.blind,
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

func buildVerdict(c CaseInput) verdictView {
	r := c.Report
	return verdictView{
		Status:         r.Status,
		SuspectedCause: r.SuspectedCause,
		RuleID:         r.RuleID,
		EvidenceIDs:    r.EvidenceIDs,
		Reasons:        r.Reasons,
		Markdown:       diagnose.RenderMarkdown(r),
		Explanation:    explain.Offline(r),
		TruthCause:     c.TruthCause,
	}
}

func buildStackSummary(facts diagnose.Facts, symbols map[string]SymbolInfo) stackSummaryView {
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
	out.FirstUS = facts.StackSamples[0].TimeUS
	out.LastUS = facts.StackSamples[0].TimeUS
	for _, s := range facts.StackSamples {
		if s.TimeUS < out.FirstUS {
			out.FirstUS = s.TimeUS
		}
		if s.TimeUS > out.LastUS {
			out.LastUS = s.TimeUS
		}
		counts[pair{s.KernelID, s.UserID}]++
	}
	type entry struct {
		p pair
		n int
	}
	var list []entry
	for p, n := range counts {
		list = append(list, entry{p, n})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n == list[j].n {
			if list[i].p.k == list[j].p.k {
				return list[i].p.u < list[j].p.u
			}
			return list[i].p.k < list[j].p.k
		}
		return list[i].n > list[j].n
	})
	limit := len(list)
	if limit > 5 {
		limit = 5
	}
	resolve := func(id int32) []stackFrameView {
		if id < 0 {
			return []stackFrameView{}
		}
		ips := facts.StackFrames[id]
		frames := make([]stackFrameView, 0, len(ips))
		for _, ip := range ips {
			hex := fmt.Sprintf("0x%x", ip)
			fv := stackFrameView{Addr: hex}
			if sym, ok := symbols[hex]; ok {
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
	for _, e := range facts.Evidence {
		switch {
		case e.Metric == diagnose.Baseline:
			baseP99 = e.Value
		case e.Metric == "page_fault_count" || e.Unit == "count":
			// Non-duration counter metrics are shown as summary counts, never plotted as duration bars.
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
			}
		default:
			if e.Unit == "us" && overlap(facts.Window, e.Window) {
				timing = append(timing, e)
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
		step = 1_000_000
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
	slowViews := make([]slowReqView, 0, limit)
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
		Stacks:          buildStackSummary(facts, c.StackSymbols),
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
