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
	ID     string `json:"id"`
	Label  string `json:"label"`
	Mode   string `json:"mode"`
	Origin string `json:"origin"`
	Blind  bool   `json:"blind"`
}

type bucketStat struct {
	Index    int   `json:"index"`
	StartUS  int64 `json:"start_us"`
	EndUS    int64 `json:"end_us"`
	Count    int   `json:"count"`
	P99US    int64 `json:"p99_us"`
	SlowCnt  int   `json:"slow_count"`
}

type slowReqView struct {
	ID        string              `json:"id"`
	StartUS   int64               `json:"start_us"`
	EndUS     int64               `json:"end_us"`
	Duration  int64               `json:"duration_us"`
	ExcessUS  int64               `json:"excess_us"`
	Evidence  []diagnose.Evidence `json:"evidence"`
}

type verdictView struct {
	Status         string   `json:"status"`
	SuspectedCause *string  `json:"suspected_cause"`
	RuleID         *string  `json:"rule_id"`
	EvidenceIDs    []string `json:"evidence_ids"`
	Reasons        []string `json:"reasons"`
	Markdown       string   `json:"markdown"`
	TruthCause     string   `json:"truth_cause,omitempty"`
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
	Buckets         []bucketStat       `json:"buckets"`
	SlowRequests    []slowReqView      `json:"slow_requests"`
	DataQuality     []diagnose.Quality `json:"data_quality"`
	Verdict         *verdictView       `json:"verdict,omitempty"`
}

// LoadFiles loads one or more recording JSON files and runs diagnose.Decide on each.
func LoadFiles(paths []string, blind bool, truthOverride string, shuffle bool) ([]CaseInput, error) {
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
		rep := diagnose.Decide(facts)
		base := strings.TrimSuffix(filepath.Base(p), filepath.Ext(p))
		truth := truthOverride
		if truth == "" {
			truth = inferTruthFromFilename(base)
		}
		out = append(out, CaseInput{
			ID:         fmt.Sprintf("case-%d", i+1),
			Label:      base,
			TruthCause: truth,
			Mode:       "replay",
			Report:     rep,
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

func inferTruthFromFilename(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "cpu"):
		return "cpu_contention"
	case strings.Contains(lower, "io") || strings.Contains(lower, "block"):
		return "block_io"
	case strings.Contains(lower, "futex") || strings.Contains(lower, "lock"):
		return "futex_wait"
	case strings.Contains(lower, "syscall"):
		return "slow_syscall"
	case strings.Contains(lower, "reclaim") || strings.Contains(lower, "mem"):
		return "direct_reclaim"
	case strings.Contains(lower, "normal"):
		return "normal"
	default:
		return ""
	}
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
		TruthCause:     c.TruthCause,
	}
}

func buildCasePayload(c CaseInput, blind bool) casePayload {
	// Blind mode strictly derives visible data from BlindProjection(report) only.
	facts := diagnose.BlindProjection(c.Report)
	var baseP99 int64
	var reqs, timing []diagnose.Evidence
	for _, e := range facts.Evidence {
		switch e.Metric {
		case diagnose.Baseline:
			baseP99 = e.Value
		case diagnose.Request:
			if e.Window.EndUS > facts.Window.StartUS && e.Window.EndUS <= facts.Window.EndUS {
				reqs = append(reqs, e)
			}
		default:
			if overlap(facts.Window, e.Window) {
				timing = append(timing, e)
			}
		}
	}

	slowThresh := baseP99 * 2
	if baseP99+1000 > slowThresh {
		slowThresh = baseP99 + 1000
	}

	// Compute observed P99
	var obsP99 int64
	if len(reqs) > 0 {
		durs := make([]int64, len(reqs))
		for i, req := range reqs {
			durs[i] = req.Value
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		obsP99 = durs[len(durs)-1-len(durs)/100]
	}

	// Build 10 one-second buckets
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

	// Sort slow requests descending by duration and keep top 25 for interactive inspection.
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
		Buckets:         buckets,
		SlowRequests:    slowViews,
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
