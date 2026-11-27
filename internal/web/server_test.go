package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlindModeHidesVerdictAndPreservesSymbolOffsets(t *testing.T) {
	reclaimPath := filepath.Join("..", "..", "testdata", "recordings", "reclaim.json")
	truthPath := filepath.Join("..", "..", "testdata", "recordings", "truth.json")

	truthMap, err := LoadTruthMap(truthPath)
	if err != nil {
		t.Fatalf("LoadTruthMap: %v", err)
	}
	cases, err := LoadFiles([]string{reclaimPath}, true, "", truthMap, false)
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	srv := NewServer(cases, true)
	h := srv.Handler()

	// GET /api/case/case-1 must preserve uint64 symbol offsets without dropping them.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/case/case-1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/api/case/case-1 status=%d", w.Code)
	}
	var payload casePayload
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode casePayload: %v", err)
	}
	if payload.Verdict != nil {
		t.Fatalf("blind mode must omit verdict")
	}
	hasNonZeroOffset := false
	for _, p := range payload.Stacks.TopPaths {
		for _, f := range append(p.KernelFrames, p.UserFrames...) {
			if f.Symbol != "" && f.Offset > 0 {
				hasNonZeroOffset = true
			}
		}
	}
	if !hasNonZeroOffset {
		t.Fatalf("expected non-zero symbol offset preserved in stack frames, got %+v", payload.Stacks.TopPaths)
	}

	// Reveal returns required_roles and independent truth.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/case/case-1/reveal", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/reveal status=%d", w.Code)
	}
	var v verdictView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode verdictView: %v", err)
	}
	if v.TruthCause != "direct_reclaim" || len(v.RequiredRoles) == 0 || v.RequiredRoles[0] != "reclaim" {
		t.Fatalf("unexpected reveal roles/truth: %+v", v)
	}
}

func TestLoadJSONLWindowRecording(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "external.jsonl")
	line := `{"schema_version":1,"ruleset":"window.v1","origin":"test_fixture","window":{"start_us":0,"end_us":1000000},"victim":{"tid":42},"evidence":[{"id":"e1","object":{"tid":42},"window":{"start_us":0,"end_us":900000},"metric":"syscall:clock_nanosleep","value":900000,"unit":"us","samples":1,"sources":["raw_syscalls:sys_enter"]}],"data_quality":[{"scope":"sched","status":"ok","lost_events":0,"map_full":0,"missing_pair":0,"reasons":[]},{"scope":"block","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"syscall","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"reclaim","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"futex","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]}]}`
	if err := os.WriteFile(p, []byte(line+"\n"+line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cases, err := LoadFiles([]string{p}, false, "", nil, false)
	if err != nil {
		t.Fatalf("LoadFiles JSONL: %v", err)
	}
	if len(cases) != 2 {
		t.Fatalf("expected 2 cases from JSONL, got %d", len(cases))
	}
	payload := buildCasePayload(cases[0], false)
	if payload.Ruleset != "window.v1" || len(payload.SlowRequests) != 1 || payload.SlowRequests[0].ID != "window" {
		t.Fatalf("unexpected window.v1 payload: %+v", payload)
	}
	if payload.Verdict == nil || !strings.Contains(payload.Verdict.Explanation.EvidenceStory, "墙钟") {
		t.Fatalf("expected window.v1 wall-time explanation, got %+v", payload.Verdict)
	}
}
