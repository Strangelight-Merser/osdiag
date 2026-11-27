package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlindModeHidesVerdictAndServesStacks(t *testing.T) {
	cpuPath := filepath.Join("..", "..", "testdata", "recordings", "cpu.json")
	futexPath := filepath.Join("..", "..", "testdata", "recordings", "futex.json")
	truthPath := filepath.Join("..", "..", "testdata", "recordings", "truth.json")

	truthMap, err := LoadTruthMap(truthPath)
	if err != nil {
		t.Fatalf("LoadTruthMap: %v", err)
	}
	cases, err := LoadFiles([]string{cpuPath, futexPath}, true, "", truthMap, false)
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	srv := NewServer(cases, true)
	h := srv.Handler()

	// 1. /api/cases anonymizes labels and never leaks filenames or causes.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/cases", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/api/cases status=%d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "cpu_contention") || strings.Contains(body, "futex_wait") || strings.Contains(body, "cpu.json") {
		t.Fatalf("blind /api/cases leaked truth: %s", body)
	}

	// 2. GET /api/case/case-2 (futex) omits verdict, exposes stacks as hex strings, and separates page_fault_count.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/case/case-2", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/api/case/case-2 status=%d", w.Code)
	}
	raw := w.Body.String()
	if strings.Contains(raw, "futex_wait\"") || strings.Contains(raw, "futex.wait.v1") || strings.Contains(raw, "\"verdict\"") {
		t.Fatalf("blind /api/case leaked verdict fields")
	}
	var payload casePayload
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode casePayload: %v", err)
	}
	if payload.Stacks.TotalSamples == 0 || len(payload.Stacks.TopPaths) == 0 {
		t.Fatalf("expected stack samples for futex.json, got %+v", payload.Stacks)
	}
	if len(payload.Stacks.TopPaths[0].KernelFrames) == 0 || !strings.HasPrefix(payload.Stacks.TopPaths[0].KernelFrames[0].Addr, "0x") {
		t.Fatalf("expected hex string frame addresses, got %+v", payload.Stacks.TopPaths[0].KernelFrames)
	}
	for _, sr := range payload.SlowRequests {
		for _, ev := range sr.Evidence {
			if ev.Metric == "page_fault_count" {
				t.Fatalf("page_fault_count must not be mixed into duration timeline")
			}
		}
	}

	// 3. POST /api/case/case-2/reveal returns verdict, independent truth, and offline explanation.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/case/case-2/reveal", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/reveal status=%d", w.Code)
	}
	var v verdictView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode verdictView: %v", err)
	}
	if v.Status != "attributed" || v.SuspectedCause == nil || *v.SuspectedCause != "futex_wait" || v.TruthCause != "futex_wait" {
		t.Fatalf("unexpected reveal verdict: %+v", v)
	}
	if v.Explanation.Mode != "offline_template" || len(v.Explanation.CitedIDs) == 0 {
		t.Fatalf("expected deterministic offline explanation, got %+v", v.Explanation)
	}
}

func TestNoFilenameTruthGuessingWithoutTruthMap(t *testing.T) {
	cpuPath := filepath.Join("..", "..", "testdata", "recordings", "cpu.json")
	cases, err := LoadFiles([]string{cpuPath}, true, "", nil, false)
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	if cases[0].TruthCause != "" {
		t.Fatalf("expected empty TruthCause without explicit truth map, got %q", cases[0].TruthCause)
	}
}
