package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestBlindModeHidesVerdictUntilReveal(t *testing.T) {
	cpuPath := filepath.Join("..", "..", "testdata", "recordings", "cpu.json")
	ioPath := filepath.Join("..", "..", "testdata", "recordings", "io.json")

	cases, err := LoadFiles([]string{cpuPath, ioPath}, true, "", false)
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	srv := NewServer(cases, true)
	h := srv.Handler()

	// 1. Case list must anonymize labels and not leak filenames/causes.
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/cases", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/api/cases status=%d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "cpu_contention") || strings.Contains(body, "block_io") || strings.Contains(body, "cpu.json") {
		t.Fatalf("blind /api/cases leaked truth: %s", body)
	}

	// 2. GET /api/case/case-1 must omit verdict entirely.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/case/case-1", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/api/case/case-1 status=%d", w.Code)
	}
	raw := w.Body.String()
	if strings.Contains(raw, "cpu_contention") || strings.Contains(raw, "cpu.same_core.v1") || strings.Contains(raw, "\"verdict\"") {
		t.Fatalf("blind /api/case leaked verdict fields: %s", raw[:min(400, len(raw))])
	}
	var payload casePayload
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode casePayload: %v", err)
	}
	if payload.TotalRequests < 100 || payload.SlowCount == 0 || len(payload.SlowRequests) == 0 {
		t.Fatalf("unexpected casePayload stats: total=%d slow=%d views=%d", payload.TotalRequests, payload.SlowCount, len(payload.SlowRequests))
	}

	// 3. POST /api/case/case-1/reveal returns locked verdict and markdown.
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/case/case-1/reveal", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("/reveal status=%d", w.Code)
	}
	var v verdictView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode verdictView: %v", err)
	}
	if v.Status != "attributed" || v.SuspectedCause == nil || *v.SuspectedCause != "cpu_contention" || v.TruthCause != "cpu_contention" {
		t.Fatalf("unexpected reveal verdict: %+v", v)
	}
	if !strings.Contains(v.Markdown, "cpu.same_core.v1") {
		t.Fatalf("expected markdown to cite rule id, got: %s", v.Markdown)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
