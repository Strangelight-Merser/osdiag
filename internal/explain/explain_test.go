package explain

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osdiag/internal/diagnose"
)

func loadReport(t *testing.T, name string) diagnose.Report {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "testdata", "recordings", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var f diagnose.Facts
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("unmarshal %s: %v", name, err)
	}
	return diagnose.Decide(f)
}

func TestOfflineExplainRealRecordings(t *testing.T) {
	for _, tc := range []struct {
		file  string
		cause string
		want  string
	}{
		{"cpu.json", "cpu_contention", "TASK_RUNNING"},
		{"io.json", "block_io", "pread64"},
		{"futex.json", "futex_wait", "futex"},
		{"syscall.json", "slow_syscall", "clock_nanosleep"},
		{"reclaim.json", "direct_reclaim", "memcg"},
	} {
		rep := loadReport(t, tc.file)
		exp := Offline(rep)
		if exp.Cause != tc.cause || exp.Status != "attributed" || len(exp.CitedIDs) == 0 {
			t.Fatalf("%s: unexpected explanation: %+v", tc.file, exp)
		}
		md := RenderMarkdown(exp)
		if !strings.Contains(md, tc.want) {
			t.Fatalf("%s: expected markdown to mention %q, got:\n%s", tc.file, tc.want, md)
		}
	}
}

func TestWindowRulesetDoesNotClaimRequestP99(t *testing.T) {
	tid := uint32(42)
	cause := "slow_syscall"
	ruleID := "syscall.slow.v1"
	rep := diagnose.Report{
		Facts: diagnose.Facts{
			SchemaVersion: 1,
			Ruleset:       "window.v1",
			Origin:        "test_fixture",
			Window:        diagnose.Span{StartUS: 0, EndUS: 1_000_000},
			Victim:        diagnose.Object{TID: &tid},
			Evidence: []diagnose.Evidence{
				{ID: "e1", Object: diagnose.Object{TID: &tid}, Metric: "syscall:clock_nanosleep", Value: 900000, Unit: "us", Samples: 1, Window: diagnose.Span{StartUS: 0, EndUS: 900000}, Sources: []string{"raw_syscalls:sys_enter"}},
			},
		},
		Status:         "attributed",
		SuspectedCause: &cause,
		RuleID:         &ruleID,
		EvidenceIDs:    []string{"e1"},
	}
	exp := Offline(rep)
	if strings.Contains(exp.ThreadState+exp.EvidenceStory, "慢请求") || strings.Contains(exp.EvidenceStory, "P99") {
		t.Fatalf("window.v1 explanation must not claim request P99 fault: %+v", exp)
	}
	if !strings.Contains(exp.EvidenceStory, "墙钟") {
		t.Fatalf("expected window.v1 explanation to talk about wall-time distribution: %+v", exp)
	}
}

func TestCompatibleFallbackOnHallucinatedCitation(t *testing.T) {
	rep := loadReport(t, "cpu.json")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{
					"content": `{"thread_state":"s","evidence_story":"e","counter_check":"c","cited_ids":["nonexistent-999999"]}`,
				}},
			},
		})
	}))
	defer ts.Close()

	exp := ExplainWithCompatible(context.Background(), rep, CompatibleConfig{
		Endpoint: ts.URL,
		Model:    "test-model",
	})
	if exp.Mode != "offline_template" {
		t.Fatalf("expected fallback to offline_template, got %s", exp.Mode)
	}
	if !strings.Contains(exp.FallbackNote, "nonexistent-999999") {
		t.Fatalf("expected fallback note citing invalid ID, got %q", exp.FallbackNote)
	}
}
