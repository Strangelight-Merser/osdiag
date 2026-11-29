package web

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"osdiag/internal/diagnose"
)

func TestWebCauseStackCoverageAndNearestSymbolAlignment(t *testing.T) {
	truthMap, err := LoadTruthMap(filepath.Join("..", "..", "testdata", "recordings", "truth.json"))
	if err != nil {
		t.Fatalf("LoadTruthMap: %v", err)
	}
	for _, tc := range []struct {
		file      string
		wantValid int
		wantTotal int
		wantRsn   string
	}{
		{"futex.json", 2, 16, "futex_sleep"},
		{"syscall.json", 4, 10, "syscall"},
		{"reclaim.json", 5, 22, "reclaim"},
	} {
		p := filepath.Join("..", "..", "testdata", "recordings", tc.file)
		cases, err := LoadFiles([]string{p}, true, "", truthMap, false)
		if err != nil {
			t.Fatalf("%s LoadFiles: %v", tc.file, err)
		}
		h := NewServer(cases, true).Handler()

		// R4: GET /api/case/case-1 must expose NearestSymbol for nearest_unbounded kernel frames.
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/case/case-1", nil))
		var payload casePayload
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatalf("%s decode payload: %v", tc.file, err)
		}
		if payload.Verdict != nil {
			t.Fatalf("%s blind mode leaked verdict", tc.file)
		}
		hasNearest := false
		for _, path := range payload.Stacks.TopPaths {
			for _, f := range path.KernelFrames {
				if f.NearestSymbol != "" && f.Status == "nearest_unbounded" {
					hasNearest = true
				}
			}
		}
		if !hasNearest {
			t.Fatalf("%s expected nearest_symbol forwarded for kernel frames", tc.file)
		}

		// R3: POST /reveal must match exact backend acceptance coverage counts (2/16, 4/10, 5/22).
		w = httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/api/case/case-1/reveal", nil))
		var v verdictView
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatalf("%s decode verdict: %v", tc.file, err)
		}
		if v.CauseStackCoverage.ValidCauseSamples != tc.wantValid ||
			v.CauseStackCoverage.TotalSamples != tc.wantTotal ||
			v.CauseStackCoverage.MatchedReason != tc.wantRsn {
			t.Fatalf("%s cause stack coverage mismatch: got %+v, want %d/%d (%s)",
				tc.file, v.CauseStackCoverage, tc.wantValid, tc.wantTotal, tc.wantRsn)
		}
	}
}

func TestDegradedScopesAndWindowJSONL(t *testing.T) {
	tmp := t.TempDir()
	p := filepath.Join(tmp, "external.jsonl")
	line := `{"schema_version":1,"ruleset":"window.v1","origin":"test_fixture","window":{"start_us":0,"end_us":1000000},"victim":{"tid":42},"evidence":[{"id":"e1","object":{"tid":42},"window":{"start_us":0,"end_us":900000},"metric":"syscall:clock_nanosleep","value":900000,"unit":"us","samples":1,"sources":["raw_syscalls:sys_enter"]}],"data_quality":[{"scope":"sched","status":"partial","lost_events":3,"map_full":0,"missing_pair":0,"reasons":["lost"]},{"scope":"block","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"syscall","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"reclaim","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"futex","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"stack","status":"ok","lost_events":0,"map_full":null,"missing_pair":null,"reasons":[]}]}`
	if err := os.WriteFile(p, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cases, err := LoadFiles([]string{p}, false, "", nil, false)
	if err != nil {
		t.Fatalf("LoadFiles JSONL: %v", err)
	}
	v := buildVerdict(cases[0])
	if v.Status != "insufficient_evidence" {
		t.Fatalf("expected insufficient_evidence, got %s", v.Status)
	}
	if len(v.DegradedScopes) != 1 || v.DegradedScopes[0] != "sched" {
		t.Fatalf("expected only degraded scope sched, got %v", v.DegradedScopes)
	}
	if len(v.RequiredRoles) != 1 || v.RequiredRoles[0] != "degraded_quality" {
		t.Fatalf("expected degraded_quality role, got %v", v.RequiredRoles)
	}
	if !strings.Contains(v.Explanation.ThreadState, "window.v1") {
		t.Fatalf("expected window.v1 explanation, got %+v", v.Explanation)
	}
}

func TestR5RejectionScoringBoundariesAndR3StrictEvidenceIDs(t *testing.T) {
	// 1) R5 Bypass #2: sched lost_events + degraded optional stack must only list "sched" in DegradedScopes.
	tmp := t.TempDir()
	p := filepath.Join(tmp, "sched_and_stack.jsonl")
	line := `{"schema_version":1,"ruleset":"window.v1","origin":"test_fixture","window":{"start_us":0,"end_us":1000000},"victim":{"tid":42},"evidence":[{"id":"e1","object":{"tid":42},"window":{"start_us":0,"end_us":900000},"metric":"syscall:clock_nanosleep","value":900000,"unit":"us","samples":1,"sources":["raw_syscalls:sys_enter"]}],"data_quality":[{"scope":"sched","status":"partial","lost_events":2,"map_full":0,"missing_pair":0,"reasons":["lost"]},{"scope":"block","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"syscall","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"reclaim","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"futex","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"stack","status":"partial","lost_events":5,"map_full":null,"missing_pair":null,"reasons":["stack_failure"]}]}`
	if err := os.WriteFile(p, []byte(line+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cases, err := LoadFiles([]string{p}, false, "", nil, false)
	if err != nil {
		t.Fatalf("LoadFiles: %v", err)
	}
	v := buildVerdict(cases[0])
	if len(v.DegradedScopes) != 1 || v.DegradedScopes[0] != "sched" {
		t.Fatalf("R5 bypass #2 failed: expected DegradedScopes=[sched], got %v", v.DegradedScopes)
	}

	// 2) R5 Bypass #3: real cgroup_confounded.jsonl row 6 must require runnable + cpu_run + cgroup_throttled.
	cgCases, err := LoadFiles([]string{filepath.Join("..", "..", "testdata", "recordings", "cgroup_confounded.jsonl")}, false, "", nil, false)
	if err != nil {
		t.Fatalf("LoadFiles cgroup_confounded.jsonl: %v", err)
	}
	if len(cgCases) < 6 {
		t.Fatalf("expected >=6 windows in cgroup_confounded.jsonl, got %d", len(cgCases))
	}
	v6 := buildVerdict(cgCases[5])
	if v6.Status != "insufficient_evidence" || len(v6.Reasons) != 1 || v6.Reasons[0] != "cgroup_quota_confounded" {
		t.Fatalf("row 6 unexpected verdict: status=%s reasons=%v", v6.Status, v6.Reasons)
	}
	wantRoles := "runnable,cpu_run,cgroup_throttled"
	if strings.Join(v6.RequiredRoles, ",") != wantRoles {
		t.Fatalf("R5 bypass #3 failed: expected RequiredRoles=%s, got %v", wantRoles, v6.RequiredRoles)
	}
	// R5 P1-A: real cgroup_confounded.jsonl row 7 (joint quota + IRQ budget) must ALSO require irq_steal.
	if len(cgCases) >= 7 {
		v7 := buildVerdict(cgCases[6])
		wantRoles7 := "runnable,cpu_run,cgroup_throttled,irq_steal"
		if strings.Join(v7.RequiredRoles, ",") != wantRoles7 {
			t.Fatalf("R5 P1-A failed: row 7 joint budget expected RequiredRoles=%s, got %v", wantRoles7, v7.RequiredRoles)
		}
	}
	// R5 P1-B: sched unavailable + optional cgroup unavailable must only list "sched" in DegradedScopes.
	p1bPath := filepath.Join(tmp, "sched_and_cgroup_unavail.jsonl")
	p1bLine := `{"schema_version":1,"ruleset":"window.v1","origin":"test_fixture","window":{"start_us":0,"end_us":1000000},"victim":{"tid":42},"evidence":[{"id":"e1","object":{"tid":42},"window":{"start_us":0,"end_us":900000},"metric":"syscall:clock_nanosleep","value":900000,"unit":"us","samples":1,"sources":["raw_syscalls:sys_enter"]}],"data_quality":[{"scope":"sched","status":"unavailable","lost_events":0,"map_full":0,"missing_pair":0,"reasons":["probe_failed"]},{"scope":"block","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"syscall","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"reclaim","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"futex","status":"ok","lost_events":0,"map_full":null,"missing_pair":0,"reasons":[]},{"scope":"cgroup","status":"unavailable","lost_events":null,"map_full":null,"missing_pair":null,"reasons":["no_cgroup"]}]}`
	if err := os.WriteFile(p1bPath, []byte(p1bLine+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	p1bCases, err := LoadFiles([]string{p1bPath}, false, "", nil, false)
	if err != nil {
		t.Fatalf("LoadFiles p1b: %v", err)
	}
	vp1b := buildVerdict(p1bCases[0])
	if len(vp1b.DegradedScopes) != 1 || vp1b.DegradedScopes[0] != "sched" {
		t.Fatalf("R5 P1-B failed: expected DegradedScopes=[sched], got %v", vp1b.DegradedScopes)
	}

	// 3) R3-P2: uncited same-metric interval with a stack must NOT count toward ValidCauseSamples.
	// Use a direct Report where e-cited is in EvidenceIDs and e-uncited (same metric) is NOT cited.
	cause := "slow_syscall"
	ruleID := "syscall.slow.v1"
	tid := uint32(7)
	r3Rep := diagnose.Report{
		Facts: diagnose.Facts{
			SchemaVersion: 1,
			Ruleset:       "v1",
			Origin:        "test_fixture",
			Window:        diagnose.Span{StartUS: 0, EndUS: 1000000},
			Victim:        diagnose.Object{TID: &tid},
			Evidence: []diagnose.Evidence{
				{ID: "e-cited", Object: diagnose.Object{TID: &tid}, Window: diagnose.Span{StartUS: 100000, EndUS: 400000}, Metric: "syscall:clock_nanosleep", Value: 300000, Unit: "us", Samples: 1},
				{ID: "e-uncited", Object: diagnose.Object{TID: &tid}, Window: diagnose.Span{StartUS: 500000, EndUS: 501000}, Metric: "syscall:clock_nanosleep", Value: 1000, Unit: "us", Samples: 1},
			},
			StackSamples: []diagnose.StackSample{{TimeUS: 500500, Reason: "syscall", KernelID: 1, UserID: -1}},
			StackFrames:  map[int32][]uint64{1: {12345}},
		},
		Status:         "attributed",
		SuspectedCause: &cause,
		RuleID:         &ruleID,
		EvidenceIDs:    []string{"e-cited"},
	}
	covR3 := computeCauseStackCoverage(r3Rep)
	if covR3.ValidCauseSamples != 0 || covR3.TotalCauseIntervals != 1 || covR3.CoveredIntervals != 0 {
		t.Fatalf("R3-P2 failed: uncited interval inflated coverage: %+v", covR3)
	}
}
