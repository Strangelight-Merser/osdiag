package web

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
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

func readTarEntry(t *testing.T, tarGzPath, wantSuffix string) []byte {
	t.Helper()
	f, err := os.Open(tarGzPath)
	if err != nil {
		t.Fatalf("open %s: %v", tarGzPath, err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatalf("gzip %s: %v", tarGzPath, err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("tar next: %v", err)
		}
		if strings.HasSuffix(hdr.Name, wantSuffix) {
			data, err := io.ReadAll(tr)
			if err != nil {
				t.Fatalf("read %s: %v", hdr.Name, err)
			}
			return data
		}
	}
	t.Fatalf("entry %s not found in %s", wantSuffix, tarGzPath)
	return nil
}

func matchedChainsForPicks(rels []evidenceRelation, picks ...string) map[string]bool {
	set := make(map[string]bool, len(picks))
	for _, id := range picks {
		set[id] = true
	}
	out := map[string]bool{}
	for _, rel := range rels {
		ok := len(rel.IDs) > 0
		for _, id := range rel.IDs {
			if !set[id] {
				ok = false
				break
			}
		}
		if ok {
			out[rel.Chain] = true
		}
	}
	return out
}

func TestP13ValidRelationsBlockDisjointCFSCounterexamples(t *testing.T) {
	// 1) Synthetic check: runnable + cpu_run overlapping ONLY inside an authoritative CFS throttle span
	//    must NOT form a valid "cpu" relation.
	tid, peer, cpu := uint32(10), uint32(20), uint32(1)
	cause := "cgroup_throttle"
	ruleID := "cpu.cfs_throttle.v1"
	syn := diagnose.Report{
		Facts: diagnose.Facts{
			SchemaVersion: 1,
			Ruleset:       diagnose.WindowRuleset,
			Origin:        "test_fixture",
			Window:        diagnose.Span{StartUS: 0, EndUS: 1000000},
			Victim:        diagnose.Object{TID: &tid},
			Evidence: []diagnose.Evidence{
				{ID: "w1", Object: diagnose.Object{TID: &tid, CPU: &cpu}, Window: diagnose.Span{StartUS: 100000, EndUS: 400000}, Metric: diagnose.WakeWait, Value: 300000, Unit: "us", Samples: 1},
				{ID: "r1", Object: diagnose.Object{TID: &peer, CPU: &cpu}, Window: diagnose.Span{StartUS: 150000, EndUS: 350000}, Metric: diagnose.CPURun, Value: 200000, Unit: "us", Samples: 1},
				{ID: "t1", Object: diagnose.Object{TID: &tid, CPU: &cpu}, Window: diagnose.Span{StartUS: 100000, EndUS: 400000}, Metric: diagnose.CFSThrottleSpan, Value: 300000, Unit: "us", Samples: 1},
				{ID: "t2", Object: diagnose.Object{TID: &tid, CPU: &cpu}, Window: diagnose.Span{StartUS: 600000, EndUS: 900000}, Metric: diagnose.CFSThrottleSpan, Value: 300000, Unit: "us", Samples: 1},
			},
		},
		Status:         "attributed",
		SuspectedCause: &cause,
		RuleID:         &ruleID,
		EvidenceIDs:    []string{"w1", "r1", "t1", "t2"},
	}
	synRels := computeValidRelations(syn)
	if matchedChainsForPicks(synRels, "w1", "r1")["cpu"] {
		t.Fatalf("fully-throttled peer overlap must NOT form a valid cpu relation: %+v", synRels)
	}
	if matchedChainsForPicks(synRels, "w1", "t2")["cgroup_throttle"] {
		t.Fatalf("disjoint runnable+CFS must NOT form a valid cgroup_throttle relation: %+v", synRels)
	}
	if !matchedChainsForPicks(synRels, "w1", "t1")["cgroup_throttle"] {
		t.Fatalf("overlapping runnable+CFS must form a valid cgroup_throttle relation: %+v", synRels)
	}

	// 2) Real archived counterexamples from patched openEuler 6.6.0.osdiag:
	//    Dynamically locate a real cited disjoint (runnable, cfs_throttle_span) pair and
	//    an overlapping partner from each live recording (B, C, D) to prove disjoint cited
	//    intervals cannot earn full score while adding the true overlapping partner succeeds.
	archive := filepath.Join("..", "..", "testdata", "evaluation", "olk66-cfs-throttle-ab-arm64.tar.gz")
	if _, err := os.Stat(archive); err != nil {
		t.Skipf("archive not found: %v", err)
	}
	tmp := t.TempDir()
	for _, tc := range []struct {
		entry      string
		rowIdx     int
		wantChains int
	}{
		{"patched/B_pure_quota25.jsonl", 1, 1},
		{"patched/C_mixed_quota10_both.jsonl", 1, 2},
		{"patched/D_mixed_quota5_heavy.jsonl", 1, 2},
	} {
		data := readTarEntry(t, archive, tc.entry)
		p := filepath.Join(tmp, filepath.Base(tc.entry))
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		cases, err := LoadFiles([]string{p}, false, "", nil, false)
		if err != nil {
			t.Fatalf("%s LoadFiles: %v", tc.entry, err)
		}
		rep := cases[tc.rowIdx].Report
		v := buildVerdict(cases[tc.rowIdx])
		byID := make(map[string]diagnose.Evidence, len(rep.Evidence))
		for _, e := range rep.Evidence {
			byID[e.ID] = e
		}
		// Pick a real valid cgroup_throttle pair (wOv, tID) and a cited runnable wDisjoint disjoint from tID.
		var wOv, tID, wDisjoint, wCPU, rCPU string
		for _, rel := range v.ValidRelations {
			if rel.Chain == "cgroup_throttle" && wOv == "" && len(rel.IDs) == 2 {
				wOv, tID = rel.IDs[0], rel.IDs[1]
			}
			if rel.Chain == "cpu" && wCPU == "" && len(rel.IDs) == 2 {
				wCPU, rCPU = rel.IDs[0], rel.IDs[1]
			}
		}
		if wOv == "" || tID == "" {
			t.Fatalf("%s row %d missing valid cgroup_throttle relation", tc.entry, tc.rowIdx)
		}
		tSpan := byID[tID].Window
		// Prefer wCPU if disjoint from tSpan (matching R6 C/D counterexamples), else any cited runnable disjoint from tSpan.
		if wCPU != "" && spanIntersect(byID[wCPU].Window, tSpan).StartUS >= spanIntersect(byID[wCPU].Window, tSpan).EndUS {
			wDisjoint = wCPU
		} else {
			for _, id := range v.EvidenceIDs {
				e := byID[id]
				if (e.Metric == diagnose.WakeWait || e.Metric == diagnose.PreemptWait) &&
					spanIntersect(e.Window, tSpan).StartUS >= spanIntersect(e.Window, tSpan).EndUS {
					wDisjoint = id
					break
				}
			}
		}
		if wDisjoint == "" {
			t.Fatalf("%s row %d failed to find a cited runnable disjoint from %s", tc.entry, tc.rowIdx, tID)
		}
		var badPicks, goodPicks []string
		if tc.wantChains == 1 {
			badPicks = []string{wDisjoint, tID}
			goodPicks = []string{wDisjoint, tID, wOv}
		} else {
			if wCPU == "" || rCPU == "" {
				t.Fatalf("%s row %d missing valid cpu relation", tc.entry, tc.rowIdx)
			}
			// Pick a CFS span disjoint from wCPU so (wCPU, rCPU, tDisjoint) only satisfies cpu.
			var tDisjoint, wOvForDisjoint string
			for _, rel := range v.ValidRelations {
				if rel.Chain != "cgroup_throttle" || len(rel.IDs) != 2 {
					continue
				}
				candW, candT := rel.IDs[0], rel.IDs[1]
				if spanIntersect(byID[wCPU].Window, byID[candT].Window).StartUS >= spanIntersect(byID[wCPU].Window, byID[candT].Window).EndUS {
					wOvForDisjoint, tDisjoint = candW, candT
					break
				}
			}
			if tDisjoint == "" {
				t.Fatalf("%s row %d failed to find CFS span disjoint from %s", tc.entry, tc.rowIdx, wCPU)
			}
			badPicks = []string{wCPU, rCPU, tDisjoint}
			goodPicks = []string{wCPU, rCPU, tDisjoint, wOvForDisjoint}
		}
		bad := matchedChainsForPicks(v.ValidRelations, badPicks...)
		if bad["cgroup_throttle"] || len(bad) >= tc.wantChains {
			t.Fatalf("%s bad picks %v unexpectedly satisfied chains %v (want <%d without cgroup_throttle)",
				tc.entry, badPicks, bad, tc.wantChains)
		}
		good := matchedChainsForPicks(v.ValidRelations, goodPicks...)
		if !good["cgroup_throttle"] || len(good) < tc.wantChains {
			t.Fatalf("%s good picks %v failed to satisfy %d chains including cgroup_throttle: got %v",
				tc.entry, goodPicks, tc.wantChains, good)
		}
	}
}

type jsScoreCase struct {
	Name            string            `json:"name"`
	Verdict         verdictView       `json:"verdict"`
	PickedEvidence  map[string]string `json:"picked_evidence,omitempty"`
	PickedQuality   []string          `json:"picked_quality,omitempty"`
	AlgoMatchesTrth *bool             `json:"algo_matches_truth,omitempty"`
	WantScore       int               `json:"want_score"`
}

func pickMap(rep diagnose.Report, ids ...string) map[string]string {
	byID := make(map[string]string, len(rep.Evidence))
	for _, e := range rep.Evidence {
		byID[e.ID] = e.Metric
	}
	out := make(map[string]string, len(ids))
	for _, id := range ids {
		out[id] = byID[id]
	}
	return out
}

func TestEmbeddedJSScoringViaNode(t *testing.T) {
	var jsCases []jsScoreCase

	// 1. Live patched openEuler 6.6.0.osdiag counterexamples (B, C, D)
	archive := filepath.Join("..", "..", "testdata", "evaluation", "olk66-cfs-throttle-ab-arm64.tar.gz")
	tmp := t.TempDir()
	for _, tc := range []struct {
		label      string
		entry      string
		rowIdx     int
		wantChains int
	}{
		{"patched_B", "patched/B_pure_quota25.jsonl", 1, 1},
		{"patched_C", "patched/C_mixed_quota10_both.jsonl", 1, 2},
		{"patched_D", "patched/D_mixed_quota5_heavy.jsonl", 1, 2},
	} {
		data := readTarEntry(t, archive, tc.entry)
		p := filepath.Join(tmp, filepath.Base(tc.entry))
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := LoadFiles([]string{p}, false, "", nil, false)
		if err != nil {
			t.Fatalf("%s: %v", tc.entry, err)
		}
		if len(loaded) <= tc.rowIdx {
			t.Fatalf("%s: need row %d, got %d rows", tc.entry, tc.rowIdx+1, len(loaded))
		}
		rep := loaded[tc.rowIdx].Report
		v := buildVerdict(loaded[tc.rowIdx])
		byID := make(map[string]diagnose.Evidence, len(rep.Evidence))
		for _, e := range rep.Evidence {
			byID[e.ID] = e
		}
		var wOv, tID, wDisjoint, wCPU, rCPU string
		for _, rel := range v.ValidRelations {
			if rel.Chain == "cgroup_throttle" && wOv == "" && len(rel.IDs) == 2 {
				wOv, tID = rel.IDs[0], rel.IDs[1]
			}
			if rel.Chain == "cpu" && wCPU == "" && len(rel.IDs) == 2 {
				wCPU, rCPU = rel.IDs[0], rel.IDs[1]
			}
		}
		if wOv == "" || tID == "" {
			t.Fatalf("%s: missing cgroup throttle IDs: wOv=%q tID=%q", tc.entry, wOv, tID)
		}
		if tc.wantChains == 1 {
			tSpan := byID[tID].Window
			for _, id := range v.EvidenceIDs {
				e := byID[id]
				if (e.Metric == diagnose.WakeWait || e.Metric == diagnose.PreemptWait) &&
					spanIntersect(e.Window, tSpan).StartUS >= spanIntersect(e.Window, tSpan).EndUS {
					wDisjoint = id
					break
				}
			}
			if wDisjoint == "" {
				t.Fatalf("%s: missing disjoint runnable ID for %s", tc.entry, tID)
			}
			jsCases = append(jsCases,
				jsScoreCase{Name: tc.label + "_disjoint_0", Verdict: v, PickedEvidence: pickMap(rep, wDisjoint, tID), WantScore: 0},
				jsScoreCase{Name: tc.label + "_partner_50", Verdict: v, PickedEvidence: pickMap(rep, wDisjoint, tID, wOv), WantScore: 50},
			)
		} else {
			if wCPU == "" || rCPU == "" {
				t.Fatalf("%s: missing CPU relation IDs: wCPU=%q rCPU=%q", tc.entry, wCPU, rCPU)
			}
			var tDisjoint, wOvForDisjoint string
			for _, rel := range v.ValidRelations {
				if rel.Chain != "cgroup_throttle" || len(rel.IDs) != 2 {
					continue
				}
				if spanIntersect(byID[wCPU].Window, byID[rel.IDs[1]].Window).StartUS >= spanIntersect(byID[wCPU].Window, byID[rel.IDs[1]].Window).EndUS {
					wOvForDisjoint, tDisjoint = rel.IDs[0], rel.IDs[1]
					break
				}
			}
			if tDisjoint == "" || wOvForDisjoint == "" {
				t.Fatalf("%s: missing disjoint throttle relation IDs: tDisjoint=%q wOvForDisjoint=%q", tc.entry, tDisjoint, wOvForDisjoint)
			}
			jsCases = append(jsCases,
				jsScoreCase{Name: tc.label + "_disjoint_0", Verdict: v, PickedEvidence: pickMap(rep, wCPU, rCPU, tDisjoint), WantScore: 0},
				jsScoreCase{Name: tc.label + "_partner_50", Verdict: v, PickedEvidence: pickMap(rep, wCPU, rCPU, tDisjoint, wOvForDisjoint), WantScore: 50},
			)
		}
	}

	// 2. Dual distinct slow syscalls (clock_nanosleep + poll)
	tid := uint32(77)
	zero := uint64(0)
	okQ := func(scope string) diagnose.Quality {
		return diagnose.Quality{Scope: scope, Status: "ok", LostEvents: &zero, MapFull: &zero, MissingPair: &zero, Reasons: []string{}}
	}
	multiSyscallRep := diagnose.Decide(diagnose.Facts{
		SchemaVersion: diagnose.SchemaVersion,
		Ruleset:       diagnose.WindowRuleset,
		Origin:        "test_fixture",
		Window:        diagnose.Span{StartUS: 0, EndUS: 1000000},
		Victim:        diagnose.Object{TID: &tid},
		DataQuality: []diagnose.Quality{
			okQ("sched"), okQ("block"), okQ("syscall"), okQ("futex"), okQ("reclaim"),
		},
		Evidence: []diagnose.Evidence{
			{ID: "s1", Object: diagnose.Object{TID: &tid}, Window: diagnose.Span{StartUS: 0, EndUS: 300000}, Metric: "syscall:clock_nanosleep", Value: 300000, Unit: "us", Samples: 1, Sources: []string{"raw_syscalls:sys_enter"}},
			{ID: "s2", Object: diagnose.Object{TID: &tid}, Window: diagnose.Span{StartUS: 400000, EndUS: 700000}, Metric: "syscall:poll", Value: 300000, Unit: "us", Samples: 1, Sources: []string{"raw_syscalls:sys_enter"}},
		},
	})
	vMultiSys := buildVerdict(CaseInput{Report: multiSyscallRep})
	jsCases = append(jsCases,
		jsScoreCase{Name: "multi_syscall_one_0", Verdict: vMultiSys, PickedEvidence: pickMap(multiSyscallRep, "s1"), WantScore: 0},
		jsScoreCase{Name: "multi_syscall_both_50", Verdict: vMultiSys, PickedEvidence: pickMap(multiSyscallRep, "s1", "s2"), WantScore: 50},
	)

	// 3. cgroup_confounded.jsonl row 7 (index 6): CPU relation + quota + IRQ
	cgPath := filepath.Join("..", "..", "testdata", "recordings", "cgroup_confounded.jsonl")
	loaded, err := LoadFiles([]string{cgPath}, false, "", nil, false)
	if err != nil {
		t.Fatalf("%s: %v", cgPath, err)
	}
	if len(loaded) < 7 {
		t.Fatalf("%s: need row 7, got %d rows", cgPath, len(loaded))
	}
	rep := loaded[6].Report
	v := buildVerdict(loaded[6])
	var wID, rID, cgID, irqID string
	for _, rel := range v.ValidRelations {
		if rel.Chain == "cpu" && len(rel.IDs) == 2 {
			wID, rID = rel.IDs[0], rel.IDs[1]
			break
		}
	}
	for _, id := range v.EvidenceIDs {
		for _, e := range rep.Evidence {
			if e.ID != id {
				continue
			}
			if e.Metric == diagnose.CgroupThrottled && cgID == "" {
				cgID = id
			}
			if e.Metric == diagnose.IRQTime && irqID == "" {
				irqID = id
			}
		}
	}
	if wID == "" || rID == "" || cgID == "" || irqID == "" {
		t.Fatalf("%s row 7: missing evidence IDs: wID=%q rID=%q cgID=%q irqID=%q", cgPath, wID, rID, cgID, irqID)
	}
	jsCases = append(jsCases,
		jsScoreCase{Name: "cgroup_confounded_missing_irq_33", Verdict: v, PickedEvidence: pickMap(rep, wID, rID, cgID), WantScore: 33},
		jsScoreCase{Name: "cgroup_confounded_full_50", Verdict: v, PickedEvidence: pickMap(rep, wID, rID, cgID, irqID), WantScore: 50},
	)

	// 4. Dual unavailable (sched + cgroup) & optional stack cannot substitute core rejection scope
	qualRep := diagnose.Decide(diagnose.Facts{
		SchemaVersion: diagnose.SchemaVersion,
		Ruleset:       diagnose.WindowRuleset,
		Origin:        "test_fixture",
		Window:        diagnose.Span{StartUS: 0, EndUS: 1000000},
		Victim:        diagnose.Object{TID: &tid},
		DataQuality: []diagnose.Quality{
			{Scope: "sched", Status: "unavailable", LostEvents: &zero, MapFull: &zero, MissingPair: &zero, Reasons: []string{"sched_unavailable"}},
			okQ("block"), okQ("syscall"), okQ("futex"), okQ("reclaim"),
			{Scope: "cgroup", Status: "unavailable", Reasons: []string{"cgroup_hierarchy_changed"}},
			{Scope: "stack", Status: "unavailable", Reasons: []string{"stack_disabled"}},
		},
	})
	vQual := buildVerdict(CaseInput{Report: qualRep})
	jsCases = append(jsCases,
		jsScoreCase{Name: "quality_only_cgroup_0", Verdict: vQual, PickedQuality: []string{"cgroup"}, WantScore: 0},
		jsScoreCase{Name: "quality_only_stack_0", Verdict: vQual, PickedQuality: []string{"stack"}, WantScore: 0},
		jsScoreCase{Name: "quality_core_sched_50", Verdict: vQual, PickedQuality: []string{"sched"}, WantScore: 50},
	)

	requiredNames := []string{
		"patched_B_disjoint_0", "patched_B_partner_50",
		"patched_C_disjoint_0", "patched_C_partner_50",
		"patched_D_disjoint_0", "patched_D_partner_50",
		"multi_syscall_one_0", "multi_syscall_both_50",
		"cgroup_confounded_missing_irq_33", "cgroup_confounded_full_50",
		"quality_only_cgroup_0", "quality_only_stack_0", "quality_core_sched_50",
	}
	if len(jsCases) != len(requiredNames) {
		t.Fatalf("got %d JS scoring cases, want %d", len(jsCases), len(requiredNames))
	}
	seen := make(map[string]bool, len(jsCases))
	for _, tc := range jsCases {
		seen[tc.Name] = true
	}
	for _, name := range requiredNames {
		if !seen[name] {
			t.Fatalf("missing required JS scoring case %q", name)
		}
	}

	payload, err := json.Marshal(jsCases)
	if err != nil {
		t.Fatal(err)
	}
	if outPath := os.Getenv("OSDIAG_EXPORT_JS_CASES"); outPath != "" {
		if err := os.WriteFile(outPath, payload, 0600); err != nil {
			t.Fatalf("write %s: %v", outPath, err)
		}
	}
	nodeBin, err := exec.LookPath("node")
	if err != nil {
		t.Logf("node not in PATH (%v); exported %d cases if OSDIAG_EXPORT_JS_CASES set", err, len(jsCases))
		return
	}
	script := filepath.Join("..", "..", "scripts", "test_web_js_scoring.mjs")
	cmd := exec.Command(nodeBin, script)
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("node %s failed: %v\n%s", script, err, out)
	}
	t.Log(strings.TrimSpace(string(out)))
}
