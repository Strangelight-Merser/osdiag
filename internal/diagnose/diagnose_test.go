package diagnose

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func number(n uint32) *uint32 { return &n }
func fixture(count, slow int) Facts {
	v := Object{TID: number(7), TGID: number(7)}
	f := Facts{SchemaVersion: 1, Ruleset: "v1", Origin: "test_fixture", Window: Span{0, 10_000_000}, Victim: v,
		DataQuality: []Quality{{Scope: "request", Status: "ok"}, {Scope: "sched", Status: "ok"}, {Scope: "block", Status: "ok"}}}
	f.Evidence = []Evidence{{ID: "baseline", Object: v, Metric: Baseline, Value: 1000, Unit: "us", Samples: 100, Window: Span{10_000_000, 10_100_000}, Sources: []string{"lab:baseline"}}}
	for i := 0; i < count; i++ {
		duration := int64(1000)
		if i < slow {
			duration = 17000
		}
		start := int64(i) * 20000
		record(&f, Request, v, Span{start, start + duration}, "lab:request")
	}
	return f
}
func record(f *Facts, m string, o Object, s Span, src string) *Evidence {
	f.Evidence = append(f.Evidence, Evidence{ID: fmt.Sprintf("e%d", len(f.Evidence)), Metric: m, Object: o, Window: s, Value: s.duration(), Unit: "us", Samples: 1, Sources: []string{src}})
	return &f.Evidence[len(f.Evidence)-1]
}
func cpuChain(f *Facts, i int, start, duration int64, wake string, core uint32) {
	s := f.Evidence[1+i].Window.StartUS + start
	span := Span{s, s + duration}
	obj := f.Victim
	obj.CPU = number(0)
	source := "sched:sched_switch"
	if wake == WakeWait {
		source = "sched:sched_wakeup"
	}
	record(f, wake, obj, span, source)
	record(f, CPURun, Object{TID: number(99), CPU: number(core)}, span, "sched:sched_switch")
}
func ioChain(f *Facts, i int, readUS, sleepUS, blockUS int64) {
	s := f.Evidence[1+i].Window.StartUS
	record(f, Pread, f.Victim, Span{s, s + readUS}, "syscalls:sys_enter_pread64")
	record(f, Sleep, f.Victim, Span{s, s + sleepUS}, "sched:sched_switch")
	if blockUS > 0 {
		b := record(f, Block, f.Victim, Span{s, s + blockUS}, "block:block_rq_issue")
		b.Sources = append(b.Sources, "block:block_rq_complete")
		b.Peer = &Object{Device: "8:0"}
	}
}
func check(t *testing.T, f Facts, status, detail string) Report {
	t.Helper()
	r := Decide(f)
	if r.Status != status {
		t.Fatalf("status %s, reasons %v, cause %v", r.Status, r.Reasons, r.SuspectedCause)
	}
	switch status {
	case "attributed":
		if r.SuspectedCause == nil || *r.SuspectedCause != detail || r.RuleID == nil || len(r.EvidenceIDs) == 0 {
			t.Fatalf("wrong attribution: %+v", r)
		}
	default:
		if r.RuleID != nil || r.SuspectedCause != nil || (detail != "" && !reflect.DeepEqual(r.Reasons, []string{detail})) {
			t.Fatalf("unexpected conclusion: %+v", r)
		}
	}
	return r
}
func TestSameCore(t *testing.T) {
	for _, metric := range []string{WakeWait, PreemptWait} {
		t.Run(metric, func(t *testing.T) {
			f := fixture(100, 5)
			for i := 0; i < 4; i++ {
				cpuChain(&f, i, 0, 8000, metric, 0)
			}
			r := check(t, f, "attributed", "cpu_contention")
			if *r.RuleID != "cpu.same_core.v1" {
				t.Fatal(*r.RuleID)
			}
		})
	}
}
func TestAdjacentIdleAndUnknownCore(t *testing.T) {
	for _, mode := range []string{"adjacent", "idle", "migration"} {
		t.Run(mode, func(t *testing.T) {
			f := fixture(100, 5)
			for i := 0; i < 5; i++ {
				cpuChain(&f, i, 0, 8000, PreemptWait, 1)
				run := &f.Evidence[len(f.Evidence)-1]
				switch mode {
				case "idle":
					run.Object.CPU = number(0)
					run.Object.TID = number(0)
				case "migration":
					run.Object.CPU = nil
				}
			}
			r := check(t, f, "insufficient_evidence", "insufficient_coverage")
			if len(r.EvidenceIDs) != 0 {
				t.Fatal("claimed a competitor")
			}
		})
	}
}
func TestIOOwnership(t *testing.T) {
	for _, mode := range []string{"completion_in_kworker", "background_writeback", "missing_issue", "unlinked", "requeue_with_linked_io"} {
		t.Run(mode, func(t *testing.T) {
			f := fixture(100, 5)
			for i := 0; i < 5; i++ {
				ioChain(&f, i, 16000, 10000, 9000)
				b := &f.Evidence[len(f.Evidence)-1]
				switch mode {
				case "completion_in_kworker":
					b.Sources = append(b.Sources, "fixture:callback_in_kworker")
				case "background_writeback":
					b.Object = Object{TID: number(42)}
					f.Evidence[len(f.Evidence)-2].Object = b.Object
				case "missing_issue":
					n := uint64(1)
					f.DataQuality[2].MissingPair = &n
				case "unlinked":
					b.Metric = Unlinked
				case "requeue_with_linked_io":
					record(&f, Unlinked, f.Victim, b.Window, "block:block_rq_requeue")
				}
			}
			switch mode {
			case "completion_in_kworker":
				r := check(t, f, "attributed", "block_io")
				if *r.RuleID != "io.sync_read.v1" {
					t.Fatal(*r.RuleID)
				}
			case "missing_issue":
				check(t, f, "insufficient_evidence", "missing_pair")
			default:
				check(t, f, "insufficient_evidence", "unlinked_io")
			}
		})
	}
}
func TestSleepExcludesWakeToRun(t *testing.T) {
	for _, ioUS := range []int64{7999, 8000} {
		t.Run(fmt.Sprint(ioUS), func(t *testing.T) {
			f := fixture(100, 5)
			for i := 0; i < 5; i++ {
				ioChain(&f, i, 17000, 17000, 16000)
				cpuChain(&f, i, ioUS, 16000-ioUS, WakeWait, 0)
			}
			if ioUS < 8000 {
				check(t, f, "attributed", "cpu_contention")
				return
			}
			r := check(t, f, "insufficient_evidence", "multiple_supported_causes")
			md := RenderMarkdown(r)
			for _, m := range []string{CPURun, WakeWait, Block, Pread, Sleep} {
				if !strings.Contains(md, m) {
					t.Fatal("missing chain metric", m)
				}
			}
		})
	}
}
func TestPerRequestCoverage(t *testing.T) {
	f := fixture(100, 5)
	for i := 0; i < 3; i++ {
		cpuChain(&f, i, 0, 17000, PreemptWait, 0)
	}
	// Two overlapping 4ms segments still explain only 4ms.
	for i := 3; i < 5; i++ {
		for j := 0; j < 2; j++ {
			cpuChain(&f, i, 0, 4000, WakeWait, 0)
		}
	}
	check(t, f, "insufficient_evidence", "insufficient_coverage")
}
func TestSampleAndThresholdGates(t *testing.T) {
	check(t, fixture(12, 5), "insufficient_evidence", "too_few_requests")
	check(t, fixture(100, 4), "insufficient_evidence", "too_few_slow_requests")
	check(t, fixture(100, 0), "normal", "")
	check(t, fixture(500, 5), "normal", "") // nearest rank 495 is fast
	f := fixture(100, 5)
	for i := 1; i <= 5; i++ {
		e := &f.Evidence[i]
		e.Value = 2000
		e.Window.EndUS = e.Window.StartUS + 2000
	}
	check(t, f, "normal", "")
}
func TestQualityAndVersion(t *testing.T) {
	for _, code := range []string{"unsupported_schema_version", "unsupported_origin", "unsupported_ruleset", "map_full", "quality_unavailable", "missing_scope"} {
		t.Run(code, func(t *testing.T) {
			f := fixture(100, 5)
			want := code
			switch code {
			case "unsupported_schema_version":
				f.SchemaVersion = 2
			case "unsupported_origin":
				f.Origin = "guess"
			case "unsupported_ruleset":
				f.Ruleset = "v2"
			case "map_full":
				n := uint64(1)
				f.DataQuality[1].MapFull = &n
			case "quality_unavailable":
				f.DataQuality[2].Status = "unavailable"
			case "missing_scope":
				f.DataQuality = f.DataQuality[:2]
				want = "quality_unavailable"
			}
			check(t, f, "insufficient_evidence", want)
		})
	}
}
func TestW2(t *testing.T) {
	for _, tc := range []struct{ scope, metric, cause string }{{"reclaim", Reclaim, "direct_reclaim"}, {"syscall", "syscall:poll", "slow_syscall"}, {"futex", Futex, "futex_wait"}} {
		t.Run(tc.scope, func(t *testing.T) {
			f := fixture(100, 5)
			f.DataQuality = append(f.DataQuality, Quality{Scope: tc.scope, Status: "ok"})
			for i := 0; i < 5; i++ {
				record(&f, tc.metric, f.Victim, f.Evidence[i+1].Window, "fixture:paired")
			}
			check(t, f, "attributed", tc.cause)
			for i := range f.Evidence {
				if f.Evidence[i].Metric == tc.metric {
					f.Evidence[i].Metric = map[string]string{"reclaim": "page_fault_count", "syscall": "raw_syscall_number", "futex": "futex_eagain"}[tc.scope]
				}
			}
			check(t, f, "insufficient_evidence", "insufficient_coverage")
		})
	}
	f := fixture(100, 5)
	f.DataQuality = append(f.DataQuality, Quality{Scope: "syscall", Status: "ok"})
	for i := 0; i < 5; i++ {
		ioChain(&f, i, 16000, 9000, 8000)
		record(&f, "syscall:pread64", f.Victim, f.Evidence[i+1].Window, "fixture:arch_resolved")
	}
	check(t, f, "attributed", "block_io")
}
func TestBlindAndMarkdown(t *testing.T) {
	f := fixture(100, 5)
	n := uint64(0)
	f.DataQuality[0].MapFull = &n
	for i := 0; i < 5; i++ {
		cpuChain(&f, i, 0, 8000, WakeWait, 0)
	}
	r := Decide(f)
	raw, _ := json.Marshal(BlindProjection(r))
	var keys map[string]any
	if err := json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"status", "suspected_cause", "rule_id", "evidence_ids", "reasons"} {
		if _, ok := keys[k]; ok {
			t.Fatal("leaked", k)
		}
	}
	want, _ := json.Marshal(f)
	if string(raw) != string(want) {
		t.Fatal("projection changed facts")
	}
	md := RenderMarkdown(r)
	for _, part := range []string{"[0, 10000000)", "TID=7", "CPU=0", "cpu.same_core.v1", "cpu_contention", "attributed", "test_fixture", "| request | ok | null | 0 |", "sched:sched_switch", "| baseline |"} {
		if !strings.Contains(md, part) {
			t.Error("missing", part)
		}
	}
	if strings.Contains(md, "| e99 |") {
		t.Fatal("uncited evidence")
	}
}
