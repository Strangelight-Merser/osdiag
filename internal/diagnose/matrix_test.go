package diagnose

import (
	"encoding/json"
	"testing"
)

// The labels below are specified by the workload, independently of Decide.
func TestFrozenValidationMatrix(t *testing.T) {
	run := func(name, group string, f Facts, status, detail string) {
		t.Run(f.Ruleset+"/"+name, func(t *testing.T) {
			r := Decide(f)
			actual := r.Status
			ok := r.Origin == "test_fixture" && r.Status == status
			switch status {
			case "attributed":
				ok = ok && r.SuspectedCause != nil && *r.SuspectedCause == detail && r.RuleID != nil && len(r.EvidenceIDs) > 0 && len(r.Reasons) == 0
			case "normal":
				ok = ok && r.RuleID == nil && r.SuspectedCause == nil && len(r.Reasons) == 0
			case "insufficient_evidence":
				ok = ok && r.RuleID == nil && r.SuspectedCause == nil && len(r.Reasons) == 1 && r.Reasons[0] == detail
			}
			if r.SuspectedCause != nil {
				actual = *r.SuspectedCause
			} else if len(r.Reasons) > 0 {
				actual = r.Reasons[0]
			}
			expected := detail
			if expected == "" {
				expected = status
			}
			line, err := json.Marshal(map[string]any{"origin": r.Origin, "ruleset": f.Ruleset, "case": name, "group": group, "expected": expected, "expected_status": status, "actual": actual, "status": r.Status, "pass": ok})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("MATRIX %s", line)
			if !ok {
				t.Errorf("expected %s %s; got %s %s", status, expected, r.Status, actual)
			}
		})
	}
	emptyWindow := func() Facts {
		f := windowCompetition(300000)
		f.Evidence = nil
		return f
	}
	window := emptyWindow()
	window.Scheduling = &Scheduling{Switches: 20, Top: []ThreadSwitches{{TID: 7, Count: 20}}}
	// window.v1 has no application request baseline, so no qualifying kernel stall
	// returns insufficient_evidence / insufficient_coverage rather than claiming healthy latency.
	run("healthy", "healthy", window, "insufficient_evidence", "insufficient_coverage")
	run("healthy", "healthy", fixture(100, 0), "normal", "")
	pacing := emptyWindow()
	for i := int64(0); i < 300; i++ {
		start := i * 3000
		record(&pacing, SyscallPrefix+"clock_nanosleep", pacing.Victim, Span{start, start + 1200}, "fixture:pacing")
	}
	run("short_sleep_pacing", "expected_sleep", pacing, "insufficient_evidence", "insufficient_coverage")
	for _, tc := range []struct{ metric, cause string }{
		{PreemptWait, "cpu_contention"}, {Pread, "block_io"}, {Futex, "futex_wait"}, {SyscallPrefix + "clock_nanosleep", "slow_syscall"}, {Reclaim, "direct_reclaim"},
	} {
		f := fixture(100, 5)
		w := emptyWindow()
		for _, scope := range []string{"syscall", "futex", "reclaim"} {
			f.DataQuality = append(f.DataQuality, Quality{Scope: scope, Status: "ok"})
		}
		for i := 0; i < 5; i++ {
			switch tc.metric {
			case PreemptWait:
				cpuChain(&f, i, 0, 12000, PreemptWait, 0)
			case Pread:
				ioChain(&f, i, 16000, 14000, 12000)
			default:
				record(&f, tc.metric, f.Victim, f.Evidence[i+1].Window, "fixture:paired")
			}
		}
		s := Span{10000, 310000}
		switch tc.metric {
		case PreemptWait:
			w = windowCompetition(300000)
		case Pread:
			for _, m := range []string{Pread, Sleep, Block} {
				e := record(&w, m, w.Victim, s, "fixture:paired")
				if m == Block {
					e.Peer = &Object{Device: "7:0"}
				}
			}
		default:
			record(&w, tc.metric, w.Victim, s, "fixture:paired")
		}
		run(tc.cause, "positive", f, "attributed", tc.cause)
		run(tc.cause, "positive", w, "attributed", tc.cause)
	}
	for _, tc := range []struct{ name, metric string }{{"cache_hit", Pread}, {"read_eagain", SyscallPrefix + "read"}} {
		f := fixture(100, 0)
		f.DataQuality = append(f.DataQuality, Quality{Scope: "syscall", Status: "ok"})
		for i := 1; i <= 100; i++ {
			start := f.Evidence[i].Window.StartUS
			record(&f, tc.metric, f.Victim, Span{start, start + 30}, "fixture:"+tc.name)
		}
		run(tc.name, tc.name, f, "normal", "")
	}
	const reject = "insufficient_evidence"
	for _, mode := range []string{"different_cpu", "expected_sleep", "cpu_io", "coverage_79", "coverage_80"} {
		f := fixture(100, 100)
		for i := 0; i < 100; i++ {
			switch mode {
			case "different_cpu":
				cpuChain(&f, i, 0, 16000, PreemptWait, 1)
			case "expected_sleep":
				record(&f, Sleep, f.Victim, f.Evidence[i+1].Window, "fixture:sleep")
			case "cpu_io":
				ioChain(&f, i, 17000, 17000, 16000)
				cpuChain(&f, i, 8000, 8000, WakeWait, 0)
			case "coverage_79", "coverage_80":
				if i < 79 || (mode == "coverage_80" && i == 79) {
					cpuChain(&f, i, 0, 16000, PreemptWait, 0)
				}
			}
		}
		switch mode {
		case "cpu_io":
			run(mode, "mixed", f, reject, "multiple_supported_causes")
		case "coverage_80":
			run(mode, "coverage", f, "attributed", "cpu_contention")
		case "coverage_79":
			run(mode, "coverage", f, reject, "insufficient_coverage")
		default:
			run(mode, mode, f, reject, "insufficient_coverage")
		}
	}
	for _, specific := range []string{Futex, Reclaim} {
		f := emptyWindow()
		record(&f, specific, f.Victim, Span{0, 300000}, "fixture:paired")
		record(&f, SyscallPrefix+"poll", f.Victim, Span{400000, 700000}, "fixture:independent")
		run(specific+"_syscall", "mixed", f, reject, "multiple_supported_causes")
	}
	for _, tc := range []struct{ metric, reason string }{{CgroupThrottled, "cgroup_quota_confounded"}, {IRQTime, "irq_steal_confounded"}} {
		f := windowCompetition(300000)
		obj := f.Victim
		if tc.metric == IRQTime {
			f.DataQuality = append(f.DataQuality, Quality{Scope: "cpu_accounting", Status: "ok"})
			obj = Object{CPU: number(0)}
		}
		record(&f, tc.metric, obj, f.Window, "fixture:counter").Value = 100001
		run(tc.reason, "confounding", f, reject, tc.reason)
	}
	for _, reason := range []string{"lost_events", "map_full", "missing_pair", "late_events"} {
		f := tailCompetition(12000)
		q := &f.DataQuality[1]
		one := uint64(1)
		switch reason {
		case "lost_events":
			q.LostEvents = &one
		case "map_full":
			q.MapFull = &one
		case "missing_pair":
			q.MissingPair = &one
		case "late_events":
			q.LateEvents = &one
		}
		run(reason, "quality", f, reject, reason)
	}
}
