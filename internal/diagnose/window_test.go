package diagnose

import "testing"

func TestIndependentSyscallBelowCPUGate(t *testing.T) {
	f := fixture(100, 5)
	f.Evidence[0].Window = Span{f.Window.EndUS, f.Window.EndUS + 100_000}
	f.DataQuality = append(f.DataQuality, Quality{Scope: "syscall", Status: "ok"})
	for i := 0; i < 5; i++ {
		req := &f.Evidence[i+1]
		start := req.Window.StartUS
		req.Value = 11_000 // 10ms excess over the 1ms baseline
		req.Window.EndUS = start + req.Value
		cpuChain(&f, i, 0, 4000, PreemptWait, 0)
		record(&f, "syscall:poll", f.Victim, Span{start, start + 6000}, "fixture:syscall")
	}
	check(t, f, "insufficient_evidence", "insufficient_coverage")
}

func TestBaselineLimits(t *testing.T) {
	f := fixture(100, 0)
	f.Evidence[0].Window = Span{f.Window.StartUS, f.Window.StartUS + 1}
	check(t, f, "insufficient_evidence", "invalid_baseline")
	f.Evidence[0].Window = Span{f.Window.EndUS, f.Window.EndUS + 100_000}
	f.Evidence[0].Samples = 99
	check(t, f, "insufficient_evidence", "invalid_baseline")
	f.Evidence[0].Samples = 100
	check(t, f, "normal", "")
}

func TestWaitWindows(t *testing.T) {
	for _, metric := range []string{PreemptWait, Pread, Futex, Reclaim, "syscall:poll"} {
		t.Run(metric, func(t *testing.T) {
			f := Facts{SchemaVersion: 1, Ruleset: WindowRuleset, Origin: "test_fixture", Window: Span{100_000, 1_100_000}, Victim: Object{TID: number(7), TGID: number(7)}}
			for _, q := range []string{"sched", "block", "futex", "reclaim", "syscall"} {
				f.DataQuality = append(f.DataQuality, Quality{Scope: q, Status: "ok"})
			}
			s := Span{0, 400_000} // only 300ms intersects this window
			obj := f.Victim
			obj.CPU = number(0)
			record(&f, metric, obj, s, "fixture:target")
			want := map[string]string{PreemptWait: "cpu_contention", Pread: "block_io", Futex: "futex_wait", Reclaim: "direct_reclaim", "syscall:poll": "slow_syscall"}[metric]
			switch metric {
			case PreemptWait:
				record(&f, CPURun, Object{TID: number(12), CPU: number(0)}, s, "fixture:competitor")
			case Pread:
				record(&f, Sleep, obj, s, "fixture:sleep")
				record(&f, Block, obj, s, "fixture:rq").Peer = &Object{Device: "7:0"}
			}
			r := check(t, f, "attributed", want)
			if len(r.WindowDurations) != 1 || r.WindowDurations[0].DurationUS != 300_000 || r.WindowDurations[0].Share != 0.3 {
				t.Fatalf("window accounting: %+v", r.WindowDurations)
			}
			f.TargetExited = true
			check(t, f, "insufficient_evidence", "target_exited")
		})
	}
}

func TestWindowIndependentSyscallAndFutex(t *testing.T) {
	for _, tc := range []struct {
		name          string
		syscall       Span
		independentUS int64
		reason        string
	}{
		{"wrapper", Span{0, 320_000}, 20_000, ""},
		{"separate_wait", Span{400_000, 720_000}, 320_000, "multiple_supported_causes"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := Facts{SchemaVersion: 1, Ruleset: WindowRuleset, Origin: "test_fixture", Window: Span{0, 1_000_000}, Victim: Object{TID: number(7)}}
			for _, scope := range []string{"sched", "block", "futex", "reclaim", "syscall"} {
				f.DataQuality = append(f.DataQuality, Quality{Scope: scope, Status: "ok"})
			}
			record(&f, Futex, f.Victim, Span{0, 300_000}, "fixture:futex")
			record(&f, "syscall:poll", f.Victim, tc.syscall, "fixture:syscall")
			var r Report
			if tc.reason == "" {
				r = check(t, f, "attributed", "futex_wait")
			} else {
				r = check(t, f, "insufficient_evidence", tc.reason)
			}
			if len(r.WindowDurations) != 2 || r.WindowDurations[1].DurationUS != tc.independentUS {
				t.Fatalf("durations %+v, want %d independent syscall µs", r.WindowDurations, tc.independentUS)
			}
		})
	}
}
