package diagnose

import "testing"

func TestDelayedCounterCutoff(t *testing.T) {
	f := windowCompetition(330000)
	f.Window = Span{1000000, 2000000}
	for i := range f.Evidence {
		f.Evidence[i].Window = Span{1010000, 1340000}
		f.Evidence[i].Value = 330000
	}
	// The first snapshot absorbed 300ms of IRQ during the wait.
	e := record(&f, IRQTime, Object{CPU: number(0)}, f.Window, "fixture:procstat")
	e.Value, e.TickUS = 0, 10000
	f.DataQuality = append(f.DataQuality, Quality{Scope: "cpu_accounting", Status: "ok", CounterReads: &CounterReads{Span{1349999, 1350000}, Span{2000000, 2000001}}})
	check(t, f, "insufficient_evidence", "cpu_accounting_unverified")
}

func TestShortSyscallDistributionAndCompetition(t *testing.T) {
	for _, count := range []int64{1, 80} {
		f := windowCompetition(0)
		f.Evidence = nil
		for i := int64(0); i < count; i++ {
			record(&f, SyscallPrefix+"poll", f.Victim, Span{250000 + i*720000/count, 250000 + (i+1)*720000/count}, "fixture:poll")
		}
		record(&f, Futex, f.Victim, Span{0, 250000}, "fixture:futex")
		r := check(t, f, "insufficient_evidence", "multiple_supported_causes")
		if len(r.WindowDurations) != 2 || r.WindowDurations[1].DurationUS != 720000 {
			t.Fatal(r.WindowDurations)
		}
	}
	f := windowCompetition(0)
	f.Evidence = nil
	for i := int64(0); i < 100; i++ {
		record(&f, SyscallPrefix+"clock_nanosleep", f.Victim, Span{i * 10000, i*10000 + 6000}, "fixture:sleep")
	}
	r := check(t, f, "insufficient_evidence", "insufficient_coverage")
	if len(r.WindowDurations) != 1 || r.WindowDurations[0].DurationUS != 600000 || r.WindowDurations[0].Share != 0.6 {
		t.Fatal(r.WindowDurations)
	}
}

func TestCounterCoverageUsesInnerBracket(t *testing.T) {
	w := Span{1_000_000, 2_000_000}
	b := CounterReads{Span{990_000, 1_010_000}, Span{1_970_000, 2_010_000}}
	if got := b.uncovered(w); got != 40_000 {
		t.Fatalf("uncovered = %d, want 40000", got)
	}
	f := windowCompetition(300000)
	for i := range f.DataQuality {
		if f.DataQuality[i].Scope == "cgroup" {
			f.DataQuality[i].CounterReads = &CounterReads{Span{0, 0}, Span{899999, 1000000}}
		}
	}
	check(t, f, "insufficient_evidence", "cgroup_unverified")
}
