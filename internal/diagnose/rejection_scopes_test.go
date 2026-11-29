package diagnose

import (
	"slices"
	"testing"
)

func TestRejectionScopes(t *testing.T) {
	f := windowCompetition(300000)
	f.Evidence = nil
	record(&f, SyscallPrefix+"poll", f.Victim, Span{0, 300000}, "fixture:poll")
	f.DataQuality = append(f.DataQuality, Quality{Scope: "stack", Status: "unavailable"})
	var sched *Quality
	for i := range f.DataQuality {
		q := &f.DataQuality[i]
		switch q.Scope {
		case "sched":
			sched = q
			q.Status = "unavailable"
		case "cgroup":
			q.Status = "unavailable"
		}
	}
	r := check(t, f, "insufficient_evidence", "quality_unavailable")
	if !slices.Equal(r.RejectionScopes, []string{"sched"}) {
		t.Fatal(r.RejectionScopes)
	}
	sched.Status = "ok"
	r = check(t, f, "attributed", "slow_syscall")
	if r.RejectionScopes != nil {
		t.Fatal(r.RejectionScopes)
	}
	one := uint64(1)
	for i := range f.DataQuality {
		q := &f.DataQuality[i]
		switch q.Scope {
		case "sched", "block", "stack", "cgroup":
			q.LostEvents = &one
		case "syscall":
			q.MapFull = &one
		}
	}
	r = check(t, f, "insufficient_evidence", "lost_events")
	if !slices.Equal(r.RejectionScopes, []string{"block", "sched"}) {
		t.Fatal(r.RejectionScopes)
	}
}

func TestIRQEvidenceRequiresAccountingScope(t *testing.T) {
	f := windowCompetition(300000)
	e := record(&f, IRQTime, Object{CPU: number(0)}, f.Window, "fixture:procstat")
	e.Value, e.TickUS = 0, 10000
	f.DataQuality = append(f.DataQuality, Quality{Scope: "cpu_accounting", Status: "ok"})
	check(t, f, "attributed", "cpu_contention")
	// Kernel recordings additionally need the time brackets of both reads.
	f.Origin = "kernel_run"
	r := check(t, f, "insufficient_evidence", "cpu_accounting_unverified")
	if !slices.Equal(r.RejectionScopes, []string{"cpu_accounting"}) {
		t.Fatal(r.RejectionScopes)
	}
	f.DataQuality = f.DataQuality[:len(f.DataQuality)-1]
	r = check(t, f, "insufficient_evidence", "cpu_accounting_unverified")
	if !slices.Equal(r.RejectionScopes, []string{"cpu_accounting"}) {
		t.Fatal(r.RejectionScopes)
	}
}
