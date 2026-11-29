package diagnose

import (
	"slices"
	"testing"
)

func tailCompetition(excess int64) Facts {
	f := fixture(100, 5)
	for i := 0; i < 5; i++ {
		req := &f.Evidence[i+1]
		req.Value = 1000 + excess
		req.Window.EndUS = req.Window.StartUS + req.Value
		cpuChain(&f, i, 0, excess, PreemptWait, 0)
	}
	f.DataQuality = append(f.DataQuality, Quality{Scope: "cgroup", Status: "ok"})
	return f
}

func windowCompetition(run int64) Facts {
	f := fixture(0, 0)
	f.Ruleset = WindowRuleset
	f.Window.EndUS = 1_000_000
	f.Evidence = nil
	for _, sc := range []string{"syscall", "futex", "reclaim", "cgroup"} {
		f.DataQuality = append(f.DataQuality, Quality{Scope: sc, Status: "ok"})
	}
	obj := f.Victim
	obj.CPU = number(0)
	record(&f, PreemptWait, obj, Span{0, 300000}, "fixture:wait")
	record(&f, CPURun, Object{CPU: number(0), TID: number(99)}, Span{0, run}, "fixture:peer")
	return f
}

func TestWindowQuotaIsOnlyContext(t *testing.T) {
	f := windowCompetition(20000)
	record(&f, CgroupThrottled, f.Victim, f.Window, "fixture:quota").Value = 10000
	e := record(&f, CPUExposure, Object{CPU: number(0)}, f.Window, "fixture:procstat")
	e.Value, e.Unit = 250, "permille"
	r := check(t, f, "insufficient_evidence", "insufficient_coverage")
	if len(r.Evidence) != 4 || len(r.WindowDurations) != 1 || r.WindowDurations[0].DurationUS != 20000 {
		t.Fatal(r)
	}
}

func TestCPUConfoundingBudget(t *testing.T) {
	for _, tc := range []struct {
		name, metric, reason string
		f                    Facts
		budget, safe         int64
	}{
		{"short quota", CgroupThrottled, "cgroup_quota_confounded", tailCompetition(1200), 6000, 1201},
		{"concentrated IRQ", IRQTime, "irq_steal_confounded", tailCompetition(10000), 47500, 10001},
		{"window quota", CgroupThrottled, "cgroup_quota_confounded", windowCompetition(300000), 100001, 100000},
		{"window IRQ", IRQTime, "irq_steal_confounded", windowCompetition(300000), 100001, 100000},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.f
			obj := f.Victim
			if tc.metric == IRQTime {
				f.DataQuality = append(f.DataQuality, Quality{Scope: "cpu_accounting", Status: "ok"})
				obj = Object{CPU: number(0)}
			}
			e := record(&f, tc.metric, obj, f.Window, "fixture:counter")
			e.Value = tc.safe
			check(t, f, "attributed", "cpu_contention")
			e.Value = tc.budget
			r := check(t, f, "insufficient_evidence", tc.reason)
			if !slices.Contains(r.EvidenceIDs, e.ID) || !slices.Contains(r.EvidenceIDs, f.Evidence[len(f.Evidence)-2].ID) {
				t.Fatal(r.EvidenceIDs)
			}
			if tc.metric == IRQTime {
				e.Object.CPU = number(1)
				check(t, f, "attributed", "cpu_contention")
			}
		})
	}
}

func TestIRQStealOccupancy(t *testing.T) {
	f := tailCompetition(10000)
	e := record(&f, CPUExposure, Object{CPU: number(1)}, f.Window, "fixture:procstat")
	e.Value, e.Unit = 100, "permille"
	check(t, f, "attributed", "cpu_contention")
	e.Object.CPU = number(0)
	check(t, f, "insufficient_evidence", "irq_steal_confounded")
}

func TestTickResolutionBoundsUnreportedFractions(t *testing.T) {
	f := tailCompetition(10000)
	f.DataQuality = append(f.DataQuality, Quality{Scope: "cpu_accounting", Status: "ok"})
	e := record(&f, IRQTime, Object{CPU: number(0)}, f.Window, "fixture:ticks")
	e.Value, e.TickUS = 0, 10000
	check(t, f, "insufficient_evidence", "irq_steal_confounded")
}

func TestCombinedUnlocatedBudgets(t *testing.T) {
	f := windowCompetition(300000)
	record(&f, CgroupThrottled, f.Victim, f.Window, "fixture:quota").Value = 60000
	f.DataQuality = append(f.DataQuality, Quality{Scope: "cpu_accounting", Status: "ok"})
	record(&f, IRQTime, Object{CPU: number(0)}, f.Window, "fixture:procstat").Value = 40001
	r := check(t, f, "insufficient_evidence", "cgroup_quota_confounded")
	for _, e := range f.Evidence {
		if !slices.Contains(r.EvidenceIDs, e.ID) {
			t.Fatal(r.EvidenceIDs)
		}
	}
}

func TestRequestQuotaWithoutPeer(t *testing.T) {
	f := tailCompetition(10000)
	for i := range f.Evidence {
		if f.Evidence[i].Metric == CPURun {
			f.Evidence[i].Object.TID = number(0)
		}
	}
	record(&f, CgroupThrottled, f.Victim, f.Window, "fixture:quota").Value = 300000
	check(t, f, "insufficient_evidence", "insufficient_coverage")
}
