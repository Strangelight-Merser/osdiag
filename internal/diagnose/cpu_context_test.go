package diagnose

import (
	"slices"
	"testing"
)

func TestQuotaAndCPU(t *testing.T) {
	for _, rs := range []string{Ruleset, WindowRuleset} {
		t.Run(rs, func(t *testing.T) {
			f := fixture(100, 5)
			f.DataQuality = append(f.DataQuality, Quality{Scope: "cgroup", Status: "ok"})
			if rs == WindowRuleset {
				f.Ruleset = rs
				f.Evidence = nil
				for _, sc := range []string{"futex", "reclaim", "syscall"} {
					f.DataQuality = append(f.DataQuality, Quality{Scope: sc, Status: "ok"})
				}
				obj := f.Victim
				obj.CPU = number(0)
				s := Span{0, 3_000_000}
				record(&f, PreemptWait, obj, s, "fixture:wait")
				record(&f, CPURun, Object{TID: number(99), CPU: number(0)}, s, "fixture:peer")
			} else {
				for i := 0; i < 5; i++ {
					cpuChain(&f, i, 0, 9000, PreemptWait, 0)
				}
			}
			check(t, f, "attributed", "cpu_contention")
			e := record(&f, CgroupThrottled, f.Victim, f.Window, "fixture:cgroup2")
			e.Value = 300_000
			r := check(t, f, "insufficient_evidence", "multiple_supported_causes")
			if !slices.Contains(r.EvidenceIDs, e.ID) || !slices.Contains(r.EvidenceIDs, f.Evidence[len(f.Evidence)-2].ID) {
				t.Fatal("missing quota or CPU chain", r.EvidenceIDs)
			}
			for i := range f.Evidence {
				if f.Evidence[i].Metric == CPURun {
					f.Evidence[i].Object.TID = number(0)
				}
			}
			check(t, f, "attributed", CgroupThrottled)
		})
	}
}

func TestIRQStealOccupancy(t *testing.T) {
	f := fixture(100, 5)
	for i := 0; i < 5; i++ {
		cpuChain(&f, i, 0, 9000, PreemptWait, 0)
	}
	e := record(&f, CPUExposure, Object{CPU: number(1)}, f.Window, "fixture:procstat")
	e.Value, e.Unit = 200, "permille"
	check(t, f, "attributed", "cpu_contention")
	e.Object.CPU = number(0)
	r := check(t, f, "insufficient_evidence", CPUExposure)
	if !slices.Contains(r.EvidenceIDs, e.ID) {
		t.Fatal("missing exposure evidence")
	}
}
