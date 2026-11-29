package diagnose

import (
	"slices"
	"testing"
)

func cfsQuality() Quality {
	var zero uint64
	return Quality{Scope: "cfs_throttle", Status: "ok", LateEvents: &zero, LostEvents: &zero, MissingPair: &zero, MapFull: &zero}
}

func addThrottle(f *Facts, cpu uint32, s Span) string {
	obj := f.Victim
	obj.CPU = &cpu
	e := record(f, CFSThrottleSpan, obj, s, "sched:sched_cfs_throttle")
	e.Sources = append(e.Sources, "sched:sched_cfs_unthrottle")
	return e.ID
}

func TestWindowCFSWaitPartition(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		wait, peer, frozen    int64
		status, detail        string
		wantCPU, wantThrottle int64
	}{
		{"pure throttle", 300000, 0, 350000, "attributed", "cgroup_throttle", 0, 300000},
		{"peer only while frozen", 400000, 250000, 300000, "attributed", "cgroup_throttle", 0, 300000},
		{"dominant throttle", 400000, 400000, 300000, "attributed", "cgroup_throttle", 100000, 300000},
		{"dominant peer", 400000, 400000, 100000, "attributed", "cpu_contention", 300000, 100000},
		{"both at threshold", 400000, 400000, 200000, "insufficient_evidence", "multiple_supported_causes", 200000, 200000},
		{"throttle without wait", 0, 400000, 400000, "insufficient_evidence", "insufficient_coverage", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := windowCompetition(300000)
			f.Evidence = nil
			f.DataQuality = append(f.DataQuality, cfsQuality())
			var waitID, peerID string
			if tc.wait != 0 {
				obj := f.Victim
				obj.CPU = number(0)
				waitID = record(&f, WakeWait, obj, Span{0, tc.wait}, "fixture:wait").ID
			}
			if tc.peer != 0 {
				peerID = record(&f, CPURun, Object{TID: number(22), CPU: number(0)}, Span{0, tc.peer}, "fixture:peer").ID
			}
			// Nested overlapping ancestor/leaf spans must cite both observations but count wall time once.
			leaf := addThrottle(&f, 0, Span{0, tc.frozen})
			ancestor := addThrottle(&f, 0, Span{1000, tc.frozen})
			addThrottle(&f, 1, f.Window)
			addThrottle(&f, 0, f.Window)
			f.Evidence[len(f.Evidence)-1].Object.TID = number(999)
			// These large aggregate counters cannot override a verified exact split.
			coarse := record(&f, CgroupThrottled, f.Victim, f.Window, "fixture:aggregate")
			coarse.Value = f.Window.duration()
			r := check(t, f, tc.status, tc.detail)
			want := map[string]int64{cpu.id: tc.wantCPU, throttle.id: tc.wantThrottle}
			for _, d := range r.WindowDurations {
				if want[d.RuleID] != d.DurationUS || d.Share != float64(d.DurationUS)/float64(f.Window.duration()) {
					t.Fatalf("unexpected partition: %+v", r.WindowDurations)
				}
				delete(want, d.RuleID)
			}
			for id, missing := range want {
				if missing != 0 {
					t.Fatalf("missing %s duration %d", id, missing)
				}
			}
			var citations []string
			switch tc.detail {
			case "cgroup_throttle":
				citations = []string{waitID, leaf, ancestor}
			case "cpu_contention":
				citations = []string{waitID, peerID}
			case "multiple_supported_causes":
				citations = []string{waitID, peerID, leaf, ancestor}
			}
			slices.Sort(citations)
			if !slices.Equal(r.EvidenceIDs, citations) {
				t.Errorf("citations = %v, want %v", r.EvidenceIDs, citations)
			}
		})
	}
}

func TestCFSRequestAndSyscallResidual(t *testing.T) {
	f := tailCompetition(10000)
	f.DataQuality = append(f.DataQuality, cfsQuality(), Quality{Scope: "syscall", Status: "ok"})
	for i := 0; i < 5; i++ {
		req := f.Evidence[i+1]
		addThrottle(&f, 0, Span{req.Window.StartUS, req.Window.StartUS + 8000})
		record(&f, SyscallPrefix+"poll", f.Victim, req.Window, "fixture:syscall")
	}
	r := check(t, f, "attributed", "cgroup_throttle")
	if *r.RuleID != "cpu.cfs_throttle.v1" {
		t.Fatal(*r.RuleID)
	}
	f = windowCompetition(300000)
	f.DataQuality = append(f.DataQuality, cfsQuality())
	// A syscall wrapping the wait has no residual, even when the throttle alone is below threshold.
	addThrottle(&f, 0, Span{50000, 100000})
	record(&f, SyscallPrefix+"poll", f.Victim, Span{0, 300000}, "fixture:syscall")
	r = check(t, f, "attributed", "cpu_contention")
	if len(r.WindowDurations) != 2 || r.WindowDurations[0].DurationUS != 50000 || r.WindowDurations[1].DurationUS != 250000 {
		t.Fatalf("wrapper residual: %+v", r.WindowDurations)
	}
}

func TestCFSQualityWithoutCompletedSpan(t *testing.T) {
	one := uint64(1)
	for _, tc := range []struct {
		name, reason string
		degrade      func(*Quality)
	}{
		{"lost", "lost_events", func(q *Quality) { q.LostEvents = &one }},
		{"full", "map_full", func(q *Quality) { q.MapFull = &one }},
		{"unpaired", "missing_pair", func(q *Quality) { q.MissingPair = &one }},
		{"late", "late_events", func(q *Quality) { q.LateEvents = &one }},
		{"unmeasured", "quality_unavailable", func(q *Quality) { q.MissingPair = nil }},
		{"partial", "quality_unavailable", func(q *Quality) { q.Status = "partial" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := windowCompetition(300000)
			q := cfsQuality()
			tc.degrade(&q)
			f.DataQuality = append(f.DataQuality, q)
			r := check(t, f, "insufficient_evidence", tc.reason)
			if !slices.Equal(r.RejectionScopes, []string{"cfs_throttle"}) {
				t.Fatal(r.RejectionScopes)
			}
		})
	}
	f := windowCompetition(300000)
	addThrottle(&f, 0, f.Window)
	r := check(t, f, "insufficient_evidence", "quality_unavailable")
	if !slices.Equal(r.RejectionScopes, []string{"cfs_throttle"}) {
		t.Fatal(r.RejectionScopes)
	}
}

func TestCFSCgroupAndIRQGuards(t *testing.T) {
	f := windowCompetition(300000)
	record(&f, CgroupThrottled, f.Victim, f.Window, "fixture:quota").Value = 200000
	check(t, f, "insufficient_evidence", "cgroup_quota_confounded") // stock
	f.DataQuality = append(f.DataQuality, cfsQuality())
	for i := range f.DataQuality {
		if q := &f.DataQuality[i]; q.Scope == "cgroup" {
			q.CounterReads = &CounterReads{Span{0, 200000}, Span{800000, 1000000}}
			check(t, f, "attributed", "cpu_contention")
			for _, status := range []string{"partial", "unavailable"} {
				q.Status = status
				r := check(t, f, "insufficient_evidence", "cgroup_unverified")
				if !slices.Equal(r.RejectionScopes, []string{"cgroup"}) {
					t.Fatal(r.RejectionScopes)
				}
			}
			q.Status = "ok"
		}
	}
	e := record(&f, IRQTime, Object{CPU: number(0)}, f.Window, "fixture:irq")
	e.Value = 100001
	check(t, f, "insufficient_evidence", "cpu_accounting_unverified")
	f.DataQuality = append(f.DataQuality, Quality{Scope: "cpu_accounting", Status: "ok"})
	check(t, f, "insufficient_evidence", "irq_steal_confounded")
}

func TestCFSRejectsStaleThrottleMembership(t *testing.T) {
	f := windowCompetition(300000)
	f.DataQuality = append(f.DataQuality, cfsQuality())
	addThrottle(&f, 0, f.Window)
	for i := range f.DataQuality {
		if q := &f.DataQuality[i]; q.Scope == "cgroup" {
			q.Status = "unavailable"
			q.Reasons = []string{"cgroup_membership_changed"}
			check(t, f, "insufficient_evidence", "cgroup_unverified")
			f.DataQuality = slices.Delete(f.DataQuality, i, i+1)
			check(t, f, "insufficient_evidence", "cgroup_unverified")
			break
		}
	}
}

func TestCFSThrottleAcrossAdjacentWindows(t *testing.T) {
	// The first report sees the open span up to its cutoff. The next sees
	// the completed pair, whose start still belongs to the first window.
	full := Span{700_000, 1_350_000}
	var totalThrottle int64
	for _, tc := range []struct {
		window, wait, observed Span
		wantThrottle           int64
	}{
		{Span{0, 1_000_000}, Span{600_000, 1_000_000}, Span{full.StartUS, 1_000_000}, 300_000},
		{Span{1_000_000, 2_000_000}, Span{1_000_000, 1_450_000}, full, 350_000},
	} {
		f := windowCompetition(300_000)
		f.Window = tc.window
		f.Evidence = nil
		f.DataQuality = append(f.DataQuality, cfsQuality())
		victim := f.Victim
		victim.CPU = number(0)
		record(&f, PreemptWait, victim, tc.wait, "fixture:wait")
		record(&f, CPURun, Object{TID: number(99), CPU: number(0)}, tc.wait, "fixture:peer")
		addThrottle(&f, 0, tc.observed)

		r := check(t, f, "attributed", "cgroup_throttle")
		want := []WindowDuration{
			{RuleID: throttle.id, DurationUS: tc.wantThrottle, Share: float64(tc.wantThrottle) / 1_000_000},
			{RuleID: cpu.id, DurationUS: 100_000, Share: 0.1},
		}
		if !slices.Equal(r.WindowDurations, want) {
			t.Fatalf("window %v durations = %+v, want %+v", tc.window, r.WindowDurations, want)
		}
		totalThrottle += r.WindowDurations[0].DurationUS

		// An observed span cannot vouch for a different pair lost in this window.
		one := uint64(1)
		f.DataQuality[len(f.DataQuality)-1].MissingPair = &one
		r = check(t, f, "insufficient_evidence", "missing_pair")
		if !slices.Equal(r.RejectionScopes, []string{"cfs_throttle"}) {
			t.Fatalf("window %v rejected scopes = %v", tc.window, r.RejectionScopes)
		}
	}
	if totalThrottle != full.duration() {
		t.Fatalf("charged %d µs across the boundary, want %d", totalThrottle, full.duration())
	}
}

func TestUnexplainedRunnableExcludedFromSyscall(t *testing.T) {
	f := windowCompetition(1000)
	record(&f, SyscallPrefix+"poll", f.Victim, Span{0, 300325}, "fixture:syscall")
	r := check(t, f, "insufficient_evidence", "insufficient_coverage")
	want := []WindowDuration{
		{RuleID: cpu.id, DurationUS: 1000, Share: 0.001},
		{RuleID: "syscall.slow.v1", Syscall: "poll", DurationUS: 325, Share: 0.000325},
	}
	if !slices.Equal(r.WindowDurations, want) || r.Evidence[len(r.Evidence)-1].Value != 300325 {
		t.Fatal(r.WindowDurations, r.Evidence)
	}
}
