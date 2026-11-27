package diagnose

import "testing"

func TestLostOnlyW2Event(t *testing.T) {
	f := fixture(100, 5)
	n := uint64(1)
	f.DataQuality = append(f.DataQuality, Quality{Scope: "reclaim", Status: "partial", LostEvents: &n})
	check(t, f, "insufficient_evidence", "lost_events")
}

func TestSlowReadWithUnverifiedBlockOwnership(t *testing.T) {
	f := fixture(100, 5)
	f.DataQuality = append(f.DataQuality, Quality{Scope: "syscall", Status: "ok"})
	for i := 0; i < 5; i++ {
		s := f.Evidence[i+1].Window
		record(&f, "syscall:pread64", f.Victim, s, "fixture:syscall")
		record(&f, Unlinked, f.Victim, s, "fixture:unlinked")
	}
	check(t, f, "insufficient_evidence", "unlinked_io")
}

func TestCPUDuringSyscall(t *testing.T) {
	for _, independent := range []bool{false, true} {
		f := fixture(100, 5)
		f.DataQuality = append(f.DataQuality, Quality{Scope: "syscall", Status: "ok"})
		for i := 0; i < 5; i++ {
			s := f.Evidence[i+1].Window.StartUS
			cpuChain(&f, i, 0, 8000, WakeWait, 0)
			if independent {
				s += 8000
			}
			record(&f, "syscall:clock_nanosleep", f.Victim, Span{s, s + 9000}, "fixture:syscall")
		}
		if independent {
			check(t, f, "insufficient_evidence", "multiple_supported_causes")
		} else {
			check(t, f, "attributed", "cpu_contention")
		}
	}
}
