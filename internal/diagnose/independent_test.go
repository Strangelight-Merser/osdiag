package diagnose

import (
	"slices"
	"testing"
)

func TestIndependentRequestCauses(t *testing.T) {
	for _, tc := range []struct{ specific, call, cause string }{
		{Futex, "poll", "futex_wait"}, {Reclaim, "fsync", "direct_reclaim"},
		{Block, "clock_nanosleep", "block_io"},
	} {
		for _, separate := range []bool{false, true} {
			kind := "wrapper"
			if separate {
				kind = "independent"
			}
			t.Run(tc.specific+"/"+tc.call+"/"+kind, func(t *testing.T) {
				f := fixture(100, 5)
				for _, q := range []string{"syscall", "reclaim", "futex"} {
					f.DataQuality = append(f.DataQuality, Quality{Scope: q, Status: "ok"})
				}
				var wrapped, independent []string
				for i := 0; i < 5; i++ {
					req := &f.Evidence[i+1]
					start := req.Window.StartUS
					req.Value = 11000
					req.Window.EndUS = start + req.Value
					span := Span{start, start + 5000}
					if tc.specific == Block {
						ioChain(&f, i, 5000, 5000, 5000)
					} else {
						record(&f, tc.specific, f.Victim, span, "fixture:paired")
					}
					wrapped = append(wrapped, record(&f, SyscallPrefix+tc.call, f.Victim, span, "fixture:wrapper").ID)
					if separate {
						independent = append(independent, record(&f, SyscallPrefix+tc.call, f.Victim, Span{start + 6000, start + 11000}, "fixture:independent").ID)
					}
				}
				var r Report
				if separate {
					r = check(t, f, "insufficient_evidence", "multiple_supported_causes")
				} else {
					r = check(t, f, "attributed", tc.cause)
				}
				for _, id := range wrapped {
					if slices.Contains(r.EvidenceIDs, id) {
						t.Fatalf("cited explained wrapper %s", id)
					}
				}
				for _, id := range independent {
					if !slices.Contains(r.EvidenceIDs, id) {
						t.Fatalf("missing independent call %s", id)
					}
				}
			})
		}
	}
}

func TestResidualSyscallSupportThreshold(t *testing.T) {
	for n := 3; n <= 4; n++ {
		f := fixture(100, 5)
		f.DataQuality = append(f.DataQuality, Quality{Scope: "syscall", Status: "ok"}, Quality{Scope: "futex", Status: "ok"})
		for i := 0; i < 5; i++ {
			req := f.Evidence[i+1]
			start := req.Window.StartUS
			record(&f, Futex, f.Victim, Span{start, start + 8000}, "fixture:futex")
			end := start + 15999
			if i < n {
				end++
			}
			record(&f, "syscall:poll", f.Victim, Span{start + 6000, end}, "fixture:partial_overlap")
		}
		if n == 4 {
			check(t, f, "insufficient_evidence", "multiple_supported_causes")
		} else {
			r := check(t, f, "attributed", "futex_wait")
			for _, e := range f.Evidence {
				if e.Metric == "syscall:poll" && slices.Contains(r.EvidenceIDs, e.ID) {
					t.Fatal("cited discarded candidate", e.ID)
				}
			}
		}
	}
}
