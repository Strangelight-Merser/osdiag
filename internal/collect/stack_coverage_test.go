package collect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"osdiag/internal/diagnose"
)

// Verify real, archived W2 observations as well as freshly generated ones.
func TestRecordedCauseCoverage(t *testing.T) {
	dir := os.Getenv("W2_OUT")
	if dir == "" {
		dir = "../../testdata/recordings"
	}
	for _, mode := range []string{"futex", "reclaim", "syscall"} {
		t.Run(mode, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, mode+".json"))
			if err != nil {
				t.Fatal(err)
			}
			var r diagnose.Report
			if err := json.Unmarshal(data, &r); err != nil {
				t.Fatal(err)
			}
			if r.Origin != "kernel_run" || r.Victim.TID == nil {
				t.Fatal("expected real TID recording")
			}
			var waits, causes, sleeps []diagnose.Span
			tid := *r.Victim.TID
			for _, e := range r.Evidence {
				if e.Object.TID == nil || *e.Object.TID != tid {
					continue
				}
				switch e.Metric {
				case diagnose.WakeWait, diagnose.PreemptWait:
					waits = append(waits, e.Window)
				case diagnose.Futex, diagnose.Sleep:
					sleeps = append(sleeps, e.Window)
				}
				if (mode == "futex" && e.Metric == diagnose.Futex) || (mode == "reclaim" && e.Metric == diagnose.Reclaim) ||
					(mode == "syscall" && (e.Metric == "syscall:clock_nanosleep" || e.Metric == "syscall:nanosleep")) {
					causes = append(causes, e.Window)
				}
			}
			for _, w := range waits {
				for _, s := range sleeps {
					if max(w.StartUS, s.StartUS) < min(w.EndUS, s.EndUS) {
						t.Fatalf("runnable %+v intersects confirmed sleep %+v", w, s)
					}
				}
			}
			reason := map[string]string{"futex": "futex_sleep", "reclaim": "reclaim", "syscall": "syscall"}[mode]
			hits, covered := 0, map[int]bool{}
			for _, sample := range r.StackSamples {
				if sample.Reason != reason || (len(r.StackFrames[sample.KernelID]) == 0 && len(r.StackFrames[sample.UserID]) == 0) {
					continue
				}
				found := false
				for i, c := range causes {
					if c.StartUS <= sample.TimeUS && sample.TimeUS < c.EndUS {
						found = true
						covered[i] = true
					}
				}
				if found {
					hits++
				}
			}
			collisions := 0
			for _, s := range r.StackSamples {
				if s.UserID == -17 {
					collisions++
				}
			}
			t.Logf("valid cause samples %d/%d; cause intervals sampled %d/%d; runnable/sleep pairs %d x %d, overlap 0 us; user EEXIST %d", hits, len(r.StackSamples), len(covered), len(causes), len(waits), len(sleeps), collisions)
			if hits == 0 {
				t.Fatalf("no nonempty %s stack in a %s interval", reason, mode)
			}
			if mode == "futex" && len(waits) == 0 {
				t.Fatal("missing futex cause coverage")
			}
			if mode == "reclaim" && collisions >= 10 {
				t.Fatal("user stack EEXIST did not fall by at least half from 20")
			}
		})
	}
}
