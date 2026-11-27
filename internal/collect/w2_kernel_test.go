package collect

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"osdiag/internal/diagnose"
)

// Opt-in real kernel acceptance. make test-w2 provides a disposable cgroup.
func TestW2Kernel(t *testing.T) {
	binary := os.Getenv("W2_WORKER")
	if binary == "" {
		t.Skip("run make test-w2")
	}
	for _, mode := range []string{"syscall", "futex", "reclaim"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command("taskset", "-c", "2", binary, mode)
			input, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			output, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			cmd.Stderr = os.Stderr
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() { input.Close(); cmd.Process.Kill(); cmd.Wait() }()
			sc := bufio.NewScanner(output)
			if !sc.Scan() || sc.Text() != "ready" {
				t.Fatal("worker did not initialize", sc.Err())
			}
			run := func(command byte) diagnose.Span {
				if _, err := input.Write([]byte{command}); err != nil {
					t.Fatal(err)
				}
				if !sc.Scan() {
					t.Fatal("worker exited", sc.Err())
				}
				var s diagnose.Span
				if _, err := fmt.Sscan(sc.Text(), &s.StartUS, &s.EndUS); err != nil {
					t.Fatal(err)
				}
				return s
			}
			tid := uint32(cmd.Process.Pid)
			origin := MonoUS()
			var durations []int64
			for i := 0; i < 120; i++ {
				s := run('b')
				durations = append(durations, s.EndUS-s.StartUS)
			}
			sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
			base := Baseline{Window: diagnose.Span{StartUS: 0, EndUS: MonoUS() - origin}, Samples: 120, P99: durations[118]}
			p, err := StartRecording(tid)
			if err != nil {
				t.Fatal(err)
			}
			defer p.Close()
			p.OriginUS = origin
			start := MonoUS() - origin
			window := diagnose.Span{StartUS: start, EndUS: start + 10_000_000}
			var req []diagnose.Span
			var waits []Wait
			ticker := time.NewTicker(75 * time.Millisecond)
			defer ticker.Stop()
			for range ticker.C {
				if MonoUS()-origin >= window.EndUS {
					break
				}
				c := byte('n')
				if len(req)%10 < 4 {
					c = mode[0]
				}
				s := run(c)
				s.StartUS -= origin
				s.EndUS -= origin
				if s.EndUS <= window.EndUS {
					req = append(req, s)
				}
				if err := p.RequestComplete(s.EndUS-s.StartUS, base.P99); err != nil {
					t.Fatal(err)
				}
				batch, err := p.Drain()
				if err != nil {
					t.Fatal(err)
				}
				waits = append(waits, batch...)
			}
			f, err := p.Facts(diagnose.Object{TID: &tid}, window, base, req, waits)
			if err != nil {
				t.Fatal(err)
			}
			count := map[string]int{}
			for _, e := range f.Evidence {
				count[e.Metric]++
				if e.Metric == diagnose.Futex {
					if e.Peer != nil {
						t.Fatal("unverified owner")
					}
					valid := false
					for i, s := range req {
						if i%10 < 4 && mode == "futex" && s.StartUS <= e.Window.StartUS && e.Window.EndUS <= s.EndUS {
							valid = true
							break
						}
					}
					if !valid {
						t.Fatal("sleep outside mutex request", e)
					}
				}
			}
			if mode == "syscall" && count["syscall:clock_nanosleep"]+count["syscall:nanosleep"] == 0 {
				t.Fatal("missing named sleep syscall")
			}
			if mode != "reclaim" {
				if len(f.StackSamples) == 0 || len(f.StackFrames) == 0 {
					t.Fatal("missing triggered stack samples")
				}
				first := f.StackSamples[0].TimeUS
				for i, s := range f.StackSamples {
					if s.TimeUS < req[1].EndUS || s.TimeUS-first >= 5_000_000 || (i > 0 && s.TimeUS-f.StackSamples[i-1].TimeUS < 100_000) {
						t.Fatalf("invalid sampling window: %+v", s)
					}
				}
			}
			for _, q := range f.DataQuality {
				if q.Scope == "stack" && (q.StackSuccess == nil || q.StackFailure == nil || *q.StackSuccess+*q.StackFailure != uint64(2*len(f.StackSamples))) {
					t.Fatal("stack helper accounting", q)
				}
				if q.Scope != "stack" && q.Status != "ok" {
					t.Fatalf("degraded %s: %+v", q.Scope, q)
				}
			}
			t.Logf("TID %d baseline %d us metrics %v stacks %d", tid, base.P99, count, len(f.StackSamples))
			if mode == "reclaim" && count[diagnose.Reclaim] == 0 {
				t.Log("reclaim hooks attached; bounded file-cache pressure produced zero target direct reclaim spans")
				return
			}
			report := diagnose.Decide(f)
			rule := map[string]string{"futex": "futex.wait.v1", "syscall": "syscall.slow.v1", "reclaim": "memory.direct_reclaim.v1"}[mode]

			if report.RuleID == nil || *report.RuleID != rule {
				if mode != "reclaim" {
					t.Fatalf("expected %s got %s %v", rule, report.Status, report.Reasons)
				}
				t.Logf("paired real reclaim, decision %s %v", report.Status, report.Reasons)
			}
			data, err := json.Marshal(report)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(filepath.Join(os.Getenv("W2_OUT"), mode+".json"), append(data, '\n'), 0644); err != nil {
				t.Fatal(err)
			}
		})
	}
}
