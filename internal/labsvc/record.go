package labsvc

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"osdiag/internal/collect"
	"osdiag/internal/diagnose"
)

// Bounded concurrent O_DIRECT readers exercise the same dedicated extents.
func diskPressure(ctx context.Context, f *os.File) func() error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	const readers = 2
	errs := make(chan error, readers)
	for i := 0; i < readers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			buf := aligned(1 << 20)
			off := i * len(buf)
			for ctx.Err() == nil {
				if err := readBlock(f, buf, int64(off)); err != nil {
					errs <- err
					cancel()
					return
				}
				off = (off + 17*len(buf)) % fileSize
			}
		}(i)
	}
	return func() error {
		cancel()
		wg.Wait()
		select {
		case err := <-errs:
			return err
		default:
			return nil
		}
	}
}

// Keep the runnable competitors on distinct OS threads. Go must also have
// an execution slot for the worker and HTTP driver while they are running.
func cpuPressure(cpu int) (func() error, error) {
	var stops []func() int64
	stop := func() error {
		for _, done := range stops {
			done()
		}
		return nil
	}
	for i := 0; i < 3; i++ {
		_, done, err := interfere(cpu)
		if err != nil {
			stop()
			return nil, err
		}
		stops = append(stops, done)
	}
	return stop, nil
}

func Record(ctx context.Context, cpu, rounds int, dir, out string) error {
	if rounds < 1 {
		return fmt.Errorf("rounds must be positive")
	}
	file, err := dataFile(dir)
	if err != nil {
		return err
	}
	defer file.Close()
	return recordPhases(ctx, cpu, rounds, out, file, []string{"baseline", "cpu", "io"}, -1)
}

// RecordControls measures the same HTTP worker with a clean baseline and a
// competitor pinned to a different CPU. No phase performs disk reads.
func RecordControls(ctx context.Context, cpu, otherCPU, rounds int, out string) error {
	if otherCPU < 0 || cpu == otherCPU {
		return fmt.Errorf("choose distinct worker and competitor CPUs")
	}
	return recordPhases(ctx, cpu, rounds, out, nil, []string{"baseline", "healthy", "other_cpu"}, otherCPU)
}

func recordPhases(ctx context.Context, cpu, rounds int, out string, file *os.File, phases []string, otherCPU int) error {
	if rounds < 1 {
		return fmt.Errorf("rounds must be positive")
	}
	oldProcs := runtime.GOMAXPROCS(0)
	if oldProcs < 6 {
		runtime.GOMAXPROCS(6)
		defer runtime.GOMAXPROCS(oldProcs)
	}
	origin := collect.MonoUS()
	s, err := serve(cpu, rounds, origin, file)
	if err != nil {
		return err
	}
	defer s.close()
	if err = os.MkdirAll(out, 0755); err != nil {
		return err
	}
	var base collect.Baseline
	for _, phase := range phases {
		err := func() error {
			p, err := collect.StartRecording(s.worker.TID)
			if err != nil {
				return err
			}
			defer p.Close()
			p.OriginUS = origin
			var stop func() error
			switch phase {
			case "cpu":
				stop, err = cpuPressure(cpu)
				if err != nil {
					return err
				}
			case "other_cpu":
				id, done, err := interfere(otherCPU)
				if err != nil {
					return err
				}
				stop = func() error {
					busy := done()
					if id.CPU != uint32(otherCPU) || busy < 8_000_000 {
						return fmt.Errorf("different-core control: CPU %d, %d us CPU time", id.CPU, busy)
					}
					return nil
				}
			case "io":
				stop = diskPressure(ctx, file)
			}
			if err := p.BeginWindow(); err != nil {
				if stop != nil {
					_ = stop()
				}
				return err
			}
			start := collect.MonoUS() - origin
			window := diagnose.Span{StartUS: start, EndUS: start + 10_000_000}
			requests, waits, err := measure(ctx, s, p, window.EndUS, compute(1, rounds), 10*time.Millisecond, base.P99)
			if stop != nil {
				if e := stop(); e != nil {
					return e
				}
			}
			if err != nil {
				return err
			}
			if phase == "baseline" {
				if len(requests) < 100 {
					return fmt.Errorf("too few baseline requests")
				}
				r := summarize(phase, s.worker, nil, requests, waits, 0)
				base = collect.Baseline{Window: window, P99: r.P99, Samples: uint32(len(requests))}
				return nil
			}
			victim := diagnose.Object{TID: &s.worker.TID, CPU: &s.worker.CPU}
			spans := make([]diagnose.Span, len(requests))
			for i, r := range requests {
				spans[i] = diagnose.Span{StartUS: r.StartUS, EndUS: r.EndUS}
			}
			facts, err := p.Facts(victim, window, base, spans, waits)
			if err != nil {
				return err
			}
			report := diagnose.Decide(facts)
			path := filepath.Join(out, phase)
			data, err := json.Marshal(report)
			if err != nil {
				return err
			}
			if err = os.WriteFile(path+".json", append(data, '\n'), 0644); err != nil {
				return err
			}
			return os.WriteFile(path+".md", []byte(diagnose.RenderMarkdown(report)), 0644)
		}()
		if err != nil {
			return fmt.Errorf("%s: %w", phase, err)
		}
	}
	return nil
}
