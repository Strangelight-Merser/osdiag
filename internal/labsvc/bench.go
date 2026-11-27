package labsvc

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"sync"
	"time"

	"osdiag/internal/collect"
)

type slowRequest struct {
	request
	WaitUS int64            `json:"wait_us"`
	Peers  map[uint32]int64 `json:"peer_us"`
}
type result struct {
	Origin      string           `json:"origin"`
	Phase       string           `json:"phase"`
	Worker      identity         `json:"worker"`
	Interferer  *identity        `json:"interferer,omitempty"`
	Requests    int              `json:"requests"`
	P99         int64            `json:"p99_us"`
	Threshold   int64            `json:"slow_threshold_us,omitempty"`
	Slow        []slowRequest    `json:"slow_requests"`
	WaitUS      int64            `json:"request_runnable_us"`
	Peers       map[uint32]int64 `json:"request_peer_us"`
	SwitchWaits int              `json:"switch_waits_without_wakeup"`
	Example     *collect.Wait    `json:"switch_wait_example,omitempty"`
	BusyUS      int64            `json:"interferer_cpu_us,omitempty"`
	StartUS     int64            `json:"start_us"`
	EndUS       int64            `json:"end_us"`
	Quality     collect.Quality  `json:"data_quality"`
}

func overlap(a, b, c, d int64) int64 { return max(int64(0), min(b, d)-max(a, c)) }

// Requests are serial. Clip both wait and run segments to worker service time.
func summarize(phase string, worker identity, peer *identity, requests []request, waits []collect.Wait, baseline int64) result {
	sort.Slice(requests, func(i, j int) bool { return requests[i].StartUS < requests[j].StartUS })
	sort.Slice(waits, func(i, j int) bool { return waits[i].EndUS < waits[j].EndUS })
	r := result{Origin: "kernel_run", Phase: phase, Worker: worker, Interferer: peer, Requests: len(requests), Peers: map[uint32]int64{}, Slow: []slowRequest{}}
	times := make([]int64, 0, len(requests))
	if baseline > 0 {
		r.Threshold = max(2*baseline, baseline+1000)
	}
	first := 0
	for _, q := range requests {
		duration := q.EndUS - q.StartUS
		times = append(times, duration)
		s := slowRequest{request: q, Peers: map[uint32]int64{}}
		for first < len(waits) && waits[first].EndUS <= q.StartUS {
			first++
		}
		for _, w := range waits[first:] {
			if w.StartUS >= q.EndUS {
				break
			}
			if w.TID != q.TID || w.CPU != q.CPU {
				continue
			}
			n := overlap(q.StartUS, q.EndUS, w.StartUS, w.EndUS)
			if n == 0 {
				continue
			}
			s.WaitUS += n
			if w.Source != "wakeup" && !w.Rewoken {
				r.SwitchWaits++
				if r.Example == nil && peer != nil {
					for _, run := range w.Runs {
						if run.TID == peer.TID && overlap(q.StartUS, q.EndUS, run.StartUS, run.EndUS) > 0 {
							example := w
							r.Example = &example
							break
						}
					}
				}
			}
			for _, p := range w.Runs {
				if n := overlap(q.StartUS, q.EndUS, p.StartUS, p.EndUS); n > 0 {
					s.Peers[p.TID] += n
					r.Peers[p.TID] += n
				}
			}
		}
		r.WaitUS += s.WaitUS
		if baseline > 0 && duration > r.Threshold {
			r.Slow = append(r.Slow, s)
		}
	}
	sort.Slice(times, func(i, j int) bool { return times[i] < times[j] })
	r.P99 = times[(99*len(times)+99)/100-1]
	return r
}

func measure(ctx context.Context, s service, p *collect.Probe, endUS int64, expected uint64, period time.Duration, baseline int64) ([]request, []collect.Wait, error) {
	transport := &http.Transport{MaxIdleConnsPerHost: 8}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	deadline := time.Now().Add(time.Duration(endUS+p.OriginUS-collect.MonoUS()) * time.Microsecond)
	var arrivals <-chan time.Time
	if period > 0 {
		ticker := time.NewTicker(period)
		defer ticker.Stop()
		arrivals = ticker.C
	}
	var clients sync.WaitGroup
	samples := make(chan request, 16)
	errs := make(chan error, 8)
	for i := 0; i < 8; i++ {
		clients.Add(1)
		go func() {
			defer clients.Done()
			for time.Now().Before(deadline) && ctx.Err() == nil {
				if arrivals != nil {
					select {
					case <-ctx.Done():
						return
					case <-arrivals:
					}
					if !time.Now().Before(deadline) {
						return
					}
				}
				req, err := http.NewRequestWithContext(ctx, "GET", s.url, nil)
				if err != nil {
					errs <- err
					return
				}
				resp, err := client.Do(req)
				if err != nil {
					errs <- err
					return
				}
				var q request
				err = json.NewDecoder(resp.Body).Decode(&q)
				resp.Body.Close()
				if err != nil {
					errs <- err
					return
				}
				if q.ReadError != "" {
					errs <- fmt.Errorf("worker pread: %s", q.ReadError)
					return
				}
				if q.Checksum != expected || q.identity != s.worker {
					errs <- fmt.Errorf("invalid worker response %+v", q)
					return
				}
				if q.EndUS <= endUS {
					samples <- q
				}
			}
		}()
	}
	go func() { clients.Wait(); close(samples) }()
	var requests []request
	var waits []collect.Wait
	var drainErr error
	for q := range samples {
		requests = append(requests, q)
		if baseline > 0 && drainErr == nil {
			drainErr = p.RequestComplete(q.EndUS-q.StartUS, baseline)
			if drainErr != nil {
				cancel()
			}
		}
		if len(requests)%128 == 0 && drainErr == nil {
			var batch []collect.Wait
			batch, drainErr = p.Drain()
			waits = append(waits, batch...)
			if drainErr != nil {
				cancel()
			}
		}
	}
	if drainErr != nil {
		return nil, nil, drainErr
	}
	select {
	case err := <-errs:
		return nil, nil, err
	default:
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if len(requests) == 0 {
		return nil, nil, fmt.Errorf("empty request window")
	}
	last, err := p.Drain()
	return requests, append(waits, last...), err
}

// Bench uses kernel TIDs for its filter, so containers must join the host PID namespace.
func Bench(ctx context.Context, out io.Writer, cpu, other, rounds int, duration time.Duration) error {
	if cpu == other || rounds < 1 || duration <= 0 {
		return fmt.Errorf("choose distinct CPUs, positive rounds and duration")
	}
	origin := collect.MonoUS()
	s, err := serve(cpu, rounds, origin, nil)
	if err != nil {
		return err
	}
	defer s.close()
	expected := compute(1, rounds)
	var baseline int64
	for _, phase := range []string{"baseline", "same", "other"} {
		r, err := func() (result, error) {
			p, err := collect.Start(0, s.worker.TID)
			if err != nil {
				return result{}, err
			}
			defer p.Close()
			p.OriginUS = origin

			var peer *identity
			var stopBusy func() int64
			if phase != "baseline" {
				busyCPU := cpu
				if phase == "other" {
					busyCPU = other
				}
				id, stop, err := interfere(busyCPU)
				if err != nil {
					return result{}, err
				}
				stopBusy = stop
				peer = &id
			}
			start := collect.MonoUS() - origin
			end := start + duration.Microseconds()
			requests, waits, err := measure(ctx, s, p, end, expected, 0, 0)
			var busyUS int64
			if stopBusy != nil {
				busyUS = stopBusy()
			}
			if err != nil {
				return result{}, err
			}
			if len(waits) == 0 {
				return result{}, fmt.Errorf("no waits for kernel TID %d; run Docker with --pid=host", s.worker.TID)
			}
			r := summarize(phase, s.worker, peer, requests, waits, baseline)
			r.StartUS, r.EndUS, r.BusyUS = start, end, busyUS
			r.Quality, err = p.Quality()
			return r, err
		}()
		if err != nil {
			return err
		}
		if phase == "baseline" {
			baseline = r.P99
		}
		if err := json.NewEncoder(out).Encode(r); err != nil {
			return err
		}
	}
	return nil
}
