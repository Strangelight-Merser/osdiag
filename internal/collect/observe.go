package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/cilium/ebpf/link"
)

type interval struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
}
type thread struct {
	TID   uint32 `json:"tid"`
	Count uint64 `json:"switches"`
}
type metrics struct {
	Switches uint64   `json:"switches"`
	Top      []thread `json:"top_tid"`
}
type quality struct {
	Unattributed uint64 `json:"unattributed_switches"`
}
type window struct {
	Window  interval `json:"window"`
	Metrics metrics  `json:"metrics"`
	Quality quality  `json:"data_quality"`
}

type snapshot struct {
	at            time.Time
	total, missed uint64
	threads       map[uint32]uint64
}

// Maps stay attached and cumulative. Reads are sequential, so individual TID
// deltas can straddle a window boundary relative to the per-CPU total.
func read(o *schedObjects) (snapshot, error) {
	s := snapshot{at: time.Now().UTC(), threads: make(map[uint32]uint64)}
	var cpus []schedCounters
	if err := o.Totals.Lookup(uint32(0), &cpus); err != nil {
		return s, err
	}
	for _, c := range cpus {
		s.total += c.Switches
		s.missed += c.Unattributed
	}
	it := o.ByTid.Iterate()
	var tid uint32
	var count uint64
	for it.Next(&tid, &count) {
		s.threads[tid] = count
	}
	return s, it.Err()
}

func diff(old, cur snapshot, top int) window {
	w := window{
		Window:  interval{Start: old.at, End: cur.at},
		Metrics: metrics{Switches: cur.total - old.total, Top: []thread{}},
		Quality: quality{Unattributed: cur.missed - old.missed},
	}
	for id, n := range cur.threads {
		if delta := n - old.threads[id]; delta > 0 {
			w.Metrics.Top = append(w.Metrics.Top, thread{id, delta})
		}
	}
	sort.Slice(w.Metrics.Top, func(i, j int) bool {
		a, b := w.Metrics.Top[i], w.Metrics.Top[j]
		if a.Count == b.Count {
			return a.TID < b.TID
		}
		return a.Count > b.Count
	})
	if len(w.Metrics.Top) > top {
		w.Metrics.Top = w.Metrics.Top[:top]
	}
	return w
}

func Observe(ctx context.Context, out io.Writer, windows, top int) error {
	var obj schedObjects
	if err := loadSchedObjects(&obj, nil); err != nil {
		return fmt.Errorf("load sched_switch: %w", err)
	}
	defer obj.Close()
	trace, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sched_switch", Program: obj.OsdiagSwitch})
	if err != nil {
		return fmt.Errorf("attach sched_switch: %w", err)
	}
	defer trace.Close()
	old, err := read(&obj)
	if err != nil {
		return err
	}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	enc := json.NewEncoder(out)
	for i := 0; windows == 0 || i < windows; i++ {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		cur, err := read(&obj)
		if err != nil {
			return err
		}
		if err := enc.Encode(diff(old, cur, top)); err != nil {
			return err
		}
		old = cur
	}
	return nil
}
