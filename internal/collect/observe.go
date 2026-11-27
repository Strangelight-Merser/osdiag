package collect

import (
	"context"
	"encoding/json"
	"io"
	"sort"
	"time"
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
type Quality struct {
	Unattributed uint64  `json:"unattributed_switches"`
	MapFull      uint64  `json:"map_full"`
	ReadErr      uint64  `json:"read_err"`
	UpdateErr    uint64  `json:"update_err"`
	LostEvents   *uint64 `json:"lost_events"`
	MissingPair  uint64  `json:"missing_pair"`
	HistoryShort uint64  `json:"history_short"`
	Migrated     uint64  `json:"migrated"`
}

func (p *Probe) totals() (uint64, Quality, error) {
	var switches uint64
	var cpus []schedCounters
	var q Quality
	if err := p.obj.Totals.Lookup(uint32(0), &cpus); err != nil {
		return 0, q, err
	}
	var lost uint64
	for _, c := range cpus {
		switches += c.Switches
		q.Unattributed += c.Unattributed
		q.MapFull += c.MapFull
		q.ReadErr += c.ReadErr
		q.UpdateErr += c.UpdateErr
		q.MissingPair += c.MissingPair
		q.HistoryShort += c.HistoryShort
		q.Migrated += c.Migrated
		lost += c.LostEvents
	}
	if p.reader != nil {
		q.LostEvents = &lost
	}
	return switches, q, nil
}

func (p *Probe) Quality() (Quality, error) { _, q, err := p.totals(); return q, err }

type window struct {
	Window  interval `json:"window"`
	Metrics metrics  `json:"metrics"`
	Waits   []Wait   `json:"runnable_waits,omitempty"`
	Quality Quality  `json:"data_quality"`
}

type snapshot struct {
	at      time.Time
	total   uint64
	q       Quality
	threads map[uint32]schedThreadCount
}

// Maps stay attached and cumulative. Reads are sequential, so individual TID
// deltas can straddle a window boundary relative to the per-CPU total.
func read(p *Probe) (snapshot, error) {
	s := snapshot{at: time.Now().UTC(), threads: make(map[uint32]schedThreadCount)}
	var err error
	s.total, s.q, err = p.totals()
	if err != nil {
		return s, err
	}
	it := p.obj.ByTid.Iterate()
	var tid uint32
	var count schedThreadCount
	for it.Next(&tid, &count) {
		s.threads[tid] = count
	}
	return s, it.Err()
}

func diff(old, cur snapshot, top int) window {
	w := window{
		Window:  interval{Start: old.at, End: cur.at},
		Metrics: metrics{Switches: cur.total - old.total, Top: []thread{}},
		Quality: Quality{
			Unattributed: cur.q.Unattributed - old.q.Unattributed,
			MapFull:      cur.q.MapFull - old.q.MapFull,
			ReadErr:      cur.q.ReadErr - old.q.ReadErr,
			UpdateErr:    cur.q.UpdateErr - old.q.UpdateErr,
			MissingPair:  cur.q.MissingPair - old.q.MissingPair,
			HistoryShort: cur.q.HistoryShort - old.q.HistoryShort,
			Migrated:     cur.q.Migrated - old.q.Migrated,
		},
	}
	if cur.q.LostEvents != nil {
		lost := *cur.q.LostEvents - *old.q.LostEvents
		w.Quality.LostEvents = &lost
	}
	for id, n := range cur.threads {
		delta := n.Count
		if previous := old.threads[id]; previous.Generation == n.Generation {
			delta -= previous.Count
		}
		if delta > 0 {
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
	return ObserveTarget(ctx, out, windows, top, 0, 0)
}
func ObserveTarget(ctx context.Context, out io.Writer, windows, top int, pid, tid uint32) error {
	p, err := Start(pid, tid)
	if err != nil {
		return err
	}
	defer p.Close()
	old, err := read(p)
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
		cur, err := read(p)
		if err != nil {
			return err
		}
		w := diff(old, cur, top)
		w.Waits, err = p.Drain()
		if err != nil {
			return err
		}
		if err := enc.Encode(w); err != nil {
			return err
		}
		old = cur
	}
	return nil
}
