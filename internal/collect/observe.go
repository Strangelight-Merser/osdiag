package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"osdiag/internal/diagnose"
)

type interval struct {
	Start time.Time `json:"start"`
	End   time.Time `json:"end"`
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
	Sampling       *diagnose.SamplingWindow          `json:"sampling,omitempty"`
	StartTimeTicks *uint64                           `json:"target_starttime_ticks,omitempty"`
	TGID           *uint32                           `json:"tgid,omitempty"`
	TargetExited   bool                              `json:"target_exited,omitempty"`
	StackFrameKeys map[int32][]string                `json:"stack_frame_keys,omitempty"`
	StackSymbols   map[string]diagnose.ResolvedFrame `json:"stack_symbols,omitempty"`
	Evidence       []diagnose.Evidence               `json:"evidence,omitempty"`
	ProbeTotals    []diagnose.Quality                `json:"probe_quality,omitempty"`
	StackSamples   []diagnose.StackSample            `json:"stack_samples,omitempty"`
	StackFrames    map[int32][]uint64                `json:"stack_frames,omitempty"`
	Window         interval                          `json:"window"`
	Metrics        diagnose.Scheduling               `json:"metrics"`
	Waits          []Wait                            `json:"runnable_waits,omitempty"`
	Quality        Quality                           `json:"data_quality"`
}

type snapshot struct {
	context cpuContext
	at      time.Time
	total   uint64
	q       Quality
	threads map[uint32]schedThreadCount
}

// Maps stay attached and cumulative. Reads are sequential, so individual TID
// deltas can straddle a window boundary relative to the per-CPU total.
func read(p *Probe) (snapshot, error) {
	s := snapshot{threads: make(map[uint32]schedThreadCount)}
	var err error
	if p.procTarget != 0 && p.faultPath == "" {
		s.context = p.readCPUContext(0)
	}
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

func qualityDiff(a, b Quality) Quality {
	delta := Quality{
		Unattributed: b.Unattributed - a.Unattributed,
		MapFull:      b.MapFull - a.MapFull,
		ReadErr:      b.ReadErr - a.ReadErr,
		UpdateErr:    b.UpdateErr - a.UpdateErr,
		MissingPair:  b.MissingPair - a.MissingPair,
		HistoryShort: b.HistoryShort - a.HistoryShort,
		Migrated:     b.Migrated - a.Migrated,
	}
	if b.LostEvents != nil && a.LostEvents != nil {
		lost := *b.LostEvents - *a.LostEvents
		delta.LostEvents = &lost
	}
	return delta
}

func diff(old, cur snapshot, top int) window {
	w := window{
		Window:  interval{Start: old.at, End: cur.at},
		Metrics: diagnose.Scheduling{Switches: cur.total - old.total, Top: []diagnose.ThreadSwitches{}},
		Quality: qualityDiff(old.q, cur.q),
	}
	for id, n := range cur.threads {
		delta := n.Count
		if previous := old.threads[id]; previous.Generation == n.Generation {
			delta -= previous.Count
		}
		if delta > 0 {
			w.Metrics.Top = append(w.Metrics.Top, diagnose.ThreadSwitches{TID: id, Count: delta})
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
	return ObserveWindows(ctx, out, windows, top, pid, tid, ObserveOptions{})
}

type ObserveOptions struct {
	Diagnose bool
	Text     bool
	NoStack  bool
	Save     io.Writer
}

func ObserveWindows(ctx context.Context, out io.Writer, windows, top int, pid, tid uint32, options ObserveOptions) error {
	var id taskIdentity
	var err error
	if pid != 0 || tid != 0 {
		id, err = readTask(pid, tid)
		if err != nil {
			return fmt.Errorf("read target identity: %w", err)
		}
		pid = id.tgid
	}
	p, err := start(pid, tid, tid != 0)
	if err != nil {
		return err
	}
	defer p.Close()
	old, err := read(p)
	if err != nil {
		return err
	}
	if tid != 0 {
		if err = p.BeginWindow(); err != nil {
			return err
		}
	}
	startUS := MonoUS() - p.OriginUS
	old.at = time.Now().UTC()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	pending := pendingEvents{observationStart: startUS}
	var previousBoundaryError bool
	enc := json.NewEncoder(out)
	for i := 0; windows == 0 || i < windows; i++ {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		var before, counters qualityCounters
		if tid != 0 {
			before, err = p.readProbeCounters()
			if err != nil {
				return err
			}
		}
		endUS := MonoUS() - p.OriginUS
		cutoffTime := time.Now().UTC()
		span := diagnose.Span{StartUS: startUS, EndUS: endUS}
		if tid != 0 {
			counters, err = p.readQuality()
			if err != nil {
				return err
			}
		}
		cur, err := read(p)
		if err != nil {
			return err
		}
		cur.at = cutoffTime
		w := diff(old, cur, top)
		open, err := p.cfsOpenAt(endUS)
		if err != nil {
			return err
		}
		w.Waits, err = p.Drain()
		if err != nil {
			return err
		}
		batch, batchQuality := pending.take(eventBatch{w.Waits, p.intervals, p.samples}, span)
		if p.ExactCFSThrottle() {
			// Close the error bracket after the final drain. A failed ring
			// write removes its open start without producing a completion.
			counters.cfs, err = p.readCFSCounters()
			if err != nil {
				return err
			}
			counters.context.cfsMigrations = counters.cfs.Migrations
			batch.intervals = append(batch.intervals, p.cfsWindow(span, open, &pending, &counters)...)
			p.cfsClosed = p.cfsClosed[:0]
		}
		currentBoundaryError := boundaryErrors(before, counters)
		if currentBoundaryError || previousBoundaryError {
			batchQuality.Status = "unavailable"
			batchQuality.Reasons = []string{"error_at_window_boundary"}
		}
		previousBoundaryError = currentBoundaryError
		w.Waits, p.intervals, p.samples = batch.waits, batch.intervals, batch.samples
		v := diagnose.Object{}
		if pid != 0 {
			v.TGID = &pid
			w.TGID = &pid
			w.StartTimeTicks = &id.birth
		}
		if tid != 0 {
			v.TID = &tid
		}
		f := diagnose.Facts{SchemaVersion: diagnose.SchemaVersion, Ruleset: diagnose.WindowRuleset, Origin: "kernel_run", Victim: v, Window: span}
		exited, err := id.exited(tid)
		if err != nil {
			return err
		}
		if tid != 0 && !exited {
			f, err = p.facts(v, span, Baseline{}, nil, w.Waits, counters, true)
			if err != nil {
				return err
			}
			longWaits := 0
			for _, e := range f.Evidence {
				if strings.HasPrefix(e.Metric, diagnose.SyscallPrefix) && e.Value >= 10000 {
					longWaits++
				}
			}
			if !options.NoStack && longWaits >= 2 {
				if err = p.triggerSampling(); err != nil {
					return err
				}
			}
			f.DataQuality = append(f.DataQuality, batchQuality)
			w.Evidence, w.ProbeTotals = f.Evidence, f.DataQuality
			w.Sampling = f.Sampling
			w.StackSamples, w.StackFrames = f.StackSamples, f.StackFrames
			w.StackSymbols, w.StackFrameKeys = f.StackSymbols, f.StackFrameKeys
			p.intervals = p.intervals[:0]
			p.samples = p.samples[:0]
		} else if !exited {
			f.DataQuality = []diagnose.Quality{schedWindowQuality(w.Quality), batchQuality}
			w.ProbeTotals = f.DataQuality
			if pid != 0 {
				appendCPUContext(&f, old.context, cur.context)
				w.Evidence, w.ProbeTotals = f.Evidence, f.DataQuality
			}
		}
		f.Ruleset = diagnose.WindowRuleset
		f.StartTimeTicks = w.StartTimeTicks
		if exited {
			// Discard the last snapshot: it may already contain a reused TID.
			f.TargetExited = true
			w = window{TargetExited: true, Window: w.Window, TGID: w.TGID, StartTimeTicks: w.StartTimeTicks}
		} else {
			f.Scheduling = &w.Metrics
		}
		if options.Diagnose {
			report := diagnose.Decide(f)
			if options.Save != nil {
				if err = json.NewEncoder(options.Save).Encode(report); err != nil {
					return err
				}
			}
			if options.Text {
				_, err = io.WriteString(out, diagnose.RenderWindowText(report))
			} else {
				err = enc.Encode(report)
			}
		} else {
			err = enc.Encode(w)
		}
		if err != nil || exited {
			return err
		}
		startUS = endUS
		old = cur
	}
	return nil
}
