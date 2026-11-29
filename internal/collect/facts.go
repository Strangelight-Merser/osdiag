package collect

import (
	"encoding/binary"
	"fmt"
	"strconv"

	"osdiag/internal/diagnose"
)

type Baseline struct {
	Window  diagnose.Span
	P99     int64
	Samples uint32
}

func (p *Probe) decodeInterval(raw []byte) error {
	order := binary.LittleEndian
	span := diagnose.Span{StartUS: int64(order.Uint64(raw[:8])/1000) - p.OriginUS, EndUS: int64(order.Uint64(raw[8:16])/1000) - p.OriginUS}
	var metric string
	var sources []string
	var peer *diagnose.Object
	switch order.Uint32(raw[16:20]) {
	case 1:
		metric = diagnose.Pread
		sources = []string{"raw_syscalls:sys_enter", "raw_syscalls:sys_exit"}
	case 2:
		metric = diagnose.Sleep
		sources = []string{"sched:sched_switch", "sched:sched_wakeup"}
	case 3:
		metric = diagnose.Block
		sources = []string{"block:block_bio_queue", "block:block_rq_issue", "block:block_rq_complete"}
		dev := order.Uint32(raw[20:])
		peer = &diagnose.Object{Device: fmt.Sprintf("%d:%d", dev>>20, dev&0xfffff)}
	case 4:
		metric = diagnose.Unlinked
		sources = []string{"raw_syscalls:sys_exit", "block:block_rq_issue", "block:block_rq_complete"}
	case 5:
		metric = diagnose.Reclaim
		source := "vmscan:mm_vmscan_direct_reclaim"
		if order.Uint32(raw[20:]) == 1 {
			source = "vmscan:mm_vmscan_memcg_reclaim"
		}
		sources = []string{source + "_begin", source + "_end"}
	case 6:
		name := currentSyscall(order.Uint32(raw[20:]))
		metric = diagnose.SyscallPrefix + name
		sources = []string{"raw_syscalls:sys_enter", "raw_syscalls:sys_exit"}
	case 7:
		metric = diagnose.Futex
		sources = []string{"raw_syscalls:sys_enter", "sched:sched_switch", "sched:sched_wakeup", "raw_syscalls:sys_exit"}
	default:
		return fmt.Errorf("unknown interval event")
	}
	p.intervals = append(p.intervals, diagnose.Evidence{Window: span, Metric: metric, Peer: peer, Sources: sources})
	return nil
}

func (p *Probe) Facts(v diagnose.Object, window diagnose.Span, base Baseline, requests []diagnose.Span, waits []Wait) (diagnose.Facts, error) {
	var open map[cfsStart]bool
	if p.ExactCFSThrottle() {
		var err error
		open, err = p.cfsOpenAt(window.EndUS)
		if err != nil {
			return diagnose.Facts{}, err
		}
		more, err := p.Drain()
		if err != nil {
			return diagnose.Facts{}, err
		}
		waits = append(waits, more...)
	}
	counters, err := p.readQuality()
	if err != nil {
		return diagnose.Facts{}, err
	}
	if p.ExactCFSThrottle() {
		// Facts can be requested repeatedly from a recording. Keep its full
		// stream for the next query and append only this query's projection.
		previous := p.intervals
		defer func() { p.intervals = previous }()
		p.intervals = append(p.intervals, p.cfsWindow(window, open, &pendingEvents{observationStart: window.StartUS}, &counters)...)
	}
	return p.facts(v, window, base, requests, waits, counters, false)
}

func (p *Probe) facts(v diagnose.Object, window diagnose.Span, base Baseline, requests []diagnose.Span, waits []Wait, counters qualityCounters, assigned bool) (diagnose.Facts, error) {
	f := diagnose.Facts{SchemaVersion: diagnose.SchemaVersion, Ruleset: diagnose.Ruleset, Origin: "kernel_run", Victim: v, Window: window}
	if base.Samples != 0 {
		f.Evidence = []diagnose.Evidence{{ID: "baseline", Window: base.Window, Object: v, Metric: diagnose.Baseline, Value: base.P99, Unit: "us", Samples: base.Samples, Sources: []string{"lab:request"}}}
		f.DataQuality = append(f.DataQuality, diagnose.Quality{Scope: "request", Status: "ok", Reasons: []string{}})
	}
	add := func(e diagnose.Evidence) {
		if e.Window.EndUS <= e.Window.StartUS || !assigned && (e.Window.EndUS <= window.StartUS || e.Window.StartUS >= window.EndUS) {
			return
		}
		e.ID = strconv.Itoa(len(f.Evidence))
		e.Value = e.Window.EndUS - e.Window.StartUS
		e.Samples = 1
		e.Unit = "us"
		f.Evidence = append(f.Evidence, e)
	}
	for _, s := range requests {
		add(diagnose.Evidence{Window: s, Object: v, Metric: diagnose.Request, Sources: []string{"lab:request"}})
	}
	for _, w := range waits {
		tid, cpu := w.TID, w.CPU
		m := diagnose.PreemptWait
		sources := []string{"sched:sched_switch"}
		if w.Source == "wakeup" {
			m = diagnose.WakeWait
			sources = []string{"sched:sched_wakeup", "sched:sched_switch"}
		}
		add(diagnose.Evidence{Object: diagnose.Object{TID: &tid, CPU: &cpu}, Window: diagnose.Span{StartUS: w.StartUS, EndUS: w.EndUS}, Metric: m, Rewoken: w.Rewoken, Sources: sources})
		for _, r := range w.Runs {
			peer := r.TID
			add(diagnose.Evidence{Object: diagnose.Object{TID: &peer, CPU: &cpu}, Window: diagnose.Span{StartUS: r.StartUS, EndUS: r.EndUS}, Metric: diagnose.CPURun, Sources: []string{"sched:sched_switch"}})
		}
	}
	for _, e := range p.intervals {
		if e.Metric != diagnose.CFSThrottleSpan {
			e.Object = v
		}
		add(e)
	}
	p.windowQuality(&f, counters)
	p.addFaults(&f)
	p.appendStacks(&f, assigned)
	return f, nil
}
