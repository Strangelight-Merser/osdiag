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
		sources = []string{"vmscan:mm_vmscan_direct_reclaim_begin", "vmscan:mm_vmscan_direct_reclaim_end"}
	case 6:
		name := currentSyscall(order.Uint32(raw[20:]))
		if name == "" {
			return nil
		}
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
	f := diagnose.Facts{SchemaVersion: diagnose.SchemaVersion, Ruleset: diagnose.Ruleset, Origin: "kernel_run", Victim: v, Window: window}
	f.Evidence = []diagnose.Evidence{{ID: "baseline", Window: base.Window, Object: v, Metric: diagnose.Baseline, Value: base.P99, Unit: "us", Samples: base.Samples, Sources: []string{"lab:request"}}}
	add := func(e diagnose.Evidence) {
		if e.Window.EndUS <= e.Window.StartUS || e.Window.EndUS <= window.StartUS || e.Window.StartUS >= window.EndUS {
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
		add(diagnose.Evidence{Object: diagnose.Object{TID: &tid, CPU: &cpu}, Window: diagnose.Span{StartUS: w.StartUS, EndUS: w.EndUS}, Metric: m, Sources: sources})
		for _, r := range w.Runs {
			peer := r.TID
			add(diagnose.Evidence{Object: diagnose.Object{TID: &peer, CPU: &cpu}, Window: diagnose.Span{StartUS: r.StartUS, EndUS: r.EndUS}, Metric: diagnose.CPURun, Sources: []string{"sched:sched_switch"}})
		}
	}
	for _, e := range p.intervals {
		e.Object = v
		add(e)
	}
	q, err := p.Quality()
	if err != nil {
		return f, err
	}
	sched := diagnose.Quality{Scope: "sched", Status: "ok", LostEvents: q.LostEvents, MapFull: &q.MapFull, MissingPair: &q.MissingPair, Reasons: []string{}}
	if q.MapFull > 0 || q.MissingPair > 0 || (q.LostEvents != nil && *q.LostEvents > 0) {
		sched.Status = "partial"
	}
	if q.UpdateErr+q.ReadErr+q.HistoryShort+q.Migrated+q.Unattributed > 0 {
		sched.Status = "unavailable"
		sched.Reasons = []string{"incomplete_scheduler_history"}
	}
	var counts []struct{ Lost, Missing uint64 }
	if err := p.obj.IoQuality.Lookup(uint32(0), &counts); err != nil {
		return f, err
	}
	var lost, missing uint64
	for _, c := range counts {
		lost += c.Lost
		missing += c.Missing
	}
	block := diagnose.Quality{Scope: "block", Status: "ok", LostEvents: &lost, MissingPair: &missing, Reasons: []string{}}
	if lost > 0 || missing > 0 {
		block.Status = "partial"
	}
	f.DataQuality = []diagnose.Quality{{Scope: "request", Status: "ok", Reasons: []string{}}, sched, block}
	p.addFaults(&f)
	err = p.appendW2(&f)
	return f, err
}
