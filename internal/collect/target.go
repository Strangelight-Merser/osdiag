package collect

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"unsafe"

	"osdiag/internal/diagnose"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
)

// MonoUS shares CLOCK_MONOTONIC with bpf_ktime_get_ns.
func MonoUS() int64 {
	return monoNS() / 1000
}

func monoNS() int64 {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, 1, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		panic(errno)
	}
	return ts.Nano()
}

type Run struct {
	StartUS int64  `json:"start_us"`
	EndUS   int64  `json:"end_us"`
	TID     uint32 `json:"tid"`
}
type Wait struct {
	Rewoken bool   `json:"wakeup_after_start"`
	StartUS int64  `json:"start_us"`
	EndUS   int64  `json:"end_us"`
	TID     uint32 `json:"tid"`
	CPU     uint32 `json:"cpu"`
	Source  string `json:"source"`
	Runs    []Run  `json:"competitors"`
}

type Probe struct {
	procTarget     uint32
	cfsTGID        uint32
	cfsGroups      []groupCPU
	cfsClosed      []cfsSpan
	prevQuality    qualityCounters
	kernelSymbols  []namedAddress
	obj            schedObjects
	links          []link.Link
	reader         *ringbuf.Reader
	intervals      []diagnose.Evidence
	slowStreak     int
	nextSamplingUS int64
	sampling       diagnose.SamplingWindow
	faultPath      string
	previousFaults faultReading
	samples        []diagnose.StackSample
	stackFrames    map[int32][]uint64
	OriginUS       int64
}

func Start(pid, tid uint32) (*Probe, error) {
	return start(pid, tid, false)
}

func StartRecording(tid uint32) (*Probe, error) {
	if tid == 0 {
		return nil, fmt.Errorf("recording requires a worker TID")
	}
	return start(0, tid, true)
}

func start(pid, tid uint32, record bool) (*Probe, error) {
	p := &Probe{OriginUS: MonoUS(), stackFrames: map[int32][]uint64{}}
	p.procTarget = tid
	if tid == 0 {
		p.procTarget = pid
	}
	spec, err := loadSched()
	if err != nil {
		return nil, err
	}
	nr := uint32(0)
	if record {
		p.faultPath = fmt.Sprintf("/proc/%d/stat", tid)
		if pid != 0 {
			p.faultPath = fmt.Sprintf("/proc/%d/task/%d/stat", pid, tid)
		}
		p.previousFaults = readFaults(p.faultPath)
		nr = uint32(syscall.SYS_PREAD64)
	}
	if err = spec.RewriteConstants(map[string]interface{}{"futex_nr": uint32(syscall.SYS_FUTEX), "pread_nr": nr, "target_pid": pid, "target_tid": tid}); err != nil {
		return nil, err
	}
	if err = spec.LoadAndAssign(&p.obj, nil); err != nil {
		return nil, fmt.Errorf("load scheduler probes: %w", err)
	}
	type hook struct {
		name string
		prog *ebpf.Program
	}
	hooks := []hook{
		{"sched_migrate_task", p.obj.OsdiagMigrate},
		{"sched_wakeup", p.obj.OsdiagWake},
		{"sched_wakeup_new", p.obj.OsdiagWakeNew},
		{"sched_switch", p.obj.OsdiagSwitch},
	}
	if record {
		hooks = append(hooks,
			hook{"block_rq_complete", p.obj.OsdiagComplete},
			hook{"block_rq_requeue", p.obj.OsdiagRequeue},
			hook{"block_rq_issue", p.obj.OsdiagIssue},
			hook{"block_bio_queue", p.obj.OsdiagQueue},
			hook{"mm_vmscan_direct_reclaim_end", p.obj.OsdiagReclaimEnd},
			hook{"mm_vmscan_direct_reclaim_begin", p.obj.OsdiagReclaimBegin},
			hook{"mm_vmscan_memcg_reclaim_end", p.obj.OsdiagMemcgEnd},
			hook{"mm_vmscan_memcg_reclaim_begin", p.obj.OsdiagMemcgBegin},
			hook{"sys_exit", p.obj.OsdiagExit},
			hook{"sys_enter", p.obj.OsdiagEnter})
	}
	if pid == 0 && tid == 0 {
		hooks = hooks[3:]
	} else {
		p.reader, err = ringbuf.NewReader(p.obj.Events)
		if err != nil {
			p.Close()
			return nil, err
		}
	}
	for _, h := range hooks {
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: h.name, Program: h.prog})
		if err != nil {
			p.Close()
			return nil, fmt.Errorf("attach %s: %w", h.name, err)
		}
		p.links = append(p.links, l)
	}
	if record {
		if err := p.attachCFS(); err != nil {
			p.Close()
			return nil, err
		}
		if err := p.BeginWindow(); err != nil {
			p.Close()
			return nil, err
		}
	}
	return p, nil
}
func (p *Probe) Close() {
	for i := len(p.links) - 1; i >= 0; i-- {
		p.links[i].Close()
	}
	if p.reader != nil {
		p.reader.Close()
	}
	p.obj.Close()
}

func (p *Probe) Drain() ([]Wait, error) {
	if p.reader == nil {
		return nil, nil
	}
	if err := p.reader.Flush(); err != nil {
		return nil, err
	}
	var waits []Wait
	var rec ringbuf.Record
	for {
		err := p.reader.ReadInto(&rec)
		if errors.Is(err, ringbuf.ErrFlushed) {
			return waits, nil
		}
		if err != nil {
			return nil, err
		}
		if len(rec.RawSample) == 40 {
			p.decodeCFSSpan(rec.RawSample)
			continue
		}
		if len(rec.RawSample) == 32 {
			if err := p.decodeStack(rec.RawSample); err != nil {
				return nil, err
			}
			continue
		}
		if len(rec.RawSample) == 24 {
			if err := p.decodeInterval(rec.RawSample); err != nil {
				return nil, err
			}
			continue
		}
		var e struct {
			Start, End                            uint64
			TID, CPU, Source, Count, Rewoken, Pad uint32
			Run                                   [16]struct {
				Start, End uint64
				TID, Pad   uint32
			}
		}
		if err = binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &e); err != nil {
			return nil, err
		}
		if e.Count > uint32(len(e.Run)) {
			return nil, fmt.Errorf("bad scheduler history length %d", e.Count)
		}
		relative := func(ns uint64) int64 { return int64(ns/1000) - p.OriginUS }
		w := Wait{Rewoken: e.Rewoken != 0, StartUS: relative(e.Start), EndUS: relative(e.End), TID: e.TID, CPU: e.CPU, Source: "wakeup", Runs: []Run{}}
		if e.Source == 3 {
			w.Source = "preempt"
		}
		if e.Source == 2 {
			w.Source = "switch_runnable"
		}
		for i := int(e.Count) - 1; i >= 0; i-- {
			s := e.Run[i]
			if s.TID != 0 && s.TID != w.TID {
				w.Runs = append(w.Runs, Run{relative(s.Start), relative(s.End), s.TID})
			}
		}
		waits = append(waits, w)
	}
}
