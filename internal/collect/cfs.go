package collect

import (
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"sort"
	"syscall"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"osdiag/internal/diagnose"
)

// ExactCFSThrottle reports whether the exact-mode probes are attached to this target.
func (p *Probe) ExactCFSThrottle() bool { return len(p.cfsGroups) != 0 }

func (p *Probe) attachCFS() error {
	id, err := readTask(0, p.procTarget)
	if err != nil {
		return err
	}
	groups, _ := groupCounters(p.procTarget)
	if len(groups) == 0 {
		return nil
	}
	// A partial visible hierarchy is still useful evidence. The cgroup quality
	// scope prevents attribution while ancestors are hidden.
	for _, g := range groups {
		if err := p.obj.TargetCgroups.Put(g.inode, uint8(1)); err != nil {
			if errors.Is(err, syscall.E2BIG) {
				return nil // The full hierarchy must fit before enabling exact mode.
			}
			return fmt.Errorf("populate target_cgroups: %w", err)
		}
	}
	if err := p.obj.CfsTargetTgid.Put(uint32(0), id.tgid); err != nil {
		return fmt.Errorf("populate cfs_target_tgid: %w", err)
	}
	var links []link.Link
	defer func() {
		if !p.ExactCFSThrottle() {
			for _, l := range links {
				l.Close()
			}
		}
	}()
	// The close hook ignores unmatched ends until the attach time is published.
	for _, hook := range []struct {
		name string
		prog *ebpf.Program
	}{
		{"sched_cfs_unthrottle", p.obj.OsdiagCfsUnthrottle},
		{"cgroup_attach_task", p.obj.OsdiagCgroupAttach},
		{"cgroup_transfer_tasks", p.obj.OsdiagCgroupAttach},
		{"sched_cfs_throttle", p.obj.OsdiagCfsThrottle},
	} {
		l, err := link.AttachRawTracepoint(link.RawTracepointOptions{Name: hook.name, Program: hook.prog})
		if errors.Is(err, syscall.ENOENT) {
			if hook.name == "cgroup_transfer_tasks" {
				continue
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("attach %s: %w", hook.name, err)
		}
		links = append(links, l)
	}
	if err := p.obj.CfsAttachNs.Put(uint32(0), uint64(monoNS())); err != nil {
		return err
	}
	p.links = append(p.links, links...)
	p.cfsTGID, p.cfsGroups = id.tgid, groups
	return nil
}

// Preserve kernel identity until a completion has been reconciled with the
// open map. Ancestors can throttle on the same CPU in the same microsecond.
type cfsStart struct {
	group, ns uint64
	cpu       uint32
}

type cfsSpan struct {
	cfsStart
	endNS uint64
}

func (p *Probe) decodeCFSSpan(raw []byte) {
	o := binary.LittleEndian
	p.cfsClosed = append(p.cfsClosed, cfsSpan{
		cfsStart: cfsStart{group: o.Uint64(raw[16:]), ns: o.Uint64(raw), cpu: o.Uint32(raw[24:])},
		endNS:    o.Uint64(raw[8:]),
	})
}

func (p *Probe) sameCFSHierarchy(groups []groupCPU) bool {
	return slices.EqualFunc(p.cfsGroups, groups, func(a, b groupCPU) bool { return a.inode == b.inode })
}

// Snapshot before the final ring drain. A close publishes its end before
// deleting its map entry, so the same start may also appear in that drain.
func (p *Probe) cfsOpenAt(endUS int64) (map[cfsStart]bool, error) {
	if !p.ExactCFSThrottle() {
		return nil, nil
	}
	open := make(map[cfsStart]bool)
	cutoff := uint64(endUS+p.OriginUS) * 1000
	it := p.obj.CfsOpen.Iterate()
	var key schedCfsKey
	var start uint64
	for it.Next(&key, &start) {
		if start < cutoff {
			open[cfsStart{group: key.CgroupId, ns: start, cpu: key.Cpu}] = true
		}
	}
	return open, it.Err()
}

func (p *Probe) cfsEvidence(group uint64, cpu uint32, start, end int64) diagnose.Evidence {
	return diagnose.Evidence{
		Window: diagnose.Span{StartUS: start, EndUS: end},
		Metric: diagnose.CFSThrottleSpan, Object: diagnose.Object{CgroupID: &group, TGID: &p.cfsTGID, TID: &p.procTarget, CPU: &cpu},
		Value: end - start, Unit: "us", Samples: 1,
		Sources: []string{"sched:sched_cfs_throttle", "sched:sched_cfs_unthrottle"},
	}
}

// Completed spans retain their original bounds in the window of completion.
// Earlier windows receive just the known prefix. A ring end supersedes the
// snapshot even when the unthrottle timestamp falls before this cutoff.
func (p *Probe) cfsWindow(window diagnose.Span, open map[cfsStart]bool, pending *pendingEvents, counters *qualityCounters) []diagnose.Evidence {
	relative := func(ns uint64) int64 { return int64(ns/1000) - p.OriginUS }
	type prefixKey struct {
		group uint64
		cpu   uint32
		start int64
	}
	prefixes := make(map[prefixKey]bool)
	addPrefix := func(s cfsStart) {
		start := max(relative(s.ns), window.StartUS)
		if start < window.EndUS {
			prefixes[prefixKey{s.group, s.cpu, start}] = true
		}
	}
	for _, records := range [][]cfsSpan{pending.cfs, p.cfsClosed} {
		for _, s := range records {
			delete(open, s.cfsStart)
			if relative(s.endNS) > window.EndUS {
				addPrefix(s.cfsStart)
			}
		}
	}
	for s := range open {
		addPrefix(s)
	}
	ready, future, late, dropped := partition(pending.cfs, p.cfsClosed, pending.observationStart, window.StartUS, window.EndUS, false, func(s cfsSpan) int64 { return relative(s.endNS) })
	pending.cfs = future
	counters.cfsLate = late
	counters.cfsDropped = pending.cfsDropped
	pending.cfsDropped = dropped
	var evidence []diagnose.Evidence
	for _, s := range ready {
		evidence = append(evidence, p.cfsEvidence(s.group, s.cpu, relative(s.ns), relative(s.endNS)))
	}
	for k := range prefixes {
		evidence = append(evidence, p.cfsEvidence(k.group, k.cpu, k.start, window.EndUS))
	}
	sort.Slice(evidence, func(i, j int) bool {
		a, b := evidence[i], evidence[j]
		if *a.Object.CPU != *b.Object.CPU {
			return *a.Object.CPU < *b.Object.CPU
		}
		if a.Window.StartUS != b.Window.StartUS {
			return a.Window.StartUS < b.Window.StartUS
		}
		if a.Window.EndUS != b.Window.EndUS {
			return a.Window.EndUS < b.Window.EndUS
		}
		return *a.Object.CgroupID < *b.Object.CgroupID
	})
	return evidence
}

func (p *Probe) readCFSCounters() (schedCfsCounts, error) {
	var sum schedCfsCounts
	var counts []schedCfsCounts
	if err := p.obj.CfsQuality.Lookup(uint32(0), &counts); err != nil {
		return sum, err
	}
	for _, n := range counts {
		sum.LostEvents += n.LostEvents
		sum.Migrations += n.Migrations
		sum.MapFull += n.MapFull
		sum.MissingPair += n.MissingPair
	}
	return sum, nil
}

func cfsWindowQuality(old, cur qualityCounters) diagnose.Quality {
	lost := cur.cfs.LostEvents - old.cfs.LostEvents + cur.cfsDropped
	full := cur.cfs.MapFull - old.cfs.MapFull
	missing := cur.cfs.MissingPair - old.cfs.MissingPair
	q := diagnose.Quality{Scope: "cfs_throttle", Status: "ok", Reasons: []string{}, LostEvents: &lost, MapFull: &full, MissingPair: &missing, LateEvents: &cur.cfsLate}
	if lost+full+missing+cur.cfsLate != 0 {
		q.Status = "partial"
	}
	return q
}
