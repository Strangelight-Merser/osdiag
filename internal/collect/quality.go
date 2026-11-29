package collect

import "osdiag/internal/diagnose"

type scopeCounts struct{ lost, missing, readErr uint64 }
type qualityCounters struct {
	cfs        schedCfsCounts
	cfsLate    uint64
	cfsDropped uint64
	context    cpuContext
	sched      Quality
	block      scopeCounts
	w2         [3]scopeCounts
	stack      schedSampleStats
}

func (p *Probe) readQuality() (qualityCounters, error) {
	c, err := p.readProbeCounters()
	if err == nil {
		c.context = p.readCPUContext(c.cfs.Migrations)
	}
	return c, err
}

func (p *Probe) readProbeCounters() (qualityCounters, error) {
	var c qualityCounters
	var err error
	if c.sched, err = p.Quality(); err != nil {
		return c, err
	}
	if p.ExactCFSThrottle() {
		if c.cfs, err = p.readCFSCounters(); err != nil {
			return c, err
		}
	}
	var block []schedBlockCounts
	if err = p.obj.IoQuality.Lookup(uint32(0), &block); err != nil {
		return c, err
	}
	for _, n := range block {
		c.block.lost += n.Lost
		c.block.missing += n.Missing
		c.block.readErr += n.ReadErr
	}
	for i := range c.w2 {
		var counts []schedIoCounts
		if err = p.obj.W2Quality.Lookup(uint32(i), &counts); err != nil {
			return c, err
		}
		for _, n := range counts {
			c.w2[i].lost += n.Lost
			c.w2[i].missing += n.Missing
		}
	}
	err = p.obj.StackStats.Lookup(uint32(0), &c.stack)
	return c, err
}

// Error maps have no per-event timestamps. Bracket the cutoff and flag
// both adjoining windows when a decision-critical counter changes inside
// that bracket. The raw counter delta itself is reported exactly once.
func boundaryErrors(a, b qualityCounters) bool {
	d := qualityDiff(a.sched, b.sched)
	return d.MapFull+d.MissingPair+d.ReadErr+d.UpdateErr+d.HistoryShort+d.Migrated+d.Unattributed != 0 ||
		d.LostEvents != nil && *d.LostEvents != 0 || a.block != b.block || a.w2 != b.w2 || a.cfs != b.cfs
}

func (p *Probe) BeginWindow() error {
	c, err := p.readQuality()
	if err == nil {
		p.prevQuality = c
		p.previousFaults = readFaults(p.faultPath)
	}
	return err
}

func scopeQuality(name string, old, cur scopeCounts) diagnose.Quality {
	lost, missing, bad := cur.lost-old.lost, cur.missing-old.missing, cur.readErr-old.readErr
	q := diagnose.Quality{Scope: name, Status: "ok", LostEvents: &lost, MissingPair: &missing, Reasons: []string{}}
	if lost+missing > 0 {
		q.Status = "partial"
	}
	if name == "block" {
		q.ReadErr = &bad
	}
	if bad > 0 {
		q.Status = "unavailable"
		q.Reasons = []string{"block_read_err"}
	}
	return q
}

func schedWindowQuality(d Quality) diagnose.Quality {
	q := diagnose.Quality{Scope: "sched", Status: "ok", LostEvents: d.LostEvents, MapFull: &d.MapFull, MissingPair: &d.MissingPair, Reasons: []string{}}
	if d.MapFull+d.MissingPair > 0 || (d.LostEvents != nil && *d.LostEvents > 0) {
		q.Status = "partial"
	}
	if d.UpdateErr+d.ReadErr+d.HistoryShort+d.Migrated+d.Unattributed > 0 {
		q.Status = "unavailable"
		q.Reasons = []string{"incomplete_scheduler_history"}
	}
	return q
}

func (p *Probe) windowQuality(f *diagnose.Facts, cur qualityCounters) {
	old := p.prevQuality
	p.prevQuality = cur
	appendCPUContext(f, old.context, cur.context)
	if p.ExactCFSThrottle() {
		f.DataQuality = append(f.DataQuality, cfsWindowQuality(old, cur))
	}
	q := schedWindowQuality(qualityDiff(old.sched, cur.sched))
	f.DataQuality = append(f.DataQuality, q, scopeQuality("block", old.block, cur.block))
	for i, name := range []string{"reclaim", "syscall", "futex"} {
		f.DataQuality = append(f.DataQuality, scopeQuality(name, old.w2[i], cur.w2[i]))
	}
	ok, failed, lost := cur.stack.Ok-old.stack.Ok, cur.stack.Failed-old.stack.Failed, cur.stack.Lost-old.stack.Lost
	stack := diagnose.Quality{Scope: "stack", Status: "ok", Reasons: []string{}, LostEvents: &lost, StackSuccess: &ok, StackFailure: &failed}
	stack.KernelStackErrno = stackErrors(old.stack.KernelErrno, cur.stack.KernelErrno)
	stack.UserStackErrno = stackErrors(old.stack.UserErrno, cur.stack.UserErrno)
	if failed+lost > 0 {
		stack.Status = "partial"
	}
	f.DataQuality = append(f.DataQuality, stack)
}

func stackErrors(previous, current [134]uint64) map[int]uint64 {
	var counts map[int]uint64
	for errno, n := range current {
		if n > previous[errno] {
			if counts == nil {
				counts = make(map[int]uint64)
			}
			counts[errno] = n - previous[errno]
		}
	}
	return counts
}
