package diagnose

import (
	"sort"
	"strings"
)

func same(a, b *uint32) bool { return a != nil && b != nil && *a == *b }
func owned(v, o Object) bool {
	return same(v.TID, o.TID) && (v.TGID == nil || o.TGID == nil || same(v.TGID, o.TGID))
}

// ValidateHeader returns a stable reason code for unsupported recording formats.
func ValidateHeader(f Facts) string {
	switch {
	case f.SchemaVersion != SchemaVersion:
		return "unsupported_schema_version"
	case f.Ruleset != Ruleset && f.Ruleset != WindowRuleset:
		return "unsupported_ruleset"
	case f.Origin != "kernel_run" && f.Origin != "test_fixture":
		return "unsupported_origin"
	}
	return ""
}

func scopeFor(metric string) string {
	switch {
	case metric == Reclaim:
		return "reclaim"
	case metric == Futex:
		return "futex"
	case strings.HasPrefix(metric, SyscallPrefix):
		return "syscall"
	}
	return ""
}

func qualityReason(f Facts) string {
	required := map[string]bool{"sched": true}
	if f.Ruleset == Ruleset {
		required["request"] = true
	}
	if f.Ruleset == Ruleset || f.Victim.TID != nil {
		required["block"] = true
	}
	if f.Ruleset == WindowRuleset && f.Victim.TID != nil {
		for _, scope := range []string{"syscall", "futex", "reclaim"} {
			required[scope] = true
		}
	}
	for _, e := range f.Evidence {
		if scope := scopeFor(e.Metric); scope != "" && owned(f.Victim, e.Object) {
			required[scope] = true
		}
	}
	seen := map[string]bool{}
	for _, q := range f.DataQuality {
		// Older recordings have no W2 scopes. When an active probe lost
		// its only event, its quality still matters even without evidence.
		switch q.Scope {
		case "syscall", "futex", "reclaim":
			required[q.Scope] = true
		}
		if !required[q.Scope] {
			continue
		}
		if seen[q.Scope] {
			return "invalid_data_quality"
		}
		seen[q.Scope] = true
		if q.Scope == "block" && q.ReadErr != nil && *q.ReadErr > 0 {
			return "block_read_err"
		}
		if q.Status != "ok" && q.Status != "partial" {
			return "quality_unavailable"
		}
		if q.MapFull != nil && *q.MapFull > 0 {
			return "map_full"
		}
		if q.MissingPair != nil && *q.MissingPair > 0 {
			return "missing_pair"
		}
		if q.LostEvents != nil && *q.LostEvents > 0 {
			return "lost_events"
		}
	}
	if len(seen) != len(required) {
		return "quality_unavailable"
	}
	return ""
}

type rule struct{ id, cause, detail string }

var cpu = rule{"cpu.same_core.v1", "cpu_contention", ""}
var disk = rule{"io.sync_read.v1", "block_io", ""}
var reclaim = rule{"memory.direct_reclaim.v1", Reclaim, ""}
var futex = rule{"futex.wait.v1", "futex_wait", ""}

type chain struct {
	spans []Span
	ids   map[string]bool
}
type chains map[rule]*chain

func (c chains) add(r rule, s Span, ids ...string) {
	if !s.valid() {
		return
	}
	if c[r] == nil {
		c[r] = &chain{ids: map[string]bool{}}
	}
	c[r].spans = append(c[r].spans, s)
	for _, id := range ids {
		c[r].ids[id] = true
	}
}

func requestChains(req Evidence, all []Evidence, v Object) (chains, bool) {
	c := chains{}
	var waits, runs, reads, sleeps, blocks []Evidence
	var runnable []Span
	ambiguous := false
	for _, e := range all {
		s := req.Window.intersect(e.Window)
		if !s.valid() {
			continue
		}
		if e.Metric == CPURun {
			if e.Object.CPU != nil && e.Object.TID != nil && *e.Object.TID != 0 && !same(e.Object.TID, v.TID) {
				runs = append(runs, e)
			}
			continue
		}
		switch e.Metric {
		case WakeWait, PreemptWait:
			waits = append(waits, e)
			runnable = append(runnable, s)
		case Pread:
			reads = append(reads, e)
		case Sleep:
			sleeps = append(sleeps, e)
		case Block:
			blocks = append(blocks, e)
		case Unlinked:
			ambiguous = true
		case Reclaim:
			c.add(reclaim, s, e.ID)
		case Futex:
			c.add(futex, s, e.ID)
		default:
			if name, ok := strings.CutPrefix(e.Metric, SyscallPrefix); ok && name != "" {
				c.add(rule{"syscall.slow.v1", "slow_syscall", name}, s, e.ID)
			}
		}
	}
	for _, w := range waits {
		for _, run := range runs {
			if same(w.Object.CPU, run.Object.CPU) {
				c.add(cpu, req.Window.intersect(w.Window).intersect(run.Window), w.ID, run.ID)
			}
		}
	}
	runnable = union(runnable)
	unlinked := ambiguous
	for _, read := range reads {
		linked := false
		for _, block := range blocks {
			if !read.Window.contains(block.Window) || block.Peer == nil || block.Peer.Device == "" {
				continue
			}
			linked = true
			for _, sleep := range sleeps {
				s := req.Window.intersect(read.Window).intersect(block.Window).intersect(sleep.Window)
				if !s.valid() {
					continue
				}
				for _, part := range without(s, runnable) {
					c.add(disk, part, read.ID, sleep.ID, block.ID)
				}
			}
		}
		if !linked {
			unlinked = true
		}
	}
	// Ambiguous block ownership invalidates this request's I/O chain.
	if ambiguous {
		delete(c, disk)
	}
	if unlinked {
		delete(c, rule{"syscall.slow.v1", "slow_syscall", "pread64"})
	}
	return c, unlinked
}

func (r Report) reject(code string) Report { r.Reasons = []string{code}; return r }

func Decide(f Facts) Report {
	r := Report{Facts: f, Status: "insufficient_evidence", EvidenceIDs: []string{}, Reasons: []string{}}
	if code := ValidateHeader(f); code != "" {
		return r.reject(code)
	}
	if !f.Window.valid() || (f.Ruleset == Ruleset && f.Window.duration() != 10_000_000) {
		return r.reject("invalid_window")
	}
	if f.Ruleset == WindowRuleset && f.TargetExited {
		return r.reject("target_exited")
	}
	if f.Ruleset == WindowRuleset && f.Victim.TID == nil && f.Victim.TGID != nil && *f.Victim.TGID > 0 {
		if code := qualityReason(f); code != "" {
			return r.reject(code)
		}
		return r.reject("process_overview")
	}
	if f.Victim.TID == nil || *f.Victim.TID == 0 {
		return r.reject("unknown_victim")
	}
	if code := qualityReason(f); code != "" {
		return r.reject(code)
	}
	var base *Evidence
	var requests, timing []Evidence
	seen := map[string]bool{}
	for i := range f.Evidence {
		e := &f.Evidence[i]
		if e.ID == "" || seen[e.ID] {
			return r.reject("invalid_evidence")
		}
		seen[e.ID] = true
		switch e.Metric {
		case Baseline:
			if owned(f.Victim, e.Object) {
				if base != nil || e.Value <= 0 || e.Unit != "us" || e.Samples < 100 || !e.Window.valid() || e.Window.intersect(f.Window).valid() {
					return r.reject("invalid_baseline")
				}
				base = e
			}
			continue
		case Request, WakeWait, PreemptWait, CPURun, Pread, Sleep, Block, Unlinked, Reclaim, Futex:
		default:
			if !strings.HasPrefix(e.Metric, SyscallPrefix) {
				continue
			}
		}
		if e.Metric != CPURun && !owned(f.Victim, e.Object) {
			continue
		}
		if !e.Window.valid() || e.Unit != "us" || e.Samples != 1 || e.Value != e.Window.duration() || len(e.Sources) == 0 {
			return r.reject("invalid_evidence")
		}
		if e.Metric == Request {
			if e.Window.EndUS > f.Window.StartUS && e.Window.EndUS <= f.Window.EndUS {
				requests = append(requests, *e)
			}
		} else {
			if f.Window.intersect(e.Window).valid() {
				timing = append(timing, *e)
			}
		}
	}
	if f.Ruleset == WindowRuleset {
		return decideWindow(r, timing)
	}
	n := len(requests)
	if n < 100 {
		return r.reject("too_few_requests")
	}
	if base == nil {
		return r.reject("missing_baseline")
	}
	sort.Slice(requests, func(i, j int) bool { return requests[i].Window.StartUS < requests[j].Window.StartUS })
	for i := 1; i < n; i++ {
		if requests[i].Window.StartUS < requests[i-1].Window.EndUS {
			return r.reject("overlapping_requests")
		}
	}
	sort.Slice(requests, func(i, j int) bool { return requests[i].Value < requests[j].Value })
	// Strict crossing, expressed by subtraction to avoid overflowing 2*baseline.
	slow := func(e Evidence) bool { delta := e.Value - base.Value; return delta > base.Value && delta > 1000 }
	if !slow(requests[n-1-n/100]) {
		r.Status = "normal"
		return r
	}
	first := sort.Search(n, func(i int) bool { return slow(requests[i]) })
	if n-first < 5 {
		return r.reject("too_few_slow_requests")
	}

	type support struct {
		count int
		ids   map[string]bool
	}
	totals := map[rule]*support{}
	unlinked := false
	for _, req := range requests[first:] {
		c, gap := requestChains(req, timing, f.Victim)
		unlinked = unlinked || gap
		excess := req.Value - base.Value
		minimum := excess/2 + excess%2
		c.independentDurations(0)
		for rule, chain := range c {
			us := spanDuration(chain.spans)
			if us < minimum {
				continue
			}
			if totals[rule] == nil {
				totals[rule] = &support{ids: map[string]bool{base.ID: true}}
			}
			t := totals[rule]
			t.count++
			t.ids[req.ID] = true
			for id := range chain.ids {
				t.ids[id] = true
			}
		}
	}
	ids := map[string]bool{}
	var specific, generic []rule
	for rule, t := range totals {
		if t.count < (n-first)-(n-first)/5 {
			continue
		}
		for id := range t.ids {
			ids[id] = true
		}
		if rule.cause == "slow_syscall" {
			generic = append(generic, rule)
		} else {
			specific = append(specific, rule)
		}
	}
	winners := specific
	if len(winners) == 0 {
		winners = generic
	} else if len(specific) == 1 && specific[0] == cpu {
		// A supported syscall remains a candidate absent I/O, reclaim or futex.
		winners = append(winners, generic...)
	}
	for id := range ids {
		r.EvidenceIDs = append(r.EvidenceIDs, id)
	}
	sort.Strings(r.EvidenceIDs)
	switch len(winners) {
	case 0:
		if unlinked {
			return r.reject("unlinked_io")
		}
		return r.reject("insufficient_coverage")
	case 1:
		w := winners[0]
		r.Status = "attributed"
		r.RuleID = &w.id
		r.SuspectedCause = &w.cause
		return r
	default:
		return r.reject("multiple_supported_causes")
	}
}
