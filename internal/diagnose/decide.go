package diagnose

import (
	"slices"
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
	case metric == CFSThrottleSpan:
		return "cfs_throttle"
	case metric == CgroupThrottled:
		return "cgroup"
	case metric == Reclaim:
		return "reclaim"
	case metric == Futex:
		return "futex"
	case strings.HasPrefix(metric, SyscallPrefix):
		return "syscall"
	}
	return ""
}

func hasExactThrottle(f Facts) bool {
	return slices.ContainsFunc(f.DataQuality, func(q Quality) bool { return q.Scope == "cfs_throttle" })
}

func qualityReason(f Facts) (reason string, scopes []string) {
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
	// Preserve the first rejection reason, collecting every required scope
	// that independently satisfies that same condition.
	record := func(code, scope string) {
		if reason == "" {
			reason = code
		}
		if reason == code && scope != "" {
			scopes = append(scopes, scope)
		}
	}
	// Exact spans are filtered at attachment using the victim's cgroup ancestry.
	// Their presence and absence are meaningful only for that same hierarchy.
	exact := hasExactThrottle(f)
	if exact {
		required["cgroup"] = true
	}
	seen := map[string]bool{}
	for _, q := range f.DataQuality {
		// Older recordings have no W2 scopes. When an active probe lost
		// its only event, its quality still matters even without evidence.
		switch q.Scope {
		case "syscall", "futex", "reclaim", "collector", "cfs_throttle":
			required[q.Scope] = true
		}
		if !required[q.Scope] {
			continue
		}
		if seen[q.Scope] {
			record("invalid_data_quality", "")
		}
		seen[q.Scope] = true
		if q.Scope == "block" && q.ReadErr != nil && *q.ReadErr > 0 {
			record("block_read_err", "")
		}
		if exact && q.Scope == "cgroup" && q.Status != "ok" {
			record("cgroup_unverified", q.Scope)
		} else if q.Status != "ok" && q.Status != "partial" {
			record("quality_unavailable", q.Scope)
		}
		if q.LateEvents != nil && *q.LateEvents > 0 {
			record("late_events", q.Scope)
		}
		if q.MapFull != nil && *q.MapFull > 0 {
			record("map_full", q.Scope)
		}
		if q.MissingPair != nil && *q.MissingPair > 0 {
			record("missing_pair", q.Scope)
		}
		if q.LostEvents != nil && *q.LostEvents > 0 {
			record("lost_events", q.Scope)
		}
		if q.Scope == "cfs_throttle" && (q.Status != "ok" || q.LostEvents == nil || q.MapFull == nil || q.MissingPair == nil || q.LateEvents == nil) {
			record("quality_unavailable", q.Scope)
		}
	}
	if exact && !seen["cgroup"] {
		record("cgroup_unverified", "cgroup")
	}
	for scope := range required {
		if !seen[scope] {
			record("quality_unavailable", scope)
		}
	}
	sort.Strings(scopes)
	return reason, slices.Compact(scopes)
}

type rule struct{ id, cause, detail string }

const CFSThrottleSpan = "cfs_throttle_span"
const CgroupThrottled = "cgroup_throttled"
const CPUExposure = "cpu_irq_steal_exposure"

const IRQTime = "cpu_irq_steal_us"

var cpu = rule{"cpu.same_core.v1", "cpu_contention", ""}
var throttle = rule{"cpu.cfs_throttle.v1", "cgroup_throttle", ""}
var disk = rule{"io.sync_read.v1", "block_io", ""}
var reclaim = rule{"memory.direct_reclaim.v1", Reclaim, ""}
var futex = rule{"futex.wait.v1", "futex_wait", ""}

type chain struct {
	longCalls []Span
	spans     []Span
	ids       map[string]bool
	cores     map[uint32][]Span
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

func requestChains(req Evidence, all []Evidence, v Object, specificMinimum int64) (chains, bool) {
	c := chains{}
	var waits, reads, sleeps, blocks []Evidence
	runs := map[uint32][]Evidence{}
	throttles := map[uint32][]Evidence{}
	var runnable, linkedReads []Span
	var syscalls []Evidence
	ambiguous := false
	for _, e := range all {
		s := req.Window.intersect(e.Window)
		if !s.valid() {
			continue
		}
		if e.Metric == CPURun {
			if e.Object.CPU != nil && e.Object.TID != nil && *e.Object.TID != 0 && !same(e.Object.TID, v.TID) {
				core := *e.Object.CPU
				runs[core] = append(runs[core], e)
			}
			continue
		}
		switch e.Metric {
		case CFSThrottleSpan:
			core := *e.Object.CPU
			throttles[core] = append(throttles[core], e)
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
			if strings.HasPrefix(e.Metric, SyscallPrefix) && len(e.Metric) > len(SyscallPrefix) {
				syscalls = append(syscalls, e)
			}
		}
	}
	for _, w := range waits {
		if w.Object.CPU == nil {
			continue
		}
		core := *w.Object.CPU
		wait := req.Window.intersect(w.Window)
		var frozen []Span
		for _, t := range throttles[core] {
			if s := wait.intersect(t.Window); s.valid() {
				c.add(throttle, s, w.ID, t.ID)
				frozen = append(frozen, s)
			}
		}
		for _, eligible := range without(wait, union(frozen)) {
			for _, run := range runs[core] {
				s := eligible.intersect(run.Window)
				if !s.valid() {
					continue
				}
				c.add(cpu, s, w.ID, run.ID)
				if c[cpu].cores == nil {
					c[cpu].cores = map[uint32][]Span{}
				}
				c[cpu].cores[core] = append(c[cpu].cores[core], s)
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
					linkedReads = append(linkedReads, read.Window)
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
	// Keep each syscall ID associated with its own residual interval. A
	// completely explained wrapper cannot contribute an ID to another call.
	var explained []Span
	for r, chain := range c {
		chain.spans = union(chain.spans)
		if r != cpu && r != throttle && spanDuration(chain.spans) < specificMinimum {
			continue
		}
		explained = append(explained, chain.spans...)
	}
	explained = append(explained, runnable...)
	explained = union(explained)
	linkedReads = union(linkedReads)
	for _, call := range syscalls {
		name := strings.TrimPrefix(call.Metric, SyscallPrefix)
		if name == "pread64" && unlinked {
			continue
		}
		for _, part := range without(req.Window.intersect(call.Window), explained) {
			parts := []Span{part}
			if name == "pread64" && specificMinimum == 0 {
				// The paired read and the generic pread trace the same call.
				parts = without(part, linkedReads)
			}
			for _, residual := range parts {
				r := rule{"syscall.slow.v1", "slow_syscall", name}
				c.add(r, residual, call.ID)
				if call.Window.duration() >= 10000 {
					c[r].longCalls = append(c[r].longCalls, residual)
				}
			}
		}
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
		if code, scopes := qualityReason(f); code != "" {
			r.RejectionScopes = scopes
			return r.reject(code)
		}
		return r.reject("process_overview")
	}
	if f.Victim.TID == nil || *f.Victim.TID == 0 {
		return r.reject("unknown_victim")
	}
	if code, scopes := qualityReason(f); code != "" {
		r.RejectionScopes = scopes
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
		case CgroupThrottled:
			if owned(f.Victim, e.Object) {
				if e.Window != f.Window || e.Value <= 0 || e.Unit != "us" || e.Samples != 1 || len(e.Sources) == 0 {
					return r.reject("invalid_evidence")
				}
			}
			continue
		case IRQTime:
			if (e.TickUS != 0 && e.TickUS != 10000) || e.Window != f.Window || e.Value < 0 || e.Unit != "us" || e.Object.CPU == nil || e.Samples != 1 || len(e.Sources) == 0 {
				return r.reject("invalid_evidence")
			}
			continue
		case CPUExposure:
			if e.Window != f.Window || e.Value < 0 || e.Value > 1000 || e.Unit != "permille" || e.Object.CPU == nil || e.Samples != 1 || len(e.Sources) == 0 {
				return r.reject("invalid_evidence")
			}
			continue
		case Baseline:
			if owned(f.Victim, e.Object) {
				if base != nil || e.Value <= 0 || e.Unit != "us" || e.Samples < 100 || !e.Window.valid() || e.Window.intersect(f.Window).valid() {
					return r.reject("invalid_baseline")
				}
				base = e
			}
			continue
		case CFSThrottleSpan:
			if owned(f.Victim, e.Object) && e.Object.CPU == nil {
				return r.reject("invalid_evidence")
			}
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
	var occupancy []cpuSupport
	unlinked := false
	for _, req := range requests[first:] {
		c, gap := requestChains(req, timing, f.Victim, 0)
		unlinked = unlinked || gap
		excess := req.Value - base.Value
		minimum := excess/2 + excess%2

		for rule, chain := range c {
			us := spanDuration(union(chain.spans))
			if us < minimum {
				continue
			}
			if totals[rule] == nil {
				totals[rule] = &support{ids: map[string]bool{base.ID: true}}
			}
			t := totals[rule]
			t.count++
			if rule == cpu {
				occupancy = append(occupancy, cpuSupport{chain, us - minimum + 1})
			}
			t.ids[req.ID] = true
			for id := range chain.ids {
				t.ids[id] = true
			}
		}
	}
	ids := map[string]bool{}
	var winners []rule
	for rule, t := range totals {
		if t.count >= (n-first)-(n-first)/5 {
			winners = append(winners, rule)
		}
	}
	for _, winner := range winners {
		for id := range totals[winner].ids {
			ids[id] = true
		}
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
		if w == cpu {
			return guardCPU(r, occupancy, (n-first)-(n-first)/5)
		}
		return r
	default:
		return r.reject("multiple_supported_causes")
	}
}
