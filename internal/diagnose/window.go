package diagnose

import (
	"fmt"
	"sort"
	"strings"
)

const WindowRuleset = "window.v1"

// WindowDuration is the union of proven, in-window intervals for one cause.
type WindowDuration struct {
	RuleID     string  `json:"rule_id"`
	Syscall    string  `json:"syscall,omitempty"`
	DurationUS int64   `json:"duration_us"`
	Share      float64 `json:"share"`
}

// Always exclude proven runnable time. In thread windows also exclude time
// already explained by a qualifying specific cause elsewhere in this window.
func (c chains) independentDurations(specificMinimum int64) {
	var explained []Span
	for rule, chain := range c {
		chain.spans = union(chain.spans)
		if rule == cpu || (specificMinimum > 0 && rule.cause != "slow_syscall" && spanDuration(chain.spans) >= specificMinimum) {
			explained = append(explained, chain.spans...)
		}
	}
	if len(explained) == 0 {
		return
	}
	explained = union(explained)
	for rule, chain := range c {
		if rule.cause != "slow_syscall" {
			continue
		}
		var independent []Span
		for _, span := range chain.spans {
			independent = append(independent, without(span, explained)...)
		}
		chain.spans = independent
	}
}

// A completed chain must explain >=20% of elapsed wall time and >=10ms.
// Windows with no qualifying chain do not establish healthy application latency.
func decideWindow(r Report, timing []Evidence) Report {
	c, gap := requestChains(Evidence{Window: r.Window}, timing, r.Victim)
	duration := r.Window.duration()
	minimum := max(int64(10000), 1+(duration-1)/5)
	c.independentDurations(minimum)
	var winners []rule
	for rule, chain := range c {
		us := spanDuration(chain.spans)
		r.WindowDurations = append(r.WindowDurations, WindowDuration{rule.id, rule.detail, us, float64(us) / float64(duration)})
		if us < minimum {
			continue
		}
		winners = append(winners, rule)
	}
	sort.Slice(r.WindowDurations, func(i, j int) bool {
		a, b := r.WindowDurations[i], r.WindowDurations[j]
		if a.RuleID == b.RuleID {
			return a.Syscall < b.Syscall
		}
		return a.RuleID < b.RuleID
	})
	ids := map[string]bool{}
	for _, w := range winners {
		for id := range c[w].ids {
			ids[id] = true
		}
	}
	for id := range ids {
		r.EvidenceIDs = append(r.EvidenceIDs, id)
	}
	sort.Strings(r.EvidenceIDs)
	switch len(winners) {
	case 0:
		if gap {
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

func RenderWindowText(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%d, %d) µs %s  %s", r.Window.StartUS, r.Window.EndUS, object(r.Victim), r.Status)
	if r.RuleID != nil {
		fmt.Fprintf(&b, "  %s", *r.RuleID)
	}
	for _, reason := range r.Reasons {
		fmt.Fprintf(&b, "  %s", reason)
	}
	if r.Scheduling != nil {
		fmt.Fprintf(&b, "  switches=%d", r.Scheduling.Switches)
		for _, t := range r.Scheduling.Top {
			fmt.Fprintf(&b, "  tid[%d]=%d", t.TID, t.Count)
		}
	}
	for _, d := range r.WindowDurations {
		name := d.RuleID
		if d.Syscall != "" {
			name += "(" + d.Syscall + ")"
		}
		fmt.Fprintf(&b, "  %s=%dµs (%.1f%%)", name, d.DurationUS, 100*d.Share)
	}
	b.WriteByte('\n')
	return b.String()
}
