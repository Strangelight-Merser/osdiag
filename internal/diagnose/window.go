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

// A completed chain must explain >=20% of elapsed wall time and >=10ms.
// For window.v1 slow_syscall, individual syscalls shorter than 10ms are excluded
// so high-frequency sub-10ms pacing sleeps do not masquerade as slow syscalls.
// Windows with no qualifying chain do not establish healthy application latency.
func decideWindow(r Report, timing []Evidence) Report {
	duration := r.Window.duration()
	minimum := max(int64(10000), 1+(duration-1)/5)
	filtered := make([]Evidence, 0, len(timing))
	for _, e := range timing {
		if strings.HasPrefix(e.Metric, SyscallPrefix) && e.Window.duration() < 10_000 {
			continue
		}
		filtered = append(filtered, e)
	}
	c, gap := requestChains(Evidence{Window: r.Window}, filtered, r.Victim, minimum)
	var winners []rule
	for rule, chain := range c {
		us := spanDuration(union(chain.spans))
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
		if w == cpu {
			return guardCPU(r, []cpuSupport{{c[w], spanDuration(union(c[w].spans)) - minimum + 1}}, 1)
		}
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
