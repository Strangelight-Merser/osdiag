package diagnose

import (
	"math"
	"sort"
)

// cost is the smallest number of occupied microseconds whose removal
// would put this request (or the entire external window) below its threshold.
type cpuSupport struct {
	occupancy *chain
	cost      int64
}

func addBudget(a, b int64) int64 { return a + min(b, math.MaxInt64-a) }

// Requests are serial. Spend the shared budget on the cheapest supports first.
// Per-core clipping excludes requests with too little occupancy on exposed CPUs.
// Pooling the remaining budgets across eligible requests is a conservative bound
// when the target migrates.
func canOverturn(support []cpuSupport, required int, quota int64, irq map[uint32]int64) bool {
	budget := quota
	for _, us := range irq {
		budget = addBudget(budget, us)
	}
	var costs []int64
	for _, s := range support {
		available := quota
		for core, spans := range s.occupancy.cores {
			if us := irq[core]; us > 0 {
				available = addBudget(available, min(us, spanDuration(union(spans))))
			}
		}
		if available >= s.cost {
			costs = append(costs, s.cost)
		}
	}
	sort.Slice(costs, func(i, j int) bool { return costs[i] < costs[j] })
	remaining := len(support)
	for _, cost := range costs {
		if budget < cost {
			break
		}
		budget -= cost
		remaining--
		if remaining < required {
			return true
		}
	}
	return false
}

func guardCPU(r Report, support []cpuSupport, required int) Report {
	reject := func(reason string, ids ...string) Report {
		r.SuspectedCause, r.RuleID = nil, nil
		r.Status = "insufficient_evidence"
		r.EvidenceIDs = append(r.EvidenceIDs, ids...)
		sort.Strings(r.EvidenceIDs)
		return r.reject(reason)
	}
	unverified := func(scope string, ids ...string) Report {
		r.RejectionScopes = []string{scope}
		return reject(scope+"_unverified", ids...)
	}
	cores := map[uint32]bool{}
	for _, s := range support {
		for core := range s.occupancy.cores {
			cores[core] = true
		}
	}
	// qualityReason has already verified the exact stream and its cgroup hierarchy.
	exact := hasExactThrottle(r.Facts)
	var quota int64
	irq := map[uint32]int64{}
	var quotaIDs, irqIDs []string
	high := false
	hasIRQTime := false
	for _, e := range r.Evidence {
		if e.Metric == IRQTime {
			hasIRQTime = true
		}
		switch {
		case !exact && e.Metric == CgroupThrottled && owned(r.Victim, e.Object):
			quota = addBudget(quota, e.Value)
			quotaIDs = append(quotaIDs, e.ID)
		case e.Metric == IRQTime && cores[*e.Object.CPU] && (e.Value > 0 || e.TickUS > 0):
			// Each of the three cumulative counters is truncated separately.
			upper := addBudget(e.Value, 3*e.TickUS)
			irq[*e.Object.CPU] = addBudget(irq[*e.Object.CPU], upper)
			irqIDs = append(irqIDs, e.ID)
		case e.Metric == CPUExposure && cores[*e.Object.CPU] && e.Value >= 100:
			high = true
			irqIDs = append(irqIDs, e.ID)
		}
	}
	if hasIRQTime {
		found := false
		for _, q := range r.DataQuality {
			if q.Scope == "cpu_accounting" {
				found = true
				if r.Origin == "kernel_run" && q.CounterReads == nil {
					return unverified(q.Scope)
				}
			}
		}
		if !found {
			return unverified("cpu_accounting")
		}
	}
	if quota > 0 && canOverturn(support, required, quota, nil) {
		return reject("cgroup_quota_confounded", quotaIDs...)
	}
	if high || (len(irq) > 0 && canOverturn(support, required, 0, irq)) {
		return reject("irq_steal_confounded", irqIDs...)
	}
	if quota > 0 && len(irq) > 0 && canOverturn(support, required, quota, irq) {
		return reject("cgroup_quota_confounded", append(quotaIDs, irqIDs...)...)
	}
	// A difference bounds the interval between the end of the previous read
	// and the start of the current read. Charge both uncovered edges in full.
	var quotaGap, irqGap int64
	for _, q := range r.DataQuality {
		if q.Scope == "cgroup" && exact {
			continue
		}
		if q.CounterReads == nil {
			if r.Origin == "kernel_run" && (q.Scope == "cpu_accounting" || q.Scope == "cgroup") {
				return unverified(q.Scope)
			}
			continue
		}
		gap := q.CounterReads.uncovered(r.Window)
		switch q.Scope {
		case "cgroup":
			quotaGap = gap
		case "cpu_accounting":
			irqGap = gap
		}
	}
	if irqGap > 0 {
		for core := range cores {
			irq[core] = addBudget(irq[core], irqGap)
		}
		if canOverturn(support, required, quota, irq) {
			return unverified("cpu_accounting", append(quotaIDs, irqIDs...)...)
		}
	}
	if quotaGap > 0 && canOverturn(support, required, addBudget(quota, quotaGap), irq) {
		return unverified("cgroup", append(quotaIDs, irqIDs...)...)
	}
	for _, q := range r.DataQuality {
		if (q.Scope == "cgroup" || q.Scope == "cpu_accounting") && q.Status != "ok" {
			return unverified(q.Scope)
		}
	}
	return r
}
