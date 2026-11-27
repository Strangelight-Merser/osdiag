package diagnose

import "sort"

// An interval between switches establishes scheduler occupancy. The CPU may
// have spent a significant fraction of that window servicing interrupts or
// waiting for its vCPU. Only reject when the affected CPU supports the verdict.
func guardCPU(r Report) Report {
	if r.Status != "attributed" || r.RuleID == nil || *r.RuleID != cpu.id {
		return r
	}
	reason := ""
	for _, q := range r.DataQuality {
		if (q.Scope == "cgroup" || q.Scope == "cpu_accounting") && q.Status != "ok" {
			reason = q.Scope + "_unverified"
		}
	}
	ids := make(map[string]bool, len(r.EvidenceIDs))
	for _, id := range r.EvidenceIDs {
		ids[id] = true
	}
	cores := map[uint32]bool{}
	for _, e := range r.Evidence {
		if ids[e.ID] && e.Metric == CPURun && e.Object.CPU != nil {
			cores[*e.Object.CPU] = true
		}
	}
	for _, e := range r.Evidence {
		if e.Metric == CPUExposure && e.Value >= 100 && cores[*e.Object.CPU] {
			r.EvidenceIDs = append(r.EvidenceIDs, e.ID)
			reason = CPUExposure
		}
	}
	if reason == "" {
		return r
	}
	r.SuspectedCause, r.RuleID = nil, nil
	r.Status = "insufficient_evidence"
	sort.Strings(r.EvidenceIDs)
	return r.reject(reason)
}
