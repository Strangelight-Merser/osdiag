package diagnose

import (
	"fmt"
	"strconv"
	"strings"
)

func cell(s string) string {
	return strings.NewReplacer("\\", "\\\\", "|", "\\|", "\r", " ", "\n", " ", "<", "&lt;", ">", "&gt;").Replace(s)
}
func object(o Object) string {
	var fields []string
	if o.TGID != nil {
		fields = append(fields, fmt.Sprintf("TGID=%d", *o.TGID))
	}
	if o.TID != nil {
		fields = append(fields, fmt.Sprintf("TID=%d", *o.TID))
	}
	if o.CPU != nil {
		fields = append(fields, fmt.Sprintf("CPU=%d", *o.CPU))
	}
	if o.Device != "" {
		fields = append(fields, "device="+cell(o.Device))
	}
	return strings.Join(fields, " ")
}
func counter(v *uint64) string {
	if v == nil {
		return "null"
	}
	return strconv.FormatUint(*v, 10)
}

func RenderMarkdown(r Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 系统诊断报告\n\n窗口 [%d, %d) µs · 受害者 %s · 来源 %s · 规则集 %s\n\n判定状态 %s\n", r.Window.StartUS, r.Window.EndUS, object(r.Victim), cell(r.Origin), cell(r.Ruleset), cell(r.Status))
	if r.SuspectedCause != nil {
		fmt.Fprintf(&b, "\n疑似原因 %s\n", cell(*r.SuspectedCause))
	}
	if r.SuspectedCause != nil && *r.SuspectedCause == throttle.cause {
		b.WriteString("\n受害线程就绪等待期间，其所在 CPU 上的 cgroup 或祖先 cgroup 已耗尽 CPU 配额。\n")
	}
	if r.RuleID != nil {
		fmt.Fprintf(&b, "\n归因规则 %s\n", cell(*r.RuleID))
	}
	if len(r.Reasons) > 0 {
		fmt.Fprintf(&b, "\n原因码 %s\n", cell(strings.Join(r.Reasons, ", ")))
	}
	b.WriteString("\n## 引用证据\n\n| ID | 对象 | 关联对象 | 区间 µs | 指标 | 值 | 样本 | 来源 |\n|---|---|---|---|---|---|---|---|\n")
	cited := map[string]bool{}
	for _, id := range r.EvidenceIDs {
		cited[id] = true
	}
	for _, e := range r.Evidence {
		if !cited[e.ID] {
			continue
		}
		peer := ""
		if e.Peer != nil {
			peer = object(*e.Peer)
		}
		fmt.Fprintf(&b, "| %s | %s | %s | [%d, %d) | %s | %d %s | %d | %s |\n", cell(e.ID), object(e.Object), peer, e.Window.StartUS, e.Window.EndUS, cell(e.Metric), e.Value, cell(e.Unit), e.Samples, cell(strings.Join(e.Sources, ", ")))
	}
	b.WriteString("\n## 数据质量\n\n| 范围 | 状态 | lost_events | map_full | missing_pair | 原因 |\n|---|---|---|---|---|---|\n")
	for _, q := range r.DataQuality {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", cell(q.Scope), cell(q.Status), counter(q.LostEvents), counter(q.MapFull), counter(q.MissingPair), cell(strings.Join(q.Reasons, ", ")))
	}
	return b.String()
}
