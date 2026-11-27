package explain

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"osdiag/internal/diagnose"
)

// Explanation is a read-only teaching and diagnostic walkthrough derived strictly
// from an already-locked diagnose.Report. It never alters Status, RuleID, or SuspectedCause.
type Explanation struct {
	Mode          string   `json:"mode"` // "offline_template" or "llm_readonly"
	Status        string   `json:"status"`
	RuleID        string   `json:"rule_id,omitempty"`
	Cause         string   `json:"suspected_cause,omitempty"`
	ThreadState   string   `json:"thread_state"`
	EvidenceStory string   `json:"evidence_story"`
	CounterCheck  string   `json:"counter_check"`
	CitedIDs      []string `json:"cited_ids"`
	FallbackNote  string   `json:"fallback_note,omitempty"`
}

// Offline generates a deterministic three-part OS teaching explanation from a locked Report.
func Offline(r diagnose.Report) Explanation {
	evMap := make(map[string]diagnose.Evidence, len(r.Evidence))
	for _, e := range r.Evidence {
		evMap[e.ID] = e
	}
	cited := pickCited(r, evMap, 6)
	exp := Explanation{
		Mode:     "offline_template",
		Status:   r.Status,
		CitedIDs: cited,
	}
	if r.RuleID != nil {
		exp.RuleID = *r.RuleID
	}
	if r.SuspectedCause != nil {
		exp.Cause = *r.SuspectedCause
	}

	victimStr := formatObj(r.Victim)
	if r.Status == "normal" {
		exp.ThreadState = fmt.Sprintf("目标线程（%s）在当前观测窗口内未越过慢请求阈值，处于正常服务状态。", victimStr)
		exp.EvidenceStory = "请求 P99 处于同机无干扰基线范围内，且关键内核采集域质量均正常。"
		exp.CounterCheck = "可在同一逻辑 CPU 上施加忙循环干扰，或在同一专用设备上施加同步读压力，观察 P99 与对应内核等待链是否同步上升。"
		return exp
	}
	if r.Status != "attributed" {
		reasons := strings.Join(r.Reasons, ", ")
		if reasons == "" {
			reasons = "insufficient_evidence"
		}
		exp.ThreadState = fmt.Sprintf("目标线程（%s）无法由单一确定性内核证据链归因，系统主动降级为拒判（原因码：%s）。", victimStr, reasons)
		exp.EvidenceStory = describeReject(r.Reasons, cited)
		exp.CounterCheck = "检查 data_quality 中是否有丢事件、满表或配对缺失；若是多因叠加（multiple_supported_causes），每次只保留一个干扰变量重跑即可分离根因。"
		return exp
	}

	switch exp.Cause {
	case "cpu_contention":
		peers := summarizePeers(r.EvidenceIDs, evMap)
		exp.ThreadState = fmt.Sprintf("目标线程（%s）处于可运行（TASK_RUNNING / runnable）队列中等待调度，未能及时获得 CPU 时间片。", victimStr)
		exp.EvidenceStory = fmt.Sprintf("慢请求窗口内观测到显著的 runnable 等待，且与同核非 idle 竞争线程（%s）的运行片段在微秒级高度重叠；典型引用证据：%s。", peers, formatCitations(cited))
		exp.CounterCheck = "将竞争线程绑定到相邻空闲 CPU 核心（只改亲和性不减 CPU 负载），目标核竞争交集应降至 0 µs 且服务 P99 恢复基线。"
	case "block_io":
		devs := summarizeDevices(r.EvidenceIDs, evMap)
		exp.ThreadState = fmt.Sprintf("目标线程（%s）在同步读系统调用 pread64 内进入阻塞睡眠（off-CPU），等待底层块设备完成数据读取。", victimStr)
		exp.EvidenceStory = fmt.Sprintf("剔除唤醒后等待 CPU 的 runnable 区间后，读内睡眠与设备（%s）上完整配对的 block_rq_issue → block_rq_complete 高度重合；典型引用证据：%s。", devs, formatCitations(cited))
		exp.CounterCheck = "去掉 O_DIRECT 让读取命中 Linux 页缓存，或移除同设备 I/O 压力，目标块请求延迟应消失，验证慢段确实位于块设备层而非计算阶段。"
	case "futex_wait":
		exp.ThreadState = fmt.Sprintf("目标线程（%s）在执行等待型 futex 系统调用后真正进入睡眠阻塞（已排除立即返回的 EAGAIN），等待锁或条件变量唤醒。", victimStr)
		exp.EvidenceStory = fmt.Sprintf("内核记录到成对的 futex 睡眠区间覆盖了慢请求主要超额耗时（无持锁者所有权证据时绝不凭空点名持锁者）；典型引用证据：%s。", formatCitations(cited))
		exp.CounterCheck = "缩短临界区持锁时间或减少争用线程数，futex 睡眠区间应同步缩短；若改为无竞争快速路径，仅出现 EAGAIN 不应触发本规则。"
	case "slow_syscall":
		calls := summarizeSyscalls(r.EvidenceIDs, evMap)
		exp.ThreadState = fmt.Sprintf("目标线程（%s）在内核系统调用（%s）中持续停留，且扣除同核 CPU 排队后独立耗时仍构成主要瓶颈。", victimStr, calls)
		exp.EvidenceStory = fmt.Sprintf("按架构 syscall 表解析的 enter → exit 独立区间覆盖了慢请求超额耗时，且无更下层的块 I/O、回收或 futex 归因；典型引用证据：%s。", formatCitations(cited))
		exp.CounterCheck = "替换或消除该慢系统调用路径，观察独立 syscall 区间与请求 P99 是否同步回落。"
	case "direct_reclaim":
		exp.ThreadState = fmt.Sprintf("目标线程（%s）在内存分配路径被迫同步进入内核页回收（direct reclaim / memcg reclaim），执行被阻塞直至释放出可用页面。", victimStr)
		exp.EvidenceStory = fmt.Sprintf("目标 TID 自身的回收 begin → end 区间直接覆盖了慢请求超额耗时（缺页次数仅作背景参考）；典型引用证据：%s。", formatCitations(cited))
		exp.CounterCheck = "放宽目标 cgroup 的 memory.high / memory.max 上限或释放匿名/缓存内存压力，目标直接回收区间应归零。"
	default:
		exp.ThreadState = fmt.Sprintf("目标线程（%s）命中规则 %s。", victimStr, exp.RuleID)
		exp.EvidenceStory = fmt.Sprintf("依据锁定证据链：%s。", formatCitations(cited))
		exp.CounterCheck = "通过单变量对照实验移除对应资源压力后重跑验证。"
	}
	return exp
}

func RenderMarkdown(e Explanation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## 教学与诊断原理解释（%s）\n\n", e.Mode)
	fmt.Fprintf(&b, "- **判定状态**：`%s`", e.Status)
	if e.Cause != "" {
		fmt.Fprintf(&b, " · **疑似根因**：`%s`", e.Cause)
	}
	if e.RuleID != "" {
		fmt.Fprintf(&b, " · **规则**：`%s`", e.RuleID)
	}
	b.WriteString("\n")
	if e.FallbackNote != "" {
		fmt.Fprintf(&b, "- **降级说明**：%s\n", e.FallbackNote)
	}
	fmt.Fprintf(&b, "\n1. **线程状态**：%s\n", e.ThreadState)
	fmt.Fprintf(&b, "2. **证据支撑**：%s\n", e.EvidenceStory)
	fmt.Fprintf(&b, "3. **对照验证**：%s\n", e.CounterCheck)
	if len(e.CitedIDs) > 0 {
		fmt.Fprintf(&b, "\n引用证据 ID：%s\n", formatCitations(e.CitedIDs))
	}
	return b.String()
}

// CompatibleConfig configures an optional OpenAI-compatible read-only explanation call.
type CompatibleConfig struct {
	Endpoint string
	APIKey   string
	Model    string
	Timeout  time.Duration
}

// ExplainWithCompatible calls an optional OpenAI-compatible endpoint using ONLY locked
// summary facts and validates all returned evidence IDs. Any error or invalid citation
// transparently falls back to Offline(r).
func ExplainWithCompatible(ctx context.Context, r diagnose.Report, cfg CompatibleConfig) Explanation {
	base := Offline(r)
	if cfg.Endpoint == "" || cfg.Model == "" {
		base.FallbackNote = "未配置远端模型端点，已使用离线确定性模板。"
		return base
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 12 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Build minimal read-only summary (no raw stack addresses, no host paths, no secrets).
	validIDs := make(map[string]bool, len(r.EvidenceIDs))
	for _, id := range r.EvidenceIDs {
		validIDs[id] = true
	}
	type briefEv struct {
		ID     string `json:"id"`
		Metric string `json:"metric"`
		Value  int64  `json:"value"`
		Unit   string `json:"unit"`
	}
	var citedBrief []briefEv
	for _, e := range r.Evidence {
		if validIDs[e.ID] && len(citedBrief) < 12 {
			citedBrief = append(citedBrief, briefEv{ID: e.ID, Metric: e.Metric, Value: e.Value, Unit: e.Unit})
		}
	}
	summaryPayload, _ := json.Marshal(map[string]any{
		"status":          r.Status,
		"suspected_cause": r.SuspectedCause,
		"rule_id":         r.RuleID,
		"reasons":         r.Reasons,
		"evidence":        citedBrief,
		"data_quality":    r.DataQuality,
	})

	body := map[string]any{
		"model": cfg.Model,
		"messages": []map[string]string{
			{
				"role": "system",
				"content": "你是操作系统教学助手。仅根据给定的已锁定诊断 JSON 生成严格 JSON 对象 " +
					"{\"thread_state\":\"...\",\"evidence_story\":\"...\",\"counter_check\":\"...\",\"cited_ids\":[\"...\"]}。" +
					"严禁修改或重新判定 status/rule_id/suspected_cause，cited_ids 必须全部来自输入 evidence 的 id。",
			},
			{"role": "user", "content": string(summaryPayload)},
		},
		"temperature": 0.1,
	}
	rawBody, _ := json.Marshal(body)
	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.Endpoint, bytes.NewReader(rawBody))
	if err != nil {
		base.FallbackNote = "远端请求构造失败，已回退离线解释。"
		return base
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if cfg.APIKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+cfg.APIKey)
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(httpReq)
	if err != nil {
		base.FallbackNote = "远端模型调用失败，已回退离线解释。"
		return base
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		base.FallbackNote = fmt.Sprintf("远端模型返回 HTTP %d，已回退离线解释。", resp.StatusCode)
		return base
	}
	var completion struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&completion); err != nil || len(completion.Choices) == 0 {
		base.FallbackNote = "远端响应格式无效，已回退离线解释。"
		return base
	}
	var parsed struct {
		ThreadState   string   `json:"thread_state"`
		EvidenceStory string   `json:"evidence_story"`
		CounterCheck  string   `json:"counter_check"`
		CitedIDs      []string `json:"cited_ids"`
	}
	content := strings.TrimSpace(completion.Choices[0].Message.Content)
	content = strings.TrimPrefix(content, "```json")
	content = strings.TrimPrefix(content, "```")
	content = strings.TrimSuffix(content, "```")
	if err := json.Unmarshal([]byte(strings.TrimSpace(content)), &parsed); err != nil || parsed.ThreadState == "" {
		base.FallbackNote = "远端内容未通过 JSON 校验，已回退离线解释。"
		return base
	}
	for _, id := range parsed.CitedIDs {
		if !validIDs[id] {
			base.FallbackNote = fmt.Sprintf("远端引用了不存在的证据 ID (%s)，已回退离线解释。", id)
			return base
		}
	}
	base.Mode = "llm_readonly"
	base.ThreadState = parsed.ThreadState
	base.EvidenceStory = parsed.EvidenceStory
	base.CounterCheck = parsed.CounterCheck
	if len(parsed.CitedIDs) > 0 {
		base.CitedIDs = parsed.CitedIDs
	}
	return base
}

func pickCited(r diagnose.Report, evMap map[string]diagnose.Evidence, limit int) []string {
	var out []string
	for _, id := range r.EvidenceIDs {
		e, ok := evMap[id]
		if !ok || e.Metric == diagnose.Baseline || e.Metric == diagnose.Request {
			continue
		}
		out = append(out, id)
		if len(out) >= limit {
			break
		}
	}
	if len(out) == 0 && len(r.EvidenceIDs) > 0 {
		n := len(r.EvidenceIDs)
		if n > limit {
			n = limit
		}
		out = append(out, r.EvidenceIDs[:n]...)
	}
	return out
}

func formatCitations(ids []string) string {
	if len(ids) == 0 {
		return "无"
	}
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = "[" + id + "]"
	}
	return strings.Join(parts, " ")
}

func formatObj(o diagnose.Object) string {
	var parts []string
	if o.TID != nil {
		parts = append(parts, fmt.Sprintf("TID %d", *o.TID))
	}
	if o.CPU != nil {
		parts = append(parts, fmt.Sprintf("CPU %d", *o.CPU))
	}
	if o.Device != "" {
		parts = append(parts, "dev "+o.Device)
	}
	if len(parts) == 0 {
		return "未知对象"
	}
	return strings.Join(parts, " · ")
}

func summarizePeers(ids []string, evMap map[string]diagnose.Evidence) string {
	set := map[uint32]bool{}
	for _, id := range ids {
		if e, ok := evMap[id]; ok && e.Metric == diagnose.CPURun && e.Object.TID != nil {
			set[*e.Object.TID] = true
		}
	}
	if len(set) == 0 {
		return "同核竞争线程"
	}
	var tids []int
	for tid := range set {
		tids = append(tids, int(tid))
	}
	sort.Ints(tids)
	parts := make([]string, 0, len(tids))
	for _, tid := range tids {
		parts = append(parts, fmt.Sprintf("TID %d", tid))
		if len(parts) >= 3 {
			break
		}
	}
	return strings.Join(parts, ", ")
}

func summarizeDevices(ids []string, evMap map[string]diagnose.Evidence) string {
	set := map[string]bool{}
	for _, id := range ids {
		if e, ok := evMap[id]; ok && e.Metric == diagnose.Block && e.Peer != nil && e.Peer.Device != "" {
			set[e.Peer.Device] = true
		}
	}
	if len(set) == 0 {
		return "目标块设备"
	}
	var devs []string
	for d := range set {
		devs = append(devs, d)
	}
	sort.Strings(devs)
	return strings.Join(devs, ", ")
}

func summarizeSyscalls(ids []string, evMap map[string]diagnose.Evidence) string {
	set := map[string]bool{}
	for _, id := range ids {
		if e, ok := evMap[id]; ok && strings.HasPrefix(e.Metric, diagnose.SyscallPrefix) {
			set[strings.TrimPrefix(e.Metric, diagnose.SyscallPrefix)] = true
		}
	}
	if len(set) == 0 {
		return "目标系统调用"
	}
	var names []string
	for n := range set {
		names = append(names, n)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

func describeReject(reasons, cited []string) string {
	for _, r := range reasons {
		switch r {
		case "multiple_supported_causes":
			return fmt.Sprintf("同一慢请求窗口内同时存在多条均达到门槛的独立原因链（如既存在块 I/O 睡眠又存在读后同核 CPU 排队），证据包括 %s。", formatCitations(cited))
		case "unlinked_io":
			return "观测到同步读延迟，但底层块请求存在归属不清、异步转交或部分完成，按严格所有权规则拒绝猜测设备归因。"
		case "too_few_requests", "too_few_slow_requests":
			return "窗口内有效请求数或慢请求数未达到统计门槛，拒绝基于小样本下结论。"
		case "map_full", "missing_pair", "lost_events", "quality_unavailable":
			return fmt.Sprintf("采集质量校验检测到关键域受损（%s），拒绝在残缺证据上归因。", r)
		}
	}
	return "现有内核事件不足以覆盖慢请求的超额耗时门槛。"
}
