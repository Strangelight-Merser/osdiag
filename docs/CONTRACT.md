# osdiag 模块契约与验收规范（Day 2 – W3）

> 本文档锁定 `internal/diagnose`、`internal/collect`、`labs/` 与单页 HTML 的共享契约。所有实现与离线回放均以此为准。

---

## 1. 单一事实来源 JSON 契约（`internal/diagnose`）

实时采集与离线回放共用唯一纯函数 `Decide(Facts) Report`：
- `Facts`：一次判定所需的全部原始窗口、基线、证据与质量数据。
- `Report`：在 `Facts` 之上附加确定性归因结果；Markdown 报告与内嵌 HTML 均只从 `Report` 渲染。

```go
type Span struct {
	StartUS int64 `json:"start_us"` // 相对录制起点的单调时钟微秒，区间 [StartUS, EndUS)
	EndUS   int64 `json:"end_us"`
}

type Object struct {
	TGID   *uint32 `json:"tgid,omitempty"`
	TID    *uint32 `json:"tid,omitempty"`
	CPU    *uint32 `json:"cpu,omitempty"`    // CPU 0 合法，指针 nil 表示未知
	Device string  `json:"device,omitempty"` // major:minor
}

type Evidence struct {
	ID      string   `json:"id"`
	Object  Object   `json:"object"`
	Peer    *Object  `json:"peer,omitempty"` // 已验证的竞争线程或设备
	Window  Span     `json:"window"`
	Metric  string   `json:"metric"`
	Value   int64    `json:"value"`
	Unit    string   `json:"unit"` // us / count
	Samples uint32   `json:"samples"`
	Sources []string `json:"sources"` // 如 sched:sched_switch, block:block_rq_issue, lab:request
}

type Quality struct {
	Scope       string   `json:"scope"`        // request, sched, block, reclaim, syscall, futex
	Status      string   `json:"status"`       // ok, partial, unavailable
	LostEvents  *uint64  `json:"lost_events"`  // 0=已测且为零，nil=不适用或不可测
	MapFull     *uint64  `json:"map_full"`     // 仅计确认因容量满失败的插入
	MissingPair *uint64  `json:"missing_pair"` // 在途未完请求不立即计入
	Reasons     []string `json:"reasons"`
}

type Facts struct {
	SchemaVersion uint16     `json:"schema_version"`
	Ruleset       string     `json:"ruleset"`
	Origin        string     `json:"origin"` // kernel_run 或 test_fixture
	Window        Span       `json:"window"`
	Victim        Object     `json:"victim"`
	Evidence      []Evidence `json:"evidence"`
	DataQuality   []Quality  `json:"data_quality"`
}

type Report struct {
	Facts
	Status          string   `json:"status"` // normal | attributed | insufficient_evidence
	SuspectedCause  *string  `json:"suspected_cause"`
	RuleID          *string  `json:"rule_id"`
	EvidenceIDs     []string `json:"evidence_ids"`
	Reasons         []string `json:"reasons"`                    // 降级稳定原因码：too_few_requests / unlinked_io / multiple_supported_causes 等
	RejectionScopes []string `json:"rejection_scopes,omitempty"` // 质量类拒判时由核心直接输出的致拒质量域，供前端盲测评分复用
}
```

### 质量与降级硬约定
- `0` 与 `null` 严格区分：纯 map 聚合路径没有 ringbuf 传输通道时，`lost_events` 填 `null` 而不填 `0`。
- 长跑场景下 per-TID 表使用有界 `BPF_MAP_TYPE_LRU_HASH` 或显式清理策略，并将确认因满表失败的次数单独计入 `map_full`。
- 关键配对表受损或同时满足两条独立根因时，返回 `status: "insufficient_evidence"`，绝不瞎猜；质量类拒判时 `rejection_scopes` 仅列出真正触发本次拒判的作用域（不含可选 `stack`）。`osdiag replay` 对旧版不含 `rejection_scopes` 的历史归档重算并确认得出相同拒判后，保留原 JSON 形状以维持逐字节兼容。

---

## 2. CPU vs 块 I/O 归因规则与 6 条必测反例

### 统一慢请求判定口径（初值，D2–D3 在 openEuler 校准后随 `ruleset` 冻结）
- 基线至少包含 100 个样本，且基线窗与判定窗互不重叠。10 秒判定窗内至少有 100 个完成请求。P99 采用最近秩 `ceil(0.99 × n)`。
- 慢请求阈值：`max(2 × baseline_p99, baseline_p99 + 1ms)`；窗口 P99 越线且至少 5 个慢请求越线才触发归因。
- 按单个慢请求计算超额耗时 `excess = req_us - baseline_p99`：某条证据链须解释该请求至少 **50%** 超额耗时，且在至少 **80%** 慢请求上成立（防止单次毛刺掩盖全窗）。

### 核心规则边界
1. **`cpu.same_core.v1`（`cpu_contention`）**：
   - **runnable 两条起点缺一不可**：① 目标被 `sched_wakeup(_new)` 唤醒；② 目标在 `sched_switch` 被切出时状态仍为 `TASK_RUNNING`（纯 CPU 竞争最常见，无新 wakeup）。
   - **归属**：重建同核 `sched_switch` 运行片段，计算 `慢请求 ∩ runnable 等待 ∩ 同核竞争者运行` 并集时长（排除 idle）。
2. **`io.sync_read.v1`（`block_io`）**：
   - 目标 TID 进入同步 `pread64`，剔除读内已醒等 CPU 的时间，仅保留读内实际睡眠区间。
   - 仅接纳目标活动 `pread64` 内同步下发、通过内核 request 身份完整配对到 `complete` 的块请求；遇到转交 kworker、部分完成、requeue 或归属不清时，返回 `unlinked_io`。
3. **W2 扩展三类措辞边界**：
   - `direct_reclaim`：目标 TID 慢请求内 direct reclaim 耗时足以解释延迟（缺页数仅作背景）。
   - `slow_syscall`：按架构映射 syscall 编号，精准到“慢在某 syscall”（每个慢请求先扣除与 CPU、已关联块读、回收和 futex 重叠的区间，再用剩余耗时检验 50% 和 80% 门槛；独立达标可与具体原因并列）。
   - `futex_wait`：仅计实际进入睡眠的 wait（排除立即返回 `EAGAIN`）；无锁拥有者证据时止于“等待 futex”，不点名持锁者。

### 6 条必测反例（验收硬指标）
1. 相邻核跑满、目标几乎无 runnable 等待 → CPU 交集为 0，不触发同核规则。
2. 目标持续可运行被抢占切出再切入、全程无新 wakeup → 仍正确计入 runnable 等待。
3. 后台异步回写使磁盘繁忙、但目标读命中页缓存 → 缺少目标块请求，不误报 `block_io`。
4. 块完成回调落在 `kworker` 或中断上下文 → 凭 request 身份保留原归属，缺 issue 计 `missing_pair`，不认领给完成线程。
5. 短窗仅 12 个请求 → 返回 `too_few_requests`；目标迁核无法重建同核分段 → 不点名特定竞争者。
6. 读完成后醒来又等 CPU 8 ms → 8 ms 仅计入 runnable；若 CPU 与 I/O 均越线，返回 `multiple_supported_causes` 并同时展示两条链。

---

## 3. 教学实验包（`labs/`）与盲测 HTML 一体化设计

- **统一演示微服**：内置于 `osdiag` 二进制，loopback HTTP + 单串行绑定 OS 线程的 worker；每请求执行固定轮数整数计算（校准 ~0.5 ms，结果参与校验防优化）+ 从预分配 64 MiB 专用文件对齐同步读 4 KiB（`O_DIRECT`）。请求耗时严格定义为 worker 开工到完成。
- **三个实验**：`./labs/run cpu`（同核 vs 异核忙循环对照）、`./labs/run io`（专用设备有界读压力，D3 实测验证延迟落在 `issue→complete`）、`./labs/run blind`（随机注入并隐藏真值）。
- **资源清理**：启动器登记本次创建的子进程/临时文件/设备映射，收到 `INT`/`TERM`/超时后按逆序清理。
- **内嵌单页 HTML（`go:embed`，零外部构建链）**：
  1. **现象页**：标明“实时/回放”“真实采集/测试样例”，不以场景名/文件名/颜色泄题；
  2. **时间线查证**：点击慢请求展开 runnable / 竞争者 / 同步读 / 块请求时间轴，由学生或评委先选原因和证据；
  3. **防泄题揭晓**：盲测揭晓前 HTTP 接口仅返回事实投影（剥离 `suspected_cause` / `rule_id`），点击揭晓后再返回锁定结论与注入真值。

---

## 4. 30% 设计文档蓝图与 AI 披露规范

- **文档章节映射评分表**：第 1–2 章（代码实现 30%：场景边界与四层数据流）→ 第 3–5 章（设计文档 30%：时钟/配对/指标字典、规则与反例、实验与局限）→ 第 6 章（答辩 20%：盲测演示与证据复核）→ 第 7–8 章（工程规范 10%：双架构构建/四档开销/开源协议与 AI 披露）→ 第 9 章（教学 10%：三份一页实验指导书与判分依据）。
- **标准 Git Trailer（连续四行，用于一键生成 AI 披露表）**：
  ```text
  AI-Assisted-By: <工具 / 实际模型>
  AI-Scope: <模块；AI 参与生成或修改的内容>
  Human-Review: <复核人；检查了哪项语义或代码>
  Verification: <环境；执行的用例及结果，或待实测项>
  ```

## 5. 外部进程逐窗观察（`window.v1`）

`observe --pid P --diagnose` 每秒输出目标进程的切入总数和切入最多的线程，原因码 `process_overview` 提示可选择其中一个 TID 深入观察。增加 `--tid T` 后，定向探针记录该线程的等待区间。运行示例（P 和 T 替换为目标的 Linux 内核 ID）：

```bash
osdiag observe --pid P --diagnose --windows 3
osdiag observe --pid P --tid T --diagnose --windows 5 --format jsonl --save session.jsonl
osdiag replay --format jsonl session.jsonl
```

每窗使用相邻采样时刻的单调时钟区间。完成配对的证据只按与当窗的交集计时，同一因果链内重叠区间取并集。区间以完成时刻归窗，保留原始起止时间。固定 cutoff 后才读取 ringbuf，提前读到的下一窗事件按类型各暂存最多 8192 条；超限在下一窗计入 collector.lost_events。已过归属窗才读到的事件保留在本批并计入 late_events。当 cutoff 两侧的内核错误计数变化时，相邻两窗均标记质量不确定。尚未完成的调用无法参与判定，已发布的窗口不追溯重算。每条链至少达到 10 ms 且覆盖窗口时长的 20% 才成为候选；每种 syscall 的全部已观测调用（含单次 <10 ms）均按名称、裁窗并扣除已解释区间后计入分布。至少有一个异常候选，且另一条独立链也达标时拒判 `multiple_supported_causes`。唯一候选为 syscall 时，单次耗时 ≥10 ms 的调用所贡献的剩余区间并集也须达到同一门槛，故高频短睡眠能阻止排他归因，单独出现时仍可拒判。报告的 `window_durations` 提供每条链的微秒数和墙钟占比；无达标阻塞链时返回 `insufficient_evidence / insufficient_coverage`（无业务请求基线时不宣称应用延迟正常）。这里的结论描述线程时间花在哪里，业务请求是否变慢仍由请求级规则集 `v1` 判定。

CPU、块读、回收、futex 与 syscall 的所有权及同核交集要求沿用请求级规则。先从每种 syscall 时间剔除已证实的同核 runnable 重叠，再判断独立占比。达到门槛的 I/O、回收或 futex 区间也从 syscall 耗时中剔除。若另一时段的独立 syscall 耗时仍达到门槛，多个候选共同触发 `multiple_supported_causes`。质量受损、缺配对或证据覆盖不足时输出原因码。

录制保存构成报告的输入事实，`replay` 对每条记录重新调用 `Decide`。目标的 TGID 和 `/proc/<tid>/stat` 第 22 字段 starttime 一同标识本次观测对象。指定线程退出、PID 模式下最后一个活线程退出或目标身份变化时会丢弃最后一次不可靠的采集并输出终止原因 `target_exited`。在容器中使用宿主 PID 命名空间，确保传入的 ID 与内核探针所见一致。

### CPU 调度占位与配额混淆

同核竞争需要目标 runnable 与非 idle 竞争者的占位区间相交。`window_durations` 记录可直接求交的墙钟时间。cgroup 质量域保存目标与各级祖先的 `cpu.max`、`nr_throttled` 和 `throttled_usec`。正的节流增量产生组级证据，组内线程身份和节流相位未知，故只能用来检验竞争结论能否成立。

- 对每个已支持的慢请求，设占位交集为 C 微秒，最低覆盖为 T（超额延迟一半，向上取整）。使它失去支持至少要扣除 C − T + 1 微秒。按该成本从低到高分配全窗预算，剩余支持数低于慢请求数的 80% 即拒判。单窗口采用相同计算，T 为 10 ms 与窗长 20% 两者中的较大值。
- `cgroup` 与 `cpu_accounting` 质量域分别保存 `counter_reads.previous/current` 两次读取前后的单调时钟（与事件同一原点）。计数证据的 `window` 是所属报告窗。差分保证覆盖的区间仅为上次读完至本次开始读；窗内落在其外的微秒全部加入对应预算（IRQ 按相关核分别加），计数增量完整保留，不按重叠比例折算。若只有加入未覆盖时段后才足以推翻 CPU 支持，则按作用域返回 `cpu_accounting_unverified` 或 `cgroup_unverified`。旧录制已有计数质量域却缺读取时间时，也无法据此排除混淆。

例如，事件窗为 [1.000, 2.000) 秒，IRQ 差分只保证覆盖 [1.350, 2.000) 秒。即使差分为零，前 350,000 µs 仍然未知。若目标在 [1.010, 1.340) 等待、同核占位 330,000 µs，把占位降到 200,000 µs 门槛以下只需扣除 130,001 µs。缺口足以改变判定，返回 `cpu_accounting_unverified`。

- 配额预算为各可见层正增量之和。祖先计数可能重叠，求和取保守上界。预算足以改变结论时返回 `cgroup_quota_confounded`。引用的证据同时保留原竞争链与组级计数。竞争链本就未达门槛时按原覆盖规则拒判，全部混淆证据仍在 `evidence` 中。
- 每个相关 CPU 的 `cpu_irq_steal_us` 保存该窗 IRQ、softirq 和 steal 的累计增量（含零）。两种目标架构的 Linux USER_HZ 均为 100。三项分别以 tick 截断，扣除上界给每项预留一个 tick 的量化余量。每个请求在该核可扣的时间限于实际占位。多个核的剩余预算合并检验，迁核时可能保守拒判。预算足以推翻竞争覆盖或相关核整窗占比达到 10% 时返回 `irq_steal_confounded`。若仅合并配额与 IRQ 预算才能推翻竞争，则返回 `cgroup_quota_confounded`，同时引用两类计数。
- 组路径迁移、配额变化、祖先不可见或相关 CPU 计数不可读会阻止唯一竞争归因。历史录制只能按其中已有的计数复算。

### OLK-6.6 精确 CFS 带宽节流模式（`cpu.cfs_throttle.v1`）

当目标内核包含 `kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch` 暴露的 `sched:sched_cfs_throttle` 与 `sched:sched_cfs_unthrottle` 静态 tracepoint，且支持 `cgroup:cgroup_attach_task` 成员变更跟踪时，`osdiag` 自动进入精确模式（`doctor.cfs_throttle == "available"`）；原版内核缺少这两个事件时自动回退（`fallback`），不产生 `cfs_throttle` 质量域。精确模式仅适用于受 CFS 带宽控制（`SCHED_NORMAL`/`SCHED_BATCH`）约束的线程。

- **成员归属证明（防窗内 `A→B→A` 误归因）**：采集器在挂载前将目标线程叶组及所有可见祖先组的 cgroup2fs inode 写入 `target_cgroups`，并同步挂载 `cgroup:cgroup_attach_task`（及 `cgroup_transfer_tasks`）记录目标线程或所属线程组（`threadgroup=true`）的迁组计数。只要窗口内发生迁组（即使起止端点均为同一组 `A`），`cgroup` 质量域标为 `unavailable / cgroup_membership_changed`（并记录窗口迁组增量 `migrations`），核心拒判 `cgroup_unverified`；cutoff 边界内发生迁组时，相邻两窗均保守拒判，报告原因按首个失败域为 `cgroup_unverified` 或 `quality_unavailable`。每条 `cfs_throttle_span` 证据通过 `object.cgroup_id` 保留原始被限组 ID 以便事后审计。
- **跨窗截断与首窗未知起点边界**：`sched_cfs_unthrottle` 先向 ringbuf 输出 40 字节配对事件再删除 `cfs_open` 条目；窗口 cutoff 后用户态先快照 `cfs_open` 再 `Drain()`，对跨窗节流在本窗补齐 `[max(start, window.start), window.end)` 前缀并在结束窗保留完整配对记录。若挂载前某 `cfs_rq` 已处于节流状态但当时 `nr_running == 0`（挂载后才有任务入队导致 `throttled_clock` 晚于真实节流起点），首窗可能保守计入 `missing_pair` 并拒判，不错误归因。
- **区间拆分与独立 `slow_syscall` 扣减**：
  - 对目标线程在核 `c` 上的每段 runnable wait `W`，同一窗口内的精确恒等分解为：
    `W = (W ∩ T) ⊔ ((W \ T) ∩ R) ⊔ ((W \ T) \ R)`，其中 `T = union(cfs_throttle_span[c])`、`R` 为非 idle 同核竞争运行片段。
  - `W ∩ T` 归入 `cpu.cfs_throttle.v1`（`suspected_cause: "cgroup_throttle"`）；仅解冻后的差集 `W \ T` 与 `R` 求交计入 `cpu.same_core.v1`。
  - 无论处于 `fallback` 还是 `available` 模式，所有已观测的 `runnable` 等待区间（含未被同核邻居或精确节流覆盖的部分）均从独立 `slow_syscall` 剩余耗时中扣除，避免把未定位调度等待误判为独立系统调用阻塞（原始 `syscall:<name>` 驻留区间仍完整保留在 `Facts.Evidence`）。
- **门控与盲测关系评分**：当 `cfs_throttle` 与 `cgroup` 两个质量域均存在且为 `ok`（零丢事件、零满表、零缺配对、零迟到、无窗内迁组与隐藏祖先）时，`guardCPU` 不再将粗粒度 `cpu.stat` `throttled_usec` 重复扣除到 `cpu.same_core.v1`；`irq_steal_confounded` 与 `cpu_accounting` 守卫保持不变。前端盲测评分基于核心输出的 `valid_relations` 校验证据间的真实同核正交集关系（`cpu` 关系还须在扣除全部权威 CFS 节流区间后仍有正余量），防止用不相交角色组合绕过评分。
