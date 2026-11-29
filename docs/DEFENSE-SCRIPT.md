# osdiag 现场演示脚本与评委高频问答手册

> 面向：2026 年全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛（操作系统应用开发赛道，现场演示答辩占 **20%**，操作系统教学价值占 **10%**）。
> 原则：所有口播数据均来自本仓库实测结果，明确区分已实测环境（ARM64 LinuxKit 6.12.76 性能与全量矩阵、原生 openEuler 24.03 LTS Linux 6.6 `aarch64`/`x86_64` 零编译依赖实机验收）与适用边界（x86_64 TCG 仅验功能/CO-RE/归因与清理，不外推硬件性能），绝不夸大、绝不造假。

---

## 一、4 分钟现场演示节奏表

| 时间 | 环节 | 现场操作 | 核心传达给评委的一句话 |
|---|---|---|---|
| **0:00–0:45** | **痛点与零依赖部署** | 展示 `file dist/osdiag-linux-{arm64,amd64}` 与 `./osdiag doctor` | 两个纯静态单二进制，目标 openEuler 机器免装 Go/Clang/Python；启动前真加载最小 CO-RE 探针做环境预检，失败直接报清缺什么，不静默降级。 |
| **0:45–2:00** | **防泄题盲测与微秒级证据链** | 启动 `./labs/run blind`，切至 `syscall` / `futex` / `reclaim` 样本；先展示揭晓前 8 轨时间线与中性栈面板，勾选证据后点击“揭晓系统判定与真值” | 传统工具只给“CPU 高 / 延迟高”症状，osdiag 把内核事件对齐到微秒级请求/窗口区间；揭晓前 HTTP 响应由 `BlindProjection` 严格剥离结论，揭晓后可逐条点击 `[eID]` 定位时间线与符号化调用栈。 |
| **2:00–3:15** | **反作弊边界与 Redis 因果干预** | 展示 [redis-intervention.md](redis-intervention.md) 六阶段对照（S2 同核 P99 4,168 µs → S3 移走竞争者 591 µs；S4 叠加 15% 配额 72,385 µs 拒判 `cgroup_quota_confounded` → S5 放宽配额 4,122 µs 切换唯一 `cpu_contention`）及多场景矩阵（真实内核条件准确率 **10/10**、**0% FPR**、正例有效覆盖 **8/8**，冻结边界 **28/28**） | 宁可带着明确原因码拒判，绝不把组级配额节流、中断风暴或双因叠加硬塞给单一根因；且同一套引擎在未修改的真实 Redis 7.2 上用单变量干预直接验证因果闭环。 |
| **3:15–4:00** | **低开销、教学闭环与 AI 披露** | 展示 4 档 × 4 轮实测开销表、`labs/{cpu,io,blind}.md` 教学包、以及 `./scripts/gen_ai_disclosure.sh HEAD` | 触发采栈相对定向无栈吞吐仅变化 −0.72%、P99 −0.14%，退出后 BPF program/link/map 零残留；全流程 3 个一页式 OS 实验可直接用于本科课程，所有 AI 辅助提交均可一键追溯。 |

---

## 二、评委最可能追问的 10 个硬核问题（Q&A）

### Q1：为什么用“确定性规则引擎”而不是直接把 eBPF 日志喂给大模型做根因分析？
- **答**：系统排障最怕“看似合理但不可复现的幻觉”。osdiag 采用严格的**单一事实来源（Single Source of Truth）**架构：`internal/diagnose` 纯 Go 规则引擎先锁定 `Report` JSON（包含 `status`、`suspected_cause`、`rule_id`、`evidence_ids`、`data_quality`），且在线采集与离线 `osdiag replay` 走**完全同一套代码路径**（实测逐字节一致）。可选解释层（`internal/explain`）仅只读消费已锁定的 `Report` 生成教学说明，并带有 `[eID]` 引用校验；即使大模型编造不存在的证据 ID 也会自动回退到确定性模板，绝不参与根因裁定。

### Q2：你们怎么保证 `sched_wakeup` 统计的 runnable 等待时间不会被“提前唤醒”污染？
- **答**：这是我们在对抗审计中亲自修掉的核心状态机问题（`bpf/runnable_pair.h`）。如果目标线程还在 CPU 上运行时收到 `sched_wakeup`（设了 `wake_ts`），随后它主动睡眠切出（`prev_state != 0`），朴素实现会把整个睡眠时间都算成下一次切入时的 runnable 等待。我们在 `sched_switch` 切出且 `prev_state != 0` 时显式清空该线程遗留的 `wake_ts`，并加入了内核 `BPF_PROG_TEST_RUN` 回归测试：提前唤醒后睡眠 600ms 再被唤醒等 10ms，输出精确为 10ms runnable / 0ms 重叠；真实 `futex.json` 249×55 组区间重叠实测为 **0 µs**。

### Q3：如果一个慢请求同时遇到了 `futex` 等待和另一个独立的慢 `syscall`，你们会不会把第二个原因吞掉？
- **答**：不会。在 `internal/diagnose/decide.go` 中，我们不会用 `if/else` 优先级让 `futex`/`reclaim`/`block_io` 覆盖其他独立原因，而是先对每个候选原因计算其覆盖区间，再从 `syscall` 候选中扣除已被同一包装链解释的重叠区间——**同一系统调用内部触发的等待（如 `futex` 包装自身）不重复计双因，但独立发生的第二慢 `syscall`（如 `futex + poll`、`reclaim + fsync`）会被完整保留并触发 `multiple_supported_causes` 拒判**。

### Q4：为什么看到 cgroup `cpu.stat` 里有 `throttled_usec` 时，不直接判 `attributed / cgroup_throttled`？你们是怎么真正解决这个内核盲区的？
- **答**：
  1. **在原版内核上绝不越权猜结论**：Linux 6.6 原版 cgroup v2 的 `cpu.stat` 是**组级累计计数器**，没有时间戳也没有 CPU/线程归属。因此原版内核（`doctor.cfs_throttle == "fallback"`）采用两重保守门控：既对同核竞争用 `canOverturn` 做上界混淆检验（足以推翻时拒判 `cgroup_quota_confounded`），又从独立 `slow_syscall` 中扣除全部已知 `runnable` 等待（纯 25% 配额下 4/4 保守拒判 `insufficient_coverage`，不误判 `slow_syscall`）。
  2. **更进一步——我们亲手给 openEuler `OLK-6.6` 内核打了最小调度器补丁**：在 `kernel/sched/fair.c` 的 `throttle_cfs_rq()` / `unthrottle_cfs_rq()`（跳过 openEuler 独立 `QOS_THROTTLED` 路径、释放 `cfs_b->lock` 后）新增两个静态 `TRACE_EVENT`：`sched:sched_cfs_throttle` 与 `sched:sched_cfs_unthrottle`（约 140 行补丁，未挂载时 `NOP`），并联动内核已有 `cgroup:cgroup_attach_task` 防止窗内 `A→B→A` 迁组误归因（已实机验证 `olk66_aba_migration.jsonl` 准确拒判 `cgroup_unverified`）。
  3. **同一份二进制自动升级为同一窗口微秒级三项分解（实机 A/B 证据）**：在本地编译启动的 `6.6.0.osdiag` openEuler 24.03 ARM64 虚拟机上，按同一窗口恒等式 $W = (W \cap T) \;\dot\cup\; ((W \setminus T) \cap R) \;\dot\cup\; ((W \setminus T) \setminus R)$ 对比原版与补丁版跑同一套未修改 Redis 7.2：
     - 纯 25% 父组配额（P99 ~72.6 ms）：原版 **4/4 保守拒判 `insufficient_coverage`** → 补丁版 **4/4 精确归因 `cgroup_throttle`**（单窗 1：`671,562 = 670,348 + 0 + 1,214 µs`）；
     - 10% / 5% 父组配额 + 同核竞争：原版 3/3 仅见单因 `cpu_contention` → 补丁版 **3/3 精确拆出双因 `multiple_supported_causes`**（C 窗 1：`889,167 = 259,892 + 629,275 + 0 µs`；D 窗 1：`946,030 = 633,328 + 312,702 + 0 µs`），同补丁内核 4 对探针开关吞吐均值变化 **-1.19%**、P99 **+6.53%**（有限样本点估计，波动来源尚未分离）；且前端盲测通过核心 `valid_relations` 检验真实区间交集（冻结零 npm 依赖的 `make test-web-js` 回归），并在 `labs/cfs-throttle.md` 纳入 `A→B→A` 迁组与不相交证据两道反例题。

### Q5：如果一个 10 秒窗口里只发生了一次 47.5ms 的集中硬中断/软中断风暴（只占整窗 0.475%），整窗 10% 门控拦不住怎么办？
- **答**：这正是我们在第二轮审计中修复的 R2 问题。采集器现在直接记录相关 CPU 的原始 `IRQ + softirq + steal` 绝对微秒增量（而不是只报整窗百分比），并在 `guardCPU()` 中纳入同一套 `canOverturn` 保守上界预算：按核裁剪后，假设该核上未定位的 47.5ms IRQ 增量全部落在那 5 个慢请求的竞争占位区间内，扣除后覆盖率跌破 80%，立即拒判 `irq_steal_confounded`。

### Q6：调用栈符号化怎么避免动态库 `dlopen` 卸载重用地址后的误标，以及内核符号越界误标？
- **答**：
  - **用户态**：采集侧在按需触发采栈时记录映射身份（含 ELF `Build-ID` 与文件偏移）而非仅靠虚拟地址区间；若发现映射已变更或无法核验，明确降级标记为 `unverified_mapping`，不强行套用旧符号。
  - **内核态**：`/proc/kallsyms` 只给出符号起始地址而不保证函数精确结束边界，因此命中最近符号的内核帧统一标记为 `nearest_unbounded`，前端明确展示为 `最近标签：<sym>+<off> [<mod>]（函数范围未确认 · nearest_unbounded）`，不伪装成已确界 `resolved`。

### Q7：eBPF 探针的真实开销有多大？退出时怎么保证不污染宿主机内核？
- **答**：在 openEuler 24.03 LTS 用户态 + ARM64 LinuxKit 6.12.76 内核上，对同一套当前代码做了 **4 档 × 4 轮 = 16 个业务窗**实测（详见 [overhead-benchmark.md](file:///Users/huaiyi/Documents/operation%20system/docs/overhead-benchmark.md)）：
  - 关闭观测：吞吐 1532.52 req/s，P99 15945.93 µs；
  - 系统调度聚合：观察器 CPU **0.68 ms/s**，RSS 66.71 MiB，Map 12.1 MiB；
  - 定向关闭采栈：观察器 CPU **1.59 ms/s**，RSS 79.17 MiB；
  - 定向触发采栈：观察器 CPU **11.35 ms/s**（+9.76 ms/s），RSS 90.09 MiB（+10.92 MiB），吞吐变化 **−0.72%**，P99 变化 **−0.14%**，4 次触发采得 81 样本（78 个非空且命中目标睡眠 syscall），丢事件与 helper 失败均为 **0**。
  - **零残留保证**：所有验收脚本均在运行前后抓取 `bpftool prog/link/map show` 快照比对；隔离容器场景下三类 ID 集合完全恢复基线，完整 systemd 宿主场景下确认退出后无任何 `osdiag` BPF 对象残留且 `links`/`maps` 恢复基线。

### Q8：如果没有业务埋点（外部黑盒进程），osdiag 还能工作吗？
- **答**：可以。`osdiag observe --pid <PID> --tid <TID> --diagnose` 使用独立的 `window.v1` 口径（明确区别于带请求埋点的 `v1` 口径，绝不把窗口阻塞占比混称为请求 P99）：每秒统计目标线程的墙钟分布并套用相同的确定性归因与混淆门控，支持实时输出 JSONL、落盘保存和离线逐字节一致 `replay`。

### Q9：你们在 x86_64 和原生 openEuler 6.6 上实测了吗？
- **答**：**已完成双架构原生 openEuler 24.03 LTS（Linux 6.6）实机验收**（详见 [openeuler66-verification.md](openeuler66-verification.md)）。我们在两台未装 Go/Clang 的原生 `openEuler 24.03 (LTS)` 虚拟机上（`6.6.0-28.0.0.34.oe2403.aarch64` 与 `6.6.0-28.0.0.34.oe2403.x86_64`，原生 4.7/4.8 MiB BTF，统一 `cgroup2fs`）直接运行预编译静态单二进制，**双架构 6/6 全通过**：`doctor`（14 个 tracepoint 实载与基础/定向两档挂载）、`smoke`、全部 7 份归档逐字节 `replay`、`external_live`（未修改 Python 80ms 休眠 + 退出检测）、`cgroup_quota`（无配额 3/3 `cpu_contention` vs 祖先配额 3/3 `cgroup_quota_confounded`）及退出后 `osdiag` BPF 零残留，完整原始日志包已归档于 `testdata/evaluation/openeuler66-{arm64,amd64}-evidence.tar.gz`。同时如实说明：x86_64 为 TCG 仿真故仅验功能/CO-RE/归因与清理，4 档性能开销与 Redis 吞吐在硬件虚拟化环境测得。

### Q10：你们如何规范使用并披露 AI 辅助开发？
- **答**：遵循华东区域赛《章程》透明披露要求，我们在 `AGENTS.md` 中强制要求每次 AI 辅助提交都包含 4 行标准 Git trailer（`AI-Assisted-By`、`AI-Scope`、`Human-Review`、`Verification`），并通过 `./scripts/gen_ai_disclosure.sh HEAD` 自动从 Git 历史汇总生成 [DESIGN.md](file:///Users/huaiyi/Documents/operation%20system/docs/DESIGN.md) 第 8.2 节的完整披露表；所有核心算法与探针均经过独立对抗审计（[AUDIT-GPT-PRO.md](file:///Users/huaiyi/Documents/operation%20system/docs/AUDIT-GPT-PRO.md)、[AUDIT-GPT-PRO-R2.md](file:///Users/huaiyi/Documents/operation%20system/docs/AUDIT-GPT-PRO-R2.md)）与真实内核验证。
