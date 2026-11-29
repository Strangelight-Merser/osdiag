# osdiag 系统设计实现文档

> 2026 年全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛（操作系统应用开发赛道）

---

## 第 1 章 使用场景与支持范围

复杂业务负载下的操作系统性能抖动（CPU 抢占、块 I/O 阻塞、内存直接回收、高耗时系统调用、futex 锁竞争）往往具有短时突发、症状趋同（均表现为服务 P99 升高）和定位链路长等特点。传统周期性 `top`/`iostat` 采样既难以在微秒级对齐单个慢请求与内核事件，又容易把受害进程与制造竞争的进程混为一谈。

`osdiag` 面向 **openEuler 24.03 LTS** 的 Linux 6.6+ 环境（提供 `linux/arm64` 与 `linux/amd64` 静态单文件部署），围绕一个核心问题构建：**当同一个服务变慢时，如何用低开销、可回溯的内核证据链准确回答“它在等什么、被谁拖慢、凭哪几条记录判断”，并在证据不足时诚实拒判？**

| 异常类别 | 对应规则 ID | 最小成立观测 | 拒判 / 边界条件 |
|---|---|---|---|
| CPU 同核竞争 | `cpu.same_core.v1` | 目标 runnable 等待（唤醒或 `TASK_RUNNING` 抢占切出）与同核非 idle 竞争者运行区间交集 | 异核满载无同核交集不触发；迁核无法重建分段时不点名竞争者 |
| 同步块 I/O 延迟 | `io.sync_read.v1` | 目标活动 `pread64` 内实际睡眠（剔除 runnable）与完整配对的 `block_rq_issue→complete` 交集 | 命中页缓存、异步回写、完成落在 kworker 且缺 issue、requeue 或部分完成时拒判或报 `unlinked_io` |
| 内存直接回收 | `memory.direct_reclaim.v1` | 目标 TID 在慢请求内完成全局 direct reclaim 或 memcg reclaim，分别记录对应的 vmscan begin/end 事件 | 仅缺页次数上升不足以归因，缺页仅作背景证据 |
| 慢系统调用热点 | `syscall.slow.v1` | 目标 TID 在双架构编号表解析后的 `sys_enter/exit` 独立耗时 | 已有更具体块 I/O、回收或 futex 归因时作为上层证据，不重复归因；与同核 runnable 重叠部分先剔除 |
| 锁 / futex 竞争 | `futex.wait.v1` | 目标 TID 实际进入睡眠的 `futex` wait 区间（排除立即返回 `EAGAIN`） | 无持锁者证据时止于“等待 futex”，不凭空点名持锁者 |

---

## 第 2 章 四层实现架构与数据流

系统严格保持四层边界，仅依赖 `github.com/cilium/ebpf` 与 Go 标准库，不引入数据库、外部 Web 框架或前端构建链：

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. 内核探针层 (bpf/)                                                    │
│    CO-RE raw_tp: sched_switch / sched_wakeup(_new) / sys_enter & exit / │
│    block_rq_issue & complete / global & memcg reclaim begin/end        │
│    常态热路径仅在有界 map (PERCPU_ARRAY / LRU_HASH) 聚合与时间戳配对    │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ 秒级拉取 / 异常触发 5s 短时采栈 (30s 冷却)
┌───────────────────────────────▼─────────────────────────────────────────┐
│ 2. 用户态采集与装配层 (internal/collect/ + internal/doctor/)            │
│    BTF & 探针自检 → 窗口差分 → 配对生成带 DataQuality 的 Facts          │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ 单一事实来源 Facts (JSON)
┌───────────────────────────────▼─────────────────────────────────────────┐
│ 3. 纯 Go 确定性归因层 (internal/diagnose/)                              │
│    Decide(Facts) → Report（实时采集与离线 replay 共用同一代码路径）     │
│    RenderMarkdown(Report) / BlindProjection(Report)                     │
└───────────────────────────────┬─────────────────────────────────────────┘
                                │ JSON / Markdown / 防泄题投影 API
┌───────────────────────────────▼─────────────────────────────────────────┐
│ 4. 交互演示与 OS 教学层 (cmd/osdiag/ + internal/web/ + labs/)           │
│    CLI (doctor/observe/replay/serve/lab-run) · go:embed 单页盲测 HTML   │
│    教学微服 (internal/labsvc) · 3 个一键实验 (cpu / io / blind)         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 第 3 章 时钟、配对与指标字典

详细字段定义见 [docs/CONTRACT.md](CONTRACT.md)。关键内核语义决策如下：

1. **统一单调时钟基准**：用户态请求边界（`CLOCK_MONOTONIC`）与 BPF 内核事件（`bpf_ktime_get_ns()`）统一换算为相对录制起点的微秒区间 `[start_us, end_us)`，消除跨进程时钟漂移。
2. **Runnable 等待的双起点设计**：纯 CPU 抢占场景中，目标线程本就处于 `TASK_RUNNING` 状态，被时间片或高优先级线程切出时内核**不会**触发 `sched_wakeup`。`bpf/sched.bpf.c` 同时捕获 `sched_wakeup(_new)` 与 runnable 切出。判别切出时先核对任务实际状态，以覆盖信号已将其恢复为 runnable、tracepoint 参数仍保留旧睡眠状态的情况。
3. **块请求所有权与完成上下文隔离**：`block_rq_complete` 常在软中断或 `kworker` 上下文执行，绝不以完成时的 `current` 作为发起者。探针只在目标 TID 处于活动 `pread64` 内同步下发时登记 `request` 身份，并在完成时按完整字节配对；部分完成、requeue 或归属不清时发射 `unlinked_io`。
4. **严格的数据质量语义（`data_quality`）**：按 `scope`（`request`、`sched`、`block`、`reclaim`、`syscall`、`futex`、`stack`）独立报告；`0` 表示已监测且为零，`null` 表示该路径不适用或不可测。任一必需域出现 `map_full > 0`、`missing_pair > 0` 或 `lost_events > 0` 时，判定引擎直接降级为 `insufficient_evidence`。

---

## 第 4 章 归因规则与反例设计

### 确定性判定口径（`Ruleset = "v1"`）
- 10 秒判定窗内至少 **100** 个非重叠完成请求；P99 使用整数最近秩 `ceil(0.99 × n)`；
- 独立基线至少包含 100 个完成样本，采样区间与判定窗分离。
- 慢请求界线：`max(2 × baseline_p99, baseline_p99 + 1000 µs)`，且至少 **5** 个慢请求越线；
- 逐慢请求计算超额耗时 `excess = req_us - baseline_p99`：某条证据链的区间并集须覆盖该请求至少 **50%** 超额耗时，且在至少 **80%** 的慢请求上成立，避免单次极端毛刺掩盖全窗。

### 外部线程窗口（`window.v1`）

`observe --pid P --diagnose` 汇总进程调度切换。`--pid P --tid T` 采集指定线程的定向事件，每秒按本窗墙钟时长计算各条已配对证据链的覆盖率。事件区间先与窗口求交，再合并重叠部分；已证实的同核 runnable 区间从 syscall 耗时中扣除。达到 10 ms 且覆盖至少 20% 的链才参与归因。输出保留每条链的耗时和占比，业务请求边界及 P99 基线仅在请求级规则中使用。尚无完整配对的长等待不会提前获得归因。

两种规则均将 cgroup 及祖先的节流计数作为混淆证据。先计算每个已支持请求距 50% 门槛还可扣除多少占位，再用整窗配额预算或相关 CPU 的 IRQ、softirq 和 steal 预算检验 80% 支持率。外部线程窗口直接检验扣除后的墙钟覆盖。背景计数足以推翻结论时，报告保留竞争和混淆证据并给出稳定拒判码。预算分配与计数粒度见[规则契约](CONTRACT.md#cpu-调度占位与配额混淆)。

本次 E2E 的一次 CPU 压力窗口只有 13 个慢请求。推翻其中 3 个的支持共需 4,507 µs，相关核三个计数的读数增量合计为零，但 10 ms tick 的量化余量足以改变结论，返回 `irq_steal_confounded`。同一负载的唯一归因率受当轮基线和有效支持余量影响。

### 六条必测反例（均已写入 `internal/diagnose/diagnose_test.go` 并自动化通过）
1. **异核满载**：相邻核跑满 9.97 秒、目标核无 runnable 交集 → 不触发 `cpu.same_core.v1`。
2. **无新 wakeup 的持续 runnable 抢占**：目标以 `TASK_RUNNING` 被切出后再切入 → 准确计入 `runnable_preempt`。
3. **后台回写 + 页缓存命中**：磁盘繁忙但目标读未下发块请求 → 不误报 `block_io`。
4. **`kworker` / 中断完成回调**：凭 `request` 身份保留原归属；缺 issue 记 `missing_pair`，不认领给完成线程。
5. **短窗低样本与迁核**：仅 12 个请求返回 `too_few_requests`；目标迁核不点名特定同核竞争者。
6. **读完后等 CPU（双因叠加）**：计算块 I/O 交集时通过 `without(s, runnable)` 显式剔除读完后的 runnable 等待；若两类均达门槛，返回 `insufficient_evidence` + `multiple_supported_causes` 并保留两条证据链。

---

## 第 5 章 真实内核实验方法、结果与局限

以下录制和开销数据来自 **openEuler 24.03 LTS 用户态与 Docker Desktop 的 ARM64 LinuxKit 6.12.76 内核**。第 5.1 节引用随仓库发布的 CPU 和 I/O 录制，重跑时 TID、设备号和延迟会变化。

### 5.1 同一服务 CPU 竞争 vs 同步块 I/O 归因实测（`make test-e2e`）
同一固定在 CPU 2 的串行 HTTP worker（TID `61604`），无干扰基线 999 请求、P99 **2,016 µs**（慢阈值 4,032 µs）：

| 真实录制 | 完成请求 | 请求 P99 | 证据链覆盖慢请求 | 实时与 `replay` 判定 | 典型单请求核对 |
|---|---:|---:|---:|---|---|
| [cpu.json](../testdata/recordings/cpu.json) | 999 | 4,461 µs | 19 / 19 | `attributed` · `cpu_contention` (`cpu.same_core.v1`) | 4,461 µs 请求中 4,061 µs 为 runnable 等待，被同核竞争线程完全覆盖 |
| [io.json](../testdata/recordings/io.json) | 265 | 103,599 µs | 100 / 100 | `attributed` · `block_io` (`io.sync_read.v1`) | 99,781 µs 请求中设备 `7:1` `issue→complete` 与读内睡眠重叠 98,969 µs |

另单独运行同核 vs 异核对照（`make test-cpu`，每阶段 10 秒）：基线 P99 **408 µs**；同核干扰（TID 21476）P99 飙升至 **4,344 µs**、注入线程覆盖 **4,992,188 / 4,992,791 µs（99.99%）** runnable 等待，并捕获 2,997 µs 无新 wakeup 抢占片段；异核干扰（CPU 3 实耗 9.978s CPU）P99 仍为 **410 µs**、重叠 **0 µs**。

同核竞争与祖先配额的独立对照使用 `make test-cgroup`。目标与竞争者固定在 CPU 2。无限额的三个正式窗均唯一归因为 `cpu_contention`，同核占位分别为 495,001、502,926、498,893 µs。仅将目标祖先的 `cpu.max` 设置为 `20000 100000` 后，三个正式窗均拒判为 `cgroup_quota_confounded`（第 7 行由 quota 与 IRQ 量化上界联合推翻，并同时引用两类计数）。三窗的组级节流增量分别为 599,811、594,057、599,461 µs。归档依次保留无限额、有配额两组各四行，组内首行为挂载预热。对全部八行执行 `osdiag replay --format jsonl` 与现场报告逐字节一致。[cgroup 对照录制](../testdata/recordings/cgroup_confounded.jsonl)

### 5.2 futex、syscall、direct_reclaim 与短时采栈实测（`make test-w2`）
| 场景 | 真内核结果 | 采栈结果（5s 窗 / 30s 冷却） | 录制文件 |
|---|---|---|---|
| futex 锁等待 | 133 请求，55 段 `futex_wait_sleep`，中位数 10.025 ms，命中 `futex.wait.v1` | 16 次采样，2 次在 futex 等待区间内触发并取得有效栈 | [futex.json](../testdata/recordings/futex.json) |
| 慢 syscall | 133 请求，55 段 `syscall:clock_nanosleep`，中位数 11.735 ms，命中 `syscall.slow.v1` | 10 次采样，4 次在目标系统调用区间内触发并取得有效栈 | [syscall.json](../testdata/recordings/syscall.json) |
| 目标线程 memcg reclaim | 132 请求，54 段 `direct_reclaim`，中位数 2.974 ms，命中 `memory.direct_reclaim.v1` | 22 次采样，5 次由直接回收触发并取得有效栈，用户栈 EEXIST 为 0 | [reclaim.json](../testdata/recordings/reclaim.json) |

回收实验由目标线程同步下调私有 cgroup 的 `memory.high`，使用干净文件缓存作为可回收页。目标写入限值期间配对到 `mm_vmscan_memcg_reclaim_begin/end`，据此识别回收耗时。此次 `memory.events.high` 和 `oom_kill` 均为 0；写入限值触发的同步回收与超限分配触发的节流计数是两个观测量。

### 5.3 同机四档性能开销实测（`make test-overhead`）

本次测量使用 4096 项原始栈 map、4096 项 build-ID map、每次三次 stack helper 及 cgroup/CPU accounting。同一个 worker 轮换四档，每档四次，单次预热 1 秒、测量 11 秒。下表为四次均值，括号内相对 off。

| mode | observer CPU ms/s | VmHWM MiB | map KiB | req/s (Δ) | mean µs (Δ) | P99 µs (Δ) |
|---|---:|---:|---:|---:|---:|---:|
| off | 0.00 | 0.00 | 0.00 | 1532.52 (+0.00%) | 651.65 (+0.00%) | 15945.93 (+0.00%) |
| steady | 0.68 | 66.71 | 12392.88 | 1545.77 (+0.86%) | 646.02 (-0.86%) | 15919.03 (-0.17%) |
| targeted_no_stack | 1.59 | 79.17 | 12392.88 | 1547.60 (+0.98%) | 645.15 (-1.00%) | 15954.67 (+0.05%) |
| triggered_stack | 11.35 | 90.09 | 12392.88 | 1536.40 (+0.25%) | 649.87 (-0.27%) | 15932.41 (-0.08%) |

四次触发共取得 81 个样本，78 个命中目标睡眠 syscall 且有非空栈。关闭采栈定向档拒判 8/52 个诊断窗，触发档拒判 8/52 个诊断窗（均含挂载与排空）。两档合计丢事件 0 个，原始双栈 helper 失败 0 次。四轮原始读数、控制窗和指标口径见[开销基准](overhead-benchmark.md)。

### 5.4 外部进程逐窗诊断（`make test-external`）

在同一 ARM64 内核上启动普通 Python 进程，循环执行 80 ms 睡眠。进程没有业务请求埋点。三个连续约 1 秒的窗口均定位到 `clock_nanosleep`，确认耗时分别为 931,070、958,406、963,999 µs，占各窗的 92.53%、95.83%、96.39%。实时 JSONL、保存文件和离线重算逐字节一致。仅传 PID 时得到调度概览，结束目标进程后采集器输出 `target_exited` 并退出。

### 5.5 多场景正负验证矩阵（`make test-matrix`）

为避免“只测正例不测负例”导致的虚高准确率，验证矩阵严格分两层独立统计，绝不混算（完整混淆矩阵与原始证据包见 [evaluation-matrix.md](evaluation-matrix.md) 与 `testdata/evaluation/linuxkit-arm64.tar.gz`）：
- **真实内核 `kernel_run`（ARM64 LinuxKit 6.12.76，计分 19 样本）**：覆盖 5 类请求级正例 + 外部同核正例（8 正例），以及健康 HTTP、异核竞争、预热页缓存读、祖先 cgroup 配额混淆、低载短睡眠 Python（11 负例）。实测**条件准确率 10/10（100.0%）**、**假阳性率 FPR 0/11（0.0%）**、**正例有效覆盖率 8/8（100.0%）**；全部录制的原始 `Facts` 逐字节不变、当前引擎 `osdiag replay` 裁定完全一致（历史压缩归档的派生字段版本差异见 [ARCHIVE-MANIFEST.md](../testdata/ARCHIVE-MANIFEST.md)），退出后 `bpftool` prog/map/link ID 零残留。
- **冻结算法边界 `test_fixture`（28 用例）**：覆盖 `v1` 与 `window.v1` 五类正例、健康/短睡眠、`cache_hit`、`read_eagain`、异核、双因叠加、79%/80% 覆盖边界、配额/IRQ 混淆、四类质量退化，**28/28（100.0%）**全部通过。

### 5.6 真实服务（Redis 7.2）单变量因果干预与高压退化恢复（`make test-redis` / `make test-stress`）

- **Redis 7.2 六阶段因果干预**：在未修改源码、零业务埋点的官方 `redis-server 7.2.14` 上，通过 `osdiag observe --pid --tid --diagnose` 配合独立 RESP2 客户端完成 6 阶段单变量因果干预，并归档完整客户端直方图（`testdata/recordings/redis_client_metrics.json`）与 25% 配额边界记录（`testdata/recordings/redis_quota25_boundary.jsonl`、`redis_quota25_mixed_run.tar.gz`，详见 [redis-intervention.md](redis-intervention.md)）。
- **高压退化与恢复（`make test-stress`）**：在同一采集器实例上先施加高频调度压力，第 3–6 窗真实记录 `lost_events` 并诚实拒判；停止压力后第 7–9 窗平滑恢复 `slow_syscall` 归因，原始 `Facts` 与 9 窗裁定完全一致、退出后 BPF 零残留（详见 [stress-recovery.md](stress-recovery.md) 及 [ARCHIVE-MANIFEST.md](../testdata/ARCHIVE-MANIFEST.md)）。

### 5.7 原生 openEuler 24.03 LTS（Linux 6.6）双架构实机验收与边界说明
- **双架构原生 6.6 五类事件链全闭环**（详见 [openeuler66-verification.md](openeuler66-verification.md) 与原始证据包 `testdata/evaluation/openeuler66-{arm64,amd64}-{evidence,chains}.tar.gz`）：预编译静态二进制 `dist/osdiag-linux-arm64` 与 `dist/osdiag-linux-amd64` 均在**无 Go、无 Clang** 的原生 `openEuler 24.03 (LTS)`（内核 `6.6.0-28.0.0.34.oe2403.aarch64` 与 `6.6.0-28.0.0.34.oe2403.x86_64`，原生 4.7/4.8 MiB BTF，统一 `cgroup2fs`）上全部通过：
  * 基础 6 项：`doctor`（14 探针实载/挂载/卸载）、`smoke`、7 份归档逐字节 `replay`、`external_live`（`syscall.slow.v1`）、`cgroup_quota`（无配额 3/3 `cpu_contention` vs 祖先配额 3/3 `cgroup_quota_confounded`）、退出后 `osdiag` BPF 零残留；
  * 三类补全事件链正负例（双架构均由原采集版本通过逐字节 `replay`，并在 `v5.1+` 保持 `Facts` 与裁定完全一致，含原始/过滤后 `bpftool` 快照）：`futex` 正例 3/3 `futex_wait` / EAGAIN 负例 0/3、`block_io` 正例 3/3 `block_io`（双层 loop 实配对 `pread64` + `block_sync_issue_complete`） / 热页缓存负例 0/3、`direct_reclaim` 真实捕获 memcg 回收事件（ARM64 1,625–1,852 条/窗、amd64 757–898 条/窗） / 无压负例 0 条。
- **验证与功能边界**：性能开销 4 档基准与 Redis 吞吐实测在 HVF/LinuxKit 硬件虚拟化环境测得（软件仿真 x86_64 TCG 不用于性能压测）；可选 LLM 解释层仅作为只读锁定 `Report` JSON 的自然语言翻译器，严禁参与根因裁定。

### 5.8 openEuler OLK-6.6 最小调度器内核补丁与实机 A/B 对照

- **内核改动点与成员归属保护**（[0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch](../kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch)）：在精确匹配的 `6.6.0-28.0.0.34.oe2403` 源码树中修改 `include/trace/events/sched.h` 与 `kernel/sched/fair.c`，在 `throttle_cfs_rq()` / `unthrottle_cfs_rq()`（跳过 openEuler 独立的 `QOS_THROTTLED` 路径并在 `cfs_b->lock` 外）新增两个静态 `TRACE_EVENT`：`sched:sched_cfs_throttle` 与 `sched:sched_cfs_unthrottle`（未挂载时通过静态分支 `NOP` 跳过）；同时挂载内核已有 `cgroup:cgroup_attach_task` 跟踪目标线程及整进程迁组并在证据中保留 `object.cgroup_id`，防止窗内 `A→B→A` 迁组误归因（真实 `6.6.0.osdiag` 往返迁组归档见 `testdata/recordings/olk66_aba_migration.jsonl`）。
- **双模式兼容与同一窗口三项分解**：同一份静态二进制启动时自动探测——原版内核回退 `fallback`（从独立 `slow_syscall` 中扣除全部已知 `runnable` 等待，消除纯配额误报）；补丁内核启用 `available` 精确模式，按同一窗口内的恒等式 $W = (W \cap T) \;\dot\cup\; ((W \setminus T) \cap R) \;\dot\cup\; ((W \setminus T) \setminus R)$ 拆分 `cpu.cfs_throttle.v1` 与 `cpu.same_core.v1`。
- **原版 `6.6.0-28` vs 补丁版 `6.6.0.osdiag` 同机 Redis 7.2 实测**（详见 [olk66-cfs-throttle.md](olk66-cfs-throttle.md)，使用干净提交 `0a1ae54` 构建且内嵌 `vcs.modified=false` 的静态二进制 `25fd4d06...`，含双侧 `manifest.json` 的证据归档 `testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz`，客户端时长与正式窗数严格对齐）：
  * `B_pure_quota25`（4s，25% 父组配额 + 异核干扰，P99 72.7 / 72.6 ms）：原版 **4/4 保守拒判 `insufficient_coverage`**（0/4 误报 `slow_syscall`）→ 补丁版 **4/4 精确归因 `cgroup_throttle`**（均 670.1 ms，单窗 1：`671,562 = 670,348 + 0 + 1,214 µs`）；
  * `C_mixed_quota10_both`（3s，10% 配额 + 同核干扰）与 `D_mixed_quota5_heavy`（3s，5% 配额 + 同核干扰）：原版 3/3 单因 `cpu_contention`（无第二链证据）→ 补丁版 **3/3 `multiple_supported_causes` 双因精确拆分**（C 窗 1：`889,167 = 259,892 + 629,275 + 0 µs`；D 窗 1：`946,030 = 633,328 + 312,702 + 0 µs`）；
  * `E_relax_quota`（放宽父组配额）：P99 回落至 4.06 ms，`cfs` 归零，两套内核均恢复 `3/3 cpu_contention`；全部 42 窗回放逐字节一致、退出后 BPF 零残留。
  * **同补丁内核 4 对交替开销对照**（复现脚本 `scripts/bench_olk66_exact_overhead.sh`，归档 `testdata/evaluation/olk66-exact-overhead-arm64.json`）：同一 `6.6.0.osdiag` 内核 10% 混部下，`off` vs `exact_on` 4 对各 3 秒试验吞吐均值变化 **-1.19%**（579,840 vs 572,928 req/s），P99 均值变化 **+6.53%**（29.86 vs 31.81 ms）；这是有限样本的点估计，波动来源尚未分离。

---

## 第 6 章 盲测演示与证据复核流程（现场答辩脚本）

执行 `./labs/run blind` 启动内嵌单页网页（`http://127.0.0.1:8080`），答辩与教学共用三步闭环：
1. **现象概览**：顶部明确标示“离线回放 / 真实内核采集 (`kernel_run`) / 盲测防泄题已开启”，隐藏文件名与根因，仅展示 10 个 1 秒窗口 P99 柱状图与基线对比；
2. **时间线查证**：由评委或学生任选一条慢请求，展开 7 轨微秒级对齐时间线（请求本身 / Runnable 等待 / 同核竞争者 / 同步读 `pread64` / 读内睡眠 / 块请求 I/O / 回收·syscall·futex），勾选支持判断的证据 ID；
3. **防泄题揭晓**：盲测揭晓前 HTTP 响应严格由 `BlindProjection` 生成，不包含结论字段；点击“揭晓系统判定与真值”后调 `POST /api/case/{id}/reveal`，同步核对“作答 vs 确定性规则判定 vs 注入真值”，并可展开同一份 `Report` 渲染的 Markdown 报告与 `data_quality` 质量表。

---

## 第 7 章 构建、发布与复现规范

- **构建产物**：`dist/osdiag-linux-arm64`（AArch64 静态 ELF）、`dist/osdiag-linux-amd64`（X86-64 静态 ELF）。
- **退出清理保证**：`test-e2e`、`test-w2` 和开销基准比对运行前后全机 BPF program、link、map 的 ID 集合。`test-smoke` 单独检查基础观察进程收到 SIGTERM 后调度程序及关联 link 卸载。`test-cpu` 核对定向调度程序与 link。E2E 脚本另行卸载实验文件系统、恢复 I/O 限速并释放两层 loop 设备。
- **一键复现入口**：`make test-smoke`、`make test-cpu`、`make test-e2e`、`make test-w2`、`make test-external`、`make test-cgroup`、`make test-overhead`、`make test-matrix`、`make test-redis`、`make test-stress`。

---

## 第 8 章 开源许可与 AI 辅助开发披露

### 8.1 开源许可
本项目 Go 代码遵循 **Apache-2.0**，`bpf/` 内核探针遵循 **GPL-2.0**，文档与教学材料遵循 **CC-BY-SA 4.0**（详见仓库根目录 [LICENSE](../LICENSE)）。外部依赖仅包含 `github.com/cilium/ebpf` 及其间接依赖（见 `go.mod`）。

### 8.2 AI 辅助工具使用披露（由 `./scripts/gen_ai_disclosure.sh` 自动从 Git 提交记录生成）

本项目在开发与文档整理过程中合理使用了 AI 编程助手（**OpenAI Codex** 与 **Antigravity / Gemini**），所有内核探针行为、归因正确率与性能开销数据均经过真实 Linux 内核实测验证。各提交的 AI 参与范围与验证记录如下：

| 提交 | 日期 | AI 工具 / 模型 | 参与范围 | 人工复核 | 验证结果 |
|---|---|---|---|---|---|
| `500d728` | 2026-11-27 | OpenAI Codex (GPT-6) | Day 1 CO-RE 调度探针、`doctor` 预检与双架构构建骨架 | 待提交前团队终审 | openEuler 24.03 ARM64 `6.12.76-linuxkit` `make test-smoke` 通过 |
| `59c7465` | 2026-11-27 | Antigravity (Gemini 4 Neon) + OpenAI Codex (GPT-6) | `docs/CONTRACT.md`；锁定 `Facts`/`Report` 契约、CPU/IO 规则、6 条反例与 AI trailer 规范 | 待团队复核阈值与实验参数 | 与 Day 1 代码及华东赛规则静态对齐 |
| `af30823` | 2026-11-27 | OpenAI Codex / GPT-6 | `internal/diagnose` 与 `cmd/osdiag`；证据模型、归因规则、Markdown 渲染与 `replay` | 待团队复核 | openEuler 24.03 ARM64 `go test ./internal/diagnose/... ./cmd/osdiag/...` 全通 |
| `22e0e6a` | 2026-11-27 | OpenAI Codex / GPT-6 | CO-RE 调度双起点探针、定向采集、绑核微服与 CPU 竞争实测 | 待团队复核 | 同核覆盖 4,992,188/4,992,791 µs、异核 0 µs、SIGTERM 卸载通过 |
| `2f810c5` | 2026-11-27 | OpenAI Codex / GPT-6 | CO-RE 块 I/O 配对、`Facts` 装配、同步读微服、真实录制与回放验收 | 待团队复核 | 连续两轮 `test-e2e` 通过，JSON/Markdown 回放逐字节一致 |
| `02200bb` | 2026-11-27 | Antigravity (Gemini 4 Neon) | `internal/web` 内嵌盲测单页 HTML、`osdiag serve`、`labs/run` 与 3 份教学实验指导书 | 待团队复核 | 单测全通 + 内置浏览器实测防泄题与 7 轨时间线交互通过 |
| `cb7f34c` | 2026-11-27 | Antigravity (Gemini 4 Neon) | `LICENSE` 与 `scripts/gen_ai_disclosure.sh` | 待团队复核 | 实测自动提取全部 AI 提交生成 Markdown 披露表 |
| `90fc270` | 2026-11-27 | OpenAI Codex / GPT-6 | W2 内存回收、syscall、futex 探针、5s 短时采栈与真实录制 | 待团队复核 | `test-w2` 与回归通过，futex/syscall 命中规则，双栈 66/66 成功 |
| `55e20d5` | 2026-11-27 | OpenAI Codex / GPT-6 | `scripts/bench_overhead.*`、`make test-overhead` 与三档开销实测 | 待团队复核 | 9 轮实测通过，常态 CPU 0.30 ms/s、P99 +0.05%，BPF 无残留 |
| `990b2d3` | 2026-11-27 | Antigravity (Gemini 4 Neon) | `README.md` 与 `docs/DESIGN.md` 初稿 | 待团队复核 | 与 `500d728..55e20d5` 实测数据一致 |
| `3b55be8` | 2026-11-27 | OpenAI Codex (GPT-6) + Antigravity (Gemini 4 Neon) | `docs/AUDIT-v1.md`；v1.0 RC 对抗审计（P0/P1/P2）与 v2.0 整改规划 | 待团队复核 | 核对源码行号与 openEuler 6.6 内核语义 |
| `2a41b4e` | 2026-11-27 | Antigravity (Gemini 4 Neon) | `internal/explain` 只读教学解释器、`internal/web` 防 XSS/8 轨/调用栈面板/50-50 盲测计分、`labs/run` 修复 | 待团队复核 | `go test` 全通 + 内置浏览器实测 5 场景防泄题、符号栈展开、50/50 计分与 `[eID]` 高亮通过 |
| `31ffee6` | 2026-11-27 | OpenAI Codex / GPT-6 | `memcg_reclaim` 探针与 `reclaim.json`、`doctor` 实载、外部进程 `observe --diagnose`、`/proc/kallsyms`+ELF 符号化、4 档开销隔离 | 待团队复核 | `make test-smoke/e2e/w2/external/overhead`、双架构静态 ELF 与全量 `go test ./...`（合入对齐基线窗后）全部通过 |
| `190d07f` | 2026-11-27 | Antigravity (Gemini 4 Neon) | `docs/DESIGN.md`；更新 v2.0 实测数据、外部进程诊断与 AI 披露表 | 待团队复核 | 与 `3b55be8..582b419` 及浏览器 v2.0 实测对齐 |
| `f26b3a7` | 2026-11-27 | OpenAI GPT Pro + Antigravity (Gemini 4 Neon) | `docs/AUDIT-GPT-PRO.md`；归档 GPT Pro 第一轮独立对抗审计（P0-01/02 与 P1-01..07） | 用户发起独立审计 | 原文归档用于 v3.0 整改追踪 |
| `6cc0c97` | 2026-11-27 | Antigravity (Gemini 4 Neon) | `internal/web` 复用 `ResolvedFrame`、JSONL 流式加载与 3 方盲测计分；`internal/explain` 区分 `v1`/`window.v1` | 待团队复核 | `go test -v ./internal/explain/... ./internal/web/...` 全通 |
| `691cbf8` | 2026-11-27 | OpenAI Codex / GPT-6 | 调度提前唤醒修复、独立 syscall 归因、跨窗排空、4096 栈 map、cgroup/IRQ 采集、build-ID 映射与线程存活检查 | 待团队复核 | 全量 `go test/vet`、smoke/e2e/w2/external/cgroup 与双架构静态 ELF 全部通过 |
| `b95f3a7` | 2026-11-27 | OpenAI GPT Pro + Antigravity (Gemini 4 Neon) | `docs/AUDIT-GPT-PRO-R2.md`；归档 GPT Pro 第二轮独立复审（79/100，R1–R7） | 用户发起独立复审 | 原文归档用于 v3.1 闭环追踪 |
| `d629057` | 2026-11-27 | Antigravity (Gemini) | `internal/web` 原因栈覆盖口径对齐（2/16、4/10、5/22）、`nearest_unbounded` 展示、降级作用域盲测评分与 `window.v1` 渲染修复（R3/R4/R5/R7） | 已复核并单测验证 | `go vet` 与 `go test -v ./internal/web/... ./internal/explain/...` 全通 |
| `8de247d` | 2026-11-27 | OpenAI Codex / GPT-6 | 取消无时间关联组配额唯一归因、保守上界 quota/IRQ 混淆门控、三类采栈全断言、当前版本 4 档 × 4 轮开销重测与 `cgroup_confounded.jsonl` 归档（R1/R2/R6） | 已复核全量 diff | `go vet/test`、smoke/e2e/w2/external/cgroup、16 窗开销基准与双架构静态 ELF 全部通过，BPF 零残留 |
| `a840ea0` | 2026-11-27 | OpenAI Codex / GPT-6 | 冻结算法边界验证集（`matrix_test.go`）、真实内核正负场景采集脚本（`test_kernel_matrix.sh`/`eval_matrix.py`）与两层分离评估报告 | 已复核并定位两项真实问题 | 暴露 `window.v1` 高频短睡眠误报与健康窗口契约对齐需求，实跑 BPF 零残留 |
| `12ef4d2` | 2026-11-27 | OpenAI Codex / GPT-6 | 未修改 Redis 7.2 六阶段单变量因果干预脚本、独立 RESP2 客户端、归档录制 `redis_intervention.jsonl` 与实验报告 | 已复核全量对照与 25% 配额边界说明 | 18 个正式窗、24 份现场/保存/回放逐字节一致，BPF 零残留 |
| `1eed644` | 2026-11-27 | Antigravity (Gemini) | `window.v1` 短睡眠误报修复、28 项冻结矩阵、答辩脚本 `DEFENSE-SCRIPT.md` 与文档对齐 | 已复核并重跑全量矩阵与 Redis 干预 | 真实内核 10/10 条件准确率、0% FPR、8/8 覆盖、28/28 冻结通过 |
| `a354206` | 2026-11-28 | OpenAI GPT Pro + OpenAI Codex | `docs/AUDIT-GPT-PRO-R3.md`；归档 GPT Pro 第三轮独立复审（85/100，零 P0，识别 N1/N2/N3/R5） | 自动化抓取并双次核验逐字节稳定 | 原文归档用于 v4.1 闭环 |
| `ef5b3ef` | 2026-11-28 | Antigravity (Gemini) | `internal/web` 彻底关闭 R5 三个盲测评分绕过、N3 累计计数卡片化、R3-P2 严格引用区间覆盖 | 已单测验证全部 3 项绕过与覆盖边界 | `go vet` 与 `go test -v ./internal/web/...` 全通 |
| `1c16cb4` | 2026-11-28 | OpenAI Codex (GPT-6) | N1 累计计数真实采样区间与未覆盖缺口门控、N2 完整等待分布与短调用混因保留、Redis 直方图与 25% 边界归档、高压退化恢复实测 | 已复核核心 diff 与 8 项验收 | ARM64 LinuxKit 6.12.76 8 项全通，BPF 零残留 |
| `82bc54e` | 2026-11-28 | Antigravity (Gemini) | 原生 openEuler 24.03 LTS（Linux 6.6）双架构零编译依赖验收脚本与 `arm64`/`x86_64` 证据包归档 | 已复核双架构指纹、14 探针与回放 | `6.6.0-28.0.0.34.oe2403` `aarch64` 与 `x86_64` 均 6/6 通过 |
| `8e41ed9` | 2026-11-29 | OpenAI GPT Pro + OpenAI Codex | `docs/AUDIT-GPT-PRO-R4.md`；归档 GPT Pro 第四轮独立复审（**91/100**，零 P0） | 自动化双次稳定提取 | 原文归档用于 v4.3 冲 94+ 闭环 |
| `a045539` | 2026-11-29 | Antigravity (Gemini) | `internal/web` 闭合 R5 联合配额+IRQ 与必需域评分、N3 切题卡片清空、P2-1 双 syscall 链、P2-3 文档数据同步 | 已单测验证全部 4 项 | `go vet` 与 `go test -v ./internal/web/...` 全通 |
| `16f0bdb` | 2026-11-29 | OpenAI Codex (GPT-6) | 核心 `Report.RejectionScopes`、P2-2 `cpu_accounting` 缺域拒判、压力录制显式 `replay`+`cmp`+SHA-256 校验 | 已授权补齐 5 个合成单测质量域 | 全量 `go vet/test`、7 份归档与 9 窗压力录制逐字节一致、BPF 零残留 |
| `c3266b8` | 2026-11-29 | Antigravity (Gemini) | `internal/web` 接入 `RejectionScopes`；原生 openEuler 6.6 双架构 `futex`/`block_io`/`direct_reclaim` 三类事件链正负例脚本与证据归档 | 已复核 12 份录制回放与双架构原始/过滤快照 | 原生 `6.6.0-28.0.0.34.oe2403` `aarch64` 与 `x86_64` 均 4/4 通过 |
| `1e1388b` | 2026-11-29 | OpenAI GPT Pro + OpenAI Codex | `docs/AUDIT-GPT-PRO-R5.md`；归档 GPT Pro 第五轮独立复审（**94/100，零 P0、零 P1**） | 自动化双次稳定提取 | 原文归档，两项 P1 全部关闭 |

*(注：向官方 GitLab 正式提交前，须由团队成员完成代码与文档逐项审阅，并在最终版本更新“人工复核”列及 x86_64 实测结果。)*

---

## 第 9 章 操作系统教学实验包

配套 4 份教学指导书与一键运行入口 `./labs/run`：
- **实验一（[labs/cpu.md](../labs/cpu.md)）**：同核 CPU 抢占 vs 异核满载对照，理解 `sched_wakeup` 与 `TASK_RUNNING` 抢占切出双起点；
- **实验二（[labs/io.md](../labs/io.md)）**：同一服务同步块 I/O 阻塞观测，理解 `pread64` 睡眠、`request` 配对与 `kworker` 完成上下文边界；
- **实验三（[labs/blind.md](../labs/blind.md)）**：防泄题盲测实验，按“选对根因（50%）+ 勾选证据命中 `evidence_ids`（50%）”双维计分；
- **实验四（[labs/cfs-throttle.md](../labs/cfs-throttle.md)）**：内核调度器补丁实验，亲手给 openEuler `OLK-6.6` `kernel/sched/fair.c` 添加 CFS 带宽节流静态 tracepoint，并通过原版 vs 补丁版 Redis A/B 对照拆解 cgroup 限流与同核抢占。
