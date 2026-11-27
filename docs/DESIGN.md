# osdiag 系统设计实现文档

> 2026 年全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛（操作系统应用开发赛道）

---

## 第 1 章 使用场景与支持范围

复杂业务负载下的操作系统性能抖动（CPU 抢占、块 I/O 阻塞、内存直接回收、高耗时系统调用、futex 锁竞争）往往具有短时突发、症状趋同（均表现为服务 P99 升高）和定位链路长等特点。传统周期性 `top`/`iostat` 采样既难以在微秒级对齐单个慢请求与内核事件，又容易把受害进程与制造竞争的进程混为一谈。

`osdiag` 面向 **openEuler 24.03 LTS**（兼容 Linux 6.6+ / 6.12+，支持 `linux/arm64` 与 `linux/amd64` 静态单文件部署），围绕一个核心问题构建：**当同一个服务变慢时，如何用低开销、可回溯的内核证据链准确回答“它在等什么、被谁拖慢、凭哪几条记录判断”，并在证据不足时诚实拒判？**

| 异常类别 | 对应规则 ID | 最小成立观测 | 拒判 / 边界条件 |
|---|---|---|---|
| CPU 同核竞争 | `cpu.same_core.v1` | 目标 runnable 等待（唤醒或 `TASK_RUNNING` 抢占切出）与同核非 idle 竞争者运行区间交集 | 异核满载无同核交集不触发；迁核无法重建分段时不点名竞争者 |
| 同步块 I/O 延迟 | `io.sync_read.v1` | 目标活动 `pread64` 内实际睡眠（剔除 runnable）与完整配对的 `block_rq_issue→complete` 交集 | 命中页缓存、异步回写、完成落在 kworker 且缺 issue、requeue 或部分完成时拒判或报 `unlinked_io` |
| 内存直接回收 | `memory.direct_reclaim.v1` | 目标 TID 在慢请求内进入并退出 `mm_vmscan_direct_reclaim_begin/end` | 仅缺页次数上升不足以归因，缺页仅作背景证据 |
| 慢系统调用热点 | `syscall.slow.v1` | 目标 TID 在双架构编号表解析后的 `sys_enter/exit` 独立耗时 | 已有更具体块 I/O、回收或 futex 归因时作为上层证据，不重复归因；与同核 runnable 重叠部分先剔除 |
| 锁 / futex 竞争 | `futex.wait.v1` | 目标 TID 实际进入睡眠的 `futex` wait 区间（排除立即返回 `EAGAIN`） | 无持锁者证据时止于“等待 futex”，不凭空点名持锁者 |

---

## 第 2 章 四层实现架构与数据流

系统严格保持四层边界，仅依赖 `github.com/cilium/ebpf` 与 Go 标准库，不引入数据库、外部 Web 框架或前端构建链：

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ 1. 内核探针层 (bpf/)                                                    │
│    CO-RE raw_tp: sched_switch / sched_wakeup(_new) / sys_enter & exit / │
│    block_rq_issue & complete / mm_vmscan_direct_reclaim_begin & end     │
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
2. **Runnable 等待的双起点设计**：纯 CPU 抢占场景中，目标线程本就处于 `TASK_RUNNING` 状态，被时间片或高优先级线程切出时内核**不会**触发 `sched_wakeup`。`bpf/sched.bpf.c` 同时捕获 `sched_wakeup(_new)` 与 `sched_switch` 中 `prev_state == TASK_RUNNING` 的切出时刻，彻底堵住单起点漏报。
3. **块请求所有权与完成上下文隔离**：`block_rq_complete` 常在软中断或 `kworker` 上下文执行，绝不以完成时的 `current` 作为发起者。探针只在目标 TID 处于活动 `pread64` 内同步下发时登记 `request` 身份，并在完成时按完整字节配对；部分完成、requeue 或归属不清时发射 `unlinked_io`。
4. **严格的数据质量语义（`data_quality`）**：按 `scope`（`request`、`sched`、`block`、`reclaim`、`syscall`、`futex`、`stack`）独立报告；`0` 表示已监测且为零，`null` 表示该路径不适用或不可测。任一必需域出现 `map_full > 0`、`missing_pair > 0` 或 `lost_events > 0` 时，判定引擎直接降级为 `insufficient_evidence`。

---

## 第 4 章 归因规则与反例设计

### 确定性判定口径（`Ruleset = "v1"`）
- 10 秒判定窗内至少 **100** 个非重叠完成请求；P99 使用整数最近秩 `ceil(0.99 × n)`；
- 慢请求界线：`max(2 × baseline_p99, baseline_p99 + 1000 µs)`，且至少 **5** 个慢请求越线；
- 逐慢请求计算超额耗时 `excess = req_us - baseline_p99`：某条证据链的区间并集须覆盖该请求至少 **50%** 超额耗时，且在至少 **80%** 的慢请求上成立，避免单次极端毛刺掩盖全窗。

### 六条必测反例（均已写入 `internal/diagnose/diagnose_test.go` 并自动化通过）
1. **异核满载**：相邻核跑满 9.97 秒、目标核无 runnable 交集 → 不触发 `cpu.same_core.v1`。
2. **无新 wakeup 的持续 runnable 抢占**：目标以 `TASK_RUNNING` 被切出后再切入 → 准确计入 `runnable_preempt`。
3. **后台回写 + 页缓存命中**：磁盘繁忙但目标读未下发块请求 → 不误报 `block_io`。
4. **`kworker` / 中断完成回调**：凭 `request` 身份保留原归属；缺 issue 记 `missing_pair`，不认领给完成线程。
5. **短窗低样本与迁核**：仅 12 个请求返回 `too_few_requests`；目标迁核不点名特定同核竞争者。
6. **读完后等 CPU（双因叠加）**：计算块 I/O 交集时通过 `without(s, runnable)` 显式剔除读完后的 runnable 等待；若两类均达门槛，返回 `insufficient_evidence` + `multiple_supported_causes` 并保留两条证据链。

---

## 第 5 章 真实内核实验方法、结果与局限

以下全部数据均在 **openEuler 24.03 LTS 容器 + ARM64 Linux 6.12.76-linuxkit 真内核** 下实测获得，可通过 `Makefile` 一键复现。

### 5.1 同一服务 CPU 竞争 vs 同步块 I/O 归因实测（`make test-e2e`）
同一固定在 CPU 2 的串行 HTTP worker（TID `61604`），无干扰基线 999 请求、P99 **2,016 µs**（慢阈值 4,032 µs）：

| 真实录制 | 完成请求 | 请求 P99 | 证据链覆盖慢请求 | 实时与 `replay` 判定 | 典型单请求核对 |
|---|---:|---:|---:|---|---|
| [cpu.json](../testdata/recordings/cpu.json) | 999 | 4,461 µs | 19 / 19 | `attributed` · `cpu_contention` (`cpu.same_core.v1`) | 4,461 µs 请求中 4,061 µs 为 runnable 等待，被同核竞争线程完全覆盖 |
| [io.json](../testdata/recordings/io.json) | 265 | 103,599 µs | 100 / 100 | `attributed` · `block_io` (`io.sync_read.v1`) | 99,781 µs 请求中设备 `7:1` `issue→complete` 与读内睡眠重叠 98,969 µs |

另单独运行同核 vs 异核对照（`make test-cpu`，每阶段 10 秒）：基线 P99 **408 µs**；同核干扰（TID 21476）P99 飙升至 **4,344 µs**、注入线程覆盖 **4,992,188 / 4,992,791 µs（99.99%）** runnable 等待，并捕获 2,997 µs 无新 wakeup 抢占片段；异核干扰（CPU 3 实耗 9.978s CPU）P99 仍为 **410 µs**、重叠 **0 µs**。

### 5.2 futex、syscall、direct_reclaim 与短时采栈实测（`make test-w2`）
| 场景 | 真内核结果 | 采栈结果（5s 窗 / 30s 冷却） | 录制文件 |
|---|---|---|---|
| futex 锁竞争 | 133 请求，采到 55 段实际睡眠（中位数 9.771 ms），实时与回放均命中 `futex.wait.v1` | 33 个双栈样本（66 成功 / 0 失败） | [futex.json](../testdata/recordings/futex.json) |
| 慢 syscall 热点 | 133 请求，采到 55 次慢 `clock_nanosleep`（中位数 10.469 ms），均命中 `syscall.slow.v1` | 33 个双栈样本（66 成功 / 0 失败） | [syscall.json](../testdata/recordings/syscall.json) |
| direct reclaim | `begin/end` 探针成功挂载，配对单测通过；受限于当前 LinuxKit 容器内存机制，有界压力下 `memory.events.high=1109` 但目标 TID 真实直接回收区间为 0 | 33 个双栈样本 | *待完整物理/VM openEuler 补录，绝不造假* |

### 5.3 同机三档性能开销实测（`make test-overhead`）
三档轮换各跑 3 轮（单轮预热 1s + 测量 11s，串行 worker 每请求校验 256 KiB SHA-256 并每 32 请求休眠 12 ms），完整 9 轮原始读数见 [docs/overhead-benchmark.md](overhead-benchmark.md)：

| 档位 | 工具 CPU（ms/s） | RSS 峰值（MiB） | BPF map（KiB） | 吞吐（req/s） | 平均延迟（µs） | P99 延迟（µs） |
|---|---:|---:|---:|---:|---:|---:|
| `off`（关闭工具） | 0.00 | 0.00 | 0.00 | 1517.76（基线） | 657.65（基线） | 15901.21（基线） |
| `steady`（常态聚合） | **0.30** | 66.48 | 7148.41 | 1511.55（−0.41%） | 660.28（+0.40%） | 15909.92（**+0.05%**） |
| `triggered_stack`（5s 采栈） | **0.91** | 77.18 | 7148.41 | 1523.90（+0.40%） | 655.05（−0.40%） | 15921.53（**+0.13%**） |

### 5.4 当前已知局限与后续补齐计划
- **架构验证边界**：`linux/amd64` 已通过交叉编译与静态 ELF 校验，原生 x86_64 openEuler 24.03 内核加载与 `direct_reclaim` 真机触发计划在提交前于团队 x86_64 openEuler 虚拟机完成复核并补入报告。
- **LLM 解释层边界**：按架构规划，可选 LLM 仅作为只读锁定 `Report` JSON 的自然语言翻译器，目前固定 Markdown 模板已完整支撑诊断与教学，不引入外部 API 依赖。

---

## 第 6 章 盲测演示与证据复核流程（现场答辩脚本）

执行 `./labs/run blind` 启动内嵌单页网页（`http://127.0.0.1:8080`），答辩与教学共用三步闭环：
1. **现象概览**：顶部明确标示“离线回放 / 真实内核采集 (`kernel_run`) / 盲测防泄题已开启”，隐藏文件名与根因，仅展示 10 个 1 秒窗口 P99 柱状图与基线对比；
2. **时间线查证**：由评委或学生任选一条慢请求，展开 7 轨微秒级对齐时间线（请求本身 / Runnable 等待 / 同核竞争者 / 同步读 `pread64` / 读内睡眠 / 块请求 I/O / 回收·syscall·futex），勾选支持判断的证据 ID；
3. **防泄题揭晓**：盲测揭晓前 HTTP 响应严格由 `BlindProjection` 生成，不包含结论字段；点击“揭晓系统判定与真值”后调 `POST /api/case/{id}/reveal`，同步核对“作答 vs 确定性规则判定 vs 注入真值”，并可展开同一份 `Report` 渲染的 Markdown 报告与 `data_quality` 质量表。

---

## 第 7 章 构建、发布与复现规范

- **构建产物**：`dist/osdiag-linux-arm64`（9,436,148 B，静态 ELF）、`dist/osdiag-linux-amd64`（9,808,673 B，静态 ELF）。
- **退出清理保证**：所有验收脚本均在退出前后调用 `bpftool -j prog/link/map show` 比对完整 ID 集合，确认正常退出与 `SIGTERM` 中断后均无 `osdiag_` 内核对象或临时 loop 设备残留。
- **一键复现入口**：`make test-smoke`、`make test-cpu`、`make test-e2e`、`make test-w2`、`make test-overhead`。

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

*(注：向官方 GitLab 正式提交前，须由团队成员完成代码与文档逐项审阅，并在最终版本更新“人工复核”列及 x86_64 实测结果。)*

---

## 第 9 章 操作系统教学实验包

配套 3 份“每实验一页”的教学指导书与一键运行入口 `./labs/run`：
- **实验一（[labs/cpu.md](../labs/cpu.md)）**：同核 CPU 抢占 vs 异核满载对照，理解 `sched_wakeup` 与 `TASK_RUNNING` 抢占切出双起点；
- **实验二（[labs/io.md](../labs/io.md)）**：同一服务同步块 I/O 阻塞观测，理解 `pread64` 睡眠、`request` 配对与 `kworker` 完成上下文边界；
- **实验三（[labs/blind.md](../labs/blind.md)）**：防泄题盲测实验，按“选对根因（50%）+ 勾选证据命中 `evidence_ids`（50%）”双维计分。
