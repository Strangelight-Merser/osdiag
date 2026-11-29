# osdiag

基于 **eBPF CO-RE + Go** 的 openEuler 系统异常观测、确定性根因定位与操作系统教学实验工具。

> 2026 年全国大学生计算机系统能力大赛 · 操作系统设计赛 · 华东区域赛（操作系统应用开发赛道）参赛作品。

## 核心特点

- **openEuler OLK-6.6 最小调度器内核补丁 + 双模式无缝降级**：针对原版 Linux 6.6 缺少 CFS 带宽限流静态事件导致的盲区，提供基于 `6.6.0-28.0.0.34.oe2403` 的 140 行最小内核补丁（[kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch](kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch)），在 `kernel/sched/fair.c` 暴露 `sched:sched_cfs_throttle` / `sched:sched_cfs_unthrottle`，并联动 `cgroup:cgroup_attach_task` 防止窗内 `A→B→A` 迁组误归因。同一份静态二进制启动时自动探测：在原版内核走 `fallback` 保守兼容（扣除全部已知 runnable，避免纯配额误报 `slow_syscall`）；在补丁内核自动启用 `available` 精确模式，实现纯 25% 配额准确归因 `cgroup_throttle` 及 10%/5% 混部下同一窗口 `cpu.cfs_throttle.v1` 与 `cpu.same_core.v1` 精确三项拆分（详见[OLK-6.6 补丁与 A/B 实机对照](docs/olk66-cfs-throttle.md)）。
- **单二进制零依赖跨架构交付**：通过 `bpf2go` 在构建期嵌入 CO-RE eBPF 字节码，产出 `linux/arm64`（~9.8 MB）与 `linux/amd64`（~9.8 MB）静态 ELF，目标 openEuler 机器免装 Go、Clang 或 Python。
- **五类典型异常全覆盖 + 异常触发短时采栈**：
  1. CPU 调度延迟与同核竞争（`sched_wakeup(_new)` + `TASK_RUNNING` 抢占切出双起点）
  2. 同步块 I/O 延迟抖动（`pread64` + 读内睡眠 + 内核 `request` 身份配对 `issue → complete`）
  3. 内存直接回收（目标 TID 全局 / memcg 回收事件配对，缺页单列为背景）
  4. 高耗时系统调用热点（ARM64 / x86_64 双架构编号映射）
  5. 锁 / futex 阻塞等待（剔除立即返回的 `EAGAIN`，仅计实际睡眠）
  - 仅在异常窗口触发 **5 秒采栈 + 30 秒冷却**，常态路径使用内核有界 map 聚合。四档对照可分别量化定向观测和触发采栈的增量，见[开销实测](docs/overhead-benchmark.md)。
- **单一事实来源与确定性归因**：实时采集与离线 `osdiag replay` 共用唯一纯函数 `Decide(Facts) Report`，每条结论绑定可核验的 `evidence_ids` 与 `data_quality`（证据不足或双因同时成立直接降级返回 `insufficient_evidence`，绝不靠猜测或 LLM 幻觉定根因）。
- **一体化 OS 教学与盲测演示台**：内置原生单页 HTML（`osdiag serve --blind`），揭晓前后端严格通过 `BlindProjection` 剥离结论字段防泄题，配套 4 份 OS 实验指导书（`labs/cpu.md`、`labs/io.md`、`labs/blind.md` 及新增内核补丁实验 `labs/cfs-throttle.md`）。五类异常的真实内核录制位于 `testdata/recordings/`，原版 vs 补丁版 OLK-6.6 A/B 对照归档位于 `testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz`。

## 演示视频

- 现场演示与盲测回放视频链接：*[待录屏上传后填入公开访问链接]*

## 快速开始

### 1. 内核环境预检与实时观测（目标 Linux / openEuler 24.03）

```bash
# 检查系统架构、内核版本、/sys/kernel/btf/vmlinux、产品 CO-RE 对象与基础、定向两档 tracepoint 挂载权限
sudo ./dist/osdiag-linux-arm64 doctor

# 实时输出每秒调度窗口 JSONL（支持 --pid / --tid 定向过滤）
sudo ./dist/osdiag-linux-arm64 observe --windows 5 --top 5

# P 为进程 PID，T 为其线程 TID。将定向观测的五个窗口存入一个新文件
sudo ./dist/osdiag-linux-arm64 observe --pid "$P" --tid "$T" --diagnose --windows 5 --save windows.jsonl
./dist/osdiag-linux-arm64 replay --format text windows.jsonl
```

### 2. 离线回放真实内核录制（免 root）

```bash
# 重新运行 Decide(Facts) 并输出 Markdown 诊断报告
./dist/osdiag-linux-arm64 replay --format md testdata/recordings/cpu.json
./dist/osdiag-linux-arm64 replay --format md testdata/recordings/io.json
./dist/osdiag-linux-arm64 replay --format md testdata/recordings/futex.json
./dist/osdiag-linux-arm64 replay --format md testdata/recordings/syscall.json
./dist/osdiag-linux-arm64 replay --format md testdata/recordings/reclaim.json
```

### 3. 启动 OS 教学盲测控制台（免 root）

```bash
# 盲测模式：打乱样本顺序、匿名化名称，揭晓前仅下发 Facts 事实投影
./labs/run blind

# 教学回放模式：展示启动器选择的 4 份真实内核录制的微秒级时间线与锁定判定
./labs/run replay
```
浏览器打开 `http://127.0.0.1:8080`。

### 4. 从源码构建与一键验收（基于 openEuler 24.03 容器）

```bash
make test-smoke      # 双架构静态构建 + doctor + observe + SIGTERM 探针卸载验证
make test-cpu        # 同核 CPU 竞争正例 vs 异核满载反例真内核实测
make test-e2e        # 同一服务分别慢在 CPU 与块 I/O 的双场景录制与离线回放一致验证
make test-w2         # futex、syscall、reclaim 探针与短时采栈真内核验证
make test-external   # 外部进程概览、诊断、退出检测与 JSONL 回放
make test-cgroup     # 同核竞争 vs 祖先 cgroup cpu.max 配额混淆对照
make test-overhead   # 同机四档（off / steady / targeted_no_stack / triggered_stack）开销实测
make test-matrix     # 真实内核正负验证矩阵 + 28 项冻结算法边界测试
make test-redis      # 未修改 Redis 7.2 六阶段单变量因果干预演示
```

## 目录结构

| 路径 | 说明 |
|---|---|
| `kernel/` | openEuler `OLK-6.6`（`6.6.0-28.0.0.34.oe2403`）CFS 带宽节流静态 tracepoint 最小补丁与构建指南 |
| `bpf/` | C eBPF CO-RE 探针源码（调度、CFS 带宽节流、块 I/O、内存回收、syscall、futex、采栈） |
| `internal/doctor/` | 运行时内核 BTF、tracefs、可选 OLK-6.6 节流扩展与最小 BPF 加载/卸载预检 |
| `internal/collect/` | `bpf2go` 嵌入、每秒窗口拉取、目标事件配对、`Facts` 装配与短时采栈 |
| `internal/diagnose/` | 纯 Go 确定性归因引擎 `Decide(Facts)`、CFS 节流区间拆分与保守上界混淆门控、Markdown 渲染、盲测投影与反例单测 |
| `internal/explain/` | 只读确定性教学解释器与可选 OpenAI-compatible 解释适配层（含 `[eID]` 引用校验） |
| `internal/web/` | `go:embed` 原生单页盲测 HTML/JS/CSS 与防泄题 HTTP 服务 |
| `internal/labsvc/` | 单串行绑核教学微服（固定计算 + 对齐 `O_DIRECT` 同步读）与压测录制 |
| `labs/` | `./labs/run` 统一入口与 `cpu.md`、`io.md`、`blind.md`、`cfs-throttle.md` 四份教学实验指导书 |
| `docs/` | 设计文档（[DESIGN.md](docs/DESIGN.md)）、模块契约（[CONTRACT.md](docs/CONTRACT.md)）、OLK-6.6 补丁与 A/B 实机对照（[olk66-cfs-throttle.md](docs/olk66-cfs-throttle.md)）、原生 openEuler 6.6 双架构验收（[openeuler66-verification.md](docs/openeuler66-verification.md)）、多场景矩阵（[evaluation-matrix.md](docs/evaluation-matrix.md)）、Redis 干预（[redis-intervention.md](docs/redis-intervention.md)）与答辩手册（[DEFENSE-SCRIPT.md](docs/DEFENSE-SCRIPT.md)） |
| `testdata/recordings/` | 5 份 `v1` 录制（`cpu`/`io`/`futex`/`syscall`/`reclaim`）与 2 份 `window.v1` JSONL 录制（`cgroup_confounded`/`redis_intervention`） |

## 文档与开源协议

- 完整设计实现文档：[docs/DESIGN.md](docs/DESIGN.md)（含架构、规则与反例、实测数据、教学实验及完整 AI 工具使用披露表）
- 模块契约规范：[docs/CONTRACT.md](docs/CONTRACT.md)
- 开源协议：Go 用户态代码遵循 **Apache-2.0**，`bpf/` 内核探针遵循 **GPL-2.0**，文档遵循 **CC-BY-SA 4.0**（详见 [LICENSE](LICENSE)）。
