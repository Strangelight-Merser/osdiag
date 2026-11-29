# 归档数据与算法版本对照清单（ARCHIVE-MANIFEST）

本仓库保存的所有 `kernel_run` 录制均遵守**“原始事实（`Facts`）永不篡改、派生裁定（`Report`）随确定性规则版本演进”**原则。

- **`Facts`（采集输入）**：由内核探针与 `/proc` / `cgroup2` 现场采集生成，包含 `schema_version`、`ruleset`、`origin`、`window`、`victim`、`evidence`、`data_quality`、`scheduling`、`stack_samples` 等原始字段。任何版本升级均保持 `Facts` **逐字节不变**。
- **`Report` 派生字段**：`status`、`suspected_cause`、`rule_id`、`evidence_ids`、`reasons`、`rejection_scopes`、`window_durations` 均由 `osdiag replay` 对同一份 `Facts` 调用当前 `internal/diagnose.Decide()` 确定性重算。

> **验收三层口径**：
> 1. **原始事实不变**：对历史归档执行 `osdiag replay` 后，全部 `Facts` 字段必须与归档逐字节一致；
> 2. **当前版本裁定正确**：对 `v5.1+` 规则修复的历史缺陷（例如从独立 `slow_syscall` 中扣除全部已知 `runnable`），当前 `replay` 输出应体现修复后的正确裁定，而不应为追求跨大版本 `cmp == 0` 回退正确规则；
> 3. **同版本字节一致**：同一引擎版本生成的归档（如下表第一类）执行 `osdiag replay --format jsonl`，与原文件逐字节一致（`cmp` 返回 0）。

---

## 一、`v5.1+` 当前引擎逐字节一致归档

以下录制与当前 `internal/diagnose.Decide()` 引擎（含 `cfs_throttle` 精确拆分、`runnable` 全量扣减及新版 `window_durations`）执行 `osdiag replay --format jsonl` **逐字节一致**（`facts_diff = 0`, `wd_only = 0`, `verdict_diff = 0`）：

| 路径 | 行数 | 采集内核 / 来源 | 说明 |
|---|---:|---|---|
| `testdata/recordings/cpu.json` | 1 | ARM64 LinuxKit 6.12 | 请求级 CPU 同核竞争正例 |
| `testdata/recordings/io.json` | 1 | ARM64 LinuxKit 6.12 | 请求级同步块 I/O 正例 |
| `testdata/recordings/futex.json` | 1 | ARM64 LinuxKit 6.12 | 请求级 Futex 竞争正例（含双栈） |
| `testdata/recordings/syscall.json` | 1 | ARM64 LinuxKit 6.12 | 请求级慢 syscall 正例（含双栈） |
| `testdata/recordings/reclaim.json` | 1 | ARM64 LinuxKit 6.12 | 请求级直接内存回收正例（含双栈） |
| `testdata/recordings/cgroup_confounded.jsonl` | 8 | ARM64 LinuxKit 6.12 | 祖先配额与 IRQ 混淆正负例 |
| `testdata/recordings/redis_intervention.jsonl` | 24 | ARM64 LinuxKit 6.12 | Redis 7.2 六阶段因果干预（原始 24 行 `Facts` 未改动；第 11、22–24 行派生字段已按 `v5.1` 刷新） |
| `testdata/recordings/redis_quota25_boundary.jsonl` | 8 | ARM64 LinuxKit 6.12 | Redis 25% 配额边界记录 |
| `testdata/recordings/olk66_aba_migration.jsonl` | 3 | ARM64 openEuler `6.6.0.osdiag` | 非主线程整进程 `A→B→A` 往返迁组保护与第 3 窗恢复 |
| `testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz` | 42（10 阶段文件） | ARM64 openEuler `6.6.0-28` vs `6.6.0.osdiag` | 原版 vs 补丁版 Redis 7.2 五阶段 A/B 全套实机归档（含双侧 `manifest.json`） |

---

## 二、`pre-v5.1` 历史压缩归档（保留原件 + 版本重算说明）

以下压缩归档保留了采集当时（`v5.1` 引入 `runnable` 全量扣减规则更新部分 `window_durations` 数值之前）的完整现场输出，**未篡改原包内容**。使用当前 `v5.1+` 引擎重算时，全部 `Facts` 逐字节不变，差异严格限定在下表范围：

| 归档路径 | 采集版本 | `Facts` 差异 | 仅 `window_durations` 变化行数 | 裁定变化行数 | 具体说明 |
|---|---|---:|---:|---:|---|
| `testdata/recordings/stress_recovery.jsonl.gz` | `pre-v5.1` | 0 | 5（第 1、2、7、8、9 行） | 0 | 9 窗裁定完全一致（1–2、7–9 `slow_syscall`，3–6 `lost_events`）。原文件 SHA-256：`25a1c8ab9c89dbdb9c44ac6372ad1aa9cc485f4011df0a53ec616be4abce8161`；`v5.1+` replay 输出 SHA-256：`c9680e32f6b596004b3d55b3cf28fb29928f9752f5f74a382ca88728f9099a6f`。 |
| `testdata/recordings/redis_quota25_mixed_run.tar.gz` | `pre-v5.1` | 0 | 0 | 3（`all` 第 22–24 行） | `v5.1` 从独立 `slow_syscall` 中扣除全部已知 `runnable` 后，`all` 第 22–24 行（15% 纯配额阶段，`cpu_max = "15000 100000"`，无精确 CFS 探针）从旧版误报 `slow_syscall` 修正为保守拒判 `insufficient_coverage`（同步更新对应派生时长与引用）；与刷新后的平铺 `redis_intervention.jsonl` 第 22–24 行一致。 |
| `testdata/evaluation/linuxkit-arm64.tar.gz` | `pre-v5.1` | 0 | 8（`cache.jsonl` 4 行、`low_python.jsonl` 4 行） | 0 | 全部 19 个计分样本裁定与混淆矩阵完全不变。 |
| `testdata/evaluation/openeuler66-arm64-evidence.tar.gz` | `pre-v5.1` | 0 | 3（`external-sleep.jsonl` 3 行） | 0 | 全部裁定不变；`cgroup-control.jsonl` 8 行逐字节一致。 |
| `testdata/evaluation/openeuler66-amd64-evidence.tar.gz` | `pre-v5.1` | 0 | 3（`external-sleep.jsonl` 3 行） | 0 | 全部裁定不变；`cgroup-control.jsonl` 8 行逐字节一致。 |
| `testdata/evaluation/openeuler66-arm64-chains.tar.gz` | `pre-v5.1` | 0 | 24（6 文件 × 4 行） | 0 | 全部 `futex` / `block_io` / `direct_reclaim` 正负例裁定不变。 |
| `testdata/evaluation/openeuler66-amd64-chains.tar.gz` | `pre-v5.1` | 0 | 20（5 文件 × 4 行；`reclaim-pos.jsonl` 4 行逐字节一致） | 0 | 全部 `futex` / `block_io` / `direct_reclaim` 正负例裁定不变。 |

> 汇总：在全部 44 个独立录制输入（219 行）中，原始 `Facts` 差异为 **0**；`v5.1+` 新归档逐字节一致；历史 `pre-v5.1` 压缩包共 63 行仅更新 `window_durations` 派生字段，另 3 行（`redis_quota25_mixed_run.tar.gz::all` 第 22–24 行）体现 `v5.1` 消除 `fallback` 纯配额误报的预期修复。
