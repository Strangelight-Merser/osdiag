# openEuler OLK-6.6 CFS 带宽节流内核补丁与 A/B 实机对照

## 1. 为什么必须改动内核

原版 openEuler 24.03 LTS（`6.6.0-28.0.0.34.oe2403`）只在 cgroup v2 的 `cpu.stat` 中暴露组级累计值 `nr_throttled` 和 `throttled_usec`，在 `kernel/sched/fair.c` 的 `throttle_cfs_rq()` / `unthrottle_cfs_rq()` 路径上没有静态 tracepoint。由此带来两个仅靠现成 tracepoint 与用户态计数器无法消除的观测盲区：

1. **纯配额限流只能保守拒判，无法正面确认 `cgroup_throttle`**：当工作线程在系统调用内进入就绪态却因 CFS 配额耗尽被冻结、且同核无非 idle 竞争线程时，扣除已知 `runnable` 等待后（不把调度等待误算为独立 `slow_syscall`），原版内核只能返回 `insufficient_evidence / insufficient_coverage`。
2. **配额限流与同核 CPU 抢占混部无法拆分**：当同核竞争者在扣除粗粒度 `throttled_usec` 预算后仍越过 20% 门槛时，原版内核既无法证实 CFS 节流本身是否同样越线，也无法把目标线程的就绪等待精确切分为 CFS 冻结期与解冻后同核抢占期。

## 2. OLK-6.6 最小内核补丁与成员归属保护

补丁文件：[0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch](../kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch)（基于精确匹配的 `6.6.0-28.0.0.34.oe2403` 源码树，零 fuzz `patch -p1 --fuzz=0` 应用；仅适用于受 CFS 带宽控制约束的 fair-class 线程）。

- **`include/trace/events/sched.h`**：在 `#ifdef CONFIG_CFS_BANDWIDTH` 下新增两个静态 `TRACE_EVENT`：
  - `sched:sched_cfs_throttle(u64 cgroup_id, int cpu, unsigned int nr_queued, s64 quota, u64 period)`
  - `sched:sched_cfs_unthrottle(u64 cgroup_id, int cpu, unsigned int nr_queued, u64 throttled_ns)`
- **`kernel/sched/fair.c`**：
  - 在 `throttle_cfs_rq()` 完成 `cfs_rq->throttled = 1` 与 `cfs_rq->throttled_clock` 更新后，用静态分支 `trace_sched_cfs_throttle_enabled()` 保护发射节流事件（未挂载时为 `NOP`）；
  - 在 `unthrottle_cfs_rq()` 跳过 openEuler 独立的 `CONFIG_QOS_SCHED`（`QOS_THROTTLED`）路径并释放 `cfs_b->lock` 后发射解除节流事件，保证与 `throttle_cfs_rq()` 严格 1:1 配对；
  - `cfs_rq_cgroup_id()` 在 `#ifdef CONFIG_CGROUPS` 下返回 `cgroup_id(cfs_rq->tg->css.cgroup)`。
- **成员归属与迁组保护（无需扩充内核补丁）**：采集器同时挂载内核已有的 `cgroup:cgroup_attach_task`（及 `cgroup_transfer_tasks`），按 `target_tid` 与 `cfs_target_tgid`（处理 `threadgroup=true` 整进程迁移）记录窗内及边界迁组计数，并在每条 `cfs_throttle_span` 证据中保留 `object.cgroup_id`。即使目标线程在窗口内发生 `A→B→A` 往返迁组（起止端点均为 `A`），也会将 `cgroup` 质量域标为 `unavailable / cgroup_membership_changed` 并拒判 `cgroup_unverified`。
  - 真实 `6.6.0.osdiag` 往返迁组复现脚本与归档：[scripts/verify_olk66_aba_migration.sh](../scripts/verify_olk66_aba_migration.sh)、[olk66_aba_migration.jsonl](../testdata/recordings/olk66_aba_migration.jsonl)（窗 2 对非主线程整进程 `A→B→A` 迁组准确拒判 `cgroup_unverified`，且原始节流证据保留 `cgroup_id: 2837`；窗 3 恢复正常多因拆分）。

## 3. 双模式自动适配与同一窗口三项分解

同一份静态二进制（`dist/osdiag-linux-arm64` / `dist/osdiag-linux-amd64`）启动时自动探测：
- **原版内核（`doctor.cfs_throttle == "fallback"`）**：沿用既有 `cpu.stat` 上界守卫（`cgroup_quota_confounded`），同时从独立 `slow_syscall` 剩余耗时中扣除所有已证明的 `runnable` 等待，消除纯配额场景下的 `slow_syscall` 误报。
- **补丁内核（`doctor.cfs_throttle == "available"`）**：内核先写 ringbuf 再删 `cfs_open` 条目，用户态在 cutoff 后先快照 `cfs_open` 再 `Drain()` 实现跨窗无竞态截断；若挂载前 `cfs_rq` 已节流但 `nr_running == 0` 导致 `throttled_clock` 晚于真实节流起点，首窗可能保守计入 `missing_pair` 拒判。

对同一窗口内目标线程在核 $c$ 上的就绪等待并集 $W$、该核节流区间并集 $T$ 与非 idle 同核竞争者运行区间并集 $R$，严格成立三项互斥分解：

$$W = (W \cap T) \;\dot\cup\; ((W \setminus T) \cap R) \;\dot\cup\; ((W \setminus T) \setminus R)$$

- $W \cap T$ 归入 `cpu.cfs_throttle.v1`（`cgroup_throttle`）；
- $(W \setminus T) \cap R$ 归入 `cpu.same_core.v1`（`cpu_contention`）；
- $(W \setminus T) \setminus R$ 为尚未被同核运行片段解释的 runnable 余量。注意区分三个语义不同的量：目标冻结等待 $W \cap T$、组级原始节流区间 $\cup T$、以及 `cpu.stat` 累计增量 `throttled_usec`。

## 4. 原生 openEuler 24.03 LTS ARM64 实机 A/B 对照结果

实验环境：Apple Virtualization.framework HVF 虚拟机（4 vCPU、4 GiB RAM、cgroup v2 `cgroup2fs`），两套内核各运行 1 轮 5 阶段实验（共 42 窗 = 32 正式窗 + 10 预热窗；客户端实测时长与正式窗数严格对齐：B 阶段 4 秒，其余阶段 3 秒），完整构建身份写入归档内 `stock/manifest.json` 与 `patched/manifest.json`：
- **共用二进制 SHA-256**：`783b0d8372d9a1bcdf71d894902efd104da5d96ec58ad889248971c77ed21ba3`（注：本次归档复采锁定该构建，随后合入前端关系评分与文档同步）
- **原版内核**：`6.6.0-28.0.0.34.oe2403.aarch64`（镜像 SHA-256 `daa70551...`，配置 SHA-256 `84fc0220...`，GCC 12.3.1 openEuler，`doctor.cfs_throttle = "fallback"`）
- **补丁内核**：`6.6.0.osdiag`（基线 `6.6.0-28.0.0.34.oe2403` + 补丁 SHA-256 `4f8dbd32...`，镜像 SHA-256 `1e05f3ed...`，配置 SHA-256 `ed9f453f...`，同 GCC 12.3.1 工具链，含 4.8 MiB `/sys/kernel/btf/vmlinux`，`doctor.cfs_throttle = "available"`）

复现脚本：[scripts/verify_olk66_cfs_throttle.sh](../scripts/verify_olk66_cfs_throttle.sh)  
原始证据包：[olk66-cfs-throttle-ab-arm64.tar.gz](../testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz)

| 阶段（客户端时长） | 工况（父组 `cpu.max` / 干扰核） | 客户端 P99（原版 / 补丁） | 原版 `6.6.0-28` 正式窗判定与均值（`fallback`） | 补丁版 `6.6.0.osdiag` 正式窗判定与均值（`available`） |
|---|---|---:|---|---|
| `A_pure_cpu` (3s) | `max 100000` / 同核 CPU 1 | 4,100 / 4,074 µs | 3/3 `cpu_contention`<br>`cpu=844.8 ms`, `cfs=0` | 3/3 `cpu_contention`<br>`cpu=847.1 ms`, `cfs=0` |
| `B_pure_quota25` (4s) | `25000 100000` / 异核 CPU 2 | 72,410 / 72,731 µs | **4/4 保守拒判 `insufficient_coverage`**<br>`sys=1.98 ms`（0/4 误报 `slow_syscall`） | **4/4 精确归因 `cgroup_throttle`**<br>`cfs=701.4 ms`, `sys=0.24 ms` |
| `C_mixed_quota10_both` (3s) | `10000 100000` / 同核 CPU 1 | 39,995 / 31,743 µs | 3/3 单因 `cpu_contention`（`cpu=888.5 ms`，扣除配额预算后仍越线，但无第二链证据） | **3/3 `multiple_supported_causes` 双因拆分**<br>`cfs=236.1 ms` + `cpu=635.0 ms` |
| `D_mixed_quota5_heavy` (3s) | `5000 100000` / 同核 CPU 1 | 72,014 / 71,981 µs | 3/3 单因 `cpu_contention`（`cpu=939.4 ms`，无第二链证据） | **3/3 `multiple_supported_causes` 双因拆分**<br>`cfs=572.7 ms` + `cpu=320.3 ms` |
| `E_relax_quota` (3s) | 放宽回 `max 100000` / 同核 CPU 1 | 5,063 / 4,031 µs | 3/3 `cpu_contention`<br>`cpu=837.9 ms`, `cfs=0` | 3/3 `cpu_contention`<br>`cpu=854.7 ms`, `cfs=0` |

### 同一窗口精确分解实算（补丁版各阶段第 1 正式窗）

| 阶段（单窗） | $W$（目标 runnable） | $W \cap T$（CFS 节流） | $(W \setminus T) \cap R$（解冻同核竞争） | $(W \setminus T) \setminus R$（未解释余量） | $\cup T$（组节流区间） | `cpu.stat` `throttled_usec` |
|---|---:|---:|---:|---:|---:|---:|
| `B_pure_quota25` 窗 1 | 703,982 µs | 702,649 µs | 0 µs | 1,333 µs | 723,353 µs | 725,836 µs |
| `C_mixed_quota10_both` 窗 1 | 874,256 µs | 238,219 µs | 636,037 µs | 0 µs | 258,806 µs | 254,416 µs |
| `D_mixed_quota5_heavy` 窗 1 | 895,759 µs | 571,183 µs | 324,576 µs | 0 µs | 621,005 µs | 628,619 µs |

## 5. 同补丁内核（`6.6.0.osdiag`）探针开关 4 轮交替开销实测

为避免将原版与补丁内核的构建差异混同为探针开销，在**同一 `6.6.0.osdiag` 内核**的 10% 配额 + 同核竞争混部负载下，执行 4 轮交替（`off` / `exact_on`，每轮 3 秒，归档见 [olk66-exact-overhead-arm64.json](../testdata/evaluation/olk66-exact-overhead-arm64.json)）：

| 模式（4 轮） | 吞吐（req/s，4 轮值 / 均值） | 客户端 P99（µs，4 轮值 / 均值） |
|---|---|---|
| `off`（关闭 `osdiag`） | 524,288 / 535,552 / 547,840 / 539,648（均值 **536,832.0**） | 36,518 / 36,010 / 35,850 / 35,909（均值 **36,071.8**） |
| `exact_on`（开启定向 + CFS 精确探针，`--no-stack`） | 526,336 / 524,288 / 538,624 / 544,768（均值 **533,504.0**，**-0.62%**） | 39,698 / 39,652 / 35,974 / 35,743（均值 **37,766.8**，**+4.70%**） |

- 四轮吞吐均值变化 **-0.62%**，区间高度重叠；P99 均值 +4.70%（后两轮 35.97 / 35.74 ms 低于 `off` 首轮 36.52 ms，波动落在 100 ms CFS 周期的调度量化粒度内）。
- 当前补丁内核实机 A/B 与开销数据均基于原生 ARM64 openEuler 24.03（`6.6.0.osdiag`），x86_64 侧已完成补丁 `fair.o`/`core.o` 编译核验与原版 6.6 双架构验收，补丁版 x86_64 实机启动留作后续加分扩展。
