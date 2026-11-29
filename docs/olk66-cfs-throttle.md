# openEuler OLK-6.6 CFS 带宽节流内核补丁与 A/B 实机对照

## 1. 为什么必须改动内核

原版 openEuler 24.03 LTS（`6.6.0-28.0.0.34.oe2403`）只在 cgroup v2 的 `cpu.stat` 中暴露组级累计值 `nr_throttled` 和 `throttled_usec`，在 `kernel/sched/fair.c` 的 `throttle_cfs_rq()` / `unthrottle_cfs_rq()` 路径上没有静态 tracepoint。由此带来两个仅靠现成 tracepoint 与用户态计数器无法消除的观测盲区：

1. **纯配额限流被误判为 `slow_syscall`**：当工作线程在系统调用内进入就绪态却因 CFS 配额耗尽被冻结、且同核无非 idle 竞争线程时，原版内核既无竞争者切片也无节流区间，导致冻结时长落入系统调用剩余耗时。
2. **配额限流与同核 CPU 抢占混部无法拆分**：当同核竞争者持续占用 CPU，同时目标线程的父/祖 cgroup 触发 `cpu.max` 限流时，粗粒度 `throttled_usec` 只能作为保守上界校验预算，无法判断目标线程的就绪等待中究竟有多少微秒处于 CFS 冻结期、多少微秒属于解冻后的同核抢占。

## 2. OLK-6.6 最小内核补丁设计

补丁文件：[0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch](../kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch)（基于精确匹配的 `6.6.0-28.0.0.34.oe2403` 源码树，零 fuzz `patch -p1 --fuzz=0` 应用）。

- **`include/trace/events/sched.h`**：在 `#ifdef CONFIG_CFS_BANDWIDTH` 下新增两个静态 `TRACE_EVENT`：
  - `sched:sched_cfs_throttle(u64 cgroup_id, int cpu, unsigned int nr_queued, s64 quota, u64 period)`
  - `sched:sched_cfs_unthrottle(u64 cgroup_id, int cpu, unsigned int nr_queued, u64 throttled_ns)`
- **`kernel/sched/fair.c`**：
  - 在 `throttle_cfs_rq()` 完成 `cfs_rq->throttled = 1` 与 `cfs_rq->throttled_clock` 更新后，用静态分支 `trace_sched_cfs_throttle_enabled()` 保护发射节流事件（未挂载时为 `NOP` 零开销）；
  - 在 `unthrottle_cfs_rq()` 跳过 openEuler 独立的 `CONFIG_QOS_SCHED`（`QOS_THROTTLED`）路径并释放 `cfs_b->lock` 后，发射解除节流事件，保证与 `throttle_cfs_rq()` 严格 1:1 配对；
  - `cfs_rq_cgroup_id()` 在 `#ifdef CONFIG_CGROUPS` 下返回 `cgroup_id(cfs_rq->tg->css.cgroup)`，与 cgroup2fs inode 一致。

## 3. `osdiag` 双模式自动适配与数学拆分

同一份静态二进制（`dist/osdiag-linux-arm64` / `dist/osdiag-linux-amd64`）同时支持原版与补丁版内核：

1. **启动自动探测**：`osdiag` 通过 `SEC("raw_tp/sched_cfs_throttle")` 与 `SEC("raw_tp/sched_cfs_unthrottle")` 延迟在挂载阶段解析事件。
   - **原版内核**：`AttachRawTracepoint` 返回 `ENOENT`，`osdiag doctor` 报告 `"cfs_throttle": "fallback"`，完全沿用既有 `cpu.stat` 上界守卫（`cgroup_quota_confounded`），零回归。
   - **补丁内核**：挂载成功，`osdiag doctor` 报告 `"cfs_throttle": "available"`，将目标线程叶组及所有可见祖先组 inode 写入 `target_cgroups` map。
2. **跨窗无竞态截断**：内核探针在 `bpf_ringbuf_output()` 发布结束事件之后才删除 `cfs_open` 条目；用户态在窗口 cutoff 后先快照 `cfs_open` 再 `Drain()`，对跨窗节流在本窗补齐 `[max(start, window.start), window.end)` 前缀并在结束窗保留完整配对，不因正常跨窗产生误拒判。
3. **两步精确归因**：对目标线程在核 $c$ 上的每段就绪等待 $W$：
   - **CFS 节流等待**：$W_{\text{throt}} = W \cap T_{\text{throt}}(c)$，归入新规则 `cpu.cfs_throttle.v1`（`suspected_cause: "cgroup_throttle"`），并从 `slow_syscall` 剩余耗时中剔除；
   - **真实同核竞争**：仅对解冻后区间 $W_{\text{unthrot}} = W \setminus T_{\text{throt}}(c)$ 与非 idle 同核邻居运行片段求交，归入 `cpu.same_core.v1`（`cpu_contention`）。

## 4. 原生 openEuler 24.03 LTS ARM64 实机 A/B 对照结果

实验环境：Apple Virtualization.framework HVF 虚拟机（4 vCPU、4 GiB RAM、cgroup v2 `cgroup2fs`），同一份静态二进制 `dist/osdiag-linux-arm64` 与未修改 `redis-server 7.2.14`，唯一变量为内核版本：
- **原版内核**：`6.6.0-28.0.0.34.oe2403.aarch64`（`doctor.cfs_throttle = "fallback"`）
- **补丁内核**：`6.6.0.osdiag`（基于原版精确源码打入本补丁编译，含 4.8 MiB `/sys/kernel/btf/vmlinux`，`doctor.cfs_throttle = "available"`）

复现脚本：[scripts/verify_olk66_cfs_throttle.sh](../scripts/verify_olk66_cfs_throttle.sh)
完整原始归档（2×21 个实测窗口、回放对比、`doctor.json`、tracefs 格式与 `bpftool` 零残留快照）：[olk66-cfs-throttle-ab-arm64.tar.gz](../testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz)

| 阶段 | 工况（父组 `cpu.max` / 干扰核） | 客户端 P99（原版 / 补丁） | 原版 `6.6.0-28` 判定与均耗时（`fallback`） | 补丁版 `6.6.0.osdiag` 判定与均耗时（`available`） |
|---|---|---:|---|---|
| `A_pure_cpu` | `max 100000` / 同核 CPU 1 | 4,038 / 4,023 µs | 3/3 `cpu_contention`<br>`cpu=852.1 ms`, `cfs=0` | 3/3 `cpu_contention`<br>`cpu=852.6 ms`, `cfs=0`（零额外抖动） |
| `B_pure_quota25` | `25000 100000` / 异核 CPU 2 | 72,669 / 71,704 µs | **4/4 误判 `slow_syscall`**<br>`sys=702.3 ms`, `cpu=0.06 ms` | **4/4 精确归因 `cgroup_throttle`**<br>`cfs=712.3 ms`, `sys=0.28 ms` |
| `C_mixed_quota10_both` | `10000 100000` / 同核 CPU 1 | 35,645 / 39,583 µs（**~9×**） | **3/3 盲判单一 `cpu_contention`**<br>`cpu=872.3 ms`（掩盖 241 ms 限流） | **3/3 `multiple_supported_causes` 精确拆分**<br>`cfs=261.2 ms` + `cpu=618.3 ms`（合计 879.5 ms） |
| `D_mixed_quota5_heavy` | `5000 100000` / 同核 CPU 1 | 75,572 / 75,613 µs（**18.8×**） | **3/3 盲判单一 `cpu_contention`**<br>`cpu=898.0 ms`（掩盖 627 ms 限流） | **3/3 `multiple_supported_causes` 精确拆分**<br>`cfs=577.5 ms` + `cpu=314.6 ms`（合计 892.1 ms） |
| `E_relax_quota` | 放宽回 `max 100000` / 同核 CPU 1 | 4,036 / 4,023 µs（**恢复 18.8×**） | 3/3 `cpu_contention`<br>`cpu=852.1 ms`, `cfs=0` | 3/3 `cpu_contention`<br>`cpu=857.5 ms`, `cfs=0` |

关键核验指标：
- **时间守恒**：在 `C_mixed_quota10_both`（872.3 ms vs 261.2 + 618.3 = 879.5 ms）与 `D_mixed_quota5_heavy`（898.0 ms vs 577.5 + 314.6 = 892.1 ms）中，补丁内核将原版混为一团的同核等待精确切割为 CFS 限流与真实同核抢占两段，且与内核 `cpu.stat` `throttled_usec` 高度吻合。
- **质量与兼容性**：补丁内核 21/21 窗口 `cfs_throttle` 质量域全为 `ok`（`lost_events=0`, `map_full=0`, `missing_pair=0`, `late_events=0`）；全部 42 个窗口回放逐字节一致；`bpftool` 退出后 `osdiag` 程序与 map 残留为 0。
