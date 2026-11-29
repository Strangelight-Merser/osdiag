# 实验四：给 openEuler 6.6 CFS 调度器加 Tracepoint，拆解 cgroup 限流与同核抢占（`cfs-throttle`）

## 学习目标
理解 Linux CFS 带宽控制（`CONFIG_CFS_BANDWIDTH` / cgroup v2 `cpu.max`）如何冻结和解冻 `cfs_rq`，亲手给 openEuler `OLK-6.6` 的 `kernel/sched/fair.c` 添加静态 tracepoint，并对比原版内核与补丁内核在“纯配额限流”和“配额 + 同核竞争混部”场景下的归因差异。

## 为什么原版内核看不清
在原版 openEuler 24.03 LTS（`6.6.0-28.0.0.34.oe2403`）中，`cgroup v2` 的 `cpu.stat` 只提供组级累计计数器 `throttled_usec`，而 `throttle_cfs_rq()` / `unthrottle_cfs_rq()` 路径缺少静态 tracepoint：
1. **纯配额限流**：线程在系统调用中就绪等待，却因配额耗尽被冻结，缺少同核邻居切片时容易落入 `slow_syscall`；
2. **配额 + 同核混部**：无法切分就绪等待中哪一段是内核冻结（`cfs_rq->throttled = 1`），哪一段是解冻后被同核邻居抢占。

## 实验步骤
1. **阅读与打补丁**（详见 [kernel/README.md](../kernel/README.md)）：
   - 查看 `kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch`，定位 `include/trace/events/sched.h` 中新增的 `sched_cfs_throttle` / `sched_cfs_unthrottle` 与 `kernel/sched/fair.c` 中的两个发射点（注意跳过 openEuler 独立的 `QOS_THROTTLED` 路径并在释放 `cfs_b->lock` 后发射）。
   - 对 `6.6.0-28.0.0.34.oe2403` 源码树执行 `patch -p1 --fuzz=0`，开启 `CONFIG_DEBUG_INFO_BTF=y` 与 `CONFIG_CFS_BANDWIDTH=y` 编译安装并启动补丁内核。
2. **核验内核扩展自动探测**：
   ```bash
   ./dist/osdiag-linux-$(uname -m | sed 's/aarch64/arm64/;s/x86_64/amd64/') doctor
   ls /sys/kernel/tracing/events/sched/sched_cfs_{throttle,unthrottle}/format
   ```
   观察原版内核显示 `"cfs_throttle": "fallback"`，补丁内核自动升级为 `"cfs_throttle": "available"`。
3. **运行五阶段原版 vs 补丁版对照实验**：
   ```bash
   bash scripts/verify_olk66_cfs_throttle.sh
   ```
   或直接解压离线归档 [olk66-cfs-throttle-ab-arm64.tar.gz](../testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz)，用 `osdiag replay --format jsonl` 复现两套内核的全部 42 个窗口。

## 观察重点（实测对照基准）
- **`B_pure_quota25`（父组 25% 配额 + 异核干扰，P99 ~72 ms）**：原版内核 4/4 误判 `slow_syscall`（702 ms）；补丁内核 4/4 精确归因 `cgroup_throttle`（`cpu.cfs_throttle.v1 = 712 ms`，`syscall` 降至 0.28 ms）。
- **`C_mixed_quota10_both` / `D_mixed_quota5_heavy`（10% / 5% 父组配额 + 同核干扰，P99 飙升 9×–18.8×）**：原版内核仍盲判单一 `cpu_contention`（872–898 ms）；补丁内核精确拆出 `cpu.cfs_throttle.v1`（261 ms / 577 ms）与真实解冻后同核竞争 `cpu.same_core.v1`（618 ms / 315 ms）。
- **`E_relax_quota`（放宽父组 `cpu.max` 回 `max 100000`）**：P99 立刻回落 18.8× 至 4.0 ms，`cpu.cfs_throttle.v1` 归零，验证因果闭环。

## 思考题与参考答案
1. **问题 1**：为什么必须在 `unthrottle_cfs_rq()` 跳过 `cfs_rq->throttled == QOS_THROTTLED` 且释放 `cfs_b->lock` 之后再调用 `trace_sched_cfs_unthrottle()`？
   - **参考答案**：openEuler `CONFIG_QOS_SCHED` 有独立的 `throttle_qos_cfs_rq` / `unthrottle_qos_cfs_rq` 路径，跳过 `QOS_THROTTLED` 才能保证 CFS 带宽节流事件严格 1:1 配对；在释放 `cfs_b->lock` 后发射（外层仍持有 `rq->lock` 序列化同核事件）可缩小自旋锁临界区并避免潜在锁序问题。
2. **问题 2**：为什么不能只匹配目标线程叶 cgroup 的 `cgroup_id`，而必须把所有祖先 cgroup 的 `inode` 一并写入 `target_cgroups`？
   - **参考答案**：当 `cpu.max` 配置在父/祖 cgroup（如 `$cg/limited`）而非叶 cgroup（`$cg/limited/worker`）时，`throttle_cfs_rq()` 是在父组对应的 `cfs_rq` 上触发的；仅匹配叶组 ID 会漏掉全部祖先限流。
3. **问题 3**：当一次 75 ms 节流恰好跨越 1 秒观测窗口边界时，如何避免误丢数据或把正常跨窗误判为质量异常？
   - **参考答案**：内核探针先写 ringbuf 再删 `cfs_open` 条目；用户在 cutoff 后先快照 `cfs_open` 再 `Drain()`，将跨窗节流在本窗截断为 `[max(start, window.start), window.end)`，完整区间留待结束窗归档并按窗裁剪，从而实现无竞态、无重复计时的时间守恒。
