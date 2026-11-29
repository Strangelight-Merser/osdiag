# 实验四：给 openEuler 6.6 CFS 调度器加 Tracepoint，拆解 cgroup 限流与同核抢占（`cfs-throttle`）

## 学习目标
理解 Linux CFS 带宽控制（`CONFIG_CFS_BANDWIDTH` / cgroup v2 `cpu.max`）如何冻结和解冻 `cfs_rq`，亲手给 openEuler `OLK-6.6` 的 `kernel/sched/fair.c` 添加静态 tracepoint，并对比原版内核与补丁内核在“纯配额限流”和“配额 + 同核竞争混部”场景下的归因差异。

## 为什么原版内核看不清
在原版 openEuler 24.03 LTS（`6.6.0-28.0.0.34.oe2403`）中，`cgroup v2` 的 `cpu.stat` 只提供组级累计计数器 `throttled_usec`，而 `throttle_cfs_rq()` / `unthrottle_cfs_rq()` 路径缺少静态 tracepoint：
1. **纯配额限流无法确认调度阻塞根因**：线程在系统调用内进入就绪态却因配额耗尽被冻结，缺少同核邻居切片也缺少节流区间，扣除已知 runnable 后只能保守拒判（`insufficient_coverage`），无法正面指出 `cgroup_throttle`；
2. **配额 + 同核混部无法拆分**：当同核邻居抢占扣除粗粒度配额预算后仍超过 20% 门槛时，原版内核既无法证实第二条原因（CFS 节流）是否也独立越线，也无法把就绪等待精确切分为冻结期与解冻后抢占期。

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
3. **运行五阶段原版 vs 补丁版对照实验与 `A→B→A` 迁组反例**：
   ```bash
   bash scripts/verify_olk66_cfs_throttle.sh
   bash scripts/verify_olk66_aba_migration.sh
   ```
   或解压离线归档 [olk66-cfs-throttle-ab-arm64.tar.gz](../testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz)，用 `osdiag replay --format jsonl` 复算两套内核的全部窗口。

## 观察重点（成立条件与同一窗口三项分解）
将 `W ∩ T` 归因给目标线程成立依赖两个前提：① 目标线程在整个观测窗口内**持续属于该 cgroup 层级**（由 `cgroup:cgroup_attach_task` 迁组计数保护）；② 时间分解必须在**同一窗口的同一份配对事实**内核对，而非拿两次不同运行的均值互证：

$$W = (W \cap T) \;\dot\cup\; ((W \setminus T) \cap R) \;\dot\cup\; ((W \setminus T) \setminus R)$$

- 其中 $W \cap T$ 是目标线程实际受 CFS 冻结的等待，$((W \setminus T) \cap R)$ 是解冻后同核竞争等待，$((W \setminus T) \setminus R)$ 是尚未被同核运行片段解释的 runnable 余量。注意区分三个语义不同的量：目标冻结等待 `W ∩ T`、组级原始节流区间 `union(T)`、以及 cgroup `cpu.stat` 累计增量 `throttled_usec`。
- **纯 25% 配额（异核）**：原版扣除 runnable 后保守拒判（`insufficient_coverage`），补丁内核直接归因 `cgroup_throttle`（`cpu.cfs_throttle.v1`）。
- **10% / 5% 混部（同核）**：补丁内核在同一窗口内将 `W` 精确拆成 `cpu.cfs_throttle.v1` 与解冻后 `cpu.same_core.v1`（例如补丁版 5% 混部第 1 正式窗 `946,030 = 633,328 + 312,702 + 0 µs`），双因越线判 `multiple_supported_causes`。
- **放宽配额恢复**：解除父组 `cpu.max` 后 P99 回落，节流归零，两套内核均恢复 `cpu_contention`。

## 思考题与反例练习（含参考答案）
1. **问题 1**：为什么必须在 `unthrottle_cfs_rq()` 跳过 `cfs_rq->throttled == QOS_THROTTLED` 且释放 `cfs_b->lock` 之后再调用 `trace_sched_cfs_unthrottle()`？
   - **参考答案**：openEuler `CONFIG_QOS_SCHED` 有独立的 `throttle_qos_cfs_rq` / `unthrottle_qos_cfs_rq` 路径，跳过 `QOS_THROTTLED` 才能保证 CFS 带宽节流事件严格 1:1 配对；在释放 `cfs_b->lock` 后发射（外层仍持有 `rq->lock` 序列化同核事件）可缩小自旋锁临界区并避免潜在锁序问题。
2. **问题 2**：为什么不能只匹配目标线程叶 cgroup 的 `cgroup_id`，而必须把所有祖先 cgroup 的 `inode` 一并写入 `target_cgroups`？
   - **参考答案**：当 `cpu.max` 配置在父/祖 cgroup（如 `$cg/limited`）而非叶 cgroup（`$cg/limited/worker`）时，`throttle_cfs_rq()` 是在父组对应的 `cfs_rq` 上触发的；仅匹配叶组 ID 会漏掉全部祖先限流。
3. **反例练习 3（`A→B→A` 窗内往返迁组）**：若仅在窗口起止两端读取 `/proc/<tid>/cgroup`，当目标线程在 100 ms 时从限额组 `A` 迁入无限额组 `B`，在 `B` 内等 CPU 450 ms（期间 `A` 内其他任务触发 600 ms 节流），800 ms 时迁回 `A`，会发生什么错误？如何堵住？
   - **参考答案**：仅比对端点会误以为目标整窗都在 `A`，把 `A` 的节流与目标在 `B` 内的 runnable 等待强行求交，将 450 ms 真实 CPU 竞争错判为 `cgroup_throttle`。必须通过 `cgroup:cgroup_attach_task` 跟踪窗内成员变更 epoch（兼顾 `threadgroup` 整进程迁移），并在 `cfs_throttle_span` 中保留 `cgroup_id`，窗内发生迁组即拒判 `cgroup_unverified`。
4. **反例练习 4（盲测不相交证据错配）**：在盲测界面中，若学生只凭“角色对了”勾选了一条 `[1.078s, 1.157s)` 的 `runnable_wakeup` 和一条 `[1.185s, 1.255s)` 的 `cfs_throttle_span`（两者均在核心 `evidence_ids` 中，但区间交集为 0），能否给证据满分？为什么？
   - **参考答案**：不能得满分（应判 0/50）。角色集合不等于因果链：两条互不相交的区间无法证明该次等待是由这次节流引起的。盲测评分必须校验核心输出的 `valid_relations`（同 CPU 正交集，且 `cpu` 关系须在扣除全部权威 CFS 节流区间后仍有正余量）。
