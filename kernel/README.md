# OLK-6.6 CFS 带宽节流事件

Redis 25% 配额实验中，主线程和竞争者均固定在 CPU 2，限制设在 Redis 的父 cgroup。解除父组配额后，客户端 P99 从 49,689 µs 降至 4,034 µs，解除前后各有三个正式窗，全部判为 `cpu_contention`。窗口级 `cpu.stat` 只能给出组级累计节流时间，无法指出 Redis 在哪些等待区间因配额耗尽而无法运行。[实验及归档](../docs/redis-intervention.md)

补丁针对 openEuler 24.03 LTS 的 `6.6.0-28.0.0.34.oe2403`。启用 `CONFIG_CFS_BANDWIDTH` 和事件跟踪时，调度器在带宽节流状态切换后、带宽锁外发出两个静态 tracepoint。两个事件都携带被限组的 cgroup ID、目标运行队列的 CPU，以及该组当时的层级可运行任务数。osdiag 用组 ID 和 CPU 配对并与目标线程的 runnable wait 求交。独立的 QoS 节流路径不触发这些事件。

| 事件 | 额外字段（纳秒） |
|---|---|
| `sched:sched_cfs_throttle` | 当前带宽配额 `quota`、周期 `period` |
| `sched:sched_cfs_unthrottle` | 此次计入 CFS 带宽统计的 `throttled_ns`。无节流计时时为零，事件之间的实际时长可由探针时间戳求得。 |

## 应用与构建

在目标架构的 openEuler 构建机上准备该版本的完整内核源码、发行版构建依赖和对应架构的原版内核配置。将下面的路径换成本地位置，从内核源码根目录运行。独立版本后缀方便保留原内核启动项。

```sh
p=/path/to/osdiag/kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch
patch --dry-run -p1 < "$p"
patch -p1 < "$p"
cp "/boot/config-6.6.0-28.0.0.34.oe2403.$(uname -m)" .config
scripts/config --set-str LOCALVERSION "-osdiag"
make olddefconfig
make -j"$(nproc)"
sudo make modules_install install
```

启动新内核后，运行 `osdiag doctor`。目标探针均附加成功时，`cfs_throttle` 显示 `available`。原版内核显示 `fallback`，采集沿用组级带宽统计。也可以从已挂载的 tracefs 检查事件定义。

```sh
ls /sys/kernel/tracing/events/sched/sched_cfs_{throttle,unthrottle}/format
```

精确模式下，`cpu.cfs_throttle.v1` 仅适用于受 CFS 带宽控制的 fair-class 线程，且只统计与同核 runnable wait 重叠的节流时间，剩余等待才参与同核竞争归因。采集器同时挂载内核已有的 `cgroup:cgroup_attach_task` 跟踪成员迁组，防止窗内 `A→B→A` 迁组把其他组的节流误归给目标线程。节流跨越窗口边界时，当前窗口记录从本窗内的节流起点到窗口末尾的区间；收到解除节流事件的窗口保留完整配对记录，归因时只计算与本窗口重叠的部分。

**首窗未知初始状态边界**：`throttled_ns` 是 CFS 记账时长。若挂载前某 `cfs_rq` 已节流但当时 `nr_running == 0`、挂载后才有任务入队导致 `throttled_clock` 晚于真实节流起点，解除节流时 `throttled_ns <= now - attach_ns` 会使首窗保守计入 `missing_pair` 并拒判，不产生错误归因。
