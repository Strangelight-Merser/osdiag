# 调度高压下的拒判与恢复

在 ARM64 LinuxKit 6.12.76 上，同一个 `osdiag observe` 进程连续观测同一个 TID 九窗。目标起初每次睡眠 80 ms。收到第二份报告后，目标与另一个进程在 CPU 2 上循环调用 `sched_yield()`，产生密集的同核调度切换。观察者固定在 CPU 5。收到第五份报告后暂停竞争者，目标恢复 80 ms 睡眠。切换按报告交付触发，第 3、6 窗包含阶段转换。

<!-- stress-result:start -->
| 窗口 | 受损域与非零质量计数 | 判定 |
|---:|---|---|
| 1 | 无 | `attributed / slow_syscall` |
| 2 | 无 | `attributed / slow_syscall` |
| 3 | sched.lost_events=979,524 | `insufficient_evidence / lost_events` |
| 4 | sched.lost_events=931,886，stack.lost_events=4，collector.lost_events=26,125 | `insufficient_evidence / lost_events` |
| 5 | sched.lost_events=858,266，syscall.lost_events=5，stack.lost_events=5，collector.lost_events=4,795 | `insufficient_evidence / lost_events` |
| 6 | sched.lost_events=77,249，syscall.lost_events=11，stack.lost_events=2，collector.lost_events=31,527 | `insufficient_evidence / lost_events` |
| 7 | 无 | `attributed / slow_syscall` |
| 8 | 无 | `attributed / slow_syscall` |
| 9 | 无 | `attributed / slow_syscall` |

解压现场录制后核验原始 `Facts` 与 9 窗裁定（第 1–2、7–9 窗 `slow_syscall`，第 3–6 窗 `lost_events`）完全一致。原始归档记录于 `v5.1` 之前（`window_durations` 尚未纳入新字段），其原文件 SHA-256 为 `25a1c8ab9c89dbdb9c44ac6372ad1aa9cc485f4011df0a53ec616be4abce8161`；使用当前 `v5.1+` 引擎执行 `osdiag replay --format jsonl` 重算时，仅第 1、2、7、8、9 行的派生字段 `window_durations` 更新，输出 SHA-256 为 `c9680e32f6b596004b3d55b3cf28fb29928f9752f5f74a382ca88728f9099a6f`（全部 9 行原始 `Facts` 逐字节不变，版本化对照表见 [ARCHIVE-MANIFEST.md](../testdata/ARCHIVE-MANIFEST.md)）。
<!-- stress-result:end -->

压力期调度探针未能交付全部事件，报告保留实际计数并撤回唯一归因。停压后的过渡窗可能仍含积压事件。验收要求最后连续两窗恢复慢调用归因且上述质量计数全部清零，整个过程无需重启采集器。退出后逐项比较 bpftool 的 prog、map、link ID 集合，新增和消失的 ID 均为零。本次检验覆盖九秒内的降级、恢复和 BPF 对象释放，长期堆内存趋势需要更长的观测期。

从 Docker 主机在仓库根目录执行 `bash scripts/test_stress_recovery.sh`。需要 osdiag-dev、CPU 2 和 5，以及支持 BTF 的目标内核。为保证 BPF 对象比较有效，运行期间请保持其他 BPF 工作负载稳定。脚本保存九份完整现场报告和按窗统计，失败时返回非零。

[逐窗摘要与 BPF 对象 ID](../testdata/recordings/stress_recovery.json) · [完整 JSONL 录制（gzip）](../testdata/recordings/stress_recovery.jsonl.gz)
