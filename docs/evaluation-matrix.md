# 多场景正负验证矩阵

## 真实内核（kernel_run）

环境：`Linux 6.12.76-linuxkit aarch64 GNU/Linux`，privileged osdiag-dev。每个 v1 样本是一份独立计时基线对应的 10 秒请求窗口；外部采集连续 4 个 1 秒窗口，按预定规则单列挂载后的第一个窗口，余下三个全部计分。同一进程的连续窗口相关。

| 场景 | 来源 | 规则 | 预期 | 录制数 | 计分数 | 首窗（单列） | 计分窗实际输出 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| cpu | 历史录制 | v1 | cpu_contention | 1 | 1 | — | cpu_contention |
| io | 历史录制 | v1 | block_io | 1 | 1 | — | block_io |
| futex | 历史录制 | v1 | futex_wait | 1 | 1 | — | futex_wait |
| syscall | 历史录制 | v1 | slow_syscall | 1 | 1 | — | slow_syscall |
| reclaim | 历史录制 | v1 | direct_reclaim | 1 | 1 | — | direct_reclaim |
| competition | 本轮采集 | window.v1 | cpu_contention | 4 | 3 | cpu_contention | cpu_contention、cpu_contention、cpu_contention |
| healthy | 本轮采集 | v1 | normal | 1 | 1 | — | normal |
| other_cpu | 本轮采集 | v1 | normal | 1 | 1 | — | normal |
| cache | 本轮采集 | window.v1 | normal | 4 | 3 | unlinked_io | unlinked_io、unlinked_io、unlinked_io |
| quota | 本轮采集 | window.v1 | cgroup_quota_confounded | 4 | 3 | missing_pair | cgroup_quota_confounded、cgroup_quota_confounded、cgroup_quota_confounded |
| low_python | 本轮采集 | window.v1 | normal | 4 | 3 | insufficient_coverage | insufficient_coverage、insufficient_coverage、insufficient_coverage |

历史正例取自 `testdata/recordings`。healthy 与 other_cpu 共用无干扰 HTTP 基线；竞争者在另一 CPU 上的线程 CPU 时间须达到 8 秒。cache 使用预热文件和普通 pread，要求目标进程读入至少 4 MiB 且物理读字节增量为零。quota 只改变目标祖先的配额。

### 混淆矩阵

按非零单元列出，省略的单元均为零。拒判按具体原因列出。

| 预期 | 实际 | 样本数 |
| --- | --- | --- |
| block_io | block_io | 1 |
| cgroup_quota_confounded | cgroup_quota_confounded | 3 |
| cpu_contention | cpu_contention | 4 |
| direct_reclaim | direct_reclaim | 1 |
| futex_wait | futex_wait | 1 |
| normal | insufficient_coverage | 3 |
| normal | normal | 2 |
| normal | unlinked_io | 3 |
| slow_syscall | slow_syscall | 1 |

| 指标 | 本次计数与比例 |
| --- | --- |
| 条件准确率（非拒判中预测正确） | 10/10（100.0%） |
| 假阳性率（全部负例中被归因） | 0/11（0.0%） |
| 有效覆盖率（正例中正确归因） | 8/8（100.0%） |
| 拒判率（全部计分样本） | 9/19（47.4%） |

健康 HTTP 须输出 normal，配额混淆须命中指定拒判原因。其余负例接受拒判，所有负例的错误归因均计入 FPR。比例仅描述上述场景和采样单位。

逐字节回放由采集脚本在汇总前检查，覆盖所有录制及首窗。退出后 bpftool 的 prog、map、link ID 集合与运行前完全一致。

| 对象 | 运行前 | 退出后 | 新增 ID | 消失 ID |
| --- | --- | --- | --- | --- |
| prog | 8 | 8 | [] | [] |
| map | 13 | 13 | [] | [] |
| link | 8 | 8 | [] | [] |

## 冻结算法边界（test_fixture）

每个样本是一组预设输入事实。通过要求状态、归因或拒判原因同时匹配。

| 预期 | 实际 | 样本数 |
| --- | --- | --- |
| block_io | block_io | 2 |
| cgroup_quota_confounded | cgroup_quota_confounded | 1 |
| cpu_contention | cpu_contention | 3 |
| direct_reclaim | direct_reclaim | 2 |
| futex_wait | futex_wait | 2 |
| insufficient_coverage | insufficient_coverage | 5 |
| irq_steal_confounded | irq_steal_confounded | 1 |
| late_events | late_events | 1 |
| lost_events | lost_events | 1 |
| map_full | map_full | 1 |
| missing_pair | missing_pair | 1 |
| multiple_supported_causes | multiple_supported_causes | 3 |
| normal | normal | 3 |
| slow_syscall | slow_syscall | 2 |

| 边界类别 | 通过率 |
| --- | --- |
| healthy | 2/2（100.0%） |
| expected_sleep | 2/2（100.0%） |
| positive | 10/10（100.0%） |
| cache_hit | 1/1（100.0%） |
| read_eagain | 1/1（100.0%） |
| different_cpu | 1/1（100.0%） |
| mixed | 3/3（100.0%） |
| coverage | 2/2（100.0%） |
| confounding | 2/2（100.0%） |
| quality | 4/4（100.0%） |


## 未通过项与运行证据

低载 Python 每次请求睡眠 0.5 ms；各计分窗记录到的 clock_nanosleep 时长占比为 62.7%、79.0%、84.1%。探针记录耗时达到 1 ms 的调用，统计所有同名调用扣除已解释时间后的窗内并集；上述占比已由原始事件独立复算。

对审计基线 `a354206` 所存 low_python 原始录制单独回放，三个正式窗保留 604,683、677,122、470,231 µs 睡眠（60.18%、67.71%、46.85%），均为 insufficient_coverage。与审计列出的原始调用并集相差的 74、45、59 µs 已计入同核 CPU 链。


## 复现

在仓库根目录执行采集脚本文件头的 Docker 命令。脚本输出独立运行目录；可用 `python3 scripts/eval_matrix.py <运行目录>` 重新生成此表。提交中的本轮原始证据位于 `testdata/evaluation/linuxkit-arm64.tar.gz`，可解压到空目录后传给同一脚本。复算发现不符合预期的样本时退出码为 1。
