# W2 探针与实测入口

在 Docker 开发机运行 `make test-w2`。验收器在 openEuler 24.03 容器中启动固定到 CPU 2 的原生 pthread 工作线程，先实测 120 个请求的基线，再以同一线程的单调时钟测量 10 秒。请求间的管道等待也会被 syscall 探针看到，但只有与请求重合的时间可用于归因。每次运行将新报告写入脚本打印的 `build/recordings/w2.*` 目录，逐字节核对 JSON 回放，并比较退出前后的 BPF program、link、map ID 集合。

## 三类证据

| 指标 | 测量区间 | 质量与归因 |
|---|---|---|
| `direct_reclaim` | 目标 TID 上配对的 `mm_vmscan_direct_reclaim_begin/end` | 重复开始或缺少开始计入 reclaim 的 missing_pair。线程 stat 的 minor 和 major fault 增量单列为背景计数，保留计数器两次读取的实际时间。 |
| `syscall:<name>` | 目标 TID 的原生 64 位 syscall 从进入到退出，至少 1 ms | arm64 和 x86_64 按各自编号命名。两者都支持 epoll_pwait，旧的 epoll_wait 只在 x86_64 表中。未映射的编号跳过。若同核竞争已经解释该请求，系统调用内的同一段 runnable 时间不能再支持第二个原因。 |
| `futex_wait_sleep` | WAIT、WAIT_BITSET 或 WAIT_REQUEUE_PI 内，从睡眠切出到唤醒 | 按 syscall 退出结果提交实际睡眠片段，丢弃 EAGAIN；Linux 上 EWOULDBLOCK 与其同值。每次调用最多保留 8 段，超出计入 futex 的 lost_events。报告归属到等待线程。 |

三个 scope 单独计数。固定目标槽持续记录跨采集时钟边界的在途调用。缓冲区输出失败计入对应 scope，固定数组无需动态插入，map_full 为 null。采集中任一关键配对或传输计数受损，Decide 会降级。

## 触发栈的条件

有请求基线时，连续两个请求越过契约慢阈值即开启 5 秒采样。单独使用 `osdiag observe --tid <内核TID>` 时没有请求基线，默认以一秒内完成至少两次耗时达到 10 ms 的已命名系统调用触发采样。此触发仅用于打开采样，不产生根因结论。

内核在目标线程的调度切出或直接回收入口检查采样期限，两次采样至少间隔 100 ms。每次尝试内核栈、用户栈各一次，最多 32 帧，窗口结束后冷却 30 秒。stack scope 的 stack_success、stack_failure 按 helper 调用统计，lost_events 记录样本传输失败。stack_samples 保存相对时间和栈 ID，负 ID 是 helper 错误码；stack_frames 保存对应的原始指令地址。实时 observe 输出各秒收到的证据及自挂载以来的 W2 质量计数，录制文件可用 replay 直接重算结论。

## 回放与回收压力边界

在 ARM64 Linux 上执行以下命令。x86_64 使用对应的 amd64 二进制。

```sh
dist/osdiag-linux-arm64 replay --format md testdata/recordings/futex.json
dist/osdiag-linux-arm64 replay --format md testdata/recordings/syscall.json
```

futex 场景由第二个线程持有同一个 pthread 互斥锁约 8 ms。syscall 场景在请求内睡眠约 8 ms。两个场景都穿插立即返回 EAGAIN 的 wait 和 wake 对照。验收器检查睡眠证据位于互斥锁请求内，且没有推断出的持锁者。

回收场景在私有容器 cgroup 中循环访问 128 MiB 文件，memory.high 为 96 MiB，memory.max 为 256 MiB，禁用本容器的 swap。脚本打印 memory.events。cgroup 压力和缺页均不能代替目标 TID 的两端 tracepoint。验收器还用与探针相同的配对函数测试正常配对、重复开始和孤立结束，仅在真实触发时保存回收报告。

### 本次留存结果

openEuler 24.03 LTS 用户空间，ARM64，Docker LinuxKit 6.12.76 内核。两个留存窗口各完成 133 个请求，均有 33 个双栈样本，stack_success 为 66、stack_failure 为 0；三个 W2 scope 的 lost_events 与 missing_pair 均为 0。

| 录制 | 基线 P99 | 请求 P99 | 目标证据 | 回放规则 |
|---|---:|---:|---|---|
| futex.json | 104 µs | 10,856 µs | 55 个实际睡眠片段，中位数 9,771 µs | futex.wait.v1 |
| syscall.json | 103 µs | 11,267 µs | 55 次 clock_nanosleep，中位数 10,469 µs | syscall.slow.v1 |

同次验收中容器的 memory.events.high 为 1017，oom 与 oom_kill 均为 0。回收探针成功挂载，两端配对函数测试通过，压力窗口内目标 TID 的 direct reclaim 片段为 0，因此没有生成 reclaim.json。两个架构均通过静态 ELF 检查，内核加载和这些运行数据来自 ARM64。
