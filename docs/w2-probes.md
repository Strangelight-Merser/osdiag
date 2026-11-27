# W2 探针与实测入口

在 Docker 开发机运行 `make test-w2`。验收器在 openEuler 24.03 容器中启动固定到 CPU 2 的原生 pthread 工作线程，先实测 120 个请求的基线，再以同一线程的单调时钟测量 10 秒。请求间的管道等待也会被 syscall 探针看到，但只有与请求重合的时间可用于归因。每次运行将新报告写入脚本打印的 `build/recordings/w2.*` 目录，逐字节核对 JSON 回放，并比较退出前后的 BPF program、link、map ID 集合。

## 三类证据

| 指标 | 测量区间 | 质量与归因 |
|---|---|---|
| `direct_reclaim` | 目标 TID 上独立配对的 `mm_vmscan_direct_reclaim_begin/end` 与 `mm_vmscan_memcg_reclaim_begin/end`，证据 sources 标出实际来源 | 重复开始或缺少开始计入 reclaim 的 missing_pair。线程 stat 的 minor 和 major fault 增量单列为背景计数，保留计数器两次读取的实际时间。 |
| `syscall:<name>` | 目标 TID 的原生 64 位 syscall 从进入到退出，至少 1 ms | arm64 和 x86_64 按各自编号命名。两者都支持 epoll_pwait，旧的 epoll_wait 只在 x86_64 表中。未映射的编号保留为 `syscall:#<nr>`。已由同核竞争解释的 runnable 时间从系统调用中扣除。 |
| `futex_wait_sleep` | WAIT、WAIT_BITSET 或 WAIT_REQUEUE_PI 内，从睡眠切出到唤醒 | 按 syscall 退出结果提交实际睡眠片段，丢弃 EAGAIN；Linux 上 EWOULDBLOCK 与其同值。每次调用最多保留 8 段，超出计入 futex 的 lost_events。报告归属到等待线程。 |

三个 scope 单独计数。固定目标槽持续记录跨采集时钟边界的在途调用。缓冲区输出失败计入对应 scope，固定数组无需动态插入，map_full 为 null。采集中任一关键配对或传输计数受损，Decide 会降级。

## 触发栈的条件

有请求基线时，连续两个请求越过契约慢阈值即开启 5 秒采样。单独使用 `osdiag observe --tid <内核TID>` 时没有请求基线，默认以一秒内完成至少两次耗时达到 10 ms 的系统调用触发采样。此触发仅用于打开采样，不产生根因结论。

内核在目标线程的调度切出或直接回收入口检查采样期限，两次采样至少间隔 100 ms。每次尝试内核栈、用户栈各一次，最多 32 帧，窗口结束后冷却 30 秒。stack scope 的 stack_success、stack_failure 按 helper 调用统计，lost_events 记录样本传输失败。stack_samples 保存相对时间和栈 ID，负 ID 是 helper 错误码；stack_frames 保存原始指令地址，stack_frame_keys 将栈 ID 对应到十六进制地址串，stack_symbols 保存采集时的内核和用户态符号或降级状态。实时 observe 输出窗口内证据与质量计数，录制文件可用 replay 重算。

## 回放与回收压力边界

在 ARM64 Linux 上执行以下命令。x86_64 使用对应的 amd64 二进制。

```sh
dist/osdiag-linux-arm64 replay --format md testdata/recordings/futex.json
dist/osdiag-linux-arm64 replay --format md testdata/recordings/syscall.json
dist/osdiag-linux-arm64 replay --format md testdata/recordings/reclaim.json
```

futex 场景由第二个线程持有同一个 pthread 互斥锁约 8 ms。syscall 场景在请求内睡眠约 8 ms。两个场景都穿插立即返回 EAGAIN 的 wait 和 wake 对照。验收器检查睡眠证据位于互斥锁请求内，且没有推断出的持锁者。

回收场景使用 memory.max 为 256 MiB、禁用 swap 的私有容器。目标线程在请求前读入 64 MiB 干净文件页，然后在请求内同步把 memory.high 下调到实测 memory.current 减 48 MiB，迫使本线程回收页缓存。每次限额写入返回后，线程记下请求结束时间，再恢复 192 MiB 的上限。`memory.events.high` 统计任务因超出 high 被节流并进入直接回收的次数。主动写入较低限额可以在写入线程内同步完成回收，所以该计数可以保持为零。目标 TID 的成对 vmscan 事件给出实际回收区间。验收脚本要求目标线程的 memcg begin/end 成对出现，Decide 命中直接回收规则，且三个窗口均有可解析的真实栈符号。

### 本次留存结果

这三份录制来自 openEuler 24.03 LTS 用户空间、ARM64 Docker LinuxKit 6.12.76 内核。三个 10 秒窗口的关键探针均无漏事件或缺失配对。

| 录制与规则 | 完成请求 | 基线 / 请求 P99（µs） | 目标证据（数量与中位时长） | 栈采样次数 | 成功解析符号的地址 / 所有采到的不同地址 |
|---|---:|---:|---|---:|---:|
| futex.json · futex.wait.v1 | 133 | 777 / 10,474 | 55 个 futex 睡眠片段，中位 9,211 µs | 33 | 31 / 36 |
| syscall.json · syscall.slow.v1 | 133 | 103 / 11,115 | 55 次 clock_nanosleep，中位 10,173 µs | 33 | 28 / 29 |
| reclaim.json · memory.direct_reclaim.v1 | 132 | 100 / 4,303 | 54 个 memcg 回收区间，中位 2,929.5 µs | 36 | 45 / 46 |

futex 和 syscall 窗口分别成功取得 66 次栈，回收窗口的 72 次尝试中 52 次成功、20 次失败。失败的栈 ID 和计数保留在 reclaim.json。该窗口的 memory.events.high、oom 和 oom_kill 均为 0。三份报告从命令行回放与实时生成结果逐字节一致，容器内 bpftool 枚举的 program、map、link ID 集合在测试前后相同。x86_64 交付物已校验为静态 ELF，原生探针加载和上述场景的实测数据均来自 ARM64。
