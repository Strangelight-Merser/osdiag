# 同一服务慢在 CPU 与块设备

在项目根目录执行 `make test-e2e`。脚本在 openEuler 24.03 特权容器里运行，使用 Docker VM 的真实 Linux 内核、宿主 PID 命名空间和内核 BTF。默认使用 CPU 0、1 驱动 HTTP 客户端和读压力，worker 绑定到 CPU 2；CPU 场景的竞争者也绑定到 CPU 2。环境需提供这三个 CPU、两个空闲 loop、ext4、直接 I/O 与 cgroup v2 的 io.max。

三个场景使用同一个 worker，各测量 10 秒。HTTP 客户端共享每 10 ms 一次的发起节拍，最多八个在途请求，使基线与两种干扰使用相同的到达策略。每次执行 250,000 轮整数计算，然后在预分配并写实的 64 MiB 临时文件上做一次 4 KiB 对齐的同步直接读。服务时间从 worker 开工算到读返回。第一窗测最近秩基线 P99。第二窗启动三个同核忙循环。第三窗启动两个有界的 1 MiB 直接读客户端。原有 `cpu-bench` 保留纯计算对照。

两组原始对照中，Docker 可写层上的基线 P99 分别为 4,992 和 2,231 µs，同核干扰未越过两倍基线。为隔离宿主存储延迟，验收容器将 /tmp 挂载为 512 MiB 的 tmpfs，三个阶段共用相同的后端。实验使用临时 ext4 镜像创建上下两层 loop，仅对容器读取专用下层 loop 施加 64 MiB/s 的带宽上限。基线与 CPU 场景也使用相同的设备配置。读压力耗尽下层带宽时，上层已经 issue 的读请求等待下层完成。脚本退出时释放设备、带宽限制和临时文件。阈值与证据链由 `diagnose.Decide` 统一计算。

采集器按目标架构的 `SYS_PREAD64` 过滤系统调用（arm64 为 67，amd64 为 17）。目标读内观察到的 bio 必须在同一 TID 同步 issue，且是该 request 的唯一 bio。完成端核对原 request、bio、字节数与状态，归属沿用 issue 时的线程。多 bio、部分完成、requeue、转交或无法验证归属的读输出 `unlinked_io`。读内实际睡眠从睡眠切出计到唤醒，醒后等 CPU 的时间另列为 runnable。

脚本打印每次新录制的目录。仓库中的两份实测录制可直接离线回放。在 ARM64 Linux 上执行以下命令，x86_64 主机使用 amd64 二进制。

```sh
dist/osdiag-linux-arm64 replay --format json testdata/recordings/cpu.json
dist/osdiag-linux-arm64 replay --format md testdata/recordings/io.json
```

JSON 包含原始 Facts 和实时 Report 的判定字段；回放读取 Facts，重新判定。验收脚本对两个场景分别核对 JSON、Markdown 的完整内容，再检查预期规则、原因和来源。退出后用 bpftool 核对 program、link、map 的 ID 集合。
