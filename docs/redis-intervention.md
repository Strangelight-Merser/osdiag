# Redis 7.2 主线程的外部观测与因果干预

实测环境为 ARM64 LinuxKit 6.12.76（`6.12.76-linuxkit`）、openEuler 24.03 LTS 容器用户态、发行版软件包 `redis-7.2.14-1.oe2403.aarch64`。同一个 Redis 进程贯穿六阶段，启动参数为 `redis-server --bind 127.0.0.1 --save "" --appendonly no --io-threads 1 --port 16379`。Redis 源码和服务端请求路径均无改动。

## 负载与计量

Redis 主线程在 CPU 2；忙等竞争者在独立的兄弟 cgroup，按阶段在 CPU 2 和 CPU 3 之间迁移。Redis 的叶子组 `limited/worker` 始终是 `max 100000`，配额只写在父组 `limited`。客户端在 CPU 4，通过 TCP 回环发送 RESP2 请求；采集器在 CPU 5，仅指定 Redis 的 PID 和主线程 TID。

每阶段客户端建立一条持久连接，循环发送相同的 3,072 条流水线请求（1,024 组三连 PING、SET、GET，同一键、64 字节值），逐字节核对回复后再发下一批。这个闭环负载固定了并发深度和请求组合，服务变慢时完成率随之下降。每条请求的延迟从整批开始发送计至客户端收到该条完整回复，包含管线排队时间。

每次外部采集产生四个连续的约 1 秒窗口。第一窗预热并照常归档。第一份报告写出后，脚本通知已在发压的客户端以单调时钟独立计量 3 秒。表中吞吐为该时段完整回复数除以 3，分位数按完成的请求数计算，单位 µs。客户端计时与正式窗近似对齐，起点含预热报告写出和脚本轮询的延迟。客户端不读取 osdiag 的证据或判定。

## 六阶段实测

| 阶段 | 竞争者位置 | 父组 cpu.max | req/s | P50 µs | P95 µs | P99 µs | 三个正式窗的 status / 原因或原因码 |
|---|---|---|---:|---:|---:|---:|---|
| S1 基线 | 无 | max 100000 | 5,354,659.7 | 366 | 560 | 582 | 3/3 insufficient_evidence / insufficient_coverage |
| S2 同核竞争 | CPU 2 | max 100000 | 2,803,712.0 | 364 | 3,867 | 4,166 | 3/3 attributed / cpu_contention |
| S3 移走竞争者 | CPU 3 | max 100000 | 5,242,389.0 | 373 | 570 | 612 | 3/3 insufficient_evidence / insufficient_coverage |
| S4 竞争与配额并存 | CPU 2 | 15000 100000 | 855,858.0 | 368 | 4,073 | 71,561 | 3/3 insufficient_evidence / cgroup_quota_confounded |
| S5 放宽配额 | CPU 2 | max 100000 | 2,809,856.0 | 363 | 3,827 | 4,165 | 3/3 attributed / cpu_contention |
| S6 纯配额 | CPU 3 | 15000 100000 | 838,001.7 | 374 | 579 | 85,104 | 3/3 attributed / slow_syscall（epoll_pwait） |

**干预 A（S2 → S3）。** 只把同一竞争进程从 CPU 2 移到 CPU 3，P99 从 4,166 降到 612 µs，距基线 30 µs；吞吐恢复到基线的 97.9%。从 S3 第一个正式窗起，三个窗均解除同核竞争归因。S1、S3 的低延迟由客户端直接测得。

**干预 B（S4 → S5）。** 竞争者始终占用 CPU 2，只解除 Redis 父组配额。S4 每窗有 834–839 ms 的同核竞争链，同时父组每窗节流 10 次、累计 692–698 ms。节流预算足以使这条链低于整窗 20% 的归因门槛，三个窗均拒绝唯一归因。解除配额后，P99 从 71,561 降到 4,165 µs，回到 S2 仅同核竞争时的水平；三个窗都命中 `cpu.same_core.v1`。

**纯配额对照（S3 与 S6）。** 竞争者都在 CPU 3。施加 15% 配额后，P99 从 612 升到 85,104 µs，P50 仅相差 1 µs。S6 的父组每个正式窗都节流 10 次，累计 **840,208–846,465 µs**。三个窗都命中 `syscall.slow.v1`，记录到 `epoll_pwait` 耗时；这个判定描述主线程停留的位置。组级节流量与独立客户端对照支持配额影响尾延迟，单条请求与节流区间的对应关系仍未知。

**25% 配额的反例。** 在先前一次已隔离的六阶段试跑中，使用 `25000 100000` 时，S4 的 P99 为 50,623 µs；S5 解除配额后为 4,036 µs。S4 三个正式窗却全部给出 `attributed / cpu_contention`，未能区分配额的附加影响，脚本验收失败。上表及归档对应随后完整执行的 15% 配额演示。更早的一次并行客户端冒烟检查与基线重叠，已作废。

## 复现与回放

在仓库根目录执行以下命令。Docker Linux VM 需提供 CPU 2–5、BTF、可写的 cgroup v2 CPU 控制器，并已安装从 osdiag-dev 继承的 osdiag-redis 镜像（Redis 7.2）。脚本等待正在运行的 osdiag-dev 和 osdiag-redis 容器退出，再启动特权容器并按需构建本架构二进制。

```sh
bash scripts/test_redis_intervention.sh
```

脚本输出每阶段的客户端统计及窗口判定，并把通过验收的 24 行写入 [redis_intervention.jsonl](../testdata/recordings/redis_intervention.jsonl)。每阶段占连续四行，首行预热，正式窗分别在第 2–4、6–8、10–12、14–16、18–20、22–24 行。每阶段现场 stdout 与保存文件均通过 cmp；对完整归档执行 replay 后逐字节相同。六次 observe 全部退出后，bpftool 的 program、map、link 三类 ID 集合与采集前完全一致。

在上述 ARM64 环境跑完后，可用非特权容器独立验证回放，cmp 成功时退出码为 0。

```sh
docker run --rm -v "$PWD:/src:ro" osdiag-redis bash -ec '
  f=testdata/recordings/redis_intervention.jsonl
  dist/osdiag-linux-arm64 replay --format jsonl "$f" > /tmp/replay
  cmp "$f" /tmp/replay
'
```
