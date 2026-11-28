# Redis 7.2 主线程的外部观测与因果干预

实测环境为 ARM64 LinuxKit 6.12.76（`6.12.76-linuxkit`）、openEuler 24.03 LTS 容器用户态、发行版软件包 `redis-7.2.14-1.oe2403.aarch64`。同一个 Redis 进程贯穿六阶段和随后的 25% 配额对照，启动参数为 `redis-server --bind 127.0.0.1 --save "" --appendonly no --io-threads 1 --port 16379`。Redis 源码和服务端请求路径均无改动。

## 负载与计量

Redis 主线程在 CPU 2；忙等竞争者在独立的兄弟 cgroup，按阶段在 CPU 2 和 CPU 3 之间迁移。Redis 的叶子组 `limited/worker` 始终是 `max 100000`，配额只写在父组 `limited`。客户端在 CPU 4，通过 TCP 回环发送 RESP2 请求；采集器在 CPU 5，仅指定 Redis 的 PID 和主线程 TID。

每阶段客户端建立一条持久连接，循环发送相同的 3,072 条流水线请求（1,024 组三连 PING、SET、GET，同一键、64 字节值），逐字节核对回复后再发下一批。这个闭环负载固定了并发深度和请求组合，服务变慢时完成率随之下降。每条请求的延迟从整批开始发送计至客户端收到该条完整回复，包含管线排队时间。

每次外部采集产生四个连续的约 1 秒窗口。第一窗预热并照常归档。第一份报告写出后，脚本通知已在发压的客户端以单调时钟独立计量 3 秒。表中吞吐为该时段完整回复数除以 3，分位数按完成的请求数计算，单位 µs。客户端计时与正式窗近似对齐，起点含预热报告写出和脚本轮询的延迟。客户端不读取 osdiag 的证据或判定。

## 归档结果

每行给出该阶段独立客户端的 3 秒统计，以及 osdiag 三个正式窗的结果。边界组沿用 S4、S5 的干预顺序。

| 阶段 | 竞争者 CPU | 父组 cpu.max | req/s | P50 µs | P95 µs | P99 µs | 正式窗 |
|---|---|---|---:|---:|---:|---:|---|
| 六阶段 S1 | 无 | `max 100000` | 5,366,620.3 | 364 | 558 | 581 | 3/3 `insufficient_coverage` |
| 六阶段 S2 | 2 | `max 100000` | 2,788,188.7 | 365 | 3,878 | 4,168 | 3/3 `cpu_contention` |
| 六阶段 S3 | 3 | `max 100000` | 5,281,749.7 | 373 | 565 | 591 | 3/3 `insufficient_coverage` |
| 六阶段 S4 | 2 | `15000 100000` | 854,016.0 | 367 | 4,024 | 72,385 | 3/3 `cgroup_quota_confounded` |
| 六阶段 S5 | 2 | `max 100000` | 2,822,144.0 | 362 | 3,765 | 4,122 | 3/3 `cpu_contention` |
| 六阶段 S6 | 3 | `15000 100000` | 845,781.7 | 372 | 572 | 84,870 | 3/3 `slow_syscall` |
| 25% 对照 S4 | 2 | `25000 100000` | 1,432,739.3 | 363 | 3,746 | 49,689 | 3/3 `cpu_contention` |
| 25% 对照 S5 | 2 | `max 100000` | 2,852,330.7 | 359 | 3,628 | 4,034 | 3/3 `cpu_contention` |

将竞争者移出 Redis 所在核（S2 → S3），客户端 P99 从 4,168 降至 591 µs。保留竞争者并解除 15% 配额（S4 → S5），P99 从 72,385 降至 4,122 µs。S4 的组级节流和调度占位支持预算检验；S6 在竞争者位于另一核时提供纯配额对照。S6 的 syscall 证据直接描述 Redis 主线程在调用中停留的时间，客户端直方图独立描述回复延迟。

**25% 配额的失败边界。** 保持同一目标、竞争进程和 CPU，只把父组从 `25000 100000` 改为 `max 100000`，P99 从 **49,689 降至 4,034 µs**。限额阶段三个正式窗均有真实节流增量，其中 3/3 输出 `cpu_contention`；解除限额后三个正式窗均输出 `cpu_contention`。同核 CPU 竞争是有证据支持的贡献因素，归因规则检验的是扣除混淆预算后 CPU 占位是否仍达到门槛。客户端的干预差值说明配额也影响尾延迟，单窗输出无法确立排他根因，也无法把组级增量配对到某条 Redis 请求。第三轮审计所述早期试跑是 50,623 → 4,036 µs；上表和文件来自本次重新采集。

一次重复试验曾要求 25% 阶段的三个正式窗全部判为 CPU。该轮出现两个 CPU 窗和一个 `cgroup_quota_confounded` 窗，解除配额后 P99 从 50,908 降至 4,151 µs，原断言失败（退出码 1）。归档保存该轮完整六阶段和边界组报告、客户端直方图与退出码。现行边界验收要求三个限额窗均有节流，至少一窗仍判 CPU，其余窗可诚实拒判配额混淆，同时要求解除配额后三窗均判 CPU 且客户端 P99 改善超过 1.5 倍。[该轮完整归档](../testdata/recordings/redis_quota25_mixed_run.tar.gz)

## 复现与独立复算

在仓库根目录运行 `bash scripts/test_redis_intervention.sh`。Docker Linux VM 需提供 CPU 2–5、BTF、可写的 cgroup v2 CPU 控制器及继承 osdiag-dev 的 osdiag-redis 镜像（Redis 7.2）。每阶段四行，首行预热，其余三行计分。脚本逐字节比较现场、保存与回放结果，并核对退出前后的 BPF prog/map/link ID 集合。独立运行目录 `build/redis-intervention.*` 保留逐阶段指标、报告、服务端日志和退出码，便于复核未通过的试跑。

- 六阶段归档含 24 份报告及对应的六组客户端统计。[报告](../testdata/recordings/redis_intervention.jsonl) · [客户端指标](../testdata/recordings/redis_client_metrics.json)
- 25% 对照含 S4、S5 各四份报告及两组客户端统计。[报告](../testdata/recordings/redis_quota25_boundary.jsonl) · [客户端指标](../testdata/recordings/redis_quota25_client_metrics.json)

客户端保存实际计量区间的单调时钟纳秒、连接和流水线配置，以及每个非空微秒桶的 `[延迟上界, 完成请求数]`。每条回复延迟向上取整到微秒，分位数取累计完成数首次达到相应秩的桶。以下代码直接从归档复算两个边界阶段的 P99。

```python
import json
from pathlib import Path

path = Path("testdata/recordings/redis_quota25_client_metrics.json")
for stage in json.loads(path.read_text()):
    hist = stage["histogram_us"]
    count = sum(n for _, n in hist)
    assert count == stage["requests"]
    rank = (99 * count + 99) // 100
    for us, n in hist:
        rank -= n
        if rank <= 0:
            assert us == stage["p99"]
            print(stage["stage"], us)
            break
```
