# 本轮裁定：90/100，确认 3 项 P1；新增内核能力成立，但还不能宣称整条归因链已经可靠闭环

审计固定在 **[`732c7a9ad2188048b720e82e03f83bd0d1700ea9`](https://github.com/Strangelight-Merser/osdiag/commit/732c7a9ad2188048b720e82e03f83bd0d1700ea9)**，包含你指定的 `efa6d4a` 修复。

**明确结论：**

- **没有确认到 P0。**没有证据表明这份补丁存在锁反转、必然 verifier 拒绝、raw tracepoint 参数错位，或会直接破坏调度器主路径。
- **确认 3 项 P1：**
  1. 精确模式只检查窗口端点的 cgroup 成员关系，**窗内 A→B→A 可以把其他组的节流错误归给目标线程**。
  2. fallback 仍把“已经证明是 runnable、但没有同核竞争者覆盖”的时间塞进独立 syscall 原因，**新归档 stock B 的 4/4 `slow_syscall` 是真实规则缺口**。
  3. 新增 CFS 盲测评分只核对证据角色，**互不相交的真实引用证据仍能得到 100/100**。
- `efa6d4a` 的四项旧 P2：**三项关闭；质量门禁堵住了上一轮具体反例，但仍有必要质量域为空时的放行漏洞。**
- 新增 **42 个窗口的录制、当前 Go 回放、区间数值、客户端直方图及 BPF 清理证据均能核对上**。问题主要在适用边界、判定逻辑、评分逻辑和实验结论措辞。

这次新增能力确实提高了作品的技术深度：你已经形成“调度器观测点扩展 → BPF 状态配对 → 用户态区间拆分 → 可回放判断”的完整实现。当前扣分来自这条链上尚未成立的关键前提，不能靠新增功能数量抵消。

---

## 一、我实际执行了什么

### 1. 源码与执行范围

132 个仓库文件逐个核对了 Git blob 哈希，审计结束时再次核对，规范源码保持原样。

| 核验项目 | 本轮结果 |
|---|---|
| `internal/diagnose`、`internal/web`、`internal/explain` 原始 Go 测试 | 全部通过，包含原有 28 个冻结边界 |
| 上述三个包 `go vet` | 通过 |
| 当前原始 `replay()` 函数及 `diagnose` 的实际 Go 执行 | **43 份输入、216 条报告全部逐字节一致** |
| 其中历史回归 | **167 条历史 JSONL/流式记录 + 7 份单 JSON 报告**，全部一致 |
| 本轮 A/B 新归档 | **42/42** 当前 Go 回放一致 |
| 独立 Python 区间复算 | 检查全部 42 窗；32 个正式窗的 `window_durations` 全部精确吻合 |
| 客户端原始直方图 | 10 份 request count、P50、P95、P99 全部复算吻合 |
| 精确拆分对抗测试 | 实际 Go 执行 **1,000 个独立网格 oracle**，含两核、嵌套和重叠节流区间，全部通过 |
| 前端 | 实际运行原始 JS，以及原始 Go 生成的 verdict；确认三个真实评分绕过 |
| CFS 采集器 | 原样抽取函数执行；原始 cutoff、嵌套祖先、层级变更等纯逻辑测试通过 |
| BPF 新增回调 | 原样 C 函数体在 mock helper 环境经 GCC 编译执行，配对、过滤、满表、丢失、在途恢复等路径通过 |
| 内核补丁 | 对精确 openEuler 基线源码实际执行 dry-run，两个文件均无 offset/fuzz 应用成功 |

**执行边界：**本环境没有重新启动补丁 openEuler 内核，也没有执行真实 `BPF_PROG_TEST_RUN`。上表中的 C 回调测试是状态机执行，不能冒充 verifier 或内核 helper 实测。实机结论来自你归档的内核证据，加上本轮独立复算。

---

## 二、`efa6d4a` 四项旧 P2 的收口裁定

| 旧项 | 裁定 | 证据与剩余问题 |
|---|---|---|
| 原生链质量门禁 | **原反例关闭，仍有 P2 尾项** | 两架构 8 份相关录制，正常数据均通过；把正式窗 `sched` 改为 `partial/lost=1` 后全部拒绝。但删除整个 `data_quality` 后，门禁仍放行，详见后文 |
| 双批次二进制 SHA | **关闭** | `docs/openeuler66-verification.md:15–16` 已分别标明 `82bc54e` 基础验收与 `c3266b8` 三类事件链的二进制 SHA |
| `CONTRACT.md` 的 `RejectionScopes` | **关闭** | 类型、权威作用域语义及旧 JSON 形状兼容说明已经补齐 |
| Q7 清理措辞 | **关闭原问题** | 已区分隔离场景 ID 恢复与完整宿主 `osdiag` 零残留，不再要求 systemd 原有程序永远不卸载 |

可核对：[原生验收文档](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/docs/openeuler66-verification.md)、[CONTRACT](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/docs/CONTRACT.md)、[答辩脚本 Q7](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/docs/DEFENSE-SCRIPT.md#L46-L52)。

这里不撤销上一轮已经通过的双架构真实事件链证据。剩下的是**验收程序能否防住未来坏结果**，不是当前归档失真。

---

# 三、必须先修的 3 项 P1

## P1-1：精确 CFS 归因缺少“整个区间内属于这个组”的证明

### 代码证据

当前实现的事实转换是：

1. 挂载时记录目标叶组及祖先。
2. 窗口边界重新读取组路径和 inode。
3. 只要端点一致，就把这些组的节流区间标成目标线程的节流证据。

关键位置：

- [`internal/collect/cfs.go:18–32`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/collect/cfs.go#L18-L32)：固定填充订阅组。
- `cfs.go:82–84`，`sameCFSHierarchy()`：比较采样到的 inode 向量。
- [`internal/collect/cpu_context.go:166–175、190–203`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/collect/cpu_context.go#L166-L203)：端点层级变化检查。
- [`cfs.go:105–110`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/collect/cfs.go#L105-L110)，`cfsEvidence()`：把组事件直接写成目标 TGID/TID，输出时没有保留原 cgroup ID。
- [`internal/diagnose/decide.go:219–224`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/diagnose/decide.go#L219-L224)：与目标 runnable 求交后认作目标节流。

**端点相同，不能证明区间内成员关系没有变化。**

### 已实际执行的反例

这是明确标为 `test_fixture` 的合成攻击，使用原样采集器函数与当前 Go 归因代码执行，不冒充实机测试。

| 时间／事实 | 设置 |
|---|---|
| 窗口 | `[0, 1s]` |
| 窗口开始、结束 | 目标都在 A |
| 100 ms | 目标从 A 移到不限额的 B |
| A 的其他任务 | CPU1 上发生 `[100,700] ms` 节流 |
| 目标已经在 B | `[200,650] ms` 等待 CPU1 上的竞争线程 |
| 800 ms | 目标从 B 移回 A |

当前函数输出：

```text
cfsHierarchyChanged = false
cgroup.status = ok
cfs_throttle.status = ok

attributed / cgroup_throttle
duration_us = 450000
```

按实际成员关系排除 A 的节流证据后，同一套 Go 引擎输出：

```text
attributed / cpu_contention
duration_us = 450000
```

**450 ms 的真实 CPU 等待被换成了 CFS 节流原因。**

这也是 exact 模式跳过粗粒度预算的前提漏洞：`guardCPU()` 假定精确区间的归属已经由采集器证明，但目前只证明了两次采样时的归属。

### 最克制的修复

不需要做复杂的在线层级追踪系统：

1. 增加目标成员关系变化计数／epoch，利用已有的 `cgroup:cgroup_attach_task`，正确处理 `threadgroup`。
2. 观测期间发生目标迁组，受影响窗口返回 `cgroup_unverified`；重建订阅、重新建立可信起点后再启用 exact。
3. CFS 原始证据保留 cgroup ID，避免事后只剩“被强行标注的 TID”，无法审计归属。

精确 OLK 基线已经存在该迁组 tracepoint，**不必为此继续扩充你的内核补丁**。可核对该基线的 [cgroup tracepoint 定义](https://github.com/openeuler-mirror/kernel/blob/5a6a4ae96b5b646f5c563c30f02c15c657c7dd0c/include/trace/events/cgroup.h)。

下一轮必须补：**单次迁组、A→B→A、窗口边界迁组**，并在真实内核上至少复现其中一个。

---

## P1-2：fallback 已知 runnable 时间仍被判为独立 `slow_syscall`

### 这不是“原版没有 tracepoint，所以只能如此”

原版确实无法精确定位 CFS 冻结区间，但它已经知道目标处于 runnable。

**不能证明具体调度原因时，可以拒判；不能把这段时间重新解释为独立 syscall 原因。**

代码位置：

- [`internal/diagnose/decide.go:267–295`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/diagnose/decide.go#L267-L295)：只从 syscall 中扣除已经成立的 CPU／CFS／其他具体原因链。
- [`internal/diagnose/window.go:62–71`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/diagnose/window.go#L62-L71)：只有 CPU winner 进入 `guardCPU()`。
- 因而 **没有 peer 覆盖的 runnable 时间继续留在 syscall residual**。

### stock B 的原始数据直接证明这一点

以下全部由当前原始 Go 规则和归档 Facts 重算，单位为 µs：

| `stock/B_pure_quota25.jsonl` 行 | epoll 总区间 | runnable ∩ epoll | 报告中的 syscall residual | 祖先配额增量 |
|---|---:|---:|---:|---:|
| 2 | 718,235 | **717,915** | **718,013** | 721,948 |
| 3 | 718,776 | **718,454** | **718,773** | 721,780 |
| 4 | 718,206 | **717,881** | **718,204** | 721,027 |
| 5 | 654,025 | **653,742** | **654,022** | 726,702 |

第 2 行最直观：约 718 ms 的 epoll 时间里，约 717.9 ms 已经有 runnable 证据。当前却仍拿约 718 ms 支持 `slow_syscall`。

这个结论不需要把另一次 patched 运行当作 stock 的精确真值。**stock 自己的证据已经足够否定“这些都是独立 syscall 剩余原因”的解释。**

### 我验证了一个最小修复原型

在隔离副本中，在 syscall 残余计算前增加：

```go
explained = append(explained, runnable...)
```

再执行既有 union／差集逻辑，结果是：

- 原始三包测试及 28 个冻结边界仍全部通过。
- stock B 四窗全部变为保守拒判。
- 四窗独立 syscall residual 降为 **320 / 322 / 325 / 283 µs**。
- patched B 仍然 4/4 `cgroup_throttle`。
- patched C/D 的多因判定保持不变。

但有一个必须明说的兼容影响：

> 旧 174 条报告中，6 条既有 Redis epoll 的 verdict 会改变，70 条报告的 `window_durations` 数值会改变。

因此，**修复这一错误后不能继续把“所有历史输出逐字节不变”作为绝对验收条件。**

推荐两种克制方案：

- **语义直接修正：**独立 syscall 原因扣除全部已知 runnable，原始 syscall residence 仍由 Evidence 保留，并明确更新派生指标／规则版本。
- **优先保持旧分布字段：**保留 residence 展示，在候选判定处增加未解释 runnable 的保守门控，防止它支撑独立 `slow_syscall`。

这是旧逻辑在新实证中暴露的缺口，不是本次补丁新增的算术错误；但 fallback 仍是正式交付模式，不能将它降为无关紧要的演示局限。

---

## P1-3：CFS 单因与混合盲测仍能用不相交证据拿满分

### 代码证据

- [`internal/web/server.go:349–350`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/web/server.go#L349-L350)：`cgroup_throttle` 只要求两个角色。
- [`internal/web/index.html:728–753`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/web/index.html#L728-L753)：多因模式按角色集合认定完整链。
- `index.html:756–770`：单因同样只按角色计分。

所有下面的 ID 都是真实归档中存在、且确实被核心 `EvidenceIDs` 引用的证据。没有伪造 verdict，也没有篡改前端 metric。

### 反例 A：patched B 第 2 行

只选择：

| ID | 证据 | CPU | 区间 µs |
|---|---|---:|---|
| `0` | runnable | 1 | `[1078020,1156988)` |
| `480` | CFS throttle | 1 | `[1184830,1254548)` |

**交集为 0。**

实际原始 JS：

```text
必要证据角色命中 2/2
证据分 50/50
综合得分 100/100
```

### 反例 B：patched C 第 2 行

选择：

- `0`：runnable `[1066058,1093476)`；
- `1`：同核 `cpu_run`，同一区间；
- `564`：CFS `[1162046,1192174)`。

所选 CFS 与所选 runnable 完全不相交。扣除全部真实 CFS 后，所选 CPU pair 尚有 4,152 µs，所以实际只构成一条 CPU 链。

前端却显示：

```text
已勾选 2 条完整独立冲突原因链（cpu + cgroup_throttle）
证据分 50/50
综合得分 100/100
```

patched D 第 2 行的 `0 / 1 / 273` 同样可绕过。

### 最小修复

把“选到了两种角色”升级为“选到了有效证据关系”：

- runnable–CFS：相同 CPU，且区间正交集。
- runnable–cpu_run：相同 CPU，交集扣除**全部权威 CFS 区间**后仍非空。
- 多因：确实存在两种有效原因关系。

可由后端输出经核心验证的证据关系，前端只负责计分，不需要数据库或新的前端构建链。

我已验证这个关系判定原型：

| 选择 | 修复后证据分 | 补齐正确证据 |
|---|---:|---|
| B：`0,480` | 0 | 加 `49`，得到有效 CFS 链 |
| C：`0,1,564` | 0 | 加 `36`，得到两条有效链 |
| D：`0,1,273` | 0 | 加 `18`，得到两条有效链 |

**上一轮 R5 的作用域和联合预算修复仍然有效；本轮是新增 CFS 链把“角色集合不等于完整链”的问题重新暴露出来。**

---

## 四、内核补丁与跨窗配对：哪些可以明确判通过

我对照了官方 mirror 的精确基线 `6.6.0-28.0.0.34.oe2403`，对应 commit：

```text
5a6a4ae96b5b646f5c563c30f02c15c657c7dd0c
```

`fair.c` 与 `sched.h` 的 blob 前缀分别为 `84af50f`、`ee7a37e`，与补丁 index 完全匹配。

| 审查点 | 裁定 |
|---|---|
| `rq->lock` 与 `cfs_b->lock` | 两处新事件确实在带宽锁外；相关 rq 路径仍受 rq 锁序列化，未发现新增锁反转证据 |
| `CONFIG_CFS_BANDWIDTH / CONFIG_CGROUPS` | 条件声明及配置依赖关系成立 |
| `CONFIG_QOS_SCHED` | 精确基线的 `QOS_THROTTLED` 提前返回位于新 unthrottle 事件之前；独立 QoS 路径没有混入带宽事件 |
| raw_tp 参数 | 按 `TP_PROTO` 槽位读取正确；不能把 tracefs format 的结构偏移当作 raw_tp 参数偏移 |
| 远端 unthrottle | 使用事件传入的 **rq CPU**，而非当前执行 CPU，正确 |
| 新 CFS map | 是普通 HASH；容量失败有显式质量计数，不存在该表自身的 LRU 静默淘汰 |
| 40 字节事件 | C 布局、Go 解码一致；新增回调没有额外 task_struct CO-RE 字段访问 |
| 祖先并发节流 | 以完整纳秒 `(group,cpu,start)` 身份协调完成记录，再做区间 union，正常嵌套不重复计时 |
| `cfs_open` 先快照、再 Drain | 常规“已经完成／仍然打开”的交接顺序正确 |
| 丢事件边界 | Drain 后再读取 CFS 错误计数，并纳入相邻窗口错误括号，处理方向正确 |

对应实现：[内核补丁](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch)、[BPF 回调](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/bpf/sched.bpf.c#L30-L102)、[窗口交接](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/collect/observe.go#L221-L245)、[CFS 完成记录协调](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/internal/collect/cfs.go#L114-L167)。

这里我不把“存在并发 map 迭代”直接写成竞态缺陷。你采取的发布结束事件后再删 open、快照后再 drain、完成记录覆盖快照前缀的顺序，有实际正确性依据。

### 一个应保留的 P2 启动边界

`throttled_ns` 是**记账时长**，不始终等于完整的节流状态持续时间。

如果挂载前已经节流，但当时 `nr_running==0`，挂载后才有任务入队，`throttled_clock` 可能从后者才开始计时。此时：

```c
duration <= now - attach
```

不能证明“这是挂载之后丢了 start”，但 [`sched.bpf.c:88–95`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/bpf/sched.bpf.c#L88-L95) 会增加 `missing_pair`。

我执行的原 C 回调反例确认了这一点。结果是**保守拒判首窗，不是错误归因**，列为 P2 可用性边界即可。

最小处理：补冻结测试并准确说明初始未知状态；若要恢复这类区间，应提供真实转换起点，不能简单忽略所有初始 unmatched end。

另外，精确模式应明确限定受 CFS 带宽约束的调度类。官方文档对 fair-class 与实时类有明确区别；本轮没有把特定 RT 配置下的合成场景冒充默认 openEuler 上已经实测的漏洞。[The Linux Kernel documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html?utm_source=chatgpt.com)

---

## 五、42 个 A/B 窗口的实算结果

**42 行 = 32 个正式窗口 + 10 个挂载预热窗口。它们来自两个内核各一轮五阶段实验，不是 42 次独立重复试验。**

下表与[原始归档](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz)及当前 Go 重算一致：

| 阶段 | stock 正式判定 | patched 正式判定 | patched CFS 均值 | patched CPU 均值 | P99 stock / patched |
|---|---|---|---:|---:|---:|
| A：无限额、同核竞争 | CPU 3/3 | CPU 3/3 | 0 | 852.642 ms | 4,038 / 4,023 µs |
| B：25% 配额、异核干扰 | syscall 4/4 | CFS 4/4 | 712.315 ms | 0.001 ms | 72,669 / 71,704 µs |
| C：10% 配额、同核竞争 | CPU 3/3 | 多因 3/3 | 261.205 ms | 618.281 ms | 35,645 / 39,583 µs |
| D：5% 配额、同核竞争 | CPU 3/3 | 多因 3/3 | 577.495 ms | 314.579 ms | 75,572 / 75,613 µs |
| E：恢复无限额 | CPU 3/3 | CPU 3/3 | 0 | 857.468 ms | 4,036 / 4,023 µs |

其他实证也成立：

- 两份 `doctor.json` 分别为 `fallback`、`available`，`ok=true`。
- patched **21/21** 窗的 CFS 质量域全部正常，四类错误计数为零。
- tracefs 字段类型和布局符合补丁定义。
- 两侧 raw BPF 快照中 systemd 程序保持一致，links 为空。
- raw map ID 有变化，但变化来自临时 `bpftool` map；**没有 osdiag 程序、map、link 残留**。

### “时间守恒”必须改成同一窗口内的等式

你现在的文档把：

```text
stock 872.3 ms ≈ patched 261.2 + 618.3 ms
```

称为时间守恒，这不成立。它们是两次不同运行的均值。

真正成立的一般关系是：

\[
W =
(W\cap T)
\;\dot\cup\;
((W\setminus T)\cap R)
\;\dot\cup\;
((W\setminus T)\setminus R)
\]

其中：

- 第一项是节流等待；
- 第二项是已证明的解冻后同核竞争；
- 第三项是尚未被同核运行片段解释的 runnable。

**只有第三项为零，才能写 `W = throttle + CPU`。**

例如 patched D 第一个正式窗，独立复算为：

\[
888021 = 577787 + 310234\quad \mu s
\]

这才是同一份事实上的守恒。patched B 则还有平均约 **1,304 µs** 的未解释非节流 runnable，不能套用二项等式。

对应应改位置：[`docs/olk66-cfs-throttle.md:45–53`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/docs/olk66-cfs-throttle.md#L45-L53)、[`docs/DEFENSE-SCRIPT.md:30–38`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/docs/DEFENSE-SCRIPT.md#L30-L38)。

### C/D 的 stock CPU 支持并没有被新实验全部推翻

stock C/D 在扣除配额保守预算后，CPU 支持仍能越过既有 20% 门槛。因此，不能将其描述为完全没有依据的 CPU 结论。

精确模式证明的新增价值是：

> 找到了达到门槛的第二条原因，并将节流区间与真正解冻后的 CPU 竞争区间分开。

同时，组级 `cpu.stat` 不能直接当成目标冻结时长。以 patched D 均值为例：

| 量 | 时长 |
|---|---:|
| 目标 `W ∩ T` | 577.495 ms |
| 原始节流区间 `union(T)` | 632.586 ms |
| `cpu.stat` 节流增量 | 633.828 ms |

这三个量接近或不同，都有各自语义；不能把 577 ms 与 634 ms 混称为同一个精确指标。

---

## 六、剩余 P2：具体扣分项与最小改法

### P2-1：质量门禁仍有空集真值漏洞

[`scripts/verify_native_openeuler_chains.sh:119、198、241、261`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/scripts/verify_native_openeuler_chains.sh) 使用：

```jq
all(.data_quality[]; ...)
```

当 `data_quality=[]` 时，该谓词为真。

我把四份 ARM 录制的质量域清空，再经当前实际 Go replay：

- 16 行全部正确变为 `quality_unavailable`；
- 四个新门禁却仍全部退出 0。

**修复：**共享质量谓词必须同时验证必要域存在，并拒绝质量类核心拒判。负例仍可允许 `insufficient_coverage`、`unlinked_io`，不能简单要求都为 `attributed`。

### P2-2：新增 C/D 验收不能防止混合原因退化为单因

[`scripts/verify_olk66_cfs_throttle.sh:177–179`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/scripts/verify_olk66_cfs_throttle.sh#L177-L179) 只检查 CFS clean、CFS 时长超过 150 ms、没有 quota-confounded。

我删除报告中的 CPU duration，并把 C/D 改成单一 `cgroup_throttle`，原谓词仍通过。

**修复：**明确断言正式窗口数、完整质量、`multiple_supported_causes`，以及两条链都达到：

```text
max(10000 µs, ceil(window_us / 5))
```

当前归档正确；漏洞在未来回归门禁。

### P2-3：新的 A/B 归档又缺少构建身份链

[`verify_olk66_cfs_throttle.sh:31–33`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/scripts/verify_olk66_cfs_throttle.sh#L31-L33) 只保存 uname、OS 和 Redis 版本，没有保存本轮：

- osdiag 二进制 SHA；
- kernel Image／build ID；
- config 哈希及必要配置差异；
- 基线源码、补丁哈希；
- 编译器版本。

所以“同一二进制、唯一变量为该补丁”的强表述，**还不能由这个包独立锁定**。

**修复：**两侧各补一份 build/run manifest。如果原构建产物还在，先补身份信息，不必为了补哈希重跑所有阶段。

### P2-4：性能与方法学表述超出证据

需要一起修正的具体位置：

- [`docs/olk66-cfs-throttle.md:45`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/docs/olk66-cfs-throttle.md#L45)：一轮短测不足以写“零额外抖动”。
- C 阶段 patched P99 比 stock 高约 **11.05%**，现有重复次数不能区分自然波动和新增观测开销。
- 旧四档开销数据不包含新 CFS 探针的启用路径，不能当作本轮 exact 模式开销证明。
- B 的四个正式窗口约 4 秒，但 [`redis_client.py:34–37`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/scripts/redis_client.py#L34-L37) 固定只测 3 秒。P99 与四窗均值来自同阶段的不同时间集合。

**最小修复：**

1. 删除“零额外抖动”，改为本次观测值。
2. 标注 P99 的实际 3 秒测量范围，或统一两侧采样时段。
3. 在同一 patched 内核上补“探针关闭／开启”的重复实验；再做 stock 对照，避免把内核构建差异与探针开销混在一起。
4. 本轮 patched ARM64 的范围已经写清；patched amd64 实机补证是高价值 P2，不把它冒充本轮已完成项。

### P2-5：实验四应教清楚“成立条件”

[`labs/cfs-throttle.md`](https://github.com/Strangelight-Merser/osdiag/blob/732c7a9/labs/cfs-throttle.md) 的教学价值明显增加，但参考答案还缺两个关键条件：

- `W∩T` 归给线程，依赖线程在整个区间内属于对应层级；
- 守恒针对同一窗口中已有的配对事实，不能跨两次运行比较均值。

建议把 **A→B→A 迁组**和**选两个不相交证据**直接变成实验四的反例题。它们比再加一张成功截图更能证明教学质量。

---

## 七、当前客观估分

按你给定的权重，以仓库证据和本轮实跑结果估算：

| 维度 | 满分 | 本轮估分 | 主要判断 |
|---|---:|---:|---|
| 代码实现 | 30 | **27** | 内核扩展及精确拆分成立；成员关系误归因和 fallback syscall 缺口必须扣分 |
| 设计文档 | 30 | **27** | 资料完整、原始数据能复算；守恒、排他原因、零抖动和构建身份仍不够严谨 |
| 演示答辩 | 20 | **18** | Redis A/B 很有展示力度；真实评分绕过会在现场直接损害可信度 |
| 工程规范 | 10 | **9** | 回放、归档、清理和双模式兼容扎实；验收谓词及新构建 manifest 有缺口 |
| 操作系统教学 | 10 | **9** | 内核补丁实验增加深度；证据关系评分及适用条件仍需修正 |
| **总分** | **100** | **90** | **比上一轮 94 分下降，原因是新增能力暴露了三个可执行的 P1** |

这个分数不表示新增内核工作没有价值。**它提高了作品能达到的上限，也提高了评委对归属证明和因果措辞的要求。**

---

## 八、下一轮最值得立即完成的工作

按收益和实现成本排序，我建议只做下面这一批：

| 优先级 | 工作 | 下一轮关闭标准 |
|---|---|---|
| 1 | 修 fallback 的独立 syscall 候选 | stock B 四窗保守拒判；保留真正睡眠 syscall；明确哪些历史派生值与 verdict 合理变化 |
| 2 | 增加 cgroup 成员关系 epoch | 单次迁组及 A→B→A 不再输出错误 exact 原因；至少一个真实内核往返迁组录制 |
| 3 | 评分改为真实区间关系 | B 的 `0/480`、C 的 `0/1/564`、D 的 `0/1/273` 全部失去满分；正确补链后恢复 |
| 4 | 同时修两类验收门禁 | 空质量域、缺 CPU 混合链、错误单因 verdict 均能使脚本失败 |
| 5 | 补 manifest，纠正文档公式 | 每个强结论能绑定同一输入、同一窗口、同一构建身份 |
| 6 | 补 exact 开销及 amd64 功能证据 | 作为冲全国赛推荐的后续加分项，优先级低于前三个 P1 |

**前三个 P1 修掉，加上门禁和文档收口，我会把合理预期放回 94–95 分；再补可靠的 exact 模式开销与第二架构实机证据，才有充分依据讨论 95–96 分。**

下一轮最需要看到的，不是更多“全部 PASS”的总表，而是这三个已经给出具体输入的攻击，如何被当前代码明确挡住。