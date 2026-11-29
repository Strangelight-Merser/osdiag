# 本轮裁定：94/100；上一轮剩余两项 P1 均可关闭

固定审计提交为 [`c3266b89936faf9f5d13ff9c6dae64a9e2014aff`](https://github.com/Strangelight-Merser/osdiag/commit/c3266b89936faf9f5d13ff9c6dae64a9e2014aff)。源码及归档共 **122 个 Git blob**，取得后和审计结束时均校验一致。

**结论先说清楚：**

- **R5 的 P1-A、P1-B 关闭。** 联合预算的必要 IRQ 证据、真正导致拒判的质量作用域，已经由实际 Go 核心与原始 JavaScript 联合验证。
- **原生 openEuler 6.6 三类事件链缺口 P1-2 关闭。** 两架构的 futex、同步块 I/O、memcg reclaim 都有实际事件路径和正负例证据。
- 上轮列出的 syscall 原因链折叠、切题残留、IRQ 质量域缺失、压力回放缺门禁等具体 P2，均已修复。
- **本轮未确认新的 P0/P1。** 剩余可落地问题主要是验收脚本对受损采集的判别不足、构建指纹与契约文档不完整，以及独立重复实验仍偏少。

按你指定的评分权重，**当前估分 94/100，较上一轮提高 3 分。**

---

## 一、本轮实际执行范围：这次已经运行了原始 Go

本轮成功取得并校验官方 Go 1.23.12 工具链，验证范围比上轮更完整。

| 验证项 | 实际执行 | 结果 |
|---|---|---|
| 原始 Go 测试 | `go test -count=1 -v ./internal/diagnose ./internal/web ./internal/explain` | **三个包通过** |
| Go 静态检查 | 对上述三个包执行 `go vet` | **通过** |
| 冻结边界 | 实际执行 `TestFrozenValidationMatrix` | **28/28 通过** |
| 核心反例与归档 | 用逐字一致的原始 `diagnose` 源码执行 **12 个反例＋135 行归档** | 状态、原因、规则、引用、分布、拒判作用域全部吻合 |
| 网页评分 | 原始 JS 执行 **22 个评分场景**；其中关键场景再使用实际 Go 导出的网页数据复测 | 修复预期全部通过 |
| 原因栈与页面状态 | 三份真实录制、七个覆盖边界变体、累计卡片与切题清理 | 通过 |
| 原始 Go 回放路径 | 原样提取 CLI 的 `replay()` 函数，调用未修改的规则包，对 **33 份录制、174 份报告**重新编码比较 | **全部逐字节一致** |
| 新原生事件链 | 两包 **12 份 JSONL、48 窗、36 个正式窗**，独立重建区间与判定 | 与归档一致 |
| 压力录制 | 原始数据、摘要、文档生成器、SHA-256、Go 回放结果交叉检查 | 全部一致 |
| 其他 | 15 个 Shell 文件语法、3 个 Python 文件语法、原始 C runnable 配对状态机 | 通过 |

回放验证需要准确限定：我在隔离入口中执行了**原样保留的 `cmd/osdiag/main.go` 中 `replay()` 函数及原始诊断包**，绕开了本环境缺失的 BPF 生成产物。因此可以确认回放路径的真实 Go 行为；**不能把它表述为本环境完成了生产二进制全量构建、`go test ./...` 或目标内核现场重跑。**

原生内核结论来自你归档的现场事实、运行日志与我的独立复算；本轮没有把模型输入冒充新内核实验。

---

## 二、逐项关闭表

| 上轮问题／本轮要求 | 本轮结果 | 裁定 |
|---|---|---|
| R5-A：联合 quota＋IRQ 窗漏选 IRQ 仍满分 | 漏选得证据 **38/50**；全选四角色才得 **50/50** | **P1 关闭** |
| R5-B：无关 cgroup 域替代关键 sched 域 | 核心输出仅 `["sched"]`；网页直接消费；选 cgroup 得 0 证据分 | **P1 关闭** |
| 不同 syscall 被折为一条链 | `clock_nanosleep + poll` 全选得 50/50；同名两事件不算两因 | **P2 关闭** |
| 无慢请求题残留旧累计卡片 | 卡片清空，旧时间范围消失 | **P2 关闭** |
| 删除整条 `cpu_accounting` 后继续唯一归因 | 返回 `cpu_accounting_unverified`，作用域为 `["cpu_accounting"]` | **P2 关闭** |
| 压力脚本没有 replay/cmp 门禁 | 新脚本实际加入解压、回放、比较、双 SHA 记录；当前录制独立回放一致 | **P2 关闭** |
| 原生 6.6 缺 futex、block、reclaim 事件路径 | 两架构均已取得事件、负例与清理证据 | **P1-2 关闭** |
| 指定的 cgroup、Redis、原生状态文档错误 | 指定位置已同步 | **这些具体错误关闭** |
| 文档所有表述完全一致 | 仍有一处答辩口径及新字段契约遗漏 | **保留轻量 P2** |

---

## 三、R5：权威字段和实际引用已经贯通

### 3.1 P1-A：真实第 7 行联合预算反例通过

仍使用当前 `testdata/recordings/cgroup_confounded.jsonl` **第 7 行**，没有替换成更容易通过的新样例。

该窗预算保持为：

| 指标 | µs |
|---|---:|
| 同核有效占位 \(C\) | 794,865 |
| CPU 支持门槛 \(T\) | 199,998 |
| 推翻所需预算 \(C-T+1\) | **594,868** |
| quota 预算 | **594,057** |
| quota 单独欠缺 | **811** |
| IRQ 原始计数 | 0 |
| IRQ 量化上界 `3 × tick_us` | **30,000** |

只有 quota 与 IRQ 联合预算才能推翻 CPU 支持，核心引用两种计数正确。

新 `requiredRolesFor()` 先建立 `EvidenceIDs` 集合，再检查**被引用的计数类别**。当前第 7 行的必要角色确实是：

```text
runnable + cpu_run + cgroup_throttled + irq_steal
```

实际 Go 输出驱动原始 JS 后：

| 选择 | 证据分 | 猜对拒判类别时总分 |
|---|---:|---:|
| `0`、`1`、`cgroup-1`，遗漏 IRQ | **38/50** | **88/100** |
| 再选 `cpu-irq-us-2` | **50/50** | **100/100** |

同时，第 6 行 quota 单独足以推翻时，**没有因为证据列表中存在未引用的 IRQ，就错误要求第四角色**。

代码证据：[`internal/web/server.go`，`requiredRolesFor()`，311–338 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/internal/web/server.go#L311-L338)。

卡片也实际显示：

> `cpu_irq_steal_us = 0 us（含 3×tick 量化上界 +30,000 us）`

位置：[`internal/web/index.html`，584–588 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/internal/web/index.html#L584-L588)。

**裁定：P1-A 关闭。** 上轮“核心需要 IRQ，网页却允许漏选 IRQ 满分”的真实反例已经失效。

### 3.2 P1-B：`RejectionScopes` 确实由核心产生

我用实际 Go 执行了以下输入与对照：

| 输入 | 核心结果 |
|---|---|
| sched unavailable；可选 cgroup、stack 也 unavailable | `quality_unavailable`，**`["sched"]`** |
| 整条 sched 质量对象缺失 | `quality_unavailable`，**`["sched"]`** |
| 只修复 sched，保留 cgroup、stack unavailable | `attributed / slow_syscall`，无拒判作用域 |
| sched、block、stack、cgroup 均有 lost；syscall 另有 map_full | 首个原因 `lost_events`，作用域仅 **`["block","sched"]`** |

当前实现保留首个拒判原因，并收集所有**必需且独立满足该原因**的作用域，排序去重后写入 Report。网页优先直接复制该字段返回。

代码证据：

- [`internal/diagnose/decide.go`，`qualityReason()`，41–109 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/internal/diagnose/decide.go#L41-L109)
- [`internal/web/server.go`，`degradedScopes()`，375–380 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/internal/web/server.go#L375-L380)

真实 Go 网页输出进入原 JS 后：

- 只选 cgroup：**0/50**；
- 选 sched：**50/50**。

此外，`RejectionScopes` 位于 `Report`，没有进入 `Facts`；`BlindProjection()` 仍只返回 Facts。本轮实际导出的盲测数据没有泄露 `rejection_scopes`。

**裁定：P1-B 关闭。** 这次已经不再依赖网页猜测“哪个坏掉的域可能重要”。

---

## 四、四项具体 P2 修复均成立

### 4.1 两种 syscall 按名称独立成链

原始 JS 已使用具体 `syscall:<name>` 区分原因链：

- `clock_nanosleep + poll` 两条正确证据全选：**50/50**；
- 只选一种：**0/50**；
- 同一种 syscall 的两个不同事件 ID：不会被当成两个原因。

位置：[`index.html`，724–742 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/internal/web/index.html#L724-L742)。

### 4.2 切题清理正确

执行顺序仍是“先显示有 quota 的题，再切到无慢请求题”。

当前结果：

```text
contextCounters：空
timeline：0 个节点
timelineMeta：本窗口无越过慢阈值的请求
```

`timelineMeta` 被替换为中性提示，而非空字符串；旧题范围已经消失，满足原问题的修复目的。

位置：[`index.html`，492–502 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/internal/web/index.html#L492-L502)。

原因栈统计也没有回归：

| 录制 | 有效原因样本 | 引用原因区间 |
|---|---:|---:|
| futex | 2/16 | 2/55 |
| syscall | 4/10 | 4/55 |
| reclaim | 5/22 | 5/54 |

### 4.3 删除整条 CPU accounting 域，现在保守拒判

当前 `guardCPU()` 在发现 `IRQTime` 后，显式检查 `cpu_accounting` 是否存在；真实内核录制还要求读取括号。

实际 Go 结果：

| 输入变体 | 结果 |
|---|---|
| IRQTime 存在，删除整个 `cpu_accounting` | `cpu_accounting_unverified` |
| 域存在，但真实内核录制缺 `counter_reads` | 同样拒判 |
| 完整、有效的读取括号 | 允许正常 CPU 归因 |

前两种同时输出：

```json
"rejection_scopes": ["cpu_accounting"]
```

位置：[`internal/diagnose/cpu_context.go`，75–106 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/internal/diagnose/cpu_context.go#L75-L106)。

N1 的 350 ms 缺口反例，以及 N2 的短 poll 拆分反例，也在本轮原 Go 测试中继续通过。

### 4.4 压力回放：声明、脚本和字节结果对上了

新脚本的执行链为：

```text
gzip 解压
→ osdiag replay
→ cmp
→ 记录 observed/replayed SHA-256
→ 更新结果文档
→ 保存归档
```

位置：[`scripts/test_stress_recovery.sh`，80–110 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/scripts/test_stress_recovery.sh#L80-L110)。

这轮是新的压力采集，不能沿用上一轮累计数字。独立复算得到：

| 项目 | 本轮累计 |
|---|---:|
| sched 丢失 | **2,846,925** |
| collector 丢失 | **62,447** |
| syscall 丢失 | **16** |
| stack 事件丢失 | **11** |

第 3–6 窗拒判，第 7–9 窗恢复慢 syscall 归因。拒判作用域分别为：

```text
第 3 窗：sched
第 4 窗：collector, sched
第 5 窗：collector, sched, syscall
第 6 窗：collector, sched, syscall
```

可选 stack 丢失没有被错误提升为关键拒判域。

原始录制、摘要、文档以及实际 Go 回放输出的 SHA-256 一致：

```text
25a1c8ab9c89dbdb9c44ac6372ad1aa9cc485f4011df0a53ec616be4abce8161
```

我还执行了脚本中的文档生成代码，生成结果与已提交文档逐字一致。

**裁定：压力回放 P2 关闭。** 本轮具备实际代码门禁与可独立核验的结果，不再只有文字声明。

---

## 五、原生 openEuler 6.6：P1-2 可以关闭

两份新包各包含六份录制，每份四窗；按预定规则排除首窗后，共 **36 个正式窗**。所有 48 个窗口的关键质量状态正常，丢失、配对缺失、map 满、迟到及 `read_err` 计数均为零。

### 5.1 实际结果

| 场景 | ARM64 正式三窗 | amd64 正式三窗 |
|---|---|---|
| futex 正例 | 8 / 8 / 8 条等待事件；**3/3 `futex_wait`** | 8 / 8 / 8；**3/3 `futex_wait`** |
| EAGAIN 负例 | 0 / 0 / 0 条等待事件；0/3 错误 futex 归因 | 同左 |
| block 正例 | pread/block：8/8、8/8、8/8；**3/3 `block_io`** | 8/8、10/10、6/6；**3/3 `block_io`** |
| 热缓存负例 | 0 block 事件；3×`unlinked_io` | 同左 |
| reclaim 正例 | **1,852 / 1,626 / 1,625** 条事件 | **757 / 898 / 810** 条事件 |
| reclaim 正例判定 | 3×`insufficient_coverage` | 同左 |
| 无压负例 | 0 reclaim；3×`insufficient_coverage` | 0 reclaim；3×`multiple_supported_causes` |

归档入口和文档结果见 [`openeuler66-verification.md`，31–39 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/docs/openeuler66-verification.md#L31-L39)。

核查覆盖了具体事实关系：

- futex 包含进入调用、切出、唤醒、退出调用的来源；
- block 具有目标 TID、设备身份、包含块请求的 pread 区间，以及有效睡眠重叠；
- I/O 区间交集扣除 runnable 后，与 `window_durations` 一致；
- reclaim 来自 `mm_vmscan_memcg_reclaim_begin/end`，目标身份和配对时长一致；
- 全部 12 份新录制在本轮原 Go 回放入口下**逐字节一致**。

### 5.2 reclaim 没有归因为 direct_reclaim，不应阻碍原 P1 关闭

reclaim 的实际总占比为：

| 架构 | 三个正式窗 |
|---|---|
| ARM64 | **4.0016% / 3.2450% / 3.4717%** |
| amd64 | **6.0462% / 6.6730% / 6.8518%** |

它们低于 `window.v1` 的 20% 门槛，返回 `insufficient_coverage` 合理。

上一轮缺的是：**这些具体内核事件路径尚未在目标 6.6 双架构执行并留下正负例证据。** 本轮真实配对事件已经取得，不能临时改成“必须达到 attributed/direct_reclaim 才算补证”。

阈值上方的原生 reclaim 归因正例仍值得补充，但应列为高价值 P2。

另外，amd64 无压负例中的 `multiple_supported_causes` 来自 `read + clock_nanosleep`。**不要在答辩时把它说成 normal。** 它没有错误归因 reclaim，也不构成该负例失败。

### 5.3 原始与过滤后 BPF 快照可复核

我重新执行了 raw→filtered 投影，结果吻合：

- ARM64 的 programs、links 一致；
- raw maps 中变动的临时对象，在未过滤数据中可见；
- amd64 原有 systemd program 21、22 消失，没有新增或 osdiag 残留；
- 两架构过滤后的 links/maps 均恢复基线。

当前准确口径为：

> 本次退出后无 osdiag 残留，links/maps 恢复基线；原始快照中的外部对象变化可单独审计。

**原生 P1-2 关闭。**

---

## 六、仍可落地的扣分项：全部为 P2

### P2-A：原生验收脚本仍会把“受损采集”接受为合格负例

这是本轮最值得优先修的剩余问题。

位置：

- futex 负例：[`verify_native_openeuler_chains.sh:119`](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/scripts/verify_native_openeuler_chains.sh#L119)
- 热缓存负例：[`同文件:198`](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/scripts/verify_native_openeuler_chains.sh#L198)
- reclaim 正例：[`同文件:241`](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/scripts/verify_native_openeuler_chains.sh#L241)

这些谓词主要检查：

- 没有目标原因；
- 没有目标事件；
- 或至少捕获一个 reclaim 事件。

**它们没有先要求关键采集质量健康。**

我实际执行了三组合成验证器反例：

1. 从归档复制 Facts；
2. 注入 `sched.lost_events = 1`；
3. 用原始 Go 规则重算，得到合法的 `insufficient_evidence / lost_events`；
4. 把结果交给脚本现有的原 jq 谓词。

结果：

| 验收谓词 | 原 Go 已因丢失拒判 | 当前 jq |
|---|---|---|
| futex 负例 | 是 | **true，退出码 0** |
| 热缓存负例 | 是 | **true，退出码 0** |
| reclaim 正例 | 是 | **true，退出码 0** |

这些是**明确的合成验收反例**，不是本次原生运行发生了丢失。当前归档质量全部干净，因此这个问题不推翻本轮实证，不升级为 P1。

**最小改法：**

在各场景判断前增加公共质量门禁：相关关键域存在且可用，`lost_events / missing_pair / map_full / late_events / read_err` 为零。可选 stack 域按场景需求处理，避免把非关键采栈失败误判为整个实验失败。

同时保存少量独立负载指标：

- futex 负例：调用完成数、返回值与 EAGAIN 计数；
- O_DIRECT 正例：成功读取次数及字节数；
- 热缓存负例：实际读取量、独立物理读字节增量。

目前 futex 调用和 pread 调用都没有归档这些独立完成指标。它们能进一步区分“负载正常执行且没有异常”和“观察链路失效”。

### P2-B：两批原生验收用了不同二进制，文档应分列指纹

文档第 15 行仍列基础六项验收的二进制指纹；新 chains 包的指纹已经变化：

| 架构 | 基础六项指纹前缀 | 新事件链指纹前缀 |
|---|---|---|
| ARM64 | `669464d7f12b…` | `4b7662abd11d…` |
| amd64 | `e91e7b62ae55…` | `c92d8a0630b7…` |

这可以合理解释为两批构建，**不能据此判定录制造假**。但文档只列一组 SHA，容易让评委误以为全部验收来自同一二进制。

证据位置：[`openeuler66-verification.md:15–16`](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/docs/openeuler66-verification.md#L15-L16) 与两个 chains 包的 `fingerprint.txt`。

**最小改法：** 增加一张运行清单，分别列出：

```text
run_id
验收阶段
源码提交
二进制 SHA-256
架构与内核
归档文件 SHA-256
```

后续终版验收统一生成这张表即可，无需引入复杂基础设施。

### P2-C：`RejectionScopes` 与旧 JSON 回放兼容策略还没有写进契约

当前核心始终根据 Facts 重新裁定。CLI 为保持旧录制字节形状，在输入缺少 `rejection_scopes` 且原单一 reason 与重算结果相同时，省略新字段。

代码位置：[`cmd/osdiag/main.go`，146–175 行](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/cmd/osdiag/main.go#L146-L175)。

我实际测试了字段存在、缺席、显式 null、伪造作用域、伪造旧判定五种输入：

- 全部重新得到正确的 `lost_events`；
- 伪造 cause、rule、EvidenceIDs 不会成为输出裁定；
- 字段缺席时保留旧 JSON 形状；
- 显式 null 或伪造字段存在时，输出重新计算的 `["sched"]`。

**这是序列化兼容行为，未发现复制旧裁定的路径。** 但 [`docs/CONTRACT.md:57–64`](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/docs/CONTRACT.md#L57-L64) 的 Report 示例尚未列出该字段，也没有说明“缺席”和“显式 null”的不同处理。

最小修复是补充字段语义、盲测投影边界和旧格式输出策略，并把这组元数据变体加入正式 CLI 回归测试。

### P2-D：指定文档已经同步，但答辩 Q7 仍有一句过强表述

你要求核查的具体位置已经修好：

- `DESIGN.md:106` 的 cgroup 数字与当前录制一致，并明确第 7 行是联合预算；
- `DEFENSE-SCRIPT.md:4` 已更新原生 6.6 状态；
- `DEFENSE-SCRIPT.md:14` 已更新 Redis 为 **4168→591、72385→4122**；
- 原生验收文档已说明过滤快照及 systemd program 消失。

但 [`DEFENSE-SCRIPT.md:48`](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/docs/DEFENSE-SCRIPT.md#L48) 仍写：

> 所有验收脚本……ID 集合完全恢复基线。

它与 amd64 原始快照中 systemd program 21、22 消失不一致。

**改成按实验区分的准确口径即可：** 压力实验全机三类 ID 集合一致；原生验收无 osdiag 残留，links/maps 恢复基线，并记录外部 program 变化。

### P2-E：下一轮实证应增加独立重复，而不是只扩大通过数量

当前新增原生数据很有价值，但仍主要是每场景一次启动后的三个连续正式窗。它们不能自动变成三次独立试验。

优先补充两类数据：

1. **冻结规则后的独立重复。** 改变启动顺序、重新启动目标、保留全部成功与失败批次，以完整试验为统计单位。
2. **原生 reclaim 阈值上方的归因正例。** 保持当前正确的低占比拒判样例，再补一组足以形成 `attributed / direct_reclaim` 的实际负载。

另一个方法学边界是：当前 reclaim 正例反复 drop caches、读完整文件并降低 `memory.high`；负例读 4 MiB 后睡眠。它们可以支持功能正负验证。若要量化“降低限额造成多少回收或延迟”，应保持读取量、节奏、缓存策略一致，仅改变限额。相关负载位置为 [`verify_native_openeuler_chains.sh:226–251`](https://github.com/Strangelight-Merser/osdiag/blob/c3266b89936faf9f5d13ff9c6dae64a9e2014aff/scripts/verify_native_openeuler_chains.sh#L226-L251)。

这些属于提高实证强度的 P2，**不重新打开已关闭的原生 P1。**

---

## 七、当前评分及收尾建议

### 评分拆解

| 维度 | 满分 | 上轮 | 本轮 | 主要判断 |
|---|---:|---:|---:|---|
| 代码实现 | 30 | 28 | **29** | 权威拒判作用域、联合证据评分、质量域完整性均通过实际 Go 验证 |
| 设计文档 | 30 | 27 | **28** | 原生三类事件链与压力回放证据补齐；契约、构建批次及重复实验仍可完善 |
| 现场演示答辩 | 20 | 18 | **19** | 上轮可当场打穿的评分和切题问题均关闭；口播仍需最后统一 |
| 工程规范 | 10 | 9 | **9** | 原始/过滤快照与回放链较完整；验收质量门禁和构建清单仍有缺口 |
| 操作系统教学 | 10 | 9 | **9** | 证据、作用域、量化预算与多原因评分一致性明显增强；尚缺实际教学使用验证 |
| **合计** | **100** | **91** | **94** | **两项旧 P1 全部关闭，无新增已确认 P0/P1** |

这里的分数是按现有源码、归档及可执行验证作出的赛事估分；现场展示项按材料能够兑现的程度估计。

### 最值得继续做的三件事

1. **先修原生验收质量门禁。** 这是剩余问题中证据最明确、改动最小、工程收益最高的一项。
2. **一次性同步契约、两批构建指纹和答辩口径。** 完成后，评委从报告追到具体二进制和原始数据，不应再遇到解释断点。
3. **冻结候选版本，做独立复采和完整答辩演练。** 把“成功一次且可复算”推进到“换一次启动顺序、换一次目标进程，结果仍稳定且边界诚实”。

**本轮可以正式结束上一轮两项 P1 的追踪。** 继续冲分的重点已经转向验收门禁、实证独立性和最终交付一致性；完成上述收尾后，95 分左右会更有依据。
