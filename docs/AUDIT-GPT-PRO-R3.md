# `1eed644` 复审裁定：85/100，主要旧缺陷已修，尚不能宣布全部关闭

本轮按 **`584111a` 原审计报告的 R1–R7 编号和第四节待补证据**重新核查，不沿用上一条回复重新编号的问题。

**明确结论：**

- **R1、R2：原有错误归因反例已关闭。** 组级 quota 不再单独生成归因；6ms quota 和 10 秒窗内 47.5ms IRQ 的反例，当前预算门控能够拒判。
- **R3：原三份录制的错误统计已关闭。** 当前确实得到 **2/16、4/10、5/22**，但“精确覆盖实际贡献链”还存在一个 P2 边界。
- **R4、R7：关闭。**
- **R5：原三个直接反例已修复，但拒判证据评分整项仍未关闭。**
- **R6.1、R6.2：两个具体缺陷均可关闭。** 本次额外执行了原 Python 校验代码和三类覆盖断言的反例检验，结论比仅看代码更充分。
- **新增实证确实补强了作品。** 19 样本矩阵、28 项冻结边界日志、Redis 24 行报告、四档开销表都能进行实质复核，不能再说“没有真实服务”“没有当前开销”“只有五个正例”。
- **没有新增可以坐实的 P0。** 仍有需要优先解决的 P1：累计计数与事件窗口错位、短调用过滤导致时间分布缺失、拒判评分漏洞，以及原生双架构和独立验证资料缺口。

**当前估分维持 85/100；完成后文列出的硬项，合理预期为 90–92 分。**

---

## 一、本轮实际取得和执行了什么

固定提交为：

[`1eed6440b1b8f063c676de863da91b614e04425d`](https://github.com/Strangelight-Merser/osdiag/commit/1eed6440b1b8f063c676de863da91b614e04425d)

本轮重新通过 GitHub 取得提交信息、完整文件树、与 `584111a` 的比较，以及关键文件内容；用新返回的 Git blob 哈希核对本地审计副本：

```text
固定提交：1eed6440b1b8f063c676de863da91b614e04425d
文件树：  b01d976bf1bfad1f1e94117d541383017f322562
对照提交：584111ac4e0f1120d942aea8a0c377e2f3899aad
新增提交：11
变更文件：35
核对 blob：102/102 一致
审计结束时源码改动：0
```

### 实际执行清单

| 项目 | 本次执行方式 | 结果 |
|---|---|---|
| 原 C runnable 状态机夹具 | GCC 编译并执行仓库原文件 | 退出码 0 |
| R1/R2 当前测试分支 | 按源码逐条件转译 CPU 路径，执行 16 个分支 | 16/16 符合当前测试预期 |
| `cgroup_confounded.jsonl` | 重建同核交集、预算、质量门控、引用 IDs、分布 | 8/8 行与归档一致 |
| R3/R4/R5/R7 | 执行当前页面原始 JavaScript | 已验证关闭项，也重现剩余评分漏洞 |
| 三类原因栈覆盖 | 对原录制执行完整条件复算，并在内存中修改 reason 做反例 | 原录制通过；三类坏输入均被拒绝 |
| R6.1 采样验收 | 执行 `bench_overhead.py` 原始校验 AST，输入明确标为合成 | 旧合法反例通过；六种损坏输入均失败 |
| 四档×四轮开销 | 重新读取 16 行原始汇总计算 | 均值、差值、计数一致 |
| 真实内核矩阵 | 重新解包归档，执行仓库原 `eval_matrix.py` | 输出与提交文档逐字节一致 |
| Redis 六阶段 | 检查全部 24 行、18 个正式窗及配额证据 | 与归档宣称的阶段输出一致 |

**执行边界：本环境没有可用的 Go 编译器、Docker 和目标 BPF 内核环境。** 因此这里没有把 Python 模型说成 Go 实跑，也没有把归档复核说成重新运行 Redis、`make test-overhead` 或原生 openEuler 6.6 验收。

---

# 二、按旧编号逐项裁定

| 原编号 | 本轮裁定 | 关闭范围及剩余边界 |
|---|---|---|
| **R1，P0** | **原缺陷关闭** | 不再产生独立 quota 候选；反例 A/B 修复；真实归档已补齐。累计计数的实际时间覆盖另有独立问题 N1 |
| **R2，P1** | **原反例及规则缺陷关闭** | 绝对时间预算能挡住 47.5ms 集中 IRQ；完整采集链仍受 N1 限制 |
| **R3，P1** | **原录制误标关闭，保留 P2 边界** | 中性统计与 2/16、4/10、5/22 正确；同 metric 的非引用区间仍可能扩大原因覆盖 |
| **R4，P1** | **关闭** | 最近符号标签、未确认状态、build-ID/file offset 可以展示 |
| **R5，P1** | **部分关闭** | 算法与真值冲突、健康 scope 误得分均已修；具体拒判依据的评分仍可被绕过 |
| **R6.1，P1** | **关闭** | 控制窗口与样本跨度分开验收，旧 4.2 秒跨度反例不再误失败 |
| **R6.2，P1** | **关闭** | 三类统一强制有效原因样本；将 syscall/reclaim reason 改坏后不能再通过 |
| **R7，P2** | **关闭** | `window.v1` 标签使用 `rule_id` 和 syscall，不再出现 `undefined` |

以下“关闭”均针对原报告定义的具体缺陷。双架构运行、长期稳定性和泛化能力单独验收。

---

## 1. R1：组级 quota 不再被提升为唯一原因，反例 A/B 已封闭

### 代码变化成立

当前 `CgroupThrottled` 保留为证据指标，但不再是 `requestChains()` 中可获胜的原因候选；在 `Decide()` 的证据处理中，它也不会进入普通时长建链路径。依据见：

- [`decide.go:100–109`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/diagnose/decide.go#L100-L109)
- [`decide.go:278–284`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/diagnose/decide.go#L278-L284)
- [`cpu_context.go:53–99`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/diagnose/cpu_context.go#L53-L99)

### 两个原反例的当前结果

| 原反例 | 原错误 | 当前结果 |
|---|---|---|
| **A：1 秒窗、300ms runnable、20ms peer、10ms quota、250‰ IRQ 背景** | 唯一 `cgroup_throttled` | `insufficient_evidence / insufficient_coverage` |
| **B：5 个慢请求，各有 1.2ms 超额与 CPU 占位，全窗 quota 6ms** | 因不足 10ms 而忽略 quota，唯一 CPU | `insufficient_evidence / cgroup_quota_confounded` |

反例 A 对应 [`TestWindowQuotaIsOnlyContext():35–43`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/diagnose/cpu_context_test.go#L35-L43)。反例 B 对应 [`TestCPUConfoundingBudget():46–75`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/diagnose/cpu_context_test.go#L46-L75)。

B 的预算计算也正确：单个支持的推翻成本为

\[
1200-\lceil1200/2\rceil+1=601\ \mu s
\]

五个慢请求需保留至少四个支持，推翻两个仅需 **1,202µs**。6,000µs 的 quota 预算足够，因此必须拒判。当前实现符合这一点。

### `canOverturn` 本身应怎样评价

它先按相关 CPU 占位限制每个支持的可用预算，再从成本最小的支持开始扣除，检查能否破坏支持率。对于串行请求、正确的区间和保守上界预算，这是一种保守松弛。

**本次没有发现这段贪心计算本身的错误。** 多核预算合并可能导致额外拒判，但不能直接据此指控漏拒判。真正未保证的是：采集层提供的预算是否覆盖对应事件的时间范围——见 N1。

### `cgroup_confounded.jsonl` 已补齐，并且可以独立复算

八行归档的结果是：

- 第 1、5 行：两次采集的首窗，均因 `missing_pair` 拒判；
- 第 2–4 行：无配额，3/3 唯一 CPU；
- 第 6–8 行：有配额，3/3 `cgroup_quota_confounded`。

这次复算还确认了一个容易被口播简化错的细节：

| 归档行 | CPU 支持 µs | 窗口门槛 µs | 推翻成本 µs | quota 增量 µs | 实际起作用的预算 |
|---|---:|---:|---:|---:|---|
| 6 | 799,963 | 200,208 | 599,756 | 599,468 | **quota＋IRQ 量化余量** |
| 7 | 799,016 | 199,807 | 599,210 | 599,584 | quota 单独足够 |
| 8 | 799,997 | 200,003 | 599,995 | 599,642 | **quota＋IRQ 量化余量** |

第 6、8 行也确实同时引用了 `cgroup-1` 和 `cpu-irq-us-2`，第 7 行只需引用 quota。

**3/3 拒判成立；“3/3 都由 quota 增量单独推翻”不成立。** 这不是算法错误，而是应该保持精确的解释口径。归档见 [`cgroup_confounded.jsonl`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/testdata/recordings/cgroup_confounded.jsonl)。

---

## 2. R2：10 秒窗内 47.5ms IRQ 的反例已经修好

当前实现生成相关核的 IRQ/softirq/steal **绝对微秒增量**，并加入三个计数的量化余量；整窗 10% 暴露仍可作为额外门控，但已经不再是唯一防线。依据见：

- [`collect/cpu_context.go:209–225`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/collect/cpu_context.go#L209-L225)
- [`diagnose/cpu_context.go:71–93`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/diagnose/cpu_context.go#L71-L93)

原反例中，五个慢请求各有 10ms 超额和占位，单个推翻成本为：

\[
10000-5000+1=5001\ \mu s
\]

推翻两个需 **10,002µs**，47,500µs 足够。因此当前输出 `irq_steal_confounded`，无需达到整窗 10%。

本次还检查了生产计数量化形状：即使累计导出差分只有 40ms，加上 30ms 余量后仍会拒判。原来的集中尾延迟漏洞已封闭。

**但这只证明“预算正确输入以后”的门控正确，不能替采集时间域问题背书。**

---

## 3. R3/R4/R7：原前端问题确实修复

### R3：中性统计与原因覆盖已经分开

当前原 JS 对真实 futex 记录的揭晓前显示为：

```text
本窗栈样本 16 个
请求区间内 2 个
与任意等待事件重叠 16 个
触发类型：syscall=10, futex_sleep=2, background=4
```

揭晓后，三份录制分别显示：

```text
futex：  2/16
syscall：4/10
reclaim：5/22
```

因此旧的“把背景 16 个都说成 futex 原因栈”已经修复。pipe_read 仍可能按频数排第一，但现在它明确属于中性频数统计，这本身不再构成错误。

剩余 **P2** 是 [`server.go:383–401`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/web/server.go#L383-L401) 仍按“引用过的 metric”扩展到同名其他区间。

例如，300ms 的 `clock_nanosleep` 被引用，另一条被过滤的 1ms 同名调用中恰好有唯一栈，当前公式仍可给出 1/1；实际引用的原因区间内是 0/1。**最小修复是先限定具体引用 IDs，再考虑最终裁剪后的贡献区间。**

### R4：最近符号标签能显示，未冒充精确函数范围

本次原 JS 实际显示：

```text
最近标签：pipe_read+0x3b4 [vmlinux]
（函数范围未确认 · nearest_unbounded）
```

用户帧也能展示 build-ID 和 file offset。原 R4 可关闭。相关代码见 [`index.html:628–640`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/web/index.html#L628-L640)。

### R7：`undefined` 已消失

同样的窗口字段输入，当前输出：

```text
窗口墙钟分布：
syscall.slow.v1(clock_nanosleep)=900000µs (90.0%)
```

该项可关闭，见 [`index.html:766–770`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/web/index.html#L766-L770)。

揭晓前不下发最终 Verdict 的数据流也与代码一致；但本次没有启动 Go HTTP 服务抓包，这部分属于源码核验。

---

## 4. R5：原反例关闭，整体拒判评分仍未关闭

### 原三个反例已经正确处理

| 旧反例 | 当前原 JS 输出 |
|---|---|
| 真值 I/O、算法 CPU；选 I/O＋正确 I/O 证据 | 待人工复核 |
| 同上，但选与答案矛盾的 CPU 证据 | 待人工复核 |
| sched 受损，仅勾健康 stack | 50/100，证据部分 0 分 |

所以不能继续说“算法错时，矛盾证据仍拿 100 分”。

### 但以下三个反例本轮仍实际得到 100/100

| 反例 | 当前漏洞 |
|---|---|
| CPU＋I/O 多因题，只勾 `runnable`＋`cpu_run` | 同一 CPU 链的两个 role 被算成两条独立原因 |
| sched 丢事件，同时 optional stack 也受损，只勾 stack | 受损但无关的域替代了真正拒判域 |
| 真实 cgroup 第 6 行，所有 quality 正常，只勾一条 CPU 事件 | 未选择任何 quota 证据仍得证据满分 |

直接原因分别在：

- [`index.html:692–697`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/web/index.html#L692-L697)：只数 role 数量；
- [`server.go:334–348`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/web/server.go#L334-L348)：收集所有受损 scope，未区分真正触发拒判的域；
- [`index.html:681–683`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/web/index.html#L681-L683)：没有受损 scope 时，仅检查是否勾了任意事件。

**最小修复：按具体 reason 提供评分依据。**

多因题检查两条完整独立链；quota/IRQ 题检查 CPU 支持链和混淆证据；质量题检查真正导致拒判的关键域。暂时没有可靠评分标准的题，应暂停自动证据分。

这三者合并为 **一个尚未闭合的 R5/P1**，不重复拆成三个扣分项。

---

## 5. R6：两项具体缺陷均可以关闭

### R6.1：控制持续时间和采样点跨度已经正确分离

本次直接执行当前 [`bench_overhead.py:142–184`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/scripts/bench_overhead.py#L142-L184) 的原 Python 校验代码，使用旧反例：

```text
控制区间：5 秒
样本：17 个
首样本：+260ms
末样本：+4460ms
首末跨度：4.20 秒
```

**当前校验通过。** 原来要求至少 4.5 秒跨度的错误门禁已消失。

同时，以下六种损坏输入均被当前校验拒绝：

- 控制区间改成 4.9 秒；
- 样本放在 `end_us` 右边界；
- 相邻间隔改成 99,999µs；
- 原因全部改成 background；
- 原始取栈调用计数少一次；
- 删除控制 metadata。

这是原校验代码执行结果；合成输入没有冒充内核采样。

### R6.2：三类现在都强制有效原因命中

[`stack_coverage_test.go:79–81`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/collect/stack_coverage_test.go#L79-L81) 的 `hits == 0` 已对三类共同生效。

完整复算结果：

| 录制 | 有效原因样本/全部样本 | 被采到的原因区间/全部原因区间 | 用户栈 EEXIST |
|---|---:|---:|---:|
| futex | 2/16 | 2/55 | 0 |
| syscall | 4/10 | 4/55 | 0 |
| reclaim | 5/22 | 5/54 | 0 |

把每份录制所有 `sample.reason` 在内存中改成 background，其他字段不动：

| 录制 | 旧断言 | 当前断言 |
|---|---|---|
| futex | 拒绝 | 拒绝 |
| syscall | **仍可通过** | **拒绝** |
| reclaim | **仍可通过** | **拒绝** |

这正面封闭了旧 R6.2 的攻击思路。`make test-w2` 也通过 `W2_OUT` 将测试接到当轮新录制，而非固定只读旧文件。

需要保留的边界是：提交中的三份 W2 录制与 `584111a` 字节相同，没有新增 sampling metadata。它们证明旧真实记录满足新断言，不能被说成三份刚刚重采的当前版本结果。多相位覆盖也还没有因此得到证明。

---

# 三、当前四档×四轮开销材料：已补齐，数值复算正确

重新读取 16 行汇总后的均值如下：

| 模式 | observer CPU ms/s | RSS MiB | map KiB | 吞吐 req/s | 平均延迟 µs | P99 µs |
|---|---:|---:|---:|---:|---:|---:|
| off | 0 | 0 | 0 | 1532.5154 | 651.6488 | 15945.9273 |
| steady | 0.6815 | 66.7110 | 12392.875 | 1545.7694 | 646.0224 | 15919.0308 |
| targeted_no_stack | 1.5896 | 79.1719 | 12392.875 | 1547.5963 | 645.1533 | 15954.6665 |
| triggered_stack | 11.3543 | 90.0888 | 12392.875 | 1536.4031 | 649.8738 | 15932.4060 |

采栈相对无栈：

```text
observer CPU：+9.76465 ms/s
RSS：         +10.91695 MiB
吞吐：        −0.7233%
平均延迟：    +0.7317%
P99：         −0.1395%
```

81 个样本、78 个原因命中、两个定向模式各 8/52 拒判，也都与原始汇总一致。四条控制记录均为 epoch=1、准确 5,000,000µs。来源见 [`overhead-benchmark.md:30–78`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/docs/overhead-benchmark.md#L30-L78)。

### 裁定

**上一轮“当前代码没有新的开销数据”可以关闭。**

剩余是 P2 方法学边界：

- 四轮、单一固定休眠负载，不能外推普适小于 1% 的开销；
- 11 秒业务期均值不能直接表示 5 秒采样活动期峰值；
- benchmark 原始逐窗 JSONL 没有归档，81/78 只能从汇总与生成逻辑复核，不能逐事件重新计算；
- 零失败指**原始双栈 helper**，不包含第三次 build-ID helper。

这些限制已有部分诚实披露，不应再按旧缺陷重复扣分。

---

# 四、v4.0 实证：哪些成立，哪些尚不足

## 1. 19 样本矩阵：统计成立，归档可复核

本次重新解包 `linuxkit-arm64.tar.gz`，执行：

```bash
python3 scripts/eval_matrix.py <解压目录> --output <复算结果>
```

输出与提交中的 `docs/evaluation-matrix.md` **逐字节相同**。

| 指标 | 本次复算 |
|---|---:|
| 条件准确率 | 10/10 |
| 负例错误归因率 | 0/11 |
| 正例正确归因覆盖率 | 8/8 |
| 拒判率 | **9/19，47.4%** |
| 归档 BPF 对象前后差异 | prog/map/link 均无变化 |

五个历史正例、三个连续外部 CPU 正例、健康/异核/缓存/配额/低载对照的来源与计分规则均明确。首窗预先单列并保留，没有证据支持“事后删除失败窗”的指控。来源见 [`evaluation-matrix.md`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/docs/evaluation-matrix.md)。

**28 项冻结边界也应准确表述：**归档日志中的 28 个唯一用例全部通过，汇总程序检查通过；本轮没有重新执行这 28 项 Go 测试。

### 仍然不足的地方

第一，修正低载 Python 后再在这组场景上通过，证明的是开发回归闭环；尚无冻结规则后的独立验证集。

第二，8 个真实正例中有 5 个历史录制、3 个同场景连续窗口。不能将其表述成 8 次独立验证当前在线采集管线。

第三，矩阵中的 CPU 正例没有完整加入生产形状的 IRQ 量化证据。实际即使 IRQ 增量为零，30ms 余量也可能足以推翻短延迟请求的支持。这是保守策略的覆盖成本，应进入实验，而不能只在专项测试和文字中承认。

---

## 2. 单次 `<10ms` 过滤：修掉了已见误报，但引入新的观察盲区

这是**本提交引入的新问题，记为 N2/P1**。

[`window.go:26–37`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/diagnose/window.go#L26-L37) 在建链之前排除所有不足 10ms 的 `syscall:*`，因此同时排除了它们在时间分布和混因竞争中的贡献。

真实低载 Python 归档复算：

| 正式窗 | 短 syscall 数 | 窗内时间并集 | 墙钟占比 | 当前分布保留 |
|---|---:|---:|---:|---|
| 第 2 行 | 436 | 604,757µs | 60.19% | CPU 74µs |
| 第 3 行 | 448 | 677,167µs | 67.72% | CPU 45µs |
| 第 4 行 | 414 | 470,290µs | 46.86% | CPU 59µs |

原始 evidence 仍在，**消失的是汇总与候选判断中的时间**。

再构造完全不重叠的：

```text
1 秒窗
250ms futex
80 × 9ms poll = 720ms
```

当前规则只剩唯一 futex。将 80 次 poll 合成同一时间并集的一次 720ms 调用，立即变成多因拒判。

这个门槛已经写入契约，不能说它偷偷违约；但它与“报告线程时间花在哪里”的产品承诺不一致，也没有解决正常等待与异常等待的语义区分。

**最小修复：保留完整已观测等待分布，把异常阈值作为单独判定层。** 预期休眠可以不被标成故障，但不能因为短而从时间核算中消失。

---

## 3. Redis 六阶段：真实服务缺口已补，但因果结论要收窄

24 行归档、18 个正式窗的本次检查结果：

| 阶段 | 归档中三个正式窗 |
|---|---|
| S1 基线 | 3/3 `insufficient_coverage` |
| S2 同核竞争 | 3/3 `cpu_contention` |
| S3 移走竞争者 | 3/3 `insufficient_coverage` |
| S4 竞争＋15% 配额 | 3/3 `cgroup_quota_confounded` |
| S5 放宽配额 | 3/3 `cpu_contention` |
| S6 纯配额对照 | 3/3 `slow_syscall`，对应 epoll 等待 |

18 个正式窗的质量域均正常；S4、S6 的首窗 `missing_pair` 已被保留并按预定预热规则单列。来源见 [`redis_intervention.jsonl`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/testdata/recordings/redis_intervention.jsonl)。

**“未修改真实 Redis＋独立客户端＋移走竞争者／解除配额干预”这项已经实现，应当加分。**

但仍有两件硬事。

### 25% 配额的失败边界没有被解决

文档披露：25% 配额与竞争并存时 P99 为 50,623µs，解除配额后为 4,036µs；系统却在前者三个正式窗都唯一输出 CPU。随后使用更重的 15% 配额才得到预期拒判。见 [`redis-intervention.md:24–30`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/docs/redis-intervention.md#L24-L30)。

这不证明 `canOverturn` 算错。它说明：

> CPU 支持经过保守扣除后仍成立，并不等于已经排除了 quota 对尾延迟的重要贡献。

报告与答辩应区分“有证据支持的贡献因素”和“排他根因”。S6 的 slow syscall 也只能直接支持线程驻留在调用中的观察，不能自动完成单请求到 quota 的因果配对。

### 客户端和失败试跑资料没有完整归档

[`test_redis_intervention.sh:18–30`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/scripts/test_redis_intervention.sh#L18-L30) 在退出时删除临时目录；[`94–96`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/scripts/test_redis_intervention.sh#L94-L96) 只在全部验收成功后复制 osdiag 报告。

目前可以独立核对系统的 24 份输出，**不能从提交材料重新计算客户端 P99，也没有 25% 失败试跑的原始记录**。

应保留每次运行的客户端直方图、配置、实际时间范围、报告和成功/失败状态。主动披露失败值得认可，但失败也需要能回放的证据。

---

# 五、另两个必须明确列出的现存问题

## N1 · P1：累计计数实际采样区间可能与事件窗口错位

这是本次确认的**遗留采集时间域缺口**，不能拿它否认 R1/R2 原反例的修复，也不能因为规则变保守就忽略它。

代码先固定 cutoff，再读 context，最终把差分直接标成 `f.Window`：

- [`observe.go:206–225`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/collect/observe.go#L206-L225)
- [`quality.go:14–18`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/collect/quality.go#L14-L18)
- [`cpu_context.go:163–189`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/collect/cpu_context.go#L163-L189)

源码时序模型如下：

1. 1.000s 固定 cutoff，采集器暂停到 1.350s。
2. 目标在 1.010–1.340s runnable 等待。
3. peer 的 330ms 调度占位中，有 300ms IRQ。
4. 1.350s 的计数读取已经吸收 IRQ，但这个完整 wait 留给 `[1,2]` 窗。
5. 下一次计数差分只覆盖 `[1.350,2.000]`，IRQ 为零，却被标成 `[1,2]`。

于是：

```text
调度占位：330ms
真实 peer CPU：30ms
候选门槛：200ms
推翻成本：130.001ms
当前预算：30ms
```

模型走到唯一 CPU 归因，且不需要 lost、late 或 missing_pair。

**本次执行的是时序模型和完整输入分支核对，未声称真实内核复现。**

最小修复是记录读前/读后的真实时间范围，使用覆盖事件窗的外包预算，或对未覆盖时段增加最坏情况不确定性／拒判。不能按区间长度比例裁剪累计计数。

## N3 · P1，展示语义：quota 累计值仍被画成整窗持续事件

真实 cgroup 第 6 行：

```text
观察窗：1,001,037µs
quota 累计增量：599,468µs
页面区间条宽：100%
```

原 JS 实跑确实将它绘为“锁／回收／配额”轨的整窗条。代码见 [`server.go:585–587`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/web/server.go#L585-L587)、[`index.html:536–560`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/internal/web/index.html#L536-L560)。

数据只有观察窗内的累计量，没有精确起止时间。应改成计数卡片或明确标注的观察范围阴影，不能与 futex/reclaim 的实际持续区间使用同样的图形含义。

---

# 六、对上一轮第四节待补证据的最终裁定

| 原待补项 | 当前状态 | 仍缺什么 |
|---|---|---|
| **原生 openEuler 6.6，arm64＋x86_64** | **未完成** | 两架构真实加载、attach、采集、质量退化、退出清理与指纹 |
| **当前代码开销** | **已补齐主要材料** | 逐轮原始 JSONL、活动期成本、更广负载验证属于后续补强 |
| **cgroup 归档、真实服务、独立客户端与干预** | **大幅补齐，部分未完成** | 25% 失败原始记录；客户端原始统计；同组其他线程节流／不同相位对照 |
| **高压与长时间运行边界** | **仍未补齐系统性证据** | 固定容量 map、有限调度历史、队列积压、长时栈冲突下的降级与恢复记录 |

原生环境仍是确定的硬缺口：[`test_kernel_matrix.sh:7–8`](https://github.com/Strangelight-Merser/osdiag/blob/1eed6440b1b8f063c676de863da91b614e04425d/scripts/test_kernel_matrix.sh#L7-L8) 目前还锁定 `aarch64 + 6.12.76-linuxkit`。

本轮没有新证据证明 native ABI 必然错误或 6.6 verifier 必然拒绝；正确裁定是**兼容性尚未完成验收**。

---

# 七、继续冲 90+，必须补齐的五个硬项

| 优先级 | 必须完成的工作 | 可接受的完成证据 |
|---|---|---|
| **1** | 修累计计数与事件窗口的时间域关系 | cutoff 后延迟反例通过；报告保留真实采样范围；未知时间不能默认为零混淆 |
| **2** | 分开完整时间分布、异常候选与未排除因素 | 短调用不再丢失；拆分/合并反例有一致观察结果；25% quota 不能被解释为已排除配额贡献 |
| **3** | 完成原生 openEuler 6.6 双架构验收 | 两机环境、BTF、二进制指纹；加载/挂载日志；核心正负例；退出清理 |
| **4** | 冻结规则后做独立验证，并保存失败资料 | 包含 25% quota、阈值邻域、不同相位、生产量化预算；保留客户端原始统计与失败 run |
| **5** | 修 R5 和计数展示，完成压力退化演示 | 三个评分反例被挡住；累计值不伪装事件区间；压力下能解释拒判并在恢复后继续工作 |

对原因采样，继续报告“采到了多少次原因区间”，而不只报告“样本中有多少个属于原因”。目前 **2/55、4/55、5/54** 比单独的 2/16、4/10、5/22 更能说明实际覆盖能力。

这些工作完成后，作品的可信度会明显提高。新增依赖链、自适应采样等能力可以再作为拔高项；当前 90 分门槛主要取决于上述正确性和实证闭环。

---

# 八、当前客观估分

按照既定 **30/30/20/10/10** 权重，仓库证据支持的中心估分为：

| 维度 | 满分 | `584111a` | 当前 `1eed644` | 完成上述硬项后 |
|---|---:|---:|---:|---:|
| 代码实现 | 30 | 25 | **26** | 28 |
| 设计文档 | 30 | 23 | **25** | 27 |
| 演示答辩 | 20 | 15 | **17** | 18 |
| 工程规范 | 10 | 8 | **8.5** | 9 |
| 操作系统教学 | 10 | 8 | **8.5** | 9 |
| **总分** | **100** | **79** | **85** | **91** |

演示分依据现有材料估算，未代替真实现场表现。

**最终主审裁定：`1eed644` 已经完成大部分上一轮要求的针对性修复，新增实证有真实增量，85 分成立。R5 尚未整体关闭；N1、N2 和证据表达问题仍会影响核心可信度；原生双架构、独立验证及失败资料是进入 90+ 的必要条件。**

这次不能再用旧 quota P0、旧 IRQ 比例门槛、旧 16/16 原因栈、旧 `undefined` 或“缺少三类覆盖断言”扣分；也不能因为这些已经修复，就把当前版本判为“R1–R7 与全部系统验收彻底关闭”。