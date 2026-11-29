# 本轮裁定：91/100，较上一轮 85 分提高 6 分

**`82bc54e` 已经补上上一轮最影响可信度的几项硬缺口：N1、N2、Redis 原始指标、高压退化恢复，以及 openEuler 6.6 双架构的实际加载和现场采集。按你指定的赛事权重，我给当前版本 91/100。**

但有两点必须明确：

- **R5 的三个旧绕过已经修复，R5 整体仍未关闭。** 我在本次真实归档中复现了“遗漏必要 IRQ 证据仍得满分”，并发现关键质量作用域仍可选错而得满分。
- **双架构 6/6 验收成立，但它的覆盖范围是脚本列出的六项。** 原生 6.6 上的 futex、同步块 I/O、direct reclaim 三类具体事件链，仍缺现场正负例。

**本轮没有确认新的 P0。** 剩余问题主要是评分逻辑与核心裁定不一致、目标平台验收覆盖不足，以及几项可快速修正的证据与文档问题。

审计固定在完整提交 [`82bc54eefc69b9814b758401800adc0a72486328`](https://github.com/Strangelight-Merser/osdiag/commit/82bc54eefc69b9814b758401800adc0a72486328)，结束时再次校验，**117 个文件的 Git blob 哈希全部匹配**，未修改审计源码。

---

## 一、这次实际执行了什么

先划清证据等级，避免把归档检查写成现场重测。

| 核查内容 | 本轮实际执行 | 结果 |
|---|---|---|
| 评估矩阵 | 执行仓库原始 `scripts/eval_matrix.py`，用新 LinuxKit 归档重新生成文档，再执行 `cmp` | 与提交中的 `docs/evaluation-matrix.md` **逐字一致** |
| N1/N2 | 按当前源码建立独立、可执行的局部规则模型，运行 **13 个边界反例**；重建 **32 行真实归档**的相关判定、引用和时长 | 与预期、归档一致 |
| 前端评分 | 在 Node VM 中执行仓库**原始 JavaScript**，运行 **16 个评分场景**及卡片状态切换 | 三个旧绕过关闭；发现下文剩余问题 |
| 原因栈覆盖 | 根据当前后端源码复算三份录制，执行 **7 个覆盖边界变体**，再用原始 JS 渲染 | 引用 ID 限制、区间计数符合预期 |
| Redis | 独立检查 **16 组客户端直方图、64 份报告、48 个正式窗**，含失败批次 | 完成数、吞吐、P50/P95/P99、配额配置与阶段结果全部吻合 |
| 压力归档 | 解压完整 JSONL，逐窗重建质量摘要、恢复过程及 BPF 对象比较 | 与摘要一致 |
| 原生 6.6 | 解包两架构日志，检查指纹、doctor、现场报告、采栈、配额对照、资源快照；重新计算现场报告的相关区间 | 支持脚本范围内的双架构 6/6 |
| 其他可执行检查 | GCC 编译并执行实际 `runnable_pair` C 状态机测试；14 个 Shell 文件语法检查；3 个 Python 文件语法检查；复算 16 行开销读数 | 通过 |

**执行限制：当前审计环境没有可用的 Go 工具链和目标 eBPF 运行环境。** 因此，我没有在这里执行 `go test ./...`、重新运行 `osdiag replay` 或重新加载目标内核探针。上述规则模型复算不能替代 Go 测试；矩阵中的 **28/28** 是对已归档冻结测试结果的重新汇总，不能称为我在这里重新执行了 28 个 Go fixtures。前端测试也属于原始 JS 逻辑执行，后端视图按源码复算，并非 Go HTTP 服务端到端运行。

---

## 二、逐项关闭裁定

| 项目 | 本轮裁定 | 关键依据 |
|---|---|---|
| **N1：真实读取区间与未覆盖预算** | **关闭** | 实际读前、读后单调时钟进入 Facts；保证覆盖区间取内括号；350 ms 缺口反例拒判 |
| **N2：完整等待分布与短调用竞争** | **关闭** | 短调用保留在分布中；250 ms futex＋720 ms poll 拆分、合并均为多因 |
| **R5：上一轮三个具体绕过** | **关闭** | 原先错误得到 100 分的选择，现在分别降分 |
| **R5：评分与实际裁定全面一致** | **未关闭，P1** | 真实联合 quota＋IRQ 窗漏选 IRQ 仍 100；无关 cgroup 质量域仍可替代关键 sched 域 |
| **N3：累计计数绘作整窗事件条** | **关闭** | 原始 JS 生成的 quota/IRQ 时间条数量为 0，改为累计卡片 |
| **N3：页面切换状态完整清理** | **新增 P2** | 切换至正常/无慢请求题，上一题累计卡片残留 |
| **R3-P2：严格限制 EvidenceIDs 与区间覆盖率** | **关闭** | 非引用同类事件不再计入；样本覆盖和引用区间覆盖分别统计 |
| **Redis 原始指标与 25% 边界** | **关闭** | 正式批次与失败批次均可从直方图独立复算 |
| **真实高压拒判—恢复** | **关闭，限定本次九秒实验** | 连续丢失、拒判、恢复和资源释放都有原始数据 |
| **原生 openEuler 6.6 双架构零编译依赖验收** | **六项范围内关闭** | 两包均含实际加载、挂载、现场采集和采栈 |
| **原生 6.6 五类具体事件路径全面验收** | **仍有 P1 验收缺口** | futex、block、reclaim 尚未在两个目标内核上复采 |

下面展开真正决定裁定的证据。

---

## 三、N1、N2：这次修到了原问题

### 3.1 N1：350 ms 缺口现在确实进入了保守预算

当前实现形成了完整链条：

1. `readCPUContext()` 分别记录 cgroup 和 `/proc/stat` 的读取开始、结束时间；
2. `counterReads()` 将两次读取统一换算到录制时间原点；
3. `CounterReads.uncovered()` 只把 **上次读取结束 → 本次读取开始** 视为保证覆盖区间；
4. `guardCPU()` 将窗内未覆盖时间完整加入对应预算；
5. 括号时间顺序异常时，按整窗未知处理。

位置：

- [`internal/collect/cpu_context.go`，`readCPUContext` / `counterReads`，165–185 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/collect/cpu_context.go#L165-L185)
- [`internal/diagnose/types.go`，`CounterReads.uncovered`，48–60 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/diagnose/types.go#L48-L60)
- [`internal/diagnose/cpu_context.go`，`guardCPU`，95–123 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/diagnose/cpu_context.go#L95-L123)

重建原反例：

| 参数 | 数值 |
|---|---:|
| 观测窗 | `[1.000, 2.000)` 秒 |
| 同核有效占位 | `[1.010, 1.340)`，共 **330,000 µs** |
| IRQ 差分保证覆盖 | `[1.350, 2.000)` |
| 未覆盖缺口 | **350,000 µs** |
| CPU 成立门槛 | **200,000 µs** |
| 推翻所需预算 | `330000 − 200000 + 1`＝**130,001 µs** |
| 当前结果 | **`insufficient_evidence / cpu_accounting_unverified`** |

另外，内括号边界用例复算出的缺口为 **40,000 µs**；quota 尾部缺口 **100,001 µs** 的用例也按预期返回 `cgroup_unverified`。

**裁定：原 N1 关闭。** 当前读取括号可能偏宽，但这是保守方向；没有发现它在这些正常采集路径中缩小混淆上界。

### 3.2 N2：短调用不再从时间分布和竞争关系中消失

当前代码把两件事分开了：

- **事实分布：** 全部已观测 syscall 残余时间都进入链和 `window_durations`；
- **单独归因资格：** generic syscall 要独立成为慢调用候选，还需要足够的单次长调用残余时间。

短调用可以阻止另一个原因变成排他候选，已经不再因为 `<10 ms` 而被删除。

位置：[`internal/diagnose/window.go`，22–73 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/diagnose/window.go#L22-L73)，以及 [`decide.go`，225–242 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/diagnose/decide.go#L225-L242)。

复算结果：

| 输入 | 保留分布 | 当前判定 |
|---|---|---|
| 250 ms futex＋一次 720 ms poll | 250 ms / 720 ms | `multiple_supported_causes` |
| 250 ms futex＋80 次 9 ms poll | 250 ms / 720 ms | `multiple_supported_causes` |
| 100 次 6 ms nanosleep | 600 ms，60% | `insufficient_coverage` |
| 两种不同 syscall 各 300 ms | 分别保留两个 300 ms 候选 | `multiple_supported_causes` |

旧低载 Python 原始录制按当前规则重算：

| 正式窗 | 保留的睡眠时间 | 占比 | 判定 |
|---|---:|---:|---|
| 1 | 604,683 µs | **60.1799%** | `insufficient_coverage` |
| 2 | 677,122 µs | **67.7105%** | `insufficient_coverage` |
| 3 | 470,231 µs | **46.8526%** | `insufficient_coverage` |

相对旧原始调用并集少掉的 **74 / 45 / 59 µs**，是扣除了已经解释为同核 CPU 占位的重叠时间，扣除正确。

当前新采集包的三个正式窗则是 **62.7116%、78.9862%、84.0812%**，同样无错误归因。**这是另一批采集，不能和旧的 60.2% / 67.7% / 46.9% 混成同一组前后结果。** 文档已分别记录两批数据。参见 [`evaluation-matrix.md`，93–95 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/docs/evaluation-matrix.md#L93-L95)。

**裁定：原 N2 关闭。** 单次 10 ms 仍是候选政策的边界，不代表识别了业务意图；但“拆分调用导致时间消失并掩盖第二原因”的原缺陷已消除。

---

## 四、R5：三个旧洞关闭，但仍有可当场打穿的 P1

### 4.1 三个旧反例，不能继续拿旧结果扣分

在猜对拒判类别的前提下，执行当前原始 JS 得到：

| 选择方式 | 当前总分 |
|---|---:|
| 多因题，只选择 runnable＋cpu_run，一条 CPU 链 | **50** |
| 多因题，选择 CPU＋I/O 两组完整角色 | **100** |
| sched 受损，只选择可选 stack 域 | **50** |
| 同题选择关键 sched 域 | **100** |
| 真实 quota 题，只选择 peer | **67** |
| 真实 quota 题，选择 CPU 两角色但没有 quota | **83** |
| 同题选择 CPU＋quota | **100** |

这些旧攻击路径确实已经改变。

### 4.2 P1-A：真实联合预算窗，省略必要 IRQ 仍得 100 分

这是本轮最有说服力的剩余缺陷，来自 **当前真实录制**：

`testdata/recordings/cgroup_confounded.jsonl` **第 7 行**。

重新计算该窗的区间并交与混淆预算：

| 指标 | µs |
|---|---:|
| 窗长 | 999,987 |
| 同核有效占位 \(C\) | **794,865** |
| 门槛 \(T\) | **199,998** |
| 推翻所需预算 \(C-T+1\) | **594,868** |
| quota 预算 | **594,057** |
| quota 单独还差 | **811** |
| IRQ 原始读数 | **0** |
| IRQ 量化上界 `3 × tick_us` | **30,000** |
| quota＋IRQ 总预算 | **624,057** |

**quota 单独不能推翻，IRQ 单独也不能推翻，联合预算才能推翻。** 核心正确走联合分支，并引用 `cgroup-1` 和 `cpu-irq-us-2`。证据位置：[`diagnose/cpu_context.go`，86–94 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/diagnose/cpu_context.go#L86-L94)。

但前端只勾选下面三个真实 ID：

```text
0          runnable_preempt
1          cpu_run
cgroup-1   cgroup_throttled
```

**不勾选 `cpu-irq-us-2`，依然得到证据 50/50、总分 100/100。**

原因很直接：

- [`internal/web/server.go`，315–316 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/web/server.go#L315-L316)：所有 `cgroup_quota_confounded` 都被固定映射为 CPU 两角色＋quota。
- [`internal/web/index.html`，739–753 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/web/index.html#L739-L753)：按这三个角色给满分。

**最小改法：** 当本次拒判实际引用了 IRQ 混淆证据时，将 `irq_steal` 加入必要角色。

更稳妥、仍然克制的改法是：由 `Report` 输出这次裁定实际使用的混淆类别和证据 ID，网页直接消费，避免从一个 `reason` 字符串反推完整证明过程。

这也能解决答辩中的一个真实难点：**为什么 IRQ 读数为 0，它仍是这次拒判的必要证据？** 卡片应同时显示“原始增量、量化上界、未覆盖预算”，否则学生看不到 30,000 µs 从哪里来。

### 4.3 P1-B：排除了 stack，但仍没有准确找到“导致拒判的质量域”

当前 `degradedScopes()` 的主要问题是：它仍根据各域的受损状态推测关键作用域，没有复用核心规则的必需域集合。

构造合法窗口事实：

- 必需 `sched` 为 `unavailable`；
- 其他必需域正常；
- 没有 quota 证据；
- 可选 `cgroup` 为 `unavailable`。

核心因 sched 不可用返回 `quality_unavailable`。把 sched 修复后，即使 cgroup 仍 unavailable，核心也能正常判定慢 syscall，证明此时 cgroup 不是拒判关键域。

但网页把 sched、cgroup 都放入 `degraded_scopes`。**学生只勾选 cgroup，仍得 100 分。**

位置：

- 核心必需域判断：[`diagnose/decide.go`，40–94 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/diagnose/decide.go#L40-L94)
- 网页作用域推导：[`web/server.go`，346–383 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/web/server.go#L346-L383)
- 任意命中一个域即满分：[`index.html`，705–715 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/web/index.html#L705-L715)

**最小改法：** 核心返回实际拒判作用域，例如 `rejection_scopes`；网页据此评分。继续给 `degradedScopes()` 增加黑名单会留下同类问题。

**以上两个表现合并计为一个 R5/P1 扣分项：评分依据与核心裁定依据分离。**

---

## 五、R3、N3 与新增实证：可以认可到什么程度

### 5.1 R3-P2 已关闭，覆盖统计现在准确得多

当前 `computeCauseStackCoverage()` 同时要求：

- 事件属于 `EvidenceIDs`；
- 原因类型匹配；
- 至少一个栈非空；
- 采样时间落在引用原因的半开区间内；
- 重复采样不会重复增加“已覆盖区间数”。

位置：[`web/server.go`，389–448 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/web/server.go#L389-L448)。

三份真实录制的结果为：

| 场景 | 有效原因样本 / 全部样本 | 已覆盖 / 引用原因区间 |
|---|---:|---:|
| futex | **2/16** | **2/55** |
| syscall | **4/10** | **4/55** |
| reclaim | **5/22** | **5/54** |

“同 metric、未被引用的事件”不再贡献覆盖。区间终点、错误 reason、空栈等变体也符合预期。

这组结果也应原样用于答辩：它支持“采到了正确原因栈”，**不支持“多数原因区间都有栈”**。

### 5.2 N3 原问题关闭，但引入了一个页面状态 P2

当前原始 JS 对累计 quota、IRQ 生成卡片，**没有再生成持续事件条**。原问题关闭。

新问题在 [`index.html` 的 `renderRequests()`，495–499 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/web/index.html#L495-L499)：

1. 先显示真实 quota 题；
2. 切换到无慢请求的题；
3. 时间线和证据表清空；
4. **上一题的 `599,811 µs` quota 和 TID 52342 卡片仍在。**

最小修复就是在提前返回前清空 `contextCounters`，并同步清理该题的时间线说明。这个问题会污染盲测现场，修复成本很低。

### 5.3 Redis 原始指标：这轮证据补齐了

从客户端直方图独立计算得到的主要 P99：

| 阶段 | P99 µs | 三个正式窗 |
|---|---:|---|
| S1 无竞争 | **581** | 3×`insufficient_coverage` |
| S2 同核竞争 | **4,168** | 3×`cpu_contention` |
| S3 竞争者移至其他核 | **591** | 3×`insufficient_coverage` |
| S4 同核竞争＋15% quota | **72,385** | 3×`cgroup_quota_confounded` |
| S5 解除 quota | **4,122** | 3×`cpu_contention` |
| S6 异核竞争＋15% quota | **84,870** | 3×`slow_syscall` |
| 25% 边界，限额 | **49,689** | 3×`cpu_contention` |
| 25% 边界，解除限额 | **4,034** | 3×`cpu_contention` |

这与 [`docs/redis-intervention.md`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/docs/redis-intervention.md) 及对应原始指标一致。

失败批次也能复算：

- 限额阶段为 **2 个 CPU 窗＋1 个配额混淆窗**；
- P99 **50,908 → 4,151 µs**；
- 归档保留 **退出码 1**。

因此，旧的“只给结果表，无法复核客户端指标和失败边界”可以关闭。

**25% 边界仍然是作品必须正面解释的能力边界：** CPU 竞争有足够证据成为贡献因素；解除配额后的客户端改善说明 quota 同时影响尾延迟。单窗 CPU 输出不能证明它是排他业务根因。当前文档已经承认这一点，不能再把同一边界当作未披露问题重复扣分。

### 5.4 压力退化恢复：真实、连续、可复算

完整九窗归档重建结果：

| 计数 | 本次累计 |
|---|---:|
| sched 丢失 | **2,923,086** |
| collector 丢失 | **32,645** |
| syscall 丢失 | **10** |
| stack 事件丢失 | **11** |

第 **3–6 窗全部拒绝唯一归因**，第 **7–9 窗恢复 `slow_syscall`**，最后质量计数恢复正常；同一 TID、同一连续观测过程成立。压力实验的 program、map、link ID 集合前后一致。原始数据支持 [`stress-recovery.md`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/docs/stress-recovery.md) 的核心描述。

这里关闭的是**短时高压下的诚实拒判和恢复**。九秒实验没有证明长期堆内存稳定，文档对此也已作出限定。

另有一项 P2：`DESIGN.md:143` 声称九窗回放逐字节一致，但 [`test_stress_recovery.sh`，66–83 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/scripts/test_stress_recovery.sh#L66-L83) 没有执行 replay 或比较，归档也未提供相应日志。

**最小修复：增加解压 → `osdiag replay` → `cmp`，保存比较结果；或者删去超出当前证据的声明。** 我的独立数学复算不能替代这项 Go replay 证明。

---

## 六、原生 openEuler 6.6：六项通过成立，三类事件链仍应补齐

### 6.1 这轮已经不能再说“只有交叉编译”

两份原生包共同支持以下事实：

- 内核分别为 `6.6.0-28.0.0.34.oe2403.aarch64` 和 `...x86_64`；
- 指纹记录 Go、Clang 均不可用；
- doctor 的 14 个 tracepoint 检查为真；
- 最小探针实际加载、卸载成功；
- basic、targeted 两档实际挂载成功；
- 外部睡眠线程现场采集和祖先 quota 对照通过；
- ARM64 收到 **6 个非空栈样本**，amd64 收到 **11 个**，对应原始双栈 helper 成功计数为 **12、22**。

这些比静态 ELF 校验前进了一大步。验收脚本和范围见 [`verify_native_openeuler.sh`，66–153 行](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/scripts/verify_native_openeuler.sh#L66-L153)，环境与归档入口见 [`openeuler66-verification.md`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/docs/openeuler66-verification.md)。

amd64 使用 TCG 已明确披露。**可以接受其目标 guest kernel 上的功能验收；不能用它外推真实 x86 硬件性能。** 当前文档已经作出这个限制。

### 6.2 P1 验收缺口：futex、block、reclaim 的目标内核事件路径尚未复采

我检查了两包现场事实，未发现以下指标：

```text
futex_wait_sleep
direct_reclaim
pread64
block_sync_issue_complete
```

六项中的 `replay_archived` 是回放历史 LinuxKit 录制；`doctor` 则证明相关程序可加载、挂载。**这些证据尚未覆盖上述事件在两个 6.6 内核中真实发生后的字段读取、关联、配对和归因。**

这不是已发现不兼容，也不推翻 6/6；它是你要提交完整五类诊断能力时仍然存在的目标平台验收缺口。

**最小补齐方案：**

| 路径 | 原生正例 | 配套负例 |
|---|---|---|
| futex | 预编译线程锁竞争负载，形成实际等待 | 无竞争或不进入睡眠的对照 |
| 同步块 I/O | 确认实际下发块请求的同步读 | 热页缓存读 |
| reclaim | 目标线程触发可观测的 memcg reclaim | 不触发回收的对照 |

两架构分别保留现场原始数据、判定、质量计数、回放比较和退出清理。负载预编译后随验收包提供，目标机仍然无需 Go、Clang。

**这是继续冲全国推荐时，比新增 futex 持锁者追踪更优先的投入。** 现有能力在目标平台上的证明应先完整。

### 6.3 “零残留”需要用准确措辞

ARM64 的三类快照一致；amd64 的 links、maps 一致，但原有 systemd program **21、22 消失**，没有新增或 osdiag 残留。

因此，可以说：

> 本次退出后未发现 osdiag 残留，links/maps 恢复基线。

不能统一说：

> 所有宿主 program/link/map ID 完全复原。

这也不构成 osdiag 泄漏证据。

另外，脚本 [`42–47 行`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/scripts/verify_native_openeuler.sh#L42-L47) 对快照进行了过滤和字段精简；文档中的“完整 JSON 快照”应改为“过滤后的精简快照”，或同时保存未过滤输出。

---

## 七、其余值得落地的 P2，按优先级排列

### P2-1：两种独立 syscall 被网页折成一条原因链

**复现：** `clock_nanosleep` 和 `poll` 各占 1 秒窗口中的 300 ms。核心按名称产生两个候选，返回 `multiple_supported_causes`；两个正确 ID 全选，网页仍只给总分 **50**。

原因：[`index.html:729`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/web/index.html#L717-L736) 把所有 generic syscall 都加入同一个 `syscall` 集合项。

**修复：** 保留 syscall 名称，或直接使用后端候选链标识。与 R5 一起修，避免继续在 JS 中重建一套不同粒度的原因分类。

### P2-2：现代录制缺少整条质量域时，输入契约仍有缺口

对同一个 N1 测试事实：

| 修改 | 当前结果 |
|---|---|
| 保留 CPU 质量域及 350 ms 缺口 | 拒判 |
| 质量域保留，只删 `counter_reads` | 拒判 |
| **整条 `cpu_accounting` 质量域删除，IRQ 证据仍保留** | **重新唯一归因 CPU** |

原因是 `scopeFor()` 没有因 IRQ 证据要求该质量域存在，而 `guardCPU()` 只遍历已有质量对象。

**限定：这需要删改录制或不完整的 Facts 生产者。** 当前正常 collector 只要出现带 CPU 的 `cpu_run` 就会追加该质量域，未发现正常在线路径自行漏域，所以只列 P2，不重新打开 N1。相关位置为 [`decide.go:26–68`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/diagnose/decide.go#L26-L68) 和 [`collect/cpu_context.go:217–250`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/internal/collect/cpu_context.go#L217-L250)。

**修复：** 现代 IRQ 计数证据存在时，显式要求对应质量域及读取括号；用格式版本或采集能力标记区分旧录制兼容路径。注意 IRQ 对象只有 CPU，不能直接套用要求目标 TID 的 `owned()` 条件。

### P2-3：答辩材料与当前证据版本不一致

目前至少有三处：

| 文件位置 | 当前问题 | 最小修复 |
|---|---|---|
| `docs/DESIGN.md:106` | cgroup 数字仍是旧批次，链接却指向新录制 | 更新数字或链接旧固定提交 |
| `docs/DEFENSE-SCRIPT.md:4` | 仍称原生 6.6 双架构“待测” | 与 Q9 的已完成验收统一 |
| `docs/DEFENSE-SCRIPT.md:14` | Redis 仍引用旧的 3937→577、72367→3803 | 更新为 **4168→591、72385→4122** |

当前 cgroup 无限额三窗的有效占位为 **495,001 / 502,926 / 498,893 µs**；配额三窗增量为 **599,811 / 594,057 / 599,461 µs**。原文位置见 [`DESIGN.md:106`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/docs/DESIGN.md#L106) 与 [`DEFENSE-SCRIPT.md:4–14`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/docs/DEFENSE-SCRIPT.md#L4-L14)。

这些问题不会推翻算法，但现场翻到原始 JSON 对不上口播数字，会直接损伤可信度。

### P2-4：矩阵已可复算，独立重复仍不足

当前指标确实是：

- 条件准确率 **10/10**；
- 负例误归因 **0/11**；
- 正例有效覆盖 **8/8**；
- 拒判 **9/19，47.4%**。

但是，19 个样本中含历史正例，也含同一进程的连续窗口；不能把它们都当作独立故障试验。文档已经披露连续窗口相关性，这一点应保留。参见 [`evaluation-matrix.md:5–46`](https://github.com/Strangelight-Merser/osdiag/blob/82bc54eefc69b9814b758401800adc0a72486328/docs/evaluation-matrix.md#L5-L46)。

**高 ROI 改法：** 固定当前规则和阈值，再做几轮独立启动、改变干预顺序的完整试验；以“一次完整试验”为统计单位，保留全部成功与失败批次。优先覆盖：

- CPU 与 quota 联合边界；
- 多原因叠加；
- 热缓存负例；
- 短调用高占比；
- 压力后的恢复。

这比继续增加手工 fixture 数量更能提高实证说服力。

---

## 八、评分拆解与下一步投入

### 当前评分

| 评分维度 | 满分 | 上轮基线 | 本轮 | 主要依据及剩余扣分 |
|---|---:|---:|---:|---|
| 代码实现 | 30 | 26 | **28** | N1/N2 修复有效；仍需补目标内核三类事件链与现代录制完整性校验 |
| 设计文档 | 30 | 25 | **27** | Redis 原始数据、失败边界、压力及原生证据补齐；数字同步和重复试验仍不足 |
| 现场演示答辩 | 20 | 17 | **18** | 累计计数和原因栈展示改善；R5 联合预算评分与卡片残留仍可现场复现 |
| 工程规范 | 10 | 8.5 | **9** | 双架构验收、指纹、失败批次归档明显加强；部分门禁与声明尚未完全对应 |
| 操作系统教学 | 10 | 8.5 | **9** | 质量降级、拒判、原因区间覆盖更清楚；评分语义仍有错奖和错罚 |
| **合计** | **100** | **85** | **91** | **进入 90+，仍有明确可落地的扣分项** |

这是基于当前代码和可核验证据的估分；现场答辩部分按材料可兑现程度估计。

### 建议按这个顺序收尾

| 优先级 | 工作 | 完成标准 |
|---|---|---|
| **第一** | 统一核心裁定与盲测评分依据 | 联合预算必须选全实际必要类别；质量题只认真正导致拒判的域；不同 syscall 候选不折叠 |
| **第二** | 补原生 6.6 三类事件链正负例 | 两架构均有 futex、block、reclaim 的现场事实、判定、回放和清理记录 |
| **第三** | 清理快修项 | 卡片切换清空；压力增加 replay 比较；文档数字、验收范围与快照口径同步 |
| **第四** | 固定版本做独立重复实验 | 保留全部批次，以完整试验统计稳定性，重点报告边界失效及拒判 |

**前两项完成，加上文档和页面快修，我会把合理预期提高到 93–94 分。** 再补独立重复实证，才有依据继续向更高分评估。

当前作品已经有足够证据支撑 90+。接下来最该解决的是：**同一份证据在核心裁定、网页评分、实验记录和答辩口播中，必须得出一致且范围准确的结论。**