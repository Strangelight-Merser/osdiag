# 第七轮独立复审结论：**95 / 100**

审计对象固定为 **`b0a9b829193a7eb0c95eb31d194e948281fa4533`**。

**上一轮三项 P1 全部关闭。本轮没有确认新的 P0 或 P1。**

你要求验收的各项 P2，其主要修复均有代码和可执行证据支持；但现在还不能写“P2 全部清零”。剩余问题集中在：

1. **历史压缩归档中的派生报告没有统一标明算法版本，部分已不能与当前代码逐字节回放一致。**
2. **新 manifest 记录了二进制 SHA，却没有把采集二进制绑定到可重建的完整源码状态。**
3. **四轮开销数据成立，但对波动原因的解释超出了实验能够证明的范围，专用复现脚本也尚未入库。**
4. **教学材料仍残留上一批实验数字，以及少量边界措辞需要同步。**

这些问题都按 **P2** 处理。它们不构成重新打开三项归因正确性 P1 的理由。

---

## 一、实际执行范围与验收总表

本轮从 GitHub 按固定提交获取源码，核对了 **137 个 Git blob** 的内容哈希。没有修改被审计源码。

实际执行包括：

| 核验内容 | 本轮结果 |
|---|---|
| 当前 `internal/diagnose`、`internal/web`、`internal/explain` 原包测试 | 全部通过 |
| 上述三个包的 `go vet` | 通过 |
| 冻结边界矩阵 | **28 / 28** |
| 当前 CLI 原 `replay()` 函数，链接当前 `internal/diagnose`，对录制重算 | **44 个输入文件、219 行报告**，详细差异见后文 |
| 当前平铺录制 | **9 个文件、48 行，全部逐字节一致** |
| 新 A/B 归档 | **10 个阶段文件、42 窗，全部逐字节一致** |
| 原 Go `Decide()` → `buildVerdict()` → 原嵌入 JS | **97 份视图、10,110 条关系、30 组前端断言通过** |
| 从当前源码提取的 collector 原函数及边界测试 | **7 个顶层测试通过** |
| 当前 BPF 原函数的 C helper/mock 执行 | **15 个场景通过** |
| 原 shell 脚本中的真实 jq 谓词 | **14 个正常输入通过；156 个变异攻击全部拒绝** |
| A/B 客户端直方图 | **10 份全部复算一致** |
| exact 开销直方图 | **8 份全部复算一致** |

**执行边界明确说明：**本环境没有重新启动 openEuler 补丁内核，没有执行新一轮真实 BPF verifier／挂载实验。内核部分采用源码审查、原 C 函数状态机执行及真实归档核验；前端使用 Node 中的原嵌入 JS 和最小 DOM，未做浏览器像素级测试。回放使用原 CLI 函数的隔离运行器，没有替换归因算法。

### 逐项裁定

| 上轮编号 | 本轮裁定 | 主要依据 |
|---|---|---|
| **P1-1：成员归属 epoch** | **关闭** | 原 450 ms ABA 攻击拒判；非主线程整进程迁组命中；边界保护与恢复成立；保留 `cgroup_id` |
| **P1-2：fallback syscall 残余** | **关闭** | 原 B 攻击与新 B 均 0 误报；原始 syscall 证据保留；睡眠正例及冻结矩阵通过 |
| **P1-3：关系计分** | **关闭** | 旧、新归档的不相交组合全部 0/50；正确伙伴恢复 50/50 |
| **P2-1：必要质量域门禁** | **关闭** | 空质量数组、逐域删除、核心质量拒判及计数异常均被挡住 |
| **P2-2：C/D 混合场景门禁** | **关闭** | 窗数、质量、多因状态、两链阈值全部进入断言 |
| **P2-3：双侧 manifest** | **原缺项关闭，追溯尾项未清** | 所需 SHA 字段齐全；`git_commit` 与实际构建源码状态的绑定仍不足 |
| **P2-4：时长及 exact 开销** | **主项关闭，方法学尾项未清** | B=4s、其余=3s；同补丁内核四轮成立；波动解释及复现脚本仍需收尾 |
| **P2-5：公式、三量区分、教学反例** | **主项关闭，文档同步未完全收尾** | 公式与前提正确；Lab 仍引用旧批次 D 数字 |
| **启动边界 P2** | **关闭** | 已明确承认并测试保守拒判边界，没有宣称首窗始终可归因 |

---

## 二、P1-1：成员归属 epoch——关闭

### 1. 修复确实覆盖了非主线程整进程迁组

[`bpf/sched.bpf.c:53–67`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/bpf/sched.bpf.c#L53-L67) 中：

- `args[2]` 读取 `task`；
- `args[3]` 判断 `threadgroup`；
- 选中 TID 可以直接命中；
- `threadgroup=true` 时通过实际 TGID 与 `cfs_target_tgid` 匹配；
- PID 或 TGID 读取失败时，保守增加迁组计数。

这与核查的 OLK 基线迁组事件参数布局一致。`cgroup_attach_task` 和 `cgroup_transfer_tasks` 使用相同事件类，把同一 raw tracepoint 程序用于两者，在该 ABI 下成立。

[`internal/collect/cfs.go:19–75`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/collect/cfs.go#L19-L75) 保存实际 TGID，并把成员变更探针纳入 exact 模式挂载过程；必要 hook 缺失时，会关闭此前已挂载的链接并退出 exact 路径。

### 2. 原 450 ms 攻击原样复核

攻击输入仍然是：

- A 组在 `[100,700] ms` 节流；
- 目标线程在 100 ms 从 A 迁往 B，800 ms 回 A；
- 目标在 B 中的 runnable 等待及同核竞争者占位为 `[200,650] ms`；
- 两端 cgroup 快照都显示 A。

当前原函数结果：

| 输入 | 当前结果 |
|---|---|
| 目标始终属于 A，作为阳性对照 | `attributed / cgroup_throttle`，**450,000 µs** |
| A→B→A，迁组计数增加 2，端点仍为 A | **`insufficient_evidence / cgroup_unverified`** |
| 真值对照：排除目标在 B 时无关的 A 组节流 | `attributed / cpu_contention`，**450,000 µs** |

关键变化在 [`appendCPUContext():191–205`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/collect/cpu_context.go#L191-L205)：**先检查迁组计数是否变化，再比较端点层级。** 相同端点已经不能抹掉中途迁组。

### 3. 窗口边界没有留下原来的空档

[`observe.go:199–246`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/collect/observe.go#L199-L246) 在 cutoff 前读取计数，最终 drain 后再次读取 CFS 计数，并把最终迁组值传给 CPU context。

[`quality.go:59–65`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/collect/quality.go#L59-L65) 的边界比较包含整个 CFS 计数结构，因此 migration 变化也会触发相邻窗口保守拒判。

本轮还执行了边界异常影响相邻两窗、随后清除的测试。没有找到能够让已知边界迁组静默通过 exact 归因的输入。

### 4. 实机归档与代码结论一致

[`olk66_aba_migration.jsonl`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/testdata/recordings/olk66_aba_migration.jsonl) 中：

- 目标为 **TGID 1061 / TID 1068**，确为非主线程。
- 三窗共 **30 条 CFS 证据**，均保留 `cgroup_id=2837`、CPU 1。
- 第 2 窗只有 cgroup 域变为 `unavailable / cgroup_membership_changed`，核心输出 `cgroup_unverified`，`RejectionScopes=["cgroup"]`。
- 第 3 窗恢复，输出 `multiple_supported_causes`，两链分别为 **491,324 µs CFS**、**384,559 µs CPU**。
- 三行用当前原 replay 函数重算，**逐字节一致**。

`cgroup_id` 的保留链路也完整：[`diagnose.Object`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/diagnose/types.go#L11-L17) → [`cfsEvidence()`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/collect/cfs.go#L122-L128) → Facts 转换。本轮另测了超过 32 位的 cgroup ID，没有截断。

**裁定：P1-1 关闭。** 这是“迁组即保守拒判”的有效修复；当前并未实现逐段重建成员关系，但本轮验收也不要求后者。

---

## 三、P1-2：扣除全部已知 runnable——关闭

### 1. 一行修改修到了正确位置

[`internal/diagnose/decide.go:267–299`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/diagnose/decide.go#L267-L299) 在 syscall 残余计算前加入：

```go
explained = append(explained, runnable...)
```

效果是：即使一段 runnable 尚未得到 CPU 邻居或 CFS 事件解释，也不会再被算成独立系统调用阻塞。

同时，原始 `syscall:<name>` 证据没有被改写。新增测试也明确验证：原始 `poll=300325 µs` 仍保留，独立残余只剩 `325 µs`。见 [`TestUnexplainedRunnableExcludedFromSyscall`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/diagnose/cfs_throttle_test.go#L229-L239)。

### 2. 上轮原始 B 攻击没有换样本规避

我把**上一轮归档的 stock B 原始 Facts**直接交给当前代码：

| 原 B 正式窗 | 当前独立 `epoll_pwait` 残余 | 当前裁定 |
|---|---:|---|
| 1 | 320 µs | `insufficient_coverage` |
| 2 | 322 µs | `insufficient_coverage` |
| 3 | 325 µs | `insufficient_coverage` |
| 4 | 283 µs | `insufficient_coverage` |

**原攻击 4/4 关闭。**

新采样的 stock B 四窗残余分别为 **3,436、299、3,950、232 µs**，均值 **1,979.25 µs**；仍全部 `insufficient_coverage`，**0/4 误报 slow_syscall**。

### 3. Redis 四行刷新声明属实

对前后版本的 `redis_intervention.jsonl` 做了原始 JSON 字段切片比较：

- 都是 24 行；
- 只有 **11、22、23、24 行**发生变化；
- **24 行 Facts 的原始字段内容均逐字节不变**；
- 第 11 行仅更新 `window_durations`；
- 第 22–24 行从原来的 `slow_syscall` 修正为 `insufficient_coverage`，相应派生引用和状态同步更新。

真实睡眠正例、`poll`、`clock_nanosleep`、独立 syscall／futex 组合与 **28 项冻结边界**均通过。

**裁定：P1-2 关闭。** 后文指出的旧压缩包派生报告漂移，是版本管理问题，不是这次修复导致了错误归因。

---

## 四、P1-3：真实区间关系评分——关闭

### 1. 后端与前端两端都改了

[`computeValidRelations():572–721`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/web/server.go#L572-L721) 做到了：

- 可选择成链的证据限定在 `EvidenceIDs`；
- CPU/CFS 关系要求同 CPU、正交集；
- CPU 关系扣除 **全部 Facts 中的权威 CFS 区间**，包括未被引用的 CFS；
- IO 检查 block 完整包含于 pread，并与 sleep 有正交集，且设备标识存在；
- `syscall:<name>` 保持不同系统调用的独立链身份。

[`index.html:740–775`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/web/index.html#L740-L775) 则真正消费这些关系：关系中的全部 ID 被选中才计链；多因必须满足至少两种完整链。

### 2. 原攻击与新归档攻击的 JS 实跑结果

以下分数均由当前 Go 生成视图，再进入当前原始 `computeEvidenceScore()` 得出：

| 输入 | 不相交错选 IDs | 当前证据分 | 补入正确伙伴 | 补后证据分 |
|---|---|---:|---|---:|
| 上轮 patched B 第 2 行 | `0,480` | **0/50** | `49` | **50/50** |
| 上轮 patched C 第 2 行 | `0,1,564` | **0/50** | `36` | **50/50** |
| 上轮 patched D 第 2 行 | `0,1,273` | **0/50** | `18` | **50/50** |
| 新 patched B 第 2 行 | `51,484` | **0/50** | `0` | **50/50** |
| 新 patched C 第 2 行 | `0,1,559` | **0/50** | `106` | **50/50** |
| 新 patched D 第 2 行 | `0,1,286` | **0/50** | `113` | **50/50** |

另测了未引用 CFS 完全覆盖 CPU、不同 CPU、仅端点接触、block 越出 pread、没有 sleep 交集、缺设备等输入，都不能形成相应关系。

### 3. 原有 R5/R3 功能没有被这次修改破坏

实际 JS 回归结果：

- `clock_nanosleep + poll`：只选一种 **0/50**，两种完整选择 **50/50**。
- sched 与 cgroup 同时 unavailable：只选 cgroup **0**，选 sched **50**。
- 可选 stack 域不能替代核心拒判作用域。
- `cgroup_confounded.jsonl` 第 7 行：真实 CPU 关系 + quota + IRQ 得 **50/50**；漏 IRQ 只有 **33/50**。
- 原因栈覆盖仍为 **2/16、4/10、5/22**；被引用原因区间覆盖分别为 **2/55、4/55、5/54**。
- 97 份揭晓前 payload 均没有 `verdict`、`valid_relations`、`rejection_scopes`。
- 切到无慢请求题后，时间线与 context counters 清空，元信息不残留上一题内容。

**裁定：P1-3 关闭。**

---

## 五、P2 主项：质量门禁、实验数据和启动边界均有实证支持

### 1. P2-1 / P2-2：门禁不再靠空集合“全真”通过

[`scripts/quality.jq:1–14`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/scripts/quality.jq#L1-L14) 先检查必要域存在，再检查状态和计数，并拒绝核心质量拒判。

本轮直接执行脚本中的 jq 原谓词，未另写一个替代检查器。攻击包括：

- `data_quality=[]`；
- 分别删除 sched、block、syscall、futex、reclaim、collector；
- 设置 sched 丢事件；
- 添加核心质量拒判；
- 删除全部正式窗或减少正式窗。

两架构六类 native 输入全部通过正常验收，变异输入全部失败。

C/D 的 [`verify_olk66_cfs_throttle.sh:194–199`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/scripts/verify_olk66_cfs_throttle.sh#L194-L199) 还验证：

- 正式窗恰好三窗；
- 必要质量域齐全；
- `multiple_supported_causes`；
- 两条链分别达到 `max(10000, ceil(window_us/5))`。

“删除 CPU 链、改成单一 throttle”“CPU 链低于阈值 1 µs”“CFS missing_pair 改为未测”等攻击均被挡住。

**合计：14 个正常输入通过，156 个变异输入全部拒绝。两项关闭。**

### 2. 新 A/B 42 窗复算成立

新归档的 **42 窗全部用当前原 replay 重算一致**。另用独立区间算法核查 32 个正式窗的时长及 share，结果吻合：

| 阶段 | stock 正式窗裁定 | patched 正式窗裁定 | patched CFS / CPU 均值 |
|---|---|---|---:|
| A | 3/3 `cpu_contention` | 3/3 `cpu_contention` | 0 / 847,094 µs |
| B | 4/4 `insufficient_coverage` | 4/4 `cgroup_throttle` | 701,407 / 0 µs |
| C | 3/3 `cpu_contention` | 3/3 `multiple_supported_causes` | 236,067.7 / 634,975.7 µs |
| D | 3/3 `cpu_contention` | 3/3 `multiple_supported_causes` | 572,748.7 / 320,311.3 µs |
| E | 3/3 `cpu_contention` | 3/3 `cpu_contention` | 0 / 854,749 µs |

来源为本提交的 [A/B 原始归档](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz)。

patched 三个首正式窗的三项守恒分别是：

\[
\begin{aligned}
B:\quad703982 &= 702649 + 0 + 1333\\
C:\quad874256 &= 238219 + 636037 + 0\\
D:\quad895759 &= 571183 + 324576 + 0
\end{aligned}
\]

尤其 B 的 **1,333 µs 未解释 runnable 余量没有被藏掉**。

同时确认：

- B 客户端测量为 **4 秒**，其他阶段 **3 秒**；
- 10 份客户端直方图的请求数、P50/P95/P99、吞吐均可复算；
- patched 21 窗 CFS 质量计数均正常，stock 没有精确 CFS 质量域；
- doctor 的 fallback/available 状态正确；
- tracefs format 与补丁字段布局一致；
- 原始及过滤后的 bpftool 快照支持 osdiag 零残留；systemd 程序保留，bpftool 自身临时 map 也没有被误判为 osdiag 残留。

**C/D stock 的当前裁定是 `cpu_contention`。** 文档主体已经正确说明：粗预算扣减后 CPU 链仍越线，但没有第二条 CFS 链的正面证据。这一表述比“原版盲判错误”准确。

### 3. 四轮 exact 开销数据成立

对 [8 条原始开销记录](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/testdata/evaluation/olk66-exact-overhead-arm64.json) 独立重算，按单调钟排序确为 off→on 四对，每条 3 秒：

| 指标 | off 均值 | exact_on 均值 | 变化 |
|---|---:|---:|---:|
| 吞吐 | 536,832 req/s | 533,504 req/s | **−0.619933%** |
| P50 | 3,770.25 µs | 3,768.5 µs | −0.0464% |
| P95 | 29,748.5 µs | 31,612 µs | +6.2642% |
| P99 | 36,071.75 µs | 37,766.75 µs | **+4.698968%** |

因此，**−0.62% 与 +4.70% 数字准确**。上轮缺少同补丁内核开关对照的问题，已经补上。剩余问题是解释与复现链，见下一节。

### 4. 启动边界 P2：关闭的是“保守边界未交代”，不是消除盲区

[`CONTRACT.md:161`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/docs/CONTRACT.md#L161) 已明确说明：

挂载前已节流、当时 `nr_running==0`，挂载后才开始累计任务节流时间时，不能可靠倒推出真实起点，首窗可能 `missing_pair` 并拒判。

[`cfs_test.go:260–286`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/collect/cfs_test.go#L260-L286) 增加了对应断言；本轮原 C 函数 mock 也验证了不产生伪造区间、增加 missing_pair。

这项处理符合上一轮要求，**关闭**。

---

## 六、仍值得封板前处理的 P2

### P2-A：历史压缩归档的派生结果需要版本化

**这是本轮最值得立即处理的证据管理问题。**

当前平铺 9 文件、48 行及新 A/B 42 窗都一致。但扩大到保留在当前提交里的旧压缩归档后：

- 共检查 **44 个输入、219 行报告**；
- **17 个文件中的 66 行**与当前 replay 输出不同；
- 其中 **63 行仅 `window_durations` 变化**；
- 另 **3 行发生裁定变化**：旧 `redis_quota25_mixed_run.tar.gz` 中 `all` 的第 22–24 行，从旧 `slow_syscall` 变为当前 `insufficient_coverage`。

这些旧包确实与当前提交中的压缩文件内容对应，不是拿了别处的缓存来比。

一个最容易被评委现场复现的例子是压力录制：

```bash
gzip -dc testdata/recordings/stress_recovery.jsonl.gz > /tmp/stress.original.jsonl
./dist/osdiag-linux-arm64 replay --format jsonl \
  /tmp/stress.original.jsonl > /tmp/stress.current.jsonl
cmp /tmp/stress.original.jsonl /tmp/stress.current.jsonl
```

当前会不一致。差异在第 **1、2、7、8、9 行**的 `window_durations`。

- 原文件 SHA-256：`25a1c8ab…be8161`
- 当前 replay SHA-256：`c9680e32…99a6f`

[`docs/stress-recovery.md:18`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/docs/stress-recovery.md#L18) 记录的原 SHA 属实，但需要明确它对应当时的生成版本；[`DESIGN.md:137–148`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/docs/DESIGN.md#L137-L148) 的历史回放通过描述也应带上版本边界。

**严重性：P2。** 当前算法修正了旧结果，不能为了追求 byte-identical 把正确算法改回去。

**最小方案：**

- 保留原始采集文件及旧报告；
- 另存当前算法的期望派生结果，或提供明确的重算差异清单；
- 标明“采集构建版本”与“派生报告生成版本”；
- 验收分开检查 Facts 不变、当前裁定正确、同一生成版本回放一致。

不要笼统承诺所有历史 Report 永远与最新算法字节相同。

---

### P2-B：manifest 有文件身份，但源码绑定仍不完整

两侧 manifest 已经补齐二进制、内核镜像、配置、补丁 SHA、内核版本和编译器信息，**原字段缺失问题关闭**。

但两侧记录的：

```text
git_commit = f335d813944f0d9986d8fa40c791e5479ae6f0db
```

与当前提交之间的 GitHub 对比包含：

- BPF 迁组探针；
- collector 的 epoch 处理；
- `diagnose/decide.go` 的 runnable 扣除；
- `diagnose/types.go` 的 `cgroup_id`；

并不只有前端和文档变化。可直接查看[采集所记 HEAD 到本轮提交的对比](https://github.com/Strangelight-Merser/osdiag/compare/f335d813944f0d9986d8fa40c791e5479ae6f0db...b0a9b829193a7eb0c95eb31d194e948281fa4533)。

原因是 [`verify_olk66_cfs_throttle.sh:42–48`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/scripts/verify_olk66_cfs_throttle.sh#L42-L48) 只记录运行时 HEAD 或外部传入字符串，没有证明现有二进制来自该源码状态。

**不能据此断言数据造假，也不能确定一定是 dirty build。** 可以确定的是：这个 `git_commit` 目前不足以复建采集二进制。

**最小方案：**

- 下一次从干净提交构建，记录 source commit/tree、二进制 SHA、`go version -m`；
- 若使用未提交工作区，保存对应完整源码差异及相关构建源；
- 旧包如无法恢复源码状态，明确写出这一追溯边界。

[`docs/olk66-cfs-throttle.md:40–41`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/docs/olk66-cfs-throttle.md#L40-L41) 的“完整构建身份”“随后合入前端关系评分与文档同步”应据此收紧。

另需区分：补丁文件 SHA 本轮可以对实体重算；归档未包含采集二进制、内核镜像、配置实体，对这三者只能核验记录的一致性。

---

### P2-C：开销数字正确，波动原因尚未被证明

[`docs/olk66-cfs-throttle.md:73`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/docs/olk66-cfs-throttle.md#L73) 用“落在 100 ms CFS 周期的调度量化粒度内”解释波动，证据不足。

四对 P99 的配对差实际为：

```text
+3180、+3642、+124、−166 µs
```

四对吞吐差为：

```text
+2048、−11264、−9216、+5120 req/s
```

周期长 100 ms，并不能据此判定约 1.7 ms 的 P99 均值变化由周期波动造成。“后两轮 on 小于第一轮 off”也不能代替配对比较。

**最小文案修改：**

> 在该负载和配置下，4 对各 3 秒试验的吞吐均值变化为 −0.62%，P99 均值变化为 +4.70%。这是有限样本的点估计，波动来源尚未分离。

此外，仓库还缺少生成这 8 条数据的专用开关脚本及每轮 observer attach／退出记录。JSON 的 `mode` 字段不能独立证明探针当时确已开启。

**优先补可重跑脚本及验活输出，不要求为这一项无限追加实验轮次。**

---

### P2-D：文档还有三处低成本同步项

| 位置 | 当前问题 | 最小修正 |
|---|---|---|
| [`labs/cfs-throttle.md:35`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/labs/cfs-throttle.md#L35) | 仍引用上一批 `888021 = 577787 + 310234` | 改为当前包的 **`895759 = 571183 + 324576 + 0`**，或标明旧批次 |
| [`verify_olk66_cfs_throttle.sh:125`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/scripts/verify_olk66_cfs_throttle.sh#L125) | 注释仍称 stock D 为 `cgroup_quota_confounded` | 改为当前归档的 **3/3 `cpu_contention`** |
| [`CONTRACT.md:160`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/docs/CONTRACT.md#L160) | 边界迁组统一写成 `cgroup_unverified` | 说明相邻窗也可能通过 collector 边界保护返回 `quality_unavailable` |

第三项只影响原因码描述精度。相邻两窗都被保守拒判，没有发现错误归因窗口。

---

## 七、封板前高价值补强：只建议做已有能力的收口

按投入产出比排序：

1. **统一历史归档与派生算法的版本口径。**  
   这是最容易在现场被一条 `cmp` 命令打穿的地方。

2. **把采集二进制绑定到可重建源码。**  
   干净提交构建、记录 build metadata，避免评委追问“这个 SHA 究竟对应哪份源码”时只能解释工作区历史。

3. **将本轮原 JS 反例执行冻结为仓库验收脚本。**  
   当前 [`server_test.go`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/internal/web/server_test.go#L244-L382) 已测试后端关系，但前端若将来退回 role-only，Go 测试仍可能全绿。保存零 npm 依赖的 JS runner 即可。

4. **补 exact 开销脚本，并收紧性能措辞。**  
   现有八条数据足以保留当前点估计，重点是让下一位评审能按同一脚本重跑。

5. **增强 ABA 录制的自解释能力。**  
   保存 migration before/after 或 delta，并在 [`verify_olk66_aba_migration.sh`](https://github.com/Strangelight-Merser/osdiag/blob/b0a9b829193a7eb0c95eb31d194e948281fa4533/scripts/verify_olk66_aba_migration.sh#L47-L61) 追加第 3 窗恢复断言。归档已经表现出恢复，脚本尚未把它固定为门禁。

**补丁版 x86_64 实机启动仍是高价值扩展，但本轮不把它重新列为 P1。** 文档已经明确区分 ARM64 实机、x86_64 编译验证与原版双架构验收。在最终封板前，以上证据收口优先级更高。

---

## 八、评分拆解

按你指定的五项权重，对当前代码和可核验证据估分：

| 评分项 | 满分 | 上轮 | 本轮 | 本轮判断 |
|---|---:|---:|---:|---|
| 代码实现 | 30 | 27 | **29** | 三项正确性／评分 P1 关闭，保守门控与精确拆分形成完整链路 |
| 设计文档 | 30 | 27 | **28.5** | 三项分解、成立条件、首窗边界明显改善；历史版本与性能解释仍扣分 |
| 现场演示答辩 | 20 | 18 | **19** | 原攻击可演示为“错误选择→拒绝→补正确证据”；构建追溯仍可能被追问 |
| 工程规范 | 10 | 9 | **9** | 门禁加强，但旧派生归档、源码绑定、JS 回归及开销脚本尚未全部收口 |
| 操作系统教学 | 10 | 9 | **9.5** | ABA 与不相交证据题有明确教学价值，理论公式能对应真实单窗数据 |
| **总分** | **100** | **90** | **95** | **无已确认 P0/P1，剩余为 P2 收尾** |

**本轮作品已经具备冲顶尖一等奖的技术结构：内核扩展、成员归属保护、精确区间拆分、保守 fallback、反例评分与真实服务实验能够相互支撑。** 接下来最值得投入的是让源码、二进制、原始事实、派生报告和文档数字一一对应。

完成上述低成本收口，我会把材料成熟度预期提高到 **96–97 分区间**。最终答辩中最应准备回答的三个问题也很明确：**迁组为何不会误归因、不同版本回放为何允许派生结果变化、开销数据到底能证明到哪一步。**