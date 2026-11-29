# R8 独立复审结论：**96 / 100，可以进入功能封板**

审计提交：**`6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b`**  
构建采集基线：**`0a1ae54de5ed0b214f80a98dd75329526dc35e93`**

**本轮没有发现新的可复现 P0/P1，上一轮关闭的三项 P1 没有回退。R7 四项 P2 的实质目标，以及五项封板收口工作的主体，都已完成。**

当前已经达到**可以冻结核心功能、冲顶尖一等奖**的状态。最终提交前还应做一次很小的收尾：修复 **3 组轻量 P2**——JS 验收缺少必需案例完整性断言、开销脚本首次运行缺目录创建、归档及边界说明中的几处文字错误。它们都有直接复现或数据证据，不需要增加新功能，也不需要重新采集一整套内核实验。

以下结论以实际源码和归档复算为依据。

---

## 一、本轮到底执行了什么

从 GitHub 获取固定提交，核对 **141 个 Git blob**；另外获取构建基线的完整 Git 树，逐路径比较。

| 核验项目 | 实际结果 |
|---|---|
| `0a1ae54… → 6ef8841…` 完整 Git 树比较 | **仅 8 个文件变化，`bpf/`、`cmd/`、`internal/` 零变化** |
| 当前 `diagnose`、`web`、`explain` 原包测试 | **45 个顶层测试通过** |
| 上述三包 `go vet` | 通过 |
| 冻结边界矩阵 | **28/28** |
| 当前源码回放全部录制输入 | **44 个输入、219 行报告** |
| 当前版本录制 | **19 个输入、90 行，全部逐字节一致** |
| 历史归档版本矩阵 | **Facts 差异 0；63 行仅时长变化；3 行预期裁定修正** |
| 新 A/B 独立区间复算 | **42 窗检查；32 正式窗时长和 share 全部吻合** |
| A/B 客户端直方图 | **10 份全部复算一致** |
| exact 开销直方图 | **8 份全部复算一致** |
| 新原生 JS 回归脚本 | **13/13** |
| 将 JS 消费端退回旧角色计分逻辑 | **立即失败，正确捕获回退** |
| 额外完整前端回归 | **97 份视图、10,392 条关系、30 组断言通过** |
| collector 原函数及迁组字段测试 | **9 个顶层测试通过** |
| ABA 新门禁 | 正常录制通过，**8 个破坏增量／恢复的变异全部拒绝** |
| 开销 observer 门禁 | 正常输入通过，**6 类异常全部拒绝** |
| ELF VCS 提取器 | 干净 ARM64、干净 amd64、dirty amd64、无 VCS 元数据四种实际 Go ELF 验证通过 |
| 新退出清理函数 | 原退出码 0/7、有／无子进程四种组合均通过 |

**执行边界：**本环境没有重新启动 openEuler 补丁内核，也没有执行新的真实 BPF 挂载／verifier 实验。回放使用当前 CLI 原 `replay()` 函数和当前归因包组成的隔离运行器；collector 使用原函数测试。没有 Docker，因此未执行 Docker 驱动的整条 `make test-web-js`，但实际执行了它的 Go 案例生成和原 Node 脚本两项实质步骤。

---

## 二、P2-A：历史归档与当前引擎口径——实质关闭

### 1. 新清单中的核心统计全部复算成立

当前版本的 **90 行**为：

- 9 份平铺录制，共 **48 行**，其中已经包含 ABA 的 3 行；
- 新 A/B 包的 10 个阶段文件，共 **42 行**。

这 90 行用当前源码重算后，**全部 `cmp == 0`**。没有把 ABA 再重复计入一次。

历史部分的实际结果如下：

| 历史归档 | 输入行数 | Facts 差异 | 仅 `window_durations` 变化 | 裁定变化 |
|---|---:|---:|---:|---:|
| `stress_recovery.jsonl.gz` | 9 | 0 | 5 | 0 |
| `redis_quota25_mixed_run.tar.gz` | 32 | 0 | 0 | 3 |
| `linuxkit-arm64.tar.gz` | 18 | 0 | 8 | 0 |
| `openeuler66-arm64-evidence.tar.gz` | 11 | 0 | 3 | 0 |
| `openeuler66-amd64-evidence.tar.gz` | 11 | 0 | 3 | 0 |
| `openeuler66-arm64-chains.tar.gz` | 24 | 0 | 24 | 0 |
| `openeuler66-amd64-chains.tar.gz` | 24 | 0 | 20 | 0 |
| **合计** | **129** | **0** | **63** | **3** |

这里的 Facts 比较保留了 JSON 字段原始内容，不是只比较最终原因码。历史压缩包本身也与 R7 的对应包逐字节相同，没有为了消除差异改写原件。

三行裁定变化准确落在：

```text
redis_quota25_mixed_run.tar.gz::all
第 22、23、24 行
```

旧结果为 `attributed / slow_syscall`，当前结果为：

```text
insufficient_evidence / insufficient_coverage
```

它们同时更新相关派生时长和引用，符合 runnable 全量扣减的预期修复。[归档版本清单](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/testdata/ARCHIVE-MANIFEST.md#L15-L48)

### 2. 压力录制两份完整 SHA-256 均吻合

原解压文件：

```text
25a1c8ab9c89dbdb9c44ac6372ad1aa9cc485f4011df0a53ec616be4abce8161
```

当前 replay：

```text
c9680e32f6b596004b3d55b3cf28fb29928f9752f5f74a382ca88728f9099a6f
```

差异确实只有第 **1、2、7、8、9 行**的 `window_durations`。九窗裁定和全部 Facts 保持一致。[压力恢复说明](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/docs/stress-recovery.md#L18)

**裁定：P2-A 的版本口径问题关闭。** 新清单有两处历史说明笔误，列在后面的轻量 P2 中；它们不影响上述矩阵成立。

---

## 三、P2-B：干净基线与二进制源码绑定——按本轮约定关闭

### 1. “采集基线到审计提交，核心代码零变化”属实

独立获取的 Git 树为：

| 对象 | Git tree |
|---|---|
| `0a1ae54…` | `f8d5fc08b4a87092134f84ee9ac16d3c84b8f81b` |
| `6ef8841…` | `4966f53f157ca145dfc0e33018459e9f6b01a9f8` |

差异仅为：

```text
docs/DEFENSE-SCRIPT.md
docs/DESIGN.md
docs/olk66-cfs-throttle.md
labs/cfs-throttle.md
scripts/bench_olk66_exact_overhead.sh
testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz
testdata/evaluation/olk66-exact-overhead-arm64.json
testdata/recordings/olk66_aba_migration.jsonl
```

**`bpf/`、`cmd/`、`internal/` 的每个 blob 均相同。** 这是完整树比较的结果，不只依赖提交说明。[两提交对比](https://github.com/Strangelight-Merser/osdiag/compare/0a1ae54de5ed0b214f80a98dd75329526dc35e93...6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b)

### 2. 三份 manifest 的关键身份一致

stock、patched、overhead 中共同记录：

| 字段 | 核验值 |
|---|---|
| `osdiag_bin_sha256` | `25fd4d06a6fd0df877e3060756bb29d33bf9c1b48ff745cdfbc7d1cf71a51e85` |
| `binary_vcs_revision` | `0a1ae54de5ed0b214f80a98dd75329526dc35e93` |
| `binary_vcs_modified` | `false` |
| `git_commit` | `0a1ae54de5ed0b214f80a98dd75329526dc35e93` |
| `git_tree` | `f8d5fc08b4a87092134f84ee9ac16d3c84b8f81b` |

两侧 A/B 的 `git_dirty` 均为 `false`；开销 manifest 的 `doctor_cfs_throttle` 为 `available`。

构建链的实际变化也吻合：

- [`Dockerfile.dev:10`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/Dockerfile.dev#L10) 安装 `git-core`。
- [`Makefile:19–22`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/Makefile#L19-L22) 在 `go build -trimpath` 前配置 `safe.directory`。
- [`verify_olk66_cfs_throttle.sh:42–71`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/scripts/verify_olk66_cfs_throttle.sh#L42-L71) 分别记录 checkout 状态和二进制内嵌 VCS 信息。
- 开销脚本采用相同提取方式，没有通过自定义 linker 字符串假装原生 Go VCS 元数据。

### 3. 提取器经过真实 ELF 控制验证

逐字提取脚本中的 Python 程序，对隔离构建的四种真实 Go ELF 执行，并与 `go version -m` 对照：

| ELF 控制输入 | 提取结果 |
|---|---|
| 干净 ARM64 | 正确 revision、`modified=false` |
| 干净 amd64 | 正确 revision、`modified=false` |
| dirty amd64 | 正确 revision、`modified=true` |
| 未写入 VCS 信息的 amd64 | 正确识别为缺失 |

**证据边界必须保留：**公开归档没有提供实际采集用的 `25fd…` ELF、内核镜像和配置实体。本轮没有对那个实际 ELF 重新计算 SHA 或直接运行 `go version -m`。目前闭环成立的是：**可获取的精确源码、脚本提取逻辑、归档中的二进制身份及采集数据之间的一致性**。文档已经明确披露实体未打包这一点。[构建身份说明](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/docs/olk66-cfs-throttle.md#L40-L43)

这已经关闭 R7 的“只记一个旧 HEAD，却无法说明二进制对应什么源码”的问题。正式交付时，把对应 ELF 和校验值一并提供给评委即可。

---

## 四、新 A/B 42 窗：没有发现归因回退

当前原 replay 对全部 42 窗逐字节一致。独立区间算法进一步检查了正式窗的并集、交集、差集、时长和 share。

| 阶段 | stock 正式窗 | patched 正式窗 | patched CFS / CPU 均值 |
|---|---|---|---:|
| A | 3/3 `cpu_contention` | 3/3 `cpu_contention` | 0 / 849,599.7 µs |
| B | 4/4 `insufficient_coverage` | 4/4 `cgroup_throttle` | 670,090.25 / 0 µs |
| C | 3/3 `cpu_contention` | 3/3 `multiple_supported_causes` | 258,719.7 / 629,590.3 µs |
| D | 3/3 `cpu_contention` | 3/3 `multiple_supported_causes` | 631,810.3 / 313,669.3 µs |
| E | 3/3 `cpu_contention` | 3/3 `cpu_contention` | 0 / 850,077.7 µs |

stock B 的独立 syscall 残余均值为 **302.5 µs**，patched 为 **303 µs**。没有重新出现把纯配额等待算成独立 `slow_syscall` 的问题。

首正式窗的三项守恒为：

\[
\begin{aligned}
B:\quad671562 &= 670348 + 0 + 1214\\
C:\quad889167 &= 259892 + 629275 + 0\\
D:\quad946030 &= 633328 + 312702 + 0
\end{aligned}
\]

这与当前 DESIGN、答辩稿和 Lab 的新数字一致。[A/B 数据与单窗分解表](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/docs/olk66-cfs-throttle.md#L48-L62)

还确认了：

- 10 份客户端直方图的请求数、P50/P95/P99、吞吐全部可复算；
- B 测量 4 秒，其他阶段 3 秒；
- 21 个 patched 窗口的 CFS 质量计数均正常；
- stock 没有精确 CFS 质量域；
- doctor、tracefs format、退出状态一致；
- A/B 原始和过滤后的 bpftool 快照支持 osdiag 零残留；
- 保留的 systemd 程序和 bpftool 自身临时 map 没有被误当成 osdiag 残留。

---

## 五、P2-C：开销复现、验活和措辞——实质关闭

### 1. 八条直方图均复算正确

按单调时钟排序，真实顺序为 **off→exact_on，连续四对**。JSON 数组因文件名排序把同一轮的 `exact_on` 放在 `off` 前面，不代表实际实验顺序颠倒。

| 指标 | off 均值 | exact_on 均值 | 变化 |
|---|---:|---:|---:|
| 吞吐 | 579,840 req/s | 572,928 req/s | **−1.19205298%** |
| P50 | 3,787.5 µs | 3,784 µs | −0.0924% |
| P95 | 25,655.75 µs | 27,525.75 µs | +7.2888% |
| P99 | 29,864.25 µs | 31,814.75 µs | **+6.53122044%** |

配对差也与文档一致：

```text
吞吐：−13312、−3072、−2048、−9216 req/s
P99： +306、+20、+3644、+3832 µs
```

因此 **−1.19% / +6.53%** 的声明准确。“有限样本点估计，波动来源尚未分离”与当前实验能力匹配。此前未经证明的 100 ms 周期解释已删除。[开销实验表述](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/docs/olk66-cfs-throttle.md#L64-L74)

### 2. 验活不是只写了字段名

[`bench_olk66_exact_overhead.sh:57–69`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/scripts/bench_olk66_exact_overhead.sh#L57-L69) 实际：

1. 启动目标线程 observe；
2. 等待首窗输出后通知客户端开始测量；
3. 等待 observer 退出；
4. 检查总窗数 4；
5. 检查正式窗中 CFS 完整质量窗数 3；
6. 检查退出码 0。

四条 `exact_on` 归档记录全部为 **4/3/0**。对原 jq 谓词及 shell 门禁，缺窗、多窗、缺 CFS 域、CFS lost、CFS partial、observer 非零退出六类变异均失败。

新 cleanup 原函数也实际执行了 **退出码 0/7 × 有／无自有子进程**四种组合，退出码保留、子进程终止、目录清理均正确。

需要准确区分：开销 JSON 保存的是脚本生成的 **4/3/0 汇总**；每轮 observer 原始 JSONL 和末尾 bpftool 快照没有一起保存，临时目录会被清除。本轮验证了汇总字段、生成代码和拒绝异常的门禁，不能说重新核算了归档中并不存在的每轮 observer 原始行。

**裁定：P2-C 的原验收目标关闭。** 新脚本存在一处首次独立运行的小问题，见第八节。

---

## 六、零 npm JS 回归：已经真正抓得住旧缺陷

### 1. 原 13 项全部执行

[`scripts/test_web_js_scoring.mjs:9–21`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/scripts/test_web_js_scoring.mjs#L9-L21) 从当前 `index.html` 提取原 `roleForMetric()` 和 `computeEvidenceScore()`，执行的就是产品代码。

当前新归档攻击结果：

| 场景 | 错选 IDs | 证据分 | 补正确伙伴 | 补后分 |
|---|---|---:|---|---:|
| B | `139,477` | **0/50** | `0` | **50/50** |
| C | `0,1,552` | **0/50** | `104` | **50/50** |
| D | `0,1,275` | **0/50** | `116` | **50/50** |

其余七项准确覆盖：

- 两种独立 syscall：只选一种 0、两种 50；
- cgroup 联合预算：缺 IRQ 33、完整 50；
- sched+cgroup 双 unavailable：只选 cgroup 0、只选 stack 0、选 sched 50。

### 2. 定向回退测试确实变红

只把 HTML 中的 `computeEvidenceScore()` 换回 `732c7a9` 的旧角色计分实现，原脚本立即失败：

```text
FAIL [patched_B_disjoint_0]:
got score=50 ... want 0
```

这正面证明：**现在的验收能够发现“后端关系正确，但前端又退回角色计数”的回退。**

额外完整回归还检查了 97 份 Go 视图、10,392 条关系及 30 组前端断言。揭晓前信息隔离、栈覆盖 **2/16、4/10、5/22**、引用区间覆盖、无慢请求题切换清理均保持正常。

**R7 第 3 项封板建议主体关闭。** 当前测试仍有一个“缺少案例也能绿”的小 P2，后面给出确切复现。

---

## 七、ABA 增量与第三窗恢复：关闭，且未破坏旧录制

新增代码很克制：

- [`types.go:77`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/internal/diagnose/types.go#L77)：`*uint64` 加 `omitempty`；
- [`cpu_context.go:193–196`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/internal/collect/cpu_context.go#L193-L196)：只有计数变化时写入 `cur-old`，原拒判条件保持不变。

原函数测试确认：

| 计数变化 | JSON 结果 |
|---|---|
| `0→0`、`7→7` | 完全省略 `migrations` |
| `7→8` | `migrations: 1` |
| `7→9` | `migrations: 2` |
| `(1<<40)→(1<<40)+2` | 仍为 `migrations: 2` |

上一轮 450 ms ABA 原攻击仍正确拒判，同时现在保留了 `migrations: 2`。稳定 A 阳性对照和排除无关 A 跨度的 CPU 真值对照也保持原结果。

### 新真实录制

[`olk66_aba_migration.jsonl`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/testdata/recordings/olk66_aba_migration.jsonl) 中：

- 目标为 **TGID 1795 / TID 1806**；
- 三窗共 **32 条 CFS 证据**，保留 group 2936 / CPU 1；
- 第 2 窗：`migrations: 2`、`cgroup_membership_changed`，核心拒判 `cgroup_unverified`；
- 第 3 窗：必要质量恢复，省略 migrations，输出 `multiple_supported_causes`；
- 第 3 窗独立复算为：

\[
819308 = 449334 + 369974 + 0\ \mu s
\]

三行当前 replay **逐字节一致**。

[`verify_olk66_aba_migration.sh:56–66`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/scripts/verify_olk66_aba_migration.sh#L56-L66) 的原门禁也挡住了：

- 删除 migration delta；
- delta 改为 0 或 1；
- 删除第三窗；
- 第三窗未恢复；
- 第三窗 cgroup 不可用；
- 第三窗 CFS 丢失；
- 缺少 CFS 质量域。

**R7 第 5 项封板建议关闭。**

---

## 八、尚未关闭的三组轻量 P2

这些是本轮确认的真实问题。全部可以在一个小收尾提交中解决。

### R8-P2-1：JS 必需案例消失时，门禁仍然 PASS

**严重等级：P2。当前评分功能正确，问题在回归门禁完整性。**

在隔离测试副本中移走：

```text
testdata/evaluation/olk66-cfs-throttle-ab-arm64.tar.gz
testdata/recordings/cgroup_confounded.jsonl
```

然后运行原 `TestEmbeddedJSScoringViaNode`、案例导出和原 mjs，仍全部退出 0：

```text
PASS: 5/5 embedded index.html JS scoring assertions passed
```

六个 B/C/D 案例及两个 quota+IRQ 案例被静默跳过。直接给 mjs 输入 `[]`，也得到：

```text
PASS: 0/0 embedded index.html JS scoring assertions passed
```

**定位：**

- [`server_test.go:410`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/internal/web/server_test.go#L410)：archive 缺失时跳过整组。
- [`server_test.go:507–535`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/internal/web/server_test.go#L507-L535)：文件读取失败、行数不足或关键 ID 缺失时不添加案例。
- [`server_test.go:559`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/internal/web/server_test.go#L559)：导出前没有必需案例完整性断言。
- [`test_web_js_scoring.mjs:25–39`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/scripts/test_web_js_scoring.mjs#L25-L39)：空案例集也打印 PASS。

**最小修复：**

1. 必需 fixture 缺失／损坏、行数不足、角色 ID 缺失时 `t.Fatal`。
2. 导出前检查 13 个必需案例名称齐全。
3. Node runner 至少拒绝空数组。

无需新增依赖，无需重新采集数据。当前完整仓库的 **13/13 确实执行过**，这一发现不重新打开 P1-3。

---

### R8-P2-2：开销脚本依赖预先存在的 `build/`

**严重等级：P2，首次独立运行缺陷。**

[`bench_olk66_exact_overhead.sh:15`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/scripts/bench_olk66_exact_overhead.sh#L15)：

```bash
tmp=$(mktemp -d build/olk66-exact-overhead.XXXXXX)
```

前面没有创建 `build/`。该目录不在 Git 中，目标机采用“新 checkout + 复制静态二进制”时可以没有它。先跑 A/B 脚本会创建该目录，从而掩盖这个依赖。

隔离复现：

- 新目录直接执行原 `mktemp`：**exit 1，No such file or directory**；
- 加上 `mkdir -p build`：**exit 0**。

**最小修复只有一行：**

```bash
mkdir -p build
```

放在 `mktemp` 前。现有八条实测数据不受影响，不需要重采。

---

### R8-P2-3：归档说明与边界原因码还有几处文字错误

**严重等级：P2，文档精度。**

#### A. 历史 `all` 第 22–24 行实际是 15% 配额

[`ARCHIVE-MANIFEST.md:41`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/testdata/ARCHIVE-MANIFEST.md#L41) 写成“25% 纯配额”。

实际三行的祖先配置都是：

```text
cpu_max = "15000 100000"
```

应改成 **15% 纯配额阶段**。不能从压缩包文件名中的 `quota25` 推断其 `all` 文件每个阶段都是 25%。

#### B. `window_durations` 并非此前不存在

[`ARCHIVE-MANIFEST.md:36`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/testdata/ARCHIVE-MANIFEST.md#L36) 及 [`stress-recovery.md:18`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/docs/stress-recovery.md#L18) 的措辞容易被理解为 v5.1 才新增该字段。

旧压力文件中，五个非拒判窗口已经含有 `window_durations`。本次变化来自**独立 syscall 残余扣减规则更新**。

建议改为：

> 该归档生成于 runnable 全量扣减规则引入之前，当前引擎更新部分 `window_durations` 数值。

表头也建议写“**仅 `window_durations` 变化行数**”，因为另三行裁定修正也伴随时长变化。

#### C. 边界相邻两窗的最终 reason 不一定相同

[`CONTRACT.md:160`](https://github.com/Strangelight-Merser/osdiag/blob/6ef88410dbfa077d2c5cae0fb59c77d6a7f10c1b/docs/CONTRACT.md#L160) 现在把相邻两窗都描述为 `quality_unavailable`。

当前原 `Decide()` 的实际行为是按先遇到的失败域返回：

- 接收到迁组增量的当前窗可能先返回 `cgroup_unverified`；
- 下一窗继承 collector 边界保护，返回 `quality_unavailable`。

最准确的一句话是：

> cutoff 边界内发生迁组时，相邻两窗均保守拒判；报告原因按首个失败域为 `cgroup_unverified` 或 `quality_unavailable`。

**两窗都安全拒判。这里没有新的成员归属漏洞。**

---

## 九、R7 全部收口项的最终裁定

### 四项 P2

| R7 项目 | R8 裁定 |
|---|---|
| P2-A 历史归档版本口径 | **实质关闭**；矩阵和 SHA 全部成立，修正历史说明笔误即可 |
| P2-B 源码与二进制绑定 | **关闭**；精确源码基线、内嵌 VCS 字段及三份身份记录一致 |
| P2-C 开销脚本与保守解释 | **实质关闭**；数据及门禁成立，补首次运行目录创建 |
| P2-D 文档同步 | **主要数据已关闭**；边界原因码一句仍应精确化 |

### 五项封板收口工作

| R7 建议 | R8 验收 |
|---|---|
| 统一历史归档与派生版本口径 | 已完成 |
| 绑定可重建源码身份 | 已完成本轮约定的身份闭环 |
| 冻结原 JS 反例执行 | 已完成，并证明旧实现会红；补必需案例完整性断言 |
| exact 开销可重跑脚本和验活 | 已完成；补 `mkdir -p build` |
| 保存 migration delta、第三窗恢复门禁 | 已完成，字段、原函数和真实归档一致 |

**当前状态：本轮未确认 P0/P1；剩余 3 组轻量 P2。没有需要重新设计归因引擎、修改内核补丁或追加大型功能的发现。**

---

## 十、严格评分与封板建议

| 评分项 | 满分 | R7 | R8 | 本轮评价 |
|---|---:|---:|---:|---|
| 代码实现 | 30 | 29 | **29** | 归因正确性保持稳定，migration 字段兼容性通过，未出现新核心回退 |
| 设计文档 | 30 | 28.5 | **29** | 历史版本口径与构建身份明显改善，剩余少量事实及原因码措辞 |
| 现场演示答辩 | 20 | 19 | **19** | A/B、ABA、反例评分和恢复链可形成完整演示；现场表现仍需团队承担 |
| 工程规范 | 10 | 9 | **9.5** | 加入真实 VCS 提取、JS 回归和开销门禁，剩余两处脚本／测试完整性缺口 |
| 操作系统教学 | 10 | 9.5 | **9.5** | 同窗拆分、迁组反例、评分反例、恢复验证均已具备可复算材料 |
| **总分** | **100** | **95** | **96** | **可进入功能封板** |

### 明确回答：是否已经达到“可封板冲顶尖一等奖”？

**是，已经达到。**

现在支撑作品竞争力的内容已经连成一条可核验的系统链路：内核事件补足观测能力，采集层证明成员归属并处理质量缺口，归因层进行同窗互斥拆分，fallback 保守拒判，盲测要求真实证据关系，真实 Redis 实验提供故障干预与恢复材料。

建议接下来的工作限定为：

1. **冻结 Go/BPF 核心功能。**
2. **用一个小提交修完上述三组 P2。**
3. 重跑纯 Go 测试、13 项 JS 门禁、90 行当前版本回放及历史矩阵。
4. 将精确版本的静态二进制、校验值和材料整理成最终交付包，随后集中准备演示与答辩。

**不需要为这些收尾项再启动一轮架构扩张，也不需要再采一整套 42 窗 A/B。** 补丁版 x86_64 实机、更多生产服务、更多开销轮次都可以作为后续扩展；它们不应继续阻止当前作品封板。