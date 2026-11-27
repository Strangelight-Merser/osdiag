# osdiag v1.0 RC（`990b2d3`）对抗性审计报告与 v2.0 整改清单

> 审计日期：2026-11-27 · 审计对象：`main@990b2d3` · 目标对齐：2026 华东区域赛“操作系统应用开发赛道”冲一等奖

## P0（影响现场答辩或核心主张，必须立即解决）
1. **外部通用进程无法直出根因报告**：当前 `observe` 只输出原始窗口，不调用 `Decide`，且 `Decide` 强依赖 `lab:request` 业务请求边界与基线 P99。
   - **整改**：增加 `observe --pid P [--tid T] --diagnose [--format text|jsonl] [--save file]` 通用窗口诊断模式，复用 `Facts`/`Report` 与 `replay` 离线重算；明确区分“业务请求 P99 归因”与“线程级等待归因”两类口径。
2. **`doctor` 未验证产品 CO-RE 实际对象与全部必需 hook**：当前 `doctor` 只加载 2 指令空程序，漏检 `sched_wakeup_new`、`sched_migrate_task`、`block_bio_queue`、`block_rq_requeue`、`mm_vmscan_memcg_reclaim_*`。
   - **整改**：让 `doctor` 直接加载产品 CO-RE 对象并按基础/定向两档 dry-run 挂载验证；明确列出 ARM64 6.12 实测与待队友 x86_64 openEuler 6.6 实测边界。
3. **`./labs/run io` 在干净检出报 `Permission denied`**：`scripts/test_cpu_io_e2e.sh` 缺少可执行位，且权限/cgroup 前置检查不足。
   - **整改**：提交可执行位、在 `labs/run` 中显式使用 `bash` 调用，并把权限/CPU/cgroup 前置检查移到创建 loop 之前。

## P1（导致错判、静默漏测或演示失分，v2.0 全部修复）
1. **信号打断睡眠时 `sched_switch` 状态误判**：openEuler 6.6 中 pending signal 会改回 `prev->__state = TASK_RUNNING` 但 tracepoint 仍传旧 `prev_state`；修复 `bpf/sched.bpf.c` 优先核对任务实际是否仍 runnable。
2. **`reclaim` 施压与监听路径不匹配**：`memory.high` 触发 `mm_vmscan_memcg_reclaim_begin/end` 而非全局 `direct_reclaim`；同时挂载两组回收探针并区分来源，在容器真内核补齐真实的 `testdata/recordings/reclaim.json`。
3. **数据质量口径不一致**：`Facts()` 读累计值而非窗口差分、`observe --tid` 漏报 `IoQuality`；统一窗口差分质量读取函数。
4. **块字段静默吞错与未知 syscall 丢弃**：关键块所有权字段改用可检错读取并计 `block read_err`；未知原生 syscall 保留 `syscall:#<nr>`。
5. **TID 复用生命周期隐患**：记录目标启动身份（`/proc/<tid>/stat` starttime + TGID），目标退出时结束观测并报告 `target_exited`。
6. **独立 syscall 耗时未始终扣除同核 runnable 重叠**：`Decide` 中无论 CPU 链是否单独达 50% 门槛，均先从 syscall 区间剔除已证实的同核 runnable 重叠，并补回归测试。
7. **调用栈未符号化且未在网页展示；计数指标混入耗时轨**：采集时通过 `/proc/kallsyms` + `/proc/<pid>/maps` + `debug/elf`（含 `maps.offset` 与 `PT_LOAD` 换算）解析符号并随录制保存（十六进制字符串防 JS 精度损失）；前端新增调用栈面板，syscall 与 futex 分轨，`page_fault_count` 仅作计数展示。
8. **盲测真值依赖文件名推断且未实现 50/50 计分**：改用独立真值映射，前端揭晓时按“原因判断 50% + 证据命中 50%”明确计分。
9. **网页外部录制 HTML 注入风险**：全面替换 `innerHTML` 拼接外部 JSON 字段为安全 DOM API / `textContent`。
10. **开销基准未单独隔离“采栈本身”增量**：增加同 TID、同探针、关闭采栈的 `targeted_no_stack` 对照档，并在文档表头写明 observer CPU 口径。

## P2（工程精益化）
- `Makefile` 将 `internal/web/index.html` 纳入构建依赖，并对 `readelf -h` 的 `Machine` 字段做精确架构断言。
- `Decide` 统一基线合法性校验（至少 100 样本、基线窗不与判定窗重叠）。
- 修正 `docs/DESIGN.md` 中对 `bpftool` 清理范围与各场景实测边界的精确措辞。
