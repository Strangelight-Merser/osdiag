# osdiag 项目协作规范（AGENTS.md）

## 1. 项目定位与目标
- **赛事**：2026 年全国大学生计算机系统能力大赛·操作系统设计赛·华东区域赛（操作系统应用开发赛道，报名与提交截止 **2026-12-24**）。
- **作品**：`osdiag` —— 基于 eBPF 的 openEuler 系统异常观测与根因定位工具（含 OS 教学实验包）。
- **核心评分对齐**：代码实现 30% / 设计文档 30% / 现场演示答辩 20% / 工程规范 10% / 有助于操作系统教学 10%。

## 2. 技术约束（禁止过度工程）
- **技术栈**：C eBPF CO-RE + Go（仅依赖 `cilium/ebpf` 与 Go 标准库，不引入数据库、外部 Web 框架或重型前端构建链）。
- **交付形态**：`linux/arm64` 与 `linux/amd64` 两个独立静态/单二进制可执行文件，目标 openEuler 机器免装 Go/Clang/Python。
- **四层边界**：
  - `bpf/`：C eBPF 探针，热路径只在内核做有界 map 聚合与时间戳配对。
  - `internal/collect/`：Go 加载探针、每秒拉取聚合窗口、异常触发短时采栈、记录数据质量（漏事件/map 满/配对缺失）。
  - `internal/diagnose/`：纯 Go 确定性归因规则与单一事实来源 JSON（`window`、`victim`、`suspected_cause`、`rule_id`、`evidence[]`、`data_quality`）；离线回放与实时采集走同一代码路径。
  - `cmd/osdiag/` & `labs/`：CLI（`doctor` / `observe` / `replay` / `serve`）、内嵌单页 HTML、3 个可复现 OS 教学实验（`cpu` / `io` / `blind`）。
- **AI/LLM 边界**：可选 LLM 解释层仅输入已锁定的 JSON 证据生成可读说明，严禁参与根因判定。

## 3. 验收与防造假
- 所有内核探针、根因准确率和开销数据必须来自真实 Linux 内核运行结果；手工测试样例必须显式标注为测试数据。
- 每次提交必须包含清晰英文/中文 commit message；凡由 AI 辅助生成或修改的代码，须在 commit body 中按华东赛《章程》要求注明 `AI-Assisted-By: <Tool/Model>` 及人工/实测核验内容，便于汇总至设计文档与答辩 PPT 的 AI 披露章节。
