# 原生 openEuler 24.03 LTS（Linux 6.6）双架构真机验收报告

本报告记录对预编译静态单二进制 `dist/osdiag-linux-arm64` 与 `dist/osdiag-linux-amd64` 在**原生 openEuler 24.03 LTS（内核 `6.6.0-28.0.0.34.oe2403`）**双架构环境下的零编译依赖实机验收结果。两台目标机均**未安装 Go、Clang、Make 或 Docker**。

## 一、双架构环境与二进制指纹

| 项目 | ARM64（`aarch64`） | x86_64（`amd64`） |
|---|---|---|
| 操作系统 | `openEuler 24.03 (LTS)` | `openEuler 24.03 (LTS)` |
| 内核版本 | `6.6.0-28.0.0.34.oe2403.aarch64` | `6.6.0-28.0.0.34.oe2403.x86_64` |
| 运行载体 | Apple `Virtualization.framework`（HVF 硬件虚拟化，4 vCPU / 4 GiB） | QEMU `q35`（`tcg,thread=multi`，4 vCPU / 3 GiB） |
| 原生 BTF | `/sys/kernel/btf/vmlinux`（4.7 MiB） | `/sys/kernel/btf/vmlinux`（4.8 MiB） |
| cgroup 层级 | 统一 `cgroup2fs`（`systemd.unified_cgroup_hierarchy=1`） | 统一 `cgroup2fs`（`systemd.unified_cgroup_hierarchy=1`） |
| 目标机 Go / Clang | `none` / `none` | `none` / `none` |
| 基础 6 项二进制 SHA-256（`82bc54e`） | `669464d7f12b6ad0947505ee6a098995f04f7b35f46856102250ddedd646948e`（9,703,557 B） | `e91e7b62ae556ffab6a16252ccb5a89209bd32244f41c8c6ebf407a010465571`（10,130,570 B） |
| 三类事件链二进制 SHA-256（`c3266b8`） | `4b7662abd11d061ac0a4f3771614d8e9774734a31fa41154044752751c7a0b6e` | `c92d8a0630b757bb34fc734069d7ea38bd9985b0b083d4a1c47cab0145d51f21` |
| 原始证据包 | [openeuler66-arm64-evidence.tar.gz](../testdata/evaluation/openeuler66-arm64-evidence.tar.gz) · [chains](../testdata/evaluation/openeuler66-arm64-chains.tar.gz) | [openeuler66-amd64-evidence.tar.gz](../testdata/evaluation/openeuler66-amd64-evidence.tar.gz) · [chains](../testdata/evaluation/openeuler66-amd64-chains.tar.gz) |

## 二、6 项真机验收逐项结果

两架构均执行同一验收脚本 [verify_native_openeuler.sh](../scripts/verify_native_openeuler.sh)：

| 验收项 | ARM64（6.6.0-28.0.0.34.oe2403.aarch64） | x86_64（6.6.0-28.0.0.34.oe2403.x86_64） | 实测细节 |
|---|---|---|---|
| `doctor` | **PASS** | **PASS** | 14 个 tracepoint 全为 `true`，`bpf_load_unload: "ok"`，`dry_run_attach: {"basic":"ok","targeted":"ok"}` |
| `smoke` | **PASS** | **PASS** | 静态 ELF 零动态库校验 + 实时 `observe` + `SIGTERM` 干净退出 |
| `replay_archived` | **PASS** | **PASS** | 仓库全部 7 份历史录制（5 份 `v1` JSON + 2 份 `window.v1` JSONL）逐字节一致复算 |
| `external_live` | **PASS** | **PASS** | 未修改 Python 80ms 休眠进程：3/3 窗命中 `syscall.slow.v1`（`clock_nanosleep`）+ `process_overview` + `target_exited` + 现场/落盘/回放逐字节一致 |
| `cgroup_quota` | **PASS** | **PASS** | 同核竞争无配额 **3/3 `attributed / cpu_contention`**；施加祖先 `cpu.max=20000 100000` 后 **3/3 `insufficient_evidence / cgroup_quota_confounded`**；8 窗回放逐字节一致 |
| `bpf_cleanup` | **PASS** | **PASS** | 退出前后 `bpftool prog/link/map` 过滤后精简快照确认无任何 `osdiag` 对象残留，且 `links`/`maps` 恢复基线（注：amd64 退出期间宿主原有 2 个 systemd program 自然卸载，无新增或 `osdiag` 残留） |

## 三、五类事件链补全实测：`futex`、`block_io`、`direct_reclaim` 正负例（[verify_native_openeuler_chains.sh](../scripts/verify_native_openeuler_chains.sh)）

为补全目标 6.6 内核上的五类完整事件链现场证据（无 Go、无 Clang，仅用静态 `osdiag` + Python3 stdlib），在同一双架构原生 openEuler 24.03 LTS（`cgroup2fs`）上补跑三类正负例，每份录制均通过 `osdiag replay --format jsonl` 逐字节核验，并同时保存**未过滤原始**与**过滤后精简**两份 `bpftool` 快照：

| 事件链 | ARM64（`6.6.0-28.0.0.34.oe2403.aarch64`） | x86_64（`6.6.0-28.0.0.34.oe2403.x86_64`） | 原始证据包 |
|---|---|---|---|
| `futex` 正例 / EAGAIN 负例 | 正例 **3/3 `attributed / futex_wait`**（8 事件/窗）；负例 **0/3 误报**（0 事件） | 正例 **3/3 `attributed / futex_wait`**（8 事件/窗）；负例 **0/3 误报**（0 事件） | [openeuler66-arm64-chains.tar.gz](../testdata/evaluation/openeuler66-arm64-chains.tar.gz) |
| `block_io` 正例 / 热页缓存负例 | 正例 **3/3 `attributed / block_io`**（`pread64`+`block_sync_issue_complete` 8/8、8/8、8/8）；热缓存负例 **0/3 误报**（0 块请求） | 正例 **3/3 `attributed / block_io`**（8/8、10/10、6/6）；热缓存负例 **0/3 误报**（0 块请求） | [openeuler66-amd64-chains.tar.gz](../testdata/evaluation/openeuler66-amd64-chains.tar.gz) |
| `direct_reclaim` 正例 / 无压负例 | 正例真实捕获 **1,852 / 1,626 / 1,625** 条 `direct_reclaim`（单次快回收总占比低于 `window.v1` 20% 门槛，诚实返回 `insufficient_coverage`）；无压负例 **0 / 0 / 0** 条、**0/3 误报** | 正例真实捕获 **757 / 898 / 810** 条 `direct_reclaim`；无压负例 **0 / 0 / 0** 条、**0/3 误报** | 同上（含原始与过滤后 `bpftool` 快照，`osdiag` 零残留） |

## 四、openEuler 24.03 原生镜像实测注记

1. **cgroup 层级**：openEuler 24.03 LTS 官方默认虚拟机镜像默认以 hybrid（cgroup v1/v2 混合）模式启动；`doctor`、`smoke`、`replay` 与 `external_live` 在默认模式下即可运行，如需启用 cgroup v2 `cpu.max` 配额混淆门控与 `cgroup_quota` 验收，需在内核启动参数中添加 `systemd.unified_cgroup_hierarchy=1`（ARM64 可用 `grubby`，BIOS x86_64 需更新 `/etc/default/grub` 并执行 `grub2-mkconfig -o /boot/grub2/grub.cfg`）。
2. **`bpftool 7.2` 瞬态对象**：在 Linux 6.6 上调用 `bpftool -j map show` 时，`bpftool` 自身会瞬态创建并释放 `pid_iter.*` 与 `libbpf_global` / `libbpf_det_bind` 探针 map；验收脚本已显式记录前后完整 JSON 快照供第三方复核，并验证退出后不存在任何 `osdiag` 残留对象。
3. **验证边界说明**：两台原生 openEuler 6.6 均完成了核心 CO-RE 加载、挂载、采集、外部进程诊断、cgroup v2 配额对照、离线回放与退出零残留闭环；全量 16 窗性能开销基准与 Redis 6 阶段干预仍在 ARM64 LinuxKit 6.12.76（4 档开销与压测受虚拟机软件仿真计时影响，x86_64 TCG 不用于性能压测）。
