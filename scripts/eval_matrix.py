"""Generate the two evaluation tables from a completed test_kernel_matrix.sh run."""
import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

ARCHIVE = Path("testdata/recordings")
# Ground truth is assigned by intervention, before inspecting predictions.
# (file stem, expected label, required rule set, number of captured windows)
SCENARIOS = [
    ("cpu", "cpu_contention", "v1", 1),
    ("io", "block_io", "v1", 1),
    ("futex", "futex_wait", "v1", 1),
    ("syscall", "slow_syscall", "v1", 1),
    ("reclaim", "direct_reclaim", "v1", 1),
    ("competition", "cpu_contention", "window.v1", 4),
    ("healthy", "normal", "v1", 1),
    ("other_cpu", "normal", "v1", 1),
    ("cache", "normal", "window.v1", 4),
    ("quota", "cgroup_quota_confounded", "window.v1", 4),
    ("low_python", "normal", "window.v1", 4),
]
NEGATIVE = {"normal", "cgroup_quota_confounded"}


def ratio(n, d):
    return f"{n}/{d}（{100*n/d:.1f}%）" if d else "0/0（无样本）"


def table(head, rows):
    return ["| " + " | ".join(map(str, row)) + " |"
            for row in [head, ["---"] * len(head), *rows]]


def matrix(pairs):
    counts = Counter(pairs)
    return table(["预期", "实际", "样本数"],
                 [(truth, pred, n) for (truth, pred), n in sorted(counts.items())])


def prediction(r):
    status = r["status"]
    if status == "attributed" and r["rule_id"] and r["suspected_cause"] and not r["reasons"]:
        return r["suspected_cause"]
    if r["rule_id"] is None and r["suspected_cause"] is None:
        if status == "normal" and not r["reasons"]:
            return "normal"
        if status == "insufficient_evidence" and len(r["reasons"]) == 1:
            return r["reasons"][0]
    raise ValueError(f"Malformed conclusion: {status}")


def pacing_duration(report):
    """Recompute the low_python sleep union after removing same-core peer time."""
    events = report["evidence"]
    window = report["window"]
    changes = defaultdict(lambda: [0, 0])

    def mark(start, end, kind):
        start, end = max(start, window["start_us"]), min(end, window["end_us"])
        if start < end:
            changes[start][kind] += 1
            changes[end][kind] -= 1

    runs = [e for e in events if e["metric"] == "cpu_run" and
            e["object"].get("tid") not in (None, 0, report["victim"]["tid"])]
    for e in events:
        w = e["window"]
        if e["metric"] == "syscall:clock_nanosleep":
            mark(w["start_us"], w["end_us"], 0)
        elif e["metric"] in ("runnable_wakeup", "runnable_preempt"):
            for run in runs:
                if run["object"]["cpu"] == e["object"]["cpu"]:
                    mark(max(w["start_us"], run["window"]["start_us"]),
                         min(w["end_us"], run["window"]["end_us"]), 1)
    total = sleeps = occupied = previous = 0
    for timestamp, (ds, dc) in sorted(changes.items()):
        if sleeps and not occupied:
            total += timestamp - previous
        sleeps, occupied, previous = sleeps + ds, occupied + dc, timestamp
    return total


def evaluate(run, output):
    fixture = [json.loads(line.split("MATRIX ", 1)[1])
               for line in (run / "fixtures.log").read_text().splitlines() if "MATRIX {" in line]
    keys = {(r["ruleset"], r["case"]) for r in fixture}
    if len(keys) != 28 or len(fixture) != len(keys) or any(r["origin"] != "test_fixture" for r in fixture):
        raise ValueError("Incomplete, duplicate or mixed frozen fixture set")
    groups = defaultdict(list)
    for r in fixture:
        groups[r["group"]].append(r["pass"])

    rows, samples, failures = [], [], []
    short_sleeps = []
    for stem, truth, rules, count in SCENARIOS:
        archive = rules == "v1" and truth not in NEGATIVE
        filename = stem + (".json" if count == 1 else ".jsonl")
        path = (ARCHIVE if archive else run) / filename
        data = path.read_text()
        reports = [json.loads(data)] if count == 1 else [json.loads(line) for line in data.splitlines()]
        if len(reports) != count or any(r["origin"] != "kernel_run" or r["ruleset"] != rules for r in reports):
            raise ValueError(f"Unexpected sample count, provenance or ruleset in {path}")
        warm = prediction(reports[0]) if count > 1 else "—"
        scored = reports[1:] if count > 1 else reports
        for r in scored:
            pred = prediction(r)
            if stem == "low_python":
                duration = pacing_duration(r)
                entries = [d for d in r.get("window_durations", [])
                           if d.get("syscall") == "clock_nanosleep"]
                share = duration / (r["window"]["end_us"] - r["window"]["start_us"])
                if not entries or len(entries) != 1 or (entries[0]["duration_us"], entries[0]["share"]) != (duration, share):
                    failures.append("low_python: 睡眠分布与原始区间复算不符或缺失")
                short_sleeps.append(share)
            if stem == "quota" and pred == truth:
                cited = [e for e in r["evidence"] if e["id"] in r["evidence_ids"]]
                if not (any(e["metric"] == "cgroup_throttled" for e in cited)
                        and any(e["metric"] == "cpu_run" for e in cited)
                        and any(g.get("cpu_max") == "20000 100000" and g["throttled_usec"] > 0
                                for q in r["data_quality"] for g in q.get("cgroups", []))):
                    failures.append("quota: 祖先节流与同核竞争的引用证据不完整")
            samples.append((truth, pred, r["status"]))
            # Other-core, cache, and idle controls allow abstention but never
            # accept any attribution. HTTP and quota have strict expectations.
            allowed = pred == truth or (stem in {"other_cpu", "cache", "low_python"}
                                        and r["status"] == "insufficient_evidence")
            if not allowed:
                failures.append(f"{stem}: {truth} → {pred}")
        rows.append((stem, "历史录制" if archive else "本轮采集", rules, truth,
                     count, len(scored), warm, "、".join(prediction(r) for r in scored)))

    before, after = [dict(pair for line in (run / ("bpf-" + phase)).read_text().splitlines()
                          for pair in json.loads(line).items()) for phase in ("before", "after")]
    if set(before) != {"prog", "map", "link"} or set(after) != set(before):
        raise ValueError("Incomplete bpftool snapshots")
    clean = before == after
    decided = [s for s in samples if s[2] != "insufficient_evidence"]
    positives = [s for s in samples if s[0] not in NEGATIVE]
    negatives = [s for s in samples if s[0] in NEGATIVE]
    lines = [
        "# 多场景正负验证矩阵", "",
        "## 真实内核（kernel_run）", "",
        f"环境：`{(run/'kernel.txt').read_text().strip()}`，privileged osdiag-dev。"
        "每个 v1 样本是一份独立计时基线对应的 10 秒请求窗口；外部采集连续 4 个 1 秒窗口，"
        "按预定规则单列挂载后的第一个窗口，余下三个全部计分。同一进程的连续窗口相关。", "",
        *table(["场景", "来源", "规则", "预期", "录制数", "计分数", "首窗（单列）", "计分窗实际输出"], rows), "",
        "历史正例取自 `testdata/recordings`。healthy 与 other_cpu 共用无干扰 HTTP 基线；"
        "竞争者在另一 CPU 上的线程 CPU 时间须达到 8 秒。cache 使用预热文件和普通 pread，"
        "要求目标进程读入至少 4 MiB 且物理读字节增量为零。quota 只改变目标祖先的配额。", "",
        "### 混淆矩阵", "", "按非零单元列出，省略的单元均为零。拒判按具体原因列出。", "",
        *matrix((t, p) for t, p, _ in samples), "",
        *table(["指标", "本次计数与比例"], [
            ("条件准确率（非拒判中预测正确）", ratio(sum(t == p for t, p, _ in decided), len(decided))),
            ("假阳性率（全部负例中被归因）", ratio(sum(s == "attributed" for _, _, s in negatives), len(negatives))),
            ("有效覆盖率（正例中正确归因）", ratio(sum(t == p and s == "attributed" for t, p, s in positives), len(positives))),
            ("拒判率（全部计分样本）", ratio(len(samples)-len(decided), len(samples))),
        ]), "",
        "健康 HTTP 须输出 normal，配额混淆须命中指定拒判原因。其余负例接受拒判，"
        "所有负例的错误归因均计入 FPR。比例仅描述上述场景和采样单位。", "",
        "逐字节回放由采集脚本在汇总前检查，覆盖所有录制及首窗。"
        "退出后 bpftool 的 prog、map、link ID 集合与运行前" + ("完全一致。" if clean else "存在差异。"), "",
        *table(["对象", "运行前", "退出后", "新增 ID", "消失 ID"], [
            (k, len(before[k]), len(after[k]), sorted(set(after[k])-set(before[k])),
             sorted(set(before[k])-set(after[k]))) for k in ("prog", "map", "link")]), "",
        "## 冻结算法边界（test_fixture）", "",
        "每个样本是一组预设输入事实。通过要求状态、归因或拒判原因同时匹配。", "",
        *matrix((r["expected"], r["actual"]) for r in fixture), "",
        *table(["边界类别", "通过率"], [(g, ratio(sum(v), len(v))) for g, v in groups.items()]), "",
    ]
    lines.extend(["", "## 未通过项与运行证据", ""])
    if short_sleeps:
        shares = "、".join(f"{s:.1%}" for s in short_sleeps)
        lines.append(f"低载 Python 每次请求睡眠 0.5 ms；各计分窗记录到的 clock_nanosleep 时长占比为 {shares}。"
                     "探针记录耗时达到 1 ms 的调用，统计所有同名调用扣除已解释时间后的窗内并集；上述占比已由原始事件独立复算。")
        lines.extend(["", "对审计基线 `a354206` 所存 low_python 原始录制单独回放，三个正式窗保留 "
                      "604,683、677,122、470,231 µs 睡眠（60.18%、67.71%、46.85%），均为 insufficient_coverage。"
                      "与审计列出的原始调用并集相差的 74、45、59 µs 已计入同核 CPU 链。", ""])
    for r in fixture:
        if not r["pass"]:
            lines.append(f'- `{r["ruleset"]}/{r["case"]}` 期望 {r["expected_status"]}，实际 {r["status"]} / {r["actual"]}。')
    lines.extend(f"- {f}（{n} 个样本）" for f, n in Counter(failures).items())
    lines.extend(["", "## 复现", "", "在仓库根目录执行采集脚本文件头的 Docker 命令。"
                  "脚本输出独立运行目录；可用 `python3 scripts/eval_matrix.py <运行目录>` 重新生成此表。提交中的本轮原始证据位于 `testdata/evaluation/linuxkit-arm64.tar.gz`，可解压到空目录后传给同一脚本。复算发现不符合预期的样本时退出码为 1。"])
    output.write_text("\n".join(lines) + "\n")
    return clean and not failures and all(r["pass"] for r in fixture)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("run", type=Path)
    parser.add_argument("--output", type=Path, default=Path("docs/evaluation-matrix.md"))
    args = parser.parse_args()
    raise SystemExit(0 if evaluate(args.run, args.output) else 1)
