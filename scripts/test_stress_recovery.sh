#!/usr/bin/env bash
# Run from the Docker host, or pass --inside in the privileged development VM.
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ ${1:-} != --inside ]]; then
    exec docker run --rm --privileged --pid=host --cgroupns=host -v "$PWD:/src" \
        -v /sys/kernel/btf:/sys/kernel/btf:ro osdiag-dev bash scripts/test_stress_recovery.sh --inside
fi
[[ $(uname -mr) == '6.12.76-linuxkit aarch64' ]]
bin=dist/osdiag-linux-arm64
make "$bin"
out=$(mktemp -d)
ids(){ for k in prog map link; do bpftool -j "$k" show | jq -c --arg k "$k" '{($k):[.[].id]|sort}'; done; }
ids > "$out/before"
target= peer=
cleanup(){
    for pid in "$target" "$peer"; do
        if [[ -n $pid ]]; then kill -CONT "$pid" 2>/dev/null || true; kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    done
    rm -rf "$out"
}
trap cleanup EXIT
# Two runnable tasks yielding to one another on one CPU generate real switch events.
taskset -c 2 python3 -c '
import os, signal, sys, time
active = False
def toggle(sig, frame):
    global active
    active = sig == signal.SIGUSR1
for sig in (signal.SIGUSR1, signal.SIGUSR2):
    signal.signal(sig, toggle)
open(sys.argv[1], "w").close()
while True:
    if active: os.sched_yield()
    else: time.sleep(.08)
' "$out/ready" &
target=$!
until [[ -f $out/ready ]]; do kill -0 "$target"; sleep .01; done
taskset -c 2 python3 -c 'import os
while True: os.sched_yield()' &
peer=$!
kill -STOP "$peer"
timeout 40 taskset -c 5 "$bin" observe --tid "$target" --diagnose --format jsonl --windows 9 |
python3 -c '
import gzip, json, os, signal, sys
target = int(sys.argv[1])
peer = int(sys.argv[3])
raw = gzip.open(sys.argv[4], "wt", compresslevel=1)
rows = []
for i, line in enumerate(sys.stdin, 1):
    raw.write(line)
    r = json.loads(line)
    assert r["origin"] == "kernel_run" and r["victim"]["tid"] == target
    q = {s["scope"]: {k:v for k,v in s.items() if k in ("lost_events","missing_pair","late_events","map_full") and v}
         for s in r["data_quality"]}
    q = {k:v for k,v in q.items() if v}
    rows.append(dict(window=r["window"], status=r["status"], cause=r["suspected_cause"], reasons=r["reasons"], errors=q))
    print(i, rows[-1], file=sys.stderr)
    if i == 2:
        os.kill(peer, signal.SIGCONT)
        os.kill(target, signal.SIGUSR1)
    if i == 5:
        os.kill(target, signal.SIGUSR2)
        os.kill(peer, signal.SIGSTOP)
raw.close()
assert len(rows) == 9
def clean(r):
    return not r["errors"] and r["status"] == "attributed" and r["cause"] == "slow_syscall"
assert clean(rows[1])
assert any(r["errors"] and r["status"] == "insufficient_evidence" and r["cause"] is None
           and any(scope != "stack" and any(reason in counters for reason in r["reasons"])
                   for scope,counters in r["errors"].items()) for r in rows[3:5])
assert all(r["status"] == "insufficient_evidence" and r["cause"] is None
           for r in rows if any(s != "stack" for s in r["errors"]))
assert all(clean(r) for r in rows[-2:])
json.dump(rows, open(sys.argv[2], "w"), indent=2)
' "$target" "$out/windows" "$peer" "$out/raw.gz"
for ((i=0;i<40;i++)); do ids > "$out/after"; [[ $(<"$out/before") == "$(<"$out/after")" ]] && break; sleep .05; done
[[ $(<"$out/before") == "$(<"$out/after")" ]]
archive=testdata/recordings/stress_recovery.jsonl.gz
summary=testdata/recordings/stress_recovery.json
gzip -dc "$out/raw.gz" > "$out/observed.jsonl"
"$bin" replay --format jsonl "$out/observed.jsonl" > "$out/replayed.jsonl"
cmp "$out/observed.jsonl" "$out/replayed.jsonl"
observed_sha=$(sha256sum "$out/observed.jsonl")
replayed_sha=$(sha256sum "$out/replayed.jsonl")
jq -n --arg kernel "$(uname -mr)" --slurpfile w "$out/windows" --slurpfile before "$out/before" --slurpfile after "$out/after" \
    --arg observed "${observed_sha%% *}" --arg replayed "${replayed_sha%% *}" \
    '{kernel:$kernel, windows:$w[0], bpf_before:$before,bpf_after:$after,
      replay:{cmp_exit:0, observed_jsonl_sha256:$observed, replayed_jsonl_sha256:$replayed}}' > "$out/summary"
python3 - "$out/summary" <<'PYDOC'
import json, sys
from pathlib import Path

result = json.loads(Path(sys.argv[1]).read_text())
rows = ["| 窗口 | 受损域与非零质量计数 | 判定 |", "|---:|---|---|"]
for i, w in enumerate(result["windows"], 1):
    errors = "，".join(f"{scope}.{k}={v:,}" for scope, counters in w["errors"].items() for k, v in counters.items())
    detail = w["cause"] or "，".join(w["reasons"])
    rows.append(f"| {i} | {errors or '无'} | `{w['status']} / {detail}` |")
sha = result["replay"]["observed_jsonl_sha256"]
rows += ["", f"解压现场录制后执行 `osdiag replay --format jsonl`，`cmp` 返回 0。两份 JSONL 的 SHA-256 均为 `{sha}`。"]
doc = Path("docs/stress-recovery.md")
start, end = "<!-- stress-result:start -->", "<!-- stress-result:end -->"
before, block = doc.read_text().split(start)
_, after = block.split(end)
doc.write_text(before + start + "\n" + "\n".join(rows) + "\n" + end + after)
PYDOC
cp "$out/raw.gz" "$archive"
cp "$out/summary" "$summary"
echo "PASS: live pressure, refusal, recovery, BPF cleanup and byte-identical replay (${observed_sha%% *})"
