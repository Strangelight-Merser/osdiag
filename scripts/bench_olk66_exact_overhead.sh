#!/usr/bin/env bash
# Reproducible 4-pair alternating probe-off vs exact-CFS-probe-on overhead check
# on the same patched OLK-6.6 kernel (6.6.0.osdiag), recording per-trial observer
# attach/window proof and binary/source build identity.
set -euo pipefail

out_json="${1:-testdata/evaluation/olk66-exact-overhead-arm64.json}"
cd "$(dirname "$0")/.."
case $(uname -m) in aarch64) arch=arm64;; x86_64) arch=amd64;; *) exit 1;; esac
bin="dist/osdiag-linux-$arch"
[[ -x $bin ]] || { echo "missing $bin" >&2; exit 1; }
[[ $(uname -r) == 6.6.0.osdiag* ]] || { echo "requires patched 6.6.0.osdiag kernel" >&2; exit 1; }
[[ $(stat -fc %T /sys/fs/cgroup) == "cgroup2fs" ]] || { echo "cgroup v2 required" >&2; exit 1; }

mkdir -p build
tmp=$(mktemp -d build/olk66-exact-overhead.XXXXXX)
cg=$(mktemp -d /sys/fs/cgroup/osdiag-ovh.XXXXXX)
target= peer= client= obs=
stop_p() {
    if [[ -n ${1:-} ]]; then
        kill "$1" 2>/dev/null || true
        wait "$1" 2>/dev/null || true
    fi
}
cleanup() {
    stop_p "$obs"; stop_p "$client"; stop_p "$peer"; stop_p "$target"
    for d in "$cg/limited/worker" "$cg/limited" "$cg/peer" "$cg"; do
        [[ -d $d ]] && rmdir "$d" 2>/dev/null || true
    done
    [[ -n ${tmp:-} && -d $tmp ]] && rm -rf "$tmp" || true
}
trap cleanup EXIT

"$bin" doctor > "$tmp/doctor.json"
jq -e '.ok == true and .cfs_throttle == "available"' "$tmp/doctor.json" >/dev/null

echo +cpu > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
echo +cpu > "$cg/cgroup.subtree_control"
mkdir "$cg/limited" "$cg/peer"
echo +cpu > "$cg/limited/cgroup.subtree_control"
mkdir "$cg/limited/worker"
echo "10000 100000" > "$cg/limited/cpu.max"

taskset -c 1 bash -c 'echo $$ > "$1/cgroup.procs"; exec redis-server --bind 127.0.0.1 --save "" --appendonly no --io-threads 1 --port 16379' _ "$cg/limited/worker" > "$tmp/redis.log" 2>&1 &
target=$!
for ((i=0;i<100;i++)); do grep -q 'Ready to accept connections' "$tmp/redis.log" && break; sleep .05; done
taskset -c 1 bash -c 'echo $$ > "$1/cgroup.procs"; while :; do :; done' _ "$cg/peer" &
peer=$!

for trial in 1 2 3 4; do
    for mode in off exact_on; do
        taskset -c 3 env OSDIAG_REDIS_SECONDS=3 python3 scripts/redis_client.py > "$tmp/t${trial}_${mode}.client" &
        client=$!
        until [[ -s "$tmp/t${trial}_${mode}.client" ]]; do kill -0 "$client"; sleep .01; done
        obs_windows=0
        cfs_ok_windows=0
        obs_rc=0
        if [[ $mode == exact_on ]]; then
            taskset -c 0 "$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --no-stack \
                --format jsonl > "$tmp/t${trial}_${mode}.jsonl" &
            obs=$!
            until [[ -s "$tmp/t${trial}_${mode}.jsonl" ]]; do kill -0 "$obs"; sleep .01; done
            kill -USR1 "$client"
            wait "$obs"; obs_rc=$?; obs=
            obs_windows=$(wc -l < "$tmp/t${trial}_${mode}.jsonl")
            cfs_ok_windows=$(jq -s '[.[1:][] | select(any(.data_quality[]; .scope=="cfs_throttle" and .status=="ok" and .lost_events==0 and .map_full==0 and .missing_pair==0 and .late_events==0))] | length' "$tmp/t${trial}_${mode}.jsonl")
            [[ $obs_rc -eq 0 && $obs_windows -eq 4 && $cfs_ok_windows -eq 3 ]] || {
                echo "FAIL trial $trial exact_on observer check (rc=$obs_rc win=$obs_windows cfs_ok=$cfs_ok_windows)" >&2
                exit 1
            }
        else
            sleep 1
            kill -USR1 "$client"
            sleep 3.2
        fi
        kill -TERM "$client" 2>/dev/null || true
        wait "$client" 2>/dev/null || true
        client=
        tail -1 "$tmp/t${trial}_${mode}.client" | jq -c \
            --argjson trial "$trial" --arg mode "$mode" --arg kernel "$(uname -r)" \
            --argjson obs_windows "$obs_windows" --argjson cfs_ok_windows "$cfs_ok_windows" --argjson obs_rc "$obs_rc" \
            '. + {trial:$trial, mode:$mode, kernel:$kernel, observer_windows:$obs_windows, cfs_throttle_ok_windows:$cfs_ok_windows, observer_exit_code:$obs_rc}' \
            > "$tmp/t${trial}_${mode}.json"
    done
done

stop_p "$peer"; peer=
stop_p "$target"; target=
sleep 0.3
bpftool -j prog show | jq -e '[.[] | select((.name // "") | test("^osdiag"))] | length == 0' >/dev/null
bpftool -j map show | jq -e '[.[] | select((.name // "") | test("^(totals|by_tid|pending|history|events|reading|io_quality|w2_|stack_|mapping_|target_cgroups|cfs_open|cfs_quality|cfs_attach_ns|cfs_target_tgid)"))] | length == 0' >/dev/null

binary_hash=$(sha256sum "$bin" | cut -d' ' -f1)
read -r bin_vcs_rev bin_vcs_mod < <(python3 - "$bin" <<'PYVCS'
import re, sys
data = open(sys.argv[1], "rb").read()
rev = re.search(rb"vcs\.revision=([0-9a-f]{40})", data)
mod = re.search(rb"vcs\.modified=(true|false)", data)
print(rev.group(1).decode() if rev else "", mod.group(1).decode() if mod else "")
PYVCS
)
commit=${OSDIAG_GIT_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo "")}
tree=${OSDIAG_GIT_TREE:-$(git rev-parse 'HEAD^{tree}' 2>/dev/null || echo "")}
jq -s --arg bin_sha "$binary_hash" --arg bin_rev "$bin_vcs_rev" --arg bin_mod "$bin_vcs_mod" \
    --arg kernel "$(uname -r)" --arg proc_ver "$(cat /proc/version)" --arg commit "$commit" --arg tree "$tree" \
    --slurpfile doctor "$tmp/doctor.json" \
    '{manifest:{osdiag_bin_sha256:$bin_sha,
                binary_vcs_revision:(if $bin_rev=="" then null else $bin_rev end),
                binary_vcs_modified:(if $bin_mod=="" then null else ($bin_mod=="true") end),
                kernel_release:$kernel, kernel_proc_version:$proc_ver,
                git_commit:$commit, git_tree:(if $tree=="" then null else $tree end),
                doctor_cfs_throttle:$doctor[0].cfs_throttle},
      trials:.}' "$tmp"/t*_*.json > "$out_json"

python3 - "$out_json" <<'PYSTAT'
import json, statistics, sys
d = json.load(open(sys.argv[1]))
rows = d["trials"]
off = [r for r in rows if r["mode"] == "off"]
on = [r for r in rows if r["mode"] == "exact_on"]
req_off, req_on = statistics.mean(r["req_s"] for r in off), statistics.mean(r["req_s"] for r in on)
p99_off, p99_on = statistics.mean(r["p99"] for r in off), statistics.mean(r["p99"] for r in on)
print(f"off      req_s={[r['req_s'] for r in off]} mean={req_off:.1f} | p99={[r['p99'] for r in off]} mean={p99_off:.1f}")
print(f"exact_on req_s={[r['req_s'] for r in on]} mean={req_on:.1f} ({(req_on/req_off-1)*100:+.2f}%) | p99={[r['p99'] for r in on]} mean={p99_on:.1f} ({(p99_on/p99_off-1)*100:+.2f}%)")
PYSTAT
echo "PASS: exact overhead benchmark saved to $out_json (zero osdiag BPF residuals)"
