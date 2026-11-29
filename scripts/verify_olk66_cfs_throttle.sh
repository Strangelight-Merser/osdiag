#!/usr/bin/env bash
# Native openEuler 6.6 A/B verification for OLK-6.6 CFS bandwidth throttle tracepoints.
# Runs the exact same unmodified Redis 7.2 + osdiag static binary on both stock and patched kernels.
set -euo pipefail

mode="${1:-auto}" # stock | patched | auto
out="${2:-}"

cd "$(dirname "$0")/.."
case $(uname -m) in
    aarch64) arch=arm64 ;;
    x86_64)  arch=amd64 ;;
    *) echo "unsupported arch: $(uname -m)" >&2; exit 1 ;;
esac
bin="dist/osdiag-linux-$arch"
[[ -x $bin ]] || { echo "missing static binary: $bin" >&2; exit 1; }
command -v redis-server >/dev/null || { echo "missing redis-server" >&2; exit 1; }
command -v bpftool >/dev/null || { echo "missing bpftool" >&2; exit 1; }
command -v jq >/dev/null || { echo "missing jq" >&2; exit 1; }
command -v python3 >/dev/null || { echo "missing python3" >&2; exit 1; }
[[ $(stat -fc %T /sys/fs/cgroup) == "cgroup2fs" ]] || { echo "cgroup v2 required" >&2; exit 1; }

if [[ -z $out ]]; then
    mkdir -p build
    out=$(mktemp -d "build/olk66-cfs-$arch.XXXXXX")
else
    mkdir -p "$out"
fi
echo "Run directory: $out"

uname -a > "$out/uname.txt"
cat /etc/os-release > "$out/os-release.txt"
redis-server --version > "$out/redis-version.txt"

digest() { sha256sum "$1" | cut -d' ' -f1; }
release=$(uname -r)
image_hash= config_hash=
if [[ -r /boot/vmlinuz-$release ]]; then image_hash=$(digest "/boot/vmlinuz-$release"); fi
if [[ -r /boot/config-$release ]]; then config_hash=$(digest "/boot/config-$release"); fi
binary_hash=$(digest "$bin")
patch_hash=$(digest kernel/patches/0001-sched-fair-add-cfs-bandwidth-throttle-tracepoints.patch)
commit=${OSDIAG_GIT_COMMIT:-$(git rev-parse HEAD 2>/dev/null || echo "")}
tree=${OSDIAG_GIT_TREE:-$(git rev-parse 'HEAD^{tree}' 2>/dev/null || echo "")}
if [[ -n ${OSDIAG_GIT_DIRTY:-} ]]; then
    dirty=$OSDIAG_GIT_DIRTY
elif git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    [[ -z $(git status --porcelain --untracked-files=no) ]] && dirty=false || dirty=true
else
    dirty=null
fi
# Extract Go embedded VCS metadata directly from the static ELF binary (no Go toolchain required on target).
read -r bin_vcs_rev bin_vcs_mod < <(python3 - "$bin" <<'PYVCS'
import re, sys
data = open(sys.argv[1], "rb").read()
rev = re.search(rb"vcs\.revision=([0-9a-f]{40})", data)
mod = re.search(rb"vcs\.modified=(true|false)", data)
print(rev.group(1).decode() if rev else "", mod.group(1).decode() if mod else "")
PYVCS
)
jq -n --arg binary "$binary_hash" --arg release "$release" --arg version "$(cat /proc/version)" \
    --arg image "$image_hash" --arg config "$config_hash" --arg patch "$patch_hash" \
    --arg commit "$commit" --arg tree "$tree" --argjson dirty "$dirty" \
    --arg bin_rev "$bin_vcs_rev" --arg bin_mod "$bin_vcs_mod" \
    '{osdiag_bin_sha256:$binary,
      binary_vcs_revision:(if $bin_rev=="" then null else $bin_rev end),
      binary_vcs_modified:(if $bin_mod=="" then null else ($bin_mod=="true") end),
      kernel_release:$release, kernel_proc_version:$version,
      kernel_image_sha256:(if $image=="" then null else $image end),
      kernel_config_sha256:(if $config=="" then null else $config end),
      patch_sha256:$patch, baseline_source_tag:"6.6.0-28.0.0.34.oe2403",
      git_commit:$commit, git_tree:(if $tree=="" then null else $tree end), git_dirty:$dirty}' > "$out/manifest.json"

# 1. Doctor + tracefs capability check
"$bin" doctor > "$out/doctor.json"
cfs_mode=$(jq -r '.cfs_throttle' "$out/doctor.json")
jq -e '.ok == true' "$out/doctor.json" >/dev/null
echo "kernel=$(uname -r) cfs_throttle=$cfs_mode"

if [[ $mode == "auto" ]]; then
    if [[ $cfs_mode == "available" ]]; then mode="patched"; else mode="stock"; fi
fi
if [[ $mode == "patched" ]]; then
    [[ $cfs_mode == "available" ]] || { echo "FAIL: expected cfs_throttle=available on patched kernel, got $cfs_mode" >&2; exit 1; }
    for ev in sched_cfs_throttle sched_cfs_unthrottle; do
        f="/sys/kernel/tracing/events/sched/$ev/format"
        [[ -r $f ]] || { echo "FAIL: missing tracefs format $f" >&2; exit 1; }
        cp "$f" "$out/$ev.format"
    done
else
    [[ $cfs_mode == "fallback" ]] || { echo "FAIL: expected cfs_throttle=fallback on stock kernel, got $cfs_mode" >&2; exit 1; }
fi

# 2. BPF snapshot helper (raw + osdiag-filtered)
snap_bpf() {
    local prefix="$1"
    for kind in prog map link; do
        bpftool -j "$kind" show > "${prefix}.${kind}.raw.json"
        if [[ $kind == "prog" ]]; then
            jq -c '[.[] | select((.name // "") | test("^osdiag"))] | sort_by(.id)' "${prefix}.${kind}.raw.json" > "${prefix}.${kind}.osdiag.json"
        elif [[ $kind == "map" ]]; then
            jq -c '[.[] | select((.name // "") | test("^(totals|by_tid|pending|history|events|reading|io_quality|w2_|stack_|mapping_|target_cgroups|cfs_open|cfs_quality|cfs_attach_ns|cfs_target_tgid)"))] | sort_by(.id)' "${prefix}.${kind}.raw.json" > "${prefix}.${kind}.osdiag.json"
        else
            jq -c '[.[] | select(.prog_id != null)] | length' "${prefix}.${kind}.raw.json" > "${prefix}.${kind}.osdiag.json"
        fi
    done
}

snap_bpf "$out/bpf_before"

# 3. Setup cgroup v2 hierarchy (ancestor quota + leaf worker)
cg=$(mktemp -d /sys/fs/cgroup/osdiag-olk66.XXXXXX)
target= peer= client= observer=
stop_pid() { if [[ -n ${1:-} ]]; then kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; fi; }
cleanup() {
    local rc=$?
    stop_pid "$observer"; stop_pid "$client"; stop_pid "$peer"; stop_pid "$target"
    for dir in "$cg/limited/worker" "$cg/limited" "$cg/peer" "$cg"; do
        [[ -d $dir ]] && rmdir "$dir" 2>/dev/null || true
    done
    printf '%s\n' "$rc" > "$out/exit-status"
}
trap cleanup EXIT

echo +cpu > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
echo +cpu > "$cg/cgroup.subtree_control"
mkdir "$cg/limited" "$cg/peer"
echo +cpu > "$cg/limited/cgroup.subtree_control"
mkdir "$cg/limited/worker"

# 4-vCPU pin layout (0: observer, 1: redis + same-core peer, 2: off-core peer, 3: client)
cpu=1
other=2
client_cpu=3
obs_cpu=0

taskset -c "$cpu" bash -c 'echo $$ > "$1/cgroup.procs"; exec redis-server --bind 127.0.0.1 --save "" --appendonly no --io-threads 1 --port 16379' _ "$cg/limited/worker" > "$out/redis.log" 2>&1 &
target=$!
for ((i=0;i<100;i++)); do grep -q 'Ready to accept connections' "$out/redis.log" && break; sleep .05; done
grep -q 'Ready to accept connections' "$out/redis.log" || { cat "$out/redis.log"; exit 1; }

taskset -c "$cpu" bash -c 'echo $$ > "$1/cgroup.procs"; while :; do :; done' _ "$cg/peer" &
peer=$!

# 5 stages:
# A_pure_cpu           : max quota + same-core peer (pure CPU contention)
# B_pure_quota25       : 25% ancestor quota + off-core peer (pure CFS throttle -> stock insufficient coverage vs patched exact cgroup_throttle)
# C_mixed_quota10_both : 10% ancestor quota + same-core peer (both >20% -> stock blind cpu_contention vs patched exact split!)
# D_mixed_quota5_heavy : 5% ancestor quota + same-core peer (heavy quota + peer -> stock 3/3 cpu_contention without second chain vs patched exact split!)
# E_relax_quota        : max quota + same-core peer (causal recovery -> 0 us throttle, cpu_contention)
rm -f "$out/all.jsonl"
for stage in A_pure_cpu B_pure_quota25 C_mixed_quota10_both D_mixed_quota5_heavy E_relax_quota; do
    case $stage in
        A_pure_cpu)           taskset -pc "$cpu"   "$peer" >/dev/null; quota="max 100000";   pweight=100; nwin=4 ;;
        B_pure_quota25)       taskset -pc "$other" "$peer" >/dev/null; quota="25000 100000"; pweight=100; nwin=5 ;;
        C_mixed_quota10_both) taskset -pc "$cpu"   "$peer" >/dev/null; quota="10000 100000"; pweight=100; nwin=4 ;;
        D_mixed_quota5_heavy) taskset -pc "$cpu"   "$peer" >/dev/null; quota="5000 100000";  pweight=100; nwin=4 ;;
        E_relax_quota)        taskset -pc "$cpu"   "$peer" >/dev/null; quota="max 100000";   pweight=100; nwin=4 ;;
    esac
    echo "$quota" > "$cg/limited/cpu.max"
    echo "$pweight" > "$cg/peer/cpu.weight"
    [[ $(cat "$cg/limited/worker/cpu.max") == "max 100000" ]]

    OSDIAG_REDIS_SECONDS=$((nwin - 1)) taskset -c "$client_cpu" python3 scripts/redis_client.py > "$out/$stage.client" &
    client=$!
    until [[ -s "$out/$stage.client" ]]; do kill -0 "$client"; sleep .01; done

    taskset -c "$obs_cpu" "$bin" observe --pid "$target" --tid "$target" --windows "$nwin" --diagnose \
        --format jsonl --save "$out/$stage.jsonl" > "$out/$stage.live.jsonl" &
    observer=$!
    until [[ -s "$out/$stage.jsonl" ]]; do kill -0 "$observer"; sleep .01; done
    kill -USR1 "$client"
    wait "$observer"; observer=
    kill -TERM "$client"; wait "$client"; client=

    cmp "$out/$stage.live.jsonl" "$out/$stage.jsonl"
    "$bin" replay --format jsonl "$out/$stage.jsonl" > "$out/$stage.replay.jsonl"
    cmp "$out/$stage.jsonl" "$out/$stage.replay.jsonl"
    cat "$out/$stage.jsonl" >> "$out/all.jsonl"

    tail -1 "$out/$stage.client" | jq -c --arg stage "$stage" --arg mode "$mode" --arg kernel "$(uname -r)" \
        --arg quota "$(cat "$cg/limited/cpu.max")" --argjson pweight "$pweight" --argjson target "$target" \
        --argjson peer_cpu "$(taskset -pc "$peer" | awk '{print $NF}')" \
        '. + {stage:$stage, mode:$mode, kernel:$kernel, parent_cpu_max:$quota, peer_weight:$pweight, redis_tid:$target, peer_cpu:$peer_cpu}' \
        > "$out/$stage.metrics.json"

    echo "--- $stage ($mode) ---"
    jq -c 'del(.histogram_us)' "$out/$stage.metrics.json"
    jq -sc '.[1:] | map({status, cause: .suspected_cause, rule: .rule_id, reasons, thr_stat_us: ([.data_quality[]|select(.scope=="cgroup")|.cgroups[]|.throttled_usec]|add), durations: (.window_durations // [] | map({rule: .rule_id, us: .duration_us, share: ((.share*1000|round)/10)})), cfs_q: ([.data_quality[] | select(.scope=="cfs_throttle") | {status, lost: .lost_events, full: .map_full, miss: .missing_pair, late: .late_events}])})' "$out/$stage.jsonl"
done

jq -s '.' "$out"/*.metrics.json > "$out/metrics.json"
"$bin" replay --format jsonl "$out/all.jsonl" > "$out/all.replay.jsonl"
cmp "$out/all.jsonl" "$out/all.replay.jsonl"

# Stop workloads and verify zero osdiag BPF residuals
stop_pid "$peer"; peer=
stop_pid "$target"; target=
sleep 0.3
snap_bpf "$out/bpf_after"
for kind in prog map; do
    jq -e 'length == 0' "$out/bpf_after.${kind}.osdiag.json" >/dev/null || {
        echo "FAIL: osdiag BPF $kind residual detected!" >&2
        cat "$out/bpf_after.${kind}.osdiag.json" >&2
        exit 1
    }
done

# Assertions specific to mode
jq -se '.[1:] | all(.[]; .status=="attributed" and .suspected_cause=="cpu_contention" and .rule_id=="cpu.same_core.v1")' "$out/A_pure_cpu.jsonl" >/dev/null
jq -se '.[1:] | all(.[]; .status=="attributed" and .suspected_cause=="cpu_contention" and .rule_id=="cpu.same_core.v1")' "$out/E_relax_quota.jsonl" >/dev/null

if [[ $mode == "patched" ]]; then
    jq -se '.[1:] | length==4 and all(.[]; .status=="attributed" and .suspected_cause=="cgroup_throttle"
        and .rule_id=="cpu.cfs_throttle.v1" and any(.data_quality[]; .scope=="cfs_throttle" and .status=="ok"
        and .lost_events==0 and .map_full==0 and .missing_pair==0 and .late_events==0))' "$out/B_pure_quota25.jsonl" >/dev/null
    for st in C_mixed_quota10_both D_mixed_quota5_heavy; do
        jq -L scripts -se 'include "quality"; .[1:] | length==3 and all(.[];
            quality_ok(["cfs_throttle","cgroup","cpu_accounting"]) and .status=="insufficient_evidence"
            and .reasons==["multiple_supported_causes"] and .suspected_cause==null and .rule_id==null
            and (([10000, ((.window.end_us-.window.start_us)/5 | ceil)] | max) as $minimum
            | .window_durations as $durations | all("cpu.cfs_throttle.v1","cpu.same_core.v1";
                . as $rule | any($durations[]; .rule_id==$rule and (.duration_us|type)=="number" and .duration_us >= $minimum))))' "$out/$st.jsonl" >/dev/null
    done
else
    jq -se '.[1:] | length==4 and all(.[]; .status=="insufficient_evidence" and .reasons==["insufficient_coverage"]
        and .suspected_cause==null and .rule_id==null and
        ([.window_durations[]? | select(.rule_id=="syscall.slow.v1") | .duration_us] | add // 0) < 5000)' "$out/B_pure_quota25.jsonl" >/dev/null
    # Stock kernel MUST emit NO cfs_throttle scope at all
    jq -se 'all(.[]; ([.data_quality[] | select(.scope=="cfs_throttle")] | length) == 0)' "$out/all.jsonl" >/dev/null
fi

echo "PASS: OLK-6.6 CFS throttle verification ($mode, $(uname -r)), 21 live/saved/replayed windows, zero BPF residuals"
