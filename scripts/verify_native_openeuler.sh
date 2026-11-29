#!/usr/bin/env bash
# Native openEuler 24.03 LTS (Linux 6.6) verification harness for prebuilt static osdiag binaries.
# Runs directly on the target Linux host without Go, Clang, Make, or Docker.
set -euo pipefail

cd "$(dirname "$0")/.."
arch_raw=$(uname -m)
case "$arch_raw" in
    aarch64) arch=arm64 ;;
    x86_64)  arch=amd64 ;;
    *) echo "Unsupported arch: $arch_raw" >&2; exit 1 ;;
esac

bin="dist/osdiag-linux-$arch"
[[ -x "$bin" ]] || { echo "Missing executable $bin" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "Run as root (sudo bash scripts/verify_native_openeuler.sh)" >&2; exit 1; }

out="build/native-openeuler-${arch}-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
echo "=== Native openEuler 6.6 Verification ($arch) ==="
echo "Output directory: $out"

# 1. Host & binary fingerprint
{
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "uname: $(uname -a)"
    echo "arch: $arch_raw ($arch)"
    echo "cpus: $(nproc)"
    echo "mem_kb: $(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
    echo "cgroup_fs: $(stat -fc %T /sys/fs/cgroup)"
    echo "btf: $(ls -lh /sys/kernel/btf/vmlinux)"
    echo "os_release:"
    cat /etc/os-release
    echo "binary_sha256: $(sha256sum "$bin")"
    echo "binary_size: $(stat -c %s "$bin")"
    echo "go_installed: $(command -v go || echo none)"
    echo "clang_installed: $(command -v clang || echo none)"
} > "$out/fingerprint.txt"
cat "$out/fingerprint.txt"

# Capture BPF state excluding bpftool's own transient pid_iter / libbpf probe maps/progs.
bpf_snapshot() {
    local prefix=$1
    bpftool -j prog show | jq -c '[.[] | select(((.name // "") | startswith("iter") or startswith("libbpf_")) | not) | {id, type, name}] | sort_by(.id)' > "${prefix}-progs.json"
    bpftool -j link show | jq -c '[.[] | {id, type, prog_id}] | sort_by(.id)' > "${prefix}-links.json"
    bpftool -j map show  | jq -c '[.[] | select(((.name // "") | startswith("pid_iter") or startswith("libbpf_")) | not) | {id, type, name}] | sort_by(.id)' > "${prefix}-maps.json"
}

bpf_snapshot "$out/bpf-before"

failed=0
run_step() {
    local name=$1
    shift
    echo "--- STEP: $name ---"
    if "$@" > "$out/${name}.log" 2>&1; then
        echo "PASS $name" | tee -a "$out/summary.txt"
    else
        local rc=$?
        echo "FAIL $name (rc=$rc)" | tee -a "$out/summary.txt"
        tail -n 30 "$out/${name}.log" >&2 || true
        failed=1
    fi
}

# 2. Core zero-dependency checks (doctor + smoke + archived replay)
run_step doctor "./$bin" doctor
run_step smoke bash scripts/smoke.sh
run_step replay_archived bash -ec '
    for f in testdata/recordings/cpu.json testdata/recordings/io.json testdata/recordings/futex.json testdata/recordings/syscall.json testdata/recordings/reclaim.json; do
        ./'"$bin"' replay --format json "$f" > /tmp/osdiag-r.json
        [[ $(sha256sum < "$f") == "$(sha256sum < /tmp/osdiag-r.json)" ]]
    done
    for f in testdata/recordings/cgroup_confounded.jsonl testdata/recordings/redis_intervention.jsonl; do
        ./'"$bin"' replay --format jsonl "$f" > /tmp/osdiag-r.jsonl
        [[ $(sha256sum < "$f") == "$(sha256sum < /tmp/osdiag-r.jsonl)" ]]
    done
    rm -f /tmp/osdiag-r.json /tmp/osdiag-r.jsonl
    echo "ALL 7 ARCHIVED RECORDINGS REPLAY BYTE-IDENTICAL"
'

# 3. Native external process observe + replay + target_exited
run_step external_live bash -ec '
    bin='"$bin"'
    tmp=$(mktemp -d)
    target= observer=
    cleanup(){
        [[ -n $observer ]] && { kill "$observer" 2>/dev/null || true; wait "$observer" || true; }
        [[ -n $target ]] && { kill "$target" 2>/dev/null || true; wait "$target" || true; }
        rm -rf "$tmp"
    }
    trap cleanup EXIT
    taskset -c 2 python3 -c "import time
while True: time.sleep(0.08)" &
    target=$!
    ./"$bin" observe --pid "$target" --tid "$target" --diagnose --format jsonl --windows 3 --save "$tmp/sleep.jsonl" > "$tmp/live"
    ./"$bin" replay --format jsonl "$tmp/sleep.jsonl" > "$tmp/replay"
    [[ $(sha256sum < "$tmp/live") == "$(sha256sum < "$tmp/sleep.jsonl")" ]]
    [[ $(sha256sum < "$tmp/live") == "$(sha256sum < "$tmp/replay")" ]]
    jq -se "length==3 and all(.[]; .rule_id==\"syscall.slow.v1\" and .ruleset==\"window.v1\" and .origin==\"kernel_run\")" "$tmp/live" >/dev/null
    jq -c "{window,rule_id,window_durations}" "$tmp/live"
    ./"$bin" observe --pid "$target" --diagnose --format jsonl --windows 1 > "$tmp/proc.jsonl"
    jq -e --argjson pid "$target" ".reasons==[\"process_overview\"] and .scheduling.switches>0 and (.scheduling.top_tid|length)>0 and all(.scheduling.top_tid[]; .tid==\$pid)" "$tmp/proc.jsonl" >/dev/null
    timeout 15 ./"$bin" observe --pid "$target" --tid "$target" --diagnose --save "$tmp/exit.jsonl" > "$tmp/exit.txt" &
    observer=$!
    for ((i=0;i<100;i++)); do [[ -s "$tmp/exit.jsonl" ]] && break; sleep 0.05; done
    [[ -s "$tmp/exit.jsonl" ]]
    kill "$target"; wait "$target" || true; target=
    wait "$observer"; observer=
    tail -1 "$tmp/exit.jsonl" | jq -e ".target_exited and .reasons==[\"target_exited\"]" >/dev/null
    ./"$bin" replay --format jsonl "$tmp/exit.jsonl" > "$tmp/exit-replay"
    [[ $(sha256sum < "$tmp/exit.jsonl") == "$(sha256sum < "$tmp/exit-replay")" ]]
    cp "$tmp/sleep.jsonl" "'"$out"'/external-sleep.jsonl"
    echo "PASS external_live: 3/3 slow_syscall + process_overview + target_exited + byte-identical replay"
'

# 4. Native cgroup v2 same-core contention vs ancestor quota confounding
if [[ $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]]; then
    echo +cpu > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true
    run_step cgroup_quota bash -ec '
        bin='"$bin"'
        tmp=$(mktemp -d)
        cg=$(mktemp -d /sys/fs/cgroup/osdiag-native-cg.XXXXXX)
        target= peer=
        cleanup(){
            [[ -n $target ]] && { kill "$target" 2>/dev/null || true; wait "$target" || true; }
            [[ -n $peer ]] && { kill "$peer" 2>/dev/null || true; wait "$peer" || true; }
            for d in "$cg/limited/worker" "$cg/limited" "$cg/peer" "$cg"; do [[ -d $d ]] && rmdir "$d" || true; done
            rm -rf "$tmp"
        }
        trap cleanup EXIT
        echo +cpu > "$cg/cgroup.subtree_control"
        mkdir "$cg/limited" "$cg/peer"
        echo +cpu > "$cg/limited/cgroup.subtree_control"
        mkdir "$cg/limited/worker"
        taskset -c 2 sh -c "while :; do :; done" &
        target=$!
        echo "$target" > "$cg/limited/worker/cgroup.procs"
        taskset -c 2 sh -c "while :; do :; done" &
        peer=$!
        echo "$peer" > "$cg/peer/cgroup.procs"
        ./"$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --format jsonl --save "$tmp/comp.jsonl" > /dev/null
        echo "20000 100000" > "$cg/limited/cpu.max"
        ./"$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --format jsonl --save "$tmp/quota.jsonl" > /dev/null
        cat "$tmp/comp.jsonl" "$tmp/quota.jsonl" > "$tmp/all.jsonl"
        ./"$bin" replay --format jsonl "$tmp/all.jsonl" > "$tmp/replay.jsonl"
        [[ $(sha256sum < "$tmp/all.jsonl") == "$(sha256sum < "$tmp/replay.jsonl")" ]]
        jq -sc ".[1:] | map([.status,.suspected_cause,.reasons])" "$tmp/comp.jsonl"
        jq -sc ".[1:] | map([.status,.suspected_cause,.reasons])" "$tmp/quota.jsonl"
        jq -se "length==4 and all(.[1:][]; .status==\"attributed\" and .suspected_cause==\"cpu_contention\")" "$tmp/comp.jsonl" >/dev/null
        cfs_mode=$(./"$bin" doctor | jq -r ".cfs_throttle // \"fallback\"")
        if [[ $cfs_mode == "available" ]]; then
            jq -se "length==4 and all(.[1:][]; any(.data_quality[]; .scope==\"cfs_throttle\" and .status==\"ok\") and ((.status==\"attributed\" and .suspected_cause==\"cgroup_throttle\") or (.status==\"insufficient_evidence\" and .reasons==[\"multiple_supported_causes\"])))" "$tmp/quota.jsonl" >/dev/null
            echo "PASS cgroup_quota (exact OLK-6.6): 3/3 cpu_contention without quota, 3/3 exact cfs_throttle attribution/split with ancestor quota, 8/8 replay match"
        else
            jq -se "length==4 and all(.[1:][]; .status==\"insufficient_evidence\" and .reasons==[\"cgroup_quota_confounded\"])" "$tmp/quota.jsonl" >/dev/null
            echo "PASS cgroup_quota: 3/3 cpu_contention without quota, 3/3 cgroup_quota_confounded with ancestor quota, 8/8 replay match"
        fi
        cp "$tmp/all.jsonl" "'"$out"'/cgroup-control.jsonl"
    '
else
    echo "SKIP cgroup_quota (cgroup_fs=$(stat -fc %T /sys/fs/cgroup), requires systemd.unified_cgroup_hierarchy=1)" | tee -a "$out/summary.txt"
fi

# 5. Verify zero residual osdiag BPF objects
sleep 0.3
bpf_snapshot "$out/bpf-after"
osdiag_left=0
for kind in progs links maps; do
    if grep -q 'osdiag' "$out/bpf-after-${kind}.json"; then
        echo "Residual osdiag BPF object in ${kind}:" >&2
        cat "$out/bpf-after-${kind}.json" >&2
        osdiag_left=1
    fi
done
if [[ $osdiag_left -eq 0 ]] && diff -q "$out/bpf-before-links.json" "$out/bpf-after-links.json" >/dev/null 2>&1 && diff -q "$out/bpf-before-maps.json" "$out/bpf-after-maps.json" >/dev/null 2>&1; then
    echo "PASS bpf_cleanup (zero residual osdiag progs/links/maps)" | tee -a "$out/summary.txt"
else
    echo "FAIL bpf_cleanup" | tee -a "$out/summary.txt"
    for kind in progs links maps; do
        diff -u "$out/bpf-before-${kind}.json" "$out/bpf-after-${kind}.json" || true
    done > "$out/bpf-diff.txt"
    cat "$out/bpf-diff.txt" >&2
    failed=1
fi

tar -czf "build/openeuler66-${arch}-evidence.tar.gz" -C "$out" .
echo "=== DONE: build/openeuler66-${arch}-evidence.tar.gz (failed=$failed) ==="
cat "$out/summary.txt"
exit "$failed"
