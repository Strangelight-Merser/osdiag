#!/usr/bin/env bash
# Native openEuler 24.03 LTS (Linux 6.6) live verification of futex, block_io, and direct_reclaim
# event chains (positive + negative controls) using only prebuilt static osdiag + Python3 stdlib.
# Zero Go, Clang, Make, or Docker required on the target host.
set -euo pipefail

cd "$(dirname "$0")/.."
arch_raw=$(uname -m)
case "$arch_raw" in
    aarch64) arch=arm64; sys_futex=98 ;;
    x86_64)  arch=amd64; sys_futex=202 ;;
    *) echo "Unsupported arch: $arch_raw" >&2; exit 1 ;;
esac

bin="dist/osdiag-linux-$arch"
[[ -x "$bin" ]] || { echo "Missing executable $bin" >&2; exit 1; }
[[ $EUID -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
[[ $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]] || { echo "Requires unified cgroup2fs" >&2; exit 1; }

out="build/native-chains-${arch}-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$out"
echo "=== Native openEuler 6.6 Event Chains Verification ($arch) ==="
echo "Output directory: $out"

{
    echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "uname: $(uname -a)"
    echo "arch: $arch_raw ($arch)"
    echo "cgroup_fs: $(stat -fc %T /sys/fs/cgroup)"
    echo "binary_sha256: $(sha256sum "$bin")"
    echo "go_installed: $(command -v go || echo none)"
    echo "clang_installed: $(command -v clang || echo none)"
} > "$out/fingerprint.txt"
cat "$out/fingerprint.txt"

bpf_snapshot() {
    local prefix=$1
    bpftool -j prog show > "${prefix}-progs-raw.json"
    bpftool -j link show > "${prefix}-links-raw.json"
    bpftool -j map show  > "${prefix}-maps-raw.json"
    jq -c '[.[] | select(((.name // "") | startswith("iter") or startswith("libbpf_")) | not) | {id, type, name}] | sort_by(.id)' "${prefix}-progs-raw.json" > "${prefix}-progs.json"
    jq -c '[.[] | {id, type, prog_id}] | sort_by(.id)' "${prefix}-links-raw.json" > "${prefix}-links.json"
    jq -c '[.[] | select(((.name // "") | startswith("pid_iter") or startswith("libbpf_")) | not) | {id, type, name}] | sort_by(.id)' "${prefix}-maps-raw.json" > "${prefix}-maps.json"
}

check_replay() {
    local f=$1
    ./"$bin" replay --format jsonl "$f" > "${f}.replay"
    [[ $(sha256sum < "$f") == "$(sha256sum < "${f}.replay")" ]]
    rm -f "${f}.replay"
}

bpf_snapshot "$out/bpf-before"
echo +cpu +io +memory > /sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || true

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

# 1. FUTEX positive (real FUTEX_WAIT_PRIVATE sleep) & negative (FUTEX_WAIT EAGAIN immediate return)
run_step futex_pos_neg bash -ec '
    bin='"$bin"' out='"$out"' sys_futex='"$sys_futex"'
    target=
    cleanup(){ if [[ -n $target ]]; then kill "$target" 2>/dev/null || true; wait "$target" || true; fi; }
    trap cleanup EXIT

    # Positive: main thread sleeps in FUTEX_WAIT_PRIVATE(val=1) with 120ms timeout (woken by timeout/signal)
    taskset -c 2 python3 -c "
import ctypes, time
libc = ctypes.CDLL(None, use_errno=True)
class Timespec(ctypes.Structure):
    _fields_ = [(\"tv_sec\", ctypes.c_long), (\"tv_nsec\", ctypes.c_long)]
word = ctypes.c_uint32(1)
ts = Timespec(0, 120000000)
FUTEX_WAIT_PRIVATE = 128
while True:
    libc.syscall($sys_futex, ctypes.byref(word), FUTEX_WAIT_PRIVATE, 1, ctypes.byref(ts), None, 0)
" &
    target=$!
    sleep 0.2
    ./"$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --format jsonl --save "$out/futex-pos.jsonl" > /dev/null
    kill "$target"; wait "$target" || true; target=
    ./"$bin" replay --format jsonl "$out/futex-pos.jsonl" > "$out/futex-pos.replay"
    [[ $(sha256sum < "$out/futex-pos.jsonl") == "$(sha256sum < "$out/futex-pos.replay")" ]]
    rm -f "$out/futex-pos.replay"
    jq -sc ".[1:] | map([.status,.suspected_cause,.reasons, ([.evidence[]|select(.metric==\"futex_wait_sleep\")]|length)])" "$out/futex-pos.jsonl"
    jq -se "length==4 and all(.[1:][]; .status==\"attributed\" and .suspected_cause==\"futex_wait\" and ([.evidence[]|select(.metric==\"futex_wait_sleep\")]|length)>0)" "$out/futex-pos.jsonl" >/dev/null

    # Negative: FUTEX_WAIT_PRIVATE with mismatched expected value (0 != 1 -> immediate EAGAIN, zero sleep)
    taskset -c 2 python3 -c "
import ctypes, time
libc = ctypes.CDLL(None, use_errno=True)
word = ctypes.c_uint32(1)
FUTEX_WAIT_PRIVATE = 128
while True:
    for _ in range(200):
        libc.syscall($sys_futex, ctypes.byref(word), FUTEX_WAIT_PRIVATE, 0, None, None, 0)
    time.sleep(0.002)
" &
    target=$!
    sleep 0.2
    ./"$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --format jsonl --save "$out/futex-neg.jsonl" > /dev/null
    kill "$target"; wait "$target" || true; target=
    ./"$bin" replay --format jsonl "$out/futex-neg.jsonl" > "$out/futex-neg.replay"
    [[ $(sha256sum < "$out/futex-neg.jsonl") == "$(sha256sum < "$out/futex-neg.replay")" ]]
    rm -f "$out/futex-neg.replay"
    jq -sc ".[1:] | map([.status,.suspected_cause,.reasons, ([.evidence[]|select(.metric==\"futex_wait_sleep\")]|length)])" "$out/futex-neg.jsonl"
    jq -se "length==4 and all(.[1:][]; .suspected_cause!=\"futex_wait\" and ([.evidence[]|select(.metric==\"futex_wait_sleep\")]|length)==0 and all(.data_quality[]; select(.scope!=\"stack\") | .status==\"ok\" and (.lost_events//0)==0 and (.map_full//0)==0 and (.missing_pair//0)==0 and (.late_events//0)==0))" "$out/futex-neg.jsonl" >/dev/null
    echo "PASS futex_pos_neg: 3/3 futex_wait positive, 0/3 false positive on EAGAIN negative, replay byte-identical"
'

# 2. BLOCK I/O positive (O_DIRECT pread on double-loop throttled device) & negative (hot page-cache buffered pread)
run_step block_io_pos_neg bash -ec '
    bin='"$bin"' out='"$out"'
    tmp=$(mktemp -d /var/tmp/osdiag-io.XXXXXX)
    cg=$(mktemp -d /sys/fs/cgroup/osdiag-io.XXXXXX)
    back= dev= target=
    cleanup(){
        if [[ -n $target ]]; then kill "$target" 2>/dev/null || true; wait "$target" || true; fi
        if mountpoint -q "$tmp/fs" 2>/dev/null; then umount "$tmp/fs" || true; fi
        if [[ -n $dev ]]; then losetup -d "$dev" 2>/dev/null || true; fi
        if mountpoint -q "$tmp/back" 2>/dev/null; then umount "$tmp/back" || true; fi
        if [[ -n $back ]]; then losetup -d "$back" 2>/dev/null || true; fi
        if [[ -d $cg/worker ]]; then rmdir "$cg/worker" 2>/dev/null || true; fi
        if [[ -d $cg ]]; then rmdir "$cg" 2>/dev/null || true; fi
        rm -rf "$tmp"
    }
    trap cleanup EXIT
    echo +io > "$cg/cgroup.subtree_control"
    mkdir "$cg/worker" "$tmp/back" "$tmp/fs"
    fallocate -l 128M "$tmp/backing.img"
    mkfs.ext4 -q -F "$tmp/backing.img"
    back=$(losetup --find --nooverlap --show --direct-io=on "$tmp/backing.img")
    mount "$back" "$tmp/back"
    fallocate -l 64M "$tmp/back/disk.img"
    mkfs.ext4 -q -F "$tmp/back/disk.img"
    dev=$(losetup --find --nooverlap --show --direct-io=on "$tmp/back/disk.img")
    mount "$dev" "$tmp/fs"
    dd if=/dev/urandom of="$tmp/fs/data.bin" bs=1M count=16 status=none
    sync
    back_mm=$(cat "/sys/class/block/${back##*/}/dev")
    echo "$back_mm rbps=2097152" > "$cg/worker/io.max"

    # Positive: O_DIRECT 256 KiB pread64 on upper loop while backing loop is throttled
    taskset -c 2 bash -c "echo \$\$ > \"$cg/worker/cgroup.procs\"; exec python3 -c \"
import ctypes, mmap, os
fd = os.open(\\\"$tmp/fs/data.bin\\\", os.O_RDONLY | os.O_DIRECT)
buf = mmap.mmap(-1, 262144)
libc = ctypes.CDLL(None, use_errno=True)
addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
off = 0
while True:
    libc.pread64(fd, ctypes.c_void_p(addr), ctypes.c_size_t(262144), ctypes.c_long(off))
    off = (off + 262144) % (16 * 1024 * 1024)
\"" &
    target=$!
    sleep 0.3
    ./"$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --format jsonl --save "$out/io-pos.jsonl" > /dev/null
    kill "$target"; wait "$target" || true; target=
    ./"$bin" replay --format jsonl "$out/io-pos.jsonl" > "$out/io-pos.replay"
    [[ $(sha256sum < "$out/io-pos.jsonl") == "$(sha256sum < "$out/io-pos.replay")" ]]
    rm -f "$out/io-pos.replay"
    jq -sc ".[1:] | map([.status,.suspected_cause,.reasons, ([.evidence[]|select(.metric==\"pread64\")]|length), ([.evidence[]|select(.metric==\"block_sync_issue_complete\")]|length)])" "$out/io-pos.jsonl"
    jq -se "length==4 and all(.[1:][]; .status==\"attributed\" and .suspected_cause==\"block_io\" and ([.evidence[]|select(.metric==\"pread64\")]|length)>0 and ([.evidence[]|select(.metric==\"block_sync_issue_complete\")]|length)>0)" "$out/io-pos.jsonl" >/dev/null

    # Negative: hot page-cache buffered pread (warm file, zero O_DIRECT, zero physical block I/O)
    echo "$back_mm rbps=max" > "$cg/worker/io.max"
    cat "$tmp/fs/data.bin" > /dev/null
    taskset -c 2 python3 -c "
import os, time
fd = os.open(\"$tmp/fs/data.bin\", os.O_RDONLY)
off = 0
while True:
    os.pread(fd, 4096, off)
    off = (off + 4096) % (4 * 1024 * 1024)
    if off % (256 * 1024) == 0:
        time.sleep(0.002)
" &
    target=$!
    sleep 0.2
    ./"$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --format jsonl --save "$out/io-neg.jsonl" > /dev/null
    kill "$target"; wait "$target" || true; target=
    ./"$bin" replay --format jsonl "$out/io-neg.jsonl" > "$out/io-neg.replay"
    [[ $(sha256sum < "$out/io-neg.jsonl") == "$(sha256sum < "$out/io-neg.replay")" ]]
    rm -f "$out/io-neg.replay"
    jq -sc ".[1:] | map([.status,.suspected_cause,.reasons, ([.evidence[]|select(.metric==\"block_sync_issue_complete\")]|length)])" "$out/io-neg.jsonl"
    jq -se "length==4 and all(.[1:][]; .suspected_cause!=\"block_io\" and ([.evidence[]|select(.metric==\"block_sync_issue_complete\")]|length)==0 and all(.data_quality[]; select(.scope!=\"stack\") | .status==\"ok\" and (.lost_events//0)==0 and (.map_full//0)==0 and (.missing_pair//0)==0 and (.late_events//0)==0))" "$out/io-neg.jsonl" >/dev/null
    echo "PASS block_io_pos_neg: 3/3 block_io positive (pread64+block_sync_issue_complete), 0/3 false positive on hot page-cache negative, replay byte-identical"
'

# 3. DIRECT RECLAIM positive (memcg memory.high synchronous reclaim on ext4 clean file pages) & negative (no pressure)
run_step reclaim_pos_neg bash -ec '
    bin='"$bin"' out='"$out"'
    tmp=$(mktemp -d /var/tmp/osdiag-mem.XXXXXX)
    cg=$(mktemp -d /sys/fs/cgroup/osdiag-mem.XXXXXX)
    target=
    cleanup(){
        if [[ -n $target ]]; then kill "$target" 2>/dev/null || true; wait "$target" || true; fi
        if [[ -d $cg/worker ]]; then rmdir "$cg/worker" 2>/dev/null || true; fi
        if [[ -d $cg ]]; then rmdir "$cg" 2>/dev/null || true; fi
        rm -rf "$tmp"
    }
    trap cleanup EXIT
    echo +memory > "$cg/cgroup.subtree_control"
    mkdir "$cg/worker"
    dd if=/dev/urandom of="$tmp/clean.bin" bs=1M count=48 status=none
    sync

    # Positive: drop page cache first so worker memcg is charged for clean file pages, then lower memory.high
    echo 3 > /proc/sys/vm/drop_caches
    taskset -c 2 bash -c "echo \$\$ > \"$cg/worker/cgroup.procs\"; exec python3 -c \"
import os
f = \\\"$tmp/clean.bin\\\"
mh = \\\"$cg/worker/memory.high\\\"
while True:
    with open(mh, \\\"w\\\") as h: h.write(\\\"max\\\")
    with open(\\\"/proc/sys/vm/drop_caches\\\", \\\"w\\\") as d: d.write(\\\"3\\\")
    with open(f, \\\"rb\\\") as fp:
        while fp.read(1048576): pass
    with open(mh, \\\"w\\\") as h: h.write(\\\"4194304\\\")
\"" &
    target=$!
    sleep 0.3
    ./"$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --format jsonl --save "$out/reclaim-pos.jsonl" > /dev/null
    kill "$target"; wait "$target" || true; target=
    ./"$bin" replay --format jsonl "$out/reclaim-pos.jsonl" > "$out/reclaim-pos.replay"
    [[ $(sha256sum < "$out/reclaim-pos.jsonl") == "$(sha256sum < "$out/reclaim-pos.replay")" ]]
    rm -f "$out/reclaim-pos.replay"
    jq -sc ".[1:] | map([.status,.suspected_cause,.reasons, ([.evidence[]|select(.metric==\"direct_reclaim\")]|length)])" "$out/reclaim-pos.jsonl"
    jq -se "length==4 and any(.[1:][]; ([.evidence[]|select(.metric==\"direct_reclaim\")]|length)>0 and all(.data_quality[]; select(.scope!=\"stack\") | .status==\"ok\" and (.lost_events//0)==0 and (.map_full//0)==0 and (.missing_pair//0)==0 and (.late_events//0)==0))" "$out/reclaim-pos.jsonl" >/dev/null

    # Negative: same clean file reads with memory.high=max (zero reclaim)
    echo max > "$cg/worker/memory.high"
    taskset -c 2 bash -c "echo \$\$ > \"$cg/worker/cgroup.procs\"; exec python3 -c \"
import time
f = \\\"$tmp/clean.bin\\\"
while True:
    with open(f, \\\"rb\\\") as fp:
        fp.read(4194304)
    time.sleep(0.005)
\"" &
    target=$!
    sleep 0.2
    ./"$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose --format jsonl --save "$out/reclaim-neg.jsonl" > /dev/null
    kill "$target"; wait "$target" || true; target=
    ./"$bin" replay --format jsonl "$out/reclaim-neg.jsonl" > "$out/reclaim-neg.replay"
    [[ $(sha256sum < "$out/reclaim-neg.jsonl") == "$(sha256sum < "$out/reclaim-neg.replay")" ]]
    rm -f "$out/reclaim-neg.replay"
    jq -sc ".[1:] | map([.status,.suspected_cause,.reasons, ([.evidence[]|select(.metric==\"direct_reclaim\")]|length)])" "$out/reclaim-neg.jsonl"
    jq -se "length==4 and all(.[1:][]; .suspected_cause!=\"direct_reclaim\" and ([.evidence[]|select(.metric==\"direct_reclaim\")]|length)==0 and all(.data_quality[]; select(.scope!=\"stack\") | .status==\"ok\" and (.lost_events//0)==0 and (.map_full//0)==0 and (.missing_pair//0)==0 and (.late_events//0)==0))" "$out/reclaim-neg.jsonl" >/dev/null
    echo "PASS reclaim_pos_neg: real direct_reclaim events captured under memcg pressure, 0/3 false positive without pressure, replay byte-identical"
'

sleep 0.3
bpf_snapshot "$out/bpf-after"
osdiag_left=0
for kind in progs links maps; do
    if grep -q 'osdiag' "$out/bpf-after-${kind}.json"; then
        osdiag_left=1
    fi
done
if [[ $osdiag_left -eq 0 ]] && diff -q "$out/bpf-before-links.json" "$out/bpf-after-links.json" >/dev/null 2>&1 && diff -q "$out/bpf-before-maps.json" "$out/bpf-after-maps.json" >/dev/null 2>&1; then
    echo "PASS bpf_cleanup (zero residual osdiag progs/links/maps)" | tee -a "$out/summary.txt"
else
    echo "FAIL bpf_cleanup" | tee -a "$out/summary.txt"
    failed=1
fi

tar -czf "build/openeuler66-${arch}-chains.tar.gz" -C "$out" .
echo "=== DONE: build/openeuler66-${arch}-chains.tar.gz (failed=$failed) ==="
cat "$out/summary.txt"
exit "$failed"
