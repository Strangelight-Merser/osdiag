#!/usr/bin/env bash
# From the repository root:
# docker run --rm --privileged --pid=host --cgroupns=host -v "$PWD:/src" \
#   -v /sys/kernel/btf:/sys/kernel/btf:ro osdiag-dev bash scripts/test_kernel_matrix.sh
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -m) == aarch64 && $(uname -r) == 6.12.76-linuxkit ]]
bin=dist/osdiag-linux-arm64
make "$bin"
mkdir -p build
out=$(mktemp -d build/kernel-matrix.XXXXXX)
echo "Run directory: $out"
uname -srmo > "$out/kernel.txt"
ids(){
    for kind in prog map link; do
        bpftool -j "$kind" show | jq -c --arg kind "$kind" '{($kind): [.[].id]|sort}'
    done
}
equal(){ python3 -c 'import filecmp, sys; sys.exit(not filecmp.cmp(*sys.argv[1:], shallow=False))' "$1" "$2"; }
ids > "$out/bpf-before"
cg=
target=
peer=
stop_pid(){
    if [[ -n $1 ]]; then kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; fi
}
cleanup(){
    stop_pid "$target"; stop_pid "$peer"
    target=; peer=
    if [[ -n $cg ]]; then
        for dir in "$cg/limited/worker" "$cg/limited" "$cg/peer" "$cg"; do
            if [[ -d $dir ]]; then rmdir "$dir"; fi
        done
        cg=
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
fixture_rc=0
go test -count=1 -v ./internal/diagnose -run '^TestFrozenValidationMatrix$' > "$out/fixtures.log" || fixture_rc=$?
replay(){
    local file=$1 format=$2
    "$bin" replay --format "$format" "$file" > "$out/replay.tmp"
    equal "$file" "$out/replay.tmp"
}
for mode in cpu io futex syscall reclaim; do replay "testdata/recordings/$mode.json" json; done
taskset -c 0,1 "$bin" lab-run --cpu 2 --control-peer-cpu 3 --out "$out"
for mode in healthy other_cpu; do replay "$out/$mode.json" json; done

observe(){
    "$bin" observe --tid "$target" --windows 4 --diagnose --format jsonl --save "$out/$1.jsonl" > "$out/live.tmp"
    equal "$out/$1.jsonl" "$out/live.tmp"
    replay "$out/$1.jsonl" jsonl
}
# Only the target's ancestor changes between the two measurements.
cg=$(mktemp -d /sys/fs/cgroup/osdiag-matrix.XXXXXX)
echo +cpu > "$cg/cgroup.subtree_control"
mkdir "$cg/limited" "$cg/peer"
echo +cpu > "$cg/limited/cgroup.subtree_control"
mkdir "$cg/limited/worker"
taskset -c 2 bash -c 'while :; do :; done' &
target=$!
taskset -c 2 bash -c 'while :; do :; done' &
peer=$!
echo "$target" > "$cg/limited/worker/cgroup.procs"
echo "$peer" > "$cg/peer/cgroup.procs"
for dir in "$cg" "$cg/limited" "$cg/limited/worker" "$cg/peer"; do [[ $(<"$dir/cpu.max") == max\ * ]]; done
observe competition
echo '20000 100000' > "$cg/limited/cpu.max"
observe quota
cleanup

# Buffered pread on an existing, warmed file. Throttle burst frequency
# using short sleeps; /proc/<pid>/io counts physical bytes, unlike rchar.
dd if=/dev/urandom of="$out/cache.bin" bs=64K count=1 status=none
sync "$out/cache.bin"
taskset -c 2 python3 -c '
import os, sys, time
fd = os.open(sys.argv[1], os.O_RDONLY)
assert len(os.pread(fd, 65536, 0)) == 65536
open(sys.argv[2], "w").close()
while True:
    for page in range(16):
        assert len(os.pread(fd, 4096, page * 4096)) == 4096
    time.sleep(0.0005)
' "$out/cache.bin" "$out/cache.ready" &
target=$!
for ((n=0;n<200;n++)); do [[ -f $out/cache.ready ]] && break; sleep .01; done
[[ -f $out/cache.ready ]]
cat "/proc/$target/io" > "$out/cache-before"
observe cache
cat "/proc/$target/io" > "$out/cache-after"
cleanup
python3 - "$out" <<'PY'
from pathlib import Path
import sys
def counters(phase):
    return dict(line.split(": ") for line in (Path(sys.argv[1]) / ("cache-" + phase)).read_text().splitlines())
a, b = counters("before"), counters("after")
assert int(b["rchar"]) - int(a["rchar"]) >= 4 * 1024 * 1024
assert a["read_bytes"] == b["read_bytes"]
PY
taskset -c 2 python3 -c 'import time
while True:
    sum(range(40))
    time.sleep(0.0005)' &
target=$!
observe low_python
cleanup
for ((i=0;i<40;i++)); do
    ids > "$out/bpf-after"
    if equal "$out/bpf-before" "$out/bpf-after"; then break; fi
    sleep .05
done
rm -f "$out/live.tmp" "$out/replay.tmp" "$out/cache.bin"
python3 scripts/eval_matrix.py "$out"
exit "$fixture_rc"
