#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
[[ $(cat /sys/fs/cgroup/memory.max) == 268435456 ]]
gcc -O2 -g -fno-omit-frame-pointer -pthread scripts/w2/worker.c -o "$tmp/worker"
gcc -O2 -g -fno-omit-frame-pointer scripts/w2/reclaim.c -o "$tmp/reclaim"
mkdir -p build/recordings
out=$(mktemp -d "$PWD/build/recordings/w2.XXXXXX")
ids(){ for k in prog map link; do bpftool -j "$k" show | jq -c '[.[].id]|sort'; done; }
before=$(ids)
export W2_OUT="$out"
W2_WORKER="$tmp/worker" build/w2.test -test.v -test.run '^TestW2Kernel$/(syscall|futex)$' -test.timeout 90s
W2_WORKER="$tmp/reclaim" build/w2.test -test.v -test.run '^TestW2Kernel$/reclaim$' -test.timeout 90s
cat /sys/fs/cgroup/memory.events
case $(uname -m) in aarch64) arch=arm64;; x86_64) arch=amd64;; esac
for mode in syscall futex reclaim; do
    report="$out/$mode.json"
    jq -e '.status == "attributed" and any(.stack_symbols[]; .status == "resolved" and (.symbol | length > 0))' "$report" >/dev/null
    dist/osdiag-linux-"$arch" replay "$report" > "$tmp/replay"
    [[ $(sha256sum < "$report") == "$(sha256sum < "$tmp/replay")" ]]
done
jq -e '.rule_id == "memory.direct_reclaim.v1" and
    any(.evidence[]; .metric == "direct_reclaim" and .sources ==
       ["vmscan:mm_vmscan_memcg_reclaim_begin","vmscan:mm_vmscan_memcg_reclaim_end"])' "$out/reclaim.json" >/dev/null
for ((i=0;i<40;i++)); do [[ $(ids) == "$before" ]] && break; sleep .05; done
[[ $(ids) == "$before" ]]
echo "PASS: three symbolized recordings, memcg attribution, replay and BPF cleanup; recordings in $out"
