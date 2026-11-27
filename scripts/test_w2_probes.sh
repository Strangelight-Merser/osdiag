#!/usr/bin/env bash
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gcc -O2 -fno-omit-frame-pointer -pthread scripts/w2/worker.c -o "$tmp/worker"
mkdir -p build/recordings
out=$(mktemp -d "$PWD/build/recordings/w2.XXXXXX")
ids(){ for k in prog map link; do bpftool -j "$k" show | jq -c '[.[].id]|sort'; done; }
before=$(ids)
# Private Docker cgroup. Leave headroom for the reader and dirty writeback.
[[ $(cat /sys/fs/cgroup/memory.max) == 268435456 ]]
echo 100663296 > /sys/fs/cgroup/memory.high
W2_WORKER="$tmp/worker" W2_OUT="$out" build/w2.test -test.v -test.run '^TestW2Kernel$' -test.timeout 90s
cat /sys/fs/cgroup/memory.events
case $(uname -m) in aarch64) arch=arm64;; x86_64) arch=amd64;; esac
for file in "$out"/*.json; do
 dist/osdiag-linux-"$arch" replay "$file" > "$tmp/replay"
 [[ $(sha256sum < "$file") == "$(sha256sum < "$tmp/replay")" ]]
done
for ((i=0;i<40;i++)); do [[ $(ids) == "$before" ]] && break; sleep .05; done
[[ $(ids) == "$before" ]]
echo "PASS: replay and BPF cleanup; recordings in $out"
