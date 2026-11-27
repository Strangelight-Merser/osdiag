#!/usr/bin/env bash
# Run in the privileged development container with --pid=host.
set -euo pipefail
case $(uname -m) in
    aarch64) bin=dist/osdiag-linux-arm64 ;;
    x86_64) bin=dist/osdiag-linux-amd64 ;;
    *) exit 1 ;;
esac
mkdir -p build/recordings
out=$(mktemp -d build/recordings/external.XXXXXX)
ids(){ for k in prog map link; do bpftool -j "$k" show | jq -c '[.[].id]|sort'; done; }
equal(){ [[ $(sha256sum < "$1") == "$(sha256sum < "$2")" ]]; }
before=$(ids)
taskset -c 2 python3 -c 'import time
while True: time.sleep(0.08)' &
target=$!
observer=
cleanup(){
    if [[ -n $observer ]]; then kill "$observer" 2>/dev/null || true; wait "$observer" || true; fi
    if [[ -n $target ]]; then kill "$target" 2>/dev/null || true; wait "$target" || true; fi
}
trap cleanup EXIT
"$bin" observe --pid "$target" --tid "$target" --diagnose --format jsonl --windows 3 --save "$out/sleep.jsonl" > "$out/live"
"$bin" replay --format jsonl "$out/sleep.jsonl" > "$out/replay"
equal "$out/live" "$out/sleep.jsonl"
equal "$out/live" "$out/replay"
jq -se 'length==3 and all(.[]; .rule_id=="syscall.slow.v1" and .ruleset=="window.v1" and
    all(.evidence[]; (.sources|index("lab:request"))==null))' "$out/live" >/dev/null
jq -c '{window,rule_id,window_durations}' "$out/live"
"$bin" observe --pid "$target" --diagnose --format jsonl --windows 1 > "$out/process.jsonl"
jq -e --argjson pid "$target" '.reasons==["process_overview"] and .scheduling.switches>0 and
    (.scheduling.top_tid|length)>0 and all(.scheduling.top_tid[]; .tid==$pid)' "$out/process.jsonl" >/dev/null
timeout 10 "$bin" observe --pid "$target" --tid "$target" --diagnose --save "$out/exit.jsonl" > "$out/exit.txt" &
observer=$!
for ((i=0;i<100;i++)); do [[ -s "$out/exit.jsonl" ]] && break; sleep .05; done
[[ -s "$out/exit.jsonl" ]]
kill "$target"; wait "$target" || true
target=
wait "$observer"
observer=
tail -1 "$out/exit.jsonl" | jq -e '.target_exited and .reasons==["target_exited"]' >/dev/null
"$bin" replay --format jsonl "$out/exit.jsonl" > "$out/exit-replay"
equal "$out/exit.jsonl" "$out/exit-replay"
for ((i=0;i<40;i++)); do [[ $(ids) == "$before" ]] && break; sleep .05; done
[[ $(ids) == "$before" ]]
echo "PASS: process overview, live/save/replay, target exit and BPF cleanup; recordings in $out"
