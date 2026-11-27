#!/usr/bin/env bash
set -euo pipefail
mountpoint -q /sys/kernel/debug || mount -t debugfs debugfs /sys/kernel/debug
mountpoint -q /sys/kernel/tracing || mount -t tracefs tracefs /sys/kernel/tracing

for arch in arm64 amd64; do
    bin=dist/osdiag-linux-$arch
    readelf -h "$bin" | grep Machine
    if readelf -l "$bin" | grep -q INTERP; then
        echo "$bin requires a dynamic loader" >&2
        exit 1
    fi
done

case "$(uname -m)" in
    aarch64) bin=dist/osdiag-linux-arm64;;
    x86_64) bin=dist/osdiag-linux-amd64;;
    *) exit 1;;
esac
tmp=$(mktemp -d)
children=()
cleanup() {
    for pid in "${children[@]}"; do kill "$pid" 2>/dev/null || true; done
    rm -rf "$tmp"
}
trap cleanup EXIT
"$bin" doctor | tee "$tmp/doctor"
jq -e '.ok and .bpf_load_unload=="ok"' "$tmp/doctor" >/dev/null
programs() { bpftool -j prog show | jq -c '[.[] | select(.name=="osdiag_switch" or .name=="osdiag_check") | .id] | sort'; }
links() { bpftool -j link show | jq -c --argjson ids "$1" '[.[] | select(.prog_id as $p | $ids | index($p)) | .id] | sort'; }
before=$(programs)
wait_for_unload() {
    for ((i=0;i<40;i++)); do
        [[ "$(programs)" == "$before" ]] && return 0
        sleep 0.05
    done
    echo "osdiag program still present" >&2
    return 1
}
# Short sleeps deliberately generate runnable tasks and context switches.
for worker in 1 2 3; do
    (while true; do sleep 0.02; done) &
    children+=("$!")
done
"$bin" observe --windows 3 --top 3 | tee "$tmp/windows"
jq -se 'length==3 and all(.[]; .metrics.switches>0 and (.metrics.top_tid|length)>0 and .data_quality.unattributed_switches==0)' "$tmp/windows" >/dev/null
wait_for_unload
"$bin" observe >"$tmp/signal" &
observer=$!
children+=("$observer")
for ((i=0;i<100;i++)); do [[ -s "$tmp/signal" ]] && break; sleep 0.05; done
[[ -s "$tmp/signal" && "$(programs)" != "$before" ]]
observed=$(programs)
attached=$(links "$observed")
[[ "$attached" != '[]' ]]
kill -TERM "$observer"
wait "$observer"
unset 'children[-1]'
wait_for_unload
[[ "$(links "$observed")" == "$(links "$before")" ]]
echo "PASS: three live windows; sched_switch program unloaded after SIGTERM"
