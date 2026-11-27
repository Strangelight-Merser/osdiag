#!/usr/bin/env bash
# Run inside the privileged build container with --pid=host. The raw JSONL
# remains in build/ for inspection, including every slow request.
set -euo pipefail
case "$(uname -m)" in
    aarch64) bin=dist/osdiag-linux-arm64 ;;
    x86_64) bin=dist/osdiag-linux-amd64 ;;
    *) exit 1 ;;
esac
log=build/cpu-contention.jsonl
mkdir -p build
programs() { bpftool -j prog show | jq -c '[.[]|select((.name//"")|startswith("osdiag_"))|.id]|sort'; }
links() { bpftool -j link show | jq -c --argjson ids "$1" '[.[]|select(.prog_id as $p | $ids|index($p))|.id]|sort'; }
before=$(programs)
"$bin" cpu-bench "$@" > "$log" &
bench=$!
trap 'kill -TERM "$bench" 2>/dev/null || true' EXIT
# Capture the IDs while all four programs are attached.
for ((i=0;i<100;i++)); do
    ids=$(programs | jq -c --argjson before "$before" '. - $before')
    attached=$(links "$ids")
    [[ $(jq length <<< "$attached") -eq 4 ]] && break
    sleep 0.05
done
[[ $(jq length <<< "$attached") -eq 4 ]]
wait "$bench"
trap - EXIT
for ((i=0;i<60;i++)); do
    [[ $(programs) == "$before" && $(links "$ids") == '[]' ]] && break
    sleep 0.05
done
[[ $(programs) == "$before" && $(links "$ids") == '[]' ]]
jq -c 'del(.slow_requests) + {slow_count:(.slow_requests|length)}' "$log"
jq -se '
    .[0] as $b | .[1] as $s | .[2] as $o |
    ($s.interferer.tid|tostring) as $peer |
    length==3 and all(.[]; .requests>=100 and (.data_quality|all(.[]; .==0))) and
    $s.worker.cpu==$s.interferer.cpu and $s.worker.cpu!=$o.interferer.cpu and
    $s.p99_us>$s.slow_threshold_us and ($s.slow_requests|length)>=5 and
    $s.request_runnable_us>10*$o.request_runnable_us and
    $s.request_peer_us[$peer]>=0.90*$s.request_runnable_us and
    ([$s.slow_requests[]|select((.peer_us[$peer]//0)>=0.5*(.end_us-.start_us-$b.p99_us))]|length)
        >=0.80*($s.slow_requests|length) and
    $s.switch_waits_without_wakeup>0 and $s.switch_wait_example.wakeup_after_start==false and
    $o.interferer_cpu_us>=0.80*($o.end_us-$o.start_us) and
    $o.p99_us<=$o.slow_threshold_us and ($o.request_peer_us[$o.interferer.tid|tostring]//0)==0
' "$log" >/dev/null
echo "PASS: same-core overlap, runnable switch-out without wakeup, busy adjacent CPU, program and link cleanup"
