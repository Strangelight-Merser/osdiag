#!/usr/bin/env bash
# Invoke on the Docker host. Inside the container the same script runs the trial.
set -euo pipefail
if [[ ${1:-} != --inside ]]; then
    cd "$(dirname "$0")/.."
    while true; do
        images=$(docker ps --format '{{.Image}}')
        if ! grep -Eq '^osdiag-(dev|redis)(:latest)?$' <<<"$images"; then break; fi
        sleep 3
    done
    exec docker run --rm --privileged --pid=host --cgroupns=host -v "$PWD:/src" \
        -v /sys/kernel/btf:/sys/kernel/btf:ro osdiag-redis bash scripts/test_redis_intervention.sh --inside
fi
case $(uname -m) in aarch64) arch=arm64;; x86_64) arch=amd64;; *) exit 1;; esac
bin=dist/osdiag-linux-$arch
make "$bin"
redis-server --version | grep -E 'v=7\.2\.'
mkdir -p build
out=$(mktemp -d build/redis-intervention.XXXXXX)
echo "Run directory: $out"
cg=$(mktemp -d /sys/fs/cgroup/osdiag-redis.XXXXXX)
ids(){ for kind in prog map link; do bpftool -j "$kind" show | jq -c '[.[].id]|sort'; done; }
stop(){ if [[ -n $1 ]]; then kill "$1" 2>/dev/null || true; wait "$1" || true; fi; }
target= peer= client= observer=
cleanup(){
    local rc=$?
    stop "$observer"; stop "$client"; stop "$peer"; stop "$target"
    for dir in "$cg/limited/worker" "$cg/limited" "$cg/peer" "$cg"; do
        if [[ -d $dir ]]; then rmdir "$dir"; fi
    done
    printf '%s\n' "$rc" > "$out/exit-status"
}
trap cleanup EXIT
before=$(ids)
echo +cpu > "$cg/cgroup.subtree_control"
mkdir "$cg/limited" "$cg/peer"
echo +cpu > "$cg/limited/cgroup.subtree_control"
mkdir "$cg/limited/worker"
cpu=2
other=3
client_cpu=4
# Join the worker before exec so every Redis thread inherits the leaf and affinity.
taskset -c "$cpu" bash -c 'echo $$ > "$1/cgroup.procs"; exec redis-server --bind 127.0.0.1 --save "" --appendonly no --io-threads 1 --port 16379' _ "$cg/limited/worker" > "$out/redis.log" 2>&1 &
target=$!
for ((i=0;i<100;i++)); do grep -q 'Ready to accept connections' "$out/redis.log" && break; sleep .05; done
grep -q 'Ready to accept connections' "$out/redis.log" || { cat "$out/redis.log"; exit 1; }
for stage in S1 S2 S3 S4 S5 S6 B4 B5; do
    case $stage in
        S2) taskset -c "$cpu" bash -c 'echo $$ > "$1/cgroup.procs"; while :; do :; done' _ "$cg/peer" &
            peer=$! ;;
        S3|S6) taskset -pc "$other" "$peer" >/dev/null ;;
        S4|B4) taskset -pc "$cpu" "$peer" >/dev/null ;;
    esac
    case $stage in B4) quota='25000 100000';; S4|S6) quota='15000 100000';; *) quota='max 100000';; esac
    echo "$quota" > "$cg/limited/cpu.max"
    [[ $(cat "$cg/limited/worker/cpu.max") == 'max 100000' ]]
    taskset -c "$client_cpu" python3 scripts/redis_client.py > "$out/client" &
    client=$!
    until [[ -s $out/client ]]; do kill -0 "$client"; sleep .01; done
    taskset -c 5 "$bin" observe --pid "$target" --tid "$target" --windows 4 --diagnose \
        --format jsonl --save "$out/$stage" > "$out/live" &
    observer=$!
    until [[ -s $out/$stage ]]; do kill -0 "$observer"; sleep .01; done
    kill -USR1 "$client"
    wait "$observer"; observer=
    kill -TERM "$client"; wait "$client"; client=
    tail -1 "$out/client" | jq -c --arg stage "S${stage:1}" --arg quota "$(cat "$cg/limited/cpu.max")" \
        --argjson target "$target" --argjson peer "$(taskset -pc "${peer:-$target}" | awk '{print $NF}')" \
        '. + {stage:$stage, parent_cpu_max:$quota, redis_tid:$target, peer_cpu:(if $stage=="S1" then null else $peer end)}' > "$out/$stage.metrics"
    cmp "$out/live" "$out/$stage"
    case $stage in B*) cat "$out/$stage" >> "$out/boundary";; *) cat "$out/$stage" >> "$out/all";; esac
    jq -c 'del(.histogram_us)' "$out/$stage.metrics"
    jq -sc '.[1:]|map([.status,.suspected_cause,.reasons])' "$out/$stage"
done
"$bin" replay --format jsonl "$out/all" > "$out/replay"
cmp "$out/all" "$out/replay"
"$bin" replay --format jsonl "$out/boundary" > "$out/replay"
cmp "$out/boundary" "$out/replay"
for group in S B; do
    jq -s '.' "$out"/"$group"?.metrics > "$out/$group.json"
    python3 - "$out/$group.json" <<'PYMETRICS'
import json, math, sys
for phase in json.load(open(sys.argv[1])):
    hist = phase["histogram_us"]
    n = sum(count for _, count in hist)
    assert n == phase["requests"] and n > 0
    duration = (phase["end_monotonic_ns"] - phase["start_monotonic_ns"]) / 1e9
    assert round(n / duration, 1) == phase["req_s"]
    for p in (50, 95, 99):
        rank = math.ceil(n * p / 100)
        for us, count in hist:
            rank -= count
            if rank <= 0:
                assert us == phase[f"p{p}"]
                break
PYMETRICS
done
for ((i=0;i<40;i++)); do [[ $(ids) == "$before" ]] && break; sleep .05; done
after=$(ids)
if [[ $after != "$before" ]]; then
    diff -u <(echo "$before") <(echo "$after") >&2 || true
    exit 1
fi
for stage in S1 S2 S3 S4 S5 S6; do
    jq -se --arg stage "$stage" --argjson peer "$peer" --argjson tid "$target" '
      length==4 and all(.[]; .ruleset=="window.v1" and .origin=="kernel_run" and .victim.tid==$tid)
      and all(.[1:][]; . as $r |
        (if ($stage=="S2" or $stage=="S5") then
          .status=="attributed" and .rule_id=="cpu.same_core.v1" and .suspected_cause=="cpu_contention"
         elif $stage=="S4" then .status=="insufficient_evidence" and
          .suspected_cause==null and .rule_id==null and .reasons==["cgroup_quota_confounded"]
         elif $stage=="S6" then .status=="insufficient_evidence" and
          .suspected_cause==null and .rule_id==null and
          (.reasons==["insufficient_coverage"] or (.rejection_scopes | length)>0)
         else .suspected_cause!="cpu_contention" end)
        and (if ($stage=="S4" or $stage=="S6") then
          any(.data_quality[]; .scope=="cgroup" and any(.cgroups[]; .cpu_max=="15000 100000" and .nr_throttled>0 and .throttled_usec>0))
         else true end)
        and (if ($stage=="S2" or $stage=="S4" or $stage=="S5") then
          any(.evidence[]; .metric=="cpu_run" and .object.tid==$peer and (.id as $id|$r.evidence_ids|index($id))!=null)
         else true end))' "$out/$stage" >/dev/null || { echo "FAIL: $stage attribution" >&2; exit 1; }
done
jq -se '.[0].p99 as $base | .[1].p99 >= 1.5*$base and .[2].p99 <= 1.5*$base and
    .[2].p99 < .[1].p99 and .[3].p99 >= 1.5*$base and .[5].p99 >= 1.5*$base' "$out"/S?.metrics >/dev/null
jq -se 'length==4 and any(.[1:][]; .suspected_cause=="cpu_contention") and all(.[1:][]; .origin=="kernel_run" and (.suspected_cause=="cpu_contention" or .reasons==["cgroup_quota_confounded"]) and any(.data_quality[]; .scope=="cgroup" and any(.cgroups[]; .cpu_max=="25000 100000" and .throttled_usec>0)))' "$out/B4" >/dev/null
jq -se 'length==4 and all(.[1:][]; .suspected_cause=="cpu_contention")' "$out/B5" >/dev/null
jq -e '.[0].p99 > 1.5*.[1].p99' "$out/B.json" >/dev/null
cp "$out/B.json" testdata/recordings/redis_quota25_client_metrics.json
cp "$out/boundary" testdata/recordings/redis_quota25_boundary.jsonl
cp "$out/S.json" testdata/recordings/redis_client_metrics.json
cp "$out/all" testdata/recordings/redis_intervention.jsonl
echo 'PASS: six-stage trial and 25% boundary, 32 live/saved/replayed reports, client histograms verified, BPF IDs restored'
