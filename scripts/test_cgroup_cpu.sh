#!/usr/bin/env bash
# Run in a privileged cgroup-v2 container with the host cgroup namespace.
set -euo pipefail
case $(uname -m) in aarch64) arch=arm64;; x86_64) arch=amd64;; *) exit 1;; esac
bin=dist/osdiag-linux-$arch
mkdir -p build/recordings
out=$(mktemp -d build/recordings/cgroup.XXXXXX)
cg=$(mktemp -d /sys/fs/cgroup/osdiag-quota.XXXXXX)
ids(){ for kind in prog map link; do bpftool -j "$kind" show | jq -c '[.[].id]|sort'; done; }
before=$(ids)
target=
peer=
cleanup(){
    for pid in "$target" "$peer"; do
        if [[ -n $pid ]]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    done
    for dir in "$cg/limited/worker" "$cg/limited" "$cg/peer" "$cg"; do
        if [[ -d $dir ]]; then rmdir "$dir"; fi
    done
}
trap cleanup EXIT
echo +cpu > "$cg/cgroup.subtree_control"
mkdir "$cg/limited" "$cg/peer"
echo +cpu > "$cg/limited/cgroup.subtree_control"
mkdir "$cg/limited/worker"
cpu=2
taskset -c "$cpu" sh -c 'while :; do :; done' &
target=$!
echo "$target" > "$cg/limited/worker/cgroup.procs"
taskset -c "$cpu" sh -c 'while :; do :; done' &
peer=$!
echo "$peer" > "$cg/peer/cgroup.procs"
[[ $(cat "$cg/peer/cpu.max") == "max 100000" && $(cat "$cg/limited/worker/cpu.max") == "max 100000" ]]
for mode in competition quota; do
    if [[ $mode == quota ]]; then echo "20000 100000" > "$cg/limited/cpu.max"; fi
    "$bin" observe --tid "$target" --windows 4 --diagnose --format jsonl > "$out/$mode.jsonl"
    jq -c '{status,suspected_cause,reasons,groups:[.data_quality[]|select(.scope=="cgroup")|.cgroups[]|select(.throttled_usec>0)],cpu_us:[.window_durations[]?|select(.rule_id=="cpu.same_core.v1")|.duration_us]}' "$out/$mode.jsonl"
done
# The first window can close a switch-out predating probe attachment. Keep
# its quality result in the raw recording and evaluate all three full windows.
jq -se 'length==4 and all(.[1:][]; .origin=="kernel_run" and .status=="attributed" and .rule_id=="cpu.same_core.v1" and .suspected_cause=="cpu_contention" and ([.evidence[]|select(.metric=="cgroup_throttled")]|length)==0)' "$out/competition.jsonl" >/dev/null
jq -se --argjson peer "$peer" 'length==4 and all(.[1:][]; . as $r | .origin=="kernel_run" and .status=="insufficient_evidence" and .rule_id==null and .suspected_cause==null and .reasons==["cgroup_quota_confounded"] and
    any(.data_quality[]; .scope=="cgroup" and any(.cgroups[]; .cpu_max=="20000 100000" and .nr_throttled>0 and .throttled_usec>0)) and
    any(.evidence[]; .metric=="cgroup_throttled" and (.id as $id|$r.evidence_ids|index($id))!=null) and
    any(.evidence[]; .metric=="cpu_run" and .object.tid==$peer and (.id as $id|$r.evidence_ids|index($id))!=null))' "$out/quota.jsonl" >/dev/null
for ((i=0;i<40;i++)); do [[ $(ids) == "$before" ]] && break; sleep .05; done
[[ $(ids) == "$before" ]]
cat "$out/competition.jsonl" "$out/quota.jsonl" > "$out/cgroup_confounded.jsonl"
"$bin" replay --format jsonl "$out/cgroup_confounded.jsonl" > "$out/replay.jsonl"
[[ $(sha256sum < "$out/cgroup_confounded.jsonl") == "$(sha256sum < "$out/replay.jsonl")" ]]
cp "$out/cgroup_confounded.jsonl" testdata/recordings/cgroup_confounded.jsonl
echo "PASS: same-core peer with and without ancestor quota; raw reports in $out"
