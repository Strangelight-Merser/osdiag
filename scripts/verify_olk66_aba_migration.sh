#!/usr/bin/env bash
# Run as root on patched OLK, with cgroup v2 and CPUs 0 and 1 online.
set -euo pipefail
cd "$(dirname "$0")/.."
[[ $(uname -r) == 6.6.0.osdiag* && $(stat -fc %T /sys/fs/cgroup) == cgroup2fs ]]
case $(uname -m) in aarch64) arch=arm64;; x86_64) arch=amd64;; *) exit 1;; esac
bin=dist/osdiag-linux-$arch
out=${1:-$(mktemp)}
cg=$(mktemp -d /sys/fs/cgroup/osdiag-aba.XXXXXX)
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    for dir in "$cg/A" "$cg/B" "$cg"; do if [[ -d $dir ]]; then rmdir "$dir"; fi; done
}
trap cleanup EXIT
if ! grep -qw cpu /sys/fs/cgroup/cgroup.subtree_control; then
    echo +cpu > /sys/fs/cgroup/cgroup.subtree_control
fi
echo +cpu > "$cg/cgroup.subtree_control"
mkdir "$cg"/{A,B}
echo '25000 100000' > "$cg/A/cpu.max"
# Observe the busy non-leader TID. cgroup.procs moves its whole thread group.
taskset -c 1 bash -ec 'echo $$ > "$1/cgroup.procs"; exec python3 -c "
import threading
def spin():
    while True:
        pass
worker = threading.Thread(target=spin)
worker.start()
worker.join()
"' _ "$cg/A" &
target=$!
pids+=("$target")
for group in A B; do
    taskset -c 1 bash -ec 'echo $$ > "$1/cgroup.procs"; while :; do :; done' _ "$cg/$group" &
    pids+=("$!")
done
while :; do
    for path in /proc/"$target"/task/*; do
        tid=${path##*/}
        [[ $tid == "$target" || $tid == '*' ]] || break 2
    done
    kill -0 "$target"; sleep .01
done
: > "$out"
taskset -c 0 "$bin" observe --pid "$target" --tid "$tid" --windows 3 --diagnose --format jsonl > "$out" &
observer=$!
pids+=("$observer")
until [[ -s $out ]]; do kill -0 "$observer"; sleep .01; done
sleep .1
echo "$target" > "$cg/B/cgroup.procs"
sleep .45
echo "$target" > "$cg/A/cgroup.procs"
wait "$observer"
jq -se --argjson group "$(stat -c %i "$cg/A")" --argjson peer "${pids[2]}" 'length==3
    and (.[1] | .status=="insufficient_evidence" and .suspected_cause==null
        and .reasons==["cgroup_unverified"]
        and any(.data_quality[]; .scope=="cgroup" and .status=="unavailable" and .reasons==["cgroup_membership_changed"] and (.migrations // 0) >= 2)
        and any(.evidence[]; .metric=="cfs_throttle_span" and .object.cpu==1 and .object.cgroup_id==$group)
        and any(.evidence[]; .metric=="cpu_run" and .object.tid==$peer and .object.cpu==1)
        and any(.evidence[]; (.metric=="runnable_preempt" or .metric=="runnable_wakeup") and .object.cpu==1))
    and (.[2] | any(.data_quality[]; .scope=="cgroup" and .status=="ok")
        and any(.data_quality[]; .scope=="cfs_throttle" and .status=="ok" and .lost_events==0 and .map_full==0 and .missing_pair==0 and .late_events==0)
        and ((.status=="attributed" and .suspected_cause=="cgroup_throttle")
             or (.status=="insufficient_evidence" and .reasons==["multiple_supported_causes"])))' "$out" >/dev/null
echo "PASS A->B->A: window 2 rejected (cgroup_unverified), window 3 recovered, recording $out"
