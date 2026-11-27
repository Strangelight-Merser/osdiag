#!/usr/bin/env bash
set -euo pipefail
case $(uname -m) in
 aarch64) bin=dist/osdiag-linux-arm64;;
 x86_64) bin=dist/osdiag-linux-amd64;;
 *) exit 1;;
esac
cd "$(dirname "$0")/.."
fail(){ echo "CPU/I/O preflight: $*" >&2; exit 1; }
[[ -x $bin ]] || fail "build $bin first"
[[ $EUID == 0 ]] || fail "run as root inside the privileged test container"
cap_eff=$(awk '/^CapEff:/ {print $2}' /proc/self/status)
(( (16#$cap_eff & (1 << 21)) != 0 )) || fail "CAP_SYS_ADMIN required for loop mounts and probes"
for cpu in 0 1 2; do
 taskset -c "$cpu" true || fail "CPU $cpu must be online and available"
done
[[ $(stat -fc %T /sys/fs/cgroup) == cgroup2fs && -w /sys/fs/cgroup/io.max ]] ||
 fail "a writable delegated cgroup v2 io.max is required"
[[ -c /dev/loop-control ]] || fail "loop-control is unavailable"
losetup --find >/dev/null || fail "no free loop device"
bpf_ids(){
 for kind in prog link map; do
  bpftool -j "$kind" show | jq -c '[.[].id]|sort' || return 1
 done
}
before=$(bpf_ids)
tmp=$(mktemp -d)
dev=
back=
quota=
pid=
cleanup(){
 if [[ -n $pid ]]; then kill -TERM "$pid" 2>/dev/null || true; wait "$pid" || true; fi
 if mountpoint -q "$tmp/fs"; then umount "$tmp/fs" || return; fi
 if [[ -n $dev ]]; then losetup -d "$dev" || return; fi
 if [[ -n $quota ]]; then echo "$quota rbps=max" > /sys/fs/cgroup/io.max; fi
 if mountpoint -q "$tmp/back"; then umount "$tmp/back" || return; fi
 if [[ -n $back ]]; then losetup -d "$back" || return; fi
 rm -rf "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# Limit only this disposable container's reads on its private backing loop.
# The worker issues on the upper loop before the backing read is throttled.
mkdir "$tmp/fs" "$tmp/back"
fallocate -l 192M "$tmp/backing"
mkfs.ext4 -q -F "$tmp/backing"
back=$(losetup --find --nooverlap --show --direct-io=on "$tmp/backing")
mount "$back" "$tmp/back"
fallocate -l 128M "$tmp/back/disk"
mkfs.ext4 -q -F "$tmp/back/disk"
dev=$(losetup --find --nooverlap --show --direct-io=on "$tmp/back/disk")
mount "$dev" "$tmp/fs"
quota=$(cat "/sys/class/block/${back##*/}/dev")
echo "$quota rbps=67108864" > /sys/fs/cgroup/io.max
mkdir -p build/recordings
out=$(mktemp -d build/recordings/run.XXXXXX)
echo "Recording directory: $out"
timeout --preserve-status 150s taskset -c 0,1 "$bin" lab-run --cpu 2 --data-dir "$tmp/fs" --out "$out" "$@" &
pid=$!
wait "$pid"
pid=
for ((i=0;i<40;i++)); do [[ $(bpf_ids) == "$before" ]] && break; sleep 0.05; done
[[ $(bpf_ids) == "$before" ]]
for mode in cpu io; do
 "$bin" replay --format json "$out/$mode.json" > "$tmp/replay.json"
 "$bin" replay --format md "$out/$mode.json" > "$tmp/replay.md"
 for ext in json md; do
  [[ $(sha256sum < "$out/$mode.$ext") == "$(sha256sum < "$tmp/replay.$ext")" ]]
 done
 rule=cpu.same_core.v1
 cause=cpu_contention
 if [[ $mode == io ]]; then rule=io.sync_read.v1; cause=block_io; fi
 jq -c '{status,suspected_cause,rule_id,reasons,data_quality}' "$tmp/replay.json"
 jq -e --arg rule "$rule" --arg cause "$cause" '.origin=="kernel_run" and .status=="attributed" and .rule_id==$rule and .suspected_cause==$cause' "$tmp/replay.json" >/dev/null
done
identity_and_baseline(){ jq -c '[.victim, (.evidence[] | select(.metric=="baseline_p99_us"))]' "$1"; }
[[ $(identity_and_baseline "$out/cpu.json") == "$(identity_and_baseline "$out/io.json")" ]]
upper=$(cat "/sys/class/block/${dev##*/}/dev")
jq -e --arg upper "$upper" '
 [.evidence[]|select(.metric=="block_sync_issue_complete")] |
 length>0 and all(.[]; .peer.device==$upper)
' "$out/io.json" >/dev/null
cleanup
trap - EXIT INT TERM
echo "PASS: live and replay agree for CPU and I/O; program, link and map IDs restored"
