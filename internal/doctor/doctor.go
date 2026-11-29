// Package doctor checks the running kernel rather than inferring access from UID.
package doctor

import (
	"bufio"
	"os"
	"runtime"
	"strings"
	"syscall"

	"github.com/cilium/ebpf/btf"
	"osdiag/internal/collect"
)

type Report struct {
	OS          string            `json:"os"`
	Arch        string            `json:"arch"`
	Kernel      string            `json:"kernel"`
	BTF         string            `json:"btf"`
	TraceFS     string            `json:"tracefs"`
	Tracepoints map[string]bool   `json:"tracepoints"`
	Load        string            `json:"bpf_load_unload"`
	DryRun      map[string]string `json:"dry_run_attach"`
	CFSThrottle string            `json:"cfs_throttle"`
	OK          bool              `json:"ok"`
}

func Check() Report {
	r := Report{Arch: runtime.GOARCH, CFSThrottle: "unverified", Tracepoints: make(map[string]bool), OK: true}
	data, err := os.ReadFile("/etc/os-release")
	if err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if name, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
				r.OS = strings.Trim(name, "\"")
				break
			}
		}
	}
	data, err = os.ReadFile("/proc/sys/kernel/osrelease")
	if err == nil {
		r.Kernel = strings.TrimSpace(string(data))
	}
	const path = "/sys/kernel/btf/vmlinux"
	if _, err := btf.LoadSpec(path); err != nil {
		r.BTF = err.Error()
		r.OK = false
	} else {
		r.BTF = path
	}
	r.TraceFS = traceFS()
	events := []string{
		"sched/sched_switch", "sched/sched_wakeup", "sched/sched_wakeup_new", "sched/sched_migrate_task",
		"block/block_rq_issue", "block/block_rq_complete", "block/block_bio_queue", "block/block_rq_requeue",
		"vmscan/mm_vmscan_direct_reclaim_begin", "vmscan/mm_vmscan_direct_reclaim_end",
		"vmscan/mm_vmscan_memcg_reclaim_begin", "vmscan/mm_vmscan_memcg_reclaim_end",
		"raw_syscalls/sys_enter", "raw_syscalls/sys_exit",
	}
	for _, event := range events {
		_, err := os.ReadFile(r.TraceFS + "/events/" + event + "/id")
		r.Tracepoints[event] = r.TraceFS != "" && err == nil
		r.OK = r.OK && r.Tracepoints[event]
	}
	r.Load = "ok"
	r.DryRun = make(map[string]string)
	for _, mode := range []string{"basic", "targeted"} {
		var probe *collect.Probe
		if mode == "basic" {
			probe, err = collect.Start(0, 0)
		} else {
			runtime.LockOSThread()
			probe, err = collect.StartRecording(uint32(syscall.Gettid()))
			runtime.UnlockOSThread()
		}
		if err != nil {
			r.OK = false
			r.DryRun[mode] = err.Error()
			r.Load = "failed"
			continue
		}
		if mode == "targeted" {
			r.CFSThrottle = "fallback"
			if probe.ExactCFSThrottle() {
				r.CFSThrottle = "available"
			}
		}
		probe.Close()
		r.DryRun[mode] = "ok"
	}
	r.OK = r.OK && r.OS != "" && r.Kernel != ""
	return r
}

func traceFS() string {
	file, err := os.Open("/proc/self/mounts")
	if err != nil {
		return ""
	}
	defer file.Close()
	sc := bufio.NewScanner(file)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 3 && f[2] == "tracefs" {
			return f[1]
		}
	}
	// A debugfs mount may expose tracefs as an automatically mounted child.
	var st syscall.Statfs_t
	path := "/sys/kernel/debug/tracing"
	if err := syscall.Statfs(path, &st); err == nil && st.Type == 0x74726163 {
		return path
	}
	return ""
}
