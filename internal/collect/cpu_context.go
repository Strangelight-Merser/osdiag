package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"osdiag/internal/diagnose"
)

type groupCPU struct {
	path, max              string
	inode, periods, micros uint64
}

type cpuTicks struct{ total, interrupt, steal uint64 }
type cpuContext struct {
	originUS            int64
	groupRead, coreRead diagnose.Span // absolute CLOCK_MONOTONIC microseconds
	hiddenAncestors     bool
	cfsHierarchyChanged bool
	cfsMigrations       uint64
	groups              []groupCPU // target first, followed by each visible ancestor
	cores               map[uint32]cpuTicks
}

// The membership paths and mount root are relative to the observer's cgroup
// namespace. A target outside this namespace can be reported as /../... .
func groupCounters(task uint32) ([]groupCPU, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", task))
	if err != nil {
		return nil, err
	}
	var path string
	for _, line := range strings.Split(string(data), "\n") {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			path = p
			break
		}
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("unreachable cgroup v2 path")
	}
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	var root, point string
	unescape := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, line := range strings.Split(string(mounts), "\n") {
		pre, post, ok := strings.Cut(line, " - cgroup2 ")
		if !ok || post == "" {
			continue
		}
		fields := strings.Fields(pre)
		if len(fields) < 5 {
			continue
		}
		r := unescape.Replace(fields[3])
		if path != r && !strings.HasPrefix(path, strings.TrimSuffix(r, "/")+"/") {
			continue
		}
		if root == "" || len(r) < len(root) {
			root, point = r, unescape.Replace(fields[4])
		}
	}
	if root == "" {
		return nil, fmt.Errorf("no reachable cgroup v2 mount")
	}
	var ancestryErr error
	// cgroup.type is exposed only on non-root cgroups.
	if _, err := os.Stat(filepath.Join(point, "cgroup.type")); err == nil {
		var fullPoint, fullPath string
		fullPoint, fullPath, ancestryErr = fullCgroupPath(filepath.Join(point, strings.TrimPrefix(path, root)))
		if ancestryErr == nil {
			point, path, root = fullPoint, fullPath, "/"
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	var groups []groupCPU
	for {
		dir := filepath.Join(point, strings.TrimPrefix(path, root))
		info, err := os.Stat(dir)
		if err != nil {
			return nil, err
		}
		g := groupCPU{path: path, inode: info.Sys().(*syscall.Stat_t).Ino}
		limit, err := os.ReadFile(filepath.Join(dir, "cpu.max"))
		// At the real hierarchy root (or with the CPU controller disabled)
		// no quota can be configured locally. Continue checking ancestors.
		if err != nil && !os.IsNotExist(err) {
			return nil, err
		}
		g.max = strings.TrimSpace(string(limit))
		stat, err := os.ReadFile(filepath.Join(dir, "cpu.stat"))
		if err != nil {
			return nil, err
		}
		var n int
		for _, line := range strings.Split(string(stat), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 || (fields[0] != "nr_throttled" && fields[0] != "throttled_usec") {
				continue
			}
			val, err := strconv.ParseUint(fields[1], 10, 64)
			if err != nil {
				return nil, err
			}
			if fields[0] == "nr_throttled" {
				g.periods = val
			} else {
				g.micros = val
			}
			n++
		}
		if g.max != "" && n != 2 {
			return nil, fmt.Errorf("incomplete cpu.stat for %s", path)
		}
		groups = append(groups, g)
		if path == root {
			break
		}
		path = filepath.Dir(path)
	}
	return groups, ancestryErr
}

func coreCounters() map[uint32]cpuTicks {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}
	out := map[uint32]cpuTicks{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 9 || !strings.HasPrefix(fields[0], "cpu") || fields[0] == "cpu" {
			continue
		}
		id, err := strconv.ParseUint(fields[0][3:], 10, 32)
		if err != nil {
			return nil
		}
		var t cpuTicks
		// user through steal. guest and guest_nice already contribute to user/nice.
		for i := 1; i <= 8; i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return nil
			}
			t.total += v
			if i == 6 || i == 7 {
				t.interrupt += v
			}
			if i == 8 {
				t.steal = v
			}
		}
		out[uint32(id)] = t
	}
	return out
}

func (p *Probe) readCPUContext(migrations uint64) cpuContext {
	if p.procTarget == 0 {
		return cpuContext{}
	}
	c := cpuContext{originUS: p.OriginUS, cfsMigrations: migrations}
	c.groupRead.StartUS = MonoUS()
	groups, err := groupCounters(p.procTarget)
	c.groupRead.EndUS = MonoUS()
	c.groups, c.hiddenAncestors = groups, err != nil && len(groups) > 0
	c.cfsHierarchyChanged = p.ExactCFSThrottle() && !p.sameCFSHierarchy(groups)
	c.coreRead.StartUS = MonoUS()
	c.cores = coreCounters()
	c.coreRead.EndUS = MonoUS()
	return c
}

// A recording can adopt its baseline clock origin after probe attachment.
func counterReads(old, cur diagnose.Span, origin int64) *diagnose.CounterReads {
	relative := func(read diagnose.Span) diagnose.Span {
		return diagnose.Span{StartUS: read.StartUS - origin, EndUS: read.EndUS - origin}
	}
	return &diagnose.CounterReads{Previous: relative(old), Current: relative(cur)}
}

func appendCPUContext(f *diagnose.Facts, old, cur cpuContext) {
	q := diagnose.Quality{CounterReads: counterReads(old.groupRead, cur.groupRead, cur.originUS), Scope: "cgroup", Status: "ok", Reasons: []string{}}
	if cur.cfsMigrations != old.cfsMigrations {
		delta := cur.cfsMigrations - old.cfsMigrations
		q.Migrations = &delta
		q.Status, q.Reasons = "unavailable", []string{"cgroup_membership_changed"}
	} else if old.cfsHierarchyChanged || cur.cfsHierarchyChanged {
		q.Status, q.Reasons = "unavailable", []string{"cgroup_hierarchy_changed"}
	} else if len(old.groups) == 0 || len(cur.groups) != len(old.groups) {
		q.Status, q.Reasons = "unavailable", []string{"cgroup_hierarchy_unverified"}
	} else {
		for i, g := range cur.groups {
			p := old.groups[i]
			if g.inode != p.inode || g.path != p.path || g.max != p.max || g.micros < p.micros || g.periods < p.periods {
				q.Status, q.Reasons = "unavailable", []string{"cgroup_hierarchy_changed"}
				break
			}
		}
	}
	if q.Status == "ok" {
		for i, g := range cur.groups {
			d := diagnose.CgroupCPU{Path: g.path, Max: g.max, NrThrottled: g.periods - old.groups[i].periods, ThrottledUS: g.micros - old.groups[i].micros}
			q.Cgroups = append(q.Cgroups, d)
			if d.ThrottledUS > 0 {
				f.Evidence = append(f.Evidence, diagnose.Evidence{ID: fmt.Sprintf("cgroup-%d", i), Object: f.Victim, Window: f.Window, Metric: diagnose.CgroupThrottled, Value: int64(d.ThrottledUS), Unit: "us", Samples: 1, Sources: []string{"cgroup2:" + filepath.Join(d.Path, "cpu.stat"), "cgroup2:" + filepath.Join(d.Path, "cpu.max")}})
			}
		}
	}
	if q.Status == "ok" && (old.hiddenAncestors || cur.hiddenAncestors) {
		q.Status, q.Reasons = "partial", []string{"cgroup_ancestors_hidden"}
	}
	f.DataQuality = append(f.DataQuality, q)
	// Only CPUs contributing occupied-peer time can confound a CPU verdict.
	seen := map[uint32]bool{}
	unavailable := false
	for _, e := range f.Evidence {
		if e.Metric != diagnose.CPURun || e.Object.CPU == nil {
			continue
		}
		cpu := *e.Object.CPU
		if seen[cpu] {
			continue
		}
		seen[cpu] = true
		a, okA := old.cores[cpu]
		b, okB := cur.cores[cpu]
		if !okA || !okB || b.total <= a.total || b.interrupt < a.interrupt || b.steal < a.steal {
			unavailable = true
			continue
		}
		exposed := b.interrupt - a.interrupt + b.steal - a.steal
		if exposed > b.total-a.total {
			// /proc/stat iowait may decrease on a busy system.
			unavailable = true
			continue
		}
		ratio := 1000 * exposed / (b.total - a.total)
		// Linux exports /proc/stat in USER_HZ (100 on arm64 and amd64).
		f.Evidence = append(f.Evidence, diagnose.Evidence{ID: fmt.Sprintf("cpu-irq-us-%d", cpu), Object: diagnose.Object{CPU: &cpu}, Window: f.Window, Metric: diagnose.IRQTime, TickUS: 10_000, Value: int64(exposed) * 10_000, Unit: "us", Samples: 1, Sources: []string{"proc:stat:irq+softirq+steal"}})
		if ratio >= 100 {
			f.Evidence = append(f.Evidence, diagnose.Evidence{ID: fmt.Sprintf("cpu-exposure-%d", cpu), Object: diagnose.Object{CPU: &cpu}, Window: f.Window, Metric: diagnose.CPUExposure, Value: int64(ratio), Unit: "permille", Samples: 1, Sources: []string{"proc:stat:irq+softirq+steal"}})
		}
	}
	if len(seen) > 0 {
		q := diagnose.Quality{CounterReads: counterReads(old.coreRead, cur.coreRead, cur.originUS), Scope: "cpu_accounting", Status: "ok", Reasons: []string{}}
		if unavailable {
			q.Status, q.Reasons = "unavailable", []string{"cpu_ticks_unavailable"}
		}
		f.DataQuality = append(f.DataQuality, q)
	}
}
