package collect

import (
	"os"
	"osdiag/internal/diagnose"
	"testing"
)

func TestCgroupHierarchy(t *testing.T) {
	if os.Getenv("OSDIAG_TEST_CGROUP_HIERARCHY") == "" {
		t.Skip("needs privileged Linux cgroup v2 and host procfs")
	}
	groups, err := groupCounters(uint32(os.Getpid()))
	if err != nil {
		t.Fatal(err)
	}
	if len(groups) < 2 || groups[len(groups)-1].path != "/" || groups[len(groups)-1].max != "" {
		t.Fatalf("incomplete hierarchy %+v", groups)
	}
	t.Logf("visible through real root: %+v", groups)
}

func TestQuotaChangesInvalidateDeltas(t *testing.T) {
	for _, next := range []groupCPU{
		{path: "/new", max: "20000 100000", inode: 1, micros: 120},
		{path: "/old", max: "max 100000", inode: 1, micros: 120},
		{path: "/old", max: "20000 100000", inode: 1, micros: 90},
		{path: "/old", max: "20000 100000", inode: 2, micros: 120},
	} {
		f := diagnose.Facts{}
		old := cpuContext{groups: []groupCPU{{path: "/old", max: "20000 100000", inode: 1, micros: 100}}}
		appendCPUContext(&f, old, cpuContext{groups: []groupCPU{next}})
		if len(f.Evidence) != 0 || f.DataQuality[0].Status != "unavailable" {
			t.Fatal(f)
		}
	}
}

func TestExposureFromRelevantCoreDeltas(t *testing.T) {
	cpu := uint32(3)
	f := diagnose.Facts{Evidence: []diagnose.Evidence{{Metric: diagnose.CPURun, Object: diagnose.Object{CPU: &cpu}}}}
	old := cpuContext{cores: map[uint32]cpuTicks{3: {total: 1000, interrupt: 20, steal: 5}}}
	cur := cpuContext{cores: map[uint32]cpuTicks{3: {total: 1100, interrupt: 28, steal: 7}, 4: {total: 100, interrupt: 100}}}
	appendCPUContext(&f, old, cur)
	if len(f.Evidence) != 2 || f.Evidence[1].Metric != diagnose.CPUExposure || f.Evidence[1].Value != 100 || *f.Evidence[1].Object.CPU != 3 {
		t.Fatal(f.Evidence)
	}
}
