package collect

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
)

func TestRunnablePairTransitions(t *testing.T) {
	native := filepath.Join(t.TempDir(), "transitions")
	fixture := "testdata/runnable_pair.c"
	run := func(name string, args ...string) {
		t.Helper()
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	run("cc", "-I../../bpf", fixture, "-o", native)
	run(native)
	if os.Getenv("OSDIAG_KERNEL_TEST") == "" {
		return
	}
	object := native + ".o"
	run("clang", "-target", "bpfel", "-O2", "-g", "-I../../build", "-I../../bpf", "-c", fixture, "-o", object)
	spec, err := ebpf.LoadCollectionSpec(object)
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()
	code, _, err := coll.Programs["exercise"].Test(make([]byte, 64))
	if err != nil || code != 0 {
		t.Fatalf("kernel transitions: assertion %d, %v", code, err)
	}
	t.Log("kernel BPF test-run with synthetic timestamps: sleep 110–710 ms, wait 710–720 ms, overlap 0 ms, rewoken=true")
}
