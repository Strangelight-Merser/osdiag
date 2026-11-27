package collect

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestSymbolRange(t *testing.T) {
	symbols := []namedAddress{{address: 100, size: 2, name: "a"}, {address: 200, name: "b"}}
	for pc, want := range map[uint64]string{99: "", 100: "resolved", 101: "resolved", 102: "", 200: "nearest_unbounded", 900: "nearest_unbounded"} {
		if _, status := findSymbol(symbols, pc); status != want {
			t.Fatalf("pc=%d status=%s want=%s", pc, status, want)
		}
	}
}

func TestMappingReusedByDlopen(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("native dlopen fixture requires cc")
	}
	dir := t.TempDir()
	for _, label := range []string{"old", "new"} {
		source := filepath.Join(dir, label+".c")
		if err := os.WriteFile(source, []byte("int "+label+"_function(void) { return 42; }"), 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(cc, "-shared", "-fPIC", "-Wl,--build-id=sha1", source, "-o", filepath.Join(dir, label+".so")).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v", out, err)
		}
	}
	source := filepath.Join(dir, "loader.c")
	const code = `#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    const char *paths[] = {"./old.so", "./new.so"};
    const char *funcs[] = {"old_function", "new_function"};
    for (int i = 0; i < 2; i++) {
        void *lib = dlopen(paths[i], RTLD_NOW);
        if (!lib) return 1;
        void *pc = dlsym(lib, funcs[i]);
        if (!pc) return 1;
        printf("%lx\n", (unsigned long)pc); fflush(stdout);
        char c; if (read(0, &c, 1) != 1) return 1;
        dlclose(lib);
    }
    return 0;
}`
	if err := os.WriteFile(source, []byte(code), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "loader")
	if out, err := exec.Command(cc, source, "-ldl", "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	cmd := exec.Command(bin)
	cmd.Dir = dir
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	reader := bufio.NewReader(out)
	proc := fmt.Sprintf("/proc/%d", cmd.Process.Pid)
	var old capturedFrame
	var oldPC uint64
	for i := 0; i < 2; i++ {
		var pc uint64
		if _, err := fmt.Fscanf(reader, "%x\n", &pc); err != nil {
			t.Fatal(err)
		}
		mf, err := os.Open(filepath.Join(proc, "maps"))
		if err != nil {
			t.Fatal(err)
		}
		maps := execMaps(mf)
		mf.Close()
		images := map[uint64]*elfImage{}
		var proof capturedFrame
		for _, m := range maps {
			if pc < m.start || pc >= m.end {
				continue
			}
			image := loadImage(proc, m)
			if image == nil || len(image.buildID) != 40 {
				t.Fatalf("unreadable build id for %s", m.path)
			}
			images[m.start] = image
			if _, err := hex.Decode(proof.BuildID[:], []byte(image.buildID)); err != nil {
				t.Fatal(err)
			}
			proof.Status = 1
			proof.Offset = pc - m.start + m.offset
		}
		f := verifiedFrame(proc, maps, images, pc, proof)
		if f.Status != "resolved" || f.Symbol != []string{"old_function", "new_function"}[i] {
			t.Fatal(f)
		}
		if i == 0 {
			old, oldPC = proof, pc
		} else {
			if pc != oldPC {
				t.Fatalf("fixture did not reuse PC: %x / %x", pc, oldPC)
			}
			f = verifiedFrame(proc, maps, images, oldPC, old)
			if f.Status != "unverified_mapping" || f.Symbol != "" {
				t.Fatal(f)
			}
			t.Logf("reused PC %#x, old ID %x, new ID %x, old frame status=%s", pc, old.BuildID, proof.BuildID, f.Status)
		}
		if _, err := in.Write([]byte{'x'}); err != nil {
			t.Fatal(err)
		}
	}
}
