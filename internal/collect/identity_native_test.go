package collect

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Hold a worker alive across pthread_exit() in the leader, then let both die.
func TestThreadGroupAfterLeaderExit(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("native pthread fixture requires cc")
	}
	dir := t.TempDir()
	source := filepath.Join(dir, "group.c")
	const program = `#define _GNU_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/syscall.h>
static void *worker(void *arg) {
    printf("%ld\n", syscall(SYS_gettid)); fflush(stdout);
    char c;
    read(STDIN_FILENO, &c, 1);
    return NULL;
}
int main(void) {
    pthread_t t;
    if (pthread_create(&t, NULL, worker, NULL)) return 1;
    pthread_exit(NULL);
}
`
	if err := os.WriteFile(source, []byte(program), 0600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "group")
	if out, err := exec.Command(cc, "-pthread", source, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v", out, err)
	}
	cmd := exec.Command(bin)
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
	defer func() {
		if cmd.ProcessState == nil {
			cmd.Process.Kill()
			cmd.Wait()
		}
	}()
	pid := uint32(cmd.Process.Pid)
	var tid uint32
	if _, err := fmt.Fscan(bufio.NewReader(out), &tid); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		_, err := readTask(pid, pid)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil || time.Now().After(deadline) {
			t.Fatalf("leader still alive: %v", err)
		}
		time.Sleep(time.Millisecond)
	}
	group, err := readTask(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readTask(pid, tid); err != nil {
		t.Fatal(err)
	}
	if gone, err := group.exited(0); gone || err != nil {
		t.Fatalf("group gone=%v err=%v", gone, err)
	}
	t.Logf("PID %d leader exited, worker %d live, group starttime=%d", pid, tid, group.birth)
	if _, err := io.WriteString(in, "x"); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if gone, err := group.exited(0); !gone || err != nil {
		t.Fatalf("group gone=%v err=%v", gone, err)
	}
}
