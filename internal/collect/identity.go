package collect

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

type taskIdentity struct {
	tgid  uint32
	birth uint64
}

// Select the task under its original TGID on every read, so a recycled TID
// belonging to another thread group never matches the original task.
func readTask(pid, tid uint32) (taskIdentity, error) {
	if tid == 0 {
		tid = pid
	}
	path := fmt.Sprintf("/proc/%d", tid)
	if pid != 0 {
		path = fmt.Sprintf("/proc/%d/task/%d", pid, tid)
	}
	status, err := os.ReadFile(path + "/status")
	if err != nil {
		return taskIdentity{}, err
	}
	var tgid uint64
	for _, line := range strings.Split(string(status), "\n") {
		if field, ok := strings.CutPrefix(line, "Tgid:"); ok {
			tgid, err = strconv.ParseUint(strings.TrimSpace(field), 10, 32)
			break
		}
	}
	if err != nil || tgid == 0 {
		return taskIdentity{}, fmt.Errorf("invalid TGID in %s/status", path)
	}
	if pid != 0 && uint32(tgid) != pid {
		return taskIdentity{}, fmt.Errorf("TID %d belongs to TGID %d, expected %d", tid, tgid, pid)
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/stat", tgid, tid))
	if err != nil {
		return taskIdentity{}, err
	}
	end := strings.LastIndexByte(string(stat), ')')
	fields := strings.Fields(string(stat[end+1:]))
	if end < 0 || len(fields) < 20 {
		return taskIdentity{}, fmt.Errorf("invalid task stat for TID %d", tid)
	}
	if fields[0] == "Z" || fields[0] == "X" {
		return taskIdentity{}, os.ErrNotExist
	}
	birth, err := strconv.ParseUint(fields[19], 10, 64)
	return taskIdentity{uint32(tgid), birth}, err
}

func (id taskIdentity) exited(tid uint32) (bool, error) {
	if id.tgid == 0 {
		return false, nil
	}
	cur, err := readTask(id.tgid, tid)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return cur != id, nil
}
