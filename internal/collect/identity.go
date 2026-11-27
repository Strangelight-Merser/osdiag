package collect

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

type taskIdentity struct {
	tgid  uint32
	birth uint64
}

// Select the task under its original TGID on every read, so a recycled TID
// belonging to another thread group never matches the original task.
func readTask(pid, tid uint32) (taskIdentity, error) {
	group := tid == 0
	if group {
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
	groupPath := fmt.Sprintf("/proc/%d/task", tgid)
	birth, alive, err := taskStat(fmt.Sprintf("%s/%d/stat", groupPath, tid))
	if err != nil {
		return taskIdentity{}, err
	}
	if !alive && group {
		tasks, err := os.ReadDir(groupPath)
		if err != nil {
			return taskIdentity{}, err
		}
		for _, task := range tasks {
			_, live, err := taskStat(groupPath + "/" + task.Name() + "/stat")
			if taskGone(err) {
				continue
			}
			if err != nil {
				return taskIdentity{}, err
			}
			if live {
				alive = true
				break
			}
		}
	}
	if !alive {
		return taskIdentity{}, os.ErrNotExist
	}
	return taskIdentity{uint32(tgid), birth}, nil
}

func taskStat(path string) (birth uint64, alive bool, err error) {
	stat, err := os.ReadFile(path)
	if err != nil {
		return 0, false, err
	}
	end := strings.LastIndexByte(string(stat), ')')
	fields := strings.Fields(string(stat[end+1:]))
	if end < 0 || len(fields) < 20 {
		return 0, false, fmt.Errorf("invalid task stat in %s", path)
	}
	birth, err = strconv.ParseUint(fields[19], 10, 64)
	return birth, fields[0] != "Z" && fields[0] != "X", err
}

func taskGone(err error) bool {
	return errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ESRCH)
}

func (id taskIdentity) exited(tid uint32) (bool, error) {
	if id.tgid == 0 {
		return false, nil
	}
	cur, err := readTask(id.tgid, tid)
	if taskGone(err) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return cur != id, nil
}
