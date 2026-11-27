package collect

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"
)

// A cgroup namespace may expose the container itself as "/". Reopen its
// target directory on the full cgroup2 mount when host procfs is visible.
// File handles refer to the same kernel node independently of namespace paths.
func fullCgroupPath(leaf string) (mount, path string, err error) {
	const hostMount = "/proc/1/root/sys/fs/cgroup"
	full, err := os.Open(hostMount)
	if err != nil {
		return "", "", err
	}
	defer full.Close()
	original, err := os.Stat(leaf)
	if err != nil {
		return "", "", err
	}
	mountInfo, err := full.Stat()
	if err != nil {
		return "", "", err
	}
	if original.Sys().(*syscall.Stat_t).Dev != mountInfo.Sys().(*syscall.Stat_t).Dev {
		return "", "", fmt.Errorf("cgroup mounts refer to different filesystems")
	}
	if _, err = os.Stat(hostMount + "/cgroup.type"); !os.IsNotExist(err) {
		return "", "", fmt.Errorf("full cgroup hierarchy unavailable")
	}
	// Linux UAPI name_to_handle_at/open_by_handle_at for the two supported
	// architectures. The frozen syscall package omits these on amd64.
	var nameToHandle, openByHandle uintptr
	switch runtime.GOARCH {
	case "arm64":
		nameToHandle, openByHandle = 264, 265
	case "amd64":
		nameToHandle, openByHandle = 303, 304
	default:
		return "", "", fmt.Errorf("unsupported cgroup handle ABI")
	}
	var handle struct {
		Size  uint32
		Type  int32
		Bytes [128]byte
	}
	handle.Size = uint32(len(handle.Bytes))
	name, err := syscall.BytePtrFromString(leaf)
	if err != nil {
		return "", "", err
	}
	var mountID int32
	const atFDCWD = ^uintptr(99)
	_, _, errno := syscall.Syscall6(nameToHandle, atFDCWD, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(&handle)), uintptr(unsafe.Pointer(&mountID)), 0, 0)
	if errno != 0 {
		return "", "", errno
	}
	fd, _, errno := syscall.Syscall(openByHandle, full.Fd(), uintptr(unsafe.Pointer(&handle)), syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_DIRECTORY)
	if errno != 0 {
		return "", "", errno
	}
	defer syscall.Close(int(fd))
	node, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil {
		return "", "", err
	}
	root, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", full.Fd()))
	if err != nil {
		return "", "", err
	}
	p, err := filepath.Rel(root, node)
	if err != nil || p == ".." || strings.HasPrefix(p, "../") {
		return "", "", fmt.Errorf("unexpected cgroup handle path")
	}
	reopened, err := os.Stat(filepath.Join(hostMount, p))
	if err != nil || !os.SameFile(original, reopened) {
		return "", "", fmt.Errorf("cgroup changed during lookup")
	}
	return hostMount, filepath.Join("/", p), nil
}
