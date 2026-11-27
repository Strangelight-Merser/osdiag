// Package labsvc drives the same serial HTTP worker in each CPU experiment.
package labsvc

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"syscall"
	"unsafe"

	"osdiag/internal/collect"
)

type identity struct {
	TID uint32 `json:"tid"`
	CPU uint32 `json:"cpu"`
}
type request struct {
	identity
	StartUS   int64  `json:"start_us"`
	EndUS     int64  `json:"end_us"`
	ReadError string `json:"read_error,omitempty"`
	Checksum  uint64 `json:"checksum"`
}

// Each caller is a dedicated goroutine. Exiting while locked retires the
// affinitized thread so that unrelated Go work cannot inherit its CPU mask.
func pin(cpu int) (identity, error) {
	runtime.LockOSThread()
	if cpu < 0 || cpu >= 1024 {
		return identity{}, fmt.Errorf("CPU %d outside supported affinity mask", cpu)
	}
	var mask [128]byte
	mask[cpu/8] = 1 << uint(cpu%8)
	_, _, e := syscall.RawSyscall(syscall.SYS_SCHED_SETAFFINITY, 0, uintptr(len(mask)), uintptr(unsafe.Pointer(&mask)))
	if e != 0 {
		return identity{}, fmt.Errorf("bind CPU %d: %w", cpu, e)
	}
	// getcpu(2) on the two supported Linux ABIs.
	number := uintptr(168)
	if runtime.GOARCH == "amd64" {
		number = 309
	}
	var actual uint32
	_, _, e = syscall.RawSyscall(number, uintptr(unsafe.Pointer(&actual)), 0, 0)
	if e != 0 {
		return identity{}, e
	}
	return identity{uint32(syscall.Gettid()), actual}, nil
}
func compute(x uint64, rounds int) uint64 {
	for i := 0; i < rounds; i++ {
		x ^= x << 13
		x ^= x >> 7
		x ^= x << 17
	}
	return x
}

type startup struct {
	id  identity
	err error
}
type service struct {
	url    string
	worker identity
	close  func()
}

func serve(cpu, rounds int, origin int64, file *os.File) (service, error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return service{}, err
	}
	jobs := make(chan chan request)
	ready := make(chan startup)
	done := make(chan struct{})
	go func() {
		defer close(done)
		id, err := pin(cpu)
		ready <- startup{id, err}
		if err != nil {
			return
		}
		buf := aligned(blockSize)
		var index int64
		for reply := range jobs {
			r := request{identity: id, StartUS: collect.MonoUS() - origin}
			r.Checksum = compute(1, rounds)
			if file != nil {
				index = (index + 997) % (fileSize / blockSize)
				if err := readBlock(file, buf, index*blockSize); err != nil {
					r.ReadError = err.Error()
				}
			}
			r.EndUS = collect.MonoUS() - origin
			reply <- r
		}
	}()
	started := <-ready
	if started.err != nil {
		ln.Close()
		return service{}, started.err
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reply := make(chan request, 1)
		jobs <- reply
		json.NewEncoder(w).Encode(<-reply)
	})}
	go srv.Serve(ln)
	return service{"http://" + ln.Addr().String(), started.id, func() { srv.Shutdown(context.Background()); close(jobs); <-done }}, nil
}

func threadCPUUS() int64 {
	var ts syscall.Timespec
	_, _, e := syscall.RawSyscall(syscall.SYS_CLOCK_GETTIME, 3, uintptr(unsafe.Pointer(&ts)), 0)
	if e != 0 {
		panic(e)
	}
	return ts.Nano() / 1000
}

func interfere(cpu int) (identity, func() int64, error) {
	stop := make(chan struct{})
	done := make(chan int64, 1)
	ready := make(chan startup)
	go func() {
		id, err := pin(cpu)
		ready <- startup{id, err}
		if err != nil {
			return
		}
		start := threadCPUUS()
		x := uint64(1)
		for {
			select {
			case <-stop:
				runtime.KeepAlive(x)
				done <- threadCPUUS() - start
				return
			default:
				x = compute(x, 4096)
			}
		}
	}()
	r := <-ready
	if r.err != nil {
		return identity{}, nil, r.err
	}
	return r.id, func() int64 { close(stop); return <-done }, nil
}
