package collect

import (
	"encoding/binary"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"

	"osdiag/internal/diagnose"
)

// Native Linux ABIs. arm64 exposes epoll_pwait instead of legacy epoll_wait.
var syscallNames = map[string]map[uint32]string{
	"arm64": {
		63: "read", 64: "write", 67: "pread64", 68: "pwrite64",
		82: "fsync", 83: "fdatasync", 98: "futex", 101: "nanosleep", 115: "clock_nanosleep",
		22: "epoll_pwait", 73: "ppoll", 56: "openat", 57: "close",
		222: "mmap", 226: "mprotect", 214: "brk", 215: "munmap", 233: "madvise",
	},
	"amd64": {
		0: "read", 1: "write", 17: "pread64", 18: "pwrite64",
		74: "fsync", 75: "fdatasync", 202: "futex", 35: "nanosleep", 230: "clock_nanosleep",
		232: "epoll_wait", 281: "epoll_pwait", 7: "poll", 271: "ppoll", 257: "openat", 3: "close",
		9: "mmap", 10: "mprotect", 12: "brk", 11: "munmap", 28: "madvise",
	},
}

func currentSyscall(nr uint32) string {
	if name := syscallNames[runtime.GOARCH][nr]; name != "" {
		return name
	}
	return fmt.Sprintf("#%d", nr)
}

const (
	samplingWindowUS   = 5_000_000
	samplingCooldownUS = 30_000_000
)

// RequestComplete runs on the serial request consumer. All times are microseconds.
func (p *Probe) RequestComplete(duration, baseline int64) error {
	if baseline <= 0 || duration-baseline <= max(baseline, 1000) {
		p.slowStreak = 0
		return nil
	}
	p.slowStreak++
	if p.slowStreak < 2 {
		return nil
	}
	return p.triggerSampling()
}

func (p *Probe) triggerSampling() error {
	now := MonoUS()
	if now < p.nextSamplingUS {
		return nil
	}
	if err := p.obj.StackUntil.Put(uint32(0), uint64(now+samplingWindowUS)*1000); err != nil {
		return err
	}
	p.sampling = diagnose.SamplingWindow{Epoch: p.sampling.Epoch + 1, Span: diagnose.Span{StartUS: now - p.OriginUS, EndUS: now + samplingWindowUS - p.OriginUS}}
	p.nextSamplingUS = now + samplingWindowUS + samplingCooldownUS
	p.slowStreak = 0
	return nil
}

func (p *Probe) decodeStack(raw []byte) error {
	order := binary.LittleEndian
	s := diagnose.StackSample{TimeUS: int64(order.Uint64(raw)/1000) - p.OriginUS,
		KernelID: int32(order.Uint32(raw[8:])), UserID: int32(order.Uint32(raw[12:]))}
	reasons := [...]string{"background", "syscall", "futex_sleep", "pread_sleep", "reclaim"}
	reason := order.Uint32(raw[16:])
	if reason >= uint32(len(reasons)) {
		return fmt.Errorf("unknown stack reason %d", reason)
	}
	s.Reason = reasons[reason]
	if nr := int32(order.Uint32(raw[24:])); nr >= 0 {
		s.Syscall = currentSyscall(uint32(nr))
	}
	for _, id := range []int32{s.KernelID, s.UserID} {
		if id < 0 || p.stackFrames[id] != nil {
			continue
		}
		var frames [32]uint64
		if err := p.obj.Stacks.Lookup(uint32(id), &frames); err != nil {
			return err
		}
		n := 0
		for n < len(frames) && frames[n] != 0 {
			n++
		}
		p.stackFrames[id] = frames[:n]
	}
	buildStackID := int32(order.Uint32(raw[20:]))
	s.MappingStackID = &buildStackID
	p.samples = append(p.samples, s)
	return nil
}

func (p *Probe) appendStacks(f *diagnose.Facts, assigned bool) {
	if p.sampling.Epoch != 0 && p.sampling.EndUS > f.Window.StartUS {
		sampling := p.sampling
		f.Sampling = &sampling
	}
	for _, s := range p.samples {
		if assigned || s.TimeUS >= f.Window.StartUS && s.TimeUS < f.Window.EndUS {
			f.StackSamples = append(f.StackSamples, s)
			for _, id := range []int32{s.KernelID, s.UserID} {
				if id < 0 {
					continue
				}
				if f.StackFrames == nil {
					f.StackFrames = map[int32][]uint64{}
				}
				f.StackFrames[id] = p.stackFrames[id]
			}
		}
	}
	p.symbolize(f)
}

// Thread stat fields 10 and 12 are cumulative minor and major faults.
// Field 22 distinguishes a reused numeric TID. Omit unreadable counters.
type faultReading struct {
	at, count int64
	birth     string
}

func readFaults(path string) faultReading {
	data, err := os.ReadFile(path)
	if err != nil {
		return faultReading{}
	}
	end := strings.LastIndexByte(string(data), ')')
	if end < 0 {
		return faultReading{}
	}
	fields := strings.Fields(string(data[end+1:]))
	if len(fields) < 20 {
		return faultReading{}
	}
	minor, e1 := strconv.ParseInt(fields[7], 10, 64)
	major, e2 := strconv.ParseInt(fields[9], 10, 64)
	if e1 != nil || e2 != nil {
		return faultReading{}
	}
	return faultReading{MonoUS(), minor + major, fields[19]}
}
func (p *Probe) addFaults(f *diagnose.Facts) {
	prev := p.previousFaults
	cur := readFaults(p.faultPath)
	p.previousFaults = cur
	if prev.birth == "" || prev.birth != cur.birth || cur.count < prev.count {
		return
	}
	f.Evidence = append(f.Evidence, diagnose.Evidence{ID: fmt.Sprintf("faults-%d", cur.at-p.OriginUS),
		Object: f.Victim, Window: diagnose.Span{StartUS: prev.at - p.OriginUS, EndUS: cur.at - p.OriginUS}, Metric: "page_fault_count",
		Value: cur.count - prev.count, Unit: "count", Samples: 1, Sources: []string{"proc:tid/stat"}})
}
