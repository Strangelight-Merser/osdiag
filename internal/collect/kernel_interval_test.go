package collect

import (
	"encoding/binary"
	"testing"

	"osdiag/internal/diagnose"
)

func TestKernelIntervalSourcesAndUnknownSyscall(t *testing.T) {
	for _, tc := range []struct {
		kind, arg      uint32
		metric, source string
	}{
		{5, 0, diagnose.Reclaim, "vmscan:mm_vmscan_direct_reclaim_begin"},
		{5, 1, diagnose.Reclaim, "vmscan:mm_vmscan_memcg_reclaim_begin"},
		{6, 9999, "syscall:#9999", "raw_syscalls:sys_enter"},
	} {
		var raw [24]byte
		binary.LittleEndian.PutUint32(raw[16:], tc.kind)
		binary.LittleEndian.PutUint32(raw[20:], tc.arg)
		var p Probe
		if err := p.decodeInterval(raw[:]); err != nil {
			t.Fatal(err)
		}
		if len(p.intervals) != 1 || p.intervals[0].Metric != tc.metric || p.intervals[0].Sources[0] != tc.source {
			t.Fatalf("event %d/%d decoded to %+v", tc.kind, tc.arg, p.intervals)
		}
	}
}
