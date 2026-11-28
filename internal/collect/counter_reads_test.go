package collect

import (
	"osdiag/internal/diagnose"
	"testing"
)

func TestCounterSnapshotsUseFinalRecordingOrigin(t *testing.T) {
	old := cpuContext{originUS: 1000, groupRead: diagnose.Span{StartUS: 2000, EndUS: 2010}}
	cur := cpuContext{originUS: 500, groupRead: diagnose.Span{StartUS: 3000, EndUS: 3020}}
	var f diagnose.Facts
	appendCPUContext(&f, old, cur)
	got := f.DataQuality[0].CounterReads
	want := diagnose.CounterReads{Previous: diagnose.Span{StartUS: 1500, EndUS: 1510}, Current: diagnose.Span{StartUS: 2500, EndUS: 2520}}
	if got == nil || *got != want {
		t.Fatalf("reads = %+v, want %+v", got, want)
	}
}
