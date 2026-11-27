package collect

import (
	"testing"

	"osdiag/internal/diagnose"
)

func TestCrossWindowCompletion(t *testing.T) {
	call := diagnose.Evidence{Window: diagnose.Span{StartUS: 700000, EndUS: 1000100}, Metric: "syscall:poll"}
	for _, earlyDrain := range []bool{false, true} {
		p := pendingEvents{}
		first, second := eventBatch{}, eventBatch{}
		if earlyDrain {
			first.intervals = []diagnose.Evidence{call}
		} else {
			second.intervals = []diagnose.Evidence{call}
		}
		got, _ := p.take(first, diagnose.Span{StartUS: 0, EndUS: 1000000})
		if len(got.intervals) != 0 {
			t.Fatal("assigned before completion")
		}
		got, q := p.take(second, diagnose.Span{StartUS: 1000000, EndUS: 2000000})
		if len(got.intervals) != 1 || got.intervals[0].Window != call.Window || *q.LateEvents != 0 {
			t.Fatal(got, q)
		}
		probe := Probe{intervals: got.intervals}
		f, err := probe.facts(diagnose.Object{}, diagnose.Span{StartUS: 1000000, EndUS: 2000000}, Baseline{}, nil, nil, qualityCounters{}, true)
		if err != nil || len(f.Evidence) != 1 || f.Evidence[0].Value != 300100 || f.Evidence[0].Window != call.Window {
			t.Fatalf("completed call lost in Facts: %+v, %v", f.Evidence, err)
		}
		got, _ = p.take(eventBatch{}, diagnose.Span{StartUS: 2000000, EndUS: 3000000})
		if len(got.intervals) != 0 {
			t.Fatal("duplicate")
		}
	}
}

func TestLateAndOverflowAreAccounted(t *testing.T) {
	p := pendingEvents{}
	record := Wait{StartUS: 5, EndUS: 10}
	future := make([]Wait, maxPendingPerKind+1)
	for i := range future {
		future[i] = Wait{StartUS: 21, EndUS: 25}
	}
	in := eventBatch{waits: append(future, record)}
	got, q := p.take(in, diagnose.Span{StartUS: 10, EndUS: 20})
	if len(got.waits) != 1 || *q.LateEvents != 1 || q.Status != "partial" {
		t.Fatal(q)
	}
	got, q = p.take(eventBatch{}, diagnose.Span{StartUS: 20, EndUS: 30})
	if len(got.waits) != maxPendingPerKind || *q.LostEvents != 1 || q.Status != "partial" {
		t.Fatal(q)
	}
}

func TestQualityBoundaryChange(t *testing.T) {
	a := qualityCounters{}
	b := a
	b.w2[1].lost++
	if !boundaryErrors(a, b) || boundaryErrors(b, b) {
		t.Fatal("syscall loss not isolated to the boundary")
	}
	b = a
	b.stack.Ok++
	if boundaryErrors(a, b) {
		t.Fatal("successful stack sample degraded decision quality")
	}
}
