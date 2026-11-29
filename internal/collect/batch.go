package collect

import "osdiag/internal/diagnose"

// A wait owns all of its scheduler history. Assign it as one record so that a
// CPU slice is never paired with a wait from a different drain.
type eventBatch struct {
	waits     []Wait
	intervals []diagnose.Evidence
	samples   []diagnose.StackSample
}

const maxPendingPerKind = 8192

type pendingEvents struct {
	eventBatch
	cfs              []cfsSpan
	cfsDropped       uint64
	overflow         uint64
	observationStart int64
}

// Interval timestamps name completion (start, cutoff]; point samples use
// [start, cutoff). Late records retain their original timestamps for replay.
func partition[T any](pending, incoming []T, origin, start, cutoff int64, point bool, stamp func(T) int64) (ready, future []T, late, dropped uint64) {
	for _, records := range [][]T{pending, incoming} {
		for _, record := range records {
			at := stamp(record)
			if at < origin || !point && at == origin {
				continue
			}
			if at > cutoff || point && at == cutoff {
				if len(future) < maxPendingPerKind {
					future = append(future, record)
				} else {
					dropped++
				}
				continue
			}
			if at < start || !point && at == start {
				late++
			}
			ready = append(ready, record)
		}
	}
	return
}

func (p *pendingEvents) take(in eventBatch, span diagnose.Span) (out eventBatch, q diagnose.Quality) {
	var l1, l2, l3, d1, d2, d3 uint64
	out.waits, p.waits, l1, d1 = partition(p.waits, in.waits, p.observationStart, span.StartUS, span.EndUS, false, func(w Wait) int64 { return w.EndUS })
	out.intervals, p.intervals, l2, d2 = partition(p.intervals, in.intervals, p.observationStart, span.StartUS, span.EndUS, false, func(e diagnose.Evidence) int64 { return e.Window.EndUS })
	out.samples, p.samples, l3, d3 = partition(p.samples, in.samples, p.observationStart, span.StartUS, span.EndUS, true, func(s diagnose.StackSample) int64 { return s.TimeUS })
	late, lost := l1+l2+l3, p.overflow
	p.overflow = d1 + d2 + d3
	q = diagnose.Quality{Scope: "collector", Status: "ok", LateEvents: &late, LostEvents: &lost, Reasons: []string{}}
	if late+lost > 0 {
		q.Status = "partial"
	}
	return
}
