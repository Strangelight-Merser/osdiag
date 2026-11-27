package diagnose

import "sort"

func (s Span) valid() bool          { return s.StartUS >= 0 && s.StartUS < s.EndUS }
func (s Span) duration() int64      { return s.EndUS - s.StartUS }
func (s Span) contains(t Span) bool { return s.StartUS <= t.StartUS && t.EndUS <= s.EndUS }
func (s Span) intersect(t Span) Span {
	return Span{max(s.StartUS, t.StartUS), min(s.EndUS, t.EndUS)}
}

// union merges overlapping observations before their durations are summed.
func union(spans []Span) []Span {
	sort.Slice(spans, func(i, j int) bool { return spans[i].StartUS < spans[j].StartUS })
	out := spans[:0]
	for _, s := range spans {
		n := len(out)
		if n > 0 && s.StartUS <= out[n-1].EndUS {
			out[n-1].EndUS = max(out[n-1].EndUS, s.EndUS)
		} else {
			out = append(out, s)
		}
	}
	return out
}

func without(s Span, excluded []Span) []Span {
	var out []Span
	for _, x := range excluded {
		if x.StartUS >= s.EndUS {
			break
		}
		if x.EndUS <= s.StartUS {
			continue
		}
		if s.StartUS < x.StartUS {
			out = append(out, Span{s.StartUS, x.StartUS})
		}
		s.StartUS = max(s.StartUS, x.EndUS)
	}
	if s.valid() {
		out = append(out, s)
	}
	return out
}

func spanDuration(spans []Span) int64 {
	var us int64
	for _, s := range spans {
		us += s.duration()
	}
	return us
}
