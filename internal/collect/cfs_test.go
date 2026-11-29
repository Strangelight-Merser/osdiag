package collect

import (
	"encoding/binary"
	"os"
	"reflect"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"osdiag/internal/diagnose"
)

func TestCFSSpanWindow(t *testing.T) {
	p := Probe{OriginUS: 100, procTarget: 37, cfsTGID: 31, cfsGroups: []groupCPU{{inode: 57}}}
	var raw [40]byte
	order := binary.LittleEndian
	order.PutUint64(raw[:], 190999)
	order.PutUint64(raw[8:], 210123)
	order.PutUint64(raw[16:], 57)
	order.PutUint32(raw[24:], 0)
	order.PutUint32(raw[28:], 5)
	order.PutUint64(raw[32:], 17777)
	p.decodeCFSSpan(raw[:])

	pending := pendingEvents{}
	now := diagnose.Span{StartUS: 0, EndUS: 100}
	next := diagnose.Span{StartUS: 100, EndUS: 200}
	var quality qualityCounters
	start := p.cfsClosed[0].cfsStart
	first := p.cfsWindow(now, map[cfsStart]bool{start: true}, &pending, &quality)
	if len(first) != 1 || first[0].Object.CgroupID == nil || *first[0].Object.CgroupID != 57 || first[0].Window != (diagnose.Span{StartUS: 90, EndUS: 100}) || first[0].Value != 10 || len(pending.cfs) != 1 || quality.cfsLate != 0 || cfsWindowQuality(qualityCounters{}, quality).Status != "ok" {
		t.Fatal("incorrect first-window projection", first, pending, quality)
	}
	p.cfsClosed = nil
	p.intervals = p.cfsWindow(next, nil, &pending, &quality)
	if len(pending.cfs) != 0 {
		t.Fatal("completion retained past its window")
	}
	f, err := p.facts(diagnose.Object{TID: &p.procTarget}, next, Baseline{}, nil, nil, qualityCounters{}, true)
	if err != nil || len(f.Evidence) != 1 {
		t.Fatal(f, err)
	}
	e := f.Evidence[0]
	if e.Object.CgroupID == nil || *e.Object.CgroupID != 57 || e.Object.CPU == nil || *e.Object.CPU != 0 || *e.Object.TGID != 31 || *e.Object.TID != 37 ||
		e.Window != (diagnose.Span{StartUS: 90, EndUS: 110}) || e.Value != 20 || e.Samples != 1 || e.Unit != "us" ||
		e.Metric != diagnose.CFSThrottleSpan || !reflect.DeepEqual(e.Sources, []string{"sched:sched_cfs_throttle", "sched:sched_cfs_unthrottle"}) {
		t.Fatalf("decoded span %+v", e)
	}
}

func TestCFSCutoffProjection(t *testing.T) {
	// Synthetic scheduler records. Compare sources independently of the
	// order in which CPUs complete and the hash map enumerates open starts.
	window := diagnose.Span{StartUS: 100, EndUS: 200}
	start := cfsStart{group: 1, cpu: 4, ns: 90000}
	end := func(us int64) cfsSpan { return cfsSpan{start, uint64(us) * 1000} }
	for _, tc := range []struct {
		name           string
		open           bool
		drain, pending []cfsSpan
		want           []diagnose.Span
		late           uint64
	}{
		{"only open", true, nil, nil, []diagnose.Span{{StartUS: 100, EndUS: 200}}, 0},
		{"only pending", false, nil, []cfsSpan{end(201)}, []diagnose.Span{{StartUS: 100, EndUS: 200}}, 0},
		{"only drain", false, []cfsSpan{end(201)}, nil, []diagnose.Span{{StartUS: 100, EndUS: 200}}, 0},
		{"open and future drain", true, []cfsSpan{end(201)}, nil, []diagnose.Span{{StartUS: 100, EndUS: 200}}, 0},
		{"closed exactly at cutoff", true, []cfsSpan{end(200)}, nil, []diagnose.Span{{StartUS: 90, EndUS: 200}}, 0},
		{"closed before cutoff", true, []cfsSpan{end(150)}, nil, []diagnose.Span{{StartUS: 90, EndUS: 150}}, 0},
		{"late end at left boundary", true, []cfsSpan{end(100)}, nil, []diagnose.Span{{StartUS: 90, EndUS: 100}}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Probe{cfsClosed: tc.drain}
			open := map[cfsStart]bool{}
			if tc.open {
				open[start] = true
			}
			pending := pendingEvents{cfs: tc.pending}
			q := qualityCounters{}
			got := p.cfsWindow(window, open, &pending, &q)
			var windows []diagnose.Span
			for _, e := range got {
				windows = append(windows, e.Window)
			}
			if !reflect.DeepEqual(windows, tc.want) || q.cfsLate != tc.late {
				t.Fatal(windows, q.cfsLate)
			}
		})
	}
}

func TestCFSMultipleWindowsAndNestedGroups(t *testing.T) {
	p := Probe{}
	seed := cfsStart{group: 1, cpu: 3, ns: 50900}
	nested := cfsStart{group: 2, cpu: 3, ns: 50800}
	other := cfsStart{group: 1, cpu: 0, ns: 58000}
	future := cfsStart{group: 3, cpu: 7, ns: 100000}
	open := map[cfsStart]bool{seed: true, nested: true, other: true, future: true}
	p.cfsClosed = []cfsSpan{{seed, 251000}, {nested, 80000}}
	pending := pendingEvents{}
	q := qualityCounters{}
	got := p.cfsWindow(diagnose.Span{StartUS: 0, EndUS: 100}, open, &pending, &q)
	if len(got) != 3 || *got[0].Object.CPU != 0 || got[0].Window != (diagnose.Span{StartUS: 58, EndUS: 100}) ||
		got[1].Window != (diagnose.Span{StartUS: 50, EndUS: 80}) || got[2].Window != (diagnose.Span{StartUS: 50, EndUS: 100}) {
		t.Fatal("mixed CPU/ancestor cutoffs", got)
	}
	p.cfsClosed = nil
	got = p.cfsWindow(diagnose.Span{StartUS: 100, EndUS: 200}, nil, &pending, &q)
	if len(got) != 1 || got[0].Window != (diagnose.Span{StartUS: 100, EndUS: 200}) || len(pending.cfs) != 1 {
		t.Fatal(got, pending)
	}
	got = p.cfsWindow(diagnose.Span{StartUS: 200, EndUS: 300}, nil, &pending, &q)
	if len(got) != 1 || got[0].Window != (diagnose.Span{StartUS: 50, EndUS: 251}) || len(pending.cfs) != 0 {
		t.Fatal(got, pending)
	}
}

func TestCFSQuality(t *testing.T) {
	old := qualityCounters{cfs: schedCfsCounts{LostEvents: 3, MissingPair: 2, MapFull: 1}}
	for _, tc := range []struct {
		name   string
		change func(*qualityCounters)
		status string
	}{
		{"clean", func(*qualityCounters) {}, "ok"},
		{"lost", func(c *qualityCounters) { c.cfs.LostEvents++ }, "partial"},
		{"missing", func(c *qualityCounters) { c.cfs.MissingPair++ }, "partial"},
		{"full", func(c *qualityCounters) { c.cfs.MapFull++ }, "partial"},
		{"late", func(c *qualityCounters) { c.cfsLate++ }, "partial"},
		{"buffer overflow", func(c *qualityCounters) { c.cfsDropped++ }, "partial"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cur := old
			tc.change(&cur)
			for _, exact := range []bool{false, true} {
				p := Probe{prevQuality: old}
				if exact {
					p.cfsGroups = []groupCPU{{inode: 9}}
				}
				var f diagnose.Facts
				p.windowQuality(&f, cur)
				found := false
				for _, q := range f.DataQuality {
					if q.Scope != "cfs_throttle" {
						continue
					}
					found = true
					if q.Status != tc.status || *q.LostEvents != cur.cfs.LostEvents-old.cfs.LostEvents+cur.cfsDropped ||
						*q.MissingPair != cur.cfs.MissingPair-old.cfs.MissingPair || *q.MapFull != cur.cfs.MapFull-old.cfs.MapFull || *q.LateEvents != cur.cfsLate {
						t.Fatal(q)
					}
				}
				if found != exact {
					t.Fatal("incorrect exact-mode scope")
				}
			}
		})
	}
}

func TestCFSHierarchyChangedSinceAttach(t *testing.T) {
	p := Probe{cfsGroups: []groupCPU{{inode: 4}, {inode: 1}}}
	if !p.sameCFSHierarchy([]groupCPU{{inode: 4, max: "new quota"}, {inode: 1}}) {
		t.Fatal("same filter")
	}
	moved := []groupCPU{{inode: 5}, {inode: 1}}
	ctx := cpuContext{groups: moved, cfsHierarchyChanged: !p.sameCFSHierarchy(moved)}
	f := diagnose.Facts{}
	appendCPUContext(&f, ctx, ctx)
	if f.DataQuality[0].Status != "unavailable" || f.DataQuality[0].Reasons[0] != "cgroup_hierarchy_changed" {
		t.Fatal("stale filter used after two snapshots in new group", f)
	}
}

func TestCFSMembershipEpoch(t *testing.T) {
	a := cpuContext{groups: []groupCPU{{inode: 41}}, cfsMigrations: 7}
	for _, tc := range []struct {
		name  string
		end   uint64
		moves uint64
	}{
		{"single A to B", 42, 1},
		{"round trip A to B to A", 41, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := cpuContext{groups: []groupCPU{{inode: tc.end}}, cfsHierarchyChanged: tc.end != 41, cfsMigrations: 7 + tc.moves}
			var f diagnose.Facts
			appendCPUContext(&f, a, b)
			q := f.DataQuality[0]
			if q.Status != "unavailable" || !reflect.DeepEqual(q.Reasons, []string{"cgroup_membership_changed"}) || len(q.Cgroups) != 0 || q.Migrations == nil || *q.Migrations != tc.moves {
				t.Fatal(q)
			}
		})
	}
}

func TestCFSMigrationAtCutoff(t *testing.T) {
	before := qualityCounters{cfs: schedCfsCounts{Migrations: 7}}
	after := qualityCounters{cfs: schedCfsCounts{Migrations: 8}}
	if !boundaryErrors(before, after) || boundaryErrors(after, after) {
		t.Fatal("a migration inside the cutoff bracket must invalidate adjoining windows")
	}
}

// Run the actual raw_tp programs with synthetic tracepoint arguments on Linux.
// This checks the wire ABI, filtering and pairing independently of an OLK patch.
func TestCFSRawPrograms(t *testing.T) {
	if os.Getenv("OSDIAG_KERNEL_TEST") == "" {
		t.Skip("requires privileged BPF test-run")
	}
	spec, err := loadSched()
	if err != nil {
		t.Fatal(err)
	}
	var p Probe
	if err = spec.LoadAndAssign(&p.obj, nil); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	const group = uint64(0x100000023)
	if err = p.obj.TargetCgroups.Put(group, uint8(1)); err != nil {
		t.Fatal(err)
	}
	run := func(prog *ebpf.Program, args []uint64) {
		t.Helper()
		if _, err := prog.Run(&ebpf.RunOptions{Context: args}); err != nil {
			t.Fatal(err)
		}
	}
	// An unreadable task pointer must invalidate membership, even without a TID match.
	run(p.obj.OsdiagCgroupAttach, []uint64{0, 0, 0, 0})
	open := p.obj.OsdiagCfsThrottle
	close := p.obj.OsdiagCfsUnthrottle
	run(open, []uint64{group + 1, 5, 2, 25000, 100000})
	run(open, []uint64{group, 5, 2, 25000, 100000})
	var key schedCfsKey
	var start uint64
	it := p.obj.CfsOpen.Iterate()
	if !it.Next(&key, &start) || key.CgroupId != group || key.Cpu != 5 || start == 0 || it.Next(&key, &start) || it.Err() != nil {
		t.Fatal(key, start, it.Err())
	}
	p.cfsGroups = []groupCPU{{inode: group}}
	isOpen, err := p.cfsOpenAt(int64(start/1000) + 1)
	if err != nil || len(isOpen) != 1 || !isOpen[cfsStart{group: group, cpu: 5, ns: start}] {
		t.Fatal("open span missing at cutoff", err)
	}
	p.reader, err = ringbuf.NewReader(p.obj.Events)
	if err != nil {
		t.Fatal(err)
	}
	run(close, []uint64{group, 5, 9, 8000000})
	run(close, []uint64{group, 4, 1, 0}) // before both hooks attach
	attach := uint64(monoNS())
	if err = p.obj.CfsAttachNs.Put(uint32(0), attach); err != nil {
		t.Fatal(err)
	}
	run(close, []uint64{group, 4, 1, ^uint64(0)}) // in flight at attachment
	run(close, []uint64{group, 4, 1, 0}) // genuinely missing
	// A pre-attach empty runqueue can report zero throttled task time.
	// Discard the unpaired end and degrade the first window.
	run(close, []uint64{group, 4, 0, 0})
	if err = p.reader.Flush(); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []struct {
		start, duration uint64
		cpu, nr         uint32
	}{{start, 8000000, 5, 9}, {attach, ^uint64(0), 4, 1}} {
		rec, err := p.reader.Read()
		if err != nil {
			t.Fatal(err)
		}
		raw := rec.RawSample
		o := binary.LittleEndian
		if len(raw) != 40 || o.Uint64(raw) != expected.start || o.Uint64(raw[8:]) < expected.start || o.Uint64(raw[16:]) != group ||
			o.Uint32(raw[24:]) != expected.cpu || o.Uint32(raw[28:]) != expected.nr || o.Uint64(raw[32:]) != expected.duration {
			t.Fatal("unexpected throttle event", expected, raw)
		}
	}
	if _, err = p.reader.Read(); err != ringbuf.ErrFlushed {
		t.Fatal("unexpected event", err)
	}
	q, err := p.readProbeCounters()
	if err != nil || q.cfs != (schedCfsCounts{MissingPair: 2, Migrations: 1}) || cfsWindowQuality(qualityCounters{}, q).Status != "partial" {
		t.Fatal(q.cfs, err)
	}
	it = p.obj.CfsOpen.Iterate()
	if it.Next(&key, &start) || it.Err() != nil {
		t.Fatal("leaked pair", key, it.Err())
	}
	// Exercise the one-shot recording entry point while a span is open,
	// then again after its future end has been delivered.
	run(open, []uint64{group, 7, 2, 25000, 100000})
	if err = p.obj.CfsOpen.Lookup(schedCfsKey{CgroupId: group, Cpu: 7}, &start); err != nil {
		t.Fatal(err)
	}
	window := diagnose.Span{StartUS: int64(start/1000) - 1, EndUS: MonoUS()}
	for _, closed := range []bool{false, true} {
		if closed {
			run(close, []uint64{group, 7, 1, 8000000})
		}
		f, err := p.Facts(diagnose.Object{}, window, Baseline{}, nil, nil)
		if err != nil || len(f.Evidence) != 1 || f.Evidence[0].Window != (diagnose.Span{StartUS: int64(start / 1000), EndUS: window.EndUS}) || *f.Evidence[0].Object.CPU != 7 {
			t.Fatal("one-shot cutoff", closed, f.Evidence, err)
		}
	}

}
