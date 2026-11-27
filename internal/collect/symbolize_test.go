package collect

import (
	"debug/elf"
	"strings"
	"testing"
)

func TestMappedFileOffsetAndExecLoad(t *testing.T) {
	maps := execMaps(strings.NewReader("1000-2000 r--p 00000000 08:01 2 /lib/a b.so\n7000-8000 r-xp 00003000 08:01 2 /lib/a b.so\n"))
	if len(maps) != 1 || maps[0].path != "/lib/a b.so" {
		t.Fatal(maps)
	}
	image := &elfImage{loads: []elf.ProgHeader{{Type: elf.PT_LOAD, Off: 0x2800, Vaddr: 0xb800, Filesz: 0x1800, Flags: elf.PF_X}}, symbols: []namedAddress{{address: 0xc100, size: 0x80, name: "worker"}}}
	images := map[uint64]*elfImage{0x7000: image}
	frame := userFrame("", maps, images, 0x7112)
	if frame.Symbol != "worker" || frame.Offset != 0x12 || frame.Module != "/lib/a b.so" || frame.Status != "resolved" {
		t.Fatal(frame)
	}
	image.symbols = nil
	frame = userFrame("", maps, images, 0x7112)
	if frame.Offset != 0x3112 || frame.Status != "module_offset" {
		t.Fatal(frame)
	}
}

func TestBlockQualityCountersAreWindowLocal(t *testing.T) {
	old := scopeCounts{lost: 3, missing: 4, readErr: 5}
	clean := scopeQuality("block", old, old)
	if clean.Status != "ok" || *clean.ReadErr != 0 || *clean.MissingPair != 0 || *clean.LostEvents != 0 {
		t.Fatal(clean)
	}
	next := old
	next.readErr++
	damaged := scopeQuality("block", old, next)
	if damaged.Status != "unavailable" || *damaged.ReadErr != 1 {
		t.Fatal(damaged)
	}
}
