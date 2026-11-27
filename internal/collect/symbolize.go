package collect

import (
	"bufio"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"osdiag/internal/diagnose"
)

type namedAddress struct {
	address, size uint64
	name, module  string
}

func readKernelSymbols() []namedAddress {
	f, err := os.Open("/proc/kallsyms")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []namedAddress
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 3 || !strings.Contains("tTwW", fields[1]) {
			continue
		}
		addr, err := strconv.ParseUint(fields[0], 16, 64)
		if err != nil || addr == 0 {
			continue
		}
		mod := "vmlinux"
		if len(fields) > 3 {
			mod = strings.Trim(fields[3], "[]")
		}
		out = append(out, namedAddress{address: addr, name: fields[2], module: mod})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].address < out[j].address })
	return out
}
func findSymbol(entries []namedAddress, pc uint64) (namedAddress, string) {
	i := sort.Search(len(entries), func(i int) bool { return entries[i].address > pc }) - 1
	if i < 0 {
		return namedAddress{}, ""
	}
	s := entries[i]
	if s.size == 0 {
		return s, "nearest_unbounded"
	}
	if pc-s.address < s.size {
		return s, "resolved"
	}
	return namedAddress{}, ""
}

type mapping struct {
	start, end, offset, inode uint64
	path                      string
}

func execMaps(r io.Reader) []mapping {
	var out []mapping
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		var fields [5]string
		for i := range fields {
			line = strings.TrimLeft(line, " \t")
			end := strings.IndexAny(line, " \t")
			if end < 0 {
				fields[i] = line
				line = ""
				break
			}
			fields[i], line = line[:end], line[end:]
		}
		if !strings.Contains(fields[1], "x") {
			continue
		}
		lo, hi, ok := strings.Cut(fields[0], "-")
		if !ok {
			continue
		}
		a, e1 := strconv.ParseUint(lo, 16, 64)
		b, e2 := strconv.ParseUint(hi, 16, 64)
		off, e3 := strconv.ParseUint(fields[2], 16, 64)
		ino, e4 := strconv.ParseUint(fields[4], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil || e4 != nil || a >= b {
			continue
		}
		out = append(out, mapping{a, b, off, ino, strings.TrimLeft(line, " \t")})
	}
	return out
}

type elfImage struct {
	buildID string
	loads   []elf.ProgHeader
	symbols []namedAddress
}

func loadImage(proc string, m mapping) *elfImage {
	paths := []string{filepath.Join(proc, "map_files", fmt.Sprintf("%x-%x", m.start, m.end))}
	if filepath.IsAbs(m.path) {
		paths = append(paths, filepath.Join(proc, "root", m.path))
	}
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			continue
		}
		st, err := file.Stat()
		if err != nil || st.Sys().(*syscall.Stat_t).Ino != m.inode {
			file.Close()
			continue
		}
		bin, err := elf.NewFile(file)
		if err != nil {
			file.Close()
			continue
		}
		image := &elfImage{buildID: gnuBuildID(bin)}
		for _, p := range bin.Progs {
			if p.Type == elf.PT_LOAD && p.Flags&elf.PF_X != 0 {
				image.loads = append(image.loads, p.ProgHeader)
			}
		}
		normal, _ := bin.Symbols()
		dynamic, _ := bin.DynamicSymbols()
		for _, s := range append(normal, dynamic...) {
			if elf.ST_TYPE(s.Info) == elf.STT_FUNC && s.Section != elf.SHN_UNDEF && s.Name != "" {
				image.symbols = append(image.symbols, namedAddress{address: s.Value, size: s.Size, name: s.Name})
			}
		}
		sort.Slice(image.symbols, func(i, j int) bool { return image.symbols[i].address < image.symbols[j].address })
		bin.Close()
		file.Close()
		return image
	}
	return nil
}
func userFrame(proc string, maps []mapping, images map[uint64]*elfImage, pc uint64) diagnose.ResolvedFrame {
	for _, m := range maps {
		if pc < m.start || pc >= m.end {
			continue
		}
		off := m.offset + (pc - m.start)
		frame := diagnose.ResolvedFrame{Module: m.path, Offset: off, Status: "module_offset"}
		if m.inode == 0 {
			return frame
		}
		image, seen := images[m.start]
		if !seen {
			image = loadImage(proc, m)
			images[m.start] = image
		}
		if image != nil {
			for _, p := range image.loads {
				if off < p.Off || off-p.Off >= p.Filesz {
					continue
				}
				va := p.Vaddr + (off - p.Off)
				if s, status := findSymbol(image.symbols, va); status != "" {
					frame.Symbol = s.name
					frame.Offset = va - s.address
					frame.Status = status
				}
				break
			}
		}
		return frame
	}
	return diagnose.ResolvedFrame{Status: "unmapped"}
}

// GNU build-id notes use 4-byte aligned fields. The kernel returns up to 20
// identity bytes, zero-padded. Ignore other notes or unsupported encodings.
func gnuBuildID(bin *elf.File) string {
	note := bin.Section(".note.gnu.build-id")
	if note == nil || note.Size > 512 {
		return ""
	}
	data, err := note.Data()
	if err != nil || len(data) < 16 {
		return ""
	}
	order := bin.ByteOrder
	size := order.Uint32(data[4:8])
	if order.Uint32(data[:4]) != 4 || order.Uint32(data[8:12]) != 3 || string(data[12:16]) != "GNU\x00" ||
		size == 0 || size > 20 || int(size) > len(data)-16 {
		return ""
	}
	var id [20]byte
	copy(id[:], data[16:16+size])
	return hex.EncodeToString(id[:])
}

type capturedFrame struct {
	Status  uint32
	BuildID [20]byte
	Offset  uint64
}

func verifiedFrame(proc string, maps []mapping, images map[uint64]*elfImage, pc uint64, seen capturedFrame) diagnose.ResolvedFrame {
	frame := diagnose.ResolvedFrame{Status: "unverified_mapping"}
	const buildIDValid = 1 // Linux BPF_STACK_BUILD_ID_VALID
	if seen.Status != buildIDValid {
		return frame
	}
	frame.BuildID = hex.EncodeToString(seen.BuildID[:])
	frame.FileOffset = &seen.Offset
	for _, m := range maps {
		if pc < m.start || pc >= m.end || pc-m.start+m.offset != seen.Offset {
			continue
		}
		image, cached := images[m.start]
		if !cached {
			image = loadImage(proc, m)
			images[m.start] = image
		}
		if image == nil || image.buildID != frame.BuildID {
			return frame
		}
		valid := userFrame(proc, maps, images, pc)
		valid.BuildID, valid.FileOffset = frame.BuildID, frame.FileOffset
		return valid
	}
	return frame
}

func (p *Probe) userMappingProofs(samples []diagnose.StackSample) map[int32][32]capturedFrame {

	// One raw stack ID can span multiple mapping generations. Merge proof
	// per frame, and withhold the label on any disagreement or missing proof.
	builds := map[int32][32]capturedFrame{}
	userProof := map[int32][32]capturedFrame{}
	for _, s := range samples {
		if s.UserID < 0 {
			continue
		}
		var proof [32]capturedFrame
		if s.MappingStackID != nil && *s.MappingStackID >= 0 {
			key := *s.MappingStackID
			var seen bool
			if proof, seen = builds[key]; !seen {
				if err := p.obj.UserBuildStacks.Lookup(uint32(key), &proof); err != nil {
					proof = [32]capturedFrame{}
				}
				builds[key] = proof
			}
		}
		if old, ok := userProof[s.UserID]; ok {
			for i := range proof {
				if old[i] != proof[i] {
					proof[i] = capturedFrame{}
				}
			}
		}
		userProof[s.UserID] = proof
	}
	return userProof
}

func (p *Probe) symbolize(f *diagnose.Facts) {
	if len(f.StackFrames) == 0 {
		return
	}
	if p.kernelSymbols == nil {
		p.kernelSymbols = readKernelSymbols()
	}
	proc := filepath.Dir(p.faultPath)
	var maps []mapping
	if file, err := os.Open(filepath.Join(proc, "maps")); err == nil {
		maps = execMaps(file)
		file.Close()
	}
	images := map[uint64]*elfImage{}
	kernel := map[int32]bool{}
	for _, s := range f.StackSamples {
		if s.KernelID >= 0 {
			kernel[s.KernelID] = true
		}
	}
	userProof := p.userMappingProofs(f.StackSamples)
	f.StackSymbols = map[string]diagnose.ResolvedFrame{}
	f.StackFrameKeys = map[int32][]string{}
	for id, pcs := range f.StackFrames {
		for i, pc := range pcs {
			key := fmt.Sprintf("0x%x", pc)
			f.StackFrameKeys[id] = append(f.StackFrameKeys[id], key)

			var frame diagnose.ResolvedFrame
			if kernel[id] {
				frame.Status = "unknown_kernel_symbol"
				if s, status := findSymbol(p.kernelSymbols, pc); status != "" {
					frame = diagnose.ResolvedFrame{Symbol: s.name, Module: s.module, Offset: pc - s.address, Status: status}
				}
			} else {
				frame = verifiedFrame(proc, maps, images, pc, userProof[id][i])
			}
			// Only exact ranges supply a function name to consumers that use Symbol.
			if frame.Status == "nearest_unbounded" {
				frame.NearestSymbol, frame.Symbol = frame.Symbol, ""
			}
			if old, seen := f.StackSymbols[key]; seen && (old.NearestSymbol != frame.NearestSymbol || old.Status != frame.Status || old.BuildID != frame.BuildID || old.Offset != frame.Offset || old.Symbol != frame.Symbol || old.Module != frame.Module || !sameFileOffset(old.FileOffset, frame.FileOffset)) {
				frame = diagnose.ResolvedFrame{Status: "unverified_mapping"}
			}
			f.StackSymbols[key] = frame
		}
	}
}

func sameFileOffset(a, b *uint64) bool {
	return a == b || a != nil && b != nil && *a == *b
}
