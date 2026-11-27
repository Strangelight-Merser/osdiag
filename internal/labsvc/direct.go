package labsvc

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const blockSize = 4096
const fileSize = 64 << 20

func aligned(size int) []byte {
	raw := make([]byte, size+blockSize-1)
	offset := int(-uintptr(unsafe.Pointer(&raw[0])) & (blockSize - 1))
	return raw[offset : offset+size]
}

// Populate every extent: unwritten fallocate extents can return zeroes
// without submitting a read to the block layer.
func dataFile(dir string) (*os.File, error) {
	tmp, err := os.CreateTemp(dir, "osdiag-read-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	if err = syscall.Fallocate(int(tmp.Fd()), 0, 0, fileSize); err != nil {
		return nil, err
	}
	chunk := make([]byte, 1<<20)
	for i := range chunk {
		chunk[i] = byte(i%251 + 1)
	}
	for off := 0; off < fileSize; off += len(chunk) {
		if _, err = tmp.Write(chunk); err != nil {
			return nil, err
		}
	}
	if err = tmp.Sync(); err != nil {
		return nil, err
	}
	return os.OpenFile(tmp.Name(), os.O_RDONLY|syscall.O_DIRECT, 0)
}

func readBlock(f *os.File, b []byte, offset int64) error {
	n, err := syscall.Pread(int(f.Fd()), b, offset)
	if err != nil {
		return err
	}
	if n != len(b) {
		return fmt.Errorf("short direct read %d/%d", n, len(b))
	}
	return nil
}
