package pe_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

// exceptionBody builds entries RUNTIME_FUNCTION records: 12-byte x64 entries or
// 8-byte ARM entries (BeginAddress plus UnwindData).
func exceptionBody(entries, entrySize int) []byte {
	body := make([]byte, entries*entrySize)
	for i := range entries {
		binary.LittleEndian.PutUint32(body[i*entrySize:], uint32(0x1000+i*0x100))
		if entrySize == 12 {
			binary.LittleEndian.PutUint32(body[i*entrySize+4:], uint32(0x1080+i*0x100))
		}
		binary.LittleEndian.PutUint32(body[i*entrySize+entrySize-4:], uint32(0x2000+i))
	}
	return body
}

func FuzzExceptions(f *testing.F) {
	f.Add(testfixture.DirectoryPE(true, pe.DataDirectoryException, exceptionBody(2, 12)))
	arm := testfixture.DirectoryPE(true, pe.DataDirectoryException, exceptionBody(2, 8))
	binary.LittleEndian.PutUint16(arm[132:], pe.MachineARM64)
	f.Add(arm)
	f.Add(testfixture.DirectoryPE(false, pe.DataDirectoryException, exceptionBody(2, 12)[:10]))
	f.Add(testfixture.DirectoryPE(true, pe.DataDirectoryException, exceptionBody(1, 12)[:8]))
	f.Add(testfixture.Minimal(true, 1))
	f.Add([]byte("MZ\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := pe.New(data)
		if err != nil {
			return
		}
		entries, err := parsed.Exceptions(data)
		if err != nil {
			// Errors must classify with the documented sentinels (docs/parsing.md).
			if !errors.Is(err, pe.ErrInvalidException) && !errors.Is(err, pe.ErrExceptionLimit) &&
				!errors.Is(err, pe.ErrOutOfBounds) && !errors.Is(err, pe.ErrIntegerOverflow) &&
				!errors.Is(err, pe.ErrInvalidHeader) && !errors.Is(err, pe.ErrSectionLimit) {
				t.Fatalf("Exceptions returned undocumented error class: %v", err)
			}
			if entries != nil {
				t.Fatalf("Exceptions returned partial entries with error %v", err)
			}
			return
		}
		if len(entries) > pe.MaxExceptionEntries {
			t.Fatalf("entry count %d exceeds MaxExceptionEntries %d", len(entries), pe.MaxExceptionEntries)
		}
		entrySize := 12
		switch parsed.FileHeader.Machine {
		case pe.MachineARMNT, pe.MachineARM64, pe.MachineARM64EC:
			entrySize = 8
		}
		if entrySize == 8 {
			for i, e := range entries {
				if e.EndAddress != 0 {
					t.Fatalf("entry %d: ARM RUNTIME_FUNCTION has EndAddress %#x", i, e.EndAddress)
				}
			}
		}
		if parsed.OptionalHeader.NumberOfRvaAndSizes <= pe.DataDirectoryException {
			if entries != nil {
				t.Fatalf("%d entries without an exception directory entry", len(entries))
			}
			return
		}
		dir := parsed.OptionalHeader.DataDirectories[pe.DataDirectoryException]
		if want := int(dir.Size) / entrySize; len(entries) != want {
			t.Fatalf("entry count %d, want %d for directory size %d", len(entries), want, dir.Size)
		}
	})
}
