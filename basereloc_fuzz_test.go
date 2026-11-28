package pe_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

// baseRelocBody builds one 16-byte relocation block with four entries. With
// highAdj the first entry is IMAGE_REL_BASED_HIGHADJ followed by its parameter
// word, which the decoder must count once.
func baseRelocBody(highAdj bool) []byte {
	body := make([]byte, 16)
	binary.LittleEndian.PutUint32(body, 0x1000)
	binary.LittleEndian.PutUint32(body[4:], 16)
	entries := []uint16{
		pe.RelocBasedDir64<<12 | 0x10,
		pe.RelocBasedDir64<<12 | 0x20,
		pe.RelocBasedDir64<<12 | 0x30,
		pe.RelocBasedAbsolute << 12,
	}
	if highAdj {
		entries[0] = pe.RelocBasedHighAdj<<12 | 0x10
		entries[1] = 0x1234
	}
	for i, e := range entries {
		binary.LittleEndian.PutUint16(body[8+i*2:], e)
	}
	return body
}

func FuzzBaseRelocs(f *testing.F) {
	f.Add(testfixture.DirectoryPE(true, pe.DataDirectoryBaseReloc, baseRelocBody(false)))
	f.Add(testfixture.DirectoryPE(true, pe.DataDirectoryBaseReloc, baseRelocBody(true)))
	f.Add(testfixture.DirectoryPE(false, pe.DataDirectoryBaseReloc, baseRelocBody(false)))
	// Block header promises more bytes than the directory holds.
	truncated := testfixture.DirectoryPE(true, pe.DataDirectoryBaseReloc, baseRelocBody(false))
	binary.LittleEndian.PutUint32(truncated[512+4:], 24)
	f.Add(truncated)
	f.Add(testfixture.DirectoryPE(true, pe.DataDirectoryBaseReloc, []byte{1, 2, 3}))
	f.Add(testfixture.Minimal(true, 1))
	f.Add([]byte("MZ\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := pe.New(data)
		if err != nil {
			return
		}
		relocs, err := parsed.BaseRelocs(data)
		if err != nil {
			// Errors must classify with the documented sentinels (docs/parsing.md).
			if !errors.Is(err, pe.ErrInvalidBaseReloc) && !errors.Is(err, pe.ErrBaseRelocLimit) &&
				!errors.Is(err, pe.ErrOutOfBounds) && !errors.Is(err, pe.ErrIntegerOverflow) &&
				!errors.Is(err, pe.ErrInvalidHeader) && !errors.Is(err, pe.ErrSectionLimit) {
				t.Fatalf("BaseRelocs returned undocumented error class: %v", err)
			}
			if relocs != nil {
				t.Fatalf("BaseRelocs returned non-nil directory with error %v", err)
			}
			return
		}
		if relocs == nil {
			return
		}
		if len(relocs.Blocks) > pe.MaxBaseRelocBlocks || relocs.TotalEntries > pe.MaxBaseRelocEntries {
			t.Fatalf("unbounded base relocs: blocks=%d entries=%d", len(relocs.Blocks), relocs.TotalEntries)
		}
		entries, active, blockBytes := 0, 0, uint64(0)
		for i, b := range relocs.Blocks {
			if b.BlockSize < 8 || b.BlockSize%2 != 0 {
				t.Fatalf("block %d: invalid block size %d", i, b.BlockSize)
			}
			if want := int((b.BlockSize - 8) / 2); b.EntryCount != want {
				t.Fatalf("block %d: EntryCount %d, want %d", i, b.EntryCount, want)
			}
			if b.ActiveCount > b.EntryCount {
				t.Fatalf("block %d: ActiveCount %d exceeds EntryCount %d", i, b.ActiveCount, b.EntryCount)
			}
			entries += b.EntryCount
			active += b.ActiveCount
			blockBytes += uint64(b.BlockSize)
		}
		if relocs.TotalEntries != entries || relocs.ActiveEntries != active {
			t.Fatalf("directory totals (%d, %d) disagree with blocks (%d, %d)",
				relocs.TotalEntries, relocs.ActiveEntries, entries, active)
		}
		if parsed.OptionalHeader.NumberOfRvaAndSizes <= pe.DataDirectoryBaseReloc {
			t.Fatalf("base reloc blocks without a directory entry: %+v", relocs)
		}
		if dir := parsed.OptionalHeader.DataDirectories[pe.DataDirectoryBaseReloc]; blockBytes > uint64(dir.Size) {
			t.Fatalf("blocks span %d bytes, more than the declared directory size %d", blockBytes, dir.Size)
		}
	})
}
