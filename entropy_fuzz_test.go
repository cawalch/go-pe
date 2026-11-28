package pe_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

func FuzzSectionEntropy(f *testing.F) {
	// Minimal images place 512-byte section bodies at file offsets 512 and 1024.
	zeros := testfixture.Minimal(true, 2)
	ramp := bytes.Clone(zeros)
	for i := 512; i < 1536; i++ {
		ramp[i] = byte(i)
	}
	overlay := append(bytes.Clone(ramp), bytes.Repeat([]byte{0x5a}, 256)...)
	// Section 0 of a PE32+ Minimal image starts at offset 392: SizeOfRawData at
	// +16 and PointerToRawData at +20.
	virtualOnly := bytes.Clone(zeros)
	binary.LittleEndian.PutUint32(virtualOnly[392+16:], 0)
	binary.LittleEndian.PutUint32(virtualOnly[392+20:], 0x30303030)
	f.Add(zeros)
	f.Add(ramp)
	f.Add(overlay)
	f.Add(virtualOnly)
	f.Add(testfixture.Minimal(false, 1))
	f.Add([]byte("MZ\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		parsed, err := pe.New(data)
		if err != nil {
			return
		}
		for i := range parsed.Sections {
			sec := &parsed.Sections[i]
			got, err := parsed.SectionEntropy(data, i)
			if err != nil {
				// Errors must classify with the documented sentinels (docs/parsing.md).
				if !errors.Is(err, pe.ErrOutOfBounds) && !errors.Is(err, pe.ErrInvalidHeader) &&
					!errors.Is(err, pe.ErrSectionLimit) {
					t.Fatalf("SectionEntropy returned undocumented error class: %v", err)
				}
				if got != 0 {
					t.Fatalf("SectionEntropy(%d) = %v with error %v, want 0", i, got, err)
				}
				continue
			}
			if sec.SizeOfRawData == 0 {
				// Documented: a zero raw size is zero entropy regardless of the
				// (unchecked) PointerToRawData.
				if got != 0 {
					t.Fatalf("SectionEntropy(%d) = %v for a zero raw size, want 0", i, got)
				}
				continue
			}
			start := uint64(sec.PointerToRawData)
			end := start + uint64(sec.SizeOfRawData)
			if end > uint64(len(data)) {
				t.Fatalf("SectionEntropy(%d) accepted raw range [%#x, %#x) beyond input size %d", i, start, end, len(data))
			}
			if want := pe.ShannonEntropy(data[start:end]); got != want {
				t.Fatalf("SectionEntropy(%d) = %v, want %v", i, got, want)
			}
		}
		for _, index := range []int{-1, len(parsed.Sections)} {
			if got, err := parsed.SectionEntropy(data, index); err == nil || got != 0 {
				t.Fatalf("SectionEntropy(%d) = (%v, %v), want an out-of-range error", index, got, err)
			}
		}

		ent, present, err := parsed.OverlayEntropy(data)
		switch {
		case err != nil:
			if ent != 0 || present {
				t.Fatalf("OverlayEntropy = (%v, %t) with error %v, want (0, false)", ent, present, err)
			}
		case !present && ent != 0:
			t.Fatalf("OverlayEntropy = %v without an overlay, want 0", ent)
		case present:
			offset, ok := parsed.OverlayOffset()
			if !ok || ent != pe.ShannonEntropy(data[offset:]) {
				t.Fatalf("OverlayEntropy = %v, want the entropy of bytes from %#x", ent, offset)
			}
		}
	})
}
