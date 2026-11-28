package pe_test

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

func FuzzIsPE(f *testing.F) {
	minimal := testfixture.Minimal(true, 1)
	// A bare COFF object is the image without its DOS stub, so it starts with a
	// Machine identifier instead of MZ.
	coff := minimal[binary.LittleEndian.Uint32(minimal[0x3c:])+4:]
	f.Add(minimal)
	f.Add(testfixture.Minimal(false, 2))
	f.Add(testfixture.ResourcesSimple(true, 2))
	f.Add(coff)
	f.Add(bytes.Clone(coff[:64]))
	f.Add([]byte("MZ"))
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, data []byte) {
		// IsPE must never panic and must never accept an image without the MZ
		// header a bare COFF object lacks.
		if pe.IsPE(data) && !bytes.HasPrefix(data, []byte("MZ")) {
			t.Fatalf("IsPE accepted %d bytes without an MZ header", len(data))
		}
	})
}
