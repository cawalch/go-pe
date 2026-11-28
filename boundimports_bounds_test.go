package pe_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

func TestBoundImportsValidationAndMalformed(t *testing.T) {
	var nilFile *pe.File
	if got, err := nilFile.BoundImports(nil); got != nil || !errors.Is(err, pe.ErrInvalidHeader) {
		t.Fatalf("nil.BoundImports() = (%+v, %v), want ErrInvalidHeader", got, err)
	}
	zero := &pe.File{}
	if got, err := zero.BoundImports(nil); got != nil || !errors.Is(err, pe.ErrInvalidHeader) {
		t.Fatalf("zero.BoundImports() = (%+v, %v), want ErrInvalidHeader", got, err)
	}

	dir := testfixture.DirectoryOffset(false, pe.DataDirectoryBoundImport)
	p16 := func(off int, v uint16) func([]byte) {
		return func(d []byte) { binary.LittleEndian.PutUint16(d[off:], v) }
	}
	p32 := func(off int, v uint32) func([]byte) {
		return func(d []byte) { binary.LittleEndian.PutUint32(d[off:], v) }
	}
	p8 := func(off int, v byte) func([]byte) { return func(d []byte) { d[off] = v } }
	build := func(modules, forwarders int, mut ...func([]byte)) func() []byte {
		return func() []byte {
			d := testfixture.BoundImports(false, modules, forwarders)
			for _, m := range mut {
				m(d)
			}
			return d
		}
	}
	// Descriptor 0 with name at offset 3 and a declared span ending mid-record.
	tail := []func([]byte){p16(516, 3), p32(dir+4, 12)}

	cases := []struct {
		name  string
		build func() []byte
		want  error
	}{
		{"IncompleteDirZeroVA", build(1, 2, p32(dir, 0)), pe.ErrInvalidBoundImport},
		{"IncompleteDirZeroSize", build(1, 2, p32(dir+4, 0)), pe.ErrInvalidBoundImport},
		{"DirectoryArithmeticOverflow", build(1, 1, p32(dir, 0xfffffff0), p32(dir+4, 0x20)), pe.ErrIntegerOverflow},
		{"ForwardersExceedDirectorySpan", build(1, 2, p16(518, 0xffff)), pe.ErrInvalidBoundImport},
		{"ForwarderBlockBeyondRawData", build(1, 2, p16(518, 0xffff), p32(dir+4, 0x80000)), pe.ErrOutOfBounds},
		{"ModuleNameZeroOffset", build(1, 2, p16(516, 0)), pe.ErrInvalidBoundImport},
		{"ModuleNameBeyondDirectorySpan", build(1, 2, p16(516, 512)), pe.ErrOutOfBounds},
		{"ModuleNameCrossesDirectorySpan", build(1, 2, p32(dir+4, 37)), pe.ErrInvalidBoundImport},
		{"ForwarderNameZeroOffset", build(1, 2, p16(524, 0)), pe.ErrInvalidBoundImport},
		{"NonZeroTruncatedTail", build(1, 0, append(tail, p8(523, 1))...), pe.ErrInvalidBoundImport},
		{"MissingRawBytesMidDescriptor", func() []byte { return testfixture.BoundImports(false, 1, 2)[:520] }, pe.ErrOutOfBounds},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := tc.build()
			f, err := pe.New(data)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := f.BoundImports(data); got != nil || !errors.Is(err, tc.want) {
				t.Fatalf("BoundImports() = (%+v, %v), want %v", got, err, tc.want)
			}
		})
	}

	// A fully-zero partial tail may terminate the span mid-record.
	data := build(1, 0, tail...)()
	f, err := pe.New(data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.BoundImports(data); err != nil || len(got) != 1 {
		t.Fatalf("zero-tail BoundImports() = (%+v, %v), want 1 descriptor", got, err)
	}
}

func TestBoundImportsLimits(t *testing.T) {
	// Descriptor count: exact succeeds, +1 fails (off-by-one check).
	at := testfixture.BoundImports(false, pe.MaxBoundImportDescriptors, 0)
	f, err := pe.New(at)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.BoundImports(at); err != nil || len(got) != pe.MaxBoundImportDescriptors {
		t.Fatalf("exact MaxBoundImportDescriptors = (%d, %v)", len(got), err)
	}
	over := testfixture.BoundImports(false, pe.MaxBoundImportDescriptors+1, 0)
	f, err = pe.New(over)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.BoundImports(over); got != nil || !errors.Is(err, pe.ErrBoundImportLimit) {
		t.Fatalf("over MaxBoundImportDescriptors = (%+v, %v), want ErrBoundImportLimit", got, err)
	}

	// Forwarder amplification: descriptors sharing one span accumulate past
	// the limit even though each descriptor alone is legal.
	atRefs := testfixture.BoundImportsSharedNames(true, 2, pe.MaxBoundImportForwarders/2)
	f, err = pe.New(atRefs)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.BoundImports(atRefs)
	total := 0
	for _, d := range got {
		total += len(d.Forwarders)
	}
	if err != nil || total != pe.MaxBoundImportForwarders {
		t.Fatalf("exact MaxBoundImportForwarders = (%d, %v)", total, err)
	}
	overRefs := testfixture.BoundImportsSharedNames(true, 2, pe.MaxBoundImportForwarders/2+1)
	f, err = pe.New(overRefs)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.BoundImports(overRefs); got != nil || !errors.Is(err, pe.ErrBoundImportLimit) {
		t.Fatalf("over MaxBoundImportForwarders = (%+v, %v), want ErrBoundImportLimit", got, err)
	}
}
