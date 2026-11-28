package pe_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"reflect"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

func TestBoundImportsAbsent(t *testing.T) {
	for _, is64 := range []bool{false, true} {
		data := testfixture.Minimal(is64, 1)
		f, err := pe.New(data)
		if err != nil {
			t.Fatal(err)
		}
		if allocs := testing.AllocsPerRun(50, func() {
			got, err := f.BoundImports(data)
			if err != nil || got != nil {
				t.Fatalf("BoundImports() = (%+v, %v), want (nil, nil)", got, err)
			}
		}); allocs != 0 {
			t.Fatalf("absent BoundImports allocated %g times", allocs)
		}
	}

	// Zero RVA and zero Size count as absent even on a fixture with content.
	data := testfixture.BoundImports(false, 1, 2)
	dir := testfixture.DirectoryOffset(false, pe.DataDirectoryBoundImport)
	binary.LittleEndian.PutUint32(data[dir:], 0)
	binary.LittleEndian.PutUint32(data[dir+4:], 0)
	f, err := pe.New(data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.BoundImports(data); got != nil || err != nil {
		t.Fatalf("zero-RVA BoundImports() = (%+v, %v), want (nil, nil)", got, err)
	}

	// Fewer than 12 directories -> absent bound import directory.
	data = testfixture.BoundImports(true, 1, 1)
	binary.LittleEndian.PutUint32(data[260:], 11)
	f, err = pe.New(data)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.BoundImports(data); got != nil || err != nil {
		t.Fatalf("short directory table BoundImports() = (%+v, %v), want (nil, nil)", got, err)
	}
}

func TestBoundImportsModulesWithForwarders(t *testing.T) {
	for _, is64 := range []bool{false, true} {
		data := testfixture.BoundImports(is64, 2, 2)
		f, err := pe.New(data)
		if err != nil {
			t.Fatal(err)
		}
		orig := bytes.Clone(data)
		got, err := f.BoundImports(data)
		if err != nil {
			t.Fatalf("PE64=%t BoundImports failed: %v", is64, err)
		}
		clear(data) // Prove results own their strings and slices.

		want := []pe.BoundImportDescriptor{
			{TimeDateStamp: 1700000000, DLL: "bound0.dll", Forwarders: []pe.BoundImportForwarderRef{
				{TimeDateStamp: 0, DLL: "fwd0.dll"},
				{TimeDateStamp: 1, DLL: "fwd1.dll"},
			}},
			{TimeDateStamp: 1700000001, DLL: "bound1.dll", Forwarders: []pe.BoundImportForwarderRef{
				{TimeDateStamp: 0, DLL: "fwd0.dll"},
				{TimeDateStamp: 1, DLL: "fwd1.dll"},
			}},
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("PE64=%t BoundImports() = %+v, want %+v", is64, got, want)
		}

		// Directory 11 stays opt-in: Imports and DelayImports ignore it.
		if std, err := f.Imports(orig); std != nil || err != nil {
			t.Fatalf("Imports on bound-only PE = (%+v, %v), want (nil, nil)", std, err)
		}
		if dl, err := f.DelayImports(orig); dl != nil || err != nil {
			t.Fatalf("DelayImports on bound-only PE = (%+v, %v), want (nil, nil)", dl, err)
		}
		if ih, err := f.Imphash(orig); ih != "" || !errors.Is(err, pe.ErrNoImports) {
			t.Fatalf("Imphash on bound-only PE = (%q, %v), want ErrNoImports", ih, err)
		}
	}
}

func TestBoundImportsOneModuleTwoForwardersTimestamps(t *testing.T) {
	// The issue's Done case: one module with two forwarders, plus distinct
	// per-forwarder timestamps and a shared module-name offset between
	// overlapping descriptors.
	data := testfixture.BoundImports(false, 2, 2)
	binary.LittleEndian.PutUint32(data[512+16:], 99) // descriptor 0, forwarder 1 TimeDateStamp
	// Descriptor 1 (at 512+24) reuses descriptor 0's module name offset (overlap, legal).
	binary.LittleEndian.PutUint16(data[512+24+4:512+24+6], 56)
	f, err := pe.New(data)
	if err != nil {
		t.Fatal(err)
	}
	got, err := f.BoundImports(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[0].Forwarders) != 2 || got[0].Forwarders[1].TimeDateStamp != 99 {
		t.Fatalf("BoundImports() = %+v", got)
	}
	if got[1].DLL != got[0].DLL {
		t.Fatalf("overlapping name offsets = %q, want %q", got[1].DLL, got[0].DLL)
	}
}
