package pe_test

import (
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

func FuzzBoundImports(f *testing.F) {
	f.Add(testfixture.Minimal(false, 1))
	f.Add(testfixture.Minimal(true, 1))
	f.Add(testfixture.BoundImports(false, 1, 2))
	f.Add(testfixture.BoundImports(true, 2, 3))
	f.Add(testfixture.BoundImports(true, 17, 2))
	f.Add(testfixture.BoundImportsSharedNames(true, 2, 3))
	f.Add(testfixture.BoundImports(true, 2, 3)[:540])

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := pe.New(data)
		if err != nil {
			return
		}
		descs, err := parsed.BoundImports(data)
		if err != nil {
			if descs != nil {
				t.Fatal("partial bound imports returned with error")
			}
			return
		}
		if len(descs) > pe.MaxBoundImportDescriptors {
			t.Fatalf("descriptor count %d exceeds MaxBoundImportDescriptors", len(descs))
		}
		checkName := func(s string) {
			if len(s) == 0 || len(s) >= pe.MaxBoundImportNameBytes {
				t.Fatalf("invalid bound import name length %d", len(s))
			}
		}
		totalRefs := 0
		for _, d := range descs {
			checkName(d.DLL)
			totalRefs += len(d.Forwarders)
			for _, ref := range d.Forwarders {
				checkName(ref.DLL)
			}
		}
		if totalRefs > pe.MaxBoundImportForwarders {
			t.Fatalf("forwarder refs %d exceed MaxBoundImportForwarders", totalRefs)
		}
	})
}
