package detect_test

import (
	"bytes"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/detect"
	"github.com/cawalch/go-pe/internal/testfixture"
)

// detectSentinels lists the error classes detect can return. detect defines no
// sentinels of its own, so each error must come from a composed pe parser.
var detectSentinels = []error{
	pe.ErrInvalidHeader, pe.ErrSectionLimit, pe.ErrOutOfBounds, pe.ErrIntegerOverflow,
	pe.ErrUnterminatedString, pe.ErrInvalidRichHeader, pe.ErrRichHeaderLimit,
	pe.ErrInvalidDebug, pe.ErrDebugLimit, pe.ErrInvalidImport, pe.ErrImportLimit,
	pe.ErrInvalidDelayImport, pe.ErrDelayImportLimit, pe.ErrInvalidExport,
	pe.ErrExportLimit, pe.ErrInvalidLoadConfig, pe.ErrLoadConfigLimit,
	pe.ErrInvalidBaseReloc, pe.ErrBaseRelocLimit,
}

func requireDocumentedError(t *testing.T, op string, err error) {
	t.Helper()
	for _, sentinel := range detectSentinels {
		if errors.Is(err, sentinel) {
			return
		}
	}
	t.Fatalf("%s returned undocumented error class: %v", op, err)
}

func FuzzDetect(f *testing.F) {
	clean := testfixture.Minimal(true, 1)
	ramp := bytes.Clone(clean)
	for i := 512; i < len(ramp); i++ {
		ramp[i] = byte(i * 7)
	}
	highEntropy := append(ramp, ramp[:64]...)
	rich, _ := testfixture.RichPE(true, testfixture.RichOptions{
		Entries: []testfixture.RichEntrySpec{{ToolID: 0x0104, Version: 0x725d, Count: 2}},
	})
	f.Add(clean)
	f.Add(highEntropy)
	f.Add(rich)
	f.Add(testfixture.Imports(true, 1, 4))
	f.Add(testfixture.DelayImports(true, 1, 2))
	f.Add(testfixture.Exports(true, 3))
	f.Add(testfixture.DebugPE(true, []testfixture.DebugEntrySpec{{
		Type:    pe.DebugTypeCodeView,
		Payload: testfixture.EncodeCodeViewRSDS([16]byte{}, 0, []byte(`C:\Users\dev\app.pdb`), true),
	}}))
	f.Add([]byte("MZ\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		parsed, err := pe.New(data)
		if err != nil {
			return
		}

		// Anomaly-struct checks: errors must carry a zero result.
		for _, check := range []struct {
			name string
			call func() (any, error)
			zero any
		}{
			{"Rich", func() (any, error) { return detect.Rich(parsed, data) }, detect.RichAnomalies{}},
			{"PDB", func() (any, error) { return detect.PDB(parsed, data) }, detect.PDBAnomalies{}},
			{"Mitigations", func() (any, error) { return detect.Mitigations(parsed, data) }, detect.MitigationAnomalies{}},
		} {
			got, err := check.call()
			if err != nil {
				requireDocumentedError(t, check.name, err)
				if !reflect.DeepEqual(got, check.zero) {
					t.Fatalf("%s returned a partial result with error %v: %+v", check.name, err, got)
				}
			}
		}

		imports, err := detect.ImportsAndExports(parsed, data)
		if err != nil {
			requireDocumentedError(t, "ImportsAndExports", err)
			if !reflect.DeepEqual(imports, detect.ImportAnomalies{}) {
				t.Fatalf("ImportsAndExports returned a partial result with error %v: %+v", err, imports)
			}
		} else {
			seen := make(map[string]struct{})
			for _, api := range imports.DelayLoadSensitiveAPIs {
				lower := strings.ToLower(api)
				if api == "" {
					t.Fatal("empty delay-load API name")
				}
				if _, dup := seen[lower]; dup {
					t.Fatalf("duplicate delay-load API %q", api)
				}
				seen[lower] = struct{}{}
			}
			for _, cluster := range imports.SuspiciousAPIClusters {
				switch cluster {
				case "process_injection", "credential_access", "anti_debug":
				default:
					t.Fatalf("unknown API cluster %q", cluster)
				}
			}
		}

		metadata, err := detect.Runtime(parsed, data)
		if err != nil {
			requireDocumentedError(t, "Runtime", err)
			if !reflect.DeepEqual(metadata, detect.RuntimeMetadata{}) {
				t.Fatalf("Runtime returned a partial result with error %v: %+v", err, metadata)
			}
		} else {
			switch metadata.Language {
			case detect.RuntimeGo:
				if metadata.Go == nil {
					t.Fatal("Language go without Go runtime metadata")
				}
			case detect.RuntimeRust:
				if len(metadata.RustMarkers) == 0 {
					t.Fatal("Language rust without Rust markers")
				}
			case detect.RuntimeNim:
				if len(metadata.NimMarkers) == 0 {
					t.Fatal("Language nim without Nim markers")
				}
			case detect.RuntimeUnknown:
				if metadata.Go != nil || len(metadata.RustMarkers) > 0 || len(metadata.NimMarkers) > 0 {
					t.Fatalf("Language unset with markers: %+v", metadata)
				}
			default:
				t.Fatalf("unknown runtime language %q", metadata.Language)
			}
		}

		sections, err := detect.Sections(parsed, data, nil)
		if err != nil {
			requireDocumentedError(t, "Sections", err)
			if !reflect.DeepEqual(sections, detect.SectionAnomalies{}) {
				t.Fatalf("Sections returned a partial result with error %v: %+v", err, sections)
			}
		} else {
			for _, idx := range slices.Concat(sections.RWXSections, sections.ExecutableZeroRaw,
				sections.VirtualSizeAnomalies) {
				if idx < 0 || idx >= parsed.NumberOfSections() {
					t.Fatalf("section index %d outside [0, %d)", idx, parsed.NumberOfSections())
				}
			}
			for _, s := range sections.HighEntropySections {
				if s.Index < 0 || s.Index >= parsed.NumberOfSections() {
					t.Fatalf("high entropy section index %d outside [0, %d)", s.Index, parsed.NumberOfSections())
				}
				if s.Entropy < 0 || s.Entropy > 8 {
					t.Fatalf("section %d entropy %v outside [0, 8]", s.Index, s.Entropy)
				}
			}
		}
	})
}
