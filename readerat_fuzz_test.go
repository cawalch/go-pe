package pe_test

import (
	"bytes"
	"io"
	"reflect"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

func FuzzNewFromReaderAt(f *testing.F) {
	f.Add(testfixture.Minimal(false, 2), uint8(16))
	f.Add(testfixture.Minimal(true, 2), uint8(32))
	f.Add([]byte("MZ\x00\x00"), uint8(1))

	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		if len(data) > pe.MaxReaderAtHeaderBytes {
			return
		}
		maxChunk := int(chunk)
		if maxChunk == 0 {
			maxChunk = 64
		}

		// Compare against New([]byte) when headers fit within MaxReaderAtReads.
		byteFile, byteErr := pe.New(data)
		rFile, rErr := pe.NewFromReaderAt(&chunkedReaderAt{
			data:      data,
			maxChunk:  maxChunk,
			eofOnLast: chunk%2 == 0,
		}, int64(len(data)))

		if byteErr == nil && rErr == nil {
			if !reflect.DeepEqual(rFile, byteFile) {
				t.Fatalf("NewFromReaderAt != New")
			}
		}

		// Also verify standard bytes.Reader agrees with New([]byte) on valid PEs.
		if byteErr == nil {
			directFile, directErr := pe.NewFromReaderAt(bytes.NewReader(data), int64(len(data)))
			if directErr != nil {
				t.Fatalf("New succeeded but NewFromReaderAt(bytes.Reader) failed: %v", directErr)
			}
			if !reflect.DeepEqual(directFile, byteFile) {
				t.Fatalf("NewFromReaderAt(bytes.Reader) != New")
			}

			wantImps, wantImpErr := byteFile.Imports(data)
			gotImps, gotImpErr := directFile.ImportsFromReaderAt(&chunkedReaderAt{
				data:     data,
				maxChunk: maxChunk,
			})
			if wantImpErr == nil && gotImpErr == nil && !reflect.DeepEqual(gotImps, wantImps) {
				t.Fatalf("ImportsFromReaderAt != Imports")
			}

			wantExps, wantExpErr := byteFile.Exports(data)
			gotExps, gotExpErr := directFile.ExportsFromReaderAt(&chunkedReaderAt{
				data:     data,
				maxChunk: maxChunk,
			})
			if wantExpErr == nil && gotExpErr == nil && !reflect.DeepEqual(gotExps, wantExps) {
				t.Fatalf("ExportsFromReaderAt != Exports")
			}

			wantCerts, wantCertErr := byteFile.Certificates(data)
			gotCerts, gotCertErr := directFile.CertificatesFromReaderAt(&chunkedReaderAt{
				data:     data,
				maxChunk: maxChunk,
			})
			if wantCertErr == nil && gotCertErr == nil && !reflect.DeepEqual(gotCerts, wantCerts) {
				t.Fatalf("CertificatesFromReaderAt != Certificates")
			}
		}
	})
}

// fuzzDirReaderAt runs one directory feature's []byte and ReaderAt forms over
// the same image. The ReaderAt path may stop on its I/O budget where the
// []byte path completes, so results are compared only when both succeed, and
// every ReaderAt error must stay in the package's sentinel set.
func fuzzDirReaderAt(t *testing.T, data []byte, chunk uint8, rd dirReader) {
	t.Helper()
	if len(data) > pe.MaxReaderAtHeaderBytes {
		return
	}
	maxChunk := int(chunk)
	if maxChunk == 0 {
		maxChunk = 64
	}
	byteFile, err := pe.New(data)
	if err != nil {
		return
	}
	rFile, err := pe.NewFromReaderAt(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return
	}
	want, wantErr := rd.byteFn(byteFile, data)
	for _, r := range []io.ReaderAt{
		bytes.NewReader(data),
		&chunkedReaderAt{data: data, maxChunk: maxChunk, eofOnLast: chunk%2 == 0},
	} {
		got, gotErr := rd.raFn(rFile, r)
		if gotErr != nil {
			if wantErr == nil && dirErrClass(gotErr) == "other" {
				t.Fatalf("%s: unclassified ReaderAt error: %v", rd.name, gotErr)
			}
			continue
		}
		if wantErr != nil {
			t.Fatalf("%s: []byte error %v but ReaderAt returned %+v", rd.name, wantErr, got)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: ReaderAt != []byte:\ngot:  %+v\nwant: %+v", rd.name, got, want)
		}
	}
}

func FuzzLoadConfigFromReaderAt(f *testing.F) {
	f.Add(testfixture.DirectoryPE(true, pe.DataDirectoryLoadConfig, testfixture.LoadConfigBody(true, 256)), uint8(16))
	f.Add(testfixture.DirectoryPE(false, pe.DataDirectoryLoadConfig, testfixture.LoadConfigBody(false, 64)), uint8(1))
	f.Add(testfixture.Minimal(true, 2), uint8(32))
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		fuzzDirReaderAt(t, data, chunk, dirReaderNamed("LoadConfig"))
	})
}

func FuzzDebugFromReaderAt(f *testing.F) {
	f.Add(dirDebugPE(true), uint8(16))
	f.Add(dirDebugPE(false), uint8(1))
	f.Add(testfixture.Minimal(true, 1), uint8(32))
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		fuzzDirReaderAt(t, data, chunk, dirReaderNamed("Debug"))
	})
}

func FuzzTLSFromReaderAt(f *testing.F) {
	f.Add(dirTLSPPE(f, true, 2), uint8(16))
	f.Add(dirTLSPPE(f, false, 1), uint8(1))
	f.Add(testfixture.Minimal(true, 1), uint8(32))
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		fuzzDirReaderAt(t, data, chunk, dirReaderNamed("TLS"))
	})
}

func FuzzResourcesFromReaderAt(f *testing.F) {
	f.Add(dirResourcePE(true), uint8(16))
	f.Add(testfixture.ResourcesSimple(false, 3), uint8(1))
	f.Add(testfixture.Minimal(true, 1), uint8(32))
	f.Fuzz(func(t *testing.T, data []byte, chunk uint8) {
		fuzzDirReaderAt(t, data, chunk, dirReaderNamed("Resources"))
	})
}
