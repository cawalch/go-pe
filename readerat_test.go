package pe_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

type chunkedReaderAt struct {
	data      []byte
	maxChunk  int
	eofOnLast bool
}

func (c *chunkedReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || off >= int64(len(c.data)) {
		return 0, io.EOF
	}
	n := len(p)
	if c.maxChunk > 0 && n > c.maxChunk {
		n = c.maxChunk
	}
	avail := int64(len(c.data)) - off
	if int64(n) > avail {
		n = int(avail)
	}
	copy(p[:n], c.data[off:off+int64(n)])
	if c.eofOnLast && off+int64(n) == int64(len(c.data)) {
		return n, io.EOF
	}
	return n, nil
}

type stalledReaderAt struct{}

func (stalledReaderAt) ReadAt([]byte, int64) (int, error) {
	return 0, nil
}

func TestNewFromReaderAtEquivalence(t *testing.T) {
	gorootOut, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	goroot := strings.TrimSpace(string(gorootOut))
	files := []string{
		filepath.Join(goroot, "src", "debug", "pe", "testdata", "gcc-386-mingw-exec"),
		filepath.Join(goroot, "src", "debug", "pe", "testdata", "gcc-amd64-mingw-exec"),
		filepath.Join(goroot, "src", "debug", "pe", "testdata", "gcc-386-mingw-no-symbols-exec"),
		filepath.Join(goroot, "src", "debug", "pe", "testdata", "vmlinuz-4.15.0-47-generic"),
	}

	for _, path := range files {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			want, err := pe.New(data)
			if err != nil {
				t.Fatal(err)
			}

			got, err := pe.NewFromReaderAt(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatalf("NewFromReaderAt: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("NewFromReaderAt != New:\ngot:  %+v\nwant: %+v", got, want)
			}
		})
	}

	// Sparse 128 MiB file on disk.
	base := testfixture.Minimal(true, 2)
	largePath := filepath.Join(t.TempDir(), "large.exe")
	fh, err := os.Create(largePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fh.Write(base); err != nil {
		t.Fatal(err)
	}
	const largeSize = 128 << 20
	if err := fh.Truncate(largeSize); err != nil {
		t.Fatal(err)
	}
	if err := fh.Close(); err != nil {
		t.Fatal(err)
	}

	rf, err := os.Open(largePath)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pe.NewFromReaderAt(rf, largeSize)
	_ = rf.Close()
	if err != nil {
		t.Fatalf("NewFromReaderAt(128MiB): %v", err)
	}
	if got.FileSize() != largeSize || got.NumberOfSections() != 2 {
		t.Fatalf("got FileSize=%d Sections=%d", got.FileSize(), got.NumberOfSections())
	}
}

func TestNewFromReaderAtShortReadsErrorsAndLimits(t *testing.T) {
	if _, err := pe.NewFromReaderAt(nil, 100); !errors.Is(err, pe.ErrInvalidHeader) {
		t.Fatalf("nil ReaderAt err = %v, want ErrInvalidHeader", err)
	}
	if _, err := pe.NewFromReaderAt(bytes.NewReader(make([]byte, 63)), 63); !errors.Is(err, pe.ErrShortDOS) {
		t.Fatalf("short size err = %v, want ErrShortDOS", err)
	}
	if _, err := pe.NewFromReaderAt(stalledReaderAt{}, 128); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("stalled reader err = %v, want io.ErrUnexpectedEOF", err)
	}

	data := testfixture.Minimal(true, 2)
	// Chunked short reads (16 bytes at a time, plus io.EOF on last byte).
	got, err := pe.NewFromReaderAt(&chunkedReaderAt{data: data, maxChunk: 16, eofOnLast: true}, int64(len(data)))
	if err != nil {
		t.Fatalf("chunked short reads failed: %v", err)
	}
	want, err := pe.New(data)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("chunked NewFromReaderAt != New")
	}

	// 1-byte chunks exceed MaxReaderAtReads (1024) on a >1 KiB header.
	bigHeader := append(append([]byte(nil), data...), make([]byte, 2048)...)
	eLfanew := int(binary.LittleEndian.Uint32(bigHeader[60:64]))
	binary.LittleEndian.PutUint16(bigHeader[eLfanew+20:], 2048) // large SizeOfOptionalHeader
	if _, err := pe.NewFromReaderAt(&chunkedReaderAt{data: bigHeader, maxChunk: 1}, int64(len(bigHeader))); !errors.Is(err, pe.ErrReaderAtLimit) {
		t.Fatalf("1-byte chunk read budget err = %v, want ErrReaderAtLimit", err)
	}
}

func TestImportsFromReaderAt(t *testing.T) {
	if _, err := (*pe.File)(nil).ImportsFromReaderAt(bytes.NewReader(nil)); !errors.Is(err, pe.ErrInvalidHeader) {
		t.Fatalf("nil File ImportsFromReaderAt err = %v, want ErrInvalidHeader", err)
	}
	valid, err := pe.New(testfixture.Minimal(true, 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := valid.ImportsFromReaderAt(nil); !errors.Is(err, pe.ErrInvalidHeader) {
		t.Fatalf("nil ReaderAt err = %v, want ErrInvalidHeader", err)
	}

	gorootOut, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	goroot := strings.TrimSpace(string(gorootOut))
	files := []string{
		filepath.Join(goroot, "src", "debug", "pe", "testdata", "gcc-386-mingw-exec"),
		filepath.Join(goroot, "src", "debug", "pe", "testdata", "gcc-amd64-mingw-exec"),
		filepath.Join(goroot, "src", "debug", "pe", "testdata", "gcc-386-mingw-no-symbols-exec"),
		filepath.Join(goroot, "src", "debug", "pe", "testdata", "vmlinuz-4.15.0-47-generic"),
	}

	for _, path := range files {
		t.Run(filepath.Base(path), func(t *testing.T) {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			f, err := pe.New(data)
			if err != nil {
				t.Fatal(err)
			}
			want, err := f.Imports(data)
			if err != nil {
				t.Fatal(err)
			}

			rf, err := pe.NewFromReaderAt(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			got, err := rf.ImportsFromReaderAt(&chunkedReaderAt{data: data, maxChunk: 64, eofOnLast: true})
			if err != nil {
				t.Fatalf("ImportsFromReaderAt: %v", err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("ImportsFromReaderAt != Imports")
			}
		})
	}
}

func TestExportsAndCertificatesFromReaderAt(t *testing.T) {
	if _, err := (*pe.File)(nil).ExportsFromReaderAt(bytes.NewReader(nil)); !errors.Is(err, pe.ErrInvalidHeader) {
		t.Fatalf("nil File ExportsFromReaderAt err = %v", err)
	}
	if _, err := (*pe.File)(nil).CertificatesFromReaderAt(bytes.NewReader(nil)); !errors.Is(err, pe.ErrInvalidHeader) {
		t.Fatalf("nil File CertificatesFromReaderAt err = %v", err)
	}

	expData := testfixture.Exports(true, 16)
	ef, err := pe.NewFromReaderAt(bytes.NewReader(expData), int64(len(expData)))
	if err != nil {
		t.Fatal(err)
	}
	wantExp, err := ef.Exports(expData)
	if err != nil {
		t.Fatal(err)
	}
	gotExp, err := ef.ExportsFromReaderAt(&chunkedReaderAt{data: expData, maxChunk: 32, eofOnLast: true})
	if err != nil {
		t.Fatalf("ExportsFromReaderAt: %v", err)
	}
	if !reflect.DeepEqual(gotExp, wantExp) {
		t.Fatalf("ExportsFromReaderAt != Exports")
	}

	certData := testfixture.Certificates(true, testfixture.CertificateSpec{
		Revision: pe.CertificateRevision2_0,
		Type:     pe.CertificateTypePKCS7SignedData,
		Payload:  []byte{1, 2, 3, 4, 5},
	})
	cf, err := pe.NewFromReaderAt(bytes.NewReader(certData), int64(len(certData)))
	if err != nil {
		t.Fatal(err)
	}
	wantCerts, err := cf.Certificates(certData)
	if err != nil {
		t.Fatal(err)
	}
	gotCerts, err := cf.CertificatesFromReaderAt(&chunkedReaderAt{data: certData, maxChunk: 16, eofOnLast: true})
	if err != nil {
		t.Fatalf("CertificatesFromReaderAt: %v", err)
	}
	if !reflect.DeepEqual(gotCerts, wantCerts) {
		t.Fatalf("CertificatesFromReaderAt != Certificates")
	}
}

// dirReader pairs one directory feature's []byte and ReaderAt forms with an
// image whose only populated data directory is that feature.
type dirReader struct {
	name    string
	fixture func(testing.TB) []byte
	byteFn  func(*pe.File, []byte) (any, error)
	raFn    func(*pe.File, io.ReaderAt) (any, error)
}

var dirReaders = []dirReader{
	{
		name:    "LoadConfig",
		fixture: func(testing.TB) []byte { return dirLoadConfigPE(true, 256) },
		byteFn:  func(f *pe.File, d []byte) (any, error) { return f.LoadConfig(d) },
		raFn:    func(f *pe.File, r io.ReaderAt) (any, error) { return f.LoadConfigFromReaderAt(r) },
	},
	{
		name:    "Debug",
		fixture: func(testing.TB) []byte { return dirDebugPE(true) },
		byteFn:  func(f *pe.File, d []byte) (any, error) { return f.Debug(d) },
		raFn:    func(f *pe.File, r io.ReaderAt) (any, error) { return f.DebugFromReaderAt(r) },
	},
	{
		name:    "TLS",
		fixture: func(t testing.TB) []byte { return dirTLSPPE(t, true, 2) },
		byteFn:  func(f *pe.File, d []byte) (any, error) { return f.TLS(d) },
		raFn:    func(f *pe.File, r io.ReaderAt) (any, error) { return f.TLSFromReaderAt(r) },
	},
	{
		name:    "Resources",
		fixture: func(testing.TB) []byte { return dirResourcePE(true) },
		byteFn:  func(f *pe.File, d []byte) (any, error) { return f.Resources(d) },
		raFn:    func(f *pe.File, r io.ReaderAt) (any, error) { return f.ResourcesFromReaderAt(r) },
	},
}

func dirReaderNamed(name string) dirReader {
	for _, rd := range dirReaders {
		if rd.name == name {
			return rd
		}
	}
	panic("no dirReader named " + name)
}

// dirSentinels lists the errors.Is classes these parsers report, so parity
// checks compare classification instead of message text.
var dirSentinels = []error{
	pe.ErrInvalidLoadConfig, pe.ErrLoadConfigLimit,
	pe.ErrInvalidDebug, pe.ErrDebugLimit,
	pe.ErrInvalidTLS, pe.ErrTLSLimit,
	pe.ErrInvalidResource, pe.ErrResourceLimit,
	pe.ErrReaderAtLimit, pe.ErrInvalidHeader,
	pe.ErrOutOfBounds, pe.ErrIntegerOverflow, pe.ErrUnterminatedString,
	io.ErrUnexpectedEOF,
}

func dirErrClass(err error) string {
	if err == nil {
		return "<nil>"
	}
	for _, sentinel := range dirSentinels {
		if errors.Is(err, sentinel) {
			return sentinel.Error()
		}
	}
	return "other"
}

func dirLoadConfigPE(is64 bool, declaredSize uint32) []byte {
	return testfixture.DirectoryPE(is64, pe.DataDirectoryLoadConfig, testfixture.LoadConfigBody(is64, declaredSize))
}

// withDirectorySize rewrites DataDirectory[index].Size in a Minimal-based image.
func withDirectorySize(data []byte, is64 bool, index int, size uint32) []byte {
	out := bytes.Clone(data)
	binary.LittleEndian.PutUint32(out[testfixture.DirectoryOffset(is64, index)+4:], size)
	return out
}

func dirDebugPE(is64 bool) []byte {
	guid := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	return testfixture.DebugPE(is64, []testfixture.DebugEntrySpec{
		{Type: pe.DebugTypeCodeView, Payload: testfixture.EncodeCodeViewRSDS(guid, 7, []byte(`C:\build\a.pdb`), true)},
		{Type: pe.DebugTypeCodeView, RVAOnly: true, Payload: testfixture.EncodeCodeViewNB10(0x30, 0xdeadbeef, 4, []byte("b.pdb"), true)},
		{Type: pe.DebugTypeExDLLCharacteristics, Payload: testfixture.EncodeExDLLCharacteristics(0x10, []byte{9})},
		{Type: pe.DebugTypeCodeView, Overlay: true, RawOnly: true, Payload: testfixture.EncodeCodeViewRSDS(guid, 1, []byte("overlay.pdb"), true)},
	})
}

// dirTLSPPE builds a TLS directory at the start of section 0 with a callback
// array of callbacks non-null entries at section offset 64, widening the
// section's raw range when the array outgrows the default 512 bytes.
func dirTLSPPE(t testing.TB, is64 bool, callbacks int) []byte {
	t.Helper()
	data := testfixture.Minimal(is64, 1)
	f, err := pe.New(data)
	if err != nil {
		t.Fatal(err)
	}
	secOff, secRVA, base := int(f.Sections[0].PointerToRawData), f.Sections[0].VirtualAddress, f.OptionalHeader.ImageBase
	ptr, dirSize := 4, uint32(24)
	if is64 {
		ptr, dirSize = 8, 40
	}
	raw := uint32(max(512, (64+(callbacks+1)*ptr+511)&^511))
	out := make([]byte, secOff+int(raw))
	copy(out, data)
	putVA := func(off int, va uint64) {
		if is64 {
			binary.LittleEndian.PutUint64(out[off:], va)
		} else {
			binary.LittleEndian.PutUint32(out[off:], uint32(va))
		}
	}
	dir := testfixture.DirectoryOffset(is64, pe.DataDirectoryTLS)
	binary.LittleEndian.PutUint32(out[dir:], secRVA)
	binary.LittleEndian.PutUint32(out[dir+4:], dirSize)
	putVA(secOff+3*ptr, base+uint64(secRVA+64)) // AddressOfCallBacks
	for i := range callbacks {
		putVA(secOff+64+i*ptr, base+uint64(secRVA)+uint64(0x2000+i*ptr))
	}
	sec := 152 + int(binary.LittleEndian.Uint16(out[148:150]))
	binary.LittleEndian.PutUint32(out[sec+8:], raw)
	binary.LittleEndian.PutUint32(out[sec+16:], raw)
	return out
}

func dirResourcePE(is64 bool) []byte {
	return testfixture.Resources(is64, &testfixture.ResourceNodeSpec{
		TimeDateStamp: 0x11223344,
		Entries: []testfixture.ResourceEntrySpec{
			{Named: true, Name: "TYPE", Subdir: &testfixture.ResourceNodeSpec{Entries: []testfixture.ResourceEntrySpec{
				{ID: 1, Subdir: &testfixture.ResourceNodeSpec{Entries: []testfixture.ResourceEntrySpec{
					{ID: 1033, Leaf: &testfixture.ResourceLeafSpec{Payload: []byte("leaf-1"), CodePage: 1200}},
				}}},
			}}},
			{ID: pe.RTRCData, Leaf: &testfixture.ResourceLeafSpec{Payload: []byte("depth2")}},
		},
	})
}

// dirResourceOverEntries patches the root directory header's ID-entry count
// past MaxResourceEntries.
func dirResourceOverEntries(data []byte) []byte {
	out := bytes.Clone(data)
	binary.LittleEndian.PutUint16(out[512+14:], pe.MaxResourceEntries+1)
	return out
}

// wideSectionPE pads the image and widens section 0's raw range to span bytes,
// so one span read needs more than MaxReaderAtReads 1-byte ReadAt calls.
func wideSectionPE(data []byte, span int) []byte {
	out := append(bytes.Clone(data), make([]byte, span)...)
	sec := 152 + int(binary.LittleEndian.Uint16(out[148:150]))
	binary.LittleEndian.PutUint32(out[sec+8:], uint32(span))
	binary.LittleEndian.PutUint32(out[sec+16:], uint32(span))
	return out
}

func TestDirectoryReadersAtParity(t *testing.T) {
	base := testfixture.Minimal(true, 1)
	valid, err := pe.New(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, rd := range dirReaders {
		if _, err := rd.raFn((*pe.File)(nil), bytes.NewReader(nil)); !errors.Is(err, pe.ErrInvalidHeader) {
			t.Fatalf("%s nil File err = %v, want ErrInvalidHeader", rd.name, err)
		}
		if _, err := rd.raFn(valid, nil); !errors.Is(err, pe.ErrInvalidHeader) {
			t.Fatalf("%s nil ReaderAt err = %v, want ErrInvalidHeader", rd.name, err)
		}
	}

	// wantErr pins the class the feature named by the row prefix must report
	// (nil means success); every feature still runs against every fixture.
	fixtures := []struct {
		name    string
		data    []byte
		wantErr error
	}{
		{"Absent", base, nil},
		{"LoadConfig64", dirLoadConfigPE(true, 256), nil},
		{"LoadConfig32", dirLoadConfigPE(false, 160), nil},
		{"LoadConfigLegacyDirSize", withDirectorySize(dirLoadConfigPE(true, 256), true, pe.DataDirectoryLoadConfig, 64), nil},
		{"LoadConfigShortDir", withDirectorySize(dirLoadConfigPE(true, 256), true, pe.DataDirectoryLoadConfig, 32), pe.ErrInvalidLoadConfig},
		{"LoadConfigOverLimit", withDirectorySize(dirLoadConfigPE(true, 256), true, pe.DataDirectoryLoadConfig, pe.MaxLoadConfigBytes+1), pe.ErrLoadConfigLimit},
		{"Debug64", dirDebugPE(true), nil},
		{"Debug32", dirDebugPE(false), nil},
		{"DebugOverEntries", withDirectorySize(dirDebugPE(true), true, pe.DataDirectoryDebug, (pe.MaxDebugEntries+1)*28), pe.ErrDebugLimit},
		{"TLS64", dirTLSPPE(t, true, 2), nil},
		{"TLS32", dirTLSPPE(t, false, 1), nil},
		{"TLSNoCallbacks", dirTLSPPE(t, true, 0), nil},
		{"TLSMaxCallbacks", dirTLSPPE(t, true, pe.MaxTLSCallbacks), nil},
		{"TLSOverCallbacks", dirTLSPPE(t, true, pe.MaxTLSCallbacks+1), pe.ErrTLSLimit},
		{"TLSShortDir", withDirectorySize(dirTLSPPE(t, true, 2), true, pe.DataDirectoryTLS, 8), pe.ErrInvalidTLS},
		{"Resources64", dirResourcePE(true), nil},
		{"Resources32", dirResourcePE(false), nil},
		{"ResourcesSimple", testfixture.ResourcesSimple(false, 3), nil},
		{"ResourcesOverEntries", dirResourceOverEntries(dirResourcePE(true)), pe.ErrResourceLimit},
	}
	gorootOut, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"gcc-386-mingw-exec", "gcc-amd64-mingw-exec"} {
		path := filepath.Join(strings.TrimSpace(string(gorootOut)), "src", "debug", "pe", "testdata", name)
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		fixtures = append(fixtures, struct {
			name    string
			data    []byte
			wantErr error
		}{name, data, nil})
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			f, err := pe.New(fx.data)
			if err != nil {
				t.Fatal(err)
			}
			rf, err := pe.NewFromReaderAt(bytes.NewReader(fx.data), int64(len(fx.data)))
			if err != nil {
				t.Fatal(err)
			}
			readers := []io.ReaderAt{
				bytes.NewReader(fx.data),
				&chunkedReaderAt{data: fx.data, maxChunk: 32, eofOnLast: true},
			}
			for _, rd := range dirReaders {
				want, wantErr := rd.byteFn(f, fx.data)
				if strings.HasPrefix(fx.name, rd.name) && dirErrClass(wantErr) != dirErrClass(fx.wantErr) {
					t.Fatalf("%s []byte err = %v, want class %v", rd.name, wantErr, fx.wantErr)
				}
				for _, r := range readers {
					got, gotErr := rd.raFn(rf, r)
					if dirErrClass(wantErr) != dirErrClass(gotErr) || !reflect.DeepEqual(got, want) {
						t.Fatalf("%s: got (%+v, %v), want (%+v, %v)", rd.name, got, gotErr, want, wantErr)
					}
				}
			}
		})
	}
}

func TestDirectoryReadersAtReadCountCeiling(t *testing.T) {
	for _, rd := range dirReaders {
		t.Run(rd.name, func(t *testing.T) {
			data := wideSectionPE(rd.fixture(t), 4096)
			rf, err := pe.NewFromReaderAt(bytes.NewReader(data), int64(len(data)))
			if err != nil {
				t.Fatal(err)
			}
			if _, err := rd.raFn(rf, &chunkedReaderAt{data: data, maxChunk: 1}); !errors.Is(err, pe.ErrReaderAtLimit) {
				t.Fatalf("1-byte chunks err = %v, want ErrReaderAtLimit", err)
			}
		})
	}
}

func TestDirectoryReadersAtTruncatedReader(t *testing.T) {
	for _, rd := range dirReaders {
		t.Run(rd.name, func(t *testing.T) {
			full := rd.fixture(t)
			// Headers only, so the mapped directory lies past the reader end.
			head := full[:512]
			f, err := pe.New(head)
			if err != nil {
				t.Fatal(err)
			}
			hf, err := pe.NewFromReaderAt(bytes.NewReader(head), int64(len(head)))
			if err != nil {
				t.Fatal(err)
			}
			rf, err := pe.NewFromReaderAt(bytes.NewReader(full), int64(len(full)))
			if err != nil {
				t.Fatal(err)
			}
			_, wantErr := rd.byteFn(f, head)
			_, gotErr := rd.raFn(hf, bytes.NewReader(head))
			if !errors.Is(wantErr, pe.ErrOutOfBounds) || dirErrClass(wantErr) != dirErrClass(gotErr) {
				t.Fatalf("truncated reader err = %v, want the bytes error %v", gotErr, wantErr)
			}
			// A reader shorter than the declared size truncates the span read.
			if _, err := rd.raFn(rf, &chunkedReaderAt{data: full[:700]}); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("short reader err = %v, want io.ErrUnexpectedEOF", err)
			}
		})
	}
}
