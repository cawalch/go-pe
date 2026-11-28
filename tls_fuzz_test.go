package pe_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

// Image bases and section RVA used by testfixture.Minimal images.
const (
	fuzzImageBase32    = 0x400000
	fuzzImageBase64    = 0x140000000
	fuzzSectionRVA     = 0x1000
	fuzzTLSDirSize32   = 24
	fuzzTLSDirSize64   = 40
	fuzzTLSCallbacksAt = 64
)

// tlsBody builds an IMAGE_TLS_DIRECTORY body whose AddressOfCallBacks table at
// offset 64 holds two callbacks followed by a null terminator.
func tlsBody(is64 bool, withCallbacks bool) []byte {
	body := make([]byte, fuzzTLSCallbacksAt+3*8)
	base := uint64(fuzzImageBase32)
	if is64 {
		base = fuzzImageBase64
	}
	rva := uint64(fuzzSectionRVA)
	if is64 {
		binary.LittleEndian.PutUint64(body[0:], base+rva)
		binary.LittleEndian.PutUint64(body[8:], base+rva+0x20)
		binary.LittleEndian.PutUint64(body[16:], base+rva+0x400)
		binary.LittleEndian.PutUint32(body[32:], 4)
		binary.LittleEndian.PutUint32(body[36:], 0)
	} else {
		binary.LittleEndian.PutUint32(body[0:], uint32(base+rva))
		binary.LittleEndian.PutUint32(body[4:], uint32(base+rva+0x20))
		binary.LittleEndian.PutUint32(body[8:], uint32(base+rva+0x400))
		binary.LittleEndian.PutUint32(body[16:], 4)
	}
	if !withCallbacks {
		return body
	}
	if is64 {
		binary.LittleEndian.PutUint64(body[24:], base+rva+fuzzTLSCallbacksAt)
		binary.LittleEndian.PutUint64(body[fuzzTLSCallbacksAt:], base+rva+0x100)
		binary.LittleEndian.PutUint64(body[fuzzTLSCallbacksAt+8:], base+rva+0x140)
		return body
	}
	binary.LittleEndian.PutUint32(body[12:], uint32(base+rva+fuzzTLSCallbacksAt))
	binary.LittleEndian.PutUint32(body[fuzzTLSCallbacksAt:], uint32(base+rva+0x100))
	binary.LittleEndian.PutUint32(body[fuzzTLSCallbacksAt+4:], uint32(base+rva+0x140))
	return body
}

func FuzzTLS(f *testing.F) {
	for _, is64 := range []bool{false, true} {
		for _, withCallbacks := range []bool{true, false} {
			seed := testfixture.DirectoryPE(is64, pe.DataDirectoryTLS, tlsBody(is64, withCallbacks))
			dirSize := uint32(fuzzTLSDirSize32)
			if is64 {
				dirSize = fuzzTLSDirSize64
			}
			binary.LittleEndian.PutUint32(
				seed[testfixture.DirectoryOffset(is64, pe.DataDirectoryTLS)+4:], dirSize)
			f.Add(seed)
		}
	}
	f.Add(testfixture.Minimal(true, 1))
	f.Add([]byte("MZ\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := pe.New(data)
		if err != nil {
			return
		}
		tls, err := parsed.TLS(data)
		if err != nil {
			// Errors must classify with the documented sentinels (docs/parsing.md).
			if !errors.Is(err, pe.ErrInvalidTLS) && !errors.Is(err, pe.ErrTLSLimit) &&
				!errors.Is(err, pe.ErrOutOfBounds) && !errors.Is(err, pe.ErrIntegerOverflow) &&
				!errors.Is(err, pe.ErrInvalidHeader) && !errors.Is(err, pe.ErrSectionLimit) {
				t.Fatalf("TLS returned undocumented error class: %v", err)
			}
			if tls != nil {
				t.Fatalf("TLS returned non-nil directory with error %v", err)
			}
			return
		}
		if tls == nil {
			return
		}
		if len(tls.Callbacks) > pe.MaxTLSCallbacks {
			t.Fatalf("callback count %d exceeds MaxTLSCallbacks %d", len(tls.Callbacks), pe.MaxTLSCallbacks)
		}
		if tls.AddressOfCallBacks == 0 && len(tls.Callbacks) != 0 {
			t.Fatalf("decoded %d callbacks without AddressOfCallBacks", len(tls.Callbacks))
		}
		for i, cb := range tls.Callbacks {
			if cb < parsed.OptionalHeader.ImageBase {
				t.Fatalf("callback %d VA %#x is below ImageBase %#x", i, cb, parsed.OptionalHeader.ImageBase)
			}
		}
	})
}
