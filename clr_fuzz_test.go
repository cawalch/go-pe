package pe

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cawalch/go-pe/internal/testfixture"
)

const clrFuzzRootSize = 44 // 16-byte root header, padded version, flags, one stream header

// clrFuzzBody builds an IMAGE_COR20_HEADER whose MetaData directory points at
// an inline CLI metadata root with one "#~" stream, both inside the body.
func clrFuzzBody(bodyRVA uint32) []byte {
	body := make([]byte, 72+clrFuzzRootSize)
	binary.LittleEndian.PutUint32(body[0:], 72)
	binary.LittleEndian.PutUint16(body[4:], 4)
	binary.LittleEndian.PutUint32(body[8:], bodyRVA+72)
	binary.LittleEndian.PutUint32(body[12:], clrFuzzRootSize)
	binary.LittleEndian.PutUint32(body[16:], CLRFlagILOnly)

	root := body[72:]
	copy(root, []byte("BSJB"))
	binary.LittleEndian.PutUint32(root[12:], 12)
	copy(root[16:], "v4.0.30319\x00")
	binary.LittleEndian.PutUint16(root[30:], 1)
	binary.LittleEndian.PutUint32(root[32:], 0x200)
	binary.LittleEndian.PutUint32(root[36:], 0x20)
	copy(root[40:], "#~\x00\x00")
	return body
}

func FuzzCLR(f *testing.F) {
	for _, is64 := range []bool{false, true} {
		f.Add(testfixture.DirectoryPE(is64, DataDirectoryCLRRuntime, clrFuzzBody(0x1000)))
	}
	smallCB := testfixture.DirectoryPE(true, DataDirectoryCLRRuntime, clrFuzzBody(0x1000))
	binary.LittleEndian.PutUint32(smallCB[512:], clrHeaderMinSize-1)
	f.Add(smallCB)
	badSig := testfixture.DirectoryPE(true, DataDirectoryCLRRuntime, clrFuzzBody(0x1000))
	copy(badSig[512+72:], "XXXX")
	f.Add(badSig)
	// Incomplete metadata descriptor: address without a size.
	partial := testfixture.DirectoryPE(true, DataDirectoryCLRRuntime, clrFuzzBody(0x1000))
	binary.LittleEndian.PutUint32(partial[512+12:], 0)
	f.Add(partial)
	f.Add(testfixture.Minimal(true, 1))
	f.Add([]byte("MZ\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := New(data)
		if err != nil {
			return
		}
		clr, err := parsed.CLR(data)
		if err != nil {
			// Errors must classify with the documented sentinels (docs/parsing.md).
			if !errors.Is(err, ErrInvalidCLR) && !errors.Is(err, ErrCLRLimit) &&
				!errors.Is(err, ErrOutOfBounds) && !errors.Is(err, ErrIntegerOverflow) &&
				!errors.Is(err, ErrInvalidHeader) && !errors.Is(err, ErrSectionLimit) {
				t.Fatalf("CLR returned undocumented error class: %v", err)
			}
			if clr != nil {
				t.Fatalf("CLR returned non-nil header with error %v", err)
			}
			return
		}
		if clr == nil {
			return
		}
		if clr.CB < clrHeaderMinSize {
			t.Fatalf("accepted CLR header cb %d below %d", clr.CB, clrHeaderMinSize)
		}
		if len(clr.VersionString) > maxCLIVersionBytes {
			t.Fatalf("version string length %d exceeds %d", len(clr.VersionString), maxCLIVersionBytes)
		}
		if len(clr.Streams) > maxCLRStreams {
			t.Fatalf("stream count %d exceeds %d", len(clr.Streams), maxCLRStreams)
		}
		for _, s := range clr.Streams {
			if len(s.Name) > maxCLRStreamNameBytes {
				t.Fatalf("stream name %q exceeds %d bytes", s.Name, maxCLRStreamNameBytes)
			}
		}
		if hasDir := clr.MetaData.VirtualAddress != 0 || clr.MetaData.Size != 0; clr.HasMetadata != hasDir {
			t.Fatalf("HasMetadata %t disagrees with metadata directory %+v", clr.HasMetadata, clr.MetaData)
		}
		if !clr.HasMetadata && (len(clr.Streams) != 0 || clr.VersionString != "") {
			t.Fatalf("metadata fields populated without HasMetadata: %+v", clr)
		}
	})
}
