package pe_test

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

// loadConfigBody builds a declaredSize-byte IMAGE_LOAD_CONFIG_DIRECTORY with
// SafeSEH, GuardCF, and CHPE pointers populated where the size allows them.
func loadConfigBody(is64 bool, declaredSize uint32) []byte {
	body := make([]byte, declaredSize)
	binary.LittleEndian.PutUint32(body, declaredSize)
	if is64 {
		if declaredSize >= 96 {
			binary.LittleEndian.PutUint64(body[88:], 0x140005000)
		}
		if declaredSize >= 148 {
			binary.LittleEndian.PutUint64(body[128:], 0x140006000)
			binary.LittleEndian.PutUint64(body[136:], 12)
			binary.LittleEndian.PutUint32(body[144:], 0x100)
		}
		if declaredSize >= 208 {
			binary.LittleEndian.PutUint64(body[200:], 0x140007000)
		}
		return body
	}
	if declaredSize >= 64 {
		binary.LittleEndian.PutUint32(body[60:], 0x402000)
	}
	if declaredSize >= 72 {
		binary.LittleEndian.PutUint32(body[64:], 0x403000)
		binary.LittleEndian.PutUint32(body[68:], 5)
	}
	if declaredSize >= 92 {
		binary.LittleEndian.PutUint32(body[80:], 0x404000)
		binary.LittleEndian.PutUint32(body[84:], 7)
	}
	if declaredSize >= 128 {
		binary.LittleEndian.PutUint32(body[124:], 0x405000)
	}
	return body
}

// beyondDeclaredSize names the first LoadConfig field populated past the
// declared struct size, or "" when every field stayed in bounds.
func beyondDeclaredSize(lc *pe.LoadConfigDirectory, is64 bool) string {
	switch {
	case is64 && lc.Size < 96 && lc.SecurityCookie != 0:
		return "SecurityCookie"
	case is64 && lc.Size < 148 && (lc.GuardCFCheckFunctionPointer != 0 ||
		lc.GuardCFDispatchFunctionPointer != 0 || lc.GuardCFFunctionTable != 0 ||
		lc.GuardCFFunctionCount != 0 || lc.GuardFlags != 0):
		return "GuardCF"
	case is64 && lc.Size < 208 && lc.CHPEMetadataPointer != 0:
		return "CHPEMetadataPointer"
	case !is64 && lc.Size < 64 && lc.SecurityCookie != 0:
		return "SecurityCookie"
	case !is64 && lc.Size < 72 && (lc.SEHandlerTable != 0 || lc.SEHandlerCount != 0):
		return "SafeSEH"
	case !is64 && lc.Size < 92 && (lc.GuardCFFunctionTable != 0 ||
		lc.GuardCFFunctionCount != 0 || lc.GuardFlags != 0):
		return "GuardCF"
	case !is64 && lc.Size < 128 && lc.CHPEMetadataPointer != 0:
		return "CHPEMetadataPointer"
	}
	return ""
}

func FuzzLoadConfig(f *testing.F) {
	f.Add(testfixture.DirectoryPE(false, pe.DataDirectoryLoadConfig, loadConfigBody(false, 160)))
	f.Add(testfixture.DirectoryPE(true, pe.DataDirectoryLoadConfig, loadConfigBody(true, 256)))
	f.Add(testfixture.DirectoryPE(true, pe.DataDirectoryLoadConfig, loadConfigBody(true, 63)))
	// MSVC legacy layout: directory size 64 while the struct declares 256.
	legacy := testfixture.DirectoryPE(true, pe.DataDirectoryLoadConfig, loadConfigBody(true, 256))
	binary.LittleEndian.PutUint32(legacy[testfixture.DirectoryOffset(true, pe.DataDirectoryLoadConfig)+4:], 64)
	f.Add(legacy)
	f.Add(testfixture.Minimal(true, 1))
	f.Add([]byte("MZ\x00\x00"))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := pe.New(data)
		if err != nil {
			return
		}
		lc, err := parsed.LoadConfig(data)
		if err != nil {
			// Errors must classify with the documented sentinels (docs/parsing.md).
			if !errors.Is(err, pe.ErrInvalidLoadConfig) && !errors.Is(err, pe.ErrLoadConfigLimit) &&
				!errors.Is(err, pe.ErrOutOfBounds) && !errors.Is(err, pe.ErrIntegerOverflow) &&
				!errors.Is(err, pe.ErrInvalidHeader) && !errors.Is(err, pe.ErrSectionLimit) {
				t.Fatalf("LoadConfig returned undocumented error class: %v", err)
			}
			if lc != nil {
				t.Fatalf("LoadConfig returned non-nil config with error %v", err)
			}
			return
		}
		if lc == nil {
			return
		}
		if lc.Size < 64 || lc.Size > pe.MaxLoadConfigBytes {
			t.Fatalf("declared Size %d outside [64, %d]", lc.Size, pe.MaxLoadConfigBytes)
		}
		if field := beyondDeclaredSize(lc, parsed.Is64Bit()); field != "" {
			t.Fatalf("LoadConfig read %s beyond declared Size %d: %+v", field, lc.Size, lc)
		}
	})
}
