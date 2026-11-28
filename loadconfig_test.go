package pe_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
)

// lcPatternValue decodes the testfixture.LoadConfigBody pattern at off. A width
// of 8 marks a pointer field, which PE32 stores in 4 bytes and the decoder
// widens to uint64.
func lcPatternValue(body []byte, off, width int, is64 bool) uint64 {
	if width == 8 && !is64 {
		width = 4
	}
	if len(body) < off+width {
		return 0
	}
	switch width {
	case 2:
		return uint64(binary.LittleEndian.Uint16(body[off:]))
	case 4:
		return uint64(binary.LittleEndian.Uint32(body[off:]))
	case 8:
		return binary.LittleEndian.Uint64(body[off:])
	}
	return 0
}

func TestLoadConfigFieldGating(t *testing.T) {
	// Offsets and decoded-Size gates per PE width, from LLVM 21.1.8
	// coff_load_configuration32/64.
	fields := []struct {
		name           string
		off32, off64   int
		gate32, gate64 int
		width          int
		get            func(*pe.LoadConfigDirectory) uint64
	}{
		{"CSDVersion", 0x34, 0x4C, 56, 80, 2, func(l *pe.LoadConfigDirectory) uint64 { return uint64(l.CSDVersion) }},
		{"DependentLoadFlags", 0x36, 0x4E, 56, 80, 2, func(l *pe.LoadConfigDirectory) uint64 { return uint64(l.DependentLoadFlags) }},
		{"CodeIntegrityFlags", 0x5C, 0x94, 100, 156, 2, func(l *pe.LoadConfigDirectory) uint64 { return uint64(l.CodeIntegrityFlags) }},
		{"CodeIntegrityStart", 0x5E, 0x96, 100, 156, 2, func(l *pe.LoadConfigDirectory) uint64 { return uint64(l.CodeIntegrityStart) }},
		{"CodeIntegritySize", 0x60, 0x98, 100, 156, 4, func(l *pe.LoadConfigDirectory) uint64 { return uint64(l.CodeIntegritySize) }},
		{"GuardAddressTakenIatEntryTable", 0x68, 0xA0, 124, 200, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardAddressTakenIatEntryTable }},
		{"GuardAddressTakenIatEntryCount", 0x6C, 0xA8, 124, 200, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardAddressTakenIatEntryCount }},
		{"GuardLongJumpTargetTable", 0x70, 0xB0, 124, 200, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardLongJumpTargetTable }},
		{"GuardLongJumpTargetCount", 0x74, 0xB8, 124, 200, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardLongJumpTargetCount }},
		{"DynamicValueRelocTable", 0x78, 0xC0, 124, 200, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.DynamicValueRelocTable }},
		{"GuardRFFailureRoutine", 0x80, 0xD0, 136, 224, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardRFFailureRoutine }},
		{"GuardRFFailureRoutineFunctionPointer", 0x84, 0xD8, 136, 224, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardRFFailureRoutineFunctionPointer }},
		{"DynamicValueRelocTableOffset", 0x88, 0xE0, 142, 230, 4, func(l *pe.LoadConfigDirectory) uint64 { return uint64(l.DynamicValueRelocTableOffset) }},
		{"DynamicValueRelocTableSection", 0x8C, 0xE4, 142, 230, 2, func(l *pe.LoadConfigDirectory) uint64 { return uint64(l.DynamicValueRelocTableSection) }},
		{"GuardRFVerifyStackPointerFunctionPointer", 0x90, 0xE8, 152, 244, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardRFVerifyStackPointerFunctionPointer }},
		{"HotPatchTableOffset", 0x94, 0xF0, 152, 244, 4, func(l *pe.LoadConfigDirectory) uint64 { return uint64(l.HotPatchTableOffset) }},
		{"EnclaveConfigurationPointer", 0x9C, 0xF8, 172, 280, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.EnclaveConfigurationPointer }},
		{"VolatileMetadataPointer", 0xA0, 0x100, 172, 280, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.VolatileMetadataPointer }},
		{"GuardEHContinuationTable", 0xA4, 0x108, 172, 280, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardEHContinuationTable }},
		{"GuardEHContinuationCount", 0xA8, 0x110, 172, 280, 8, func(l *pe.LoadConfigDirectory) uint64 { return l.GuardEHContinuationCount }},
	}

	for _, is64 := range []bool{false, true} {
		for _, f := range fields {
			t.Run(fmt.Sprintf("Is32Bit=%t/%s", !is64, f.name), func(t *testing.T) {
				off, gate := f.off32, f.gate32
				if is64 {
					off, gate = f.off64, f.gate64
				}
				decode := func(size int) uint64 {
					t.Helper()
					body := testfixture.LoadConfigBody(is64, uint32(size))
					data := testfixture.DirectoryPE(is64, pe.DataDirectoryLoadConfig, body)
					parsed, err := pe.New(data)
					if err != nil {
						t.Fatal(err)
					}
					lc, err := parsed.LoadConfig(data)
					if err != nil {
						t.Fatal(err)
					}
					return f.get(lc)
				}
				// A Load Config struct is never smaller than 64 bytes, so gates at
				// that floor have no below-boundary case to test.
				at := max(gate, 64)
				want := lcPatternValue(testfixture.LoadConfigBody(is64, uint32(at)), off, f.width, is64)
				if got := decode(at); got != want || want == 0 {
					t.Errorf("declared Size %d: %s at %#x = %#x, want decoded %#x", at, f.name, off, got, want)
				}
				if gate > 64 {
					if got := decode(gate - 1); got != 0 {
						t.Errorf("declared Size %d: %s = %#x, want 0 past the declared Size", gate-1, f.name, got)
					}
				}
			})
		}
	}
}

func TestLoadConfig(t *testing.T) {
	minData := testfixture.Minimal(true, 1)
	fMin, err := pe.New(minData)
	if err != nil {
		t.Fatal(err)
	}
	if lc, err := fMin.LoadConfig(minData); err != nil || lc != nil {
		t.Fatalf("missing LoadConfig = (%+v, %v), want (nil, nil)", lc, err)
	}

	data64 := testfixture.Minimal(true, 1)
	f64, err := pe.New(data64)
	if err != nil {
		t.Fatal(err)
	}
	secOff := int(f64.Sections[0].PointerToRawData)
	secRVA := f64.Sections[0].VirtualAddress
	dirOff := 152 + 112 + pe.DataDirectoryLoadConfig*8
	binary.LittleEndian.PutUint32(data64[dirOff:], secRVA)
	binary.LittleEndian.PutUint32(data64[dirOff+4:], 256)
	binary.LittleEndian.PutUint32(data64[secOff:], 256)
	binary.LittleEndian.PutUint64(data64[secOff+88:], 0x140005000)
	binary.LittleEndian.PutUint64(data64[secOff+128:], 0x140006000)
	binary.LittleEndian.PutUint64(data64[secOff+136:], 12)
	binary.LittleEndian.PutUint32(data64[secOff+144:], 0x100)
	binary.LittleEndian.PutUint64(data64[secOff+200:], 0x140007000)

	fLC, err := pe.New(data64)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := fLC.LoadConfig(data64)
	if err != nil {
		t.Fatal(err)
	}
	if !lc.HasGuardCF() || !lc.HasCHPE() || lc.HasSafeSEH() || lc.SecurityCookie != 0x140005000 {
		t.Fatalf("unexpected PE32+ LoadConfig: %+v", lc)
	}

	data32 := testfixture.Minimal(false, 1)
	f32, err := pe.New(data32)
	if err != nil {
		t.Fatal(err)
	}
	secOff32 := int(f32.Sections[0].PointerToRawData)
	secRVA32 := f32.Sections[0].VirtualAddress
	dirOff32 := 152 + 96 + pe.DataDirectoryLoadConfig*8
	binary.LittleEndian.PutUint32(data32[dirOff32:], secRVA32)
	binary.LittleEndian.PutUint32(data32[dirOff32+4:], 160)
	binary.LittleEndian.PutUint32(data32[secOff32:], 160)
	binary.LittleEndian.PutUint32(data32[secOff32+64:], 0x402000)
	binary.LittleEndian.PutUint32(data32[secOff32+68:], 5)
	binary.LittleEndian.PutUint32(data32[secOff32+124:], 0x403000) // CHPEMetadataPointer at 0x7C
	f32LC, err := pe.New(data32)
	if err != nil {
		t.Fatal(err)
	}
	lc32, err := f32LC.LoadConfig(data32)
	if err != nil || !lc32.HasSafeSEH() || !lc32.HasCHPE() || lc32.CHPEMetadataPointer != 0x403000 {
		t.Fatalf("unexpected PE32 LoadConfig: (%+v, %v)", lc32, err)
	}

	// MSVC-style legacy DataDirectory.Size=64 with full struct declaredSize=256.
	binary.LittleEndian.PutUint32(data64[dirOff+4:], 64)
	fLegacy, err := pe.New(data64)
	if err != nil {
		t.Fatal(err)
	}
	lcLegacy, err := fLegacy.LoadConfig(data64)
	if err != nil {
		t.Fatalf("legacy dir.Size=64 LoadConfig err = %v", err)
	}
	if !lcLegacy.HasGuardCF() || !lcLegacy.HasCHPE() || lcLegacy.SecurityCookie != 0x140005000 {
		t.Fatalf("legacy dir.Size=64 truncated fields: %+v", lcLegacy)
	}

	binary.LittleEndian.PutUint32(data64[dirOff+4:], 16)
	fBad, err := pe.New(data64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fBad.LoadConfig(data64); !errors.Is(err, pe.ErrInvalidLoadConfig) {
		t.Fatalf("short LoadConfig err = %v, want ErrInvalidLoadConfig", err)
	}
}

func TestLoadConfigHelperPredicates(t *testing.T) {
	// Sizes covering the Code Integrity members and the DVRT pointer in both
	// widths: 0x80 PE32, 0xD0 PE32+.
	for _, tc := range []struct {
		is64 bool
		size uint32
	}{{false, 128}, {true, 208}} {
		data := testfixture.DirectoryPE(tc.is64, pe.DataDirectoryLoadConfig,
			testfixture.LoadConfigBody(tc.is64, tc.size))
		parsed, err := pe.New(data)
		if err != nil {
			t.Fatal(err)
		}
		lc, err := parsed.LoadConfig(data)
		if err != nil {
			t.Fatal(err)
		}
		if !lc.HasCodeIntegrity() || !lc.HasDynamicValueRelocations() {
			t.Fatalf("Is32Bit=%t: populated CodeIntegrity/DVRT not reported: %+v", !tc.is64, lc)
		}
	}

	empty, absent := &pe.LoadConfigDirectory{Size: 64}, (*pe.LoadConfigDirectory)(nil)
	if empty.HasCodeIntegrity() || empty.HasDynamicValueRelocations() ||
		absent.HasCodeIntegrity() || absent.HasDynamicValueRelocations() {
		t.Fatal("empty or nil LoadConfig reported CodeIntegrity/DVRT")
	}
}
