package pe

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// MaxLoadConfigBytes limits the maximum IMAGE_LOAD_CONFIG_DIRECTORY size
// accepted by [File.LoadConfig].
const MaxLoadConfigBytes = 4096

var (
	// ErrInvalidLoadConfig indicates malformed or truncated LoadConfig metadata.
	ErrInvalidLoadConfig = errors.New("invalid load config metadata")
	// ErrLoadConfigLimit indicates that LoadConfig parsing exceeded [MaxLoadConfigBytes].
	ErrLoadConfigLimit = errors.New("load config parser limit exceeded")
)

// LoadConfigDirectory describes fields from IMAGE_LOAD_CONFIG_DIRECTORY32 or
// IMAGE_LOAD_CONFIG_DIRECTORY64, including SafeSEH, SecurityCookie, GuardCF,
// Code Integrity, guard-relocation, dynamic-value, and CHPE/ARM64EC metadata.
// Fields past the declared Size stay zero, and pointer values are not resolved
// to the tables they reference.
type LoadConfigDirectory struct {
	Size                                     uint32
	TimeDateStamp                            uint32
	MajorVersion                             uint16
	MinorVersion                             uint16
	GlobalFlagsClear                         uint32
	GlobalFlagsSet                           uint32
	CriticalSectionDefaultTimeout            uint32
	CSDVersion                               uint16
	DependentLoadFlags                       uint16
	SecurityCookie                           uint64
	SEHandlerTable                           uint64
	SEHandlerCount                           uint64
	GuardCFCheckFunctionPointer              uint64
	GuardCFDispatchFunctionPointer           uint64
	GuardCFFunctionTable                     uint64
	GuardCFFunctionCount                     uint64
	GuardFlags                               uint32
	CodeIntegrityFlags                       uint16
	CodeIntegrityStart                       uint16
	CodeIntegritySize                        uint32
	GuardAddressTakenIatEntryTable           uint64
	GuardAddressTakenIatEntryCount           uint64
	GuardLongJumpTargetTable                 uint64
	GuardLongJumpTargetCount                 uint64
	DynamicValueRelocTable                   uint64
	CHPEMetadataPointer                      uint64
	GuardRFFailureRoutine                    uint64
	GuardRFFailureRoutineFunctionPointer     uint64
	DynamicValueRelocTableOffset             uint32
	DynamicValueRelocTableSection            uint16
	GuardRFVerifyStackPointerFunctionPointer uint64
	HotPatchTableOffset                      uint32
	EnclaveConfigurationPointer              uint64
	VolatileMetadataPointer                  uint64
	GuardEHContinuationTable                 uint64
	GuardEHContinuationCount                 uint64
}

// HasGuardCF reports whether Control Flow Guard function table metadata is populated.
func (l *LoadConfigDirectory) HasGuardCF() bool {
	return l != nil && l.GuardCFFunctionTable != 0 && l.GuardCFFunctionCount > 0
}

// HasSafeSEH reports whether SafeSEH handler table metadata is populated (PE32).
func (l *LoadConfigDirectory) HasSafeSEH() bool {
	return l != nil && l.SEHandlerTable != 0 && l.SEHandlerCount > 0
}

// HasCHPE reports whether CHPE/ARM64EC hybrid metadata pointer is populated.
func (l *LoadConfigDirectory) HasCHPE() bool {
	return l != nil && l.CHPEMetadataPointer != 0
}

// HasCodeIntegrity reports whether Code Integrity catalog metadata is populated.
func (l *LoadConfigDirectory) HasCodeIntegrity() bool {
	return l != nil && l.CodeIntegrityFlags != 0
}

// HasDynamicValueRelocations reports whether the dynamic value relocation table
// (DVRT) pointer is populated.
func (l *LoadConfigDirectory) HasDynamicValueRelocations() bool {
	return l != nil && l.DynamicValueRelocTable != 0
}

// LoadConfig reads the load configuration directory ([DataDirectoryLoadConfig],
// index 10) from data. A missing directory returns nil, nil.
func (f *File) LoadConfig(data []byte) (*LoadConfigDirectory, error) {
	dir, ok, err := f.dataDirectory(DataDirectoryLoadConfig, ErrInvalidLoadConfig)
	if err != nil || !ok {
		return nil, err
	}
	return f.parseLoadConfig(dir, data, nil)
}

// parseLoadConfig reads dir through spanFn when set, otherwise through data.
func (f *File) parseLoadConfig(dir DataDirectory, data []byte, spanFn func(uint32) ([]byte, error)) (*LoadConfigDirectory, error) {
	if dir.Size < 64 {
		return nil, fmt.Errorf("%w: load config directory size %d smaller than 64", ErrInvalidLoadConfig, dir.Size)
	}
	if dir.Size > MaxLoadConfigBytes {
		return nil, fmt.Errorf("%w: load config directory size %d exceeds %d", ErrLoadConfigLimit, dir.Size, MaxLoadConfigBytes)
	}

	span, err := rvaSpanOr(f, data, spanFn, dir.VirtualAddress)
	if err != nil {
		return nil, fmt.Errorf("load config directory: %w", err)
	}
	if uint64(len(span)) < uint64(dir.Size) {
		return nil, fmt.Errorf("load config directory: %w", ErrOutOfBounds)
	}

	declaredSize := binary.LittleEndian.Uint32(span[0:4])
	if declaredSize < 64 {
		return nil, fmt.Errorf("%w: declared Size %d smaller than 64", ErrInvalidLoadConfig, declaredSize)
	}
	if declaredSize > MaxLoadConfigBytes {
		return nil, fmt.Errorf("%w: declared Size %d exceeds %d", ErrLoadConfigLimit, declaredSize, MaxLoadConfigBytes)
	}
	if uint64(len(span)) < uint64(declaredSize) {
		return nil, fmt.Errorf("load config directory: %w", ErrOutOfBounds)
	}
	// MSVC often sets DataDirectory.Size to 0x40 (64) for legacy loader
	// compatibility while storing the full struct length in the leading Size field.
	b := span[:declaredSize]
	avail := len(b)

	out := &LoadConfigDirectory{
		Size:                          declaredSize,
		TimeDateStamp:                 binary.LittleEndian.Uint32(b[4:8]),
		MajorVersion:                  binary.LittleEndian.Uint16(b[8:10]),
		MinorVersion:                  binary.LittleEndian.Uint16(b[10:12]),
		GlobalFlagsClear:              binary.LittleEndian.Uint32(b[12:16]),
		GlobalFlagsSet:                binary.LittleEndian.Uint32(b[16:20]),
		CriticalSectionDefaultTimeout: binary.LittleEndian.Uint32(b[20:24]),
	}

	// PE32 and PE32+ differ in every offset after CriticalSectionDefaultTimeout:
	// pointer and count fields are 8 bytes here and 4 bytes in PE32.
	if f.Is64Bit() {
		if avail >= 80 {
			out.CSDVersion = binary.LittleEndian.Uint16(b[76:78])         // 0x4C
			out.DependentLoadFlags = binary.LittleEndian.Uint16(b[78:80]) // 0x4E
		}
		if avail >= 96 {
			out.SecurityCookie = binary.LittleEndian.Uint64(b[88:96]) // 0x58
		}
		if avail >= 148 {
			out.GuardCFCheckFunctionPointer = binary.LittleEndian.Uint64(b[112:120])    // 0x70
			out.GuardCFDispatchFunctionPointer = binary.LittleEndian.Uint64(b[120:128]) // 0x78
			out.GuardCFFunctionTable = binary.LittleEndian.Uint64(b[128:136])           // 0x80
			out.GuardCFFunctionCount = binary.LittleEndian.Uint64(b[136:144])           // 0x88
			out.GuardFlags = binary.LittleEndian.Uint32(b[144:148])                     // 0x90
		}
		if avail >= 156 {
			out.CodeIntegrityFlags = binary.LittleEndian.Uint16(b[148:150]) // 0x94
			out.CodeIntegrityStart = binary.LittleEndian.Uint16(b[150:152]) // 0x96
			out.CodeIntegritySize = binary.LittleEndian.Uint32(b[152:156])  // 0x98
		}
		if avail >= 200 {
			out.GuardAddressTakenIatEntryTable = binary.LittleEndian.Uint64(b[160:168]) // 0xA0
			out.GuardAddressTakenIatEntryCount = binary.LittleEndian.Uint64(b[168:176]) // 0xA8
			out.GuardLongJumpTargetTable = binary.LittleEndian.Uint64(b[176:184])       // 0xB0
			out.GuardLongJumpTargetCount = binary.LittleEndian.Uint64(b[184:192])       // 0xB8
			out.DynamicValueRelocTable = binary.LittleEndian.Uint64(b[192:200])         // 0xC0
		}
		if avail >= 208 {
			out.CHPEMetadataPointer = binary.LittleEndian.Uint64(b[200:208]) // 0xC8
		}
		if avail >= 224 {
			out.GuardRFFailureRoutine = binary.LittleEndian.Uint64(b[208:216])                // 0xD0
			out.GuardRFFailureRoutineFunctionPointer = binary.LittleEndian.Uint64(b[216:224]) // 0xD8
		}
		if avail >= 230 {
			out.DynamicValueRelocTableOffset = binary.LittleEndian.Uint32(b[224:228])  // 0xE0
			out.DynamicValueRelocTableSection = binary.LittleEndian.Uint16(b[228:230]) // 0xE4
		}
		if avail >= 244 {
			out.GuardRFVerifyStackPointerFunctionPointer = binary.LittleEndian.Uint64(b[232:240]) // 0xE8
			out.HotPatchTableOffset = binary.LittleEndian.Uint32(b[240:244])                      // 0xF0
		}
		if avail >= 280 {
			out.EnclaveConfigurationPointer = binary.LittleEndian.Uint64(b[248:256]) // 0xF8
			out.VolatileMetadataPointer = binary.LittleEndian.Uint64(b[256:264])     // 0x100
			out.GuardEHContinuationTable = binary.LittleEndian.Uint64(b[264:272])    // 0x108
			out.GuardEHContinuationCount = binary.LittleEndian.Uint64(b[272:280])    // 0x110
		}
	} else {
		if avail >= 56 {
			out.CSDVersion = binary.LittleEndian.Uint16(b[52:54])         // 0x34
			out.DependentLoadFlags = binary.LittleEndian.Uint16(b[54:56]) // 0x36
		}
		if avail >= 64 {
			out.SecurityCookie = uint64(binary.LittleEndian.Uint32(b[60:64])) // 0x3C
		}
		if avail >= 72 {
			out.SEHandlerTable = uint64(binary.LittleEndian.Uint32(b[64:68])) // 0x40
			out.SEHandlerCount = uint64(binary.LittleEndian.Uint32(b[68:72])) // 0x44
		}
		if avail >= 92 {
			out.GuardCFCheckFunctionPointer = uint64(binary.LittleEndian.Uint32(b[72:76]))    // 0x48
			out.GuardCFDispatchFunctionPointer = uint64(binary.LittleEndian.Uint32(b[76:80])) // 0x4C
			out.GuardCFFunctionTable = uint64(binary.LittleEndian.Uint32(b[80:84]))           // 0x50
			out.GuardCFFunctionCount = uint64(binary.LittleEndian.Uint32(b[84:88]))           // 0x54
			out.GuardFlags = binary.LittleEndian.Uint32(b[88:92])                             // 0x58
		}
		if avail >= 100 {
			out.CodeIntegrityFlags = binary.LittleEndian.Uint16(b[92:94]) // 0x5C
			out.CodeIntegrityStart = binary.LittleEndian.Uint16(b[94:96]) // 0x5E
			out.CodeIntegritySize = binary.LittleEndian.Uint32(b[96:100]) // 0x60
		}
		if avail >= 124 {
			out.GuardAddressTakenIatEntryTable = uint64(binary.LittleEndian.Uint32(b[104:108])) // 0x68
			out.GuardAddressTakenIatEntryCount = uint64(binary.LittleEndian.Uint32(b[108:112])) // 0x6C
			out.GuardLongJumpTargetTable = uint64(binary.LittleEndian.Uint32(b[112:116]))       // 0x70
			out.GuardLongJumpTargetCount = uint64(binary.LittleEndian.Uint32(b[116:120]))       // 0x74
			out.DynamicValueRelocTable = uint64(binary.LittleEndian.Uint32(b[120:124]))         // 0x78
		}
		if avail >= 128 {
			out.CHPEMetadataPointer = uint64(binary.LittleEndian.Uint32(b[124:128])) // 0x7C
		}
		if avail >= 136 {
			out.GuardRFFailureRoutine = uint64(binary.LittleEndian.Uint32(b[128:132]))                // 0x80
			out.GuardRFFailureRoutineFunctionPointer = uint64(binary.LittleEndian.Uint32(b[132:136])) // 0x84
		}
		if avail >= 142 {
			out.DynamicValueRelocTableOffset = binary.LittleEndian.Uint32(b[136:140])  // 0x88
			out.DynamicValueRelocTableSection = binary.LittleEndian.Uint16(b[140:142]) // 0x8C
		}
		if avail >= 152 {
			out.GuardRFVerifyStackPointerFunctionPointer = uint64(binary.LittleEndian.Uint32(b[144:148])) // 0x90
			out.HotPatchTableOffset = binary.LittleEndian.Uint32(b[148:152])                              // 0x94
		}
		if avail >= 172 {
			out.EnclaveConfigurationPointer = uint64(binary.LittleEndian.Uint32(b[156:160])) // 0x9C
			out.VolatileMetadataPointer = uint64(binary.LittleEndian.Uint32(b[160:164]))     // 0xA0
			out.GuardEHContinuationTable = uint64(binary.LittleEndian.Uint32(b[164:168]))    // 0xA4
			out.GuardEHContinuationCount = uint64(binary.LittleEndian.Uint32(b[168:172]))    // 0xA8
		}
	}

	return out, nil
}
