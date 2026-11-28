package pe

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math"
	"os"
)

// MaxOverlayBytes limits the maximum trailing overlay slice copied by [File.Overlay].
const MaxOverlayBytes = MaxAuthenticodeDigestBytes

// dosLFanewOffset is the fixed DOS header offset of e_lfanew, which holds the
// file offset of the PE signature.
const dosLFanewOffset = 0x3c

// File contains a snapshot of a PE image's headers and sections.
// If you don't modify its exported fields, you can read a File concurrently.
type File struct {
	DOSHeader      DOSHeader
	FileHeader     FileHeader
	OptionalHeader OptionalHeader
	Sections       []Section

	fileSize int64
}

// Open reads the entire named file into memory and parses its headers and
// section table. If you need to control input size or I/O, read the bytes
// in your application and pass them to [New].
func Open(filename string) (*File, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	return New(data)
}

// New parses PE32 or PE32+ headers and the declared section table.
// It returns an error if the headers are incomplete or invalid. It doesn't
// validate the Windows loader's requirements or parse section bodies.
//
// New records int64(len(data)) as [File.FileSize], never the image's declared
// file extent; parsing a truncated prefix succeeds as long as its headers and
// section table fit in data. Call [File.DeclaredExtent] or [File.InputTruncated]
// to detect when data is shorter than the declared headers, raw sections, or
// certificate table, or call [NewWithLength] when only a stream prefix is
// buffered and the full stream length is known.
//
// New reads data synchronously. The returned [File] owns its metadata and section
// names and retains no reference to data. You can reuse or release data after
// New returns.
//
// If section bodies are truncated, you can still inspect their headers.
// Address translation returns offsets only for bytes within [File.FileSize].
func New(data []byte) (*File, error) {
	return NewWithLength(data, int64(len(data)))
}

// NewWithLength parses PE32 or PE32+ headers and the declared section table from
// data while recording fileSize as the image's total byte length ([File.FileSize]).
// This lets stream callers that retain only a leading prefix pass the full
// stream length so [File.RVAToOffset] and [File.OffsetToRVA] do not clamp valid
// section extents to len(data). Methods that read payloads still verify every
// slice against len(data).
//
// Returns [ErrInvalidHeader] if fileSize is smaller than int64(len(data)).
func NewWithLength(data []byte, fileSize int64) (*File, error) {
	if fileSize < int64(len(data)) {
		return nil, fmt.Errorf("%w: input length %d is smaller than buffer length %d", ErrInvalidHeader, fileSize, len(data))
	}
	r := NewSafeReader(data)

	dos, err := parseDOSHeader(r)
	if err != nil {
		return nil, err
	}

	peOffset := int64(dos.AddressOfNewEXEHeader)
	if peOffset < 64 {
		return nil, fmt.Errorf("%w: PE header overlaps DOS header", ErrInvalidHeader)
	}
	sig, err := r.ReadUint32(peOffset)
	if err != nil {
		return nil, fmt.Errorf("reading PE signature: %w", err)
	}
	if sig != PEMagic {
		return nil, fmt.Errorf("%w: %w", ErrNotPE, ErrInvalidMagic)
	}

	// The 20-byte COFF file header follows the PE signature.
	coffOffset := peOffset + 4
	coff, err := parseFileHeader(r, coffOffset)
	if err != nil {
		return nil, err
	}

	optOffset := coffOffset + 20
	opt, err := parseOptionalHeader(r, optOffset, coff.SizeOfOptionalHeader)
	if err != nil {
		return nil, err
	}

	var stringTableOffset int64
	if coff.PointerToSymbolTable > 0 {
		// Widen before arithmetic; both COFF fields are untrusted uint32s.
		stringTableOffset = int64(coff.PointerToSymbolTable) + int64(coff.NumberOfSymbols)*18
	}

	sectionTableOffset := optOffset + int64(coff.SizeOfOptionalHeader)
	sections, err := parseSections(r, sectionTableOffset, coff.NumberOfSections, stringTableOffset)
	if err != nil {
		return nil, fmt.Errorf("parsing sections: %w", err)
	}

	return &File{
		DOSHeader:      dos,
		FileHeader:     coff,
		OptionalHeader: opt,
		Sections:       sections,
		fileSize:       fileSize,
	}, nil
}

// IsPE reports whether data begins with a PE/COFF image: an MZ header, an
// e_lfanew that clears the DOS header, the PE\0\0 signature, and a PE32 or
// PE32+ optional header magic. A bare COFF object, a ROM image, and a truncated
// or out-of-range header layout all return false.
//
// IsPE is a triage probe, not a parser: it reads no other fields, allocates
// nothing, never panics on adversarial input, and doesn't prove the image is
// complete or loadable. Use [New] to parse headers.
func IsPE(data []byte) bool {
	// Keep every offset derived from untrusted e_lfanew in int64 so a hostile
	// value can't wrap on 32-bit builds.
	if len(data) < dosLFanewOffset+4 || binary.LittleEndian.Uint16(data) != DOSMagic {
		return false
	}
	peOffset := int64(binary.LittleEndian.Uint32(data[dosLFanewOffset:]))
	// Four signature bytes, a 20-byte COFF header, and a 2-byte optional magic.
	if peOffset < dosHeaderSize || peOffset+26 > int64(len(data)) {
		return false
	}
	if binary.LittleEndian.Uint32(data[peOffset:]) != PEMagic {
		return false
	}
	magic := binary.LittleEndian.Uint16(data[peOffset+24:])
	return magic == OptionalHeaderMagicPE32 || magic == OptionalHeaderMagicPE32P
}

// FileSize returns the byte length recorded by [New] or [NewWithLength] (or 0
// when f is nil).
func (f *File) FileSize() int64 {
	if f == nil {
		return 0
	}
	return f.fileSize
}

// DeclaredExtent returns the highest declared file byte offset referenced by
// the PE headers, SizeOfHeaders, non-empty section raw ranges, and the
// certificate data directory, or (0, false) when f is nil or has invalid DOS
// header offsets.
//
// Virtual zero-fill regions (sections with SizeOfRawData == 0, or VirtualSize
// exceeding SizeOfRawData) do not increase DeclaredExtent.
func (f *File) DeclaredExtent() (uint64, bool) {
	if f == nil || f.DOSHeader.AddressOfNewEXEHeader < dosHeaderSize {
		return 0, false
	}
	extent := uint64(f.DOSHeader.AddressOfNewEXEHeader) + 24 + uint64(f.FileHeader.SizeOfOptionalHeader) + uint64(len(f.Sections))*40
	extent = max(extent, uint64(f.OptionalHeader.SizeOfHeaders))
	for _, sec := range f.Sections {
		if sec.SizeOfRawData == 0 {
			continue
		}
		secEnd := uint64(sec.PointerToRawData) + uint64(sec.SizeOfRawData)
		extent = max(extent, secEnd)
	}
	if f.OptionalHeader.NumberOfRvaAndSizes > DataDirectoryCertificate {
		cert := f.OptionalHeader.DataDirectories[DataDirectoryCertificate]
		if cert.VirtualAddress != 0 && cert.Size != 0 {
			certEnd := uint64(cert.VirtualAddress) + uint64(cert.Size)
			extent = max(extent, certEnd)
		}
	}
	return extent, true
}

// InputTruncated reports whether [File.FileSize] is smaller than
// [File.DeclaredExtent].
func (f *File) InputTruncated() bool {
	extent, ok := f.DeclaredExtent()
	return ok && (f.fileSize < 0 || extent > uint64(f.fileSize))
}

// OverlayOffset returns the starting file byte offset of trailing overlay
// data beyond [File.DeclaredExtent], or (0, false) when f is nil, has invalid
// headers, is truncated, or has no trailing bytes.
func (f *File) OverlayOffset() (int64, bool) {
	extent, ok := f.DeclaredExtent()
	if !ok || f.fileSize < 0 || extent > math.MaxInt64 || int64(extent) >= f.fileSize {
		return 0, false
	}
	return int64(extent), true
}

// Overlay returns a newly allocated copy of trailing bytes after
// [File.DeclaredExtent], or (nil, false, nil) when no overlay is present.
// Pass the complete byte slice used with [New].
func (f *File) Overlay(data []byte) ([]byte, bool, error) {
	if err := f.validateParsedHeaders(); err != nil {
		return nil, false, err
	}
	if f.fileSize < 0 || int64(len(data)) != f.fileSize {
		return nil, false, fmt.Errorf("%w: input size %d does not match parsed file size %d", ErrOutOfBounds, len(data), f.fileSize)
	}
	offset, ok := f.OverlayOffset()
	if !ok {
		return nil, false, nil
	}
	if int64(len(data))-offset > MaxOverlayBytes {
		return nil, false, fmt.Errorf("%w: overlay size %d exceeds %d", ErrOutOfBounds, int64(len(data))-offset, MaxOverlayBytes)
	}
	return bytes.Clone(data[offset:]), true, nil
}

// IsDLL reports whether the COFF characteristics mark the image as a
// dynamic-link library (DLL).
func (f *File) IsDLL() bool {
	return f != nil && f.FileHeader.Characteristics&CharacteristicsDLL != 0
}

// Is64Bit reports whether the file uses the PE32+ optional header format.
func (f *File) Is64Bit() bool {
	return f != nil && f.OptionalHeader.Magic == OptionalHeaderMagicPE32P
}

// Is32Bit reports whether the file uses the PE32 optional header format.
func (f *File) Is32Bit() bool {
	return f != nil && f.OptionalHeader.Magic == OptionalHeaderMagicPE32
}

// NumberOfSections returns the number of parsed sections.
func (f *File) NumberOfSections() int {
	if f == nil {
		return 0
	}
	return len(f.Sections)
}

// SectionByName returns a pointer into Sections for the first matching name,
// or nil. Modifying the returned section modifies the File.
func (f *File) SectionByName(name string) *Section {
	if f == nil {
		return nil
	}
	for i := range f.Sections {
		if f.Sections[i].Name == name {
			return &f.Sections[i]
		}
	}
	return nil
}

func (f *File) validateParsedHeaders() error {
	if f == nil || (!f.Is32Bit() && !f.Is64Bit()) {
		return fmt.Errorf("%w: file headers not parsed", ErrInvalidHeader)
	}
	if len(f.Sections) > MaxSections {
		return fmt.Errorf("%w: %d exceeds %d", ErrSectionLimit, len(f.Sections), MaxSections)
	}
	return nil
}

func (f *File) dataDirectory(index int, invalidErr error) (DataDirectory, bool, error) {
	if err := f.validateParsedHeaders(); err != nil {
		return DataDirectory{}, false, err
	}
	if f.OptionalHeader.NumberOfRvaAndSizes <= uint32(index) {
		return DataDirectory{}, false, nil
	}
	dir := f.OptionalHeader.DataDirectories[index]
	if dir.VirtualAddress == 0 && dir.Size == 0 {
		return DataDirectory{}, false, nil
	}
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return DataDirectory{}, false, fmt.Errorf("%w: incomplete directory descriptor", invalidErr)
	}
	if uint64(dir.VirtualAddress)+uint64(dir.Size) > 1<<32 {
		return DataDirectory{}, false, fmt.Errorf("%w: directory extent overflows 32-bit space", ErrIntegerOverflow)
	}
	return dir, true, nil
}
