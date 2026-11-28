package pe

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Parser limits bound bound-import descriptors, forwarder references, and
// names. They are resource limits, not Windows loader requirements.
const (
	// MaxBoundImportDescriptors limits the number of bound import descriptors.
	MaxBoundImportDescriptors = 1024
	// MaxBoundImportForwarders limits the total forwarder reference count
	// across all bound import descriptors.
	MaxBoundImportForwarders = 65536
	// MaxBoundImportNameBytes limits each bound import module or forwarder
	// name, including its NUL terminator.
	MaxBoundImportNameBytes = 4096
)

const boundImportRecordSize = 8

var (
	// ErrInvalidBoundImport indicates malformed, truncated, or unsupported
	// bound import metadata.
	ErrInvalidBoundImport = errors.New("invalid bound import metadata")
	// ErrBoundImportLimit indicates that bound import parsing exceeded a
	// resource limit.
	ErrBoundImportLimit = errors.New("bound import parser limit exceeded")
)

// BoundImportDescriptor describes one IMAGE_BOUND_IMPORT_DESCRIPTOR record in
// file order, preserving spelling and duplicates. Forwarders preserves the
// IMAGE_BOUND_FORWARDER_REF records that follow the descriptor; it is nil
// when NumberOfModuleForwarderRefs is zero.
type BoundImportDescriptor struct {
	TimeDateStamp uint32
	DLL           string
	Forwarders    []BoundImportForwarderRef
}

// BoundImportForwarderRef describes one IMAGE_BOUND_FORWARDER_REF record: a
// DLL the owning module forwards to. The Reserved field is discarded.
type BoundImportForwarderRef struct {
	TimeDateStamp uint32
	DLL           string
}

// BoundImports reads the bound import directory ([DataDirectoryBoundImport],
// directory index 11) from data using f's headers. Pass the original bytes
// used with [New]. Don't modify data or f during a call. Results own their
// strings and slices; neither f nor the results retain data. Calls don't
// cache results or modify f.
//
// A missing directory returns nil, nil. Malformed, truncated, or over-limit
// bound import metadata returns nil and an error, never partial results.
// Reads stay within one selected header or raw section range and the declared
// directory span. BoundImports decodes descriptors only: it doesn't
// dereference bound import address table entries, validate TimeDateStamp
// values against target DLLs, or report bound/unbound status.
func (f *File) BoundImports(data []byte) ([]BoundImportDescriptor, error) {
	dir, ok, err := f.dataDirectory(DataDirectoryBoundImport, ErrInvalidBoundImport)
	if err != nil || !ok {
		return nil, err
	}
	dirEnd := uint64(dir.VirtualAddress) + uint64(dir.Size)
	size := uint64(dir.Size)

	var descriptors []BoundImportDescriptor
	var totalRefs uint64
	for pos := uint64(0); pos < size; {
		remain := size - pos
		// The directory extent was checked before the loop, so this RVA fits.
		b, err := f.rvaSpan(data, dir.VirtualAddress+uint32(pos))
		if err != nil {
			return nil, fmt.Errorf("bound import descriptor %d: %w", len(descriptors), err)
		}
		if uint64(len(b)) < min(remain, boundImportRecordSize) {
			return nil, fmt.Errorf("bound import descriptor %d: %w", len(descriptors), ErrOutOfBounds)
		}
		if remain < boundImportRecordSize {
			// Declared span ends mid-record; only all-zero padding may terminate it.
			for _, c := range b[:remain] {
				if c != 0 {
					return nil, fmt.Errorf("bound import descriptor %d: %w: truncated record", len(descriptors), ErrInvalidBoundImport)
				}
			}
			return descriptors, nil
		}
		timestamp := binary.LittleEndian.Uint32(b[0:4])
		nameOff := uint64(binary.LittleEndian.Uint16(b[4:6]))
		refs := uint64(binary.LittleEndian.Uint16(b[6:8]))
		if timestamp|uint32(nameOff)|uint32(refs) == 0 {
			return descriptors, nil
		}
		if len(descriptors) == MaxBoundImportDescriptors {
			return nil, ErrBoundImportLimit
		}
		if boundImportRecordSize+refs*boundImportRecordSize > remain {
			return nil, fmt.Errorf("bound import descriptor %d: %w: forwarder refs exceed directory span", len(descriptors), ErrInvalidBoundImport)
		}
		if totalRefs+refs > MaxBoundImportForwarders {
			return nil, ErrBoundImportLimit
		}
		if uint64(len(b)) < boundImportRecordSize+refs*boundImportRecordSize {
			return nil, fmt.Errorf("bound import descriptor %d: %w", len(descriptors), ErrOutOfBounds)
		}

		dll, err := f.boundImportName(data, dir, dirEnd, nameOff, fmt.Sprintf("descriptor %d", len(descriptors)))
		if err != nil {
			return nil, err
		}
		var forwarders []BoundImportForwarderRef
		for i := range refs {
			rec := b[boundImportRecordSize+i*boundImportRecordSize:]
			dll, err := f.boundImportName(data, dir, dirEnd, uint64(binary.LittleEndian.Uint16(rec[4:6])), fmt.Sprintf("descriptor %d forwarder %d", len(descriptors), i))
			if err != nil {
				return nil, err
			}
			forwarders = append(forwarders, BoundImportForwarderRef{
				TimeDateStamp: binary.LittleEndian.Uint32(rec[0:4]),
				DLL:           dll,
			})
		}
		totalRefs += refs
		descriptors = append(descriptors, BoundImportDescriptor{
			TimeDateStamp: timestamp,
			DLL:           dll,
			Forwarders:    forwarders,
		})
		pos += boundImportRecordSize + refs*boundImportRecordSize
	}
	return descriptors, nil
}

// boundImportName resolves a directory-relative name offset. Offsets count
// from dir.VirtualAddress for descriptors and forwarder refs alike, and names
// must terminate within the declared directory span, never past it.
func (f *File) boundImportName(data []byte, dir DataDirectory, dirEnd, nameOff uint64, ctx string) (string, error) {
	if nameOff == 0 {
		return "", fmt.Errorf("bound import %s name: %w: zero name offset", ctx, ErrInvalidBoundImport)
	}
	nameRVA := uint64(dir.VirtualAddress) + nameOff
	if nameRVA >= dirEnd {
		return "", fmt.Errorf("bound import %s name: %w: name offset beyond directory span", ctx, ErrOutOfBounds)
	}
	b, err := f.rvaSpan(data, uint32(nameRVA))
	if err != nil {
		return "", fmt.Errorf("bound import %s name: %w", ctx, err)
	}
	maxLen := min(int64(dirEnd-nameRVA), int64(MaxBoundImportNameBytes))
	name, err := NewSafeReader(b).ReadASCIIZ(0, maxLen)
	if err != nil {
		if errors.Is(err, ErrUnterminatedString) {
			return "", fmt.Errorf("bound import %s name: %w: string crosses directory span", ctx, ErrInvalidBoundImport)
		}
		return "", fmt.Errorf("bound import %s name: %w", ctx, err)
	}
	if name == "" {
		return "", fmt.Errorf("bound import %s name: %w: empty name", ctx, ErrInvalidBoundImport)
	}
	return name, nil
}
