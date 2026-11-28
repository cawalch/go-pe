package testfixture

import (
	"encoding/binary"
	"fmt"
)

// BoundImports builds a PE32 or PE32+ image containing bound import
// descriptors, each followed by forwarders IMAGE_BOUND_FORWARDER_REF records,
// a zero terminator, and the module and forwarder DLL names. OffsetModuleName
// values are relative to the start of the bound import directory, which
// covers the names.
func BoundImports(is64 bool, modules, forwarders int) []byte {
	data := Minimal(is64, 1)
	section := 376
	if is64 {
		section = 392
	}

	block := modules*(8+forwarders*8) + 8
	size := (512 + block + (modules+modules*forwarders)*16 + 511) &^ 511
	data = append(data[:512], make([]byte, size-512)...)

	copy(data[section:section+8], ".bidata\x00")
	binary.LittleEndian.PutUint32(data[section+8:], uint32(size-512))
	binary.LittleEndian.PutUint32(data[section+16:], uint32(size-512))

	if modules > 0 || forwarders > 0 {
		dir := DirectoryOffset(is64, 11)
		binary.LittleEndian.PutUint32(data[dir:], 0x1000)
		binary.LittleEndian.PutUint32(data[dir+4:], uint32(size-512))
	}

	for i := range modules {
		desc := data[512+i*(8+forwarders*8):]
		binary.LittleEndian.PutUint32(desc[0:4], 1700000000+uint32(i))
		binary.LittleEndian.PutUint16(desc[4:6], uint16(block+i*16))
		binary.LittleEndian.PutUint16(desc[6:8], uint16(forwarders))
		copy(data[512+block+i*16:], fmt.Sprintf("bound%d.dll", i))
		for j := range forwarders {
			ref := desc[8+j*8:]
			binary.LittleEndian.PutUint32(ref[0:4], uint32(j))
			refNameOff := block + modules*16 + (i*forwarders+j)*16
			binary.LittleEndian.PutUint16(ref[4:6], uint16(refNameOff))
			copy(data[512+refNameOff:], fmt.Sprintf("fwd%d.dll", j))
		}
	}
	return data
}

// BoundImportsSharedNames builds a dense bound import directory of modules
// descriptors each holding forwarders records, where all module names share
// offset 3 and all forwarder names share offset 0x7ff8. Overlapping offsets
// let uint16 OffsetModuleName values address directories far larger than
// 64 KiB, so the forwarder limit stays reachable while names still resolve.
func BoundImportsSharedNames(is64 bool, modules, forwarders int) []byte {
	data := Minimal(is64, 1)
	section := 376
	if is64 {
		section = 392
	}

	block := modules*(8+forwarders*8) + 8
	size := (512 + block + 511) &^ 511
	data = append(data[:512], make([]byte, size-512)...)

	copy(data[section:section+8], ".bidata\x00")
	binary.LittleEndian.PutUint32(data[section+8:], uint32(size-512))
	binary.LittleEndian.PutUint32(data[section+16:], uint32(size-512))
	dir := DirectoryOffset(is64, 11)
	binary.LittleEndian.PutUint32(data[dir:], 0x1000)
	binary.LittleEndian.PutUint32(data[dir+4:], uint32(size-512))

	for i := range modules {
		desc := data[512+i*(8+forwarders*8):]
		binary.LittleEndian.PutUint32(desc[0:4], 1700000000+uint32(i))
		binary.LittleEndian.PutUint16(desc[4:6], 3)
		binary.LittleEndian.PutUint16(desc[6:8], uint16(forwarders))
		for j := range forwarders {
			binary.LittleEndian.PutUint32(desc[8+j*8:], uint32(j))
			binary.LittleEndian.PutUint16(desc[8+j*8+4:], 0x7ff8)
		}
	}
	return data
}
