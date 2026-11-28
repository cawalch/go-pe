package testfixture

import "encoding/binary"

// LoadConfigBody builds a declaredSize-byte IMAGE_LOAD_CONFIG_DIRECTORY32/64
// with Size set to declaredSize and every later byte filled with a non-zero
// pattern, so callers can compute the expected value at any field offset. The
// width caps at the pinned struct length (0xBC PE32, 0x138 PE32+).
func LoadConfigBody(is64 bool, declaredSize uint32) []byte {
	limit := uint32(0xBC) // llvm 21.1.8 coff_load_configuration32
	if is64 {
		limit = 0x138 // llvm 21.1.8 coff_load_configuration64
	}
	if declaredSize < 64 || declaredSize > limit {
		panic("testfixture: load config size outside the struct")
	}
	body := make([]byte, declaredSize)
	binary.LittleEndian.PutUint32(body, declaredSize)
	for i := 4; i < len(body); i++ {
		body[i] = byte(i%251) + 1
	}
	return body
}
