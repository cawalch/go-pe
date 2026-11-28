package pe_test

import (
	"testing"

	"github.com/cawalch/go-pe"
)

// Values copied from the Microsoft PE Format tables (page dated 2026-09-10) and,
// for CHPE_X86, from phnt ntimage.h @ c10c2a4.
func TestMachineAndExConstantValues(t *testing.T) {
	for _, tt := range []struct {
		name string
		got  uint32
		want uint32
	}{
		{"MachineCHPEX86", pe.MachineCHPEX86, 0x3a64},
		{"MachineARM64X", pe.MachineARM64X, 0xa64e},
		{"MachineRISCV32", pe.MachineRISCV32, 0x5032},
		{"MachineRISCV64", pe.MachineRISCV64, 0x5064},
		{"MachineRISCV128", pe.MachineRISCV128, 0x5128},
		{"MachineLOONGARCH32", pe.MachineLOONGARCH32, 0x6232},
		{"MachineLOONGARCH64", pe.MachineLOONGARCH64, 0x6264},
		{"DllCharacteristicsExCetCompat", pe.DllCharacteristicsExCetCompat, 0x01},
		{"DllCharacteristicsExCetCompatStrictMode", pe.DllCharacteristicsExCetCompatStrictMode, 0x02},
		{"DllCharacteristicsExCetSetContextIPValidationRelaxedMode", pe.DllCharacteristicsExCetSetContextIPValidationRelaxedMode, 0x04},
		{"DllCharacteristicsExCetDynamicAPIsAllowInProc", pe.DllCharacteristicsExCetDynamicAPIsAllowInProc, 0x08},
		{"DllCharacteristicsExForwardCFICompat", pe.DllCharacteristicsExForwardCFICompat, 0x40},
		{"DllCharacteristicsExHotpatchCompatible", pe.DllCharacteristicsExHotpatchCompatible, 0x80},
	} {
		if tt.got != tt.want {
			t.Errorf("%s = %#x, want %#x", tt.name, tt.got, tt.want)
		}
	}
}

func TestBaseRelocConstantValues(t *testing.T) {
	for _, tt := range []struct {
		name string
		got  uint16
		want uint16
	}{
		{"RelocBasedMIPSJmpAddr", pe.RelocBasedMIPSJmpAddr, 5},
		{"RelocBasedARMMov32", pe.RelocBasedARMMov32, 5},
		{"RelocBasedRISCVHigh20", pe.RelocBasedRISCVHigh20, 5},
		{"RelocBasedThumbMov32", pe.RelocBasedThumbMov32, 7},
		{"RelocBasedRISCVLow12I", pe.RelocBasedRISCVLow12I, 7},
		{"RelocBasedRISCVLow12S", pe.RelocBasedRISCVLow12S, 8},
		{"RelocBasedLoongArch32MarkLA", pe.RelocBasedLoongArch32MarkLA, 8},
		{"RelocBasedLoongArch64MarkLA", pe.RelocBasedLoongArch64MarkLA, 8},
		{"RelocBasedMIPSJmpAddr16", pe.RelocBasedMIPSJmpAddr16, 9},
	} {
		if tt.got != tt.want {
			t.Errorf("%s = %d, want %d", tt.name, tt.got, tt.want)
		}
	}
}

// One type value carries several machine-specific meanings, so the aliased names
// must stay equal by value; splitting one off would mislabel a relocation.
func TestBaseRelocAliasesShareValue(t *testing.T) {
	type alias struct {
		name string
		val  uint16
	}
	for _, group := range [][]alias{
		{{"RelocBasedMIPSJmpAddr", pe.RelocBasedMIPSJmpAddr}, {"RelocBasedARMMov32", pe.RelocBasedARMMov32}, {"RelocBasedRISCVHigh20", pe.RelocBasedRISCVHigh20}},
		{{"RelocBasedThumbMov32", pe.RelocBasedThumbMov32}, {"RelocBasedRISCVLow12I", pe.RelocBasedRISCVLow12I}},
		{{"RelocBasedRISCVLow12S", pe.RelocBasedRISCVLow12S}, {"RelocBasedLoongArch32MarkLA", pe.RelocBasedLoongArch32MarkLA}, {"RelocBasedLoongArch64MarkLA", pe.RelocBasedLoongArch64MarkLA}},
	} {
		for _, got := range group[1:] {
			if got.val != group[0].val {
				t.Errorf("%s = %d, want %d equal to %s", got.name, got.val, group[0].val, group[0].name)
			}
		}
	}
}
