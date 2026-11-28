package exports_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	gope "github.com/cawalch/go-pe"
	"github.com/cawalch/go-pe/internal/testfixture"
	saferwall "github.com/saferwall/pe"
)

// loadConfigSharedFields lists the fields both decoders cover, as
// {saferwall, go-pe} reflect paths. saferwall nests the Code Integrity members
// that go-pe exposes flat.
var loadConfigSharedFields = [][2]string{
	{"CSDVersion", "CSDVersion"}, {"DependentLoadFlags", "DependentLoadFlags"},
	{"CodeIntegrity.Flags", "CodeIntegrityFlags"}, {"CodeIntegrity.Catalog", "CodeIntegrityStart"},
	{"CodeIntegrity.CatalogOffset", "CodeIntegritySize"}, {"GuardAddressTakenIATEntryTable", "GuardAddressTakenIatEntryTable"},
	{"GuardAddressTakenIATEntryCount", "GuardAddressTakenIatEntryCount"}, {"GuardLongJumpTargetTable", "GuardLongJumpTargetTable"},
	{"GuardLongJumpTargetCount", "GuardLongJumpTargetCount"}, {"DynamicValueRelocTable", "DynamicValueRelocTable"},
	{"CHPEMetadataPointer", "CHPEMetadataPointer"}, {"GuardRFFailureRoutine", "GuardRFFailureRoutine"},
	{"GuardRFFailureRoutineFunctionPointer", "GuardRFFailureRoutineFunctionPointer"}, {"DynamicValueRelocTableOffset", "DynamicValueRelocTableOffset"},
	{"DynamicValueRelocTableSection", "DynamicValueRelocTableSection"}, {"GuardRFVerifyStackPointerFunctionPointer", "GuardRFVerifyStackPointerFunctionPointer"},
	{"HotPatchTableOffset", "HotPatchTableOffset"}, {"EnclaveConfigurationPointer", "EnclaveConfigurationPointer"},
	{"VolatileMetadataPointer", "VolatileMetadataPointer"}, {"GuardEHContinuationTable", "GuardEHContinuationTable"},
	{"GuardEHContinuationCount", "GuardEHContinuationCount"},
}

func loadConfigOptions() *saferwall.Options {
	opts := debugOptions() // omits every directory but Load Config
	opts.OmitLoadConfigDirectory = false
	return opts
}

// goWindowsFixture builds a Windows binary with the Go toolchain, which the
// test parses but never runs.
func goWindowsFixture(tb testing.TB, arch string) []byte {
	tb.Helper()
	dir := tb.TempDir()
	src := filepath.Join(dir, "main.go")
	if err := os.WriteFile(src, []byte("package main\nimport \"fmt\"\nfunc main(){fmt.Println(\"go-pe fixture\")}\n"), 0600); err != nil {
		tb.Fatal(err)
	}
	out := filepath.Join(dir, "out.exe")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-o", out, src)
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH="+arch, "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		tb.Fatalf("build windows/%s: %v\n%s", arch, err, b)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		tb.Fatal(err)
	}
	return data
}

func loadConfigFieldValue(v reflect.Value, path string) (uint64, bool) {
	for _, name := range strings.Split(path, ".") {
		v = v.FieldByName(name)
		if !v.IsValid() {
			return 0, false
		}
	}
	if !v.CanUint() {
		return 0, false
	}
	return v.Uint(), true
}

func TestCrossLibraryLoadConfig(t *testing.T) {
	// Synthetic bodies cover every shared field with distinct non-zero bytes,
	// so a wrong offset in either decoder shows up here. Structs that declare
	// less than their whole length are not compared: go-pe gates whole field
	// groups, while saferwall zero-fills field by field.
	fixtures := []struct {
		name string
		data []byte
	}{
		{"SyntheticPE32_Full", testfixture.DirectoryPE(false, gope.DataDirectoryLoadConfig, testfixture.LoadConfigBody(false, 0xBC))},
		{"SyntheticPE32Plus_Full", testfixture.DirectoryPE(true, gope.DataDirectoryLoadConfig, testfixture.LoadConfigBody(true, 0x138))},
		{"GoToolchain_386", goWindowsFixture(t, "386")},
		{"GoToolchain_AMD64", goWindowsFixture(t, "amd64")},
		{"GCC_386_MinGW", gorootFixture(t, "gcc-386-mingw-exec")},
		{"GCC_AMD64_MinGW", gorootFixture(t, "gcc-amd64-mingw-exec")},
	}

	decoded := 0
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			f, err := gope.New(fx.data)
			if err != nil {
				t.Fatal(err)
			}
			got, err := f.LoadConfig(fx.data)
			if err != nil {
				t.Fatal(err)
			}
			sw, err := saferwall.NewBytes(fx.data, loadConfigOptions())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = sw.Close() }()
			if err := sw.Parse(); err != nil {
				t.Fatal(err)
			}

			sv := reflect.ValueOf(sw.LoadConfig.Struct)
			if sv.Kind() != reflect.Struct {
				if got != nil {
					t.Fatalf("go-pe decoded %+v, saferwall found no Load Config", got)
				}
				return
			}
			if got == nil {
				t.Fatal("saferwall decoded Load Config, go-pe returned nil")
			}
			if size := sv.FieldByName("Size").Uint(); uint32(size) != got.Size {
				t.Errorf("Size: go-pe=%d saferwall=%d", got.Size, size)
			}
			gv := reflect.ValueOf(*got)
			for _, field := range loadConfigSharedFields {
				want, ok := loadConfigFieldValue(sv, field[0])
				if !ok {
					t.Fatalf("saferwall has no uint field %s", field[0])
				}
				have, ok := loadConfigFieldValue(gv, field[1])
				if !ok {
					t.Fatalf("go-pe has no uint field %s", field[1])
				}
				if want != have {
					t.Errorf("%s: go-pe=%#x saferwall=%#x", field[1], have, want)
				}
				if want != 0 {
					decoded++
				}
			}
		})
	}
	if decoded == 0 {
		t.Fatal("no fixture exercised a non-zero shared Load Config field")
	}
}
