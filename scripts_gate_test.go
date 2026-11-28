package pe_test

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The scripts run against a throwaway tree: verify.sh and check-api.sh resolve
// their working directory as the parent of the scripts directory, so copying a
// script to <root>/scripts points it at <root>.

func gateScript(t *testing.T, name string) string {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skipf("sh not installed: %v", err)
	}
	src := filepath.Join("scripts", name)
	script, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	root := t.TempDir()
	dst := filepath.Join(root, "scripts", name)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		t.Fatalf("mkdir scripts: %v", err)
	}
	if err := os.WriteFile(dst, script, 0o755); err != nil {
		t.Fatalf("write %s: %v", dst, err)
	}
	return root
}

// runGate runs a copied script and reports its exit status and combined output.
// Only the exit status matters, so a non-zero status is not an error here.
func runGate(t *testing.T, root, name string, args ...string) (int, string) {
	t.Helper()
	argv := append([]string{filepath.Join(root, "scripts", name)}, args...)
	out, err := exec.Command("sh", argv...).CombinedOutput()
	if err == nil {
		return 0, string(out)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("run %s: %v (output: %s)", name, err, out)
	}
	return exitErr.ExitCode(), string(out)
}

func writeGateFile(t *testing.T, root, rel, content string) {
	t.Helper()
	path := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

// A step runs under `if ! fn`, which suspends set -e, so verify.sh has to turn
// gofmt's parse-error status (exit 2, empty list) into a failing step itself.
func TestVerifyFmtStepReportsGofmtFailure(t *testing.T) {
	const unparsable = "//go:build ignore\n\npackage x\n\nfunc broken(\n"
	root := gateScript(t, "verify.sh")
	// A //go:build ignore file reaches no other gate: go vet and go test skip it.
	writeGateFile(t, root, "bad_ignore.go", unparsable)
	code, out := runGate(t, root, "verify.sh", "fmt")
	if code == 0 {
		t.Fatalf("verify.sh fmt exited 0 on unparsable Go (gofmt status dropped):\n%s", out)
	}
	if !strings.Contains(out, "bad_ignore.go") {
		t.Fatalf("verify.sh fmt exit %d without naming the file:\n%s", code, out)
	}

	clean := gateScript(t, "verify.sh")
	writeGateFile(t, clean, "ok.go", "package x\n")
	if code, out := runGate(t, clean, "verify.sh", "fmt"); code != 0 {
		t.Fatalf("verify.sh fmt on a formatted tree exit %d:\n%s", code, out)
	}
}

// check-api.sh rendered `go doc` through a pipeline into the golden file, which
// hid the tool's exit status and truncated api/root.txt to zero bytes.
func TestCheckAPIKeepsGoldenWhenGoDocFails(t *testing.T) {
	if _, err := exec.LookPath("go"); err != nil {
		t.Skipf("go not installed: %v", err)
	}
	const (
		broken = "package pe\n\nfunc broken(\n"
		golden = "package pe // committed golden, must survive a failed go doc\n"
	)
	setup := func(t *testing.T) string {
		t.Helper()
		root := gateScript(t, "check-api.sh")
		writeGateFile(t, root, "go.mod", "module example.test/apigate\n\ngo 1.22\n")
		writeGateFile(t, root, "api/root.txt", golden)
		return root
	}

	t.Run("update", func(t *testing.T) {
		root := setup(t)
		writeGateFile(t, root, "api.go", broken)
		code, out := runGate(t, root, "check-api.sh", "--update")
		if code == 0 {
			t.Fatalf("check-api.sh --update exited 0 while go doc failed:\n%s", out)
		}
		got, err := os.ReadFile(filepath.Join(root, "api", "root.txt"))
		if err != nil {
			t.Fatalf("read golden: %v", err)
		}
		if string(got) != golden {
			t.Fatalf("golden was rewritten by a failed update:\n got %q\nwant %q", got, golden)
		}
	})

	// A failed render must fail as a toolchain error, not as an API difference.
	t.Run("check", func(t *testing.T) {
		root := setup(t)
		writeGateFile(t, root, "api.go", "package pe\n\nfunc OK() {}\n")
		if code, out := runGate(t, root, "check-api.sh", "--update"); code != 0 {
			t.Fatalf("check-api.sh --update on a valid module exit %d:\n%s", code, out)
		}
		if code, out := runGate(t, root, "check-api.sh"); code != 0 {
			t.Fatalf("check-api.sh on an unchanged API exit %d:\n%s", code, out)
		}
		writeGateFile(t, root, "api.go", broken)
		code, out := runGate(t, root, "check-api.sh")
		if code == 0 {
			t.Fatalf("check-api.sh exited 0 while go doc failed:\n%s", out)
		}
		if strings.Contains(out, "differ from") {
			t.Fatalf("check-api.sh reported a render failure as an API change:\n%s", out)
		}
	})
}
