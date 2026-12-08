package fs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMirrorUsrLinks(t *testing.T) {
	base := t.TempDir()
	usr := filepath.Join(base, "usr")
	pkg := filepath.Join(base, "pkg")
	if err := os.MkdirAll(filepath.Join(usr, "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("bin", filepath.Join(usr, "sbin")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(pkg, "sbin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pkg, "sbin", "tool"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	mirrorUsrLinks(usr, pkg)
	target, err := os.Readlink(filepath.Join(pkg, "sbin"))
	if err != nil || target != "bin" {
		t.Fatalf("sbin link = %q, %v", target, err)
	}
	if _, err := os.Stat(filepath.Join(pkg, "bin", "tool")); err != nil {
		t.Fatalf("tool not moved: %v", err)
	}
	mirrorUsrLinks(usr, pkg)
	if _, err := os.Stat(filepath.Join(pkg, "sbin", "tool")); err != nil {
		t.Fatalf("second pass broke the link: %v", err)
	}
}
