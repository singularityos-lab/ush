package fs

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMirrorFolderLinks(t *testing.T) {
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
	mirrorFolderLinks(usr, pkg, usr)
	target, err := os.Readlink(filepath.Join(pkg, "sbin"))
	if err != nil || target != "bin" {
		t.Fatalf("sbin link = %q, %v", target, err)
	}
	if _, err := os.Stat(filepath.Join(pkg, "bin", "tool")); err != nil {
		t.Fatalf("tool not moved: %v", err)
	}
	mirrorFolderLinks(usr, pkg, usr)
	if _, err := os.Stat(filepath.Join(pkg, "sbin", "tool")); err != nil {
		t.Fatalf("second pass broke the link: %v", err)
	}
}

func TestMirrorFolderLinksAtTheRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "root")
	pkg := filepath.Join(base, "pkg")
	for _, dir := range []string{"usr/bin", "var/home"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"bin": "usr/bin", "home": "var/home"} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"bin/fusermount", "home/kept"} {
		if err := os.MkdirAll(filepath.Join(pkg, filepath.Dir(file)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(pkg, file), []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mirrorFolderLinks(root, pkg, filepath.Join(root, "usr"))
	if target, err := os.Readlink(filepath.Join(pkg, "bin")); err != nil || target != "usr/bin" {
		t.Fatalf("bin link = %q, %v", target, err)
	}
	if _, err := os.Stat(filepath.Join(pkg, "usr", "bin", "fusermount")); err != nil {
		t.Fatalf("fusermount not moved: %v", err)
	}
	if fi, err := os.Lstat(filepath.Join(pkg, "home")); err != nil || !fi.IsDir() {
		t.Fatalf("home must stay a folder: %v", err)
	}
}

func TestRemoveLoadersKeepsLibraries(t *testing.T) {
	pkg := t.TempDir()
	lib := filepath.Join(pkg, "usr", "lib")
	if err := os.MkdirAll(filepath.Join(lib, "x86_64-linux-gnu"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", filepath.Join(lib, "ld-linux-x86-64.so.2")); err != nil {
		t.Fatal(err)
	}
	kept := filepath.Join(lib, "x86_64-linux-gnu", "libfuse.so.2")
	if err := os.WriteFile(kept, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	RemoveLoaders(pkg)
	if _, err := os.Lstat(filepath.Join(lib, "ld-linux-x86-64.so.2")); !os.IsNotExist(err) {
		t.Fatalf("loader still there: %v", err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Fatalf("library removed: %v", err)
	}
}
