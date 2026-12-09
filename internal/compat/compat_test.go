package compat

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fakeSource struct {
	root   string
	status string
	files  string
}

func (f fakeSource) DpkgQuery(args ...string) (string, error) {
	switch args[0] {
	case "-s":
		if f.status == "" {
			return "", errors.New("exit status 1")
		}
		return f.status, nil
	case "-L":
		return f.files, nil
	}
	return "", errors.New("unexpected query")
}

func (f fakeSource) AdminDir() string    { return filepath.Join(f.root, "var/lib/dpkg") }
func (f fakeSource) InstallRoot() string { return f.root }

func TestCheckerReadsThePackageRoot(t *testing.T) {
	root := t.TempDir()
	bin := filepath.Join(root, "usr/bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "tool"), nil, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(bin, "tool"), 0o4755); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(bin, "tool")); err != nil || fi.Mode()&os.ModeSetuid == 0 {
		t.Skipf("this filesystem does not keep the setuid bit: %v", err)
	}
	src := fakeSource{
		root:   root,
		status: "Package: x\nStatus: install ok installed\n",
		files:  "/.\n/usr/bin/tool\n/usr/lib/systemd/system/x.service\n",
	}
	profile, err := NewChecker(&bytes.Buffer{}, &bytes.Buffer{}, src).CheckPackage(context.Background(), "x")
	if err != nil {
		t.Fatal(err)
	}
	if profile.Level != CompatPartial || len(profile.Reasons) != 2 {
		t.Fatalf("profile = %+v", profile)
	}
}

func TestCheckerRefusesMissingPackage(t *testing.T) {
	_, err := NewChecker(&bytes.Buffer{}, &bytes.Buffer{}, fakeSource{root: t.TempDir()}).CheckPackage(context.Background(), "x")
	if err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("err = %v", err)
	}
}
