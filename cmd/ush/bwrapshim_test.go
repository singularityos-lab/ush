package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWithBwrapShimPutsTheShimFirstOnce(t *testing.T) {
	got := withBwrapShim("/usr/bin:" + bwrapShimDir + ":/bin")
	if got != bwrapShimDir+":/usr/bin:/bin" {
		t.Fatalf("withBwrapShim = %q", got)
	}
}

func TestGuestBwrapSkipsTheShimDirectory(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "bwrap")
	if err := os.WriteFile(real, []byte{}, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bwrapShimDir+":"+dir)
	got, err := guestBwrap()
	if err != nil || got != real {
		t.Fatalf("guestBwrap = %q, %v", got, err)
	}
}

func TestGuestBwrapReportsAMissingBwrap(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if _, err := guestBwrap(); err == nil {
		t.Fatal("guestBwrap found a bwrap in an empty PATH")
	}
}
