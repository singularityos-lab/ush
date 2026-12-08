package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// bwrapShimDir is put first in the dev guest's PATH. Its bwrap is ush itself,
// which runs the guest's own bubblewrap without the ambient capabilities every
// dsh process holds: bubblewrap refuses to start with them.
const bwrapShimDir = "/run/ush/bin"

func isBwrapShim() bool {
	return filepath.Base(os.Args[0]) == "bwrap"
}

func runBwrapShim() int {
	real, err := guestBwrap()
	if err != nil {
		fmt.Fprintf(os.Stderr, "bwrap: %v\n", err)
		return 127
	}
	if err := dropAmbientCaps(); err != nil {
		fmt.Fprintf(os.Stderr, "bwrap: %v\n", err)
		return 1
	}
	err = syscall.Exec(real, append([]string{"bwrap"}, os.Args[1:]...), os.Environ())
	fmt.Fprintf(os.Stderr, "bwrap: %v\n", err)
	return 1
}

// guestBwrap finds the first bwrap in PATH that is not this shim.
func guestBwrap() (string, error) {
	self, err := os.Stat("/proc/self/exe")
	if err != nil {
		return "", err
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" || filepath.Clean(dir) == bwrapShimDir {
			continue
		}
		candidate := filepath.Join(dir, "bwrap")
		info, err := os.Stat(candidate)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 || os.SameFile(info, self) {
			continue
		}
		return candidate, nil
	}
	return "", fmt.Errorf("not installed; install it with: pkg install bubblewrap")
}

// withBwrapShim puts bwrapShimDir first in a PATH value, once.
func withBwrapShim(path string) string {
	kept := []string{bwrapShimDir}
	for _, dir := range filepath.SplitList(path) {
		if filepath.Clean(dir) != bwrapShimDir {
			kept = append(kept, dir)
		}
	}
	return strings.Join(kept, ":")
}
