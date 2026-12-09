// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mirko Brombin <brombin94@gmail.com>

package fs

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	ushlog "github.com/singularityos-lab/ush/internal/log"
	"golang.org/x/sys/unix"
)

const (
	refreshLowerDir = "/run/ush/usr-lower"
	refreshStageDir = "/run/ush/usr-fresh"
)

type mountEntry struct {
	id     int
	parent int
	point  string
	fstype string
}

// RefreshUsrOverlays replaces every fuse-overlayfs mounted on a /usr/<X> of the
// running guest with a new instance over the same pkgroot upper. dpkg writes
// raw into the upper, behind the overlay, and fuse-overlayfs keeps serving the
// directory listings it loaded before: a new instance sees what dpkg unpacked.
// Mounts on top of the old instance, such as a bind on /usr/bin/bwrap, are moved
// onto the new one before the old one is detached.
func RefreshUsrOverlays(pkgroot string) error {
	mounts, err := readMountInfo()
	if err != nil {
		return err
	}
	bin, err := fuseOverlayBin()
	if err != nil {
		return err
	}
	if err := bindUsrLower(mounts); err != nil {
		return err
	}
	refreshed := 0
	for _, m := range mounts {
		if m.fstype != "fuse.fuse-overlayfs" || filepath.Dir(m.point) != "/usr" {
			continue
		}
		if err := refreshOverlay(bin, pkgroot, m, mounts); err != nil {
			ushlog.Warn("fs: /usr overlay refresh failed", "mount", m.point, "err", err)
			continue
		}
		refreshed++
	}
	ushlog.Info("fs: /usr overlays refreshed", "count", refreshed)
	return nil
}

func refreshOverlay(bin, pkgroot string, old mountEntry, mounts []mountEntry) error {
	sub := filepath.Base(old.point)
	var children []mountEntry
	for _, m := range mounts {
		if m.parent != old.id {
			continue
		}
		if m.point == old.point {
			return fmt.Errorf("another mount is stacked on %s", old.point)
		}
		children = append(children, m)
	}
	stage := filepath.Join(refreshStageDir, sub)
	if err := os.MkdirAll(stage, 0o755); err != nil {
		return err
	}
	opts := fmt.Sprintf("lowerdir=%s,upperdir=%s,workdir=%s",
		filepath.Join(refreshLowerDir, sub),
		filepath.Join(pkgroot, "usr", sub),
		filepath.Join(pkgroot, ".usr"+sub+"-fuse-work"))
	if out, err := exec.Command(bin, "-o", opts, stage).CombinedOutput(); err != nil {
		return fmt.Errorf("fuse-overlayfs: %v: %s", err, strings.TrimSpace(string(out)))
	}
	for _, c := range children {
		target := filepath.Join(stage, strings.TrimPrefix(c.point, old.point))
		if err := unix.Mount(c.point, target, "", unix.MS_MOVE, ""); err != nil {
			_ = unix.Unmount(stage, unix.MNT_DETACH)
			return fmt.Errorf("move %s: %w", c.point, err)
		}
	}
	if err := unix.Unmount(old.point, unix.MNT_DETACH); err != nil {
		return fmt.Errorf("detach %s: %w", old.point, err)
	}
	if err := unix.Mount(stage, old.point, "", unix.MS_MOVE, ""); err != nil {
		return fmt.Errorf("move %s: %w", stage, err)
	}
	return nil
}

func bindUsrLower(mounts []mountEntry) error {
	for _, m := range mounts {
		if m.point == refreshLowerDir {
			return nil
		}
	}
	if err := os.MkdirAll(refreshLowerDir, 0o755); err != nil {
		return err
	}
	if err := unix.Mount("/usr", refreshLowerDir, "", unix.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind /usr lower: %w", err)
	}
	return nil
}

func fuseOverlayBin() (string, error) {
	if bin, err := exec.LookPath("fuse-overlayfs"); err == nil {
		return bin, nil
	}
	if _, err := os.Stat("/usr/bin/fuse-overlayfs"); err != nil {
		return "", fmt.Errorf("fuse-overlayfs not found")
	}
	return "/usr/bin/fuse-overlayfs", nil
}

func readMountInfo() ([]mountEntry, error) {
	f, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var mounts []mountEntry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if m, ok := parseMountInfoLine(scanner.Text()); ok {
			mounts = append(mounts, m)
		}
	}
	return mounts, scanner.Err()
}

func parseMountInfoLine(line string) (mountEntry, bool) {
	fields := strings.Fields(line)
	sep := -1
	for i, f := range fields {
		if f == "-" {
			sep = i
			break
		}
	}
	if sep < 5 || sep+1 >= len(fields) {
		return mountEntry{}, false
	}
	id, err := strconv.Atoi(fields[0])
	if err != nil {
		return mountEntry{}, false
	}
	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return mountEntry{}, false
	}
	return mountEntry{id: id, parent: parent, point: unescapeMountPath(fields[4]), fstype: fields[sep+1]}, true
}

func unescapeMountPath(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
