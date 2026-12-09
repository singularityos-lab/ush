// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mirko Brombin <brombin94@gmail.com>

package fs

import "testing"

func TestParseMountInfoLine(t *testing.T) {
	line := `412 398 0:61 / /usr/bin rw,nosuid,nodev,relatime shared:5 - fuse.fuse-overlayfs fuse-overlayfs rw,user_id=1001`
	m, ok := parseMountInfoLine(line)
	if !ok {
		t.Fatal("line not parsed")
	}
	if m.id != 412 || m.parent != 398 || m.point != "/usr/bin" || m.fstype != "fuse.fuse-overlayfs" {
		t.Fatalf("unexpected entry %+v", m)
	}
}

func TestParseMountInfoLineWithoutOptionalFields(t *testing.T) {
	m, ok := parseMountInfoLine(`30 25 0:5 /bwrap /usr/bin/bwrap ro,relatime - erofs /dev/mapper/vroot ro`)
	if !ok || m.parent != 25 || m.fstype != "erofs" {
		t.Fatalf("unexpected entry %+v %v", m, ok)
	}
}

func TestParseMountInfoLineRejectsShortLines(t *testing.T) {
	if _, ok := parseMountInfoLine("12 1 0:5 / /proc"); ok {
		t.Fatal("short line accepted")
	}
}

func TestUnescapeMountPath(t *testing.T) {
	cases := map[string]string{
		`/usr/share`:        "/usr/share",
		`/media/My\040Disk`: "/media/My Disk",
		`/a\011b`:           "/a\tb",
		`/trailing\04`:      `/trailing\04`,
		`/back\134slash`:    `/back\slash`,
	}
	for in, want := range cases {
		if got := unescapeMountPath(in); got != want {
			t.Errorf("unescapeMountPath(%q) = %q, want %q", in, got, want)
		}
	}
}
