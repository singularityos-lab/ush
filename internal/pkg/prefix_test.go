package pkg

import (
	"strings"
	"testing"
)

func TestPrefixQueriesUsePkgrootDatabase(t *testing.T) {
	prefix := t.TempDir()
	m := &Manager{pkgPrefix: prefix}
	if got := m.adminDir(); got != prefix+"/var/lib/dpkg" {
		t.Fatalf("adminDir = %q", got)
	}
	args := strings.Join(m.prefixAptArgs(), " ")
	for _, want := range []string{"--instdir=" + prefix, "--admindir=" + prefix + "/var/lib/dpkg", "Dir::State::status=" + prefix + "/var/lib/dpkg/status"} {
		if !strings.Contains(args, want) {
			t.Fatalf("prefix args %q miss %q", args, want)
		}
	}
	if (&Manager{}).prefixAptArgs() != nil {
		t.Fatal("no prefix must add no options")
	}
}

func TestRiskRankOrdersBlockFirst(t *testing.T) {
	if !(riskRank(RiskBlock) > riskRank(RiskWarn) && riskRank(RiskWarn) > riskRank(RiskSafe)) {
		t.Fatal("risk order")
	}
}

func TestFindUnits(t *testing.T) {
	units := findUnits([]string{"/usr/bin/x", "/usr/lib/systemd/user/x.service", "/usr/lib/systemd/user/x.timer"})
	if len(units) != 2 {
		t.Fatalf("units = %v", units)
	}
}
