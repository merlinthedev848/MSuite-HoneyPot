package updater

import (
	"strings"
	"testing"
)

func TestUpdaterConstants(t *testing.T) {
	if !strings.HasPrefix(DefaultNexusURL, "https://nexus.chriskendall.media") {
		t.Fatalf("unexpected nexus url: %s", DefaultNexusURL)
	}
	if DefaultNexusKey != "" {
		t.Fatalf("DefaultNexusKey must not be hardcoded, got: %q", DefaultNexusKey)
	}
	if RepoName != "merlinthedev848/MSuite-HoneyPot" {
		t.Fatalf("unexpected repo name: %s", RepoName)
	}
}
