package updater

import (
	"strings"
	"testing"
)

func TestUpdaterConstants(t *testing.T) {
	if !strings.HasPrefix(DefaultNexusURL, "https://nexus.chriskendall.media") {
		t.Fatalf("unexpected nexus url: %s", DefaultNexusURL)
	}
	if !strings.HasPrefix(DefaultNexusKey, "msk_") {
		t.Fatalf("unexpected nexus key format: %s", DefaultNexusKey)
	}
	if RepoName != "merlinthedev848/MSuite-HoneyPot" {
		t.Fatalf("unexpected repo name: %s", RepoName)
	}
}
