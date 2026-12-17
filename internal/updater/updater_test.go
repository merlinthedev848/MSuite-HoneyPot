package updater

import (
	"os"
	"path/filepath"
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

func TestLoadDotEnvReadsKeyValues(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := "# comment\n\nexport MSUITE_TEST_KEY=\"abc123\"\nMSUITE_TEST_OTHER=plain\nnot a pair\n"
	if err := os.WriteFile(envPath, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MSUITE_TEST_KEY", "")
	t.Setenv("MSUITE_TEST_OTHER", "already-set")
	loadDotEnv(envPath)
	if got := os.Getenv("MSUITE_TEST_KEY"); got != "abc123" {
		t.Fatalf("MSUITE_TEST_KEY = %q, want abc123", got)
	}
	if got := os.Getenv("MSUITE_TEST_OTHER"); got != "already-set" {
		t.Fatalf("loadDotEnv must not override the environment, got %q", got)
	}
	// A missing file is not an error.
	loadDotEnv(filepath.Join(dir, "missing.env"))
}

func TestVerifyELFChecksMagicAndArch(t *testing.T) {
	dir := t.TempDir()
	htmlPath := filepath.Join(dir, "error-page")
	if err := os.WriteFile(htmlPath, []byte("<html>not a binary</html>"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyELF(htmlPath, "amd64"); err == nil {
		t.Fatal("an HTML error page must be rejected")
	}

	header := make([]byte, 20)
	copy(header, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1, 0})
	header[18] = 62 // EM_X86_64
	elfPath := filepath.Join(dir, "binary")
	if err := os.WriteFile(elfPath, header, 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyELF(elfPath, "amd64"); err != nil {
		t.Fatalf("valid amd64 header rejected: %v", err)
	}
	if err := verifyELF(elfPath, "arm64"); err == nil {
		t.Fatal("architecture mismatch must be rejected")
	}
}
