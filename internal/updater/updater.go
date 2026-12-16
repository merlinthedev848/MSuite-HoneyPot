package updater

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"
)

const (
	DefaultNexusURL = "https://nexus.chriskendall.media"
	DefaultNexusKey = ""
	DefaultNexusRef = "main"
	RepoName        = "merlinthedev848/MSuite-HoneyPot"
)

type Config struct {
	NexusURL string
	NexusKey string
	NexusRef string
}

func RunUpdate() error {
	cfg := Config{
		NexusURL: DefaultNexusURL,
		NexusKey: DefaultNexusKey,
		NexusRef: DefaultNexusRef,
	}

	if env := os.Getenv("MSUITE_NEXUS_URL"); env != "" {
		cfg.NexusURL = env
	}
	if env := os.Getenv("MSUITE_NEXUS_KEY"); env != "" {
		cfg.NexusKey = env
	}
	if env := os.Getenv("MSUITE_NEXUS_REF"); env != "" {
		cfg.NexusRef = env
	}
	if cfg.NexusKey == "" {
		return fmt.Errorf("MSUITE_NEXUS_KEY is not set; set MSUITE_NEXUS_KEY before running update")
	}

	arch := runtime.GOARCH
	if arch != "amd64" && arch != "arm64" {
		return fmt.Errorf("unsupported architecture: %s (only amd64 and arm64 supported)", arch)
	}

	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("could not determine executable path: %w", err)
	}
	execPath, err = filepath.EvalSymlinks(execPath)
	if err != nil {
		return fmt.Errorf("could not resolve symlink for executable: %w", err)
	}

	binName := fmt.Sprintf("msuite-honeypot-linux-%s", arch)
	downloadURL := fmt.Sprintf("%s/v1/repos/%s/raw/dist/%s?ref=%s", cfg.NexusURL, RepoName, binName, cfg.NexusRef)

	fmt.Printf("[Nexus] Fetching %s from %s...\n", binName, cfg.NexusURL)

	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "unknown"
	}

	req, err := http.NewRequest(http.MethodGet, downloadURL, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Authorization", "Bearer "+cfg.NexusKey)
	req.Header.Set("X-MSuite-Service", "MSuite-HoneyPot")
	req.Header.Set("X-MSuite-Host", hostname)
	req.Header.Set("X-MSuite-Version", cfg.NexusRef)

	client := &http.Client{Timeout: 60 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("Nexus returned HTTP %d: %s", resp.StatusCode, string(body))
	}

	// Download to temporary file in the same directory
	tempPath := execPath + ".new"
	out, err := os.OpenFile(tempPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return fmt.Errorf("failed to create temp file %s (are you running with sudo/root?): %w", tempPath, err)
	}

	copied, err := io.Copy(out, resp.Body)
	out.Close()
	if err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("failed writing downloaded binary: %w", err)
	}

	if copied < 1024*1024 { // Sanity check: must be at least 1MB
		_ = os.Remove(tempPath)
		return fmt.Errorf("downloaded file is unusually small (%d bytes), aborting replacement", copied)
	}

	fmt.Printf("[Nexus] Downloaded %.2f MB. Installing to %s...\n", float64(copied)/(1024*1024), execPath)

	// Atomically replace target executable
	if err := os.Rename(tempPath, execPath); err != nil {
		_ = os.Remove(tempPath)
		return fmt.Errorf("failed to replace binary %s: %w", execPath, err)
	}

	// Ensure ckm-update symlink exists alongside the binary
	ckmLink := filepath.Join(filepath.Dir(execPath), "ckm-update")
	if _, err := os.Lstat(ckmLink); os.IsNotExist(err) {
		_ = os.Symlink(execPath, ckmLink)
	}

	// Attempt service restart if running under systemd or openrc
	restarted := false
	if _, err := exec.LookPath("rc-service"); err == nil {
		fmt.Println("[System] Restarting OpenRC service 'msuite-honeypot'...")
		cmd := exec.Command("rc-service", "msuite-honeypot", "restart")
		if err := cmd.Run(); err == nil {
			restarted = true
		}
	} else if _, err := exec.LookPath("systemctl"); err == nil {
		fmt.Println("[System] Restarting Systemd service 'msuite-honeypot'...")
		cmd := exec.Command("systemctl", "restart", "msuite-honeypot")
		if err := cmd.Run(); err == nil {
			restarted = true
		}
	}

	if restarted {
		fmt.Println("[✔] MSuite-HoneyPot updated and restarted successfully!")
	} else {
		fmt.Println("[✔] Binary updated successfully. Please restart your honeypot service.")
	}

	return nil
}
