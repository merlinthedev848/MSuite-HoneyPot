package config

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMikroTikDefaultsUseWWWREST(t *testing.T) {
	cfg := defaultConfig()
	if cfg.MikroTikPort != 8480 {
		t.Fatalf("default port = %d, want www port 8480", cfg.MikroTikPort)
	}
	if cfg.MikroTikPort == 8728 {
		t.Fatal("default port must not be the binary api port 8728")
	}
	if cfg.MikroTikUseSSL {
		t.Fatal("mikrotik_use_ssl must default to false")
	}
	if cfg.MikroTikSkipTLS {
		t.Fatal("TLS verification must not be disabled by default")
	}
	if cfg.MikroTikList != "MSuite-Blacklist" {
		t.Fatalf("list = %q", cfg.MikroTikList)
	}

	cfg.MikroTikPort = 0
	cfg.MikroTikUseSSL = true
	applyMikroTikPortDefault(cfg)
	if cfg.MikroTikPort != 8480 {
		t.Fatalf("empty port normalized to %d, want 8480", cfg.MikroTikPort)
	}
	if cfg.MikroTikUseSSL {
		t.Fatal("port 8480 must force plaintext even when use_ssl was set")
	}

	cfg.MikroTikPort = 8480
	cfg.MikroTikUseSSL = true
	applyMikroTikPortDefault(cfg)
	if cfg.MikroTikUseSSL {
		t.Fatal("existing config with mikrotik_use_ssl true must not use TLS on 8480")
	}

	cfg.MikroTikPort = 8728
	cfg.MikroTikUseSSL = false
	applyMikroTikPortDefault(cfg)
	if cfg.MikroTikPort != 8728 {
		t.Fatalf("explicit binary api port rewritten to %d", cfg.MikroTikPort)
	}
}

func TestLANProtectionAndWhitelistTargetChecks(t *testing.T) {
	cfg := defaultConfig()
	if !cfg.DoNotBlockLAN {
		t.Fatal("do_not_block_lan must default to true")
	}
	for _, addr := range []string{"10.0.0.5", "172.16.5.4", "192.168.1.10", "127.0.0.1", "fe80::1", "fd00::1"} {
		if !IsLANIP(net.ParseIP(addr)) {
			t.Fatalf("%s should be treated as LAN", addr)
		}
	}
	if IsLANIP(net.ParseIP("203.0.113.10")) {
		t.Fatal("public address must not be treated as LAN")
	}

	// Use an empty explicit whitelist so only DO NOT BLOCK LAN covers LAN targets.
	cfg.WhitelistSubnets = nil
	cfg.ParsedWhitelist = nil
	cfg.DoNotBlockLAN = true
	for _, target := range []string{"10.0.0.5", "192.168.1.0/24", "172.16.0.0/12", "10.0.0.0/8"} {
		if protected, _ := cfg.TargetProtected(target); !protected {
			t.Fatalf("%s must be protected by DO NOT BLOCK LAN", target)
		}
	}
	if protected, _ := cfg.TargetProtected("203.0.113.0/24"); protected {
		t.Fatal("public range should be blockable")
	}

	if _, added, err := cfg.AddWhitelistEntry("203.0.113.0/24"); err != nil || !added {
		t.Fatalf("add whitelist added=%v err=%v", added, err)
	}
	if protected, _ := cfg.TargetProtected("203.0.113.10"); !protected {
		t.Fatal("address inside whitelisted CIDR must be protected")
	}
	if protected, _ := cfg.TargetProtected("203.0.113.0/24"); !protected {
		t.Fatal("whitelisted CIDR itself must be protected")
	}
	if protected, _ := cfg.TargetProtected("198.51.100.0/24"); protected {
		t.Fatal("unrelated public range must stay blockable")
	}
	if !cfg.IsWhitelisted(net.ParseIP("203.0.113.10")) {
		t.Fatal("whitelisted address was not reported as whitelisted")
	}

	// Turning LAN protection off leaves explicit whitelist protection in place.
	if persisted, err := cfg.SetDoNotBlockLAN(false); err != nil || persisted {
		t.Fatalf("set lan protection persisted=%v err=%v", persisted, err)
	}
	if protected, _ := cfg.TargetProtected("10.0.0.5"); protected {
		t.Fatal("LAN target protected after protection was disabled")
	}
	if protected, _ := cfg.TargetProtected("203.0.113.10"); !protected {
		t.Fatal("explicit whitelist protection must survive disabling LAN protection")
	}
}

func TestWhitelistEntriesPersistToConfigFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	cfg := defaultConfig()
	cfg.WhitelistSubnets = nil
	cfg.ParsedWhitelist = nil
	cfg.SetSourcePath(path)

	entry, added, err := cfg.AddWhitelistEntry("198.51.100.25")
	if err != nil || !added || entry != "198.51.100.25" {
		t.Fatalf("add entry=%q added=%v err=%v", entry, added, err)
	}
	if _, added, err := cfg.AddWhitelistEntry("198.51.100.25"); err != nil || added {
		t.Fatalf("duplicate add added=%v err=%v", added, err)
	}
	if _, added, err := cfg.AddWhitelistEntry("203.0.113.0/24"); err != nil || !added {
		t.Fatalf("cidr add added=%v err=%v", added, err)
	}
	if persisted, err := cfg.SetDoNotBlockLAN(false); err != nil || !persisted {
		t.Fatalf("toggle persisted=%v err=%v", persisted, err)
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, `"do_not_block_lan": false`) || !strings.Contains(text, `"198.51.100.25"`) || !strings.Contains(text, `"203.0.113.0/24"`) {
		t.Fatalf("persisted config missing fields: %s", text)
	}
	var reloaded Config
	if err := json.Unmarshal(raw, &reloaded); err != nil {
		t.Fatal(err)
	}
	if reloaded.DoNotBlockLAN {
		t.Fatal("reloaded do_not_block_lan should be false")
	}
	if len(reloaded.WhitelistSubnets) != 2 {
		t.Fatalf("reloaded whitelist = %v", reloaded.WhitelistSubnets)
	}

	removedEntry, removed, err := cfg.RemoveWhitelistEntry("203.0.113.99/24")
	if err != nil || !removed || removedEntry != "203.0.113.0/24" {
		t.Fatalf("remove entry=%q removed=%v err=%v", removedEntry, removed, err)
	}
	entries := cfg.WhitelistEntries()
	if len(entries) != 1 {
		t.Fatalf("entries after remove = %v", entries)
	}
	for _, e := range entries {
		if e == "203.0.113.0/24" {
			t.Fatalf("removed entry still present: %v", entries)
		}
	}
	if _, removed, err := cfg.RemoveWhitelistEntry("203.0.113.0/24"); err != nil || removed {
		t.Fatalf("second remove removed=%v err=%v", removed, err)
	}
	if _, _, err := cfg.AddWhitelistEntry("not-an-ip"); err == nil {
		t.Fatal("invalid whitelist target must fail")
	}
}
