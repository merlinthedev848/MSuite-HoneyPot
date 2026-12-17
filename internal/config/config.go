package config

import (
	"encoding/json"
	"errors"
	"flag"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrInvalidTarget is returned when a whitelist or block target is not a valid IP or CIDR.
var ErrInvalidTarget = errors.New("invalid IP address or CIDR")

// lanSubnets are the private and special-use ranges protected by DO NOT BLOCK LAN.
var lanSubnets = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
}

type Config struct {
	ListenPort    int           `json:"listen_port"`
	DashboardPort int           `json:"dashboard_port"`
	WebRootDecoy  string        `json:"web_root_decoy"`
	TarpitDelay   time.Duration `json:"tarpit_delay"`

	// MikroTik settings. HTTP REST is the www service, plaintext on port 8480.
	// Port 8728 is the binary api service and is not used. www-ssl is separate.
	// MikroTikUseSSL is ignored when the port is 8480.
	MikroTikEnabled  bool   `json:"mikrotik_enabled"`
	MikroTikHost     string `json:"mikrotik_host"`
	MikroTikPort     int    `json:"mikrotik_port"`
	MikroTikUseSSL   bool   `json:"mikrotik_use_ssl"`
	MikroTikSkipTLS  bool   `json:"mikrotik_skip_tls"`
	MikroTikUser     string `json:"mikrotik_user"`
	MikroTikPassword string `json:"mikrotik_password"`
	MikroTikList     string `json:"mikrotik_list"`
	MikroTikTimeout  string `json:"mikrotik_timeout"`
	MikroTikAction   string `json:"mikrotik_action"` // "drop" via address-list

	// Reverse Proxy trust
	TrustedProxies   []string `json:"trusted_proxies"`
	WhitelistSubnets []string `json:"whitelist_subnets"`

	// DoNotBlockLAN protects RFC1918, loopback and link-local ranges from ever
	// being nullrouted, even when they are not listed in whitelist_subnets.
	DoNotBlockLAN bool `json:"do_not_block_lan"`

	// nginx access log import. The default path is for a log copied onto this
	// box. The dashboard import accepts a paste or upload because the log
	// often lives on a different machine.
	NginxAccessLog  string   `json:"nginx_access_log"`
	NginxAutoImport bool     `json:"nginx_auto_import"`
	NginxSSHTarget  string   `json:"nginx_ssh_target"`
	NginxSSHKey     string   `json:"nginx_ssh_key"`
	OwnAddresses    []string `json:"own_addresses"`

	// Attack feed and AbuseIPDB "already reported" set. Empty key keeps reports off.
	StatePath       string `json:"state_path"`
	AbuseIPDBAPIKey string `json:"abuseipdb_api_key"`

	// Dashboard access. An empty token leaves the dashboard open, so keep it
	// on a management network. A token enables HTTP Basic (password) and
	// Bearer authorization.
	DashboardToken string `json:"dashboard_token"`

	// Alerting. Any configured channel receives a throttled message for new
	// nullroutes. AlertMinInterval is a Go duration such as "1m".
	AlertWebhookURL     string `json:"alert_webhook_url"`
	AlertTelegramToken  string `json:"alert_telegram_token"`
	AlertTelegramChatID string `json:"alert_telegram_chat_id"`
	AlertMinInterval    string `json:"alert_min_interval"`

	// Range nullroute. One address never blocks its prefix. The prefix is
	// added only after RangeBlockMinIPs distinct addresses inside RangeBlockWindow.
	RangeBlockMinIPs int    `json:"range_block_min_ips"`
	RangeBlockWindow string `json:"range_block_window"`

	// Strike threshold for generic unknown paths (e.g. /favicon.ico, random typos).
	// High-confidence exploit probes (.env, wp-login, .git, etc.) always nullroute
	// on the first hit. Default: 3 strikes within 60s. Set to 1 for instant ban on any path.
	StrikeThreshold int    `json:"strike_threshold"`
	StrikeWindow    string `json:"strike_window"`

	// parsed CIDRs & own IPs
	ParsedWhitelist []*net.IPNet    `json:"-"`
	ParsedProxies   []*net.IPNet    `json:"-"`
	ParsedOwnIPs    map[string]bool `json:"-"`

	// One-time import flags. Not stored in config.json.
	ImportOnce   bool   `json:"-"`
	NginxLogFlag string `json:"-"`

	mu         sync.RWMutex
	sourcePath string
}

func defaultConfig() *Config {
	return &Config{
		ListenPort:       8080,
		DashboardPort:    8081,
		WebRootDecoy:     "fake-nginx",
		TarpitDelay:      0 * time.Millisecond,
		MikroTikEnabled:  true,
		MikroTikHost:     "192.168.88.1",
		MikroTikPort:     8480,
		MikroTikUseSSL:   false,
		MikroTikSkipTLS:  false,
		MikroTikUser:     "admin",
		MikroTikPassword: "",
		MikroTikList:     "MSuite-Blacklist",
		MikroTikTimeout:  "7d",
		MikroTikAction:   "drop",
		TrustedProxies: []string{
			"127.0.0.1/32",
			"::1/128",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
		},
		WhitelistSubnets: []string{
			"127.0.0.0/8",
			"::1/128",
			"10.0.0.0/8",
			"172.16.0.0/12",
			"192.168.0.0/16",
			"169.254.0.0/16",
			"fc00::/7",
			"fe80::/10",
		},
		DoNotBlockLAN:    true,
		NginxAccessLog:   "/var/log/nginx/access.log",
		NginxAutoImport:  true,
		OwnAddresses:     []string{"10.0.0.194", "127.0.0.1", "::1"},
		StatePath:        "/var/lib/msuite-honeypot/state.json",
		AbuseIPDBAPIKey:  "",
		RangeBlockMinIPs: 3,
		RangeBlockWindow: "15m",
		StrikeThreshold:  3,
		StrikeWindow:     "60s",
	}
}

func applyMikroTikPortDefault(cfg *Config) {
	if cfg.MikroTikPort <= 0 {
		cfg.MikroTikPort = 8480
	}
	// www on 8480 is plaintext HTTP. An older config.json can still say
	// mikrotik_use_ssl true. Do not use TLS on this port.
	if cfg.MikroTikPort == 8480 {
		cfg.MikroTikUseSSL = false
	}
}

func LoadConfig() (*Config, error) {
	cfg := defaultConfig()

	configFile := flag.String("config", "", "Path to JSON config file (optional)")
	listenPort := flag.Int("port", 0, "Honeypot listen port (default 8080)")
	dashPort := flag.Int("dash-port", 0, "Dashboard listen port (default 8081)")
	mtHost := flag.String("mt-host", "", "MikroTik host / IP")
	mtPort := flag.Int("mt-port", 0, "MikroTik www HTTP REST port (default 8480, plaintext; not binary api 8728)")
	mtUser := flag.String("mt-user", "", "MikroTik API user")
	mtPass := flag.String("mt-pass", "", "MikroTik API password")
	mtList := flag.String("mt-list", "", "MikroTik address-list name (default MSuite-Blacklist)")
	mtTimeout := flag.String("mt-timeout", "", "MikroTik ban timeout e.g. 7d, 24h, 30d (default 7d)")
	mtSSL := flag.Bool("mt-ssl", false, "Use HTTPS for MikroTik REST on a port other than www 8480")
	mtNoSSL := flag.Bool("mt-no-ssl", false, "Use plain HTTP for MikroTik REST (default, www port 8480)")
	importLog := flag.Bool("import-log", false, "Import an nginx access log once and exit. Does not follow the file.")
	nginxLog := flag.String("nginx-log", "", "nginx access log to import. Overrides nginx_access_log. Use - to read stdin.")
	flag.Parse()

	// 1. Load from file if specified or if default config.json exists
	path := *configFile
	if path == "" {
		if _, err := os.Stat("config.json"); err == nil {
			path = "config.json"
		} else if _, err := os.Stat("/etc/msuite-honeypot/config.json"); err == nil {
			path = "/etc/msuite-honeypot/config.json"
		}
	}

	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			if *configFile != "" {
				return nil, err
			}
		} else if err := json.Unmarshal(data, cfg); err != nil {
			return nil, err
		} else {
			cfg.sourcePath = path
		}
	}

	// 2. Override with Environment Variables
	if v := os.Getenv("HONEYPOT_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.ListenPort = p
		}
	}
	if v := os.Getenv("DASHBOARD_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.DashboardPort = p
		}
	}
	if v := os.Getenv("MIKROTIK_HOST"); v != "" {
		cfg.MikroTikHost = v
	}
	if v := os.Getenv("MIKROTIK_PORT"); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.MikroTikPort = p
		}
	}
	if v := os.Getenv("MIKROTIK_USER"); v != "" {
		cfg.MikroTikUser = v
	}
	if v := os.Getenv("MIKROTIK_PASS"); v != "" {
		cfg.MikroTikPassword = v
	}
	if v := os.Getenv("MIKROTIK_LIST"); v != "" {
		cfg.MikroTikList = v
	}
	if v := os.Getenv("MIKROTIK_TIMEOUT"); v != "" {
		cfg.MikroTikTimeout = v
	}
	if v := os.Getenv("MIKROTIK_USE_SSL"); v != "" {
		cfg.MikroTikUseSSL = (v == "1" || strings.ToLower(v) == "true")
	}
	if v := os.Getenv("WHITELIST_SUBNETS"); v != "" {
		parts := strings.Split(v, ",")
		for _, p := range parts {
			trimmed := strings.TrimSpace(p)
			if trimmed != "" {
				cfg.WhitelistSubnets = append(cfg.WhitelistSubnets, trimmed)
			}
		}
	}
	if v := os.Getenv("MSUITE_DASHBOARD_TOKEN"); v != "" {
		cfg.DashboardToken = v
	}
	if v := os.Getenv("MSUITE_NGINX_SSH_TARGET"); v != "" {
		cfg.NginxSSHTarget = v
	}
	if v := os.Getenv("MSUITE_NGINX_SSH_KEY"); v != "" {
		cfg.NginxSSHKey = v
	}
	if v := os.Getenv("MSUITE_ALERT_WEBHOOK_URL"); v != "" {
		cfg.AlertWebhookURL = v
	}
	if v := os.Getenv("MSUITE_ALERT_TELEGRAM_TOKEN"); v != "" {
		cfg.AlertTelegramToken = v
	}
	if v := os.Getenv("MSUITE_ALERT_TELEGRAM_CHAT_ID"); v != "" {
		cfg.AlertTelegramChatID = v
	}

	// 3. Command Line Flags override
	if *listenPort > 0 {
		cfg.ListenPort = *listenPort
	}
	if *dashPort > 0 {
		cfg.DashboardPort = *dashPort
	}
	if *mtHost != "" {
		cfg.MikroTikHost = *mtHost
	}
	if *mtPort > 0 {
		cfg.MikroTikPort = *mtPort
	}
	if *mtUser != "" {
		cfg.MikroTikUser = *mtUser
	}
	if *mtPass != "" {
		cfg.MikroTikPassword = *mtPass
	}
	if *mtList != "" {
		cfg.MikroTikList = *mtList
	}
	if *mtTimeout != "" {
		cfg.MikroTikTimeout = *mtTimeout
	}
	if *mtNoSSL {
		cfg.MikroTikUseSSL = false
	} else if *mtSSL {
		cfg.MikroTikUseSSL = true
	}
	applyMikroTikPortDefault(cfg)
	applyFeatureDefaults(cfg)
	cfg.ImportOnce = *importLog
	cfg.NginxLogFlag = *nginxLog

	// Parse subnets
	for _, cidr := range cfg.WhitelistSubnets {
		if ipNet := parseWhitelistNet(cidr); ipNet != nil {
			cfg.ParsedWhitelist = append(cfg.ParsedWhitelist, ipNet)
		}
	}

	for _, cidr := range cfg.TrustedProxies {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err == nil {
			cfg.ParsedProxies = append(cfg.ParsedProxies, ipNet)
		}
	}

	cfg.ParsedOwnIPs = make(map[string]bool)
	for _, addr := range cfg.OwnAddresses {
		if ip := net.ParseIP(strings.TrimSpace(addr)); ip != nil {
			cfg.ParsedOwnIPs[ip.String()] = true
		}
	}

	return cfg, nil
}

func applyFeatureDefaults(cfg *Config) {
	if cfg.NginxAccessLog == "" {
		cfg.NginxAccessLog = "/var/log/nginx/access.log"
	}
	if len(cfg.OwnAddresses) == 0 {
		cfg.OwnAddresses = []string{"10.0.0.194", "127.0.0.1", "::1"}
	}
	if cfg.StatePath == "" {
		cfg.StatePath = "/var/lib/msuite-honeypot/state.json"
	}
	if cfg.RangeBlockMinIPs < 2 {
		cfg.RangeBlockMinIPs = 3
	}
	if strings.TrimSpace(cfg.RangeBlockWindow) == "" {
		cfg.RangeBlockWindow = "15m"
	}
	if strings.TrimSpace(cfg.AlertMinInterval) == "" {
		cfg.AlertMinInterval = "1m"
	}
	if cfg.StrikeThreshold <= 0 {
		cfg.StrikeThreshold = 3
	}
	if strings.TrimSpace(cfg.StrikeWindow) == "" {
		cfg.StrikeWindow = "60s"
	}
}

// StrikeLimit returns the configured strike threshold for generic paths (minimum 1).
func (c *Config) StrikeLimit() int {
	if c == nil || c.StrikeThreshold <= 0 {
		return 3
	}
	return c.StrikeThreshold
}

// StrikeDuration returns the configured rolling window for generic path strikes.
func (c *Config) StrikeDuration() time.Duration {
	if c == nil {
		return 60 * time.Second
	}
	d, err := time.ParseDuration(strings.TrimSpace(c.StrikeWindow))
	if err != nil || d <= 0 {
		return 60 * time.Second
	}
	return d
}

// RangeWindow is how long distinct addresses are remembered for a prefix block.
func (c *Config) RangeWindow() time.Duration {
	if c == nil {
		return 15 * time.Minute
	}
	d, err := time.ParseDuration(strings.TrimSpace(c.RangeBlockWindow))
	if err != nil || d <= 0 {
		return 15 * time.Minute
	}
	return d
}

// AlertInterval is the minimum gap between alert messages.
func (c *Config) AlertInterval() time.Duration {
	if c == nil {
		return time.Minute
	}
	d, err := time.ParseDuration(strings.TrimSpace(c.AlertMinInterval))
	if err != nil || d <= 0 {
		return time.Minute
	}
	return d
}

// RangeMinIPs is the distinct-address floor. One address never qualifies.
func (c *Config) RangeMinIPs() int {
	if c == nil || c.RangeBlockMinIPs < 2 {
		return 3
	}
	return c.RangeBlockMinIPs
}

var parsedLANSubnets = func() []*net.IPNet {
	out := make([]*net.IPNet, 0, len(lanSubnets))
	for _, cidr := range lanSubnets {
		if n := parseWhitelistNet(cidr); n != nil {
			out = append(out, n)
		}
	}
	return out
}()

// LANSubnets returns the built-in private/special-use ranges protected by
// DO NOT BLOCK LAN.
func LANSubnets() []string {
	out := make([]string, len(lanSubnets))
	copy(out, lanSubnets)
	return out
}

func parseWhitelistNet(raw string) *net.IPNet {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil
	}
	if ip := net.ParseIP(s); ip != nil {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		return &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	}
	if _, network, err := net.ParseCIDR(s); err == nil && network != nil {
		return network
	}
	return nil
}

// ParseTarget normalizes an IP or CIDR into its canonical label and network.
func ParseTarget(raw string) (string, *net.IPNet, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil, ErrInvalidTarget
	}
	if ip := net.ParseIP(s); ip != nil {
		bits := 32
		if ip.To4() == nil {
			bits = 128
		}
		return ip.String(), &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}, nil
	}
	_, network, err := net.ParseCIDR(s)
	if err != nil || network == nil {
		return "", nil, ErrInvalidTarget
	}
	return network.String(), network, nil
}

// IsLANIP reports whether ip belongs to a private, loopback or link-local range.
func IsLANIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0, v4[0] == 10, v4[0] == 127:
			return true
		case v4[0] == 172 && v4[1] >= 16 && v4[1] <= 31:
			return true
		case v4[0] == 192 && v4[1] == 168:
			return true
		case v4[0] == 169 && v4[1] == 254:
			return true
		}
		return false
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsPrivate()
}

func netsOverlap(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Contains(b.IP) || b.Contains(a.IP)
}

// DoNotBlockLANEnabled reports whether built-in LAN protection is active.
func (c *Config) DoNotBlockLANEnabled() bool {
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.DoNotBlockLAN
}

// SetDoNotBlockLAN toggles built-in LAN protection and saves config.json when a
// source path is known. persisted is false when the config is env/flag only.
func (c *Config) SetDoNotBlockLAN(enabled bool) (persisted bool, err error) {
	if c == nil {
		return false, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.DoNotBlockLAN = enabled
	if c.sourcePath == "" {
		return false, nil
	}
	if err := c.persistLocked(); err != nil {
		return false, err
	}
	return true, nil
}

// SetSourcePath sets the config.json path used for runtime persistence.
func (c *Config) SetSourcePath(path string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.sourcePath = strings.TrimSpace(path)
	c.mu.Unlock()
}

// SourcePath returns the config.json path used for runtime persistence, if any.
func (c *Config) SourcePath() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.sourcePath
}

// WhitelistEntries returns a copy of the configured whitelist strings.
func (c *Config) WhitelistEntries() []string {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]string, len(c.WhitelistSubnets))
	copy(out, c.WhitelistSubnets)
	return out
}

// WhitelistNets returns a copy of the parsed explicit whitelist networks.
func (c *Config) WhitelistNets() []*net.IPNet {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*net.IPNet, len(c.ParsedWhitelist))
	copy(out, c.ParsedWhitelist)
	return out
}

// ProtectedNets returns every network that must not be nullrouted: explicit
// whitelist entries, own addresses, and built-in LAN ranges when enabled.
func (c *Config) ProtectedNets() []*net.IPNet {
	if c == nil {
		return nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]*net.IPNet, 0, len(c.ParsedWhitelist)+len(c.ParsedOwnIPs)+len(parsedLANSubnets))
	out = append(out, c.ParsedWhitelist...)
	for addr := range c.ParsedOwnIPs {
		if ip := net.ParseIP(addr); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
		}
	}
	if c.DoNotBlockLAN {
		out = append(out, parsedLANSubnets...)
	}
	return out
}

// TargetProtected reports whether blocking target (an IP or CIDR) would hit a
// whitelisted, own, or LAN range protected by DO NOT BLOCK LAN.
func (c *Config) TargetProtected(target string) (bool, string) {
	_, network, err := ParseTarget(target)
	if err != nil || network == nil {
		return false, ""
	}
	if c == nil {
		return false, ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.DoNotBlockLAN {
		for _, lan := range parsedLANSubnets {
			if netsOverlap(network, lan) {
				return true, "target is inside a LAN range protected by DO NOT BLOCK LAN"
			}
		}
	}
	for _, allowed := range c.ParsedWhitelist {
		if netsOverlap(network, allowed) {
			return true, "target overlaps a whitelisted range"
		}
	}
	for addr := range c.ParsedOwnIPs {
		if ip := net.ParseIP(addr); ip != nil && network.Contains(ip) {
			return true, "target contains the honeypot's own address"
		}
	}
	return false, ""
}

func (c *Config) rebuildWhitelistLocked() {
	parsed := make([]*net.IPNet, 0, len(c.WhitelistSubnets))
	for _, entry := range c.WhitelistSubnets {
		if n := parseWhitelistNet(entry); n != nil {
			parsed = append(parsed, n)
		}
	}
	c.ParsedWhitelist = parsed
}

// AddWhitelistEntry adds an IP or CIDR to whitelist_subnets and saves it when
// config.json was loaded from disk. Duplicate networks are ignored.
func (c *Config) AddWhitelistEntry(raw string) (entry string, added bool, persistErr error) {
	label, network, err := ParseTarget(raw)
	if err != nil {
		return "", false, err
	}
	if c == nil {
		return label, false, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, existing := range c.ParsedWhitelist {
		if existing != nil && existing.String() == network.String() {
			return existing.String(), false, nil
		}
	}
	c.WhitelistSubnets = append(c.WhitelistSubnets, label)
	c.rebuildWhitelistLocked()
	if c.sourcePath != "" {
		if err := c.persistLocked(); err != nil {
			return label, true, err
		}
	}
	return label, true, nil
}

// RemoveWhitelistEntry removes an IP or CIDR matching the target network.
func (c *Config) RemoveWhitelistEntry(raw string) (entry string, removed bool, persistErr error) {
	label, network, err := ParseTarget(raw)
	if err != nil {
		return "", false, err
	}
	if c == nil {
		return label, false, nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := make([]string, 0, len(c.WhitelistSubnets))
	for _, existing := range c.WhitelistSubnets {
		n := parseWhitelistNet(existing)
		if n != nil && n.String() == network.String() {
			entry = existing
			removed = true
			continue
		}
		kept = append(kept, existing)
	}
	if !removed {
		return label, false, nil
	}
	c.WhitelistSubnets = kept
	c.rebuildWhitelistLocked()
	if c.sourcePath != "" {
		if err := c.persistLocked(); err != nil {
			return entry, true, err
		}
	}
	return entry, true, nil
}

func (c *Config) IsWhitelisted(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if c == nil {
		return false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.ParsedOwnIPs != nil && c.ParsedOwnIPs[ip.String()] {
		return true
	}
	if c.DoNotBlockLAN && IsLANIP(ip) {
		return true
	}
	for _, netw := range c.ParsedWhitelist {
		if netw != nil && netw.Contains(ip) {
			return true
		}
	}
	return false
}

func (c *Config) persistLocked() error {
	if c.sourcePath == "" {
		return nil
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(c.sourcePath, data, 0600)
}

func (c *Config) SaveToFile(filePath string) error {
	c.mu.RLock()
	data, err := json.MarshalIndent(c, "", "  ")
	c.mu.RUnlock()
	if err != nil {
		return err
	}
	if err := os.WriteFile(filePath, data, 0600); err != nil {
		return err
	}
	c.SetSourcePath(filePath)
	return nil
}
