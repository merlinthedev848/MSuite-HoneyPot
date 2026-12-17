package honeypot

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/merlinthedev848/msuite-honeypot/internal/config"
	"github.com/merlinthedev848/msuite-honeypot/internal/mikrotik"
	"github.com/merlinthedev848/msuite-honeypot/internal/store"
)

func TestRequestedHostUsesHeaderThenConnectedIP(t *testing.T) {
	named := httptest.NewRequest(http.MethodGet, "/wp-login.php", nil)
	named.Host = " wp.example:8443 "
	if got := RequestedHost(named); got != "wp.example:8443" {
		t.Fatalf("host = %q", got)
	}

	bare := httptest.NewRequest(http.MethodGet, "/.env", nil)
	bare.Host = "  "
	bare = bare.WithContext(context.WithValue(bare.Context(), http.LocalAddrContextKey, &net.TCPAddr{
		IP:   net.ParseIP("2001:db8::194"),
		Port: 8080,
	}))
	if got := RequestedHost(bare); got != "2001:db8::194" {
		t.Fatalf("fallback = %q", got)
	}

	missing := httptest.NewRequest(http.MethodGet, "/", nil)
	missing.Host = ""
	if got := RequestedHost(missing); got != "" {
		t.Fatalf("empty host and address = %q", got)
	}
}

func TestServeHTTPKeepsHitWhenHostMissing(t *testing.T) {
	cfg := &config.Config{MikroTikEnabled: false}
	st := store.NewStore(10)
	eng := NewEngine(cfg, mikrotik.NewClient(cfg), st, nil)

	bare := httptest.NewRequest(http.MethodGet, "/.env", nil)
	bare.Host = ""
	bare.RemoteAddr = ""
	bare = bare.WithContext(context.WithValue(bare.Context(), http.LocalAddrContextKey, &net.TCPAddr{
		IP:   net.ParseIP("10.0.0.194"),
		Port: 8080,
	}))
	eng.ServeHTTP(httptest.NewRecorder(), bare)

	named := httptest.NewRequest(http.MethodGet, "/wp-login.php", nil)
	named.Host = "wp.example"
	named.RemoteAddr = ""
	eng.ServeHTTP(httptest.NewRecorder(), named)

	events := st.GetRecentEvents(10)
	if len(events) != 2 {
		t.Fatalf("events = %d, a missing host must not drop the hit", len(events))
	}
	if events[0].Host != "wp.example" || events[0].Path != "/wp-login.php" {
		t.Fatalf("named hit = %+v", events[0])
	}
	if events[1].Host != "10.0.0.194" || events[1].Path != "/.env" {
		t.Fatalf("fallback hit = %+v", events[1])
	}
}

func TestExtractClientIPRequiresTrustedProxy(t *testing.T) {
	_, trusted, _ := net.ParseCIDR("10.0.0.0/8")
	cfg := &config.Config{
		ParsedProxies: []*net.IPNet{trusted},
	}
	eng := NewEngine(cfg, nil, store.NewStore(4), nil)

	untrustedReq := httptest.NewRequest(http.MethodGet, "/.env", nil)
	untrustedReq.RemoteAddr = "203.0.113.50:12345"
	untrustedReq.Header.Set("CF-Connecting-IP", "8.8.8.8")
	untrustedReq.Header.Set("X-Real-IP", "1.1.1.1")
	if got := eng.ExtractClientIP(untrustedReq); got != "203.0.113.50" {
		t.Fatalf("untrusted proxy header was trusted: got %q, want 203.0.113.50", got)
	}

	trustedReq := httptest.NewRequest(http.MethodGet, "/.env", nil)
	trustedReq.RemoteAddr = "10.0.0.2:44321"
	trustedReq.Header.Set("X-Real-IP", "198.51.100.77")
	if got := eng.ExtractClientIP(trustedReq); got != "198.51.100.77" {
		t.Fatalf("trusted proxy header was ignored: got %q, want 198.51.100.77", got)
	}
}

func TestExtractClientIPIgnoresSpoofedLeftmostXFF(t *testing.T) {
	_, trusted, _ := net.ParseCIDR("10.0.0.0/8")
	cfg := &config.Config{ParsedProxies: []*net.IPNet{trusted}}
	eng := NewEngine(cfg, nil, store.NewStore(4), nil)

	req := httptest.NewRequest(http.MethodGet, "/.env", nil)
	req.RemoteAddr = "10.0.0.2:44321"
	// A client can prepend anything; the proxy appends the address it saw.
	req.Header.Set("X-Forwarded-For", "1.2.3.4, 198.51.100.77")
	if got := eng.ExtractClientIP(req); got != "198.51.100.77" {
		t.Fatalf("spoofed leftmost XFF was trusted: got %q, want 198.51.100.77", got)
	}
}

type fakeBlocker struct {
	blocked []string
}

func (f *fakeBlocker) BlockIP(ip, reason string) error {
	f.blocked = append(f.blocked, ip)
	return nil
}

func TestACMESafePassAndStrikeThreshold(t *testing.T) {
	cfg := &config.Config{
		StrikeThreshold: 3,
		StrikeWindow:    "60s",
		ParsedOwnIPs:    map[string]bool{"203.0.113.1": true},
	}
	st := store.NewStore(20)
	fb := &fakeBlocker{}
	eng := NewEngine(cfg, nil, st, nil)
	eng.mtClient = fb

	// 1. ACME challenge must never be blocked even from public IP
	acmeReq := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/token123", nil)
	acmeReq.RemoteAddr = "198.51.100.10:5000"
	eng.ServeHTTP(httptest.NewRecorder(), acmeReq)
	if len(fb.blocked) != 0 {
		t.Fatalf("ACME challenge was blocked: %v", fb.blocked)
	}

	// 2. Own IP must never be blocked even on /.env
	ownReq := httptest.NewRequest(http.MethodGet, "/.env", nil)
	ownReq.RemoteAddr = "203.0.113.1:5001"
	eng.ServeHTTP(httptest.NewRecorder(), ownReq)
	if len(fb.blocked) != 0 {
		t.Fatalf("own IP was blocked: %v", fb.blocked)
	}

	// 3. Generic 404 requires 3 strikes before blocking
	for i := 1; i <= 2; i++ {
		r := httptest.NewRequest(http.MethodGet, "/favicon.ico", nil)
		r.RemoteAddr = "198.51.100.44:1234"
		eng.ServeHTTP(httptest.NewRecorder(), r)
		if len(fb.blocked) != 0 {
			t.Fatalf("generic 404 blocked too early on strike %d", i)
		}
	}
	r3 := httptest.NewRequest(http.MethodGet, "/robots.txt", nil)
	r3.RemoteAddr = "198.51.100.44:1234"
	eng.ServeHTTP(httptest.NewRecorder(), r3)
	if len(fb.blocked) != 1 || fb.blocked[0] != "198.51.100.44" {
		t.Fatalf("expected block on 3rd strike, got %v", fb.blocked)
	}

	// 4. Hard exploit probe blocks on 1st strike
	expReq := httptest.NewRequest(http.MethodGet, "/wp-login.php", nil)
	expReq.RemoteAddr = "198.51.100.99:9999"
	eng.ServeHTTP(httptest.NewRecorder(), expReq)
	if len(fb.blocked) != 2 || fb.blocked[1] != "198.51.100.99" {
		t.Fatalf("expected instant block for exploit probe, got %v", fb.blocked)
	}
}
