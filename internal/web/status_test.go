package web

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/merlinthedev848/msuite-honeypot/internal/config"
	"github.com/merlinthedev848/msuite-honeypot/internal/mikrotik"
	"github.com/merlinthedev848/msuite-honeypot/internal/store"
)

func TestStatusOfflineWhenWWWStops(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	cfg := &config.Config{
		MikroTikEnabled:  true,
		MikroTikHost:     "127.0.0.1",
		MikroTikPort:     port,
		MikroTikUser:     "admin",
		MikroTikPassword: "secret",
		MikroTikList:     "MSuite-Blacklist",
	}
	h := NewDashboardHandler(cfg, store.NewStore(4), mikrotik.NewClient(cfg))
	rec := httptest.NewRecorder()
	h.handleMikroTikStatus(rec, httptest.NewRequest(http.MethodGet, "/api/mikrotik/status", nil))
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["connected"] != false {
		t.Fatalf("connected = %v, body %s", body["connected"], rec.Body.String())
	}
	errText, _ := body["error"].(string)
	if !strings.Contains(errText, "not answering") {
		t.Fatalf("error = %q", errText)
	}
}

func TestImportLogFromPaste(t *testing.T) {
	cfg := &config.Config{
		MikroTikEnabled: false,
		OwnAddresses:    []string{"10.0.0.194"},
	}
	st := store.NewStore(10)
	h := NewDashboardHandler(cfg, st, mikrotik.NewClient(cfg))
	body := `{"text":"10.0.0.50 - - [16/Nov/2026:12:00:00 +0000] \"GET /wp-login.php HTTP/1.1\" 404 1 \"-\" \"lan\"\n203.0.113.10 - - [16/Nov/2026:12:00:01 +0000] \"GET /.env HTTP/1.1\" 404 1 \"-\" \"scan\"\n198.51.100.8 - - [16/Nov/2026:12:00:02 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"browser\"\n"}`
	req := httptest.NewRequest(http.MethodPost, "/api/import-log", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.handleImportLog(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d body %s", rec.Code, rec.Body.String())
	}
	var result map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result["imported"].(float64) != 1 || result["skipped_local"].(float64) != 1 || result["skipped_normal"].(float64) != 1 {
		t.Fatalf("result = %s", rec.Body.String())
	}
	events := st.GetRecentEvents(5)
	if len(events) != 1 || events[0].ClientIP != "203.0.113.10" || events[0].Path != "/.env" {
		t.Fatalf("feed = %+v", events)
	}
}

func TestBlockAndUnblockRejectInvalidIP(t *testing.T) {
	cfg := &config.Config{MikroTikEnabled: false}
	h := NewDashboardHandler(cfg, store.NewStore(4), mikrotik.NewClient(cfg))

	for _, endpoint := range []string{"/api/block", "/api/unblock"} {
		for _, payload := range []string{`{"ip":""}`, `{"ip":"not-an-ip"}`} {
			req := httptest.NewRequest(http.MethodPost, endpoint, strings.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			if endpoint == "/api/block" {
				h.handleBlock(rec, req)
			} else {
				h.handleUnblock(rec, req)
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("%s with %s returned %d, want 400", endpoint, payload, rec.Code)
			}
		}
	}
}

func TestExportEndpointJSONAndCSV(t *testing.T) {
	cfg := &config.Config{MikroTikEnabled: false}
	st := store.NewStore(10)
	st.AddEvent(store.AttackEvent{
		ClientIP: "203.0.113.42",
		Method:   "GET",
		Host:     "example.com",
		Path:     "/.env",
		Category: "env_secret_probe",
		Blocked:  true,
		Reason:   "GET /.env",
	})
	st.AddEvent(store.AttackEvent{
		ClientIP: "203.0.113.43",
		Method:   "GET",
		Host:     "example.com",
		Path:     "/wp-login.php",
		Category: "wordpress_probe",
		Blocked:  true,
		Reason:   "GET /wp-login.php",
	})
	h := NewDashboardHandler(cfg, st, mikrotik.NewClient(cfg))

	// JSON filtered by category
	req := httptest.NewRequest(http.MethodGet, "/api/export?category=env_secret_probe", nil)
	rec := httptest.NewRecorder()
	h.handleExport(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("export json status = %d", rec.Code)
	}
	var exported []store.AttackEvent
	if err := json.Unmarshal(rec.Body.Bytes(), &exported); err != nil {
		t.Fatal(err)
	}
	if len(exported) != 1 || exported[0].ClientIP != "203.0.113.42" {
		t.Fatalf("exported = %+v", exported)
	}

	// CSV export
	reqCSV := httptest.NewRequest(http.MethodGet, "/api/export?format=csv", nil)
	recCSV := httptest.NewRecorder()
	h.handleExport(recCSV, reqCSV)
	if recCSV.Code != http.StatusOK {
		t.Fatalf("export csv status = %d", recCSV.Code)
	}
	csvBody := recCSV.Body.String()
	if !strings.Contains(csvBody, "id,timestamp,client_ip,category") || !strings.Contains(csvBody, "wordpress_probe") {
		t.Fatalf("unexpected csv body: %s", csvBody)
	}
}

func TestManualBlockRefusesLANAndWhitelistedTargets(t *testing.T) {
	cfg := &config.Config{MikroTikEnabled: false, DoNotBlockLAN: true}
	h := NewDashboardHandler(cfg, store.NewStore(4), mikrotik.NewClient(cfg))

	postBlock := func(ip string) (int, map[string]any) {
		req := httptest.NewRequest(http.MethodPost, "/api/block", strings.NewReader(`{"ip":"`+ip+`"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		h.handleBlock(rec, req)
		var body map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		return rec.Code, body
	}

	for _, ip := range []string{"10.0.0.5", "192.168.1.50", "172.20.1.10", "192.168.1.0/24"} {
		code, body := postBlock(ip)
		if code != http.StatusForbidden || body["protected"] != true {
			t.Fatalf("block %s returned %d %v, want 403 protected", ip, code, body)
		}
	}

	if _, _, err := cfg.AddWhitelistEntry("203.0.113.0/24"); err != nil {
		t.Fatal(err)
	}
	code, body := postBlock("203.0.113.10")
	if code != http.StatusForbidden || body["protected"] != true {
		t.Fatalf("block inside whitelist returned %d %v, want 403 protected", code, body)
	}
	if code, body := postBlock("198.51.100.25"); code != http.StatusOK || body["status"] != "blocked" {
		t.Fatalf("public block returned %d %v, want 200 blocked", code, body)
	}
}

func TestWhitelistAndLANProtectionEndpoints(t *testing.T) {
	var mu sync.Mutex
	blocks := map[string]string{"*1": "203.0.113.10", "*2": "198.51.100.7", "*3": "10.0.0.5"}
	deleted := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/address-list":
			addrFilter := r.URL.Query().Get("address")
			items := make([]map[string]string, 0)
			for id, addr := range blocks {
				if addrFilter != "" && addr != addrFilter {
					continue
				}
				items = append(items, map[string]string{".id": id, "list": "MSuite-Blacklist", "address": addr, "timeout": "7d"})
			}
			_ = json.NewEncoder(w).Encode(items)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/address-list/"):
			if strings.Contains(r.RequestURI, "%2A") {
				t.Errorf("delete encoded the RouterOS id: %s", r.RequestURI)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"detail":"missing or invalid resource identifier","error":400,"message":"Bad Request"}`)
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/rest/ip/firewall/address-list/")
			deleted = append(deleted, id)
			delete(blocks, id)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPut && r.URL.Path == "/rest/ip/firewall/address-list":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			_, _ = io.WriteString(w, `{".id":"*9","list":"MSuite-Blacklist","address":"`+body["address"]+`","timeout":"7d"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	cfg := &config.Config{
		MikroTikEnabled:  true,
		MikroTikHost:     "127.0.0.1",
		MikroTikPort:     port,
		MikroTikUser:     "admin",
		MikroTikPassword: "secret",
		MikroTikList:     "MSuite-Blacklist",
		MikroTikTimeout:  "7d",
		DoNotBlockLAN:    true,
	}
	st := store.NewStore(10)
	h := NewDashboardHandler(cfg, st, mikrotik.NewClient(cfg))

	// Whitelist a CIDR: the existing blocked address inside it is removed.
	req := httptest.NewRequest(http.MethodPost, "/api/whitelist", strings.NewReader(`{"ip":"203.0.113.0/24"}`))
	rec := httptest.NewRecorder()
	h.handleWhitelist(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("whitelist status = %d body %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "whitelisted" || resp["ip"] != "203.0.113.0/24" {
		t.Fatalf("whitelist response = %v", resp)
	}
	unblocked, _ := resp["unblocked"].([]any)
	if len(unblocked) != 1 || unblocked[0] != "203.0.113.10" {
		t.Fatalf("unblocked = %v, want 203.0.113.10", resp["unblocked"])
	}
	if !cfg.IsWhitelisted(net.ParseIP("203.0.113.10")) {
		t.Fatal("whitelisted address not active in config")
	}

	// Enabling DO NOT BLOCK LAN removes an existing LAN block from the router.
	req = httptest.NewRequest(http.MethodPost, "/api/lan-protection", strings.NewReader(`{"enabled":true}`))
	rec = httptest.NewRecorder()
	h.handleLANProtection(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("lan protection status = %d body %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	removed, _ := resp["removed"].([]any)
	if len(removed) != 1 || removed[0] != "10.0.0.5" {
		t.Fatalf("removed = %v, want 10.0.0.5", resp["removed"])
	}
	mu.Lock()
	if _, still := blocks["*3"]; still {
		t.Fatal("LAN block was not deleted from router")
	}
	mu.Unlock()

	// Disabling updates the reported state.
	req = httptest.NewRequest(http.MethodPost, "/api/lan-protection", strings.NewReader(`{"enabled":false}`))
	rec = httptest.NewRecorder()
	h.handleLANProtection(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("disable status = %d body %s", rec.Code, rec.Body.String())
	}
	if cfg.DoNotBlockLANEnabled() {
		t.Fatal("DO NOT BLOCK LAN should be disabled")
	}

	// GET lists the current whitelist and state; unwhitelist removes it.
	req = httptest.NewRequest(http.MethodGet, "/api/whitelist", nil)
	rec = httptest.NewRecorder()
	h.handleWhitelist(rec, req)
	var state struct {
		DoNotBlockLAN bool     `json:"do_not_block_lan"`
		Entries       []string `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &state); err != nil {
		t.Fatal(err)
	}
	if state.DoNotBlockLAN || len(state.Entries) != 1 || state.Entries[0] != "203.0.113.0/24" {
		t.Fatalf("whitelist state = %+v", state)
	}

	req = httptest.NewRequest(http.MethodPost, "/api/unwhitelist", strings.NewReader(`{"ip":"203.0.113.0/24"}`))
	rec = httptest.NewRecorder()
	h.handleUnwhitelist(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unwhitelist status = %d body %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["removed"] != true {
		t.Fatalf("unwhitelist response = %v", resp)
	}
	if len(cfg.WhitelistEntries()) != 0 {
		t.Fatalf("entries after unwhitelist = %v", cfg.WhitelistEntries())
	}
}

func TestUnblockEndpointKeepsLiteralRouterOSID(t *testing.T) {
	var mu sync.Mutex
	blocks := map[string]string{"*1A": "5.2.20.210", "*2B": "198.51.100.7"}
	var deletes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/address-list":
			addrFilter := r.URL.Query().Get("address")
			items := make([]map[string]string, 0)
			for id, addr := range blocks {
				if addrFilter != "" && addr != addrFilter {
					continue
				}
				items = append(items, map[string]string{".id": id, "list": "MSuite-Blacklist", "address": addr})
			}
			_ = json.NewEncoder(w).Encode(items)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/address-list/"):
			if strings.Contains(r.RequestURI, "%2A") {
				t.Errorf("delete encoded the RouterOS id: %s", r.RequestURI)
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"detail":"missing or invalid resource identifier","error":400,"message":"Bad Request"}`)
				return
			}
			id := strings.TrimPrefix(r.URL.Path, "/rest/ip/firewall/address-list/")
			deletes = append(deletes, id)
			delete(blocks, id)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	cfg := &config.Config{
		MikroTikEnabled:  true,
		MikroTikHost:     "127.0.0.1",
		MikroTikPort:     port,
		MikroTikUser:     "admin",
		MikroTikPassword: "secret",
		MikroTikList:     "MSuite-Blacklist",
		MikroTikTimeout:  "7d",
	}
	h := NewDashboardHandler(cfg, store.NewStore(10), mikrotik.NewClient(cfg))

	req := httptest.NewRequest(http.MethodPost, "/api/unblock", strings.NewReader(`{"ip":"5.2.20.210"}`))
	rec := httptest.NewRecorder()
	h.handleUnblock(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unblock status = %d body %s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["status"] != "unblocked" || resp["ip"] != "5.2.20.210" {
		t.Fatalf("unblock response = %v", resp)
	}
	mu.Lock()
	defer mu.Unlock()
	if _, still := blocks["*1A"]; still {
		t.Fatal("blocked row was not deleted from router")
	}
	if len(deletes) != 1 || deletes[0] != "*1A" {
		t.Fatalf("deleted ids = %v, want [*1A]", deletes)
	}
	if _, other := blocks["*2B"]; !other {
		t.Fatal("unrelated block was removed")
	}
}

func TestStatsDoesNotWaitForRouterAndCoalescesRefreshes(t *testing.T) {
	var mu sync.Mutex
	calls := 0
	release := make(chan struct{})
	released := false
	releaseRouter := func() {
		mu.Lock()
		if !released {
			released = true
			close(release)
		}
		mu.Unlock()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/address-list" {
			mu.Lock()
			calls++
			mu.Unlock()
			<-release
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{".id":"*1","address":"203.0.113.9","list":"MSuite-Blacklist","timeout":"7d"}]`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	defer releaseRouter()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	cfg := &config.Config{
		MikroTikEnabled:  true,
		MikroTikHost:     "127.0.0.1",
		MikroTikPort:     port,
		MikroTikUser:     "admin",
		MikroTikPassword: "secret",
		MikroTikList:     "MSuite-Blacklist",
		MikroTikTimeout:  "7d",
	}
	st := store.NewStore(10)
	h := NewDashboardHandler(cfg, st, mikrotik.NewClient(cfg))

	start := time.Now()
	rec := httptest.NewRecorder()
	h.handleStats(rec, httptest.NewRequest(http.MethodGet, "/api/stats", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d", rec.Code)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("stats request waited %s for the router", elapsed)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := calls
		mu.Unlock()
		if n >= 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background router refresh did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	for i := 0; i < 4; i++ {
		h.handleStats(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/stats", nil))
	}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	n := calls
	mu.Unlock()
	if n != 1 {
		t.Fatalf("router list fetched %d times for concurrent stats polls, want 1", n)
	}

	releaseRouter()
	deadline = time.Now().Add(2 * time.Second)
	for {
		blocks := st.GetStats().RouterBlocks
		if len(blocks) == 1 && blocks[0].Address == "203.0.113.9" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("router blocks were not refreshed asynchronously: %+v", blocks)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestDashboardAuthToken(t *testing.T) {
	cfg := &config.Config{DashboardToken: "secret"}
	h := NewDashboardHandler(cfg, store.NewStore(4), mikrotik.NewClient(cfg))
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	protected := h.Protect(next)

	cases := []struct {
		name   string
		setup  func(*http.Request)
		status int
	}{
		{"no credentials", func(*http.Request) {}, http.StatusUnauthorized},
		{"wrong bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }, http.StatusUnauthorized},
		{"bearer", func(r *http.Request) { r.Header.Set("Authorization", "Bearer secret") }, http.StatusNoContent},
		{"basic", func(r *http.Request) { r.SetBasicAuth("admin", "secret") }, http.StatusNoContent},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/stats", nil)
			tc.setup(req)
			rec := httptest.NewRecorder()
			protected.ServeHTTP(rec, req)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
		})
	}

	// An empty token leaves the dashboard open.
	open := NewDashboardHandler(&config.Config{}, store.NewStore(4), mikrotik.NewClient(&config.Config{}))
	rec := httptest.NewRecorder()
	open.Protect(next).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("open dashboard status = %d", rec.Code)
	}
}

func TestMetricsAndAuditEndpoints(t *testing.T) {
	cfg := &config.Config{DoNotBlockLAN: true}
	st := store.NewStore(10)
	st.AddEvent(store.AttackEvent{ClientIP: "203.0.113.10", Path: "/wp-login.php", Category: "wordpress_probe", Country: "US", Blocked: true})
	h := NewDashboardHandler(cfg, st, mikrotik.NewClient(cfg))
	h.audit(httptest.NewRequest(http.MethodPost, "/api/block", nil), "block", "203.0.113.10", "manual")

	rec := httptest.NewRecorder()
	h.handleMetrics(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range []string{"msuite_honeypot_attacks_total 1", "msuite_honeypot_do_not_block_lan 1", "msuite_honeypot_category_total{category=\"wordpress_probe\"} 1", "msuite_honeypot_top_source_ip{ip=\"203.0.113.10\"} 1"} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q:\n%s", want, body)
		}
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
		t.Fatalf("metrics content type = %q", ct)
	}

	rec = httptest.NewRecorder()
	h.handleAudit(rec, httptest.NewRequest(http.MethodGet, "/api/audit?limit=5", nil))
	var entries []store.AuditEntry
	if err := json.Unmarshal(rec.Body.Bytes(), &entries); err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Action != "block" || entries[0].Target != "203.0.113.10" {
		t.Fatalf("audit entries = %+v", entries)
	}
}
