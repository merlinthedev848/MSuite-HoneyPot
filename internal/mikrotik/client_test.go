package mikrotik

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/merlinthedev848/msuite-honeypot/internal/config"
)

func TestClientURLDefaultsToHTTP8480(t *testing.T) {
	c := NewClient(&config.Config{
		MikroTikEnabled: true,
		MikroTikHost:    "10.0.0.1",
	})
	if c.URL() != "http://10.0.0.1:8480/rest" {
		t.Fatalf("URL = %q, want http://10.0.0.1:8480/rest", c.URL())
	}
	if c.usesTLS() {
		t.Fatal("www port 8480 must be plain HTTP")
	}
	tr, ok := c.httpClient.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig != nil {
		t.Fatal("plain HTTP client must not install a TLS config")
	}

	legacy := NewClient(&config.Config{
		MikroTikEnabled: true,
		MikroTikHost:    "10.0.0.1",
		MikroTikPort:    8480,
		MikroTikUseSSL:  true,
		MikroTikSkipTLS: true,
	})
	if legacy.URL() != "http://10.0.0.1:8480/rest" {
		t.Fatalf("old use_ssl=true config URL = %q, want http://10.0.0.1:8480/rest", legacy.URL())
	}
	if strings.Contains(legacy.URL(), "https://") || strings.Contains(legacy.URL(), ":4843") || strings.Contains(legacy.URL(), ":8728") {
		t.Fatalf("8480 must not use TLS, www-ssl, or the binary api: %s", legacy.URL())
	}
	tr, ok = legacy.httpClient.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig != nil {
		t.Fatal("port 8480 must not use TLS even when mikrotik_use_ssl is true")
	}
}

func TestWWWSSLUsesTLS(t *testing.T) {
	c := NewClient(&config.Config{
		MikroTikHost:   "10.0.0.1",
		MikroTikPort:   4843,
		MikroTikUseSSL: true,
	})
	if c.URL() != "https://10.0.0.1:4843/rest" || !c.usesTLS() {
		t.Fatalf("www-ssl URL = %s tls=%v", c.URL(), c.usesTLS())
	}
	tr := c.httpClient.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("explicit HTTPS must verify certificates")
	}
}

func TestHTTPRESTBlockAndResource(t *testing.T) {
	var adds int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "admin" || pass != "secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.TLS != nil {
			t.Errorf("request used TLS: %s", r.URL.String())
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/system/resource":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"uptime":"4d1h","version":"7.16.2","platform":"MikroTik","board-name":"RB5009","cpu":"ARM64","cpu-load":3}`)
		case r.Method == http.MethodPost && r.URL.Path == "/rest/ip/firewall/address-list":
			// POST is not "add". RouterOS answers 200 with an empty list.
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[]`)
		case r.Method == http.MethodPut && r.URL.Path == "/rest/ip/firewall/address-list":
			var body map[string]string
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("decode add: %v", err)
			}
			if body["list"] != "MSuite-Blacklist" || body["timeout"] != "7d" || !strings.HasPrefix(body["comment"], "MSuite Honeypot:") {
				t.Errorf("add body = %#v", body)
			}
			if body["address"] == "203.0.113.10" {
				adds++
				if !strings.Contains(body["comment"], "GET /.env") {
					t.Errorf("comment = %q", body["comment"])
				}
			}
			if body["address"] == "203.0.113.99" {
				http.Error(w, `failure: already have such entry`, http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{".id":"*1","list":"`+body["list"]+`","address":"`+body["address"]+`","timeout":"7d"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/address-list":
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("address") == "203.0.113.10" {
				_, _ = io.WriteString(w, `[{".id":"*1","list":"MSuite-Blacklist","address":"203.0.113.10","timeout":"7d"}]`)
				return
			}
			_, _ = io.WriteString(w, `[{".id":"*1","list":"MSuite-Blacklist","address":"203.0.113.10"}]`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/address-list/"):
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(&config.Config{
		MikroTikEnabled:  true,
		MikroTikHost:     "10.0.0.1",
		MikroTikPort:     8480,
		MikroTikUseSSL:   true,
		MikroTikUser:     "admin",
		MikroTikPassword: "secret",
		MikroTikList:     "MSuite-Blacklist",
		MikroTikTimeout:  "7d",
	})
	if c.URL() != "http://10.0.0.1:8480/rest" {
		t.Fatalf("URL = %s", c.URL())
	}
	c.baseURL = srv.URL + "/rest"

	res, err := c.TestConnection()
	if err != nil {
		t.Fatal(err)
	}
	if res.Board != "RB5009" || res.BoardName != "RB5009" || res.CPULoad != "3" || res.Uptime != "4d1h" || res.Version != "7.16.2" {
		t.Fatalf("resource = %+v", res)
	}
	if err := c.BlockIP("203.0.113.10", "GET /.env"); err != nil {
		t.Fatal(err)
	}
	if err := c.BlockIP("203.0.113.10", "GET /.env"); err != nil {
		t.Fatal(err)
	}
	if adds != 1 {
		t.Fatalf("add calls = %d, want 1", adds)
	}
	if err := c.BlockIP("203.0.113.99", "duplicate"); err != nil {
		t.Fatalf("already-present should succeed: %v", err)
	}
	entries, err := c.ListBlocked()
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Address != "203.0.113.10" || entries[0].List != "MSuite-Blacklist" {
		t.Fatalf("entries = %+v", entries)
	}
	if err := c.UnblockIP("203.0.113.10"); err != nil {
		t.Fatal(err)
	}
}

func TestUnblockIPKeepsRouterOSIDUnescaped(t *testing.T) {
	var deleteURI string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/address-list":
			if r.URL.Query().Get("list") != "MSuite-Blacklist" || r.URL.Query().Get("address") != "5.2.20.210" {
				t.Errorf("query = %q", r.URL.RawQuery)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `[{".id":"*1A","list":"MSuite-Blacklist","address":"5.2.20.210"}]`)
		case r.Method == http.MethodDelete && r.URL.Path == "/rest/ip/firewall/address-list/*1A":
			deleteURI = r.RequestURI
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(&config.Config{
		MikroTikEnabled: true,
		MikroTikHost:    "10.0.0.1",
		MikroTikPort:    8480,
		MikroTikUser:    "admin",
		MikroTikList:    "MSuite-Blacklist",
	})
	c.baseURL = srv.URL + "/rest"
	if err := c.UnblockIP("5.2.20.210"); err != nil {
		t.Fatal(err)
	}
	if deleteURI != "/rest/ip/firewall/address-list/*1A" {
		t.Fatalf("delete request URI = %q, want literal asterisk", deleteURI)
	}
}

func TestUnblockIPFallsBackToFullListAndRemoveCommand(t *testing.T) {
	var deleteURI, postBody string
	var postCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/address-list":
			if r.URL.Query().Get("address") != "" {
				// Simulate a router that returns nothing for the exact-match filter.
				_, _ = io.WriteString(w, `[]`)
				return
			}
			if r.URL.Query().Get("list") != "MSuite-Blacklist" {
				t.Errorf("list query = %q", r.URL.Query().Get("list"))
			}
			// The row is stored in /32 form, which the exact string filter misses.
			_, _ = io.WriteString(w, `[{".id":"*2B","list":"MSuite-Blacklist","address":"203.0.113.7/32"}]`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/rest/ip/firewall/address-list/"):
			deleteURI = r.RequestURI
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"detail":"missing or invalid resource identifier","error":400,"message":"Bad Request"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/rest/ip/firewall/address-list/remove":
			postCalls++
			raw, _ := io.ReadAll(r.Body)
			postBody = string(raw)
			_, _ = io.WriteString(w, `[]`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(&config.Config{
		MikroTikEnabled: true,
		MikroTikHost:    "10.0.0.1",
		MikroTikPort:    8480,
		MikroTikList:    "MSuite-Blacklist",
	})
	c.baseURL = srv.URL + "/rest"
	c.blockedIPs["203.0.113.7"] = time.Now()
	if err := c.UnblockIP("203.0.113.7"); err != nil {
		t.Fatal(err)
	}
	if deleteURI != "/rest/ip/firewall/address-list/*2B" {
		t.Fatalf("delete request URI = %q, want literal asterisk", deleteURI)
	}
	if postCalls != 1 || postBody != `{"numbers":"*2B"}` {
		t.Fatalf("remove fallback calls = %d body = %q", postCalls, postBody)
	}
	if len(c.blockedIPs) != 0 {
		t.Fatalf("blocked cache not cleared: %v", c.blockedIPs)
	}
}

func TestUnblockIPTreatsNotFoundAsAlreadyRemoved(t *testing.T) {
	var postCalls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/ip/firewall/address-list":
			_, _ = io.WriteString(w, `[{".id":"*3C","list":"MSuite-Blacklist","address":"198.51.100.9"}]`)
		case r.Method == http.MethodDelete && r.URL.Path == "/rest/ip/firewall/address-list/*3C":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":404,"message":"Not Found"}`)
		case r.Method == http.MethodPost:
			postCalls++
			http.Error(w, "unexpected", http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient(&config.Config{
		MikroTikEnabled: true,
		MikroTikHost:    "10.0.0.1",
		MikroTikPort:    8480,
		MikroTikList:    "MSuite-Blacklist",
	})
	c.baseURL = srv.URL + "/rest"
	if err := c.UnblockIP("198.51.100.9"); err != nil {
		t.Fatalf("404 delete should count as already removed: %v", err)
	}
	if postCalls != 0 {
		t.Fatalf("unexpected remove fallback calls = %d", postCalls)
	}
}

func TestUnblockIPReportsDeleteAndFallbackErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.Method {
		case http.MethodGet:
			_, _ = io.WriteString(w, `[{".id":"*4D","list":"MSuite-Blacklist","address":"198.51.100.10"}]`)
		case http.MethodDelete:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"detail":"missing or invalid resource identifier","error":400,"message":"Bad Request"}`)
		case http.MethodPost:
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"detail":"not enough permissions","error":400,"message":"Bad Request"}`)
		}
	}))
	defer srv.Close()

	c := NewClient(&config.Config{
		MikroTikEnabled: true,
		MikroTikHost:    "10.0.0.1",
		MikroTikPort:    8480,
		MikroTikList:    "MSuite-Blacklist",
	})
	c.baseURL = srv.URL + "/rest"
	err := c.UnblockIP("198.51.100.10")
	if err == nil {
		t.Fatal("expected error when both DELETE and remove fallback fail")
	}
	if !strings.Contains(err.Error(), "missing or invalid resource identifier") || !strings.Contains(err.Error(), "not enough permissions") {
		t.Fatalf("error = %v", err)
	}
}

func TestManualBlockCreatesMSuiteBlacklist(t *testing.T) {
	var method, raw string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		body, _ := io.ReadAll(r.Body)
		raw = string(body)
		if r.Method != http.MethodPut || r.URL.Path != "/rest/ip/firewall/address-list" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `[]`)
			return
		}
		var got map[string]string
		if err := json.Unmarshal(body, &got); err != nil {
			t.Errorf("decode: %v", err)
		}
		if got["list"] != "MSuite-Blacklist" || got["address"] != "8.8.22.22" || got["timeout"] != "7d" {
			t.Errorf("create body = %#v", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{".id":"*8","list":"MSuite-Blacklist","address":"8.8.22.22","timeout":"7d","dynamic":"true"}`)
	}))
	defer srv.Close()

	c := NewClient(&config.Config{
		MikroTikEnabled: true,
		MikroTikHost:    "10.0.0.1",
		MikroTikPort:    8480,
		MikroTikUser:    "admin",
		MikroTikList:    "MSuite-Blacklist",
		MikroTikTimeout: "7d",
	})
	c.baseURL = srv.URL + "/rest"
	if err := c.BlockIP("8.8.22.22", "Manual block from dashboard"); err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPut {
		t.Fatalf("method = %s, want PUT; body %s", method, raw)
	}
}

func TestBlockIPRejectsEmptyAndErrorResponses(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
	}{
		{name: "empty 200", status: http.StatusOK, body: ""},
		{name: "empty list", status: http.StatusOK, body: "[]"},
		{name: "empty object", status: http.StatusOK, body: "{}"},
		{name: "error object on 200", status: http.StatusOK, body: `{"error":400,"message":"Bad Request","detail":""}`},
		{name: "detail on 200", status: http.StatusOK, body: `{"detail":"failure: unknown"}`},
		{name: "created for a different address", status: http.StatusOK, body: `{".id":"*1","list":"MSuite-Blacklist","address":"1.2.3.4"}`},
		{name: "non-2xx empty", status: http.StatusBadRequest, body: ""},
		{name: "non-2xx error", status: http.StatusInternalServerError, body: `{"error":500,"message":"Internal Server Error"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPut {
					t.Errorf("method = %s", r.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c := NewClient(&config.Config{
				MikroTikEnabled: true,
				MikroTikHost:    "10.0.0.1",
				MikroTikPort:    8480,
				MikroTikList:    "MSuite-Blacklist",
				MikroTikTimeout: "7d",
			})
			c.baseURL = srv.URL + "/rest"
			err := c.BlockIP("8.8.22.22", "manual")
			if err == nil {
				t.Fatalf("status %d body %q was treated as success", tc.status, tc.body)
			}
		})
	}
}
