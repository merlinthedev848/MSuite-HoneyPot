package web

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
