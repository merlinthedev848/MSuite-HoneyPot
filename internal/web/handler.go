package web

import (
	"bytes"
	"crypto/subtle"
	"embed"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/merlinthedev848/msuite-honeypot/internal/config"
	"github.com/merlinthedev848/msuite-honeypot/internal/mikrotik"
	"github.com/merlinthedev848/msuite-honeypot/internal/nginxlog"
	"github.com/merlinthedev848/msuite-honeypot/internal/store"
)

//go:embed static/*
var staticFS embed.FS

type DashboardHandler struct {
	cfg      *config.Config
	store    *store.Store
	mtClient *mikrotik.Client
	fileSys  http.Handler
	started  time.Time

	routerSyncMu    sync.Mutex
	routerSyncAt    time.Time
	routerSyncBusy  bool
	routerSyncEpoch uint64
	routerSyncDone  chan struct{}
}

// routerBlockSyncTTL limits how often dashboard polling asks RouterOS for the
// address list. RouterOS runs one request at a time per user, so refreshing on
// every /api/stats call competes with blocking and makes the dashboard lag.
const routerBlockSyncTTL = 5 * time.Second

func NewDashboardHandler(cfg *config.Config, st *store.Store, mt *mikrotik.Client) *DashboardHandler {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}

	return &DashboardHandler{
		cfg:      cfg,
		store:    st,
		mtClient: mt,
		fileSys:  http.FileServer(http.FS(sub)),
		started:  time.Now(),
	}
}

// Protect wraps the dashboard with token authentication. An empty
// dashboard_token leaves it open, which is why it belongs on a management
// network. A configured token accepts HTTP Basic (any user, token as the
// password) and Authorization: Bearer.
func (h *DashboardHandler) Protect(next http.Handler) http.Handler {
	token := strings.TrimSpace(h.cfg.DashboardToken)
	if token == "" {
		return next
	}
	expected := []byte(token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		provided := ""
		if auth := r.Header.Get("Authorization"); auth != "" {
			if len(auth) > 7 && strings.EqualFold(auth[:7], "bearer ") {
				provided = strings.TrimSpace(auth[7:])
			}
		}
		if provided == "" {
			if _, pass, ok := r.BasicAuth(); ok {
				provided = pass
			}
		}
		if subtle.ConstantTimeCompare([]byte(provided), expected) != 1 {
			w.Header().Set("WWW-Authenticate", `Basic realm="MSuite HoneyPot Dashboard"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *DashboardHandler) RegisterRoutes(mux *http.ServeMux) {
	mux.Handle("/", h.fileSys)
	mux.HandleFunc("/api/health", h.handleHealth)
	mux.HandleFunc("/api/config/summary", h.handleConfigSummary)
	mux.HandleFunc("/api/stats", h.handleStats)
	mux.HandleFunc("/api/events", h.handleEvents)
	mux.HandleFunc("/api/export", h.handleExport)
	mux.HandleFunc("/api/ranges", h.handleRanges)
	mux.HandleFunc("/api/stream", h.handleStream)
	mux.HandleFunc("/api/mikrotik/status", h.handleMikroTikStatus)
	mux.HandleFunc("/api/block", h.handleBlock)
	mux.HandleFunc("/api/unblock", h.handleUnblock)
	mux.HandleFunc("/api/whitelist", h.handleWhitelist)
	mux.HandleFunc("/api/unwhitelist", h.handleUnwhitelist)
	mux.HandleFunc("/api/lan-protection", h.handleLANProtection)
	mux.HandleFunc("/api/ip", h.handleIPDetail)
	mux.HandleFunc("/api/bulk", h.handleBulk)
	mux.HandleFunc("/api/audit", h.handleAudit)
	mux.HandleFunc("/metrics", h.handleMetrics)
	mux.HandleFunc("/api/import-log", h.handleImportLog)
}

func (h *DashboardHandler) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":  "ok",
		"version": "1.5.0",
	})
}

func (h *DashboardHandler) handleConfigSummary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"listen_port":         h.cfg.ListenPort,
		"dashboard_port":      h.cfg.DashboardPort,
		"mikrotik_enabled":    h.cfg.MikroTikEnabled,
		"mikrotik_host":       h.cfg.MikroTikHost,
		"mikrotik_port":       h.cfg.MikroTikPort,
		"mikrotik_use_ssl":    h.cfg.MikroTikUseSSL,
		"mikrotik_list":       h.cfg.MikroTikList,
		"mikrotik_timeout":    h.cfg.MikroTikTimeout,
		"strike_threshold":    h.cfg.StrikeLimit(),
		"strike_window":       h.cfg.StrikeDuration().String(),
		"range_block_min_ips": h.cfg.RangeMinIPs(),
		"range_block_window":  h.cfg.RangeWindow().String(),
		"whitelist_count":     len(h.cfg.WhitelistEntries()),
		"do_not_block_lan":    h.cfg.DoNotBlockLANEnabled(),
		"nginx_auto_import":   h.cfg.NginxAutoImport,
		"nginx_access_log":    h.cfg.NginxAccessLog,
		"nginx_ssh_target":    h.cfg.NginxSSHTarget,
		"auth_enabled":        strings.TrimSpace(h.cfg.DashboardToken) != "",
		"alerting_enabled":    strings.TrimSpace(h.cfg.AlertWebhookURL) != "" || (strings.TrimSpace(h.cfg.AlertTelegramToken) != "" && strings.TrimSpace(h.cfg.AlertTelegramChatID) != ""),
		"trusted_proxy_count": len(h.cfg.TrustedProxies),
		"abuseipdb_enabled":   strings.TrimSpace(h.cfg.AbuseIPDBAPIKey) != "",
	})
}

func (h *DashboardHandler) handleStats(w http.ResponseWriter, r *http.Request) {
	h.startRouterBlocksRefresh(false)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.store.GetStats())
}

// startRouterBlocksRefresh copies the live MikroTik address list into the
// dashboard without blocking the request. At most one refresh runs at a time
// and, unless force is set, at most once per routerBlockSyncTTL. A failed read
// keeps the previous copy so a blip does not blank the list.
func (h *DashboardHandler) startRouterBlocksRefresh(force bool) chan struct{} {
	h.routerSyncMu.Lock()
	defer h.routerSyncMu.Unlock()
	if force {
		h.routerSyncEpoch++
	}
	if h.routerSyncBusy {
		return h.routerSyncDone
	}
	if !force && time.Since(h.routerSyncAt) < routerBlockSyncTTL {
		return nil
	}
	h.routerSyncBusy = true
	h.routerSyncEpoch++
	epoch := h.routerSyncEpoch
	h.routerSyncAt = time.Now()
	done := make(chan struct{})
	h.routerSyncDone = done
	go h.runRouterBlocksRefresh(epoch, done)
	return done
}

func (h *DashboardHandler) runRouterBlocksRefresh(epoch uint64, done chan struct{}) {
	for {
		entries, err := h.mtClient.ListBlocked()
		h.routerSyncMu.Lock()
		if epoch != h.routerSyncEpoch {
			// A forced refresh was requested while this read was in flight.
			// Read again so the cached copy reflects the action that forced it.
			epoch = h.routerSyncEpoch
			h.routerSyncMu.Unlock()
			continue
		}
		h.routerSyncAt = time.Now()
		if err == nil {
			blocks := make([]store.RouterBlock, 0, len(entries))
			for _, entry := range entries {
				if entry.Address == "" {
					continue
				}
				blocks = append(blocks, store.RouterBlock{
					Address: entry.Address,
					Timeout: entry.Timeout,
					Comment: entry.Comment,
				})
			}
			h.store.SetRouterBlocks(blocks)
		}
		h.routerSyncBusy = false
		close(done)
		h.routerSyncMu.Unlock()
		return
	}
}

// refreshRouterBlocks forces a fresh read and waits briefly for it so an action
// response is followed by an up-to-date dashboard list.
func (h *DashboardHandler) refreshRouterBlocks() {
	done := h.startRouterBlocksRefresh(true)
	if done == nil {
		return
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
	}
}

func (h *DashboardHandler) handleRanges(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.store.GetRanges())
}

func (h *DashboardHandler) handleEvents(w http.ResponseWriter, r *http.Request) {
	limitStr := r.URL.Query().Get("limit")
	limit := 50
	if limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.store.GetRecentEvents(limit))
}

func (h *DashboardHandler) handleExport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limit := 1000
	if limitStr := r.URL.Query().Get("limit"); limitStr != "" {
		if l, err := strconv.Atoi(limitStr); err == nil && l > 0 {
			limit = l
		}
	}
	categoryFilter := strings.TrimSpace(r.URL.Query().Get("category"))
	events := h.store.GetRecentEvents(limit)
	if categoryFilter != "" {
		filtered := make([]store.AttackEvent, 0, len(events))
		for _, ev := range events {
			if strings.EqualFold(ev.Category, categoryFilter) {
				filtered = append(filtered, ev)
			}
		}
		events = filtered
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "csv" {
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="msuite-honeypot-events.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{
			"id", "timestamp", "client_ip", "category", "method", "host", "path",
			"user_agent", "blocked", "org", "asn", "country", "cidr", "reason",
		})
		for _, ev := range events {
			_ = cw.Write([]string{
				strconv.FormatInt(ev.ID, 10),
				ev.Timestamp.UTC().Format(time.RFC3339),
				csvSafe(ev.ClientIP),
				csvSafe(ev.Category),
				csvSafe(ev.Method),
				csvSafe(ev.Host),
				csvSafe(ev.Path),
				csvSafe(ev.UserAgent),
				strconv.FormatBool(ev.Blocked),
				csvSafe(ev.Org),
				csvSafe(ev.ASN),
				csvSafe(ev.Country),
				csvSafe(ev.CIDR),
				csvSafe(ev.Reason),
			})
		}
		cw.Flush()
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(events)
}

// csvSafe neutralizes spreadsheet formula injection. Attacker-controlled
// fields (path, user agent, ...) are exported verbatim otherwise, and a cell
// starting with =, +, - or @ runs as a formula when opened in Excel.
func csvSafe(value string) string {
	if value == "" {
		return value
	}
	switch value[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + value
	}
	return value
}

func (h *DashboardHandler) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "Streaming unsupported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	// Clear the server's WriteTimeout for this long-lived SSE stream.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	ch := h.store.Subscribe()
	defer h.store.Unsubscribe(ch)

	_, _ = fmt.Fprint(w, ": connected\n\n")
	flusher.Flush()
	notify := r.Context().Done()
	keepalive := time.NewTicker(25 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-notify:
			return
		case <-keepalive.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
			flusher.Flush()
		case ev := <-ch:
			data, err := json.Marshal(ev)
			if err == nil {
				if _, err := fmt.Fprintf(w, "data: %s\n\n", string(data)); err != nil {
					return
				}
				flusher.Flush()
			}
		}
	}
}

func (h *DashboardHandler) handleMikroTikStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	res, err := h.mtClient.TestConnection()
	resp := map[string]interface{}{
		"host":      h.cfg.MikroTikHost,
		"port":      h.cfg.MikroTikPort,
		"list_name": h.cfg.MikroTikList,
		"timeout":   h.cfg.MikroTikTimeout,
		"connected": err == nil,
	}
	if err != nil {
		resp["error"] = err.Error()
	} else {
		resp["resource"] = res
	}
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *DashboardHandler) handleImportLog(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	reader, err := importBody(w, r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	sum := nginxlog.Summarize(reader, h.cfg.OwnAddresses, h.cfg.ProtectedNets())
	result := nginxlog.Apply(sum, h.mtClient, h.store)
	h.refreshRouterBlocks()
	h.audit(r, "import-log", "", fmt.Sprintf("imported=%d failed=%d", result.Imported, result.Failed))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

func importBody(w http.ResponseWriter, r *http.Request) (io.Reader, error) {
	r.Body = http.MaxBytesReader(w, r.Body, 32<<20)
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			return nil, err
		}
		if f, _, err := r.FormFile("log"); err == nil {
			defer f.Close()
			buf, err := io.ReadAll(io.LimitReader(f, 32<<20))
			if err != nil {
				return nil, err
			}
			return bytes.NewReader(buf), nil
		}
		if text := r.FormValue("text"); strings.TrimSpace(text) != "" {
			return strings.NewReader(text), nil
		}
		return nil, fmt.Errorf("paste a log or upload a file")
	}
	var body struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		return nil, err
	}
	if strings.TrimSpace(body.Text) == "" {
		return nil, fmt.Errorf("paste a log or upload a file")
	}
	return strings.NewReader(body.Text), nil
}

type manualBlockReq struct {
	IP     string `json:"ip"`
	Reason string `json:"reason"`
}

func validTargetIPOrCIDR(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), true
	}
	if _, network, err := net.ParseCIDR(s); err == nil && network != nil {
		return network.String(), true
	}
	return "", false
}

func (h *DashboardHandler) handleBlock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req manualBlockReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ip, ok := validTargetIPOrCIDR(req.IP)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid IP address or CIDR"})
		return
	}

	if protected, why := h.cfg.TargetProtected(ip); protected {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error":     "refused: " + why,
			"protected": true,
			"ip":        ip,
		})
		return
	}

	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		reason = "Manual block from dashboard"
	}

	err := h.mtClient.BlockIP(ip, reason)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	h.refreshRouterBlocks()

	h.audit(r, "block", ip, reason)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status": "blocked",
		"ip":     ip,
		"list":   h.cfg.MikroTikList,
	})
}

func (h *DashboardHandler) handleUnblock(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req manualBlockReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	ip, ok := validTargetIPOrCIDR(req.IP)
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid IP address or CIDR"})
		return
	}

	err := h.mtClient.UnblockIP(ip)
	w.Header().Set("Content-Type", "application/json")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	h.refreshRouterBlocks()

	h.audit(r, "unblock", ip, "")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "unblocked", "ip": ip})
}

func networksOverlap(a, b *net.IPNet) bool {
	if a == nil || b == nil {
		return false
	}
	return a.Contains(b.IP) || b.Contains(a.IP)
}

// unblockRouterEntries removes every address-list entry whose parsed network
// matches fn. It is used when a target is whitelisted or LAN protection is on.
func (h *DashboardHandler) unblockRouterEntries(fn func(network *net.IPNet) bool) ([]string, error) {
	entries, err := h.mtClient.ListBlocked()
	if err != nil {
		return nil, err
	}
	removed := make([]string, 0)
	var firstErr error
	for _, entry := range entries {
		addr := strings.TrimSpace(entry.Address)
		if addr == "" {
			continue
		}
		_, network, err := config.ParseTarget(addr)
		if err != nil || network == nil || !fn(network) {
			continue
		}
		if err := h.mtClient.UnblockIP(addr); err != nil {
			// Keep removing the other matching rows; report the failure after.
			if firstErr == nil {
				firstErr = fmt.Errorf("could not unblock %s: %w", addr, err)
			}
			continue
		}
		removed = append(removed, addr)
	}
	return removed, firstErr
}

func (h *DashboardHandler) handleWhitelist(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodGet {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"do_not_block_lan": h.cfg.DoNotBlockLANEnabled(),
			"lan_subnets":      config.LANSubnets(),
			"entries":          h.cfg.WhitelistEntries(),
		})
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req manualBlockReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ip, ok := validTargetIPOrCIDR(req.IP)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid IP address or CIDR"})
		return
	}

	label, network, err := config.ParseTarget(ip)
	if err != nil || network == nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid IP address or CIDR"})
		return
	}
	entry, added, persistErr := h.cfg.AddWhitelistEntry(label)
	resp := map[string]any{
		"status":    "whitelisted",
		"ip":        entry,
		"added":     added,
		"persisted": h.cfg.SourcePath() != "",
		"entries":   h.cfg.WhitelistEntries(),
	}
	if persistErr != nil {
		resp["persisted"] = false
		resp["warning"] = "whitelisted in memory but could not save config.json: " + persistErr.Error()
	}
	removed, unblockErr := h.unblockRouterEntries(func(candidate *net.IPNet) bool {
		return networksOverlap(candidate, network)
	})
	resp["unblocked"] = removed
	if unblockErr != nil {
		resp["unblock_error"] = unblockErr.Error()
	}
	h.refreshRouterBlocks()
	h.audit(r, "whitelist", entry, fmt.Sprintf("added=%v unblocked=%d", added, len(removed)))
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *DashboardHandler) handleUnwhitelist(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var req manualBlockReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	ip, ok := validTargetIPOrCIDR(req.IP)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid IP address or CIDR"})
		return
	}
	entry, removed, persistErr := h.cfg.RemoveWhitelistEntry(ip)
	resp := map[string]any{
		"status":    "unwhitelisted",
		"ip":        entry,
		"removed":   removed,
		"persisted": h.cfg.SourcePath() != "",
		"entries":   h.cfg.WhitelistEntries(),
	}
	if persistErr != nil {
		resp["persisted"] = false
		resp["warning"] = "removed in memory but could not save config.json: " + persistErr.Error()
	}
	h.audit(r, "unwhitelist", entry, fmt.Sprintf("removed=%v", removed))
	_ = json.NewEncoder(w).Encode(resp)
}

func (h *DashboardHandler) handleLANProtection(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Enabled == nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "enabled boolean is required"})
		return
	}
	enabled := *req.Enabled
	persisted, persistErr := h.cfg.SetDoNotBlockLAN(enabled)
	resp := map[string]any{
		"status":           "updated",
		"do_not_block_lan": h.cfg.DoNotBlockLANEnabled(),
		"persisted":        persisted,
		"removed":          []string{},
	}
	if persistErr != nil {
		resp["warning"] = "updated in memory but could not save config.json: " + persistErr.Error()
	}
	if enabled {
		removed, unblockErr := h.unblockRouterEntries(func(candidate *net.IPNet) bool {
			protected, _ := h.cfg.TargetProtected(candidate.String())
			return protected
		})
		resp["removed"] = removed
		if unblockErr != nil {
			resp["unblock_error"] = unblockErr.Error()
		}
		h.refreshRouterBlocks()
	}
	h.audit(r, "lan-protection", fmt.Sprintf("enabled=%v", enabled), "")
	_ = json.NewEncoder(w).Encode(resp)
}

// audit records one dashboard action in the persisted audit log.
func (h *DashboardHandler) audit(r *http.Request, action, target, detail string) {
	if h.store == nil {
		return
	}
	if len(target) > 200 {
		target = target[:200]
	}
	remote := ""
	if r != nil {
		remote = r.RemoteAddr
		if host, _, err := net.SplitHostPort(remote); err == nil {
			remote = host
		}
	}
	h.store.AddAudit(store.AuditEntry{Action: action, Target: target, Detail: detail, Remote: remote})
}

// handleIPDetail returns everything known about one address or CIDR.
func (h *DashboardHandler) handleIPDetail(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	raw := strings.TrimSpace(r.URL.Query().Get("ip"))
	ip, ok := validTargetIPOrCIDR(raw)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid IP address or CIDR"})
		return
	}
	_, target, err := config.ParseTarget(ip)
	if err != nil || target == nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid IP address or CIDR"})
		return
	}

	all := h.store.SearchEvents(store.EventFilter{IP: ip, Limit: 1 << 20})
	blocks := make([]store.RouterBlock, 0)
	for _, entry := range h.store.GetStats().RouterBlocks {
		if _, network, err := config.ParseTarget(entry.Address); err == nil && network != nil && networksOverlap(network, target) {
			blocks = append(blocks, entry)
		}
	}
	protected, why := h.cfg.TargetProtected(ip)
	resp := map[string]any{
		"ip":               ip,
		"whitelisted":      h.cfg.IsWhitelisted(target.IP),
		"protected":        protected,
		"protected_reason": why,
		"router_blocks":    blocks,
		"total_events":     len(all),
	}
	if len(all) > 0 {
		resp["last_seen"] = all[0].Timestamp
		resp["first_seen"] = all[len(all)-1].Timestamp
	}
	if len(all) > 100 {
		all = all[:100]
	}
	resp["events"] = all
	_ = json.NewEncoder(w).Encode(resp)
}

// handleBulk applies one action to many targets from the dashboard.
func (h *DashboardHandler) handleBulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	var req struct {
		Action string   `json:"action"`
		IPs    []string `json:"ips"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action != "block" && action != "unblock" && action != "whitelist" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "action must be block, unblock or whitelist"})
		return
	}
	seen := map[string]bool{}
	results := make([]map[string]any, 0, len(req.IPs))
	for _, raw := range req.IPs {
		ip, ok := validTargetIPOrCIDR(raw)
		if !ok {
			results = append(results, map[string]any{"ip": strings.TrimSpace(raw), "ok": false, "error": "invalid IP address or CIDR"})
			continue
		}
		if seen[ip] {
			continue
		}
		seen[ip] = true
		res := map[string]any{"ip": ip, "ok": true}
		switch action {
		case "block":
			if protected, why := h.cfg.TargetProtected(ip); protected {
				res["ok"] = false
				res["error"] = why
				break
			}
			if err := h.mtClient.BlockIP(ip, "Bulk block from dashboard"); err != nil {
				res["ok"] = false
				res["error"] = err.Error()
			}
		case "unblock":
			if err := h.mtClient.UnblockIP(ip); err != nil {
				res["ok"] = false
				res["error"] = err.Error()
			}
		case "whitelist":
			entry, added, persistErr := h.cfg.AddWhitelistEntry(ip)
			res["ip"] = entry
			res["added"] = added
			if persistErr != nil {
				res["warning"] = persistErr.Error()
			}
			if _, network, err := config.ParseTarget(ip); err == nil && network != nil {
				removed, unblockErr := h.unblockRouterEntries(func(candidate *net.IPNet) bool {
					return networksOverlap(candidate, network)
				})
				res["unblocked"] = removed
				if unblockErr != nil {
					res["unblock_error"] = unblockErr.Error()
				}
			}
		}
		results = append(results, res)
	}
	h.refreshRouterBlocks()
	h.audit(r, "bulk-"+action, strings.Join(req.IPs, ","), fmt.Sprintf("%d targets", len(seen)))
	_ = json.NewEncoder(w).Encode(map[string]any{
		"action":  action,
		"results": results,
		"entries": h.cfg.WhitelistEntries(),
	})
}

func (h *DashboardHandler) handleAudit(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			limit = n
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(h.store.GetAudit(limit))
}

func metricLabel(value string) string {
	value = strings.ReplaceAll(value, `\`, `\\`)
	value = strings.ReplaceAll(value, `"`, `\"`)
	return strings.ReplaceAll(value, "\n", `\n`)
}

// handleMetrics serves the Prometheus text exposition format.
func (h *DashboardHandler) handleMetrics(w http.ResponseWriter, r *http.Request) {
	stats := h.store.GetStats()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	write := func(format string, args ...any) { fmt.Fprintf(&b, format, args...) }

	write("# HELP msuite_honeypot_attacks_total Attack events recorded.\n")
	write("# TYPE msuite_honeypot_attacks_total counter\n")
	write("msuite_honeypot_attacks_total %d\n", stats.TotalAttacks)
	write("# HELP msuite_honeypot_attacks_last_24h Attack events in the last 24 hours.\n")
	write("# TYPE msuite_honeypot_attacks_last_24h gauge\n")
	write("msuite_honeypot_attacks_last_24h %d\n", stats.AttacksLast24h)
	write("# HELP msuite_honeypot_router_blocks Entries in the MikroTik address list.\n")
	write("# TYPE msuite_honeypot_router_blocks gauge\n")
	write("msuite_honeypot_router_blocks %d\n", stats.BlockedIPsCount)
	write("# HELP msuite_honeypot_whitelist_entries Explicit whitelist entries.\n")
	write("# TYPE msuite_honeypot_whitelist_entries gauge\n")
	write("msuite_honeypot_whitelist_entries %d\n", len(h.cfg.WhitelistEntries()))
	lan := 0
	if h.cfg.DoNotBlockLANEnabled() {
		lan = 1
	}
	write("# HELP msuite_honeypot_do_not_block_lan Whether LAN protection is enabled.\n")
	write("# TYPE msuite_honeypot_do_not_block_lan gauge\n")
	write("msuite_honeypot_do_not_block_lan %d\n", lan)
	write("# HELP msuite_honeypot_uptime_seconds Seconds since the dashboard started.\n")
	write("# TYPE msuite_honeypot_uptime_seconds gauge\n")
	write("msuite_honeypot_uptime_seconds %.0f\n", time.Since(h.started).Seconds())
	write("# HELP msuite_honeypot_build_info Build information.\n")
	write("# TYPE msuite_honeypot_build_info gauge\n")
	write("msuite_honeypot_build_info{version=\"1.5.0\"} 1\n")
	for ip, hits := range stats.TopIPs {
		write("msuite_honeypot_top_source_ip{ip=\"%s\"} %d\n", metricLabel(ip), hits)
	}
	for path, hits := range stats.TopPaths {
		write("msuite_honeypot_top_path{path=\"%s\"} %d\n", metricLabel(path), hits)
	}
	for category, hits := range stats.TopCategories {
		write("msuite_honeypot_category_total{category=\"%s\"} %d\n", metricLabel(category), hits)
	}
	_, _ = w.Write([]byte(b.String()))
}
