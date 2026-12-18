package mikrotik

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/merlinthedev848/msuite-honeypot/internal/config"
)

const (
	// DefaultPort is the RouterOS www service, which serves the HTTP REST API.
	// On this router www listens on 8480 in plaintext. Port 8728 is the binary
	// api service and is not REST. www-ssl is a different port and is not used
	// for 8480. Never enable TLS on the www port.
	DefaultPort = 8480
)

type Client struct {
	cfg         *config.Config
	httpClient  *http.Client
	probeClient *http.Client
	baseURL     string
	cacheLock   sync.RWMutex
	blockedIPs  map[string]time.Time
}

type AddressListEntry struct {
	ID       string `json:".id,omitempty"`
	List     string `json:"list"`
	Address  string `json:"address"`
	Timeout  string `json:"timeout,omitempty"`
	Comment  string `json:"comment,omitempty"`
	Dynamic  string `json:"dynamic,omitempty"`
	Disabled string `json:"disabled,omitempty"`
}

type SystemResource struct {
	Version   string `json:"version"`
	Uptime    string `json:"uptime"`
	Platform  string `json:"platform"`
	Board     string `json:"board"`
	BoardName string `json:"board-name,omitempty"`
	CPU       string `json:"cpu"`
	CPULoad   string `json:"cpu-load"`
}

func NewClient(cfg *config.Config) *Client {
	baseURL := RESTBaseURL(cfg.MikroTikHost, cfg.MikroTikPort, cfg.MikroTikUseSSL)
	tr := &http.Transport{ResponseHeaderTimeout: 5 * time.Second}
	if restUsesTLS(cfg.MikroTikPort, cfg.MikroTikUseSSL) {
		tlsCfg := &tls.Config{
			MinVersion:    tls.VersionTLS10,
			Renegotiation: tls.RenegotiateFreelyAsClient,
			CipherSuites: []uint16{
				tls.TLS_AES_128_GCM_SHA256,
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			},
		}
		if cfg.MikroTikHost != "" && net.ParseIP(cfg.MikroTikHost) == nil {
			tlsCfg.ServerName = cfg.MikroTikHost
		}
		if cfg.MikroTikSkipTLS {
			tlsCfg.InsecureSkipVerify = true
		}
		tr.TLSClientConfig = tlsCfg
	}

	probeTr := &http.Transport{
		ResponseHeaderTimeout: 3 * time.Second,
		DisableKeepAlives:     true,
	}
	if tr.TLSClientConfig != nil {
		probeTr.TLSClientConfig = tr.TLSClientConfig.Clone()
	}
	return &Client{
		cfg: cfg,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   6 * time.Second,
		},
		probeClient: &http.Client{
			Transport: probeTr,
			Timeout:   3 * time.Second,
		},
		baseURL:    baseURL,
		blockedIPs: make(map[string]time.Time),
	}
}

// restUsesTLS reports whether the REST call should use HTTPS.
// Port 8480 is the plaintext www listener. It stays HTTP even when an
// older config.json still has mikrotik_use_ssl set. Port 8728 is the
// binary API, not this REST client.
func restUsesTLS(port int, useSSL bool) bool {
	if port <= 0 {
		port = DefaultPort
	}
	if port == DefaultPort {
		return false
	}
	return useSSL
}

// RESTBaseURL is the RouterOS REST root, default http://host:8480/rest.
func RESTBaseURL(host string, port int, useSSL bool) string {
	if port <= 0 {
		port = DefaultPort
	}
	scheme := "http"
	if restUsesTLS(port, useSSL) {
		scheme = "https"
	}
	return scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port)) + "/rest"
}

// URL is the REST base the client calls. The www port 8480 is always http.
func (c *Client) URL() string {
	return c.baseURL
}

// BlockIP adds an IP to the MikroTik firewall address-list with timeout and comment.
func (c *Client) BlockIP(ip, reason string) error {
	if !c.cfg.MikroTikEnabled || c.cfg.MikroTikHost == "" {
		return nil
	}

	c.cacheLock.RLock()
	lastSeen, exists := c.blockedIPs[ip]
	c.cacheLock.RUnlock()
	if exists && time.Since(lastSeen) < time.Hour {
		return nil
	}

	entry := AddressListEntry{
		List:    c.cfg.MikroTikList,
		Address: ip,
		Timeout: c.cfg.MikroTikTimeout,
		Comment: fmt.Sprintf("MSuite Honeypot: %s (%s)", reason, time.Now().Format("2006-01-02 15:04:05")),
	}
	body, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	// PUT is RouterOS "add". POST is a console command and does not create a
	// row: the menu returns HTTP 200 with an empty list, which is not success.
	resp, respBody, err := c.do(http.MethodPut, "/ip/firewall/address-list", body)
	if err != nil {
		return fmt.Errorf("mikrotik api request failed: %w", err)
	}
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated {
		if err := createdAddressList(respBody, c.cfg.MikroTikList, ip); err != nil {
			return err
		}
		c.remember(ip)
		log.Printf("[MikroTik] Successfully added %s to address-list '%s' (timeout: %s)", ip, c.cfg.MikroTikList, c.cfg.MikroTikTimeout)
		return nil
	}
	if resp.StatusCode >= http.StatusBadRequest && bytes.Contains(bytes.ToLower(respBody), []byte("already have")) {
		c.remember(ip)
		return nil
	}
	msg := strings.TrimSpace(string(respBody))
	if msg == "" {
		msg = "empty response"
	}
	return fmt.Errorf("mikrotik api error (HTTP %d): %s", resp.StatusCode, msg)
}

// createdAddressList accepts only the object RouterOS returns after a PUT add.
// An empty body, an empty list, or an error object is not a created row.
func createdAddressList(body []byte, list, address string) error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[]")) || bytes.Equal(trimmed, []byte("{}")) {
		return fmt.Errorf("mikrotik returned an empty response and did not create %s on list %s", address, list)
	}
	var rec map[string]any
	if err := json.Unmarshal(trimmed, &rec); err != nil {
		return fmt.Errorf("mikrotik did not return the created address-list entry for %s on list %s: %s", address, list, trimmed)
	}
	if _, isErr := rec["error"]; isErr {
		return fmt.Errorf("mikrotik error: %s", trimmed)
	}
	if detail := strField(rec, "detail"); detail != "" {
		return fmt.Errorf("mikrotik error: %s", detail)
	}
	if strField(rec, ".id") == "" || strField(rec, "list") != list || strField(rec, "address") != address {
		return fmt.Errorf("mikrotik did not create %s on list %s: %s", address, list, trimmed)
	}
	return nil
}

// UnblockIP removes an IP from the MikroTik address-list.
func (c *Client) UnblockIP(ip string) error {
	if !c.cfg.MikroTikEnabled || c.cfg.MikroTikHost == "" {
		return nil
	}

	path := fmt.Sprintf("/ip/firewall/address-list?list=%s&address=%s",
		url.QueryEscape(c.cfg.MikroTikList), url.QueryEscape(ip))
	resp, respBody, err := c.do(http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mikrotik api error (HTTP %d): %s", resp.StatusCode, string(respBody))
	}
	entries, err := decodeRecords(respBody)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if addr := strField(entry, "address"); addr != "" && !strings.EqualFold(addr, ip) {
			continue
		}
		id := strField(entry, ".id")
		if id == "" {
			continue
		}
		delResp, delBody, err := c.do(http.MethodDelete, addressListDeletePath(id), nil)
		if err != nil {
			return err
		}
		if delResp.StatusCode != http.StatusOK && delResp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("mikrotik delete error (HTTP %d): %s", delResp.StatusCode, strings.TrimSpace(string(delBody)))
		}
	}

	c.cacheLock.Lock()
	delete(c.blockedIPs, ip)
	c.cacheLock.Unlock()
	return nil
}

// addressListDeletePath builds the RouterOS REST path for an address-list row.
// RouterOS .id values look like "*1A". The asterisk must stay literal: RouterOS
// rejects the percent-encoded "%2A" form with HTTP 400 "missing or invalid
// resource identifier".
func addressListDeletePath(id string) string {
	return "/ip/firewall/address-list/" + strings.ReplaceAll(url.PathEscape(id), "%2A", "*")
}

// ListBlocked fetches the current address-list entries from MikroTik.
func (c *Client) ListBlocked() ([]AddressListEntry, error) {
	if !c.cfg.MikroTikEnabled || c.cfg.MikroTikHost == "" {
		return nil, nil
	}

	path := fmt.Sprintf("/ip/firewall/address-list?list=%s", url.QueryEscape(c.cfg.MikroTikList))
	resp, respBody, err := c.do(http.MethodGet, path, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mikrotik error (HTTP %d): %s", resp.StatusCode, string(respBody))
	}
	records, err := decodeRecords(respBody)
	if err != nil {
		return nil, err
	}
	entries := make([]AddressListEntry, 0, len(records))
	for _, rec := range records {
		entries = append(entries, AddressListEntry{
			ID:       strField(rec, ".id"),
			List:     strField(rec, "list"),
			Address:  strField(rec, "address"),
			Timeout:  strField(rec, "timeout"),
			Comment:  strField(rec, "comment"),
			Dynamic:  strField(rec, "dynamic"),
			Disabled: strField(rec, "disabled"),
		})
	}
	return entries, nil
}

// TestConnection reads the RouterOS REST system resource on the configured
// www port. A fresh connection is used so a stopped www listener cannot stay
// "connected" on a cached socket. Any failure means the dashboard is offline.
func (c *Client) TestConnection() (*SystemResource, error) {
	if !c.cfg.MikroTikEnabled {
		return nil, fmt.Errorf("mikrotik integration is disabled")
	}
	if c.cfg.MikroTikHost == "" {
		return nil, fmt.Errorf("mikrotik host is not configured")
	}

	resp, respBody, err := c.doWith(c.probeClient, http.MethodGet, "/system/resource", nil)
	if err != nil {
		if strings.Contains(err.Error(), "handshake failure") {
			return nil, fmt.Errorf("TLS handshake failed connecting to %s. If your router uses plaintext www on 8480, set 'mikrotik_port': 8480 and 'mikrotik_use_ssl': false in config; if using www-ssl on %d, verify a certificate is assigned (/ip service set www-ssl certificate=router-cert)", c.baseURL, c.cfg.MikroTikPort)
		}
		return nil, fmt.Errorf("www on %s is not answering: %w", c.baseURL, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mikrotik returned HTTP %d: %s", resp.StatusCode, string(respBody))
	}
	rec, err := decodeObject(respBody)
	if err != nil {
		return nil, err
	}
	return resourceFrom(rec), nil
}

func (c *Client) do(method, path string, body []byte) (*http.Response, []byte, error) {
	return c.doWith(c.httpClient, method, path, body)
}

func (c *Client) doWith(client *http.Client, method, path string, body []byte) (*http.Response, []byte, error) {
	if client == nil {
		client = c.httpClient
	}
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, c.baseURL+path, reader)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.SetBasicAuth(c.cfg.MikroTikUser, c.cfg.MikroTikPassword)
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp, nil, err
	}
	return resp, respBody, nil
}

func (c *Client) remember(ip string) {
	now := time.Now()
	c.cacheLock.Lock()
	if len(c.blockedIPs) > 5000 {
		for k, t := range c.blockedIPs {
			if now.Sub(t) >= time.Hour {
				delete(c.blockedIPs, k)
			}
		}
	}
	c.blockedIPs[ip] = now
	c.cacheLock.Unlock()
}

func decodeObject(body []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var rec map[string]any
	if err := dec.Decode(&rec); err != nil {
		return nil, err
	}
	return rec, nil
}

func decodeRecords(body []byte) ([]map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var records []map[string]any
	if err := dec.Decode(&records); err != nil {
		return nil, err
	}
	return records, nil
}

func strField(rec map[string]any, key string) string {
	v, ok := rec[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	case json.Number:
		return t.String()
	case bool:
		if t {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprint(t)
	}
}

func resourceFrom(rec map[string]any) *SystemResource {
	board := strField(rec, "board-name")
	if board == "" {
		board = strField(rec, "board")
	}
	return &SystemResource{
		Version:   strField(rec, "version"),
		Uptime:    strField(rec, "uptime"),
		Platform:  strField(rec, "platform"),
		Board:     board,
		BoardName: board,
		CPU:       strField(rec, "cpu"),
		CPULoad:   strField(rec, "cpu-load"),
	}
}

func (c *Client) usesTLS() bool {
	return strings.HasPrefix(c.baseURL, "https://")
}
