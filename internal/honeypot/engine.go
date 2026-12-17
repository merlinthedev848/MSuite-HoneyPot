package honeypot

import (
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/merlinthedev848/msuite-honeypot/internal/abuseipdb"
	"github.com/merlinthedev848/msuite-honeypot/internal/attrib"
	"github.com/merlinthedev848/msuite-honeypot/internal/config"
	"github.com/merlinthedev848/msuite-honeypot/internal/mikrotik"
	"github.com/merlinthedev848/msuite-honeypot/internal/store"
)

type ipBlocker interface {
	BlockIP(ip, reason string) error
}

type ipReporter interface {
	Report(ip string)
}

type Engine struct {
	cfg      *config.Config
	mtClient ipBlocker
	store    *store.Store
	attrib   *attrib.Cache
	lookup   func(string) attrib.Info
	report   ipReporter
	strikeMu sync.Mutex
	strikes  map[string][]time.Time
}

func NewEngine(cfg *config.Config, mt *mikrotik.Client, st *store.Store, names *attrib.Cache) *Engine {
	if names == nil {
		names = attrib.NewCache()
	}
	e := &Engine{
		cfg:      cfg,
		mtClient: mt,
		store:    st,
		attrib:   names,
		strikes:  make(map[string][]time.Time),
	}
	e.lookup = func(ip string) attrib.Info {
		if e.attrib == nil {
			return attrib.Info{}
		}
		return e.attrib.Lookup(ip)
	}
	if cfg != nil {
		if rep := abuseipdb.New(cfg.AbuseIPDBAPIKey, st); rep != nil {
			e.report = rep
		}
	}
	return e
}

// ExtractClientIP extracts the real external client IP from reverse proxy headers
// only when the direct peer (RemoteAddr) is a configured trusted proxy.
func (e *Engine) ExtractClientIP(r *http.Request) string {
	remoteIP := remoteAddrIP(r.RemoteAddr)
	if e.isTrustedProxy(remoteIP) {
		// 1. CF-Connecting-IP (if Cloudflare proxy)
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if ip := net.ParseIP(cf); ip != nil {
				return cf
			}
		}

		// 2. X-Real-IP
		if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); xr != "" {
			if ip := net.ParseIP(xr); ip != nil {
				return xr
			}
		}

		// 3. X-Forwarded-For (can be comma-separated: client, proxy1, proxy2)
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// Walk from the right: the nearest hop is the only entry our
			// trusted proxy actually saw. Leftmost values are client-supplied
			// and can be spoofed to frame another address.
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				ip := net.ParseIP(strings.TrimSpace(parts[i]))
				if ip == nil || e.isTrustedProxy(ip) {
					continue
				}
				return ip.String()
			}
			// All hops were trusted proxies or unparseable: keep the first
			// valid address so the event is still attributed to something.
			for _, p := range parts {
				if ip := net.ParseIP(strings.TrimSpace(p)); ip != nil {
					return ip.String()
				}
			}
		}
	}

	// 4. RemoteAddr
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

func remoteAddrIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
}

func (e *Engine) isTrustedProxy(ip net.IP) bool {
	if ip == nil || e.cfg == nil {
		return false
	}
	for _, netw := range e.cfg.ParsedProxies {
		if netw != nil && netw.Contains(ip) {
			return true
		}
	}
	return false
}

// RequestedHost is the HTTP Host header: the name the scanner requested.
// A missing or blank header falls back to the IP address this connection
// arrived on. The caller still records the hit when both are empty.
func RequestedHost(r *http.Request) string {
	if r == nil {
		return ""
	}
	if host := strings.TrimSpace(r.Host); host != "" {
		return host
	}
	addr, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	return connectionIP(addr)
}

func connectionIP(addr net.Addr) string {
	if addr == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		host = addr.String()
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	clientIP := e.ExtractClientIP(r)
	parsedIP := net.ParseIP(clientIP)

	// Read up to 4KB of payload
	var payload string
	if r.Body != nil {
		bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		payload = string(bodyBytes)
	}

	// Collect headers
	hdrs := make(map[string]string)
	for k, v := range r.Header {
		if len(v) > 0 {
			hdrs[k] = v[0]
		}
	}

	path := r.URL.Path
	method := r.Method
	host := RequestedHost(r)
	ua := r.UserAgent()

	isWhitelisted := e.cfg.IsWhitelisted(parsedIP)
	isACME := isACMEChallenge(path)
	isExploit := isHardExploit(path)

	var blocked bool
	reason := fmt.Sprintf("%s %s (Host: %s)", method, path, host)

	if isACME {
		reason = fmt.Sprintf("ACME Safe-Pass: %s %s (Host: %s)", method, path, host)
		log.Printf("[ACME Safe] %s requested %s %s - never nullrouted", clientIP, method, path)
	} else if !isWhitelisted && clientIP != "" && parsedIP != nil && e.mtClient != nil {
		shouldBlock := isExploit
		if !shouldBlock {
			count, limit := e.recordStrike(clientIP)
			if count >= limit {
				shouldBlock = true
				reason = fmt.Sprintf("Strike %d/%d: %s %s (Host: %s)", count, limit, method, path, host)
			} else {
				reason = fmt.Sprintf("Strike %d/%d: %s %s (Host: %s)", count, limit, method, path, host)
			}
		} else {
			reason = fmt.Sprintf("Exploit Probe: %s %s (Host: %s)", method, path, host)
		}

		if shouldBlock {
			// The single address is nullrouted immediately. A prefix is considered
			// only after the WHOIS lookup, and only once several addresses qualify.
			err := e.mtClient.BlockIP(clientIP, reason)
			if err != nil {
				log.Printf("[MikroTik Error] Could not block %s: %v", clientIP, err)
				blocked = false
			} else {
				blocked = true
			}
		}
	} else if isWhitelisted {
		log.Printf("[Whitelisted] %s requested %s %s - ignored for ban", clientIP, method, path)
	}

	// Attribution is best-effort and runs after the nullroute attempt.
	// A DNS or WHOIS failure leaves the owner blank and still records the hit.
	var owner, ptrName, org, netName, country, cidr, asn string
	if parsedIP != nil && e.lookup != nil {
		info := e.lookup(clientIP)
		owner = info.Owner()
		ptrName = info.PTR
		org = info.Org
		netName = info.NetName
		country = info.Country
		cidr = info.CIDR
		asn = info.ASN
	}

	// Save attack event to store
	category := ClassifyProbe(method, path, payload)
	if e.store != nil {
		e.store.AddEvent(store.AttackEvent{
			Timestamp: time.Now(),
			ClientIP:  clientIP,
			Method:    method,
			Host:      host,
			Path:      path,
			Query:     r.URL.RawQuery,
			UserAgent: ua,
			Headers:   hdrs,
			Payload:   payload,
			Blocked:   blocked,
			Reason:    reason,
			Category:  category,
			Owner:     owner,
			PTR:       ptrName,
			Org:       org,
			NetName:   netName,
			Country:   country,
			CIDR:      cidr,
			ASN:       asn,
		})
	}

	e.considerPrefix(cidr, isWhitelisted)
	if e.report != nil && !isWhitelisted && !isACME && blocked && parsedIP != nil && clientIP != "" {
		ip := clientIP
		go e.report.Report(ip)
	}

	// Tarpit delay if configured
	if e.cfg != nil && e.cfg.TarpitDelay > 0 {
		time.Sleep(e.cfg.TarpitDelay)
	}

	// Serve Decoy Responses based on path
	p := strings.ToLower(path)
	switch {
	case strings.Contains(p, "wp-login") || strings.Contains(p, "wp-admin"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(FakeWordPressLogin))

	case strings.HasSuffix(p, ".env") || strings.Contains(p, "/.env"):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(FakeEnv))

	case strings.Contains(p, ".git/config"):
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(FakeGitConfig))

	case strings.Contains(p, "phpmyadmin") || strings.Contains(p, "pma"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<!DOCTYPE html><html><head><title>phpMyAdmin</title></head><body><h1>phpMyAdmin</h1><p>Access Denied: Session expired.</p></body></html>`))

	case p == "/" || p == "/index.html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(FakeNginxWelcome))

	default:
		// Default realistic 404
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(fmt.Sprintf(`<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>nginx</center></body></html>`)))
	}
}

var hardExploitTokens = []string{
	".env", ".git", ".svn", ".aws", ".docker", ".vscode", ".htaccess", ".htpasswd",
	"wp-login", "wp-admin", "wp-config", "xmlrpc.php",
	"phpmyadmin", "/pma", "boaform", "setup.cgi", "hnap1",
	"actuator", "/solr", "cgi-bin", "phpunit", "eval-stdin",
	"shell.php", "etc/passwd", "/../", "%00", "thinkphp",
	"invokefunction", "autodiscover", "/telescope", "/debug/default",
}

func isACMEChallenge(path string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(path)), "/.well-known/acme-challenge/")
}

func isHardExploit(path string) bool {
	p := strings.ToLower(path)
	for _, tok := range hardExploitTokens {
		if strings.Contains(p, tok) {
			return true
		}
	}
	return false
}

func (e *Engine) recordStrike(ip string) (int, int) {
	limit := 3
	window := 60 * time.Second
	if e.cfg != nil {
		limit = e.cfg.StrikeLimit()
		window = e.cfg.StrikeDuration()
	}
	now := time.Now()
	cutoff := now.Add(-window)

	e.strikeMu.Lock()
	defer e.strikeMu.Unlock()
	if e.strikes == nil {
		e.strikes = make(map[string][]time.Time)
	}
	if len(e.strikes) > 4096 {
		for k, times := range e.strikes {
			if len(times) == 0 || times[len(times)-1].Before(cutoff) {
				delete(e.strikes, k)
			}
		}
	}
	recent := e.strikes[ip][:0]
	for _, ts := range e.strikes[ip] {
		if !ts.Before(cutoff) {
			recent = append(recent, ts)
		}
	}
	recent = append(recent, now)
	e.strikes[ip] = recent
	return len(recent), limit
}
