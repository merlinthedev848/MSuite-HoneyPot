// Package alert sends throttled notifications about new nullroutes to a
// webhook (Slack/Discord style), or a Telegram chat.
package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/merlinthedev848/msuite-honeypot/internal/store"
)

type Config struct {
	WebhookURL     string
	TelegramToken  string
	TelegramChatID string
	MinInterval    time.Duration
}

type Notifier struct {
	cfg     Config
	client  *http.Client
	mu      sync.Mutex
	last    time.Time
	skipped int
}

// New returns nil when no channel is configured.
func New(cfg Config) *Notifier {
	cfg.WebhookURL = strings.TrimSpace(cfg.WebhookURL)
	cfg.TelegramToken = strings.TrimSpace(cfg.TelegramToken)
	cfg.TelegramChatID = strings.TrimSpace(cfg.TelegramChatID)
	if cfg.WebhookURL == "" && (cfg.TelegramToken == "" || cfg.TelegramChatID == "") {
		return nil
	}
	if cfg.MinInterval <= 0 {
		cfg.MinInterval = time.Minute
	}
	return &Notifier{cfg: cfg, client: &http.Client{Timeout: 6 * time.Second}}
}

// Run consumes events until ctx is done and alerts for each nullroute.
func (n *Notifier) Run(ctx context.Context, events <-chan store.AttackEvent) {
	if n == nil {
		return
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if ev.Blocked && ev.ClientIP != "" {
				n.Notify(ev)
			}
		}
	}
}

// Notify sends one alert when the throttle window has passed. Events inside
// the window are counted and mentioned in the next message.
func (n *Notifier) Notify(ev store.AttackEvent) {
	if n == nil {
		return
	}
	n.mu.Lock()
	if !n.last.IsZero() && time.Since(n.last) < n.cfg.MinInterval {
		n.skipped++
		n.mu.Unlock()
		return
	}
	n.last = time.Now()
	skipped := n.skipped
	n.skipped = 0
	n.mu.Unlock()

	msg := "MSuite HoneyPot nullrouted " + ev.ClientIP
	if ev.Country != "" {
		msg += " (" + ev.Country + ")"
	}
	if ev.Reason != "" {
		msg += ": " + ev.Reason
	}
	if skipped > 0 {
		msg += fmt.Sprintf(" [+%d more blocked in the last interval]", skipped)
	}
	go n.send(msg)
}

func (n *Notifier) send(msg string) {
	if n.cfg.WebhookURL != "" {
		body, err := json.Marshal(map[string]string{"text": msg, "content": msg})
		if err == nil {
			if err := n.post(n.cfg.WebhookURL, "application/json", body); err != nil {
				log.Printf("[Alert] Webhook failed: %v", err)
			}
		}
	}
	if n.cfg.TelegramToken != "" && n.cfg.TelegramChatID != "" {
		endpoint := "https://api.telegram.org/bot" + n.cfg.TelegramToken + "/sendMessage"
		form := url.Values{"chat_id": {n.cfg.TelegramChatID}, "text": {msg}}
		if err := n.post(endpoint, "application/x-www-form-urlencoded", []byte(form.Encode())); err != nil {
			log.Printf("[Alert] Telegram failed: %v", err)
		}
	}
}

func (n *Notifier) post(endpoint, contentType string, body []byte) error {
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", contentType)
	resp, err := n.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	return nil
}
