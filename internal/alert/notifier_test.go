package alert

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/merlinthedev848/msuite-honeypot/internal/store"
)

func TestNoChannelsStaysOff(t *testing.T) {
	if New(Config{}) != nil {
		t.Fatal("no channel must not create a notifier")
	}
	var n *Notifier
	n.Notify(store.AttackEvent{ClientIP: "203.0.113.10", Blocked: true})
}

func TestNotifyThrottlesAndPostsWebhook(t *testing.T) {
	var mu sync.Mutex
	var messages []string
	done := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("unexpected request %s %s", r.Method, r.Header.Get("Content-Type"))
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode: %v", err)
		}
		mu.Lock()
		messages = append(messages, body["text"])
		mu.Unlock()
		done <- struct{}{}
	}))
	defer srv.Close()

	n := New(Config{WebhookURL: srv.URL, MinInterval: 40 * time.Millisecond})
	n.Notify(store.AttackEvent{ClientIP: "203.0.113.10", Blocked: true, Reason: "Exploit Probe"})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("first alert was not sent")
	}

	// Inside the window: suppressed.
	n.Notify(store.AttackEvent{ClientIP: "203.0.113.11", Blocked: true})
	select {
	case <-done:
		t.Fatal("alert inside the throttle window must not be sent")
	case <-time.After(80 * time.Millisecond):
	}

	// After the window: sent and mentions the suppressed event.
	time.Sleep(50 * time.Millisecond)
	n.Notify(store.AttackEvent{ClientIP: "203.0.113.12", Blocked: true})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("second alert was not sent")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(messages) != 2 {
		t.Fatalf("messages = %v", messages)
	}
	if messages[1] != "MSuite HoneyPot nullrouted 203.0.113.12 [+1 more blocked in the last interval]" {
		t.Fatalf("second message = %q", messages[1])
	}
}
