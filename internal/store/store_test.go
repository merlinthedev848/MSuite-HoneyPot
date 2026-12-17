package store

import (
	"testing"
	"time"
)

func TestRouterBlocksRemainWithoutAttackLog(t *testing.T) {
	st := NewStore(10)
	if st.GetStats().BlockedIPsCount != 0 {
		t.Fatal("fresh store should not invent nullroutes")
	}
	st.SetRouterBlocks([]RouterBlock{
		{Address: "20.87.218.237", Timeout: "6d23h", Comment: "MSuite Honeypot"},
		{Address: "203.0.113.10", Timeout: "7d"},
	})
	stats := st.GetStats()
	if stats.TotalAttacks != 0 {
		t.Fatalf("attack log = %d, want 0 after a restart", stats.TotalAttacks)
	}
	if stats.BlockedIPsCount != 2 || len(stats.RouterBlocks) != 2 {
		t.Fatalf("stats = %+v", stats)
	}
	if stats.RouterBlocks[0].Address != "20.87.218.237" {
		t.Fatalf("first block = %+v", stats.RouterBlocks[0])
	}
	stats.RouterBlocks[0].Address = "changed"
	if st.GetStats().RouterBlocks[0].Address != "20.87.218.237" {
		t.Fatal("stats leaked the store slice")
	}
}

func TestRangesGroupByWHOISPrefix(t *testing.T) {
	st := NewStore(10)
	base := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	st.AddEvent(AttackEvent{
		Timestamp: base,
		ClientIP:  "203.0.113.10",
		Host:      "old.example",
		Path:      "/.env",
		Org:       "Example Net",
		Owner:     "Example Net",
		Country:   "US",
		CIDR:      "203.0.113.0/24",
		ASN:       "AS64496",
	})
	st.AddEvent(AttackEvent{
		Timestamp: base.Add(time.Minute),
		ClientIP:  "203.0.113.11",
		Host:      "wp.example",
		Path:      "/wp-login.php",
		Org:       "Example Net",
		CIDR:      "203.0.113.0/24",
		ASN:       "AS64496",
	})
	st.AddEvent(AttackEvent{
		Timestamp: base.Add(2 * time.Minute),
		ClientIP:  "198.51.100.8",
		Path:      "/",
		Owner:     "",
	})

	ranges := st.GetRanges()
	if len(ranges) != 1 {
		t.Fatalf("ranges = %d, want 1 (the hit without a prefix is not a range)", len(ranges))
	}
	got := ranges[0]
	if got.CIDR != "203.0.113.0/24" || got.Org != "Example Net" || got.ASN != "AS64496" {
		t.Fatalf("range = %+v", got)
	}
	if got.Hits != 2 || got.IPCount != 2 {
		t.Fatalf("hits=%d ips=%d", got.Hits, got.IPCount)
	}
	if got.LatestHost != "wp.example" || got.LatestPath != "/wp-login.php" {
		t.Fatalf("latest host = %q path = %q", got.LatestHost, got.LatestPath)
	}
	if len(st.GetRecentEvents(10)) != 3 {
		t.Fatal("a hit with no host and no prefix must stay in the log")
	}
}

func TestSearchEventsAuditAndAnalytics(t *testing.T) {
	st := NewStore(10)
	now := time.Now()
	st.AddEvent(AttackEvent{Timestamp: now.Add(-2 * time.Hour), ClientIP: "203.0.113.10", Path: "/wp-login.php", Category: "wordpress_probe", Country: "US", Blocked: true, CIDR: "203.0.113.0/24"})
	st.AddEvent(AttackEvent{Timestamp: now, ClientIP: "198.51.100.7", Path: "/.env", Category: "env_secret_probe", Country: "NL", Blocked: false})

	exact := st.SearchEvents(EventFilter{IP: "203.0.113.10"})
	if len(exact) != 1 || exact[0].ClientIP != "203.0.113.10" {
		t.Fatalf("exact IP search = %+v", exact)
	}
	if got := st.SearchEvents(EventFilter{IP: "203.0.113.0/24"}); len(got) != 1 {
		t.Fatalf("CIDR search = %+v", got)
	}
	if got := st.SearchEvents(EventFilter{Query: "wp-login"}); len(got) != 1 || got[0].Path != "/wp-login.php" {
		t.Fatalf("text search = %+v", got)
	}
	if got := st.SearchEvents(EventFilter{Action: "blocked"}); len(got) != 1 || !got[0].Blocked {
		t.Fatalf("blocked search = %+v", got)
	}
	if got := st.SearchEvents(EventFilter{Category: "env_secret_probe"}); len(got) != 1 || got[0].ClientIP != "198.51.100.7" {
		t.Fatalf("category search = %+v", got)
	}

	st.AddAudit(AuditEntry{Action: "whitelist", Target: "203.0.113.0/24", Remote: "10.0.0.5"})
	st.AddAudit(AuditEntry{Action: "block", Target: "198.51.100.7"})
	audit := st.GetAudit(10)
	if len(audit) != 2 || audit[0].Action != "block" || audit[1].Remote != "10.0.0.5" {
		t.Fatalf("audit = %+v", audit)
	}

	stats := st.GetStats()
	if stats.TopCountries["US"] != 1 || stats.TopCountries["NL"] != 1 {
		t.Fatalf("countries = %v", stats.TopCountries)
	}
	var timeline int64
	for _, bucket := range stats.Timeline {
		timeline += bucket.Count
	}
	if timeline != 2 || stats.AttacksLast24h != 2 {
		t.Fatalf("timeline = %+v last24 = %d", stats.Timeline, stats.AttacksLast24h)
	}
}
