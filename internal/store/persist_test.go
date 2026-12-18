package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAttackFeedSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	st := NewStore(10)
	if err := st.Load(path); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 11, 16, 13, 0, 0, 0, time.UTC)
	st.AddEvent(AttackEvent{
		Timestamp: when,
		ClientIP:  "203.0.113.10",
		Host:      "wp.example",
		Path:      "/wp-login.php",
		CIDR:      "203.0.113.0/24",
		Org:       "Example Net",
	})
	st.MarkReported("203.0.113.10")
	st.Flush()

	again := NewStore(10)
	if err := again.Load(path); err != nil {
		t.Fatal(err)
	}
	events := again.GetRecentEvents(10)
	if len(events) != 1 || events[0].ClientIP != "203.0.113.10" || events[0].Host != "wp.example" || events[0].Path != "/wp-login.php" {
		t.Fatalf("reloaded events = %+v", events)
	}
	ranges := again.GetRanges()
	if len(ranges) != 1 || ranges[0].CIDR != "203.0.113.0/24" || ranges[0].LatestHost != "wp.example" {
		t.Fatalf("reloaded ranges = %+v", ranges)
	}
	if !again.HasReported("203.0.113.10") {
		t.Fatal("reported address was forgotten")
	}
	if again.DistinctIPsSince("203.0.113.0/24", when.Add(-time.Minute)) != 1 {
		t.Fatal("reloaded feed did not count the address")
	}
}

func TestAddEventDebouncesSnapshotsAndFlushWritesNow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	st := NewStore(100)
	st.SetStatePath(path)

	for i := 0; i < 20; i++ {
		st.AddEvent(AttackEvent{ClientIP: "203.0.113.10", Path: "/.env"})
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("AddEvent wrote state synchronously, stat err = %v", err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		again := NewStore(100)
		if err := again.Load(path); err == nil && len(again.GetRecentEvents(100)) == 20 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("debounced snapshot was not written")
		}
		time.Sleep(20 * time.Millisecond)
	}

	st.AddEvent(AttackEvent{ClientIP: "203.0.113.11", Path: "/wp-login.php"})
	st.Flush()
	again := NewStore(100)
	if err := again.Load(path); err != nil {
		t.Fatal(err)
	}
	if events := again.GetRecentEvents(100); len(events) != 21 || events[0].ClientIP != "203.0.113.11" {
		t.Fatalf("state after Flush has %d events, newest = %+v", len(events), events[0])
	}
}

func TestOlderSnapshotCannotOverwriteNewerState(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")
	st := NewStore(10)
	st.SetStatePath(path)

	newer := snapshot{
		Events: []AttackEvent{{ID: 2, ClientIP: "203.0.113.2"}},
		seq:    2,
	}
	older := snapshot{
		Events: []AttackEvent{{ID: 1, ClientIP: "203.0.113.1"}},
		seq:    1,
	}
	st.writeSnapshot(newer)
	st.writeSnapshot(older)

	again := NewStore(10)
	if err := again.Load(path); err != nil {
		t.Fatal(err)
	}
	events := again.GetRecentEvents(10)
	if len(events) != 1 || events[0].ClientIP != "203.0.113.2" {
		t.Fatalf("state after stale write = %+v, want only the newer event", events)
	}
}
