package store

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"time"
)

// snapshotDebounce is how long bursts of events are coalesced before the
// attack feed is rewritten. Writing the whole feed on every single request
// stalls the honeypot under a scan flood.
const snapshotDebounce = 500 * time.Millisecond

type snapshot struct {
	Events   []AttackEvent `json:"events"`
	Reported []string      `json:"abuseipdb_reported,omitempty"`
	Audit    []AuditEntry  `json:"audit,omitempty"`
	seq      uint64
}

// SetStatePath enables saving the attack feed. An empty path keeps it in memory only.
func (s *Store) SetStatePath(path string) {
	s.saveMu.Lock()
	s.statePath = path
	s.saveMu.Unlock()
}

// Load reads a previously saved attack feed. A missing file is not an error.
// The MikroTik address list is not stored here.
func (s *Store) Load(path string) error {
	s.SetStatePath(path)
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var snap snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}
	s.lock.Lock()
	defer s.lock.Unlock()
	s.events = nil
	s.uniqueIPs = make(map[string]int64)
	s.pathStats = make(map[string]int64)
	s.uaStats = make(map[string]int64)
	s.categoryStats = make(map[string]int64)
	s.countryStats = make(map[string]int64)
	s.ranges = make(map[string]*rangeAccum)
	s.reported = make(map[string]struct{})
	s.audit = nil
	s.nextID = 0
	events := snap.Events
	if s.maxEvents > 0 && len(events) > s.maxEvents {
		events = events[len(events)-s.maxEvents:]
	}
	for _, ev := range events {
		if ev.ID > s.nextID {
			s.nextID = ev.ID
		}
		s.uniqueIPs[ev.ClientIP]++
		s.pathStats[ev.Path]++
		if ev.UserAgent != "" {
			s.uaStats[ev.UserAgent]++
		}
		if ev.Category != "" {
			s.categoryStats[ev.Category]++
		}
		if ev.Country != "" {
			s.countryStats[ev.Country]++
		}
		s.events = append(s.events, ev)
		s.noteRange(ev)
	}
	for _, ip := range snap.Reported {
		if ip != "" {
			s.reported[ip] = struct{}{}
		}
	}
	s.audit = snap.Audit
	if len(s.audit) > maxAuditEntries {
		s.audit = s.audit[len(s.audit)-maxAuditEntries:]
	}
	return nil
}

func (s *Store) snapshotLocked() snapshot {
	events := make([]AttackEvent, len(s.events))
	copy(events, s.events)
	reported := make([]string, 0, len(s.reported))
	for ip := range s.reported {
		reported = append(reported, ip)
	}
	audit := make([]AuditEntry, len(s.audit))
	copy(audit, s.audit)
	return snapshot{Events: events, Reported: reported, Audit: audit}
}

// scheduleSnapshot coalesces bursts of events into one debounced state write.
func (s *Store) scheduleSnapshot() {
	s.saveMu.Lock()
	if s.statePath != "" && s.flushTimer == nil {
		s.flushTimer = time.AfterFunc(snapshotDebounce, s.flushSnapshot)
	}
	s.saveMu.Unlock()
}

func (s *Store) flushSnapshot() {
	s.saveMu.Lock()
	s.flushTimer = nil
	s.saveMu.Unlock()

	s.lock.Lock()
	s.snapSeq++
	snap := s.snapshotLocked()
	snap.seq = s.snapSeq
	s.lock.Unlock()
	s.writeSnapshot(snap)
}

// Flush writes the attack feed immediately and cancels a pending debounced save.
// Call it during shutdown so the newest events are not lost.
func (s *Store) Flush() {
	s.saveMu.Lock()
	if s.flushTimer != nil {
		s.flushTimer.Stop()
		s.flushTimer = nil
	}
	hasState := s.statePath != ""
	s.saveMu.Unlock()
	if !hasState {
		return
	}
	s.lock.Lock()
	s.snapSeq++
	snap := s.snapshotLocked()
	snap.seq = s.snapSeq
	s.lock.Unlock()
	s.writeSnapshot(snap)
}

func (s *Store) writeSnapshot(snap snapshot) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	if s.statePath == "" {
		return
	}
	// Two writers can race after releasing s.lock. Never let an older snapshot
	// overwrite a newer one that already reached disk.
	if snap.seq != 0 && snap.seq <= s.writtenSeq {
		return
	}
	if err := writeSnapshotFile(s.statePath, snap); err != nil {
		log.Printf("[State] Could not save attack feed: %v", err)
		return
	}
	s.writtenSeq = snap.seq
}

func writeSnapshotFile(path string, snap snapshot) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
