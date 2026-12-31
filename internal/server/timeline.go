package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dhh/hctl/internal/config"
)

const (
	maxTimelineEvents = 100
	maxTimelineAge    = 72 * time.Hour
)

type TimelineEntry struct {
	ID       string `json:"id"`
	Source   string `json:"source"`
	Kind     string `json:"kind"`
	Device   string `json:"device"`
	Name     string `json:"name,omitempty"`
	Message  string `json:"message,omitempty"`
	HasImage bool   `json:"has_image"`
	TS       string `json:"ts"`
}

// Timeline persists recent camera/doorbell/automation events and JPEGs in a rolling local ring buffer.
type Timeline struct {
	dir        string
	eventsPath string
	mu         sync.RWMutex
	entries    []TimelineEntry
}

func NewTimeline(dir string) (*Timeline, error) {
	if dir == "" {
		cfgDir, err := config.ConfigDir()
		if err != nil {
			return nil, err
		}
		dir = filepath.Join(cfgDir, "timeline")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	t := &Timeline{
		dir:        dir,
		eventsPath: filepath.Join(dir, "events.json"),
	}
	t.load()
	return t, nil
}

func sanitizeTimelineID(id string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	s := b.String()
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

func (t *Timeline) load() {
	b, err := os.ReadFile(t.eventsPath)
	if err != nil {
		return
	}
	var list []TimelineEntry
	if json.Unmarshal(b, &list) == nil {
		t.entries = list
	}
}

func (t *Timeline) saveLocked() {
	b, err := json.MarshalIndent(t.entries, "", "  ")
	if err != nil {
		return
	}
	_ = config.WriteFileAtomic(t.eventsPath, append(b, '\n'), 0o600, 0o700)
}

func (t *Timeline) Record(ev HouseEvent, jpg []byte) {
	if t == nil || ev.ID == "" {
		return
	}
	safeID := sanitizeTimelineID(ev.ID)
	if safeID == "" {
		return
	}
	hasImg := len(jpg) > 0
	if hasImg {
		_ = config.WriteFileAtomic(filepath.Join(t.dir, safeID+".jpg"), jpg, 0o600, 0o700)
	}
	ts := ev.Timestamp
	if ts == "" {
		ts = time.Now().UTC().Format(time.RFC3339)
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	updated := false
	for i := range t.entries {
		if t.entries[i].ID == safeID {
			if hasImg {
				t.entries[i].HasImage = true
			}
			if ev.Message != "" {
				t.entries[i].Message = ev.Message
			}
			updated = true
			break
		}
	}
	if !updated {
		t.entries = append([]TimelineEntry{{
			ID:       safeID,
			Source:   ev.Source,
			Kind:     ev.Kind,
			Device:   ev.Device,
			Name:     ev.Name,
			Message:  ev.Message,
			HasImage: hasImg,
			TS:       ts,
		}}, t.entries...)
	}

	// Prune old or excess entries and clean up orphaned JPEGs.
	cutoff := time.Now().Add(-maxTimelineAge)
	kept := t.entries[:0]
	for _, e := range t.entries {
		if len(kept) >= maxTimelineEvents {
			if e.HasImage {
				_ = os.Remove(filepath.Join(t.dir, e.ID+".jpg"))
			}
			continue
		}
		if parsed, err := time.Parse(time.RFC3339, e.TS); err == nil && parsed.Before(cutoff) {
			if e.HasImage {
				_ = os.Remove(filepath.Join(t.dir, e.ID+".jpg"))
			}
			continue
		}
		kept = append(kept, e)
	}
	t.entries = kept
	t.saveLocked()
}

func (t *Timeline) List(limit int) []TimelineEntry {
	if t == nil {
		return []TimelineEntry{}
	}
	if limit <= 0 || limit > maxTimelineEvents {
		limit = 40
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	n := len(t.entries)
	if n > limit {
		n = limit
	}
	out := make([]TimelineEntry, n)
	copy(out, t.entries[:n])
	return out
}

func (t *Timeline) ReadImage(id string) ([]byte, bool) {
	if t == nil {
		return nil, false
	}
	safeID := sanitizeTimelineID(filepath.Base(id))
	if safeID == "" {
		return nil, false
	}
	b, err := os.ReadFile(filepath.Join(t.dir, safeID+".jpg"))
	if err != nil || len(b) == 0 {
		return nil, false
	}
	return b, true
}
