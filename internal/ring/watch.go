package ring

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

type DingEvent struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"` // "ding" or "motion"
	DoorbotID    int64  `json:"doorbot_id"`
	DeviceSlug   string `json:"device"`
	DeviceName   string `json:"name"`
	GateSlug     string `json:"gate,omitempty"`
	SnapshotPath string `json:"snapshot,omitempty"`
	Timestamp    string `json:"ts"`
}

// ActiveDings polls Ring's active dings endpoint and maps them to cached devices.
func ActiveDings(ctx context.Context) ([]DingEvent, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	c := newClient(cfg)
	if err := c.ensureSession(ctx); err != nil {
		return nil, err
	}
	b, code, err := c.doRaw(ctx, http.MethodGet, clientAPIURL+"dings/active?api_version="+apiVersion, nil, false)
	if err != nil {
		return nil, err
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("ring active dings failed (http %d): %s", code, strings.TrimSpace(string(b)))
	}
	var raw []struct {
		ID          json.RawMessage `json:"id"`
		IDStr       string          `json:"id_str"`
		Kind        string          `json:"kind"`
		DoorbotID   int64           `json:"doorbot_id"`
		DoorbotDesc string          `json:"doorbot_description"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}

	cache, _ := LoadCache()
	byID := make(map[int64]Device, len(cache.Devices))
	openersByBase := make(map[string]string)
	for _, d := range cache.Devices {
		byID[d.ID] = d
		if isOpener(d) {
			openersByBase[output.Slug(d.Name)] = d.Slug
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	out := make([]DingEvent, 0, len(raw))
	for _, r := range raw {
		id := strings.TrimSpace(r.IDStr)
		if id == "" {
			id = strings.Trim(strings.TrimSpace(string(r.ID)), `"`)
		}
		if id == "" {
			continue
		}
		name := r.DoorbotDesc
		slug := output.Slug(name)
		if dev, ok := byID[r.DoorbotID]; ok {
			name = dev.Name
			slug = dev.Slug
		}
		ev := DingEvent{
			ID:         id,
			Kind:       r.Kind,
			DoorbotID:  r.DoorbotID,
			DeviceSlug: slug,
			DeviceName: name,
			GateSlug:   openersByBase[output.Slug(name)],
			Timestamp:  now,
		}
		out = append(out, ev)
	}
	return out, nil
}

// FetchSnapshotBytes returns the latest JPEG snapshot bytes for the given camera/doorbell device ID or query.
func FetchSnapshotBytes(ctx context.Context, query string) (Device, []byte, error) {
	cache, c, err := loadOrFetchCache(ctx, false)
	if err != nil {
		return Device{}, nil, err
	}
	dev, err := resolveDevice(filterDevices(cache.Devices, isCamera), query)
	if err != nil {
		return Device{}, nil, err
	}
	if err := c.ensureSession(ctx); err != nil {
		return dev, nil, err
	}
	afterMs := time.Now().Add(-1500 * time.Millisecond).UnixMilli()
	forceURL := fmt.Sprintf("%s%d?after-ms=%d&max-wait-ms=10000&extras=force", snapAPIURL, dev.ID, afterMs)
	b, code, err := c.doRaw(ctx, http.MethodGet, forceURL, nil, false)
	if err != nil || code < 200 || code >= 300 || len(b) < 4 {
		b, code, err = c.doRaw(ctx, http.MethodGet, fmt.Sprintf("%ssnapshots/image/%d", clientAPIURL, dev.ID), nil, false)
		if err != nil {
			return dev, nil, err
		}
		if code < 200 || code >= 300 {
			return dev, nil, fmt.Errorf("ring snapshot failed (http %d): %s", code, strings.TrimSpace(string(b)))
		}
	}
	return dev, b, nil
}

func runWatch(ctx context.Context, args []string, asJSON bool) error {
	interval := 3 * time.Second
	includeMotion := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--interval", "-i":
			if i+1 < len(args) {
				if d, err := time.ParseDuration(args[i+1]); err == nil && d >= time.Second {
					interval = d
				}
				i++
			}
		case "--motion":
			includeMotion = true
		}
	}

	seen := make(map[string]time.Time)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	fmt.Fprintf(os.Stderr, "Watching Ring events every %s (Ctrl-C to stop)...\n", interval)
	for {
		dings, err := ActiveDings(ctx)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ring watch poll error: %v\n", err)
		} else {
			now := time.Now()
			for k, t := range seen {
				if now.Sub(t) > 10*time.Minute {
					delete(seen, k)
				}
			}
			for _, d := range dings {
				if d.Kind != "ding" && !includeMotion {
					continue
				}
				if _, dup := seen[d.ID]; dup {
					continue
				}
				seen[d.ID] = now
				if _, jpg, err := FetchSnapshotBytes(ctx, strconv.FormatInt(d.DoorbotID, 10)); err == nil && len(jpg) > 0 {
					snapDir, _ := config.CacheDir()
					if snapDir == "" {
						snapDir = os.TempDir()
					}
					snapPath := filepath.Join(snapDir, fmt.Sprintf("ring-%s-%s.jpg", output.Slug(d.DeviceSlug), output.Slug(d.ID)))
					if config.WriteFileAtomic(snapPath, jpg, 0o600, 0o700) == nil {
						d.SnapshotPath = snapPath
					}
				}
				if asJSON {
					b, _ := json.Marshal(d)
					fmt.Println(string(b))
				} else {
					fmt.Printf("[%s] %s (%s) snapshot=%s\n", d.Timestamp, d.DeviceName, d.Kind, d.SnapshotPath)
				}
			}
		}

		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}
