package ring

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const (
	oauthURL      = "https://oauth.ring.com/oauth/token"
	clientAPIURL  = "https://api.ring.com/clients_api/"
	deviceAPIURL  = "https://api.ring.com/devices/v1/"
	commandAPIURL = "https://api.ring.com/commands/v1/"
	appAPIURL     = "https://prd-api-us.prd.rings.solutions/api/v1/"
	snapAPIURL    = "https://app-snaps.ring.com/snapshots/next/"
	oauthClientID = "ring_official_android"
	userAgent     = "android:com.ringapp"
	apiVersion    = "11"
	cacheFile     = "ring-devices.json"
)

type Config struct {
	Email        string `json:"email,omitempty"`
	HardwareID   string `json:"hardware_id"`
	RefreshToken string `json:"refresh_token,omitempty"`
	AccessToken  string `json:"access_token,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
}

type Device struct {
	ID         int64  `json:"id"`
	Slug       string `json:"slug"`
	Name       string `json:"name"`
	Category   string `json:"category"` // doorbell, camera, chime, intercom
	Kind       string `json:"kind,omitempty"`
	LocationID string `json:"location_id,omitempty"`
	Battery    string `json:"battery,omitempty"`
	HasLight   bool   `json:"has_light,omitempty"`
	HasSiren   bool   `json:"has_siren,omitempty"`
	LightOn    bool   `json:"light_on,omitempty"`
	SirenOn    bool   `json:"siren_on,omitempty"`
}

type Location struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
	Mode string `json:"mode,omitempty"`
}

type Cache struct {
	Devices   []Device   `json:"devices,omitempty"`
	Locations []Location `json:"locations,omitempty"`
}

type HistoryEvent struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	CreatedAt string `json:"created_at"`
	Answered  bool   `json:"answered,omitempty"`
}

func IsConfigured() bool {
	return config.Exists("ring") || os.Getenv("RING_REFRESH_TOKEN") != ""
}

func LoadConfig() (Config, error) {
	var cfg Config
	_ = config.Load("ring", &cfg)
	// Only fall back to RING_REFRESH_TOKEN when no persisted token exists,
	// because Ring rotates refresh tokens on every refresh.
	if cfg.RefreshToken == "" {
		cfg.RefreshToken = os.Getenv("RING_REFRESH_TOKEN")
	}
	if cfg.HardwareID == "" {
		cfg.HardwareID = config.NewUUID()
	}
	return cfg, nil
}

func LoadCache() (Cache, error) {
	var c Cache
	err := config.LoadCacheJSON(cacheFile, &c)
	return c, err
}

type client struct {
	cfg        Config
	http       *http.Client
	hasSession bool
}

func newClient(cfg Config) *client {
	if cfg.HardwareID == "" {
		cfg.HardwareID = config.NewUUID()
	}
	return &client{
		cfg:  cfg,
		http: &http.Client{Timeout: 20 * time.Second},
	}
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
	TokenType    string `json:"token_type"`
	// 2FA fields on HTTP 412
	TSVState string `json:"tsv_state"`
	Phone    string `json:"phone"`
	Prompt   string `json:"prompt"`
	Error    string `json:"error"`
	ErrDesc  string `json:"error_description"`
}

type errRequires2FA struct {
	Prompt string
	Phone  string
	State  string
}

func (e *errRequires2FA) Error() string {
	if e.Prompt != "" {
		return e.Prompt
	}
	if e.Phone != "" {
		return fmt.Sprintf("2FA code sent to %s", e.Phone)
	}
	return "2FA verification required"
}

func (c *client) oauthRequest(ctx context.Context, grant map[string]string, twoFACode string) error {
	payload := map[string]string{
		"client_id": oauthClientID,
		"scope":     "client",
	}
	for k, v := range grant {
		payload[k] = v
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, oauthURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("hardware_id", c.cfg.HardwareID)
	req.Header.Set("2fa-support", "true")
	req.Header.Set("2fa-code", twoFACode)

	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}

	var tr tokenResponse
	_ = json.Unmarshal(raw, &tr)
	if resp.StatusCode == http.StatusPreconditionFailed {
		return &errRequires2FA{Prompt: tr.Prompt, Phone: tr.Phone, State: tr.TSVState}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(tr.ErrDesc)
		if msg == "" {
			msg = strings.TrimSpace(string(raw))
		}
		return fmt.Errorf("ring auth failed (http %d): %s", resp.StatusCode, msg)
	}
	if tr.AccessToken == "" {
		return errors.New("ring auth succeeded without access_token")
	}

	c.cfg.AccessToken = tr.AccessToken
	// Only overwrite refresh_token when Ring returns a new non-empty one (Ring rotates it on every refresh).
	if tr.RefreshToken != "" {
		c.cfg.RefreshToken = tr.RefreshToken
	}
	exp := tr.ExpiresIn
	if exp <= 0 {
		exp = 3600
	}
	c.cfg.ExpiresAt = time.Now().Add(time.Duration(exp-60) * time.Second).UTC().Format(time.RFC3339)
	return config.Save("ring", c.cfg)
}

func tokenFresh(accessToken, expiresAt string) bool {
	if accessToken == "" || expiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, expiresAt)
	return err == nil && time.Now().Before(t)
}

func (c *client) ensureToken(ctx context.Context) error {
	if tokenFresh(c.cfg.AccessToken, c.cfg.ExpiresAt) {
		return nil
	}
	return c.refreshToken(ctx, "")
}

func (c *client) refreshToken(ctx context.Context, rejectedAccessToken string) error {
	return config.WithLock("ring-auth", func() error {
		// Reload latest persisted credentials inside the lock so concurrent processes
		// (e.g. doorbell watcher + manual snapshot) never clobber a rotated refresh token.
		var disk Config
		if config.Load("ring", &disk) == nil {
			if disk.HardwareID != "" {
				c.cfg.HardwareID = disk.HardwareID
			}
			if disk.RefreshToken != "" {
				c.cfg.RefreshToken = disk.RefreshToken
			}
			if tokenFresh(disk.AccessToken, disk.ExpiresAt) && (rejectedAccessToken == "" || disk.AccessToken != rejectedAccessToken) {
				c.cfg = disk
				return nil
			}
		}
		if c.cfg.RefreshToken == "" {
			return errors.New("ring not logged in (run 'hctl ring login')")
		}
		return c.oauthRequest(ctx, map[string]string{
			"grant_type":    "refresh_token",
			"refresh_token": c.cfg.RefreshToken,
		}, "")
	})
}

func (c *client) doRaw(ctx context.Context, method, fullURL string, payload any, allowNullJSON bool) ([]byte, int, error) {
	if err := c.ensureToken(ctx); err != nil {
		return nil, 0, err
	}
	call := func() ([]byte, int, error) {
		var bodyReader io.Reader
		hasJSON := payload != nil || allowNullJSON
		if payload != nil {
			b, err := json.Marshal(payload)
			if err != nil {
				return nil, 0, err
			}
			bodyReader = bytes.NewReader(b)
		} else if allowNullJSON {
			bodyReader = bytes.NewReader([]byte("null"))
		}
		req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
		if err != nil {
			return nil, 0, err
		}
		req.Header.Set("Authorization", "Bearer "+c.cfg.AccessToken)
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("hardware_id", c.cfg.HardwareID)
		if strings.Contains(fullURL, "/snapshots/") {
			req.Header.Set("Accept", "image/jpeg")
		} else {
			req.Header.Set("Accept", "application/json")
		}
		if hasJSON {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, 0, err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		return b, resp.StatusCode, err
	}

	usedToken := c.cfg.AccessToken
	b, code, err := call()
	if err != nil {
		return nil, code, err
	}
	if code == http.StatusUnauthorized && c.cfg.RefreshToken != "" {
		if err := c.refreshToken(ctx, usedToken); err != nil {
			return nil, code, err
		}
		b, code, err = call()
	}
	return b, code, err
}

func (c *client) ensureSession(ctx context.Context) error {
	// Modern Ring OAuth Bearer tokens authenticate API endpoints directly;
	// /clients_api/session is optional and returns 406 on newer Ring accounts.
	return c.ensureToken(ctx)
}

func (c *client) fetchAll(ctx context.Context) (Cache, error) {
	if err := c.ensureSession(ctx); err != nil {
		return Cache{}, err
	}
	b, code, err := c.doRaw(ctx, http.MethodGet, clientAPIURL+"ring_devices?api_version="+apiVersion, nil, false)
	if err != nil {
		return Cache{}, err
	}
	if code < 200 || code >= 300 {
		return Cache{}, fmt.Errorf("ring devices failed (http %d): %s", code, strings.TrimSpace(string(b)))
	}
	devices, err := parseDevices(b)
	if err != nil {
		return Cache{}, err
	}

	var locations []Location
	if lb, lcode, err := c.doRaw(ctx, http.MethodGet, deviceAPIURL+"locations", nil, false); err == nil && lcode >= 200 && lcode < 300 {
		locations = parseLocations(lb)
		for i := range locations {
			if m, err := c.getLocationMode(ctx, locations[i].ID); err == nil {
				locations[i].Mode = m
			}
		}
	}

	cache := Cache{Devices: devices, Locations: locations}
	_ = config.SaveCacheJSON(cacheFile, cache)
	return cache, nil
}

type rawDevice struct {
	ID          int64           `json:"id"`
	Description string          `json:"description"`
	Kind        string          `json:"kind"`
	LocationID  string          `json:"location_id"`
	BatteryLife json.RawMessage `json:"battery_life"`
	LedStatus   string          `json:"led_status"`
	SirenStatus *struct {
		SecondsRemaining int `json:"seconds_remaining"`
	} `json:"siren_status"`
}

func parseBattery(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	s = strings.Trim(s, `"`)
	if n, err := strconv.Atoi(s); err == nil {
		if n > 100 {
			n = 100
		}
		if n < 0 {
			return ""
		}
		return fmt.Sprintf("%d%%", n)
	}
	return s
}

func parseDevices(data []byte) ([]Device, error) {
	var raw struct {
		Doorbots           []rawDevice `json:"doorbots"`
		AuthorizedDoorbots []rawDevice `json:"authorized_doorbots"`
		StickupCams        []rawDevice `json:"stickup_cams"`
		Chimes             []rawDevice `json:"chimes"`
		Other              []rawDevice `json:"other"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}

	seen := make(map[int64]bool)
	var out []Device
	add := func(list []rawDevice, category string) {
		for _, r := range list {
			if r.ID == 0 || seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			cat := category
			if strings.HasPrefix(strings.ToLower(r.Kind), "racp") {
				cat = "access"
			}
			name := strings.TrimSpace(r.Description)
			if name == "" {
				name = fmt.Sprintf("%s-%d", cat, r.ID)
			}
			out = append(out, Device{
				ID:         r.ID,
				Slug:       output.Slug(name),
				Name:       name,
				Category:   cat,
				Kind:       r.Kind,
				LocationID: r.LocationID,
				Battery:    parseBattery(r.BatteryLife),
				HasLight:   r.LedStatus != "",
				LightOn:    r.LedStatus == "on",
				HasSiren:   r.SirenStatus != nil,
				SirenOn:    r.SirenStatus != nil && r.SirenStatus.SecondsRemaining > 0,
			})
		}
	}
	add(raw.Doorbots, "doorbell")
	add(raw.AuthorizedDoorbots, "doorbell")
	add(raw.StickupCams, "camera")
	add(raw.Other, "intercom")
	add(raw.Chimes, "chime")

	// Disambiguate duplicate names by category first (e.g. driveway-gate-doorbell vs driveway-gate-access),
	// falling back to a short numeric suffix only if two devices share both name and category.
	counts := make(map[string]int)
	for _, d := range out {
		counts[d.Slug]++
	}
	for i := range out {
		if counts[out[i].Slug] > 1 {
			out[i].Slug = out[i].Slug + "-" + out[i].Category
		}
	}
	counts2 := make(map[string]int)
	for _, d := range out {
		counts2[d.Slug]++
	}
	for i := range out {
		if counts2[out[i].Slug] > 1 {
			out[i].Slug = fmt.Sprintf("%s-%d", out[i].Slug, out[i].ID%10000)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out, nil
}

func parseLocations(data []byte) []Location {
	var raw struct {
		UserLocations []struct {
			LocationID string `json:"location_id"`
			Name       string `json:"name"`
		} `json:"user_locations"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	var out []Location
	for _, l := range raw.UserLocations {
		if l.LocationID == "" {
			continue
		}
		name := strings.TrimSpace(l.Name)
		if name == "" {
			name = l.LocationID
		}
		out = append(out, Location{
			ID:   l.LocationID,
			Slug: output.Slug(name),
			Name: name,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out
}

func (c *client) getLocationMode(ctx context.Context, locationID string) (string, error) {
	b, code, err := c.doRaw(ctx, http.MethodGet, appAPIURL+"mode/location/"+url.PathEscape(locationID), nil, false)
	if err != nil {
		return "", err
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("http %d", code)
	}
	var res struct {
		Mode string `json:"mode"`
	}
	if err := json.Unmarshal(b, &res); err != nil {
		return "", err
	}
	return res.Mode, nil
}

func (c *client) setLocationMode(ctx context.Context, locationID, mode string) (string, error) {
	b, code, err := c.doRaw(ctx, http.MethodPost, appAPIURL+"mode/location/"+url.PathEscape(locationID), map[string]string{"mode": mode}, false)
	if err != nil {
		return "", err
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("ring set mode failed (http %d): %s", code, strings.TrimSpace(string(b)))
	}
	var res struct {
		Mode string `json:"mode"`
	}
	_ = json.Unmarshal(b, &res)
	if res.Mode != "" {
		return res.Mode, nil
	}
	return mode, nil
}

func Sync(ctx context.Context) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	_, err = newClient(cfg).fetchAll(ctx)
	return err
}

func Run(ctx context.Context, args []string) error {
	if len(args) > 0 && args[0] == "__complete" {
		Complete(args[1:])
		return nil
	}
	args, asJSON := output.ExtractJSONFlag(args)
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return nil
	}

	switch args[0] {
	case "login":
		return runLogin(ctx, asJSON)
	case "sync":
		return runSync(ctx, asJSON)
	case "list", "ls", "status":
		return runStatus(ctx, args[1:], asJSON)
	case "snapshot", "snap":
		return runSnapshot(ctx, args[1:], asJSON)
	case "light":
		return runDoorbotToggle(ctx, "light", "floodlight_light", args[1:], asJSON)
	case "siren":
		return runDoorbotToggle(ctx, "siren", "siren", args[1:], asJSON)
	case "open", "unlock":
		return runOpen(ctx, args[1:], asJSON)
	case "chime":
		return runChime(ctx, args[1:], asJSON)
	case "mode":
		return runMode(ctx, args[1:], asJSON)
	case "history", "events":
		return runHistory(ctx, args[1:], asJSON)
	case "watch":
		return runWatch(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown ring command %q (run 'ring help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`ring — Ring cameras, doorbells, intercoms & modes CLI

Usage:
  ring login                              Sign in with Ring email/password + 2FA
  ring sync                               Refresh devices & locations cache
  ring status [device] [--live] [--json]  Show devices, battery, light & location modes
  ring snapshot <device> [-o file.jpg]    Save latest camera/doorbell JPEG snapshot
  ring light <on|off> <device>            Turn camera floodlight on or off
  ring siren <on|off> <device>            Turn camera siren on or off
  ring open <intercom>                    Unlock a Ring Intercom door/gate
  ring chime <device> [ding|motion]       Play test sound on a Ring Chime
  ring mode [location] [disarmed|home|away]  Get or set Ring location mode
  ring history <device> [--limit 10]      Show recent doorbell/camera events
  ring watch [--motion] [--json]          Stream live doorbell/motion events + snapshots
`)
}

func runLogin(ctx context.Context, asJSON bool) error {
	cfg, _ := LoadConfig()
	email, err := config.PromptLine("Ring email", cfg.Email)
	if err != nil {
		return err
	}
	if email == "" {
		return errors.New("ring email is required")
	}
	pass, err := config.PromptPassword("Ring password (or op:// ref)")
	if err != nil {
		return err
	}
	if pass == "" {
		return errors.New("ring password is required")
	}
	pass, err = config.ResolveSecret(pass)
	if err != nil {
		return err
	}

	cfg.Email = email
	if cfg.HardwareID == "" {
		cfg.HardwareID = config.NewUUID()
	}
	c := newClient(cfg)
	grant := map[string]string{
		"grant_type": "password",
		"username":   email,
		"password":   pass,
	}
	err = c.oauthRequest(ctx, grant, "")
	var twoFA *errRequires2FA
	if errors.As(err, &twoFA) {
		fmt.Fprintf(os.Stderr, "Ring 2FA required: %s\n", twoFA.Error())
		code, perr := config.PromptLine("Enter 6-digit Ring 2FA code", "")
		if perr != nil {
			return perr
		}
		if err = c.oauthRequest(ctx, grant, strings.TrimSpace(code)); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	cache, err := c.fetchAll(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, cache)
	}
	fmt.Printf("Signed in to Ring (%d devices, %d locations).\n", len(cache.Devices), len(cache.Locations))
	printCache(cache)
	return nil
}

func runSync(ctx context.Context, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cache, err := newClient(cfg).fetchAll(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, cache)
	}
	printCache(cache)
	return nil
}

func loadOrFetchCache(ctx context.Context, live bool) (Cache, *client, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return Cache{}, nil, err
	}
	c := newClient(cfg)
	if !live {
		if cache, err := LoadCache(); err == nil && (len(cache.Devices) > 0 || len(cache.Locations) > 0) {
			return cache, c, nil
		}
	}
	cache, err := c.fetchAll(ctx)
	return cache, c, err
}

func filterDevices(devices []Device, pred func(Device) bool) []Device {
	var out []Device
	for _, d := range devices {
		if pred(d) {
			out = append(out, d)
		}
	}
	return out
}

func isCamera(d Device) bool { return d.Category == "doorbell" || d.Category == "camera" }
func isOpener(d Device) bool { return d.Category == "access" || d.Category == "intercom" }
func isChime(d Device) bool  { return d.Category == "chime" }

func resolveDevice(devices []Device, query string) (Device, error) {
	if query == "" {
		if len(devices) == 1 {
			return devices[0], nil
		}
		return Device{}, errors.New("specify a Ring device slug")
	}
	qSlug := output.Slug(query)
	for _, d := range devices {
		if d.Slug == qSlug || strconv.FormatInt(d.ID, 10) == query {
			return d, nil
		}
	}
	var matches []Device
	for _, d := range devices {
		if output.MatchesQuery(query, d.Slug, d.Name) {
			matches = append(matches, d)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		var slugs []string
		for _, m := range matches {
			slugs = append(slugs, m.Slug)
		}
		return Device{}, fmt.Errorf("ambiguous Ring device %q: %s", query, strings.Join(slugs, ", "))
	}
	return Device{}, fmt.Errorf("no Ring device matching %q", query)
}

func runStatus(ctx context.Context, args []string, asJSON bool) error {
	live := false
	var query string
	for _, a := range args {
		if a == "--live" || a == "-l" {
			live = true
		} else if query == "" {
			query = a
		}
	}
	cache, _, err := loadOrFetchCache(ctx, live)
	if err != nil {
		return err
	}
	if query != "" {
		d, err := resolveDevice(cache.Devices, query)
		if err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, d)
		}
		printCache(Cache{Devices: []Device{d}})
		return nil
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, cache)
	}
	printCache(cache)
	return nil
}

func printCache(cache Cache) {
	if len(cache.Locations) > 0 {
		lrows := make([][]string, 0, len(cache.Locations))
		for _, l := range cache.Locations {
			mode := l.Mode
			if mode == "" {
				mode = "-"
			}
			lrows = append(lrows, []string{l.Slug, l.Name, mode})
		}
		output.Table(os.Stdout, []string{"LOCATION", "NAME", "MODE"}, lrows)
		if len(cache.Devices) > 0 {
			fmt.Println()
		}
	}
	if len(cache.Devices) == 0 {
		fmt.Println("No Ring devices found.")
		return
	}
	rows := make([][]string, 0, len(cache.Devices))
	for _, d := range cache.Devices {
		bat := d.Battery
		if bat == "" {
			bat = "-"
		}
		var feats []string
		if d.HasLight {
			if d.LightOn {
				feats = append(feats, "light:on")
			} else {
				feats = append(feats, "light:off")
			}
		}
		if d.HasSiren {
			if d.SirenOn {
				feats = append(feats, "siren:on")
			} else {
				feats = append(feats, "siren:off")
			}
		}
		if d.Category == "intercom" || d.Category == "access" {
			feats = append(feats, "unlock")
		}
		rows = append(rows, []string{d.Slug, d.Name, d.Category, d.Kind, bat, strings.Join(feats, ", ")})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "CATEGORY", "KIND", "BATTERY", "FEATURES"}, rows)
}

func runSnapshot(ctx context.Context, args []string, asJSON bool) error {
	var query, outPath string
	for i := 0; i < len(args); i++ {
		if (args[i] == "-o" || args[i] == "--out") && i+1 < len(args) {
			outPath = args[i+1]
			i++
		} else if query == "" {
			query = args[i]
		}
	}
	dev, b, err := FetchSnapshotBytes(ctx, query)
	if err != nil {
		return err
	}
	if outPath == "" {
		outPath = filepath.Join(os.TempDir(), fmt.Sprintf("ring-%s.jpg", dev.Slug))
	}
	if err := os.WriteFile(outPath, b, 0o600); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, "path": outPath, "bytes": len(b)})
	}
	fmt.Printf("Saved snapshot from %s -> %s (%d bytes)\n", dev.Name, outPath, len(b))
	return nil
}

func runDoorbotToggle(ctx context.Context, label, endpoint string, args []string, asJSON bool) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: ring %s <on|off> <device>", label)
	}
	state := strings.ToLower(args[0])
	if state != "on" && state != "off" {
		return fmt.Errorf("invalid %s state %q (expected on or off)", label, args[0])
	}
	cache, c, err := loadOrFetchCache(ctx, false)
	if err != nil {
		return err
	}
	pred := isCamera
	if label == "light" {
		if list := filterDevices(cache.Devices, func(d Device) bool { return d.HasLight }); len(list) > 0 {
			pred = func(d Device) bool { return d.HasLight }
		}
	} else if label == "siren" {
		if list := filterDevices(cache.Devices, func(d Device) bool { return d.HasSiren }); len(list) > 0 {
			pred = func(d Device) bool { return d.HasSiren }
		}
	}
	dev, err := resolveDevice(filterDevices(cache.Devices, pred), args[1])
	if err != nil {
		return err
	}
	if err := c.ensureSession(ctx); err != nil {
		return err
	}
	u := fmt.Sprintf("%sdoorbots/%d/%s_%s", clientAPIURL, dev.ID, endpoint, state)
	b, code, err := c.doRaw(ctx, http.MethodPut, u, nil, true)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("ring %s %s failed (http %d): %s", label, state, code, strings.TrimSpace(string(b)))
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, label: state})
	}
	fmt.Printf("%s %s -> %s\n", dev.Name, label, state)
	return nil
}

func runOpen(ctx context.Context, args []string, asJSON bool) error {
	cache, c, err := loadOrFetchCache(ctx, false)
	if err != nil {
		return err
	}
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	dev, err := resolveDevice(filterDevices(cache.Devices, isOpener), query)
	if err != nil {
		return err
	}
	if err := c.ensureSession(ctx); err != nil {
		return err
	}
	payload := map[string]any{
		"command_name": "device_rpc",
		"request": map[string]any{
			"id":      config.NewUUID(),
			"jsonrpc": "2.0",
			"method":  "unlock_door",
			"params": map[string]any{
				"door_id": 0,
				"user_id": 0,
			},
		},
	}
	u := fmt.Sprintf("%sdevices/%d/device_rpc", commandAPIURL, dev.ID)
	b, code, err := c.doRaw(ctx, http.MethodPut, u, payload, false)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("ring open failed (http %d): %s", code, strings.TrimSpace(string(b)))
	}
	var rpcResp struct {
		Result *struct {
			Code int    `json:"code"`
			Msg  string `json:"message"`
		} `json:"result"`
		Error *struct {
			Code int    `json:"code"`
			Msg  string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &rpcResp) == nil {
		if rpcResp.Error != nil {
			return fmt.Errorf("ring open RPC error %d: %s", rpcResp.Error.Code, rpcResp.Error.Msg)
		}
		if rpcResp.Result != nil && rpcResp.Result.Code != 0 {
			return fmt.Errorf("ring open failed (code %d): %s", rpcResp.Result.Code, rpcResp.Result.Msg)
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, "action": "open"})
	}
	fmt.Printf("Unlocked %s.\n", dev.Name)
	return nil
}

func runChime(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: ring chime <device> [ding|motion]")
	}
	kind := "ding"
	if len(args) > 1 {
		kind = strings.ToLower(args[1])
		if kind != "ding" && kind != "motion" {
			return fmt.Errorf("invalid chime kind %q (expected ding or motion)", args[1])
		}
	}
	cache, c, err := loadOrFetchCache(ctx, false)
	if err != nil {
		return err
	}
	dev, err := resolveDevice(filterDevices(cache.Devices, isChime), args[0])
	if err != nil {
		return err
	}
	if err := c.ensureSession(ctx); err != nil {
		return err
	}
	u := fmt.Sprintf("%schimes/%d/play_sound?kind=%s", clientAPIURL, dev.ID, kind)
	b, code, err := c.doRaw(ctx, http.MethodPost, u, nil, false)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("ring chime failed (http %d): %s", code, strings.TrimSpace(string(b)))
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, "kind": kind})
	}
	fmt.Printf("Played %s on %s.\n", kind, dev.Name)
	return nil
}

func runMode(ctx context.Context, args []string, asJSON bool) error {
	cache, c, err := loadOrFetchCache(ctx, false)
	if err != nil {
		return err
	}
	if len(cache.Locations) == 0 {
		return errors.New("no Ring locations found (run 'hctl ring sync')")
	}

	singleLocation := func() (Location, error) {
		if len(cache.Locations) == 1 {
			return cache.Locations[0], nil
		}
		slugs := make([]string, 0, len(cache.Locations))
		for _, l := range cache.Locations {
			slugs = append(slugs, l.Slug)
		}
		return Location{}, fmt.Errorf("multiple Ring locations (%s); specify one explicitly", strings.Join(slugs, ", "))
	}

	var loc Location
	var targetMode string
	switch len(args) {
	case 0:
		loc, err = singleLocation()
		if err != nil {
			return err
		}
	case 1:
		a := strings.ToLower(args[0])
		if a == "disarmed" || a == "home" || a == "away" {
			loc, err = singleLocation()
			if err != nil {
				return err
			}
			targetMode = a
		} else {
			l, err := resolveLocation(cache.Locations, args[0])
			if err != nil {
				return err
			}
			loc = l
		}
	default:
		l, err := resolveLocation(cache.Locations, args[0])
		if err != nil {
			return err
		}
		loc = l
		targetMode = strings.ToLower(args[1])
	}

	if targetMode == "" {
		mode, err := c.getLocationMode(ctx, loc.ID)
		if err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"location": loc.Slug, "name": loc.Name, "mode": mode})
		}
		fmt.Printf("%s mode: %s\n", loc.Name, mode)
		return nil
	}
	if targetMode != "disarmed" && targetMode != "home" && targetMode != "away" {
		return fmt.Errorf("invalid mode %q (expected disarmed, home, or away)", targetMode)
	}
	mode, err := c.setLocationMode(ctx, loc.ID, targetMode)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"location": loc.Slug, "name": loc.Name, "mode": mode})
	}
	fmt.Printf("%s mode -> %s\n", loc.Name, mode)
	return nil
}

func resolveLocation(locs []Location, query string) (Location, error) {
	qSlug := output.Slug(query)
	if qSlug == "" {
		return Location{}, fmt.Errorf("no Ring location matching %q", query)
	}
	for _, l := range locs {
		if l.Slug == qSlug || l.ID == query {
			return l, nil
		}
	}
	var matches []Location
	for _, l := range locs {
		if output.MatchesQuery(query, l.Slug, l.Name) {
			matches = append(matches, l)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		slugs := make([]string, 0, len(matches))
		for _, m := range matches {
			slugs = append(slugs, m.Slug)
		}
		return Location{}, fmt.Errorf("ambiguous Ring location %q: %s", query, strings.Join(slugs, ", "))
	}
	return Location{}, fmt.Errorf("no Ring location matching %q", query)
}

func runHistory(ctx context.Context, args []string, asJSON bool) error {
	limit := 10
	var query string
	for i := 0; i < len(args); i++ {
		if (args[i] == "--limit" || args[i] == "-n") && i+1 < len(args) {
			if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 {
				limit = n
			}
			i++
		} else if query == "" {
			query = args[i]
		}
	}
	cache, c, err := loadOrFetchCache(ctx, false)
	if err != nil {
		return err
	}
	dev, err := resolveDevice(filterDevices(cache.Devices, isCamera), query)
	if err != nil {
		return err
	}
	if err := c.ensureSession(ctx); err != nil {
		return err
	}
	u := fmt.Sprintf("%sdoorbots/%d/history?limit=%d", clientAPIURL, dev.ID, limit)
	b, code, err := c.doRaw(ctx, http.MethodGet, u, nil, false)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("ring history failed (http %d): %s", code, strings.TrimSpace(string(b)))
	}
	var events []HistoryEvent
	if err := json.Unmarshal(b, &events); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, events)
	}
	if len(events) == 0 {
		fmt.Printf("No recent events for %s.\n", dev.Name)
		return nil
	}
	rows := make([][]string, 0, len(events))
	for _, e := range events {
		ans := ""
		if e.Answered {
			ans = "answered"
		}
		rows = append(rows, []string{e.CreatedAt, e.Kind, ans})
	}
	output.Table(os.Stdout, []string{"TIME", "EVENT", "STATUS"}, rows)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Sign in to Ring (email/password + 2FA)"},
			{Value: "sync", Desc: "Refresh Ring devices & locations cache"},
			{Value: "status", Desc: "Show Ring devices and modes"},
			{Value: "snapshot", Desc: "Save latest JPEG snapshot"},
			{Value: "light", Desc: "Turn floodlight on or off"},
			{Value: "siren", Desc: "Turn camera siren on or off"},
			{Value: "open", Desc: "Unlock a Ring Intercom door/gate"},
			{Value: "chime", Desc: "Play chime test sound"},
			{Value: "mode", Desc: "Get or set location mode (disarmed/home/away)"},
			{Value: "history", Desc: "Show recent camera/doorbell events"},
			{Value: "watch", Desc: "Stream live doorbell events + snapshots"},
		})
		return
	}

	cache, _ := LoadCache()
	toCands := func(devs []Device) []complete.Candidate {
		out := make([]complete.Candidate, 0, len(devs))
		for _, d := range devs {
			out = append(out, complete.Candidate{Value: d.Slug, Desc: fmt.Sprintf("%s (%s)", d.Name, d.Category)})
		}
		return out
	}

	switch args[0] {
	case "status":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, toCands(cache.Devices))
		}
	case "snapshot", "snap", "history", "events":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, toCands(filterDevices(cache.Devices, isCamera)))
		}
	case "open", "unlock":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, toCands(filterDevices(cache.Devices, isOpener)))
		}
	case "light":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{{Value: "on"}, {Value: "off"}})
		} else if len(args) == 3 {
			devs := filterDevices(cache.Devices, func(d Device) bool { return d.HasLight })
			if len(devs) == 0 {
				devs = filterDevices(cache.Devices, isCamera)
			}
			complete.Print(os.Stdout, prefix, toCands(devs))
		}
	case "siren":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{{Value: "on"}, {Value: "off"}})
		} else if len(args) == 3 {
			devs := filterDevices(cache.Devices, func(d Device) bool { return d.HasSiren })
			if len(devs) == 0 {
				devs = filterDevices(cache.Devices, isCamera)
			}
			complete.Print(os.Stdout, prefix, toCands(devs))
		}
	case "chime":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, toCands(filterDevices(cache.Devices, isChime)))
		} else if len(args) == 3 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{{Value: "ding"}, {Value: "motion"}})
		}
	case "mode":
		modeCands := []complete.Candidate{{Value: "disarmed"}, {Value: "home"}, {Value: "away"}}
		if len(args) == 2 {
			cands := append([]complete.Candidate{}, modeCands...)
			for _, l := range cache.Locations {
				cands = append(cands, complete.Candidate{Value: l.Slug, Desc: l.Name})
			}
			complete.Print(os.Stdout, prefix, cands)
		} else if len(args) == 3 {
			complete.Print(os.Stdout, prefix, modeCands)
		}
	}
}
