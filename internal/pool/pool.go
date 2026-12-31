package pool

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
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
	aqualinkAPIKey     = "EOOEMOW4YR6QNB07"
	aqualinkSigningKey = "cj7iYKjiKxOqiLcN65PffA"
	aqualinkLoginURL   = "https://prod.zodiac-io.com/users/v1/login"
	aqualinkRefreshURL = "https://prod.zodiac-io.com/users/v1/refresh"
	aqualinkDevicesURL = "https://r-api.iaqualink.net/v2/devices.json"
	aqualinkSessionURL = "https://p-api.iaqualink.net/v2/mobile/session.json"
	deviceCacheFile    = "pool-devices.json"
)

type DeviceOverride struct {
	Label   string `json:"label,omitempty"`
	Hidden  bool   `json:"hidden,omitempty"`
	IsLight bool   `json:"is_light,omitempty"`
}

type Config struct {
	Email        string                    `json:"email"`
	Password     string                    `json:"password"`
	Serial       string                    `json:"serial,omitempty"`
	Devices      map[string]DeviceOverride `json:"devices,omitempty"`
	SessionID    string                    `json:"session_id,omitempty"`
	UserID       string                    `json:"user_id,omitempty"`
	IDToken      string                    `json:"id_token,omitempty"`
	RefreshToken string                    `json:"refresh_token,omitempty"`
	Country      string                    `json:"country,omitempty"`
}

type DeviceItem struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Label   string `json:"label"`
	Slug    string `json:"slug"`
	Kind    string `json:"kind"` // light, aux, onetouch
	Type    string `json:"type,omitempty"`
	Subtype string `json:"subtype,omitempty"`
	On      bool   `json:"on"`
	Hidden  bool   `json:"hidden,omitempty"`
}

type Status struct {
	Name       string       `json:"name"`
	Serial     string       `json:"serial"`
	Status     string       `json:"status"`
	TempUnit   string       `json:"temp_unit"`
	AirTemp    string       `json:"air_temp,omitempty"`
	PoolTemp   string       `json:"pool_temp,omitempty"`
	SpaTemp    string       `json:"spa_temp,omitempty"`
	PoolSetPt  string       `json:"pool_set_point,omitempty"`
	SpaSetPt   string       `json:"spa_set_point,omitempty"`
	PoolPump   bool         `json:"pool_pump"`
	SpaPump    bool         `json:"spa_pump"`
	PoolHeater string       `json:"pool_heater,omitempty"` // off, heating, standby
	SpaHeater  string       `json:"spa_heater,omitempty"`
	SolarHeat  string       `json:"solar_heater,omitempty"`
	Lights     []DeviceItem `json:"lights"`
	Auxes      []DeviceItem `json:"auxes"`
	OneTouch   []DeviceItem `json:"onetouch"`
}

func LoadConfig() (Config, error) {
	var cfg Config
	if err := config.Load("pool", &cfg); err != nil {
		// Fall back to ~/.config/poolctl/config.json if user already signed in via poolctl.
		if base, berr := os.UserConfigDir(); berr == nil {
			if b, rerr := os.ReadFile(filepath.Join(base, "poolctl", "config.json")); rerr == nil {
				_ = json.Unmarshal(b, &cfg)
			}
		}
	}
	cfg.Email = config.EnvOr("IAQUALINK_EMAIL", cfg.Email)
	cfg.Password = config.EnvOr("IAQUALINK_PASSWORD", cfg.Password)
	cfg.Serial = config.EnvOr("IAQUALINK_SERIAL", cfg.Serial)
	var err error
	if cfg.Password, err = config.ResolveSecret(cfg.Password); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func IsConfigured() bool {
	if os.Getenv("IAQUALINK_EMAIL") != "" && os.Getenv("IAQUALINK_PASSWORD") != "" {
		return true
	}
	if config.Exists("pool") {
		return true
	}
	if base, err := os.UserConfigDir(); err == nil {
		_, err = os.Stat(filepath.Join(base, "poolctl", "config.json"))
		return err == nil
	}
	return false
}

type client struct {
	cfg  Config
	http *http.Client
}

func newClient(cfg Config) (*client, error) {
	if cfg.Email == "" || cfg.Password == "" {
		return nil, errors.New("pool credentials not configured (run 'pool login' or set IAQUALINK_EMAIL/IAQUALINK_PASSWORD)")
	}
	if cfg.Country == "" {
		cfg.Country = "us"
	}
	return &client{cfg: cfg, http: &http.Client{Timeout: 12 * time.Second}}, nil
}

func sanitizeURL(err error) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) && ue.URL != "" {
		if parsed, perr := url.Parse(ue.URL); perr == nil {
			q := parsed.Query()
			if q.Has("sessionID") {
				q.Set("sessionID", "REDACTED")
				parsed.RawQuery = q.Encode()
			}
			return fmt.Errorf("%s %s: %w", ue.Op, parsed.String(), ue.Err)
		}
	}
	return err
}

func (c *client) doJSON(ctx context.Context, method, rawURL string, payload any, headers map[string]string) ([]byte, int, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "okhttp/3.14.7")
	req.Header.Set("Content-Type", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, sanitizeURL(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return body, resp.StatusCode, err
}

func (c *client) login(ctx context.Context) error {
	body, code, err := c.doJSON(ctx, http.MethodPost, aqualinkLoginURL, map[string]string{
		"api_key":  aqualinkAPIKey,
		"email":    c.cfg.Email,
		"password": c.cfg.Password,
	}, nil)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("iaqualink login failed: http %d", code)
	}
	return c.applyAuth(body, "")
}

func (c *client) refreshAuth(ctx context.Context) error {
	if c.cfg.RefreshToken == "" {
		return c.login(ctx)
	}
	body, code, err := c.doJSON(ctx, http.MethodPost, aqualinkRefreshURL, map[string]string{
		"email":         c.cfg.Email,
		"refresh_token": c.cfg.RefreshToken,
	}, nil)
	if err != nil {
		return err
	}
	if code == http.StatusUnauthorized {
		return c.login(ctx)
	}
	if code != http.StatusOK {
		return fmt.Errorf("iaqualink refresh failed: http %d", code)
	}
	return c.applyAuth(body, c.cfg.RefreshToken)
}

func (c *client) applyAuth(body []byte, fallbackRefresh string) error {
	var resp struct {
		SessionID string          `json:"session_id"`
		ID        json.RawMessage `json:"id"`
		Country   string          `json:"country"`
		OAuth     struct {
			IDToken      string `json:"IdToken"`
			RefreshToken string `json:"RefreshToken"`
		} `json:"userPoolOAuth"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return err
	}
	if resp.OAuth.IDToken == "" {
		return errors.New("iaqualink login response missing IdToken")
	}
	c.cfg.SessionID = resp.SessionID
	idStr := strings.TrimSpace(string(resp.ID))
	if u, err := strconv.Unquote(idStr); err == nil {
		idStr = u
	}
	c.cfg.UserID = idStr
	c.cfg.IDToken = resp.OAuth.IDToken
	if resp.OAuth.RefreshToken != "" {
		c.cfg.RefreshToken = resp.OAuth.RefreshToken
	} else {
		c.cfg.RefreshToken = fallbackRefresh
	}
	if resp.Country != "" {
		c.cfg.Country = strings.ToLower(resp.Country)
	}
	// Persist refreshed tokens while keeping any stored op:// password ref intact.
	var stored Config
	if config.Load("pool", &stored) != nil {
		if base, berr := os.UserConfigDir(); berr == nil {
			if b, rerr := os.ReadFile(filepath.Join(base, "poolctl", "config.json")); rerr == nil {
				_ = json.Unmarshal(b, &stored)
			}
		}
	}
	if stored.Email == "" {
		stored.Email = c.cfg.Email
	}
	if stored.Password == "" {
		stored.Password = c.cfg.Password
	}
	if stored.Serial == "" {
		stored.Serial = c.cfg.Serial
	}
	if len(stored.Devices) == 0 {
		stored.Devices = c.cfg.Devices
	}
	stored.SessionID = c.cfg.SessionID
	stored.UserID = c.cfg.UserID
	stored.IDToken = c.cfg.IDToken
	stored.RefreshToken = c.cfg.RefreshToken
	stored.Country = c.cfg.Country
	_ = config.Save("pool", stored)
	return nil
}

func (c *client) ensureAuth(ctx context.Context) error {
	if c.cfg.IDToken != "" && c.cfg.SessionID != "" && c.cfg.UserID != "" {
		return nil
	}
	return c.login(ctx)
}

func (c *client) ensureSerial(ctx context.Context) (string, string, error) {
	if err := c.ensureAuth(ctx); err != nil {
		return "", "", err
	}
	for attempt := 0; attempt < 2; attempt++ {
		ts := strconv.FormatInt(time.Now().Unix(), 10)
		mac := hmac.New(sha1.New, []byte(aqualinkSigningKey))
		mac.Write([]byte(c.cfg.UserID + "," + ts))
		sig := hex.EncodeToString(mac.Sum(nil))
		q := url.Values{"user_id": {c.cfg.UserID}, "timestamp": {ts}, "signature": {sig}}
		body, code, err := c.doJSON(ctx, http.MethodGet, aqualinkDevicesURL+"?"+q.Encode(), nil, map[string]string{
			"api_key":       aqualinkAPIKey,
			"Authorization": "Bearer " + c.cfg.IDToken,
		})
		if err != nil {
			return "", "", err
		}
		if (code == http.StatusUnauthorized || code == http.StatusNotFound) && attempt == 0 {
			if err := c.refreshAuth(ctx); err != nil {
				return "", "", err
			}
			continue
		}
		if code != http.StatusOK {
			return "", "", fmt.Errorf("devices.json: http %d", code)
		}
		var systems []struct {
			Serial     string `json:"serial_number"`
			Name       string `json:"name"`
			DeviceType string `json:"device_type"`
		}
		if err := json.Unmarshal(body, &systems); err != nil {
			return "", "", err
		}
		if c.cfg.Serial != "" {
			for _, s := range systems {
				if s.Serial == c.cfg.Serial {
					return s.Serial, s.Name, nil
				}
			}
			return "", "", fmt.Errorf("configured iAquaLink serial %q not found on account", c.cfg.Serial)
		}
		for _, s := range systems {
			if s.DeviceType == "iaqua" {
				c.cfg.Serial = s.Serial
				return s.Serial, s.Name, nil
			}
		}
		if len(systems) > 0 {
			c.cfg.Serial = systems[0].Serial
			return systems[0].Serial, systems[0].Name, nil
		}
		return "", "", errors.New("no iAquaLink systems found on account")
	}
	return "", "", errors.New("unauthorized")
}

func (c *client) sessionCmd(ctx context.Context, serial, command string, extra map[string]string) ([]byte, error) {
	if err := c.ensureAuth(ctx); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		q := url.Values{
			"actionID":  {"command"},
			"command":   {command},
			"serial":    {serial},
			"sessionID": {c.cfg.SessionID},
		}
		for k, v := range extra {
			q.Set(k, v)
		}
		body, code, err := c.doJSON(ctx, http.MethodGet, aqualinkSessionURL+"?"+q.Encode(), nil, map[string]string{
			"api_key":       aqualinkAPIKey,
			"Authorization": "Bearer " + c.cfg.IDToken,
		})
		if err != nil {
			return nil, err
		}
		if code == http.StatusUnauthorized && attempt == 0 {
			if err := c.refreshAuth(ctx); err != nil {
				return nil, err
			}
			continue
		}
		if code != http.StatusOK {
			return nil, fmt.Errorf("command %s: http %d", command, code)
		}
		return body, nil
	}
	return nil, errors.New("unauthorized")
}

func (c *client) fetchStatus(ctx context.Context) (*Status, error) {
	serial, name, err := c.ensureSerial(ctx)
	if err != nil {
		return nil, err
	}
	homeBody, err := c.sessionCmd(ctx, serial, "get_home", map[string]string{
		"attached_test": "true",
		"country":       c.cfg.Country,
	})
	if err != nil {
		return nil, err
	}
	st := &Status{Name: name, Serial: serial, TempUnit: "F"}
	otSupported := parseHome(homeBody, st)

	if st.Status == "Online" {
		devOK := false
		if devBody, err := c.sessionCmd(ctx, serial, "get_devices", nil); err == nil {
			parseDevices(devBody, st, c.cfg.Devices)
			devOK = true
		}
		if otSupported {
			if otBody, err := c.sessionCmd(ctx, serial, "get_onetouch", nil); err == nil {
				parseOneTouch(otBody, st, c.cfg.Devices)
			}
		}
		// Only refresh device cache when controller is online and device list succeeded.
		if devOK {
			var cache []DeviceItem
			cache = append(cache, st.Lights...)
			cache = append(cache, st.Auxes...)
			cache = append(cache, st.OneTouch...)
			if len(cache) > 0 {
				_ = config.SaveCacheJSON(deviceCacheFile, cache)
			}
		}
	}
	return st, nil
}

func parseHome(body []byte, st *Status) bool {
	var root struct {
		HomeScreen []map[string]json.RawMessage `json:"home_screen"`
		OneTouch   string                       `json:"onetouch"`
	}
	if json.Unmarshal(body, &root) != nil {
		return false
	}
	flat := map[string]string{}
	for _, m := range root.HomeScreen {
		for k, raw := range m {
			var s string
			if json.Unmarshal(raw, &s) == nil {
				flat[k] = s
			}
		}
	}
	st.Status = flat["status"]
	if u := flat["temp_scale"]; u != "" {
		st.TempUnit = u
	}
	st.AirTemp = flat["air_temp"]
	st.PoolTemp = flat["pool_temp"]
	st.SpaTemp = flat["spa_temp"]
	st.PoolSetPt = flat["pool_set_point"]
	st.SpaSetPt = flat["spa_set_point"]
	st.PoolPump = flat["pool_pump"] == "1"
	st.SpaPump = flat["spa_pump"] == "1"
	st.PoolHeater = heaterWord(flat["pool_heater"])
	st.SpaHeater = heaterWord(flat["spa_heater"])
	if flat["solar_heater"] != "" {
		st.SolarHeat = heaterWord(flat["solar_heater"])
	}
	return root.OneTouch == "true"
}

func heaterWord(s string) string {
	switch s {
	case "1":
		return "heating"
	case "3":
		return "standby"
	default:
		return "off"
	}
}

func parseDevices(body []byte, st *Status, overrides map[string]DeviceOverride) {
	var root struct {
		DevicesScreen []map[string]json.RawMessage `json:"devices_screen"`
	}
	if json.Unmarshal(body, &root) != nil || len(root.DevicesScreen) <= 3 {
		return
	}
	var lights, auxes []DeviceItem
	for _, item := range root.DevicesScreen[3:] {
		for name, rawList := range item {
			var list []map[string]any
			if json.Unmarshal(rawList, &list) != nil {
				continue
			}
			attrs := map[string]string{}
			for _, m := range list {
				for k, v := range m {
					attrs[k] = fmt.Sprint(v)
				}
			}
			if attrs["state"] == "NaN" {
				return
			}
			id := strings.TrimPrefix(name, "aux_")
			label := strings.TrimSpace(attrs["label"])
			if label == "" {
				label = name
			}
			isLight := attrs["type"] == "1" || attrs["type"] == "2" || strings.Contains(strings.ToUpper(label), "LIGHT")
			hidden := false
			if ov, ok := overrides[name]; ok {
				if ov.Label != "" {
					label = ov.Label
				}
				if ov.IsLight {
					isLight = true
				}
				hidden = ov.Hidden
			}
			di := DeviceItem{
				ID:      id,
				Name:    name,
				Label:   label,
				Slug:    output.Slug(label),
				Kind:    "aux",
				Type:    attrs["type"],
				Subtype: attrs["subtype"],
				On:      attrs["state"] == "1",
				Hidden:  hidden,
			}
			if isLight {
				di.Kind = "light"
				lights = append(lights, di)
			} else {
				auxes = append(auxes, di)
			}
		}
	}
	sort.Slice(lights, func(i, j int) bool { return lights[i].ID < lights[j].ID })
	sort.Slice(auxes, func(i, j int) bool { return auxes[i].ID < auxes[j].ID })
	st.Lights = lights
	st.Auxes = auxes
}

func parseOneTouch(body []byte, st *Status, overrides map[string]DeviceOverride) {
	var root struct {
		OneTouchScreen []map[string]json.RawMessage `json:"onetouch_screen"`
	}
	if json.Unmarshal(body, &root) != nil {
		return
	}
	var scenes []DeviceItem
	for _, entry := range root.OneTouchScreen {
		for name, raw := range entry {
			if !strings.HasPrefix(name, "onetouch_") {
				continue
			}
			var list []map[string]any
			if json.Unmarshal(raw, &list) != nil {
				continue
			}
			attrs := map[string]string{}
			for _, m := range list {
				for k, v := range m {
					attrs[k] = fmt.Sprint(v)
				}
			}
			if attrs["status"] == "0" {
				continue
			}
			label := strings.TrimSpace(attrs["label"])
			if ov, ok := overrides[name]; ok && ov.Label != "" {
				label = ov.Label
			}
			scenes = append(scenes, DeviceItem{
				ID:    strings.TrimPrefix(name, "onetouch_"),
				Name:  name,
				Label: label,
				Slug:  output.Slug(label),
				Kind:  "onetouch",
				On:    attrs["state"] == "1",
			})
		}
	}
	sort.Slice(scenes, func(i, j int) bool { return scenes[i].ID < scenes[j].ID })
	st.OneTouch = scenes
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
	case "status":
		return runStatus(ctx, asJSON)
	case "light":
		return runLight(ctx, args[1:], asJSON)
	case "pump":
		return runHomeSwitch(ctx, "pump", args[1:], asJSON)
	case "heater":
		return runHomeSwitch(ctx, "heater", args[1:], asJSON)
	case "temp":
		return runTemp(ctx, args[1:], asJSON)
	case "aux":
		return runAux(ctx, args[1:], asJSON)
	case "scene", "onetouch":
		return runScene(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown pool command %q (run 'pool help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`pool — Jandy iAquaLink pool & spa CLI

Usage:
  pool login                              Sign in to iAquaLink
  pool status [--json]                    Show temps, pumps, heaters, lights, controls
  pool light <on|off|toggle> [name]       Control pool/spa light
  pool pump <pool|spa> <on|off|toggle>    Control pool or spa pump
  pool heater <pool|spa> <on|off|toggle>  Control pool or spa heater
  pool temp <pool|spa> <deg|+N|-N>        Set or adjust target temperature
  pool aux <name|id> <on|off|toggle>      Control aux equipment (waterfall, cleaner, blower)
  pool scene <name|id>                    Trigger OneTouch scene (spa-mode, clean-mode, all-off)
`)
}

func runLogin(ctx context.Context, asJSON bool) error {
	cfg, _ := LoadConfig()
	email, err := config.PromptLine("iAquaLink email", cfg.Email)
	if err != nil {
		return err
	}
	pass, err := config.PromptPassword("iAquaLink password (or op:// ref)")
	if err != nil {
		return err
	}
	resolvedPass, err := config.ResolveSecret(pass)
	if err != nil {
		return err
	}
	c, err := newClient(Config{Email: email, Password: resolvedPass, Devices: cfg.Devices})
	if err != nil {
		return err
	}
	if err := c.login(ctx); err != nil {
		return err
	}
	st, err := c.fetchStatus(ctx)
	if err != nil {
		return err
	}
	c.cfg.Password = pass // preserve op:// ref if used
	if err := config.Save("pool", c.cfg); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	fmt.Printf("Connected to %s (%s) — %s\n", st.Name, st.Serial, st.Status)
	return nil
}

func Sync(ctx context.Context) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	_, err = c.fetchStatus(ctx)
	return err
}

func runStatus(ctx context.Context, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	st, err := c.fetchStatus(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	u := "°" + st.TempUnit
	fmt.Printf("%s (%s) — %s\n", st.Name, st.Serial, st.Status)
	fmt.Printf("Temps:  Pool %s%s (set %s%s) | Spa %s%s (set %s%s) | Air %s%s\n",
		dash(st.PoolTemp), u, dash(st.PoolSetPt), u, dash(st.SpaTemp), u, dash(st.SpaSetPt), u, dash(st.AirTemp), u)
	fmt.Printf("Pool:   Pump %-3s | Heater %s\n", onOff(st.PoolPump), st.PoolHeater)
	fmt.Printf("Spa:    Pump %-3s | Heater %s\n\n", onOff(st.SpaPump), st.SpaHeater)
	var rows [][]string
	for _, d := range st.Lights {
		rows = append(rows, []string{"light", d.Slug, d.Label, onOff(d.On)})
	}
	for _, d := range st.OneTouch {
		rows = append(rows, []string{"scene", d.Slug, d.Label, onOff(d.On)})
	}
	for _, d := range st.Auxes {
		if !d.Hidden {
			rows = append(rows, []string{"aux", d.Slug, d.Label, onOff(d.On)})
		}
	}
	output.Table(os.Stdout, []string{"KIND", "SLUG", "NAME", "STATE"}, rows)
	return nil
}

func requireOnline(st *Status) error {
	if !strings.EqualFold(st.Status, "Online") {
		status := st.Status
		if status == "" {
			status = "unknown"
		}
		return fmt.Errorf("pool controller %s is %s (refusing to send command)", st.Serial, status)
	}
	return nil
}

func validateSwitchAction(action string) error {
	switch action {
	case "on", "off", "toggle":
		return nil
	default:
		return fmt.Errorf("invalid action %q (use on, off, or toggle)", action)
	}
}

func findDevice(list []DeviceItem, query string) (*DeviceItem, error) {
	qSlug := output.Slug(query)
	for i := range list {
		if list[i].ID == query || (qSlug != "" && list[i].Slug == qSlug) {
			return &list[i], nil
		}
	}
	var matches []*DeviceItem
	for i := range list {
		if output.MatchesQuery(query, list[i].Slug, list[i].Label, list[i].Name) {
			matches = append(matches, &list[i])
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
		return nil, fmt.Errorf("ambiguous pool device %q: %s", query, strings.Join(slugs, ", "))
	}
	return nil, fmt.Errorf("no pool device matching %q", query)
}

func runLight(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: hctl pool light <on|off|toggle> [name]")
	}
	action := strings.ToLower(args[0])
	if err := validateSwitchAction(action); err != nil {
		return err
	}
	target := ""
	if len(args) > 1 {
		target = args[1]
	}
	return config.WithLock("pool-op", func() error {
		cfg, err := LoadConfig()
		if err != nil {
			return err
		}
		c, err := newClient(cfg)
		if err != nil {
			return err
		}
		st, err := c.fetchStatus(ctx)
		if err != nil {
			return err
		}
		if err := requireOnline(st); err != nil {
			return err
		}
		if len(st.Lights) == 0 {
			return errors.New("no lights found on pool controller")
		}
		chosen := st.Lights[0]
		if target != "" {
			found, err := findDevice(st.Lights, target)
			if err != nil {
				return err
			}
			chosen = *found
		}
		needToggle := action == "toggle" || (action == "on" && !chosen.On) || (action == "off" && chosen.On)
		if needToggle {
			if chosen.Type == "2" {
				val := "0"
				if !chosen.On {
					val = "1"
				}
				_, err = c.sessionCmd(ctx, st.Serial, "set_light", map[string]string{"aux": chosen.ID, "light": val, "subtype": chosen.Subtype})
			} else if chosen.Type == "1" {
				val := "0"
				if !chosen.On {
					val = "100"
				}
				_, err = c.sessionCmd(ctx, st.Serial, "set_light", map[string]string{"aux": chosen.ID, "light": val})
			} else {
				_, err = c.sessionCmd(ctx, st.Serial, "set_aux_"+chosen.ID, nil)
			}
			if err != nil {
				return err
			}
			chosen.On = !chosen.On
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, chosen)
		}
		fmt.Printf("%s -> %s\n", chosen.Label, onOff(chosen.On))
		return nil
	})
}

func runHomeSwitch(ctx context.Context, kind string, args []string, asJSON bool) error {
	if len(args) < 2 {
		return fmt.Errorf("usage: pool %s <pool|spa> <on|off|toggle>", kind)
	}
	body := strings.ToLower(args[0])
	action := strings.ToLower(args[1])
	if body != "pool" && body != "spa" && body != "solar" {
		return fmt.Errorf("invalid target %q (use pool or spa)", body)
	}
	if err := validateSwitchAction(action); err != nil {
		return err
	}
	return config.WithLock("pool-op", func() error {
		cfg, err := LoadConfig()
		if err != nil {
			return err
		}
		c, err := newClient(cfg)
		if err != nil {
			return err
		}
		st, err := c.fetchStatus(ctx)
		if err != nil {
			return err
		}
		if err := requireOnline(st); err != nil {
			return err
		}
		var curOn bool
		key := body + "_" + kind
		switch key {
		case "pool_pump":
			curOn = st.PoolPump
		case "spa_pump":
			curOn = st.SpaPump
		case "pool_heater":
			curOn = st.PoolHeater != "off"
		case "spa_heater":
			curOn = st.SpaHeater != "off"
		case "solar_heater":
			curOn = st.SolarHeat != "off"
		default:
			return fmt.Errorf("unsupported switch %q", key)
		}
		if action == "toggle" || (action == "on" && !curOn) || (action == "off" && curOn) {
			if _, err := c.sessionCmd(ctx, st.Serial, "set_"+key, nil); err != nil {
				return err
			}
			curOn = !curOn
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"key": key, "on": curOn})
		}
		fmt.Printf("%s -> %s\n", key, onOff(curOn))
		return nil
	})
}

func parsePoolTemp(input, sysUnit string) (int, bool, error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, false, fmt.Errorf("invalid temp %q", input)
	}
	explicitUnit := ""
	last := s[len(s)-1]
	if last == 'c' || last == 'C' {
		explicitUnit = "C"
		s = strings.TrimRight(s[:len(s)-1], "° ")
	} else if last == 'f' || last == 'F' {
		explicitUnit = "F"
		s = strings.TrimRight(s[:len(s)-1], "° ")
	} else {
		s = strings.TrimRight(s, "° ")
	}
	rel := strings.HasPrefix(s, "+") || strings.HasPrefix(s, "-")
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, false, fmt.Errorf("invalid temp %q", input)
	}
	su := strings.ToUpper(strings.TrimSpace(sysUnit))
	if su == "" {
		su = "F"
	}
	if explicitUnit != "" && explicitUnit != su {
		if rel {
			if explicitUnit == "C" && su == "F" {
				v = int(float64(v)*9.0/5.0 + 0.5)
			} else if explicitUnit == "F" && su == "C" {
				v = int(float64(v)*5.0/9.0 + 0.5)
			}
		} else {
			if explicitUnit == "C" && su == "F" {
				v = int(float64(v)*9.0/5.0 + 32.5)
			} else if explicitUnit == "F" && su == "C" {
				v = int((float64(v)-32.0)*5.0/9.0 + 0.5)
			}
		}
	}
	return v, rel, nil
}

func validatePoolTempRange(temp int, sysUnit string) error {
	if strings.EqualFold(sysUnit, "C") {
		if temp < 5 || temp > 40 {
			return fmt.Errorf("target temp %d°C out of safe pool/spa range (5–40°C)", temp)
		}
		return nil
	}
	if temp < 40 || temp > 104 {
		return fmt.Errorf("target temp %d°F out of safe pool/spa range (40–104°F)", temp)
	}
	return nil
}

func runTemp(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: hctl pool temp <pool|spa> <deg|+N|-N>")
	}
	body := strings.ToLower(args[0])
	if body != "pool" && body != "spa" {
		return fmt.Errorf("invalid body %q (use pool or spa)", body)
	}
	return config.WithLock("pool-op", func() error {
		cfg, err := LoadConfig()
		if err != nil {
			return err
		}
		c, err := newClient(cfg)
		if err != nil {
			return err
		}
		st, err := c.fetchStatus(ctx)
		if err != nil {
			return err
		}
		if err := requireOnline(st); err != nil {
			return err
		}
		val, rel, err := parsePoolTemp(args[1], st.TempUnit)
		if err != nil {
			return err
		}
		poolSP, poolErr := strconv.Atoi(strings.TrimSpace(st.PoolSetPt))
		if poolErr != nil || poolSP <= 0 {
			return fmt.Errorf("pool set point unavailable from controller (%q)", st.PoolSetPt)
		}
		hasSpa := strings.TrimSpace(st.SpaSetPt) != ""
		var spaSP int
		if hasSpa || body == "spa" {
			var spaErr error
			spaSP, spaErr = strconv.Atoi(strings.TrimSpace(st.SpaSetPt))
			if spaErr != nil || spaSP <= 0 {
				return fmt.Errorf("spa set point unavailable from controller (%q)", st.SpaSetPt)
			}
		}
		if body == "pool" {
			if rel {
				poolSP += val
			} else {
				poolSP = val
			}
			if err := validatePoolTempRange(poolSP, st.TempUnit); err != nil {
				return err
			}
		} else {
			if rel {
				spaSP += val
			} else {
				spaSP = val
			}
			if err := validatePoolTempRange(spaSP, st.TempUnit); err != nil {
				return err
			}
		}
		params := map[string]string{}
		if hasSpa {
			params["temp1"] = strconv.Itoa(spaSP)
			params["temp2"] = strconv.Itoa(poolSP)
		} else {
			params["temp1"] = strconv.Itoa(poolSP)
		}
		if _, err := c.sessionCmd(ctx, st.Serial, "set_temps", params); err != nil {
			return err
		}
		target := poolSP
		if body == "spa" {
			target = spaSP
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"body": body, "set_point": target, "unit": st.TempUnit})
		}
		fmt.Printf("%s target -> %d°%s\n", body, target, st.TempUnit)
		return nil
	})
}

func runAux(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: hctl pool aux <name|id> <on|off|toggle>")
	}
	target, action := args[0], strings.ToLower(args[1])
	if err := validateSwitchAction(action); err != nil {
		return err
	}
	return config.WithLock("pool-op", func() error {
		cfg, err := LoadConfig()
		if err != nil {
			return err
		}
		c, err := newClient(cfg)
		if err != nil {
			return err
		}
		st, err := c.fetchStatus(ctx)
		if err != nil {
			return err
		}
		if err := requireOnline(st); err != nil {
			return err
		}
		chosen, err := findDevice(st.Auxes, target)
		if err != nil {
			return err
		}
		if action == "toggle" || (action == "on" && !chosen.On) || (action == "off" && chosen.On) {
			if _, err := c.sessionCmd(ctx, st.Serial, "set_aux_"+chosen.ID, nil); err != nil {
				return err
			}
			chosen.On = !chosen.On
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, chosen)
		}
		fmt.Printf("%s -> %s\n", chosen.Label, onOff(chosen.On))
		return nil
	})
}

func runScene(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: pool scene <name|id>")
	}
	target := strings.Join(args, " ")
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	st, err := c.fetchStatus(ctx)
	if err != nil {
		return err
	}
	if err := requireOnline(st); err != nil {
		return err
	}
	chosen, err := findDevice(st.OneTouch, target)
	if err != nil {
		return err
	}
	if _, err := c.sessionCmd(ctx, st.Serial, "set_onetouch_"+chosen.ID, nil); err != nil {
		return err
	}
	chosen.On = !chosen.On
	if asJSON {
		return output.PrintJSON(os.Stdout, chosen)
	}
	fmt.Printf("Triggered scene %s\n", chosen.Label)
	return nil
}

func dash(s string) string {
	if s == "" {
		return "--"
	}
	return s
}

func onOff(b bool) string {
	if b {
		return "ON"
	}
	return "OFF"
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Sign in to iAquaLink"},
			{Value: "status", Desc: "Show pool & spa status"},
			{Value: "light", Desc: "Control pool/spa light"},
			{Value: "pump", Desc: "Control pool or spa pump"},
			{Value: "heater", Desc: "Control pool or spa heater"},
			{Value: "temp", Desc: "Set pool or spa target temp"},
			{Value: "aux", Desc: "Control aux equipment"},
			{Value: "scene", Desc: "Trigger OneTouch scene"},
		})
		return
	}
	var cached []DeviceItem
	_ = config.LoadCacheJSON(deviceCacheFile, &cached)

	switch args[0] {
	case "light":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "on", Desc: "Turn light on"},
				{Value: "off", Desc: "Turn light off"},
				{Value: "toggle", Desc: "Toggle light"},
			})
		} else if len(args) == 3 {
			var cands []complete.Candidate
			for _, d := range cached {
				if d.Kind == "light" {
					cands = append(cands, complete.Candidate{Value: d.Slug, Desc: d.Label})
				}
			}
			complete.Print(os.Stdout, prefix, cands)
		}
	case "pump", "heater", "temp":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "pool", Desc: "Pool"},
				{Value: "spa", Desc: "Spa"},
			})
		} else if len(args) == 3 && args[0] != "temp" {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "on"}, {Value: "off"}, {Value: "toggle"},
			})
		}
	case "aux":
		if len(args) == 2 {
			var cands []complete.Candidate
			for _, d := range cached {
				if d.Kind == "aux" && !d.Hidden {
					cands = append(cands, complete.Candidate{Value: d.Slug, Desc: d.Label})
				}
			}
			complete.Print(os.Stdout, prefix, cands)
		} else if len(args) == 3 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "on"}, {Value: "off"}, {Value: "toggle"},
			})
		}
	case "scene", "onetouch":
		if len(args) == 2 {
			var cands []complete.Candidate
			for _, d := range cached {
				if d.Kind == "onetouch" {
					cands = append(cands, complete.Candidate{Value: d.Slug, Desc: d.Label})
				}
			}
			complete.Print(os.Stdout, prefix, cands)
		}
	}
}
