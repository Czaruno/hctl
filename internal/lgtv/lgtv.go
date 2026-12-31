package lgtv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const cacheFile = "lgtv-devices.json"

type TVConfig struct {
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	IP        string `json:"ip"`
	MAC       string `json:"mac,omitempty"`
	Model     string `json:"model,omitempty"`
	ClientKey string `json:"client_key,omitempty"`
}

type Config struct {
	TVs []TVConfig `json:"tvs"`
}

type AppInfo struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Slug  string `json:"slug"`
}

type InputInfo struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	Slug      string `json:"slug"`
	Connected bool   `json:"connected"`
}

type TVStatus struct {
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	IP     string `json:"ip"`
	Power  string `json:"power"` // on or off/standby
	Volume *int   `json:"volume,omitempty"`
	Muted  *bool  `json:"muted,omitempty"`
	AppID  string `json:"app_id,omitempty"`
}

func LoadConfig() Config {
	var cfg Config
	_ = config.Load("lgtv", &cfg)
	return cfg
}

func IsConfigured() bool {
	cfg := LoadConfig()
	for _, tv := range cfg.TVs {
		if tv.ClientKey != "" {
			return true
		}
	}
	return false
}

// Discover finds LG webOS TVs on LAN via avahi-browse (_airplay._tcp / _googlecast._tcp).
func Discover(ctx context.Context) ([]TVConfig, error) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "avahi-browse", "-artp").Output()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("discover LG TVs via avahi-browse: %w", err)
	}

	byIP := make(map[string]*TVConfig)
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "=;") {
			continue
		}
		fields := strings.Split(line, ";")
		if len(fields) < 10 || fields[2] != "IPv4" {
			continue
		}
		ip := fields[7]
		txt := fields[9]
		low := strings.ToLower(txt + " " + fields[3])
		if !strings.Contains(low, "webos") && !strings.Contains(low, "lg electronics") {
			continue
		}
		tv, ok := byIP[ip]
		if !ok {
			tv = &TVConfig{IP: ip}
			byIP[ip] = tv
		}
		if fn := config.ExtractAvahiTXT(txt, "fn"); fn != "" {
			tv.Name = cleanLGName(fn)
		} else if tv.Name == "" {
			tv.Name = cleanLGName(config.UnescapeAvahi(fields[3]))
		}
		if md := config.ExtractAvahiTXT(txt, "model"); md != "" {
			tv.Model = md
		} else if md := config.ExtractAvahiTXT(txt, "md"); md != "" && tv.Model == "" {
			tv.Model = md
		}
		if sn := config.ExtractAvahiTXT(txt, "serialNumber"); sn != "" {
			if parts := strings.Split(sn, "_"); len(parts) == 2 && strings.Count(parts[1], ":") == 5 {
				tv.MAC = strings.ToLower(parts[1])
			}
		}
	}

	// Merge any saved client_keys / custom names from config.
	saved := LoadConfig()
	savedByIP := map[string]TVConfig{}
	for _, s := range saved.TVs {
		savedByIP[s.IP] = s
	}

	var list []TVConfig
	for _, tv := range byIP {
		if tv.Name == "" {
			tv.Name = "LG TV " + tv.IP
		}
		if s, ok := savedByIP[tv.IP]; ok {
			if s.Name != "" {
				tv.Name = s.Name
			}
			if s.ClientKey != "" {
				tv.ClientKey = s.ClientKey
			}
			if s.MAC != "" && tv.MAC == "" {
				tv.MAC = s.MAC
			}
		}
		tv.Slug = output.Slug(tv.Name)
		list = append(list, *tv)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })
	if len(list) == 0 {
		return nil, errors.New("no LG webOS TVs discovered on LAN")
	}
	// Cache without client keys.
	cache := make([]TVConfig, len(list))
	for i, tv := range list {
		cache[i] = TVConfig{Name: tv.Name, Slug: tv.Slug, IP: tv.IP, MAC: tv.MAC, Model: tv.Model}
	}
	_ = config.SaveCacheJSON(cacheFile, cache)
	return list, nil
}

func cleanLGName(s string) string {
	if unq, err := url.PathUnescape(s); err == nil {
		s = unq
	}
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "[LG] webOS TV ")
	s = strings.TrimPrefix(s, "[LG] ")
	return strings.TrimSpace(s)
}

// PublicTV omits ClientKey so JSON output never leaks pairing secrets.
type PublicTV struct {
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	IP     string `json:"ip"`
	MAC    string `json:"mac,omitempty"`
	Model  string `json:"model,omitempty"`
	Paired bool   `json:"paired"`
}

func publicTVs(tvs []TVConfig) []PublicTV {
	out := make([]PublicTV, len(tvs))
	for i, t := range tvs {
		out[i] = PublicTV{
			Name:   t.Name,
			Slug:   t.Slug,
			IP:     t.IP,
			MAC:    t.MAC,
			Model:  t.Model,
			Paired: t.ClientKey != "",
		}
	}
	return out
}

// ssapClient speaks LG webOS SSAP over WebSocket.
type ssapClient struct {
	ws    *wsConn
	reqID int
}

func connectSSAP(ctx context.Context, ip, clientKey string, pairTimeout time.Duration) (*ssapClient, string, error) {
	ws, err := dialWS(ctx, ip, true)
	if err != nil {
		ws, err = dialWS(ctx, ip, false)
		if err != nil {
			return nil, "", fmt.Errorf("connect to LG TV %s: %w", ip, err)
		}
	}

	payload := map[string]any{
		"forcePairing": false,
		"pairingType":  "PROMPT",
		"manifest": map[string]any{
			"manifestVersion": 1,
			"appVersion":      "1.1",
			"signed": map[string]any{
				"created":              "20140509",
				"appId":                "com.hctl.lgtv",
				"vendorId":             "com.hctl",
				"localizedAppNames":    map[string]string{"": "hctl"},
				"localizedVendorNames": map[string]string{"": "hctl"},
				"serial":               "2f930e2d2cfe083771f68e4fe7bb07",
			},
			"permissions": []string{
				"LAUNCH", "LAUNCH_WEBAPP", "APP_TO_APP", "CLOSE", "TEST_OPEN", "TEST_PROTECTED",
				"CONTROL_AUDIO", "CONTROL_DISPLAY", "CONTROL_INPUT_JOYSTICK",
				"CONTROL_INPUT_MEDIA_RECORDING", "CONTROL_INPUT_MEDIA_PLAYBACK",
				"CONTROL_INPUT_TV", "CONTROL_POWER", "READ_APP_STATUS",
				"READ_CURRENT_CHANNEL", "READ_INPUT_DEVICE_LIST", "READ_NETWORK_STATE",
				"READ_RUNNING_APPS", "READ_TV_CHANNEL_LIST", "WRITE_NOTIFICATION_TOAST",
				"READ_POWER_STATE", "READ_COUNTRY_INFO", "CONTROL_INPUT_TEXT",
				"CONTROL_MOUSE_AND_KEYBOARD",
			},
		},
	}
	if clientKey != "" {
		payload["client-key"] = clientKey
	}

	regMsg, _ := json.Marshal(map[string]any{
		"id":      "reg_1",
		"type":    "register",
		"payload": payload,
	})
	if err := ws.WriteText(regMsg); err != nil {
		ws.Close()
		return nil, "", err
	}

	deadline := time.Now().Add(pairTimeout)
	for time.Now().Before(deadline) {
		raw, err := ws.ReadText(time.Until(deadline))
		if err != nil {
			ws.Close()
			return nil, "", fmt.Errorf("LG TV registration failed: %w", err)
		}
		var resp struct {
			Type    string          `json:"type"`
			Error   string          `json:"error"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(raw, &resp) != nil {
			continue
		}
		switch resp.Type {
		case "registered":
			var p struct {
				ClientKey string `json:"client-key"`
			}
			_ = json.Unmarshal(resp.Payload, &p)
			key := p.ClientKey
			if key == "" {
				key = clientKey
			}
			return &ssapClient{ws: ws}, key, nil
		case "error":
			ws.Close()
			return nil, "", fmt.Errorf("LG TV rejected pairing: %s", resp.Error)
		case "response":
			// PROMPT shown on TV screen; wait for user to click Accept.
		}
	}
	ws.Close()
	return nil, "", errors.New("timed out waiting for pairing approval on LG TV screen")
}

func (c *ssapClient) Close() error { return c.ws.Close() }

func (c *ssapClient) Request(uri string, payload any) (json.RawMessage, error) {
	c.reqID++
	id := fmt.Sprintf("req_%d", c.reqID)
	msg := map[string]any{
		"id":   id,
		"type": "request",
		"uri":  uri,
	}
	if payload != nil {
		msg["payload"] = payload
	}
	b, _ := json.Marshal(msg)
	if err := c.ws.WriteText(b); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		raw, err := c.ws.ReadText(time.Until(deadline))
		if err != nil {
			return nil, err
		}
		var resp struct {
			ID      string          `json:"id"`
			Type    string          `json:"type"`
			Error   string          `json:"error"`
			Payload json.RawMessage `json:"payload"`
		}
		if json.Unmarshal(raw, &resp) != nil || resp.ID != id {
			continue
		}
		if resp.Type == "error" {
			return nil, fmt.Errorf("LG TV %s: %s", uri, resp.Error)
		}
		return resp.Payload, nil
	}
	return nil, fmt.Errorf("timeout waiting for LG TV response to %s", uri)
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
	case "sync", "discover":
		return runSync(ctx, asJSON)
	case "login", "pair":
		return runLogin(ctx, args[1:], asJSON)
	case "list", "ls":
		return runList(ctx, asJSON)
	case "status":
		return runStatus(ctx, args[1:], asJSON)
	case "on", "wake":
		return runWake(ctx, args[1:], asJSON)
	case "off":
		return runSimple(ctx, "off", "ssap://system/turnOff", nil, args[1:], asJSON)
	case "vol", "volume":
		return runVolume(ctx, args[1:], asJSON)
	case "mute":
		return runSimple(ctx, "mute", "ssap://audio/setMute", map[string]any{"mute": true}, args[1:], asJSON)
	case "unmute":
		return runSimple(ctx, "unmute", "ssap://audio/setMute", map[string]any{"mute": false}, args[1:], asJSON)
	case "play":
		return runSimple(ctx, "play", "ssap://media.controls/play", nil, args[1:], asJSON)
	case "pause":
		return runSimple(ctx, "pause", "ssap://media.controls/pause", nil, args[1:], asJSON)
	case "inputs":
		return runInputs(ctx, args[1:], asJSON)
	case "input":
		return runSwitchInput(ctx, args[1:], asJSON)
	case "apps":
		return runApps(ctx, args[1:], asJSON)
	case "app", "launch":
		return runLaunchApp(ctx, args[1:], asJSON)
	case "toast":
		return runToast(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown lgtv command %q (run 'lgtv help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`lgtv — LG webOS TV local CLI (SSAP WebSocket + Wake-on-LAN)

Usage:
  lgtv sync                         Discover LG webOS TVs on LAN
  lgtv login [tv]                   Pair with TV (click Accept on TV screen once)
  lgtv list [--json]                List known LG TVs
  lgtv status [tv] [--json]         Show power, volume, mute, current app
  lgtv on [tv]                      Wake TV via Wake-on-LAN
  lgtv off [tv]                     Turn TV off
  lgtv vol [tv] <0-100|+N|-N>       Set or adjust volume
  lgtv mute|unmute [tv]
  lgtv play|pause [tv]
  lgtv inputs [tv] [--json]         List HDMI/external inputs
  lgtv input [tv] <hdmi1|...>       Switch HDMI input
  lgtv apps [tv] [--json]           List installed apps
  lgtv app [tv] <app-name-or-id>    Launch an app (e.g. youtube, netflix)
  lgtv toast [tv] <message>         Show a toast notification on screen
`)
}

func allTVs(ctx context.Context) ([]TVConfig, error) {
	cfg := LoadConfig()
	if len(cfg.TVs) > 0 {
		return cfg.TVs, nil
	}
	var cached []TVConfig
	if config.LoadCacheJSON(cacheFile, &cached) == nil && len(cached) > 0 {
		return cached, nil
	}
	return Discover(ctx)
}

func resolveTV(ctx context.Context, query string) (TVConfig, error) {
	tvs, err := allTVs(ctx)
	if err != nil {
		return TVConfig{}, err
	}
	if query == "" {
		if len(tvs) == 1 {
			return tvs[0], nil
		}
		var slugs []string
		for _, t := range tvs {
			slugs = append(slugs, t.Slug)
		}
		return TVConfig{}, fmt.Errorf("multiple LG TVs found (%s); specify one", strings.Join(slugs, ", "))
	}
	qSlug := output.Slug(query)
	if qSlug == "" {
		return TVConfig{}, fmt.Errorf("no LG TV matching %q", query)
	}
	for _, t := range tvs {
		if t.Slug == qSlug || t.IP == query {
			return t, nil
		}
	}
	var matches []TVConfig
	for _, t := range tvs {
		if output.MatchesQuery(query, t.Slug, t.Name, t.Model) {
			matches = append(matches, t)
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
		return TVConfig{}, fmt.Errorf("ambiguous LG TV %q: %s", query, strings.Join(slugs, ", "))
	}
	return TVConfig{}, fmt.Errorf("no LG TV matching %q", query)
}

func runSync(ctx context.Context, asJSON bool) error {
	tvs, err := Discover(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, publicTVs(tvs))
	}
	printTVTable(tvs)
	return nil
}

func runList(ctx context.Context, asJSON bool) error {
	tvs, err := allTVs(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, publicTVs(tvs))
	}
	printTVTable(tvs)
	return nil
}

func printTVTable(tvs []TVConfig) {
	rows := make([][]string, 0, len(tvs))
	for _, t := range tvs {
		paired := "no"
		if t.ClientKey != "" {
			paired = "yes"
		}
		rows = append(rows, []string{t.Slug, t.Name, t.IP, t.MAC, paired})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "IP", "MAC", "PAIRED"}, rows)
}

func runLogin(ctx context.Context, args []string, asJSON bool) error {
	tvs, _ := Discover(ctx)
	var tv TVConfig
	if len(args) > 0 {
		found, err := resolveTV(ctx, args[0])
		if err == nil {
			tv = found
		} else {
			tv = TVConfig{IP: args[0], Name: args[0], Slug: output.Slug(args[0])}
		}
	} else if len(tvs) > 0 {
		tv = tvs[0]
	}

	ip, err := config.PromptLine("LG TV IP address", tv.IP)
	if err != nil {
		return err
	}
	name, err := config.PromptLine("Friendly name (e.g. living-room)", tv.Name)
	if err != nil {
		return err
	}
	mac, err := config.PromptLine("MAC address (for Wake-on-LAN)", tv.MAC)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Connecting to LG TV at %s — click ACCEPT on the TV screen...\n", ip)
	client, key, err := connectSSAP(ctx, ip, tv.ClientKey, 60*time.Second)
	if err != nil {
		return err
	}
	_ = client.Close()

	tv.IP = ip
	tv.Name = name
	tv.Slug = output.Slug(name)
	tv.MAC = strings.ToLower(strings.TrimSpace(mac))
	tv.ClientKey = key

	cfg := LoadConfig()
	updated := false
	for i := range cfg.TVs {
		if cfg.TVs[i].IP == tv.IP || cfg.TVs[i].Slug == tv.Slug {
			cfg.TVs[i] = tv
			updated = true
			break
		}
	}
	if !updated {
		cfg.TVs = append(cfg.TVs, tv)
	}
	if err := config.Save("lgtv", cfg); err != nil {
		return err
	}
	// Update cache without key.
	cache := make([]TVConfig, len(cfg.TVs))
	for i, t := range cfg.TVs {
		cache[i] = TVConfig{Name: t.Name, Slug: t.Slug, IP: t.IP, MAC: t.MAC, Model: t.Model}
	}
	_ = config.SaveCacheJSON(cacheFile, cache)

	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"slug": tv.Slug, "name": tv.Name, "ip": tv.IP, "paired": true})
	}
	fmt.Printf("Paired with %s (%s) and saved client key.\n", tv.Name, tv.IP)
	return nil
}

func dialPaired(ctx context.Context, tv TVConfig) (*ssapClient, error) {
	if tv.ClientKey == "" {
		return nil, fmt.Errorf("LG TV %s is not paired yet (run 'lgtv login')", tv.Slug)
	}
	c, _, err := connectSSAP(ctx, tv.IP, tv.ClientKey, 6*time.Second)
	return c, err
}

func runStatus(ctx context.Context, args []string, asJSON bool) error {
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	tv, err := resolveTV(ctx, query)
	if err != nil {
		return err
	}
	st := TVStatus{Name: tv.Name, Slug: tv.Slug, IP: tv.IP, Power: "off"}
	c, err := dialPaired(ctx, tv)
	if err == nil {
		defer c.Close()
		st.Power = "on"
		if raw, err := c.Request("ssap://audio/getVolume", nil); err == nil {
			var v struct {
				Volume int  `json:"volume"`
				Muted  bool `json:"muted"`
				Status struct {
					Volume int  `json:"volume"`
					Mute   bool `json:"muteStatus"`
				} `json:"volumeStatus"`
			}
			if json.Unmarshal(raw, &v) == nil {
				vol := v.Volume
				muted := v.Muted
				if vol == 0 && v.Status.Volume > 0 {
					vol = v.Status.Volume
				}
				if v.Status.Mute {
					muted = true
				}
				st.Volume = &vol
				st.Muted = &muted
			}
		}
		if raw, err := c.Request("ssap://com.webos.applicationManager/getForegroundAppInfo", nil); err == nil {
			var a struct {
				AppID string `json:"appId"`
			}
			if json.Unmarshal(raw, &a) == nil {
				st.AppID = a.AppID
			}
		}
	} else if tv.ClientKey == "" || strings.Contains(err.Error(), "rejected pairing") {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	volStr := "-"
	if st.Volume != nil {
		volStr = fmt.Sprintf("%d%%", *st.Volume)
		if st.Muted != nil && *st.Muted {
			volStr += " (muted)"
		}
	}
	fmt.Printf("%s (%s): %s | vol %s | app %s\n", st.Name, st.IP, st.Power, volStr, st.AppID)
	return nil
}

func runWake(ctx context.Context, args []string, asJSON bool) error {
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	tv, err := resolveTV(ctx, query)
	if err != nil {
		return err
	}
	if tv.MAC == "" {
		return fmt.Errorf("no MAC address saved for %s (run 'lgtv login' or 'lgtv sync')", tv.Slug)
	}
	if err := sendWakeOnLAN(tv.MAC); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"tv": tv.Slug, "action": "wake", "mac": tv.MAC})
	}
	fmt.Printf("Sent Wake-on-LAN to %s (%s)\n", tv.Name, tv.MAC)
	return nil
}

func runSimple(ctx context.Context, action, uri string, payload any, args []string, asJSON bool) error {
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	tv, err := resolveTV(ctx, query)
	if err != nil {
		return err
	}
	c, err := dialPaired(ctx, tv)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Request(uri, payload); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"tv": tv.Slug, "action": action})
	}
	fmt.Printf("%s -> %s\n", tv.Name, action)
	return nil
}

// splitTVAndArg supports both `lgtv vol 20` (single TV) and `lgtv vol living-room 20`.
func splitTVAndArg(ctx context.Context, args []string) (TVConfig, string, error) {
	if len(args) == 0 {
		return TVConfig{}, "", errors.New("missing argument")
	}
	if len(args) == 1 {
		tv, err := resolveTV(ctx, "")
		return tv, args[0], err
	}
	tv, err := resolveTV(ctx, args[0])
	if err != nil {
		return TVConfig{}, "", err
	}
	return tv, strings.Join(args[1:], " "), nil
}

func runVolume(ctx context.Context, args []string, asJSON bool) error {
	tv, valArg, err := splitTVAndArg(ctx, args)
	if err != nil {
		return errors.New("usage: lgtv vol [tv] <0-100|+N|-N>")
	}
	raw := strings.TrimSuffix(strings.TrimSpace(valArg), "%")
	rel := strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "-")
	val, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid volume %q", valArg)
	}
	c, err := dialPaired(ctx, tv)
	if err != nil {
		return err
	}
	defer c.Close()

	target := val
	if rel {
		curRaw, err := c.Request("ssap://audio/getVolume", nil)
		if err != nil {
			return err
		}
		var v struct {
			Volume int `json:"volume"`
			Status struct {
				Volume int `json:"volume"`
			} `json:"volumeStatus"`
		}
		_ = json.Unmarshal(curRaw, &v)
		cur := v.Volume
		if cur == 0 && v.Status.Volume > 0 {
			cur = v.Status.Volume
		}
		target = cur + val
	}
	if target < 0 {
		target = 0
	}
	if target > 100 {
		target = 100
	}
	if _, err := c.Request("ssap://audio/setVolume", map[string]any{"volume": target}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"tv": tv.Slug, "volume": target})
	}
	fmt.Printf("%s volume -> %d%%\n", tv.Name, target)
	return nil
}

func runInputs(ctx context.Context, args []string, asJSON bool) error {
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	tv, err := resolveTV(ctx, query)
	if err != nil {
		return err
	}
	c, err := dialPaired(ctx, tv)
	if err != nil {
		return err
	}
	defer c.Close()
	raw, err := c.Request("ssap://tv/getExternalInputList", nil)
	if err != nil {
		return err
	}
	var resp struct {
		Devices []struct {
			ID        string `json:"id"`
			Label     string `json:"label"`
			Connected bool   `json:"connected"`
		} `json:"devices"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return err
	}
	var list []InputInfo
	for _, d := range resp.Devices {
		list = append(list, InputInfo{ID: d.ID, Label: d.Label, Slug: output.Slug(d.ID), Connected: d.Connected})
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	rows := make([][]string, 0, len(list))
	for _, in := range list {
		conn := "no"
		if in.Connected {
			conn = "yes"
		}
		rows = append(rows, []string{in.ID, in.Label, conn})
	}
	output.Table(os.Stdout, []string{"ID", "LABEL", "CONNECTED"}, rows)
	return nil
}

func runSwitchInput(ctx context.Context, args []string, asJSON bool) error {
	tv, inputArg, err := splitTVAndArg(ctx, args)
	if err != nil {
		return errors.New("usage: lgtv input [tv] <HDMI_1|hdmi1|...>")
	}
	inputID := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(inputArg), "-", "_"))
	if strings.HasPrefix(inputID, "HDMI") && !strings.Contains(inputID, "_") {
		inputID = "HDMI_" + strings.TrimPrefix(inputID, "HDMI")
	}
	c, err := dialPaired(ctx, tv)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Request("ssap://tv/switchInput", map[string]any{"inputId": inputID}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"tv": tv.Slug, "input": inputID})
	}
	fmt.Printf("%s input -> %s\n", tv.Name, inputID)
	return nil
}

func runApps(ctx context.Context, args []string, asJSON bool) error {
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	tv, err := resolveTV(ctx, query)
	if err != nil {
		return err
	}
	c, err := dialPaired(ctx, tv)
	if err != nil {
		return err
	}
	defer c.Close()
	raw, err := c.Request("ssap://com.webos.applicationManager/listLaunchPoints", nil)
	if err != nil {
		return err
	}
	var resp struct {
		LaunchPoints []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		} `json:"launchPoints"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return err
	}
	var apps []AppInfo
	for _, lp := range resp.LaunchPoints {
		apps = append(apps, AppInfo{ID: lp.ID, Title: lp.Title, Slug: output.Slug(lp.Title)})
	}
	sort.Slice(apps, func(i, j int) bool { return apps[i].Title < apps[j].Title })
	if asJSON {
		return output.PrintJSON(os.Stdout, apps)
	}
	rows := make([][]string, 0, len(apps))
	for _, a := range apps {
		rows = append(rows, []string{a.Slug, a.Title, a.ID})
	}
	output.Table(os.Stdout, []string{"SLUG", "APP", "ID"}, rows)
	return nil
}

func runLaunchApp(ctx context.Context, args []string, asJSON bool) error {
	tv, appArg, err := splitTVAndArg(ctx, args)
	if err != nil {
		return errors.New("usage: lgtv app [tv] <app-name-or-id>")
	}
	c, err := dialPaired(ctx, tv)
	if err != nil {
		return err
	}
	defer c.Close()

	appID := appArg
	if !strings.Contains(appArg, ".") {
		if raw, err := c.Request("ssap://com.webos.applicationManager/listLaunchPoints", nil); err == nil {
			var resp struct {
				LaunchPoints []struct {
					ID    string `json:"id"`
					Title string `json:"title"`
				} `json:"launchPoints"`
			}
			if json.Unmarshal(raw, &resp) == nil {
				for _, lp := range resp.LaunchPoints {
					if output.MatchesQuery(appArg, lp.Title, lp.ID) {
						appID = lp.ID
						break
					}
				}
			}
		}
	}
	if _, err := c.Request("ssap://system.launcher/launch", map[string]any{"id": appID}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"tv": tv.Slug, "app_id": appID})
	}
	fmt.Printf("%s launched %s\n", tv.Name, appID)
	return nil
}

func runToast(ctx context.Context, args []string, asJSON bool) error {
	tv, msg, err := splitTVAndArg(ctx, args)
	if err != nil {
		return errors.New("usage: lgtv toast [tv] <message>")
	}
	c, err := dialPaired(ctx, tv)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Request("ssap://system.notifications/createToast", map[string]any{"message": msg}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"tv": tv.Slug, "toast": msg})
	}
	fmt.Printf("Sent toast to %s.\n", tv.Name)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "sync", Desc: "Discover LG TVs on LAN"},
			{Value: "login", Desc: "Pair with LG TV (Accept on screen)"},
			{Value: "list", Desc: "List known LG TVs"},
			{Value: "status", Desc: "Show TV power, volume, current app"},
			{Value: "on", Desc: "Wake TV via Wake-on-LAN"},
			{Value: "off", Desc: "Turn TV off"},
			{Value: "vol", Desc: "Set or adjust volume"},
			{Value: "mute", Desc: "Mute TV"},
			{Value: "unmute", Desc: "Unmute TV"},
			{Value: "play", Desc: "Media play"},
			{Value: "pause", Desc: "Media pause"},
			{Value: "inputs", Desc: "List HDMI inputs"},
			{Value: "input", Desc: "Switch HDMI input"},
			{Value: "apps", Desc: "List installed apps"},
			{Value: "app", Desc: "Launch app"},
			{Value: "toast", Desc: "Show on-screen message"},
		})
		return
	}
	var tvs []TVConfig
	if cfg := LoadConfig(); len(cfg.TVs) > 0 {
		tvs = cfg.TVs
	} else {
		_ = config.LoadCacheJSON(cacheFile, &tvs)
	}
	var cands []complete.Candidate
	for _, t := range tvs {
		cands = append(cands, complete.Candidate{Value: t.Slug, Desc: fmt.Sprintf("%s (%s)", t.Name, t.IP)})
	}
	if len(args) == 2 {
		complete.Print(os.Stdout, prefix, cands)
	}
}
