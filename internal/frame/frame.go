package frame

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const (
	serviceName = "frame"
	cacheFile   = "frame-device.json"
	artCache    = "frame-art.json"
)

// TVConfig is persisted in ~/.config/hctl/frame.json (0600). Token is a pairing secret.
type TVConfig struct {
	Name  string `json:"name"`
	Slug  string `json:"slug"`
	Host  string `json:"host"`
	MAC   string `json:"mac,omitempty"`
	Model string `json:"model,omitempty"`
	Token string `json:"token,omitempty"`
}

// PublicTV omits Token so JSON output never leaks pairing secrets.
type PublicTV struct {
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	Host   string `json:"host"`
	MAC    string `json:"mac,omitempty"`
	Model  string `json:"model,omitempty"`
	Paired bool   `json:"paired"`
}

type DeviceInfo struct {
	Name            string `json:"name,omitempty"`
	Model           string `json:"model,omitempty"`
	ModelName       string `json:"model_name,omitempty"`
	FrameTVSupport  bool   `json:"frame_tv_support"`
	OS              string `json:"os,omitempty"`
	FirmwareVersion string `json:"firmware_version,omitempty"`
	Resolution      string `json:"resolution,omitempty"`
	NetworkType     string `json:"network_type,omitempty"`
	WifiMac         string `json:"wifi_mac,omitempty"`
	IP              string `json:"ip,omitempty"`
	ID              string `json:"id,omitempty"`
}

type Status struct {
	Name       string      `json:"name"`
	Slug       string      `json:"slug"`
	Host       string      `json:"host"`
	MAC        string      `json:"mac,omitempty"`
	Power      string      `json:"power"` // on, standby, off
	ArtMode    string      `json:"art_mode,omitempty"`
	ContentID  string      `json:"content_id,omitempty"`
	Brightness string      `json:"brightness,omitempty"`
	Device     *DeviceInfo `json:"device,omitempty"`
	Paired     bool        `json:"paired"`
	Error      string      `json:"error,omitempty"`
}

type Artwork struct {
	ContentID  string `json:"content_id"`
	CategoryID string `json:"category_id,omitempty"`
	MatteID    string `json:"matte_id,omitempty"`
}

func LoadConfig() TVConfig {
	var cfg TVConfig
	_ = config.Load(serviceName, &cfg)
	if cfg.Slug == "" && cfg.Name != "" {
		cfg.Slug = output.Slug(cfg.Name)
	}
	if cfg.Slug == "" && cfg.Host != "" {
		cfg.Slug = "frame"
	}
	if cfg.Name == "" && cfg.Host != "" {
		cfg.Name = "Frame TV"
	}
	return cfg
}

func IsConfigured() bool {
	cfg := LoadConfig()
	return strings.TrimSpace(cfg.Host) != ""
}

func publicTV(cfg TVConfig) PublicTV {
	return PublicTV{
		Name:   cfg.Name,
		Slug:   cfg.Slug,
		Host:   cfg.Host,
		MAC:    cfg.MAC,
		Model:  cfg.Model,
		Paired: cfg.Token != "",
	}
}

func saveConfig(cfg TVConfig) error {
	if cfg.Name == "" {
		cfg.Name = "Frame TV"
	}
	if cfg.Slug == "" {
		cfg.Slug = output.Slug(cfg.Name)
	}
	if cfg.Slug == "" {
		cfg.Slug = "frame"
	}
	cfg.MAC = strings.ToLower(strings.TrimSpace(cfg.MAC))
	if err := config.Save(serviceName, cfg); err != nil {
		return err
	}
	cache := cfg
	cache.Token = ""
	_ = config.SaveCacheJSON(cacheFile, cache)
	return nil
}

func persistToken(cfg TVConfig, token string) TVConfig {
	if token != "" && token != cfg.Token {
		cfg.Token = token
		_ = saveConfig(cfg)
	}
	return cfg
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
	case "login", "pair":
		return runLogin(ctx, args[1:], asJSON)
	case "sync", "discover":
		return runSync(ctx, asJSON)
	case "list", "ls":
		return runList(asJSON)
	case "status":
		return runStatus(ctx, asJSON)
	case "wake", "on":
		return runWake(ctx, asJSON)
	case "power":
		return runPower(ctx, args[1:], asJSON)
	case "art":
		return runArt(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown frame command %q (run 'hctl frame help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`frame — Samsung The Frame TV (Tizen local WebSocket + Art Mode)

Usage:
  hctl frame login [--host <ip>] [--mac <mac>] [--name <name>]
                                  Pair with the TV (press Allow on the TV once)
  hctl frame sync [--json]        Refresh device info from http://<host>:8001/api/v2/
  hctl frame list [--json]        Show the configured Frame TV
  hctl frame status [--json]      Power, Art Mode, current artwork, device info
  hctl frame wake [--json]        Wake-on-LAN, then wait for the TV API
  hctl frame power on|off [--json]
                                  Remote-key power (see notes; wake is more reliable to turn on)
  hctl frame art list [--json]
  hctl frame art current [--json]
  hctl frame art select <content_id>
  hctl frame art upload <file.jpg> [--matte none] [--show]
  hctl frame art mode on|off
  hctl frame art brightness [value]
  hctl frame art matte <content_id> <matte>

Artwork deletion is not supported. hctl frame never deletes anything from the TV
and does not expose an art delete command.

Host and MAC come from config (~/.config/hctl/frame.json), written by 'hctl frame login'.
`)
}

func requireConfig() (TVConfig, error) {
	cfg := LoadConfig()
	if strings.TrimSpace(cfg.Host) == "" {
		return TVConfig{}, errors.New("Frame TV is not configured (run 'hctl frame login --host <ip> --mac <mac>')")
	}
	return cfg, nil
}

func runList(asJSON bool) error {
	cfg, err := requireConfig()
	if err != nil {
		return err
	}
	pub := publicTV(cfg)
	if asJSON {
		return output.PrintJSON(os.Stdout, []PublicTV{pub})
	}
	paired := "no"
	if pub.Paired {
		paired = "yes"
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "HOST", "MAC", "MODEL", "PAIRED"}, [][]string{
		{pub.Slug, pub.Name, pub.Host, pub.MAC, pub.Model, paired},
	})
	return nil
}

func parseLoginArgs(args []string) (host, mac, name string) {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--host", "--ip":
			if i+1 < len(args) {
				host = args[i+1]
				i++
			}
		case "--mac":
			if i+1 < len(args) {
				mac = args[i+1]
				i++
			}
		case "--name":
			if i+1 < len(args) {
				name = args[i+1]
				i++
			}
		}
	}
	return host, mac, name
}

func runLogin(ctx context.Context, args []string, asJSON bool) error {
	cfg := LoadConfig()
	hostFlag, macFlag, nameFlag := parseLoginArgs(args)

	host := firstNonEmpty(hostFlag, cfg.Host)
	mac := firstNonEmpty(macFlag, cfg.MAC)
	name := firstNonEmpty(nameFlag, cfg.Name, "Frame TV")

	interactive := hostFlag == "" && isTerminal()
	if interactive {
		var err error
		host, err = config.PromptLine("Frame TV IP address", host)
		if err != nil {
			return err
		}
		name, err = config.PromptLine("Friendly name", name)
		if err != nil {
			return err
		}
		mac, err = config.PromptLine("MAC address (for Wake-on-LAN)", mac)
		if err != nil {
			return err
		}
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return errors.New("usage: hctl frame login --host <ip> --mac <mac> [--name <name>]")
	}

	fmt.Fprintf(os.Stderr, "Connecting to Frame TV at %s — press ALLOW on the TV if prompted...\n", host)
	ch, token, err := dialChannel(ctx, host, remoteChannel, cfg.Token, false, pairTimeout)
	if err != nil {
		return err
	}
	_ = ch.Close()

	cfg.Host = host
	cfg.MAC = strings.ToLower(strings.TrimSpace(mac))
	cfg.Name = name
	cfg.Slug = output.Slug(name)
	if cfg.Slug == "" {
		cfg.Slug = "frame"
	}
	cfg.Token = token

	if info, err := fetchDeviceInfo(ctx, host); err == nil {
		if info.Device.ModelName != "" {
			cfg.Model = info.Device.ModelName
		}
		if cfg.MAC == "" && looksLikeMAC(info.Device.WifiMac) {
			cfg.MAC = strings.ToLower(info.Device.WifiMac)
		}
		if cfg.Name == "Frame TV" && info.Device.Name != "" {
			cfg.Name = info.Device.Name
			cfg.Slug = output.Slug(cfg.Name)
		}
	}

	if err := saveConfig(cfg); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{
			"slug": cfg.Slug, "name": cfg.Name, "host": cfg.Host, "mac": cfg.MAC, "paired": cfg.Token != "",
		})
	}
	fmt.Printf("Paired with %s (%s) and saved token.\n", cfg.Name, cfg.Host)
	return nil
}

func isTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// Discover refreshes cached device info from the configured host (and REST).
func Discover(ctx context.Context) (PublicTV, error) {
	cfg := LoadConfig()
	if cfg.Host == "" {
		var cached TVConfig
		if config.LoadCacheJSON(cacheFile, &cached) == nil && cached.Host != "" {
			cfg = cached
		}
	}
	if cfg.Host == "" {
		return PublicTV{}, errors.New("Frame TV is not configured (run 'hctl frame login --host <ip> --mac <mac>')")
	}
	info, err := fetchDeviceInfo(ctx, cfg.Host)
	if err != nil {
		// Still cache what we know so inventory can list the Frame while it sleeps.
		cache := cfg
		cache.Token = ""
		_ = config.SaveCacheJSON(cacheFile, cache)
		return publicTV(cfg), nil
	}
	if info.Device.ModelName != "" {
		cfg.Model = info.Device.ModelName
	}
	if info.Device.Name != "" && (cfg.Name == "" || cfg.Name == "Frame TV") {
		cfg.Name = info.Device.Name
		cfg.Slug = output.Slug(cfg.Name)
	}
	if cfg.MAC == "" && looksLikeMAC(info.Device.WifiMac) {
		cfg.MAC = strings.ToLower(info.Device.WifiMac)
	}
	if IsConfigured() {
		_ = saveConfig(cfg)
	} else {
		cache := cfg
		cache.Token = ""
		_ = config.SaveCacheJSON(cacheFile, cache)
	}
	return publicTV(cfg), nil
}

func runSync(ctx context.Context, asJSON bool) error {
	pub, err := Discover(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, pub)
	}
	fmt.Printf("%s (%s) model %s mac %s paired=%v\n", pub.Name, pub.Host, pub.Model, pub.MAC, pub.Paired)
	return nil
}

func deviceFromREST(info restInfo) *DeviceInfo {
	d := info.Device
	return &DeviceInfo{
		Name:            firstNonEmpty(d.Name, info.Name),
		Model:           d.Model,
		ModelName:       d.ModelName,
		FrameTVSupport:  strings.EqualFold(d.FrameTVSupport, "true"),
		OS:              d.OS,
		FirmwareVersion: d.FirmwareVersion,
		Resolution:      d.Resolution,
		NetworkType:     d.NetworkType,
		WifiMac:         d.WifiMac,
		IP:              d.IP,
		ID:              info.ID,
	}
}

func runStatus(ctx context.Context, asJSON bool) error {
	cfg, err := requireConfig()
	if err != nil {
		return err
	}
	st := Status{
		Name:   cfg.Name,
		Slug:   cfg.Slug,
		Host:   cfg.Host,
		MAC:    cfg.MAC,
		Power:  "off",
		Paired: cfg.Token != "",
	}

	info, err := fetchDeviceInfo(ctx, cfg.Host)
	if err != nil {
		st.Error = "TV API unreachable (asleep or off the network); try 'hctl frame wake'"
		if asJSON {
			return output.PrintJSON(os.Stdout, st)
		}
		fmt.Printf("%s (%s): off | %s\n", st.Name, st.Host, st.Error)
		return nil
	}
	st.Device = deviceFromREST(info)
	ps := strings.ToLower(strings.TrimSpace(info.Device.PowerState))
	switch ps {
	case "standby", "off":
		st.Power = "standby"
	default:
		st.Power = "on"
	}

	if cfg.Token != "" && st.Power == "on" {
		art, tok, aerr := openArt(ctx, cfg.Host, cfg.Token)
		if aerr == nil {
			cfg = persistToken(cfg, tok)
			defer art.Close()
			if mode, err := art.getArtMode(); err == nil && mode != "" {
				st.ArtMode = mode
			}
			if cur, err := art.getCurrent(); err == nil {
				st.ContentID = stringField(cur, "content_id")
			}
			if b, err := art.getBrightness(); err == nil {
				st.Brightness = b
			}
		} else {
			st.Error = aerr.Error()
		}
	}

	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	art := st.ArtMode
	if art == "" {
		art = "-"
	}
	cid := st.ContentID
	if cid == "" {
		cid = "-"
	}
	model := ""
	if st.Device != nil {
		model = firstNonEmpty(st.Device.ModelName, st.Device.Model)
	}
	fmt.Printf("%s (%s): power %s | art %s | artwork %s | %s\n", st.Name, st.Host, st.Power, art, cid, model)
	return nil
}

func runWake(ctx context.Context, asJSON bool) error {
	cfg, err := requireConfig()
	if err != nil {
		return err
	}
	if cfg.MAC == "" {
		return errors.New("no MAC address saved for the Frame TV (run 'hctl frame login --mac <mac>')")
	}
	if err := sendWakeOnLAN(cfg.MAC); err != nil {
		return err
	}
	info, err := waitForAPI(ctx, cfg.Host, wakeTimeout)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{
			"action": "wake",
			"host":   cfg.Host,
			"mac":    cfg.MAC,
			"power":  strings.ToLower(info.Device.PowerState),
			"online": true,
		})
	}
	fmt.Printf("Frame TV %s is reachable after Wake-on-LAN (%s)\n", cfg.Host, cfg.MAC)
	return nil
}

func runPower(ctx context.Context, args []string, asJSON bool) error {
	if len(args) == 0 {
		return errors.New("usage: hctl frame power on|off")
	}
	cfg, err := requireConfig()
	if err != nil {
		return err
	}
	if cfg.Token == "" {
		return errors.New("Frame TV is not paired yet (run 'hctl frame login')")
	}
	switch strings.ToLower(args[0]) {
	case "on":
		return powerOn(ctx, cfg, asJSON)
	case "off":
		return powerOff(ctx, cfg, asJSON)
	default:
		return errors.New("usage: hctl frame power on|off")
	}
}

func powerOn(ctx context.Context, cfg TVConfig, asJSON bool) error {
	info, err := fetchDeviceInfo(ctx, cfg.Host)
	if err != nil {
		if cfg.MAC == "" {
			return fmt.Errorf("TV API unreachable and no MAC saved for Wake-on-LAN: %w", err)
		}
		if err := sendWakeOnLAN(cfg.MAC); err != nil {
			return err
		}
		info, err = waitForAPI(ctx, cfg.Host, wakeTimeout)
		if err != nil {
			return err
		}
	}
	ps := strings.ToLower(info.Device.PowerState)
	method := "already-on"
	if ps == "standby" || ps == "off" || ps == "" {
		tok, kerr := sendRemoteKey(ctx, cfg.Host, cfg.Token, "KEY_POWERON", "Click")
		cfg = persistToken(cfg, tok)
		if kerr != nil {
			tok, kerr = sendRemoteKey(ctx, cfg.Host, cfg.Token, "KEY_POWER", "Click")
			cfg = persistToken(cfg, tok)
			if kerr != nil {
				return kerr
			}
			method = "KEY_POWER"
		} else {
			method = "KEY_POWERON"
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": "power", "state": "on", "method": method})
	}
	fmt.Printf("%s power -> on (%s)\n", cfg.Name, method)
	return nil
}

func powerOff(ctx context.Context, cfg TVConfig, asJSON bool) error {
	tok, err := sendRemoteKey(ctx, cfg.Host, cfg.Token, "KEY_POWEROFF", "Click")
	cfg = persistToken(cfg, tok)
	method := "KEY_POWEROFF"
	if err != nil {
		tok, err = holdRemoteKey(ctx, cfg.Host, cfg.Token, "KEY_POWER", 3*time.Second)
		cfg = persistToken(cfg, tok)
		if err != nil {
			return err
		}
		method = "KEY_POWER hold"
	} else {
		// Some Frame firmwares ignore KEY_POWEROFF; if REST still says on, hold KEY_POWER.
		time.Sleep(1500 * time.Millisecond)
		if info, ierr := fetchDeviceInfo(ctx, cfg.Host); ierr == nil {
			ps := strings.ToLower(info.Device.PowerState)
			if ps == "on" || ps == "" {
				tok, herr := holdRemoteKey(ctx, cfg.Host, cfg.Token, "KEY_POWER", 3*time.Second)
				cfg = persistToken(cfg, tok)
				if herr == nil {
					method = "KEY_POWEROFF+KEY_POWER hold"
				}
			}
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": "power", "state": "off", "method": method})
	}
	fmt.Printf("%s power -> off (%s)\n", cfg.Name, method)
	return nil
}

func runArt(ctx context.Context, args []string, asJSON bool) error {
	if len(args) == 0 {
		return errors.New("usage: hctl frame art <list|current|select|upload|mode|brightness|matte>")
	}
	switch args[0] {
	case "delete", "rm", "remove":
		return errors.New("artwork deletion is not supported; hctl frame never deletes art from the TV")
	case "list", "ls":
		return artList(ctx, asJSON)
	case "current":
		return artCurrent(ctx, asJSON)
	case "select":
		if len(args) < 2 {
			return errors.New("usage: hctl frame art select <content_id>")
		}
		return artSelect(ctx, args[1], asJSON)
	case "upload":
		return artUpload(ctx, args[1:], asJSON)
	case "mode":
		if len(args) < 2 {
			return errors.New("usage: hctl frame art mode on|off")
		}
		return artMode(ctx, args[1], asJSON)
	case "brightness":
		val := ""
		if len(args) > 1 {
			val = args[1]
		}
		return artBrightness(ctx, val, asJSON)
	case "matte":
		if len(args) < 3 {
			return errors.New("usage: hctl frame art matte <content_id> <matte>")
		}
		return artMatte(ctx, args[1], args[2], asJSON)
	default:
		return fmt.Errorf("unknown frame art command %q", args[0])
	}
}

func withArt(ctx context.Context) (TVConfig, *artClient, error) {
	cfg, err := requireConfig()
	if err != nil {
		return TVConfig{}, nil, err
	}
	if cfg.Token == "" {
		return TVConfig{}, nil, errors.New("Frame TV is not paired yet (run 'hctl frame login')")
	}
	art, tok, err := openArt(ctx, cfg.Host, cfg.Token)
	if err != nil {
		return cfg, nil, err
	}
	cfg = persistToken(cfg, tok)
	return cfg, art, nil
}

func artList(ctx context.Context, asJSON bool) error {
	_, art, err := withArt(ctx)
	if err != nil {
		return err
	}
	defer art.Close()
	items, err := art.getContentList()
	if err != nil {
		return err
	}
	list := make([]Artwork, 0, len(items))
	for _, it := range items {
		list = append(list, Artwork{
			ContentID:  stringField(it, "content_id"),
			CategoryID: stringField(it, "category_id"),
			MatteID:    stringField(it, "matte_id"),
		})
	}
	_ = config.SaveCacheJSON(artCache, list)
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	rows := make([][]string, 0, len(list))
	for _, a := range list {
		rows = append(rows, []string{a.ContentID, a.CategoryID, a.MatteID})
	}
	output.Table(os.Stdout, []string{"CONTENT_ID", "CATEGORY", "MATTE"}, rows)
	return nil
}

func artCurrent(ctx context.Context, asJSON bool) error {
	_, art, err := withArt(ctx)
	if err != nil {
		return err
	}
	defer art.Close()
	cur, err := art.getCurrent()
	if err != nil {
		return err
	}
	out := Artwork{
		ContentID:  stringField(cur, "content_id"),
		CategoryID: stringField(cur, "category_id"),
		MatteID:    stringField(cur, "matte_id"),
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, out)
	}
	fmt.Printf("current artwork %s (category %s, matte %s)\n", out.ContentID, out.CategoryID, out.MatteID)
	return nil
}

func artSelect(ctx context.Context, contentID string, asJSON bool) error {
	_, art, err := withArt(ctx)
	if err != nil {
		return err
	}
	defer art.Close()
	if err := art.selectImage(contentID, true); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": "select", "content_id": contentID})
	}
	fmt.Printf("selected artwork %s\n", contentID)
	return nil
}

func artUpload(ctx context.Context, args []string, asJSON bool) error {
	file := ""
	matte := "none"
	show := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--matte":
			if i+1 < len(args) {
				matte = args[i+1]
				i++
			}
		case "--show":
			show = true
		default:
			if !strings.HasPrefix(args[i], "-") && file == "" {
				file = args[i]
			}
		}
	}
	if file == "" {
		return errors.New("usage: hctl frame art upload <file.jpg> [--matte none] [--show]")
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(file)), ".")
	if ext == "" {
		ext = "jpg"
	}

	_, art, err := withArt(ctx)
	if err != nil {
		return err
	}
	defer art.Close()

	before := ""
	if cur, err := art.getCurrent(); err == nil {
		before = stringField(cur, "content_id")
	}
	after, err := art.upload(data, ext, matte)
	if err != nil {
		return err
	}
	if show && after != "" {
		if err := art.selectImage(after, true); err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{
			"action":     "upload",
			"file":       file,
			"matte":      matte,
			"show":       show,
			"before_id":  before,
			"after_id":   after,
			"content_id": after,
		})
	}
	fmt.Printf("uploaded %s\nbefore: %s\nafter:  %s\n", file, emptyDash(before), emptyDash(after))
	return nil
}

func emptyDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func artMode(ctx context.Context, mode string, asJSON bool) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "on" && mode != "off" {
		return errors.New("usage: hctl frame art mode on|off")
	}
	_, art, err := withArt(ctx)
	if err != nil {
		return err
	}
	defer art.Close()
	if err := art.setArtMode(mode == "on"); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": "art_mode", "art_mode": mode})
	}
	fmt.Printf("art mode -> %s\n", mode)
	return nil
}

func artBrightness(ctx context.Context, val string, asJSON bool) error {
	_, art, err := withArt(ctx)
	if err != nil {
		return err
	}
	defer art.Close()
	if val == "" {
		cur, err := art.getBrightness()
		if err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"brightness": cur})
		}
		fmt.Printf("art brightness %s\n", cur)
		return nil
	}
	n, err := strconv.Atoi(val)
	if err != nil {
		return fmt.Errorf("invalid brightness %q", val)
	}
	if err := art.setBrightness(n); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": "brightness", "brightness": n})
	}
	fmt.Printf("art brightness -> %d\n", n)
	return nil
}

func artMatte(ctx context.Context, contentID, matte string, asJSON bool) error {
	_, art, err := withArt(ctx)
	if err != nil {
		return err
	}
	defer art.Close()
	if err := art.changeMatte(contentID, matte); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": "matte", "content_id": contentID, "matte": matte})
	}
	fmt.Printf("artwork %s matte -> %s\n", contentID, matte)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Pair with the Frame TV (Allow on screen)"},
			{Value: "sync", Desc: "Refresh Frame TV device info"},
			{Value: "list", Desc: "Show configured Frame TV"},
			{Value: "status", Desc: "Power, Art Mode, current artwork"},
			{Value: "wake", Desc: "Wake-on-LAN and wait for the API"},
			{Value: "power", Desc: "Power on or off via remote keys"},
			{Value: "art", Desc: "Art Mode list, select, upload, brightness"},
		})
		return
	}
	switch args[0] {
	case "power":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "on", Desc: "Power on"},
				{Value: "off", Desc: "Power off"},
			})
		}
	case "art":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "list", Desc: "List artwork on the TV"},
				{Value: "current", Desc: "Show current artwork"},
				{Value: "select", Desc: "Select artwork by content_id"},
				{Value: "upload", Desc: "Upload a JPEG (never deletes)"},
				{Value: "mode", Desc: "Turn Art Mode on or off"},
				{Value: "brightness", Desc: "Get or set Art Mode brightness"},
				{Value: "matte", Desc: "Change matte for an artwork"},
			})
			return
		}
		if len(args) == 3 && args[1] == "mode" {
			complete.Print(os.Stdout, prefix, []complete.Candidate{{Value: "on"}, {Value: "off"}})
			return
		}
		if len(args) >= 3 && (args[1] == "select" || args[1] == "matte") {
			var cached []Artwork
			if config.LoadCacheJSON(artCache, &cached) == nil {
				var cands []complete.Candidate
				for _, a := range cached {
					if a.ContentID != "" {
						cands = append(cands, complete.Candidate{Value: a.ContentID, Desc: a.CategoryID})
					}
				}
				complete.Print(os.Stdout, prefix, cands)
			}
		}
	case "login":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "--host", Desc: "TV IP address"},
				{Value: "--mac", Desc: "TV MAC for Wake-on-LAN"},
				{Value: "--name", Desc: "Friendly name"},
			})
		}
	}
}

// LoadCached returns the last cached public TV record, if any.
func LoadCached() (PublicTV, bool) {
	var cached TVConfig
	if config.LoadCacheJSON(cacheFile, &cached) != nil || cached.Host == "" {
		cfg := LoadConfig()
		if cfg.Host == "" {
			return PublicTV{}, false
		}
		return publicTV(cfg), true
	}
	cfg := LoadConfig()
	if cfg.Host != "" {
		cached.Token = cfg.Token
		if cfg.Name != "" {
			cached.Name = cfg.Name
		}
		if cfg.MAC != "" {
			cached.MAC = cfg.MAC
		}
		if cfg.Model != "" {
			cached.Model = cfg.Model
		}
		if cfg.Slug != "" {
			cached.Slug = cfg.Slug
		}
	}
	return publicTV(cached), true
}
