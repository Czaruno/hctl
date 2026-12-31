package unifi

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

type Config struct {
	Host     string `json:"host"`
	APIKey   string `json:"api_key"`
	SiteID   string `json:"site_id,omitempty"`
	SiteName string `json:"site_name,omitempty"`
}

type Site struct {
	ID                string `json:"id"`
	InternalReference string `json:"internalReference,omitempty"`
	Name              string `json:"name"`
}

type Device struct {
	ID              string   `json:"id"`
	Slug            string   `json:"slug"`
	Name            string   `json:"name"`
	Model           string   `json:"model,omitempty"`
	MACAddress      string   `json:"macAddress,omitempty"`
	IPAddress       string   `json:"ipAddress,omitempty"`
	State           string   `json:"state,omitempty"`
	FirmwareVersion string   `json:"firmwareVersion,omitempty"`
	Features        []string `json:"features,omitempty"`
}

type Client struct {
	ID               string `json:"id"`
	Name             string `json:"name,omitempty"`
	Type             string `json:"type,omitempty"` // WIRED, WIRELESS, VPN, TELEPORT
	MACAddress       string `json:"macAddress,omitempty"`
	IPAddress        string `json:"ipAddress,omitempty"`
	ConnectedAt      string `json:"connectedAt,omitempty"`
	UplinkDeviceID   string `json:"uplinkDeviceId,omitempty"`
	UplinkDeviceName string `json:"uplinkDeviceName,omitempty"`
	SSID             string `json:"ssid,omitempty"`
	Radio            string `json:"radio,omitempty"`
	Channel          int    `json:"channel,omitempty"`
	Signal           int    `json:"signal,omitempty"`
}

type Network struct {
	ID         string `json:"id"`
	Slug       string `json:"slug"`
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	VLANID     int    `json:"vlanId,omitempty"`
	Management string `json:"management,omitempty"`
	Default    bool   `json:"default,omitempty"`
}

type WiFiBroadcast struct {
	ID      string `json:"id"`
	Slug    string `json:"slug"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Type    string `json:"type,omitempty"`
}

type Cache struct {
	SiteID   string          `json:"site_id"`
	SiteName string          `json:"site_name"`
	Devices  []Device        `json:"devices,omitempty"`
	Networks []Network       `json:"networks,omitempty"`
	WiFi     []WiFiBroadcast `json:"wifi,omitempty"`
	SyncedAt string          `json:"synced_at"`
}

var httpClient = &http.Client{
	Timeout: 15 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	},
}

func IsConfigured() bool {
	cfg, err := LoadConfig()
	return err == nil && cfg.Host != "" && cfg.APIKey != ""
}

func LoadConfig() (Config, error) {
	var cfg Config
	if err := config.LoadOptional("unifi", &cfg); err != nil {
		return cfg, err
	}
	cfg.Host = config.EnvOr("UNIFI_HOST", cfg.Host)
	cfg.APIKey = config.EnvOr("UNIFI_API_KEY", cfg.APIKey)
	cfg.SiteID = config.EnvOr("UNIFI_SITE_ID", cfg.SiteID)
	if cfg.APIKey != "" {
		if resolved, err := config.ResolveSecret(cfg.APIKey); err == nil {
			cfg.APIKey = resolved
		}
	}
	return cfg, nil
}

func LoadCache() (Cache, error) {
	var c Cache
	err := config.LoadCacheJSON("unifi-cache.json", &c)
	return c, err
}

func saveCache(c Cache) error {
	c.SyncedAt = time.Now().UTC().Format(time.RFC3339)
	return config.SaveCacheJSON("unifi-cache.json", c)
}

func normalizeBaseURL(host string) string {
	h := strings.TrimSpace(host)
	h = strings.TrimRight(h, "/")
	if !strings.HasPrefix(h, "http://") && !strings.HasPrefix(h, "https://") {
		h = "https://" + h
	}
	return h
}

func detectGateway() string {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return "192.168.1.1"
	}
	fields := strings.Fields(string(out))
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "via" && fields[i+1] != "" {
			return fields[i+1]
		}
	}
	return "192.168.1.1"
}

func apiRequest(ctx context.Context, cfg Config, method, path string, reqBody any, dst any) ([]byte, error) {
	if cfg.Host == "" || cfg.APIKey == "" {
		return nil, errors.New("unifi not configured (run 'hctl unifi login')")
	}
	endpoint := normalizeBaseURL(cfg.Host) + "/proxy/network/integration/v1/" + strings.TrimLeft(path, "/")
	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return nil, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bodyReader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-KEY", cfg.APIKey)
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("unifi %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if resp.StatusCode >= 400 {
		msg := strings.TrimSpace(string(raw))
		var apiErr struct {
			Message string `json:"message"`
			Error   struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal(raw, &apiErr) == nil {
			if apiErr.Message != "" {
				msg = apiErr.Message
			} else if apiErr.Error.Message != "" {
				msg = apiErr.Error.Message
			}
		}
		return raw, fmt.Errorf("unifi api %s %s failed (http %d): %s", method, path, resp.StatusCode, msg)
	}
	if dst != nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, dst); err != nil {
			return raw, err
		}
	}
	return raw, nil
}

func getPaged[T any](ctx context.Context, cfg Config, path string) ([]T, error) {
	var all []T
	offset := 0
	const limit = 200
	for {
		sep := "?"
		if strings.Contains(path, "?") {
			sep = "&"
		}
		pagePath := fmt.Sprintf("%s%soffset=%d&limit=%d", path, sep, offset, limit)
		var resp struct {
			Offset     int `json:"offset"`
			Limit      int `json:"limit"`
			Count      int `json:"count"`
			TotalCount int `json:"totalCount"`
			Data       []T `json:"data"`
		}
		if _, err := apiRequest(ctx, cfg, http.MethodGet, pagePath, nil, &resp); err != nil {
			return nil, err
		}
		all = append(all, resp.Data...)
		if len(resp.Data) == 0 || (resp.TotalCount > 0 && len(all) >= resp.TotalCount) || len(resp.Data) < limit {
			break
		}
		offset += len(resp.Data)
		if offset > 5000 {
			break
		}
	}
	return all, nil
}

func ensureSite(ctx context.Context, cfg Config) (Config, error) {
	if cfg.SiteID != "" {
		return cfg, nil
	}
	sites, err := getPaged[Site](ctx, cfg, "sites")
	if err != nil {
		return cfg, err
	}
	if len(sites) == 0 {
		return cfg, errors.New("no UniFi sites returned by gateway")
	}
	cfg.SiteID = sites[0].ID
	cfg.SiteName = sites[0].Name
	return cfg, nil
}

func assignDeviceSlugs(devs []Device) []Device {
	used := map[string]bool{}
	for i := range devs {
		base := output.Slug(devs[i].Name)
		if base == "" {
			base = output.Slug(devs[i].Model)
		}
		if base == "" {
			base = output.Slug(devs[i].MACAddress)
		}
		cand := base
		if used[cand] {
			tail := strings.ReplaceAll(devs[i].MACAddress, ":", "")
			if len(tail) > 4 {
				tail = tail[len(tail)-4:]
			}
			cand = base + "-" + strings.ToLower(tail)
		}
		if used[cand] {
			cand = fmt.Sprintf("%s-%d", base, i+1)
		}
		devs[i].Slug = cand
		used[cand] = true
	}
	sort.Slice(devs, func(i, j int) bool { return devs[i].Slug < devs[j].Slug })
	return devs
}

func assignNetworkSlugs(nets []Network) []Network {
	used := map[string]bool{}
	for i := range nets {
		base := output.Slug(nets[i].Name)
		if base == "" {
			base = fmt.Sprintf("vlan-%d", nets[i].VLANID)
		}
		cand := base
		if used[cand] {
			cand = fmt.Sprintf("%s-%d", base, i+1)
		}
		nets[i].Slug = cand
		used[cand] = true
	}
	sort.Slice(nets, func(i, j int) bool { return nets[i].Slug < nets[j].Slug })
	return nets
}

func assignWiFiSlugs(list []WiFiBroadcast) []WiFiBroadcast {
	used := map[string]bool{}
	for i := range list {
		base := output.Slug(list[i].Name)
		if base == "" {
			base = fmt.Sprintf("wifi-%d", i+1)
		}
		cand := base
		if used[cand] {
			cand = fmt.Sprintf("%s-%d", base, i+1)
		}
		list[i].Slug = cand
		used[cand] = true
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })
	return list
}

func Sync(ctx context.Context) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return err
	}
	devs, err := getPaged[Device](ctx, cfg, fmt.Sprintf("sites/%s/devices", url.PathEscape(cfg.SiteID)))
	if err != nil {
		return err
	}
	devs = assignDeviceSlugs(devs)

	nets, _ := getPaged[Network](ctx, cfg, fmt.Sprintf("sites/%s/networks", url.PathEscape(cfg.SiteID)))
	nets = assignNetworkSlugs(nets)

	wifi, _ := getPaged[WiFiBroadcast](ctx, cfg, fmt.Sprintf("sites/%s/wifi/broadcasts", url.PathEscape(cfg.SiteID)))
	wifi = assignWiFiSlugs(wifi)

	return saveCache(Cache{
		SiteID:   cfg.SiteID,
		SiteName: cfg.SiteName,
		Devices:  devs,
		Networks: nets,
		WiFi:     wifi,
	})
}

func resolveDevice(ctx context.Context, cfg Config, query string) (Device, error) {
	c, err := LoadCache()
	if err != nil || len(c.Devices) == 0 {
		if err := Sync(ctx); err != nil {
			return Device{}, err
		}
		c, err = LoadCache()
		if err != nil {
			return Device{}, err
		}
	}
	q := strings.TrimSpace(query)
	qSlug := output.Slug(q)
	for _, d := range c.Devices {
		if d.Slug == qSlug || d.ID == q || strings.EqualFold(d.Name, q) || strings.EqualFold(d.MACAddress, q) || d.IPAddress == q {
			return d, nil
		}
	}
	var matches []Device
	for _, d := range c.Devices {
		if strings.Contains(d.Slug, qSlug) || strings.Contains(strings.ToLower(d.Name), strings.ToLower(q)) {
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
		return Device{}, fmt.Errorf("ambiguous UniFi device %q matches: %s", query, strings.Join(slugs, ", "))
	}
	return Device{}, fmt.Errorf("no UniFi device matching %q", query)
}

/* ---------- CLI ---------- */

func Run(ctx context.Context, args []string) error {
	args, asJSON := output.ExtractJSONFlag(args)
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		printUsage()
		return nil
	}
	switch args[0] {
	case "login":
		return runLogin(ctx, args[1:], asJSON)
	case "sync":
		if err := Sync(ctx); err != nil {
			return err
		}
		c, err := LoadCache()
		if err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, c)
		}
		fmt.Printf("Synced UniFi site %s: %d device(s), %d network(s), %d Wi-Fi SSID(s).\n",
			c.SiteName, len(c.Devices), len(c.Networks), len(c.WiFi))
		return nil
	case "status":
		return runStatus(ctx, asJSON)
	case "devices", "device", "ls":
		return runDevices(ctx, args[1:], asJSON)
	case "clients", "client":
		return runClients(ctx, args[1:], asJSON)
	case "networks", "network", "vlans":
		return runNetworks(ctx, asJSON)
	case "wifi":
		return runWiFi(ctx, args[1:], asJSON)
	case "restart", "reboot":
		return runRestart(ctx, args[1:], asJSON)
	case "poe":
		return runPoE(ctx, args[1:], asJSON)
	case "raw":
		return runRaw(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown unifi command %q (run 'hctl unifi help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`unifi — Ubiquiti UniFi Network local gateway CLI (Integration API v1)

Usage:
  unifi login [--host 192.168.1.1 --api-key KEY]   Configure gateway & API key (from Settings -> Control Plane -> Integrations)
  unifi sync [--json]                             Refresh devices, networks & Wi-Fi SSIDs
  unifi status [--json]                           Gateway summary, online devices, clients & networks
  unifi devices [device] [--json]                 List switches/APs/gateways (or inspect ports of one device)
  unifi clients [query] [--wired|--wifi] [--json] List live connected clients
  unifi networks [--json]                         List VLANs / networks
  unifi wifi [list|on|off <ssid>] [--json]        List or toggle Wi-Fi SSIDs
  unifi restart <device> [--json]                 Restart a UniFi AP or switch
  unifi poe cycle <switch> <port> [--json]        Power-cycle a PoE switch port
  unifi raw <v1-path> [--json]                    GET any /proxy/network/integration/v1/<path>
`)
}

func runLogin(ctx context.Context, args []string, asJSON bool) error {
	// Load raw stored config without resolving op:// refs so existing refs are preserved.
	var cfg Config
	_ = config.Load("unifi", &cfg)
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--host":
			if i+1 < len(args) {
				cfg.Host = args[i+1]
				i++
			}
		case "--api-key":
			if i+1 < len(args) {
				cfg.APIKey = args[i+1]
				i++
			}
		case "--site":
			if i+1 < len(args) {
				cfg.SiteID = args[i+1]
				i++
			}
		}
	}
	var err error
	if cfg.Host == "" {
		defHost := detectGateway()
		if cfg.Host, err = config.PromptLine("UniFi gateway IP or URL", defHost); err != nil {
			return err
		}
	}
	apiKeyRef := cfg.APIKey
	if apiKeyRef == "" {
		fmt.Fprintf(os.Stderr, "Create a local Integration API key at:\n  %s/network/default/settings/control-plane/integrations\n", normalizeBaseURL(cfg.Host))
		if apiKeyRef, err = config.PromptPassword("UniFi Integration API key (or op:// ref)"); err != nil {
			return err
		}
	}
	if apiKeyRef == "" {
		return fmt.Errorf("API key is required (create one at %s/network/default/settings/control-plane/integrations)", normalizeBaseURL(cfg.Host))
	}
	resolvedKey := apiKeyRef
	if r, err := config.ResolveSecret(apiKeyRef); err == nil {
		resolvedKey = r
	}
	testCfg := Config{Host: cfg.Host, APIKey: resolvedKey, SiteID: cfg.SiteID}
	sites, err := getPaged[Site](ctx, testCfg, "sites")
	if err != nil {
		return fmt.Errorf("failed to connect to UniFi at %s: %w", cfg.Host, err)
	}
	if len(sites) == 0 {
		return errors.New("connected to UniFi, but no sites were returned")
	}
	chosen := sites[0]
	if cfg.SiteID != "" {
		for _, s := range sites {
			if s.ID == cfg.SiteID || strings.EqualFold(s.Name, cfg.SiteID) || strings.EqualFold(s.InternalReference, cfg.SiteID) {
				chosen = s
				break
			}
		}
	}
	stored := Config{
		Host:     cfg.Host,
		APIKey:   apiKeyRef,
		SiteID:   chosen.ID,
		SiteName: chosen.Name,
	}
	if err := config.Save("unifi", stored); err != nil {
		return err
	}
	if err := Sync(ctx); err != nil {
		return fmt.Errorf("saved unifi config, but sync failed: %w", err)
	}
	c, _ := LoadCache()
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{
			"ok":       true,
			"host":     stored.Host,
			"site":     stored.SiteName,
			"devices":  len(c.Devices),
			"networks": len(c.Networks),
			"wifi":     len(c.WiFi),
		})
	}
	fmt.Printf("Connected UniFi %s (site %s): %d devices, %d networks, %d Wi-Fi SSIDs.\n",
		stored.Host, stored.SiteName, len(c.Devices), len(c.Networks), len(c.WiFi))
	return nil
}

func runStatus(ctx context.Context, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return err
	}
	var info map[string]any
	_, _ = apiRequest(ctx, cfg, http.MethodGet, "info", nil, &info)
	devs, err := getPaged[Device](ctx, cfg, fmt.Sprintf("sites/%s/devices", url.PathEscape(cfg.SiteID)))
	if err != nil {
		return err
	}
	devs = assignDeviceSlugs(devs)
	clients, err := getPaged[Client](ctx, cfg, fmt.Sprintf("sites/%s/clients", url.PathEscape(cfg.SiteID)))
	if err != nil {
		return err
	}
	nets, _ := getPaged[Network](ctx, cfg, fmt.Sprintf("sites/%s/networks", url.PathEscape(cfg.SiteID)))
	nets = assignNetworkSlugs(nets)
	wifi, _ := getPaged[WiFiBroadcast](ctx, cfg, fmt.Sprintf("sites/%s/wifi/broadcasts", url.PathEscape(cfg.SiteID)))
	wifi = assignWiFiSlugs(wifi)

	onlineDevs, offlineDevs := 0, 0
	for _, d := range devs {
		if strings.EqualFold(d.State, "ONLINE") {
			onlineDevs++
		} else {
			offlineDevs++
		}
	}
	wired, wireless := 0, 0
	for _, c := range clients {
		switch strings.ToUpper(c.Type) {
		case "WIRED":
			wired++
		case "WIRELESS":
			wireless++
		}
	}
	summary := map[string]any{
		"host":             cfg.Host,
		"site":             cfg.SiteName,
		"info":             info,
		"devices_online":   onlineDevs,
		"devices_offline":  offlineDevs,
		"clients_total":    len(clients),
		"clients_wired":    wired,
		"clients_wireless": wireless,
		"networks":         nets,
		"wifi":             wifi,
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, summary)
	}
	fmt.Printf("UniFi %s (site %s)\n", cfg.Host, cfg.SiteName)
	if v, ok := info["applicationVersion"].(string); ok && v != "" {
		fmt.Printf("  Network App: %s\n", v)
	}
	fmt.Printf("  Devices:     %d online, %d offline\n", onlineDevs, offlineDevs)
	fmt.Printf("  Clients:     %d active (%d Wi-Fi, %d wired)\n", len(clients), wireless, wired)
	fmt.Printf("  Networks:    %d | Wi-Fi SSIDs: %d\n", len(nets), len(wifi))
	return nil
}

func runDevices(ctx context.Context, args []string, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return err
	}
	if len(args) > 0 && args[0] != "" {
		dev, err := resolveDevice(ctx, cfg, args[0])
		if err != nil {
			return err
		}
		var detail map[string]any
		if _, err := apiRequest(ctx, cfg, http.MethodGet, fmt.Sprintf("sites/%s/devices/%s", url.PathEscape(cfg.SiteID), url.PathEscape(dev.ID)), nil, &detail); err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, detail)
		}
		fmt.Printf("%s (%s) — %s | IP %s | MAC %s | %s\n", dev.Name, dev.Slug, dev.Model, dev.IPAddress, dev.MACAddress, dev.State)
		if ifaces, ok := detail["interfaces"].(map[string]any); ok {
			if ports, ok := ifaces["ports"].([]any); ok && len(ports) > 0 {
				var rows [][]string
				for _, p := range ports {
					pm, _ := p.(map[string]any)
					idx := fmt.Sprintf("%.0f", asFloat(pm["idx"]))
					st, _ := pm["state"].(string)
					spd := ""
					if s := asFloat(pm["speedMbps"]); s > 0 {
						spd = fmt.Sprintf("%.0fM", s)
					}
					poe := ""
					if poeMap, ok := pm["poe"].(map[string]any); ok {
						if en, _ := poeMap["enabled"].(bool); en {
							poe = "PoE"
							if stP, _ := poeMap["state"].(string); stP != "" {
								poe = stP
							}
						}
					}
					rows = append(rows, []string{idx, st, spd, poe})
				}
				output.Table(os.Stdout, []string{"PORT", "STATE", "SPEED", "POE"}, rows)
			}
		}
		return nil
	}
	devs, err := getPaged[Device](ctx, cfg, fmt.Sprintf("sites/%s/devices", url.PathEscape(cfg.SiteID)))
	if err != nil {
		return err
	}
	devs = assignDeviceSlugs(devs)
	if asJSON {
		return output.PrintJSON(os.Stdout, devs)
	}
	rows := make([][]string, 0, len(devs))
	for _, d := range devs {
		rows = append(rows, []string{d.Slug, d.Name, d.Model, d.IPAddress, d.State, d.FirmwareVersion})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "MODEL", "IP", "STATE", "FIRMWARE"}, rows)
	return nil
}

func asFloat(v any) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return 0
}

// fetchClassicSta fetches per-client Wi-Fi SSID, band, channel & signal from the classic stat/sta endpoint.
func fetchClassicSta(ctx context.Context, cfg Config) map[string]struct {
	ESSID   string
	Radio   string
	Channel int
	Signal  int
} {
	out := map[string]struct {
		ESSID   string
		Radio   string
		Channel int
		Signal  int
	}{}
	u := normalizeBaseURL(cfg.Host) + "/proxy/network/api/s/default/stat/sta"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return out
	}
	req.Header.Set("X-API-KEY", cfg.APIKey)
	req.Header.Set("Accept", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return out
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return out
	}
	var env struct {
		Data []struct {
			MAC     string `json:"mac"`
			ESSID   string `json:"essid"`
			Radio   string `json:"radio"`
			Channel int    `json:"channel"`
			Signal  int    `json:"signal"`
		} `json:"data"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		return out
	}
	for _, s := range env.Data {
		if s.MAC == "" {
			continue
		}
		rad := s.Radio
		switch rad {
		case "ng":
			rad = "2.4G"
		case "na":
			rad = "5G"
		case "6e":
			rad = "6G"
		}
		out[strings.ToLower(s.MAC)] = struct {
			ESSID   string
			Radio   string
			Channel int
			Signal  int
		}{ESSID: s.ESSID, Radio: rad, Channel: s.Channel, Signal: s.Signal}
	}
	return out
}

// ListClients returns all active UniFi clients enriched with their uplink device names and Wi-Fi SSID/radio.
func ListClients(ctx context.Context) ([]Client, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return nil, err
	}
	clients, err := getPaged[Client](ctx, cfg, fmt.Sprintf("sites/%s/clients", url.PathEscape(cfg.SiteID)))
	if err != nil {
		return nil, err
	}
	devNames := map[string]string{}
	if c, err := LoadCache(); err == nil {
		for _, d := range c.Devices {
			devNames[d.ID] = d.Name
		}
	}
	staMap := fetchClassicSta(ctx, cfg)
	for i := range clients {
		clients[i].UplinkDeviceName = devNames[clients[i].UplinkDeviceID]
		if st, ok := staMap[strings.ToLower(clients[i].MACAddress)]; ok {
			clients[i].SSID = st.ESSID
			clients[i].Radio = st.Radio
			clients[i].Channel = st.Channel
			clients[i].Signal = st.Signal
		}
	}
	return clients, nil
}

func runClients(ctx context.Context, args []string, asJSON bool) error {
	var filterType, filterSSID, query string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--wired":
			filterType = "WIRED"
		case "--wifi", "--wireless":
			filterType = "WIRELESS"
		case "--ssid":
			if i+1 < len(args) {
				filterSSID = strings.ToLower(strings.TrimSpace(args[i+1]))
				i++
			}
		default:
			if strings.HasPrefix(a, "--ssid=") {
				filterSSID = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--ssid=")))
			} else if !strings.HasPrefix(a, "-") && query == "" {
				query = strings.ToLower(strings.TrimSpace(a))
			}
		}
	}
	clients, err := ListClients(ctx)
	if err != nil {
		return err
	}
	var out []Client
	for _, cl := range clients {
		if filterType != "" && !strings.EqualFold(cl.Type, filterType) {
			continue
		}
		if filterSSID != "" && !strings.EqualFold(cl.SSID, filterSSID) {
			continue
		}
		if query != "" {
			hay := strings.ToLower(cl.Name + " " + cl.IPAddress + " " + cl.MACAddress + " " + cl.UplinkDeviceName + " " + cl.SSID)
			if !strings.Contains(hay, query) {
				continue
			}
		}
		out = append(out, cl)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IPAddress != out[j].IPAddress {
			return out[i].IPAddress < out[j].IPAddress
		}
		return out[i].Name < out[j].Name
	})
	if asJSON {
		return output.PrintJSON(os.Stdout, out)
	}
	rows := make([][]string, 0, len(out))
	for _, cl := range out {
		name := cl.Name
		if name == "" {
			name = "(unnamed)"
		}
		netCol := cl.Type
		if cl.SSID != "" {
			netCol = cl.SSID
			if cl.Radio != "" {
				netCol += " (" + cl.Radio + ")"
			}
		}
		sig := ""
		if cl.Signal != 0 {
			sig = fmt.Sprintf("%ddBm", cl.Signal)
		}
		rows = append(rows, []string{name, cl.IPAddress, cl.MACAddress, netCol, sig, cl.UplinkDeviceName})
	}
	output.Table(os.Stdout, []string{"NAME", "IP", "MAC", "NETWORK", "SIG", "UPLINK"}, rows)
	fmt.Printf("\n%d client(s)\n", len(out))
	return nil
}

func runNetworks(ctx context.Context, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return err
	}
	nets, err := getPaged[Network](ctx, cfg, fmt.Sprintf("sites/%s/networks", url.PathEscape(cfg.SiteID)))
	if err != nil {
		return err
	}
	nets = assignNetworkSlugs(nets)
	if asJSON {
		return output.PrintJSON(os.Stdout, nets)
	}
	rows := make([][]string, 0, len(nets))
	for _, n := range nets {
		en := "off"
		if n.Enabled {
			en = "on"
		}
		vlan := "-"
		if n.VLANID > 0 {
			vlan = strconv.Itoa(n.VLANID)
		}
		rows = append(rows, []string{n.Slug, n.Name, vlan, en, n.Management})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "VLAN", "ENABLED", "MANAGEMENT"}, rows)
	return nil
}

func runWiFi(ctx context.Context, args []string, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return err
	}
	if len(args) == 0 || args[0] == "list" || args[0] == "ls" {
		list, err := getPaged[WiFiBroadcast](ctx, cfg, fmt.Sprintf("sites/%s/wifi/broadcasts", url.PathEscape(cfg.SiteID)))
		if err != nil {
			return err
		}
		list = assignWiFiSlugs(list)
		if asJSON {
			return output.PrintJSON(os.Stdout, list)
		}
		rows := make([][]string, 0, len(list))
		for _, w := range list {
			st := "off"
			if w.Enabled {
				st = "on"
			}
			rows = append(rows, []string{w.Slug, w.Name, st, w.Type})
		}
		output.Table(os.Stdout, []string{"SLUG", "SSID", "STATE", "TYPE"}, rows)
		return nil
	}

	action := strings.ToLower(args[0])
	if (action != "on" && action != "off") || len(args) < 2 {
		return errors.New("usage: hctl unifi wifi [list|on|off <ssid>]")
	}
	target := args[1]
	enable := action == "on"

	list, err := getPaged[WiFiBroadcast](ctx, cfg, fmt.Sprintf("sites/%s/wifi/broadcasts", url.PathEscape(cfg.SiteID)))
	if err != nil {
		return err
	}
	list = assignWiFiSlugs(list)
	qSlug := output.Slug(target)
	var match *WiFiBroadcast
	for i := range list {
		if list[i].Slug == qSlug || list[i].ID == target || strings.EqualFold(list[i].Name, target) {
			match = &list[i]
			break
		}
	}
	if match == nil {
		return fmt.Errorf("no Wi-Fi SSID matching %q", target)
	}
	// Fetch full broadcast object, toggle enabled, and PUT back so no fields are dropped.
	path := fmt.Sprintf("sites/%s/wifi/broadcasts/%s", url.PathEscape(cfg.SiteID), url.PathEscape(match.ID))
	var full map[string]any
	if _, err := apiRequest(ctx, cfg, http.MethodGet, path, nil, &full); err != nil {
		return err
	}
	full["enabled"] = enable
	var updated map[string]any
	if _, err := apiRequest(ctx, cfg, http.MethodPut, path, full, &updated); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"ssid": match.Name, "slug": match.Slug, "enabled": enable})
	}
	fmt.Printf("Wi-Fi %q -> %s\n", match.Name, action)
	return nil
}

func runRestart(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: hctl unifi restart <device>")
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return err
	}
	dev, err := resolveDevice(ctx, cfg, args[0])
	if err != nil {
		return err
	}
	path := fmt.Sprintf("sites/%s/devices/%s/actions", url.PathEscape(cfg.SiteID), url.PathEscape(dev.ID))
	if _, err := apiRequest(ctx, cfg, http.MethodPost, path, map[string]string{"action": "RESTART"}, nil); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, "action": "RESTART", "ok": true})
	}
	fmt.Printf("Restarting %s (%s).\n", dev.Name, dev.IPAddress)
	return nil
}

func runPoE(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 3 || !strings.EqualFold(args[0], "cycle") {
		return errors.New("usage: hctl unifi poe cycle <switch> <port>")
	}
	portIdx, err := strconv.Atoi(args[2])
	if err != nil || portIdx < 1 {
		return fmt.Errorf("invalid port number %q", args[2])
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return err
	}
	dev, err := resolveDevice(ctx, cfg, args[1])
	if err != nil {
		return err
	}
	path := fmt.Sprintf("sites/%s/devices/%s/interfaces/ports/%d/actions",
		url.PathEscape(cfg.SiteID), url.PathEscape(dev.ID), portIdx)
	if _, err := apiRequest(ctx, cfg, http.MethodPost, path, map[string]string{"action": "POWER_CYCLE"}, nil); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, "port": portIdx, "action": "POWER_CYCLE", "ok": true})
	}
	fmt.Printf("Power-cycling PoE port %d on %s.\n", portIdx, dev.Name)
	return nil
}

func runRaw(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: hctl unifi raw <v1-path>")
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	cfg, err = ensureSite(ctx, cfg)
	if err != nil {
		return err
	}
	path := strings.ReplaceAll(args[0], "{siteId}", url.PathEscape(cfg.SiteID))
	for _, seg := range strings.Split(strings.SplitN(path, "?", 2)[0], "/") {
		if seg == ".." {
			return errors.New("path traversal ('..') is not allowed in unifi raw")
		}
	}
	raw, err := apiRequest(ctx, cfg, http.MethodGet, path, nil, nil)
	if err != nil {
		return err
	}
	var v any
	if json.Unmarshal(raw, &v) == nil {
		return output.PrintJSON(os.Stdout, v)
	}
	fmt.Println(string(raw))
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Configure UniFi gateway & Integration API key"},
			{Value: "sync", Desc: "Sync devices, networks & Wi-Fi SSIDs"},
			{Value: "status", Desc: "Show gateway health, devices & active clients"},
			{Value: "devices", Desc: "List or inspect UniFi switches, APs & gateway"},
			{Value: "clients", Desc: "List live connected Wi-Fi & wired clients"},
			{Value: "networks", Desc: "List VLANs & networks"},
			{Value: "wifi", Desc: "List or toggle Wi-Fi SSIDs (on/off)"},
			{Value: "restart", Desc: "Restart a UniFi device"},
			{Value: "poe", Desc: "Power-cycle a PoE switch port (poe cycle <switch> <port>)"},
			{Value: "raw", Desc: "GET any UniFi Integration API v1 path"},
		})
		return
	}
	c, err := LoadCache()
	if err != nil {
		return
	}
	switch args[0] {
	case "devices", "restart":
		if len(args) == 2 {
			var cands []complete.Candidate
			for _, d := range c.Devices {
				cands = append(cands, complete.Candidate{Value: d.Slug, Desc: d.Name + " " + d.IPAddress})
			}
			complete.Print(os.Stdout, prefix, cands)
		}
	case "poe":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{{Value: "cycle", Desc: "Power-cycle a PoE switch port"}})
		} else if len(args) == 3 {
			var cands []complete.Candidate
			for _, d := range c.Devices {
				cands = append(cands, complete.Candidate{Value: d.Slug, Desc: d.Name})
			}
			complete.Print(os.Stdout, prefix, cands)
		}
	case "wifi":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "list", Desc: "List Wi-Fi SSIDs"},
				{Value: "on", Desc: "Enable a Wi-Fi SSID"},
				{Value: "off", Desc: "Disable a Wi-Fi SSID"},
			})
		} else if len(args) == 3 {
			var cands []complete.Candidate
			for _, w := range c.WiFi {
				cands = append(cands, complete.Candidate{Value: w.Slug, Desc: w.Name})
			}
			complete.Print(os.Stdout, prefix, cands)
		}
	}
}
