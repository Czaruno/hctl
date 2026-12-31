package awair

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
	"github.com/dhh/hctl/internal/unifi"
)

const serviceName = "awair"

type Monitor struct {
	Name       string `json:"name"`
	Slug       string `json:"slug"`
	IP         string `json:"ip"`
	Room       string `json:"room,omitempty"`
	DeviceUUID string `json:"device_uuid,omitempty"`
	MAC        string `json:"mac,omitempty"`
}

type Reading struct {
	Name       string  `json:"name"`
	Slug       string  `json:"slug"`
	IP         string  `json:"ip"`
	Room       string  `json:"room,omitempty"`
	DeviceUUID string  `json:"device_uuid,omitempty"`
	Online     bool    `json:"online"`
	Error      string  `json:"error,omitempty"`
	Timestamp  string  `json:"timestamp,omitempty"`
	Score      int     `json:"score"`
	TempF      float64 `json:"temp_f"`
	TempC      float64 `json:"temp_c"`
	Humid      float64 `json:"humid"`
	CO2        int     `json:"co2"`
	VOC        int     `json:"voc"`
	PM25       int     `json:"pm25"`
	DewPointF  float64 `json:"dew_point_f"`
}

type rawAirData struct {
	Timestamp string  `json:"timestamp"`
	Score     int     `json:"score"`
	DewPoint  float64 `json:"dew_point"`
	Temp      float64 `json:"temp"`
	Humid     float64 `json:"humid"`
	CO2       int     `json:"co2"`
	VOC       int     `json:"voc"`
	PM25      int     `json:"pm25"`
}

type rawConfigData struct {
	DeviceUUID string `json:"device_uuid"`
	WifiMAC    string `json:"wifi_mac"`
}

var httpClient = &http.Client{Timeout: 2500 * time.Millisecond}

func IsConfigured() bool {
	list, err := LoadMonitors()
	return err == nil && len(list) > 0
}

func LoadMonitors() ([]Monitor, error) {
	var list []Monitor
	if err := config.Load(serviceName, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func SaveMonitors(list []Monitor) error {
	sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })
	return config.Save(serviceName, list)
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
	case "add":
		return runAdd(ctx, args[1:], asJSON)
	case "remove", "rm":
		return runRemove(args[1:], asJSON)
	case "list", "ls":
		return runList(asJSON)
	case "status":
		return runStatus(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown awair command %q (run 'hctl awair help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`awair — Awair air quality monitors (Local API)

Usage:
  hctl awair sync [--json]                        Discover Awair monitors via UniFi & refresh metadata
  hctl awair add <name> <ip> [--room <room>]      Add or update an Awair monitor
  hctl awair remove <name|slug>                   Remove a saved monitor
  hctl awair list [--json]                        List saved monitors
  hctl awair status [name|slug] [--json]          Live CO2, VOC, PM2.5, temp, humidity & score
`)
}

// Sync discovers Awair monitors from UniFi live clients (preserving existing names/rooms)
// and probes Local API metadata on every configured monitor.
func Sync(ctx context.Context) ([]Monitor, error) {
	existing, _ := LoadMonitors()
	byIP := map[string]Monitor{}
	byMAC := map[string]Monitor{}
	for _, m := range existing {
		if m.IP != "" {
			byIP[m.IP] = m
		}
		if m.MAC != "" {
			byMAC[strings.ToLower(m.MAC)] = m
		}
	}

	if unifi.IsConfigured() {
		if clients, err := unifi.ListClients(ctx); err == nil {
			for _, cl := range clients {
				if !strings.HasPrefix(strings.ToUpper(cl.Name), "AWAIR-") || cl.IPAddress == "" {
					continue
				}
				mac := strings.ToLower(cl.MACAddress)
				m, ok := byMAC[mac]
				if !ok {
					m, ok = byIP[cl.IPAddress]
				}
				if !ok {
					room := guessRoomFromAP(cl.UplinkDeviceName)
					name := room
					if name == "" {
						name = strings.Fields(cl.Name)[0]
					}
					m = Monitor{Name: name, Slug: output.Slug(name), Room: room}
				}
				m.IP = cl.IPAddress
				m.MAC = cl.MACAddress
				byIP[m.IP] = m
				if mac != "" {
					byMAC[mac] = m
				}
			}
		}
	}

	// Deduplicate by slug/IP and probe /settings/config/data in parallel.
	seen := map[string]bool{}
	var list []Monitor
	for _, m := range byIP {
		if seen[m.IP] {
			continue
		}
		seen[m.IP] = true
		if m.Slug == "" {
			m.Slug = output.Slug(m.Name)
		}
		list = append(list, m)
	}
	if len(list) == 0 {
		return nil, errors.New("no Awair monitors found (use 'hctl awair add <name> <ip> [--room <room>]')")
	}

	var wg sync.WaitGroup
	for i := range list {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if cfgData, err := fetchConfig(ctx, list[idx].IP); err == nil {
				if cfgData.DeviceUUID != "" {
					list[idx].DeviceUUID = cfgData.DeviceUUID
				}
				if cfgData.WifiMAC != "" && list[idx].MAC == "" {
					list[idx].MAC = strings.ToLower(cfgData.WifiMAC)
				}
			}
		}(i)
	}
	wg.Wait()

	if err := SaveMonitors(list); err != nil {
		return nil, err
	}
	return list, nil
}

func guessRoomFromAP(ap string) string {
	ap = strings.TrimSpace(ap)
	ap = strings.TrimSuffix(ap, " U7")
	ap = strings.TrimSuffix(ap, " U6")
	ap = strings.TrimSuffix(ap, " AP")
	return strings.TrimSpace(ap)
}

func runSync(ctx context.Context, asJSON bool) error {
	list, err := Sync(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	return printMonitors(list)
}

func runAdd(ctx context.Context, args []string, asJSON bool) error {
	var pos []string
	room := ""
	for i := 0; i < len(args); i++ {
		if args[i] == "--room" && i+1 < len(args) {
			room = args[i+1]
			i++
			continue
		}
		pos = append(pos, args[i])
	}
	if len(pos) < 2 {
		return errors.New("usage: hctl awair add <name> <ip> [--room <room>]")
	}
	name, ip := pos[0], pos[1]
	slug := output.Slug(name)
	if room == "" {
		room = name
	}

	m := Monitor{Name: name, Slug: slug, IP: ip, Room: room}
	if cfgData, err := fetchConfig(ctx, ip); err == nil {
		m.DeviceUUID = cfgData.DeviceUUID
		m.MAC = strings.ToLower(cfgData.WifiMAC)
	}

	list, _ := LoadMonitors()
	updated := false
	for i := range list {
		if list[i].Slug == slug || list[i].IP == ip {
			if m.DeviceUUID == "" {
				m.DeviceUUID = list[i].DeviceUUID
			}
			if m.MAC == "" {
				m.MAC = list[i].MAC
			}
			list[i] = m
			updated = true
			break
		}
	}
	if !updated {
		list = append(list, m)
	}
	if err := SaveMonitors(list); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, m)
	}
	fmt.Printf("Saved Awair %q (%s, room=%s)\n", m.Name, m.IP, m.Room)
	return nil
}

func runRemove(args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: hctl awair remove <name|slug>")
	}
	q := output.Slug(strings.Join(args, " "))
	list, err := LoadMonitors()
	if err != nil {
		return err
	}
	var kept []Monitor
	removed := false
	for _, m := range list {
		if m.Slug == q || m.IP == args[0] {
			removed = true
			continue
		}
		kept = append(kept, m)
	}
	if !removed {
		return fmt.Errorf("no Awair monitor matching %q", strings.Join(args, " "))
	}
	if err := SaveMonitors(kept); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"removed": q})
	}
	fmt.Printf("Removed Awair %q\n", q)
	return nil
}

func runList(asJSON bool) error {
	list, err := LoadMonitors()
	if err != nil {
		return errors.New("no Awair monitors configured (run 'hctl awair sync' or 'hctl awair add')")
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	return printMonitors(list)
}

func printMonitors(list []Monitor) error {
	rows := make([][]string, 0, len(list))
	for _, m := range list {
		rows = append(rows, []string{m.Slug, m.Name, m.Room, m.IP, m.DeviceUUID})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "ROOM", "IP", "UUID"}, rows)
	return nil
}

func FetchAll(ctx context.Context) ([]Reading, error) {
	list, err := LoadMonitors()
	if err != nil || len(list) == 0 {
		return nil, errors.New("no Awair monitors configured (run 'hctl awair sync')")
	}
	return fetchReadings(ctx, list), nil
}

func fetchReadings(ctx context.Context, list []Monitor) []Reading {
	out := make([]Reading, len(list))
	var wg sync.WaitGroup
	for i, m := range list {
		wg.Add(1)
		go func(idx int, mon Monitor) {
			defer wg.Done()
			out[idx] = fetchOne(ctx, mon)
		}(i, m)
	}
	wg.Wait()
	return out
}

func fetchConfig(ctx context.Context, ip string) (rawConfigData, error) {
	var cfg rawConfigData
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+ip+"/settings/config/data", nil)
	if err != nil {
		return cfg, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return cfg, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return cfg, fmt.Errorf("http %d", resp.StatusCode)
	}
	err = json.NewDecoder(resp.Body).Decode(&cfg)
	return cfg, err
}

func fetchOne(ctx context.Context, m Monitor) Reading {
	r := Reading{
		Name:       m.Name,
		Slug:       m.Slug,
		IP:         m.IP,
		Room:       m.Room,
		DeviceUUID: m.DeviceUUID,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+m.IP+"/air-data/latest", nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		if strings.Contains(err.Error(), "connection refused") {
			r.Error = "Local API disabled in Awair app"
		} else {
			r.Error = err.Error()
		}
		return r
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		r.Error = fmt.Sprintf("http %d", resp.StatusCode)
		return r
	}
	var raw rawAirData
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		r.Error = err.Error()
		return r
	}
	r.Online = true
	r.Timestamp = raw.Timestamp
	r.Score = raw.Score
	r.TempC = round1(raw.Temp)
	r.TempF = round1(raw.Temp*9.0/5.0 + 32.0)
	r.Humid = round1(raw.Humid)
	r.CO2 = raw.CO2
	r.VOC = raw.VOC
	r.PM25 = raw.PM25
	r.DewPointF = round1(raw.DewPoint*9.0/5.0 + 32.0)
	return r
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func runStatus(ctx context.Context, args []string, asJSON bool) error {
	list, err := LoadMonitors()
	if err != nil || len(list) == 0 {
		return errors.New("no Awair monitors configured (run 'hctl awair sync')")
	}
	if len(args) > 0 {
		q := output.Slug(strings.Join(args, " "))
		var filtered []Monitor
		for _, m := range list {
			if m.Slug == q || output.Slug(m.Room) == q || m.IP == args[0] || strings.Contains(m.Slug, q) {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) == 0 {
			return fmt.Errorf("no Awair monitor matching %q", strings.Join(args, " "))
		}
		list = filtered
	}
	readings := fetchReadings(ctx, list)
	if asJSON {
		return output.PrintJSON(os.Stdout, readings)
	}
	rows := make([][]string, 0, len(readings))
	for _, r := range readings {
		if !r.Online {
			rows = append(rows, []string{r.Name, r.Room, "offline", "-", "-", "-", "-", "-", r.Error})
			continue
		}
		rows = append(rows, []string{
			r.Name,
			r.Room,
			fmt.Sprintf("%d", r.Score),
			fmt.Sprintf("%.1f°F", r.TempF),
			fmt.Sprintf("%.0f%%", r.Humid),
			fmt.Sprintf("%d ppm", r.CO2),
			fmt.Sprintf("%d ppb", r.VOC),
			fmt.Sprintf("%d µg/m³", r.PM25),
			"",
		})
	}
	output.Table(os.Stdout, []string{"MONITOR", "ROOM", "SCORE", "TEMP", "HUMID", "CO2", "VOC", "PM2.5", "NOTE"}, rows)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "status", Desc: "Live air quality readings"},
			{Value: "list", Desc: "List configured monitors"},
			{Value: "sync", Desc: "Discover monitors from UniFi"},
			{Value: "add", Desc: "Add or update a monitor"},
			{Value: "remove", Desc: "Remove a monitor"},
		})
		return
	}
	if args[0] == "status" || args[0] == "remove" {
		if list, err := LoadMonitors(); err == nil {
			var cands []complete.Candidate
			for _, m := range list {
				cands = append(cands, complete.Candidate{Value: m.Slug, Desc: m.Room})
			}
			complete.Print(os.Stdout, prefix, cands)
		}
	}
}
