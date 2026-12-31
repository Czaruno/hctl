package kef

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const serviceName = "kef"

type Speaker struct {
	Name  string `json:"name"`
	Slug  string `json:"slug"`
	IP    string `json:"ip"`
	Model string `json:"model,omitempty"`
	Room  string `json:"room,omitempty"`
}

type Status struct {
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	IP        string `json:"ip"`
	Model     string `json:"model,omitempty"`
	Room      string `json:"room,omitempty"`
	Online    bool   `json:"online"`
	Error     string `json:"error,omitempty"`
	Power     string `json:"power"` // on, standby
	Source    string `json:"source,omitempty"`
	Volume    int    `json:"volume"`
	Muted     bool   `json:"muted"`
	PlayState string `json:"play_state,omitempty"`
	Title     string `json:"title,omitempty"`
	Artist    string `json:"artist,omitempty"`
}

var httpClient = &http.Client{Timeout: 3 * time.Second}

func IsConfigured() bool {
	list, err := LoadSpeakers()
	return err == nil && len(list) > 0
}

func LoadSpeakers() ([]Speaker, error) {
	var list []Speaker
	if err := config.Load(serviceName, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func SaveSpeakers(list []Speaker) error {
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
	case "list", "ls":
		return runList(ctx, args[1:], asJSON)
	case "status":
		return runStatus(ctx, args[1:], asJSON)
	case "on", "off", "standby":
		return runPower(ctx, args[0], args[1:], asJSON)
	case "vol", "volume":
		return runVolume(ctx, args[1:], asJSON)
	case "mute", "unmute":
		return runMute(ctx, args[0] == "mute", args[1:], asJSON)
	case "source", "input":
		return runSource(ctx, args[1:], asJSON)
	case "play", "pause", "toggle", "next", "prev":
		return runPlayback(ctx, args[0], args[1:], asJSON)
	default:
		return fmt.Errorf("unknown kef command %q (run 'hctl kef help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`kef — KEF W2 local speakers (LSX II, LS50W II, LS60)

Usage:
  hctl kef sync [--json]                                  Discover KEF speakers via mDNS
  hctl kef add <name> <ip> [--room <room>]                Add or update a KEF speaker
  hctl kef list [--live] [--json]                         List saved speakers
  hctl kef status [speaker] [--json]                      Live power, source, volume & track
  hctl kef on|off [speaker]                               Power on or standby
  hctl kef vol [speaker] <0-100|+N|-N>                    Set or adjust volume
  hctl kef mute|unmute [speaker]                          Mute or unmute
  hctl kef source [speaker] <usb|wifi|bluetooth|tv|optical|coaxial|analog>
  hctl kef play|pause|toggle|next|prev [speaker]          Playback control
`)
}

// Discover finds KEF W2 speakers via avahi-browse (_googlecast._tcp).
func Discover(ctx context.Context) ([]Speaker, error) {
	existing, _ := LoadSpeakers()
	byIP := map[string]Speaker{}
	for _, s := range existing {
		byIP[s.IP] = s
	}

	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "avahi-browse", "-rtp", "_googlecast._tcp").Output()
	if err == nil {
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
			md := config.ExtractAvahiTXT(txt, "md")
			mdLow := strings.ToLower(md)
			if !strings.Contains(mdLow, "lsx") && !strings.Contains(mdLow, "ls50") && !strings.Contains(mdLow, "ls60") && !strings.Contains(mdLow, "kef") {
				continue
			}
			fn := config.ExtractAvahiTXT(txt, "fn")
			if fn == "" {
				fn = ip
			}
			prev := byIP[ip]
			room := prev.Room
			if room == "" {
				room = "Office"
			}
			byIP[ip] = Speaker{
				Name:  fn,
				Slug:  output.Slug(fn),
				IP:    ip,
				Model: md,
				Room:  room,
			}
		}
	}

	var list []Speaker
	for _, s := range byIP {
		list = append(list, s)
	}
	if len(list) == 0 {
		return nil, errors.New("no KEF W2 speakers discovered on LAN (use 'hctl kef add <name> <ip>')")
	}
	if err := SaveSpeakers(list); err != nil {
		return nil, err
	}
	return list, nil
}

func runSync(ctx context.Context, asJSON bool) error {
	list, err := Discover(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	return printSpeakers(list)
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
		return errors.New("usage: hctl kef add <name> <ip> [--room <room>]")
	}
	name, ip := pos[0], pos[1]
	model := ""
	if v, err := getString(ctx, ip, "settings:/kef/host/modelName"); err == nil && v != "" {
		model = v
	}
	s := Speaker{Name: name, Slug: output.Slug(name), IP: ip, Model: model, Room: room}
	list, _ := LoadSpeakers()
	updated := false
	for i := range list {
		if list[i].Slug == s.Slug || list[i].IP == ip {
			if s.Model == "" {
				s.Model = list[i].Model
			}
			list[i] = s
			updated = true
			break
		}
	}
	if !updated {
		list = append(list, s)
	}
	if err := SaveSpeakers(list); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, s)
	}
	fmt.Printf("Saved KEF %q (%s, room=%s)\n", s.Name, s.IP, s.Room)
	return nil
}

func resolveSpeaker(args []string) (Speaker, []string, error) {
	list, err := LoadSpeakers()
	if err != nil || len(list) == 0 {
		return Speaker{}, nil, errors.New("no KEF speakers configured (run 'hctl kef sync')")
	}
	if len(args) == 0 {
		return list[0], nil, nil
	}
	q := output.Slug(args[0])
	for _, s := range list {
		if s.Slug == q || output.Slug(s.Room) == q || s.IP == args[0] || strings.Contains(s.Slug, q) {
			return s, args[1:], nil
		}
	}
	if len(list) == 1 {
		return list[0], args, nil
	}
	return Speaker{}, nil, fmt.Errorf("no KEF speaker matching %q", args[0])
}

func getData(ctx context.Context, ip, path string) ([]map[string]any, error) {
	u := "http://" + ip + "/api/getData?path=" + url.QueryEscape(path) + "&roles=value"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	var out []map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

func setData(ctx context.Context, ip, path, roles string, value any) error {
	payload := map[string]any{
		"path":  path,
		"roles": roles,
		"value": value,
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+ip+"/api/setData", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("kef setData %s failed (http %d)", path, resp.StatusCode)
	}
	return nil
}

func getString(ctx context.Context, ip, path string) (string, error) {
	arr, err := getData(ctx, ip, path)
	if err != nil || len(arr) == 0 {
		return "", err
	}
	for _, k := range []string{"string_", "kefPhysicalSource", "kefSpeakerStatus"} {
		if v, ok := arr[0][k].(string); ok {
			return v, nil
		}
	}
	return "", nil
}

func FetchStatus(ctx context.Context, s Speaker) Status {
	st := Status{Name: s.Name, Slug: s.Slug, IP: s.IP, Model: s.Model, Room: s.Room}
	pwr, err := getString(ctx, s.IP, "settings:/kef/host/speakerStatus")
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Online = true
	if pwr == "powerOn" {
		st.Power = "on"
	} else {
		st.Power = "standby"
	}

	var wg sync.WaitGroup
	var mu sync.Mutex
	wg.Add(4)
	go func() {
		defer wg.Done()
		if v, err := getString(ctx, s.IP, "settings:/kef/play/physicalSource"); err == nil {
			mu.Lock()
			st.Source = v
			mu.Unlock()
		}
	}()
	go func() {
		defer wg.Done()
		if arr, err := getData(ctx, s.IP, "player:volume"); err == nil && len(arr) > 0 {
			if n, ok := arr[0]["i32_"].(float64); ok {
				mu.Lock()
				st.Volume = int(n)
				mu.Unlock()
			}
		}
	}()
	go func() {
		defer wg.Done()
		if arr, err := getData(ctx, s.IP, "settings:/mediaPlayer/mute"); err == nil && len(arr) > 0 {
			if b, ok := arr[0]["bool_"].(bool); ok {
				mu.Lock()
				st.Muted = b
				mu.Unlock()
			}
		}
	}()
	go func() {
		defer wg.Done()
		if arr, err := getData(ctx, s.IP, "player:player/data"); err == nil && len(arr) > 0 {
			mu.Lock()
			if ps, ok := arr[0]["state"].(string); ok {
				st.PlayState = ps
			}
			if tr, ok := arr[0]["trackRoles"].(map[string]any); ok {
				if t, ok := tr["title"].(string); ok {
					st.Title = t
				}
				if md, ok := tr["mediaData"].(map[string]any); ok {
					if m2, ok := md["metaData"].(map[string]any); ok {
						if a, ok := m2["artist"].(string); ok {
							st.Artist = a
						}
					}
				}
			}
			mu.Unlock()
		}
	}()
	wg.Wait()
	return st
}

func FetchAll(ctx context.Context) ([]Status, error) {
	list, err := LoadSpeakers()
	if err != nil || len(list) == 0 {
		return nil, errors.New("no KEF speakers configured")
	}
	out := make([]Status, len(list))
	var wg sync.WaitGroup
	for i, s := range list {
		wg.Add(1)
		go func(idx int, sp Speaker) {
			defer wg.Done()
			out[idx] = FetchStatus(ctx, sp)
		}(i, s)
	}
	wg.Wait()
	return out, nil
}

func runList(ctx context.Context, args []string, asJSON bool) error {
	live := false
	for _, a := range args {
		if a == "--live" {
			live = true
		}
	}
	if live {
		return runStatus(ctx, nil, asJSON)
	}
	list, err := LoadSpeakers()
	if err != nil {
		return errors.New("no KEF speakers configured (run 'hctl kef sync')")
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	return printSpeakers(list)
}

func printSpeakers(list []Speaker) error {
	rows := make([][]string, 0, len(list))
	for _, s := range list {
		rows = append(rows, []string{s.Slug, s.Name, s.Room, s.Model, s.IP})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "ROOM", "MODEL", "IP"}, rows)
	return nil
}

func runStatus(ctx context.Context, args []string, asJSON bool) error {
	var statuses []Status
	if len(args) > 0 {
		sp, _, err := resolveSpeaker(args)
		if err != nil {
			return err
		}
		statuses = []Status{FetchStatus(ctx, sp)}
	} else {
		var err error
		statuses, err = FetchAll(ctx)
		if err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, statuses)
	}
	rows := make([][]string, 0, len(statuses))
	for _, s := range statuses {
		vol := fmt.Sprintf("%d", s.Volume)
		if s.Muted {
			vol += " (muted)"
		}
		if !s.Online {
			rows = append(rows, []string{s.Name, s.Room, "offline", "-", "-", s.Error})
			continue
		}
		track := s.Title
		if s.Artist != "" {
			track = s.Artist + " — " + s.Title
		}
		rows = append(rows, []string{s.Name, s.Room, s.Power, s.Source, vol, track})
	}
	output.Table(os.Stdout, []string{"SPEAKER", "ROOM", "POWER", "SOURCE", "VOL", "PLAYING"}, rows)
	return nil
}

func runPower(ctx context.Context, action string, args []string, asJSON bool) error {
	sp, _, err := resolveSpeaker(args)
	if err != nil {
		return err
	}
	val := "standby"
	if action == "on" {
		val = "powerOn"
	}
	if err := setData(ctx, sp.IP, "settings:/kef/play/physicalSource", "value", map[string]any{
		"type":              "kefPhysicalSource",
		"kefPhysicalSource": val,
	}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"speaker": sp.Slug, "power": action})
	}
	fmt.Printf("%s -> %s\n", sp.Name, action)
	return nil
}

func runVolume(ctx context.Context, args []string, asJSON bool) error {
	sp, rest, err := resolveSpeaker(args)
	if err != nil {
		return err
	}
	if len(rest) < 1 {
		return errors.New("usage: hctl kef vol [speaker] <0-100|+N|-N>")
	}
	arg := rest[0]
	target := 0
	if strings.HasPrefix(arg, "+") || strings.HasPrefix(arg, "-") {
		delta, err := strconv.Atoi(arg)
		if err != nil {
			return fmt.Errorf("invalid volume delta %q", arg)
		}
		st := FetchStatus(ctx, sp)
		target = st.Volume + delta
	} else {
		v, err := strconv.Atoi(arg)
		if err != nil {
			return fmt.Errorf("invalid volume %q", arg)
		}
		target = v
	}
	if target < 0 {
		target = 0
	}
	if target > 100 {
		target = 100
	}
	if err := setData(ctx, sp.IP, "player:volume", "value", map[string]any{
		"type": "i32_",
		"i32_": target,
	}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"speaker": sp.Slug, "volume": target})
	}
	fmt.Printf("%s volume -> %d\n", sp.Name, target)
	return nil
}

func runMute(ctx context.Context, mute bool, args []string, asJSON bool) error {
	sp, _, err := resolveSpeaker(args)
	if err != nil {
		return err
	}
	if err := setData(ctx, sp.IP, "settings:/mediaPlayer/mute", "value", map[string]any{
		"type":  "bool_",
		"bool_": mute,
	}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"speaker": sp.Slug, "muted": mute})
	}
	if mute {
		fmt.Printf("%s muted\n", sp.Name)
	} else {
		fmt.Printf("%s unmuted\n", sp.Name)
	}
	return nil
}

func runSource(ctx context.Context, args []string, asJSON bool) error {
	sp, rest, err := resolveSpeaker(args)
	if err != nil {
		return err
	}
	if len(rest) < 1 {
		return errors.New("usage: hctl kef source [speaker] <usb|wifi|bluetooth|tv|optical|coaxial|analog>")
	}
	src := strings.ToLower(rest[0])
	switch src {
	case "usb", "wifi", "bluetooth", "tv", "optical", "coaxial", "analog":
	default:
		return fmt.Errorf("invalid KEF source %q (expected usb, wifi, bluetooth, tv, optical, coaxial, analog)", src)
	}
	if err := setData(ctx, sp.IP, "settings:/kef/play/physicalSource", "value", map[string]any{
		"type":              "kefPhysicalSource",
		"kefPhysicalSource": src,
	}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"speaker": sp.Slug, "source": src})
	}
	fmt.Printf("%s source -> %s\n", sp.Name, src)
	return nil
}

func runPlayback(ctx context.Context, action string, args []string, asJSON bool) error {
	sp, _, err := resolveSpeaker(args)
	if err != nil {
		return err
	}
	ctrl := "pause" // KEF W2 uses "pause" as play/pause toggle
	switch action {
	case "next":
		ctrl = "next"
	case "prev":
		ctrl = "previous"
	}
	if err := setData(ctx, sp.IP, "player:player/control", "activate", map[string]any{
		"control": ctrl,
	}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"speaker": sp.Slug, "action": action})
	}
	fmt.Printf("%s -> %s\n", sp.Name, action)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "status", Desc: "Live speaker status"},
			{Value: "list", Desc: "List speakers"},
			{Value: "sync", Desc: "Discover KEF speakers via mDNS"},
			{Value: "add", Desc: "Add a KEF speaker"},
			{Value: "on", Desc: "Power on"},
			{Value: "off", Desc: "Standby"},
			{Value: "vol", Desc: "Set or adjust volume"},
			{Value: "mute", Desc: "Mute"},
			{Value: "unmute", Desc: "Unmute"},
			{Value: "source", Desc: "Switch physical input"},
			{Value: "toggle", Desc: "Toggle play/pause"},
			{Value: "next", Desc: "Next track"},
			{Value: "prev", Desc: "Previous track"},
		})
		return
	}
	if list, err := LoadSpeakers(); err == nil {
		var cands []complete.Candidate
		for _, s := range list {
			cands = append(cands, complete.Candidate{Value: s.Slug, Desc: s.Room})
		}
		complete.Print(os.Stdout, prefix, cands)
	}
}
