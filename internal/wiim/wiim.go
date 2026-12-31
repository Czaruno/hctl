package wiim

import (
	"context"
	"crypto/tls"
	"encoding/hex"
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
	"sync"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const cacheFile = "wiim-devices.json"

type Speaker struct {
	Name   string        `json:"name"`
	Slug   string        `json:"slug"`
	IP     string        `json:"ip"`
	Model  string        `json:"model,omitempty"`
	Status *PlayerStatus `json:"status,omitempty"`
}

type Preset struct {
	Number int    `json:"number"`
	Name   string `json:"name"`
	Source string `json:"source,omitempty"`
}

type PlayerStatus struct {
	State     string   `json:"state"` // play, pause, stop, none
	Volume    int      `json:"volume"`
	Muted     bool     `json:"muted"`
	Title     string   `json:"title,omitempty"`
	Artist    string   `json:"artist,omitempty"`
	Album     string   `json:"album,omitempty"`
	GroupRole string   `json:"group_role,omitempty"` // "leader", "follower"
	MasterIP  string   `json:"master_ip,omitempty"`
	Slaves    []string `json:"slaves,omitempty"`
	Presets   []Preset `json:"presets,omitempty"`
}

type SlaveInfo struct {
	Name   string `json:"name"`
	IP     string `json:"ip"`
	Volume int    `json:"volume"`
	Mute   int    `json:"mute"`
}

type GroupInfo struct {
	Leader    Speaker     `json:"leader"`
	Followers []SlaveInfo `json:"followers"`
}

var httpClient = &http.Client{
	Timeout: 4 * time.Second,
	Transport: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // WiiM uses a self-signed local cert
	},
}

func IsConfigured() bool {
	var list []Speaker
	return config.LoadCacheJSON(cacheFile, &list) == nil && len(list) > 0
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
	case "list", "ls":
		return runList(ctx, args[1:], asJSON)
	case "status":
		return runStatus(ctx, args[1:], asJSON)
	case "vol", "volume":
		return runVolume(ctx, args[1:], asJSON)
	case "play", "pause", "toggle", "stop", "next", "prev", "mute", "unmute":
		return runSimpleCmd(ctx, args[0], args[1:], asJSON)
	case "preset":
		return runPreset(ctx, args[1:], asJSON)
	case "group":
		return runGroup(ctx, args[1:], asJSON)
	case "groups":
		return runGroups(ctx, asJSON)
	case "ungroup":
		return runUngroup(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown wiim command %q (run 'wiim help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`wiim — WiiM / Linkplay local speaker CLI (no login needed)

Usage:
  wiim sync                              Discover WiiM speakers on LAN & cache them
  wiim list [--live] [--json]            List cached speakers (add --live for volume/state)
  wiim status <speaker> [--json]         Show playback state, track, volume
  wiim vol <speaker> <0-100|+N|-N>       Set or adjust volume
  wiim play|pause|toggle|stop|next|prev <speaker>
  wiim mute|unmute <speaker>
  wiim preset <speaker> <1-12>           Play saved preset
  wiim group <leader> <follower...>      Group speakers for multiroom audio
  wiim groups [--json]                   Show active multiroom speaker groups
  wiim ungroup <speaker...>              Remove speaker(s) from multiroom group
`)
}

// Discover finds WiiM speakers via avahi-browse (_googlecast._tcp / _airplay._tcp).
func Discover(ctx context.Context) ([]Speaker, error) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "avahi-browse", "-rtp", "_googlecast._tcp").Output()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("discover WiiM speakers via avahi-browse: %w", err)
	}

	byIP := make(map[string]Speaker)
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
		if !strings.Contains(strings.ToLower(txt), "wiim") {
			continue
		}
		fn := config.ExtractAvahiTXT(txt, "fn")
		md := config.ExtractAvahiTXT(txt, "md")
		if fn == "" {
			fn = ip
		}
		byIP[ip] = Speaker{
			Name:  fn,
			Slug:  output.Slug(fn),
			IP:    ip,
			Model: md,
		}
	}

	list := make([]Speaker, 0, len(byIP))
	for _, s := range byIP {
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })
	if len(list) == 0 {
		return nil, errors.New("no WiiM speakers discovered on LAN")
	}
	_ = config.SaveCacheJSON(cacheFile, list)
	return list, nil
}

func loadSpeakers(ctx context.Context) ([]Speaker, error) {
	var list []Speaker
	if err := config.LoadCacheJSON(cacheFile, &list); err == nil && len(list) > 0 {
		return list, nil
	}
	return Discover(ctx)
}

func resolveSpeakers(ctx context.Context, query string) ([]Speaker, error) {
	list, err := loadSpeakers(ctx)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(query, "all") {
		return list, nil
	}
	qSlug := output.Slug(query)
	for _, s := range list {
		if s.Slug == qSlug || s.IP == query {
			return []Speaker{s}, nil
		}
	}
	var matches []Speaker
	for _, s := range list {
		if output.MatchesQuery(query, s.Slug, s.Name) {
			matches = append(matches, s)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no WiiM speaker matching %q", query)
	}
	return matches, nil
}

func apiCall(ctx context.Context, ip, command string) ([]byte, error) {
	u := fmt.Sprintf("https://%s/httpapi.asp?command=%s", ip, url.QueryEscape(command))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("wiim %s: http %d", ip, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func getSlaveList(ctx context.Context, ip string) ([]SlaveInfo, error) {
	b, err := apiCall(ctx, ip, "multiroom:getSlaveList")
	if err != nil {
		return nil, err
	}
	var raw struct {
		Slaves    int         `json:"slaves"`
		SlaveList []SlaveInfo `json:"slave_list"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	return raw.SlaveList, nil
}

func getDeviceGroupMeta(ctx context.Context, ip string) (isFollower bool, masterIP string) {
	b, err := apiCall(ctx, ip, "getStatusEx")
	if err != nil {
		return false, ""
	}
	var raw struct {
		Group    string `json:"group"`
		MasterIP string `json:"master_ip"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return false, ""
	}
	return raw.Group == "1", raw.MasterIP
}

func getPlayerStatus(ctx context.Context, ip string) (*PlayerStatus, error) {
	b, err := apiCall(ctx, ip, "getPlayerStatus")
	if err != nil {
		return nil, err
	}
	var raw struct {
		Status string `json:"status"`
		Vol    string `json:"vol"`
		Mute   string `json:"mute"`
		Title  string `json:"Title"`
		Artist string `json:"Artist"`
		Album  string `json:"Album"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	vol, _ := strconv.Atoi(raw.Vol)
	st := &PlayerStatus{
		State:  raw.Status,
		Volume: vol,
		Muted:  raw.Mute == "1",
		Title:  decodeHexMeta(raw.Title),
		Artist: decodeHexMeta(raw.Artist),
		Album:  decodeHexMeta(raw.Album),
	}
	if slaves, err := getSlaveList(ctx, ip); err == nil && len(slaves) > 0 {
		st.GroupRole = "leader"
		for _, sl := range slaves {
			st.Slaves = append(st.Slaves, sl.Name)
		}
	} else if isFollower, mip := getDeviceGroupMeta(ctx, ip); isFollower {
		st.GroupRole = "follower"
		st.MasterIP = mip
	}
	if presets, err := getPresetInfo(ctx, ip); err == nil && len(presets) > 0 {
		st.Presets = presets
	}
	return st, nil
}

func getPresetInfo(ctx context.Context, ip string) ([]Preset, error) {
	b, err := apiCall(ctx, ip, "getPresetInfo")
	if err != nil {
		return nil, err
	}
	var raw struct {
		PresetList []struct {
			Number int    `json:"number"`
			Name   string `json:"name"`
			Source string `json:"source"`
		} `json:"preset_list"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, err
	}
	out := make([]Preset, 0, len(raw.PresetList))
	for _, p := range raw.PresetList {
		if p.Number <= 0 {
			continue
		}
		name := strings.TrimSpace(p.Name)
		if name == "" {
			name = fmt.Sprintf("Preset %d", p.Number)
		}
		out = append(out, Preset{Number: p.Number, Name: name, Source: p.Source})
	}
	return out, nil
}

// QuickCommand executes hot-path playback/volume/preset commands in-process without spawning a subprocess.
func QuickCommand(ctx context.Context, args []string) (string, bool, error) {
	args, _ = output.ExtractJSONFlag(args)
	if len(args) < 2 {
		return "", false, nil
	}
	sub := strings.ToLower(args[0])
	switch sub {
	case "play", "pause", "toggle", "stop", "next", "prev", "mute", "unmute":
		speakers, err := resolveSpeakers(ctx, args[1])
		if err != nil {
			return "", true, err
		}
		cmdMap := map[string]string{
			"play":   "setPlayerCmd:resume",
			"pause":  "setPlayerCmd:pause",
			"toggle": "setPlayerCmd:onepause",
			"stop":   "setPlayerCmd:stop",
			"next":   "setPlayerCmd:next",
			"prev":   "setPlayerCmd:prev",
			"mute":   "setPlayerCmd:mute:1",
			"unmute": "setPlayerCmd:mute:0",
		}
		var lines []string
		for _, s := range speakers {
			if _, err := apiCall(ctx, s.IP, cmdMap[sub]); err != nil {
				return "", true, err
			}
			lines = append(lines, fmt.Sprintf("%s -> %s", s.Name, sub))
		}
		return strings.Join(lines, "\n") + "\n", true, nil

	case "vol", "volume":
		if len(args) < 3 {
			return "", true, errors.New("usage: wiim vol <speaker> <0-100|+N|-N>")
		}
		speakers, err := resolveSpeakers(ctx, args[1])
		if err != nil {
			return "", true, err
		}
		raw := strings.TrimSuffix(strings.TrimSpace(args[2]), "%")
		rel := strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "-")
		val, err := strconv.Atoi(raw)
		if err != nil {
			return "", true, fmt.Errorf("invalid volume %q", args[2])
		}
		var lines []string
		for _, s := range speakers {
			target := val
			if rel {
				st, err := getPlayerStatus(ctx, s.IP)
				if err != nil {
					return "", true, err
				}
				target = st.Volume + val
			}
			if target < 0 {
				target = 0
			}
			if target > 100 {
				target = 100
			}
			if _, err := apiCall(ctx, s.IP, fmt.Sprintf("setPlayerCmd:vol:%d", target)); err != nil {
				return "", true, err
			}
			lines = append(lines, fmt.Sprintf("%s volume -> %d%%", s.Slug, target))
		}
		return strings.Join(lines, "\n") + "\n", true, nil

	case "preset":
		if len(args) < 3 {
			return "", true, errors.New("usage: wiim preset <speaker> <1-12>")
		}
		speakers, err := resolveSpeakers(ctx, args[1])
		if err != nil {
			return "", true, err
		}
		n, err := strconv.Atoi(args[2])
		if err != nil || n < 1 || n > 12 {
			return "", true, fmt.Errorf("invalid preset %q (1-12)", args[2])
		}
		var lines []string
		for _, s := range speakers {
			if _, err := apiCall(ctx, s.IP, fmt.Sprintf("MCUKeyShortClick:%d", n)); err != nil {
				return "", true, err
			}
			lines = append(lines, fmt.Sprintf("%s -> preset %d", s.Name, n))
		}
		return strings.Join(lines, "\n") + "\n", true, nil
	}
	return "", false, nil
}

func decodeHexMeta(h string) string {
	if h == "" {
		return ""
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return h
	}
	s := strings.TrimSpace(string(b))
	if strings.EqualFold(s, "unknown") {
		return ""
	}
	return s
}

func runSync(ctx context.Context, asJSON bool) error {
	list, err := Discover(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	rows := make([][]string, 0, len(list))
	for _, s := range list {
		rows = append(rows, []string{s.Slug, s.Name, s.IP, s.Model})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "IP", "MODEL"}, rows)
	return nil
}

func runList(ctx context.Context, args []string, asJSON bool) error {
	live := false
	for _, a := range args {
		if a == "--live" || a == "-l" {
			live = true
		}
	}
	list, err := loadSpeakers(ctx)
	if err != nil {
		return err
	}
	if live {
		var wg sync.WaitGroup
		for i := range list {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				if st, err := getPlayerStatus(ctx, list[idx].IP); err == nil {
					list[idx].Status = st
				}
			}(i)
		}
		wg.Wait()
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	rows := make([][]string, 0, len(list))
	for _, s := range list {
		state, vol, track := "-", "-", ""
		if s.Status != nil {
			state = s.Status.State
			vol = fmt.Sprintf("%d%%", s.Status.Volume)
			if s.Status.Muted {
				vol += " (muted)"
			}
			if s.Status.Title != "" {
				track = s.Status.Title
				if s.Status.Artist != "" {
					track += " — " + s.Status.Artist
				}
			}
		}
		rows = append(rows, []string{s.Slug, s.Name, s.IP, state, vol, track})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "IP", "STATE", "VOL", "NOW PLAYING"}, rows)
	return nil
}

func runStatus(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: wiim status <speaker>")
	}
	speakers, err := resolveSpeakers(ctx, args[0])
	if err != nil {
		return err
	}
	for i := range speakers {
		st, err := getPlayerStatus(ctx, speakers[i].IP)
		if err != nil {
			return err
		}
		speakers[i].Status = st
	}
	if asJSON {
		if len(speakers) == 1 {
			return output.PrintJSON(os.Stdout, speakers[0])
		}
		return output.PrintJSON(os.Stdout, speakers)
	}
	for _, s := range speakers {
		fmt.Printf("%s (%s): %s | vol %d%%", s.Name, s.IP, s.Status.State, s.Status.Volume)
		if s.Status.Muted {
			fmt.Print(" (muted)")
		}
		if s.Status.Title != "" {
			fmt.Printf(" | %s", s.Status.Title)
			if s.Status.Artist != "" {
				fmt.Printf(" — %s", s.Status.Artist)
			}
		}
		if s.Status.GroupRole == "leader" {
			fmt.Printf(" | group leader (+%d: %s)", len(s.Status.Slaves), strings.Join(s.Status.Slaves, ", "))
		} else if s.Status.GroupRole == "follower" {
			fmt.Printf(" | grouped under %s", s.Status.MasterIP)
		}
		fmt.Println()
	}
	return nil
}

func runVolume(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: wiim vol <speaker> <0-100|+N|-N>")
	}
	speakers, err := resolveSpeakers(ctx, args[0])
	if err != nil {
		return err
	}
	raw := strings.TrimSuffix(strings.TrimSpace(args[1]), "%")
	rel := strings.HasPrefix(raw, "+") || strings.HasPrefix(raw, "-")
	val, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("invalid volume %q", args[1])
	}

	type volRes struct {
		Speaker string `json:"speaker"`
		Volume  int    `json:"volume"`
	}
	var out []volRes
	for _, s := range speakers {
		target := val
		if rel {
			st, err := getPlayerStatus(ctx, s.IP)
			if err != nil {
				return err
			}
			target = st.Volume + val
		}
		if target < 0 {
			target = 0
		}
		if target > 100 {
			target = 100
		}
		if _, err := apiCall(ctx, s.IP, fmt.Sprintf("setPlayerCmd:vol:%d", target)); err != nil {
			return err
		}
		out = append(out, volRes{Speaker: s.Slug, Volume: target})
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, out)
	}
	for _, r := range out {
		fmt.Printf("%s volume -> %d%%\n", r.Speaker, r.Volume)
	}
	return nil
}

func runSimpleCmd(ctx context.Context, action string, args []string, asJSON bool) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: wiim %s <speaker>", action)
	}
	speakers, err := resolveSpeakers(ctx, args[0])
	if err != nil {
		return err
	}
	cmdMap := map[string]string{
		"play":   "setPlayerCmd:resume",
		"pause":  "setPlayerCmd:pause",
		"toggle": "setPlayerCmd:onepause",
		"stop":   "setPlayerCmd:stop",
		"next":   "setPlayerCmd:next",
		"prev":   "setPlayerCmd:prev",
		"mute":   "setPlayerCmd:mute:1",
		"unmute": "setPlayerCmd:mute:0",
	}
	cmd := cmdMap[action]
	for _, s := range speakers {
		if _, err := apiCall(ctx, s.IP, cmd); err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": action, "speakers": speakers})
	}
	for _, s := range speakers {
		fmt.Printf("%s -> %s\n", s.Name, action)
	}
	return nil
}

func runPreset(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: wiim preset <speaker> <1-12>")
	}
	speakers, err := resolveSpeakers(ctx, args[0])
	if err != nil {
		return err
	}
	n, err := strconv.Atoi(args[1])
	if err != nil || n < 1 || n > 12 {
		return fmt.Errorf("invalid preset %q (1-12)", args[1])
	}
	for _, s := range speakers {
		if _, err := apiCall(ctx, s.IP, fmt.Sprintf("MCUKeyShortClick:%d", n)); err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"preset": n, "speakers": speakers})
	}
	for _, s := range speakers {
		fmt.Printf("%s -> preset %d\n", s.Name, n)
	}
	return nil
}

func runGroup(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: wiim group <leader> <follower...>")
	}
	leaders, err := resolveSpeakers(ctx, args[0])
	if err != nil {
		return err
	}
	leader := leaders[0]

	seen := map[string]bool{leader.IP: true}
	var followers []Speaker
	for _, fArg := range args[1:] {
		fs, err := resolveSpeakers(ctx, fArg)
		if err != nil {
			return err
		}
		for _, f := range fs {
			if seen[f.IP] {
				continue
			}
			seen[f.IP] = true
			followers = append(followers, f)
		}
	}
	if len(followers) == 0 {
		return errors.New("no follower speakers to group")
	}

	// If leader is currently a follower of another group, detach it first.
	if isFollower, _ := getDeviceGroupMeta(ctx, leader.IP); isFollower {
		_, _ = apiCall(ctx, leader.IP, "multiroom:Ungroup")
		time.Sleep(400 * time.Millisecond)
	}

	joinCmd := fmt.Sprintf("ConnectMasterAp:JoinGroupMaster:eth%s:wifi0.0.0.0", leader.IP)
	for _, f := range followers {
		// If a follower is currently leading another group, dissolve it first so it cleanly joins the new leader.
		if oldSlaves, err := getSlaveList(ctx, f.IP); err == nil && len(oldSlaves) > 0 {
			_, _ = apiCall(ctx, f.IP, "multiroom:Ungroup")
			time.Sleep(400 * time.Millisecond)
		}
		if _, err := apiCall(ctx, f.IP, joinCmd); err != nil {
			return err
		}
		time.Sleep(350 * time.Millisecond)
	}

	// Verify membership on the leader, retrying any follower that didn't attach on the first pass.
	var attached []SlaveInfo
	var missing []Speaker
	for attempt := 0; attempt < 2; attempt++ {
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			attached, _ = getSlaveList(ctx, leader.IP)
			missing = missingFollowers(attached, followers)
			if len(missing) == 0 {
				break
			}
			time.Sleep(400 * time.Millisecond)
		}
		if len(missing) == 0 || attempt == 1 {
			break
		}
		for _, f := range missing {
			_, _ = apiCall(ctx, f.IP, joinCmd)
			time.Sleep(400 * time.Millisecond)
		}
	}
	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for _, f := range missing {
			names = append(names, f.Name)
		}
		return fmt.Errorf("group incomplete on %s; failed to attach: %s", leader.Name, strings.Join(names, ", "))
	}

	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"leader": leader, "followers": attached})
	}
	names := make([]string, 0, len(attached))
	for _, s := range attached {
		names = append(names, s.Name)
	}
	fmt.Printf("Grouped under %s: %s\n", leader.Name, strings.Join(names, ", "))
	fmt.Printf("Tip: target %q in Spotify Connect / AirPlay to play across the group.\n", leader.Name)
	return nil
}

func missingFollowers(attached []SlaveInfo, followers []Speaker) []Speaker {
	have := make(map[string]bool, len(attached))
	for _, s := range attached {
		have[s.IP] = true
	}
	var missing []Speaker
	for _, f := range followers {
		if !have[f.IP] {
			missing = append(missing, f)
		}
	}
	return missing
}

func runGroups(ctx context.Context, asJSON bool) error {
	list, err := loadSpeakers(ctx)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var groups []GroupInfo
	var firstErr error
	okCount := 0
	var wg sync.WaitGroup
	for _, sp := range list {
		wg.Add(1)
		go func(s Speaker) {
			defer wg.Done()
			slaves, err := getSlaveList(ctx, s.IP)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				return
			}
			okCount++
			if len(slaves) > 0 {
				groups = append(groups, GroupInfo{Leader: s, Followers: slaves})
			}
		}(sp)
	}
	wg.Wait()
	if len(list) > 0 && okCount == 0 && firstErr != nil {
		return fmt.Errorf("failed to query WiiM speakers: %w", firstErr)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].Leader.Slug < groups[j].Leader.Slug })

	if asJSON {
		return output.PrintJSON(os.Stdout, groups)
	}
	if len(groups) == 0 {
		fmt.Println("No active multiroom groups.")
		return nil
	}
	rows := make([][]string, 0, len(groups))
	for _, g := range groups {
		names := make([]string, 0, len(g.Followers))
		for _, f := range g.Followers {
			names = append(names, f.Name)
		}
		rows = append(rows, []string{g.Leader.Slug, g.Leader.Name, strings.Join(names, ", ")})
	}
	output.Table(os.Stdout, []string{"LEADER", "SPOTIFY TARGET", "FOLLOWERS"}, rows)
	return nil
}

func runUngroup(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: wiim ungroup <speaker...>")
	}
	var speakers []Speaker
	seen := make(map[string]bool)
	for _, a := range args {
		matches, err := resolveSpeakers(ctx, a)
		if err != nil {
			return err
		}
		for _, s := range matches {
			if !seen[s.IP] {
				seen[s.IP] = true
				speakers = append(speakers, s)
			}
		}
	}
	for _, s := range speakers {
		if _, err := apiCall(ctx, s.IP, "multiroom:Ungroup"); err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": "ungroup", "speakers": speakers})
	}
	for _, s := range speakers {
		fmt.Printf("Ungrouped %s.\n", s.Name)
	}
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "sync", Desc: "Discover WiiM speakers on LAN"},
			{Value: "list", Desc: "List speakers"},
			{Value: "status", Desc: "Show speaker playback status"},
			{Value: "vol", Desc: "Set or adjust volume"},
			{Value: "play", Desc: "Resume playback"},
			{Value: "pause", Desc: "Pause playback"},
			{Value: "toggle", Desc: "Toggle play/pause"},
			{Value: "stop", Desc: "Stop playback"},
			{Value: "next", Desc: "Next track"},
			{Value: "prev", Desc: "Previous track"},
			{Value: "mute", Desc: "Mute speaker"},
			{Value: "unmute", Desc: "Unmute speaker"},
			{Value: "preset", Desc: "Play preset 1-12"},
			{Value: "group", Desc: "Group speakers"},
			{Value: "groups", Desc: "Show active multiroom groups"},
			{Value: "ungroup", Desc: "Ungroup speaker"},
		})
		return
	}
	var list []Speaker
	if config.LoadCacheJSON(cacheFile, &list) != nil {
		return
	}
	var cands []complete.Candidate
	cands = append(cands, complete.Candidate{Value: "all", Desc: "All speakers"})
	for _, s := range list {
		cands = append(cands, complete.Candidate{Value: s.Slug, Desc: fmt.Sprintf("%s (%s)", s.Name, s.IP)})
	}
	switch args[0] {
	case "status", "vol", "volume", "play", "pause", "toggle", "stop", "next", "prev", "mute", "unmute", "preset":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, cands)
		}
	case "group", "ungroup":
		complete.Print(os.Stdout, prefix, cands)
	}
}
