package atv

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const cacheFile = "atv-devices.json"

type Device struct {
	Name        string `json:"name"`
	Slug        string `json:"slug"`
	IP          string `json:"ip"`
	Model       string `json:"model,omitempty"`
	Credentials string `json:"credentials,omitempty"` // companion protocol credentials from atvremote pair
}

type Config struct {
	Devices []Device `json:"devices"`
}

func LoadConfig() Config {
	var cfg Config
	_ = config.Load("atv", &cfg)
	return cfg
}

func IsConfigured() bool {
	cfg := LoadConfig()
	for _, d := range cfg.Devices {
		if d.Credentials != "" {
			return true
		}
	}
	return false
}

// Discover finds Apple TVs on the LAN via avahi-browse (_companion-link._tcp).
func Discover(ctx context.Context) ([]Device, error) {
	cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "avahi-browse", "-rtp", "_companion-link._tcp").Output()
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("discover Apple TVs via avahi-browse: %w", err)
	}

	saved := LoadConfig()
	savedByIP := map[string]Device{}
	for _, d := range saved.Devices {
		savedByIP[d.IP] = d
	}

	byIP := map[string]Device{}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.HasPrefix(line, "=;") {
			continue
		}
		fields := strings.Split(line, ";")
		if len(fields) < 10 || fields[2] != "IPv4" {
			continue
		}
		txt := fields[9]
		model := config.ExtractAvahiTXT(txt, "rpMd")
		if !strings.HasPrefix(model, "AppleTV") {
			continue
		}
		ip := fields[7]
		name := config.UnescapeAvahi(fields[3])
		d := Device{
			Name:  name,
			Slug:  output.Slug(name),
			IP:    ip,
			Model: model,
		}
		if s, ok := savedByIP[ip]; ok {
			if s.Name != "" {
				d.Name = s.Name
				d.Slug = output.Slug(s.Name)
			}
			d.Credentials = s.Credentials
		}
		byIP[ip] = d
	}

	list := make([]Device, 0, len(byIP))
	for _, d := range byIP {
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })
	if len(list) == 0 {
		return nil, errors.New("no Apple TVs discovered on LAN")
	}

	cache := make([]Device, len(list))
	for i, d := range list {
		cache[i] = Device{Name: d.Name, Slug: d.Slug, IP: d.IP, Model: d.Model}
	}
	_ = config.SaveCacheJSON(cacheFile, cache)
	return list, nil
}

// PublicDevice omits Companion pairing credentials from JSON output.
type PublicDevice struct {
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	IP     string `json:"ip"`
	Model  string `json:"model,omitempty"`
	Paired bool   `json:"paired"`
}

func publicDevices(devs []Device) []PublicDevice {
	out := make([]PublicDevice, len(devs))
	for i, d := range devs {
		out[i] = PublicDevice{
			Name:   d.Name,
			Slug:   d.Slug,
			IP:     d.IP,
			Model:  d.Model,
			Paired: d.Credentials != "",
		}
	}
	return out
}

func allDevices(ctx context.Context) ([]Device, error) {
	saved := LoadConfig()
	var cached []Device
	_ = config.LoadCacheJSON(cacheFile, &cached)
	if len(cached) == 0 && len(saved.Devices) == 0 {
		return Discover(ctx)
	}
	byIP := map[string]Device{}
	for _, d := range cached {
		byIP[d.IP] = d
	}
	for _, d := range saved.Devices {
		if cur, ok := byIP[d.IP]; ok {
			if d.Name != "" {
				cur.Name = d.Name
				cur.Slug = output.Slug(d.Name)
			}
			if d.Credentials != "" {
				cur.Credentials = d.Credentials
			}
			byIP[d.IP] = cur
		} else {
			byIP[d.IP] = d
		}
	}
	list := make([]Device, 0, len(byIP))
	for _, d := range byIP {
		list = append(list, d)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })
	return list, nil
}

func resolveDevice(ctx context.Context, query string) (Device, error) {
	devs, err := allDevices(ctx)
	if err != nil {
		return Device{}, err
	}
	if query == "" {
		if len(devs) == 1 {
			return devs[0], nil
		}
		var slugs []string
		for _, d := range devs {
			slugs = append(slugs, d.Slug)
		}
		return Device{}, fmt.Errorf("multiple Apple TVs found (%s); specify one", strings.Join(slugs, ", "))
	}
	qSlug := output.Slug(query)
	if qSlug == "" {
		return Device{}, fmt.Errorf("no Apple TV matching %q", query)
	}
	for _, d := range devs {
		if d.Slug == qSlug || d.IP == query {
			return d, nil
		}
	}
	var matches []Device
	for _, d := range devs {
		if output.MatchesQuery(query, d.Slug, d.Name) {
			matches = append(matches, d)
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
		return Device{}, fmt.Errorf("ambiguous Apple TV %q: %s", query, strings.Join(slugs, ", "))
	}
	return Device{}, fmt.Errorf("no Apple TV matching %q", query)
}

func findATVRemote() (string, error) {
	p, err := exec.LookPath("atvremote")
	if err != nil {
		return "", errors.New("atvremote not found on PATH (install with: uv tool install --python 3.13 pyatv)")
	}
	return p, nil
}

func runATVRemote(ctx context.Context, dev Device, args ...string) (string, error) {
	bin, err := findATVRemote()
	if err != nil {
		return "", err
	}
	cmdArgs := []string{"-s", dev.IP}
	if dev.Credentials != "" {
		cmdArgs = append(cmdArgs, "--companion-credentials", dev.Credentials)
	}
	cmdArgs = append(cmdArgs, args...)
	out, err := exec.CommandContext(ctx, bin, cmdArgs...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("atvremote %s (%s): %s", strings.Join(args, " "), dev.Name, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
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
		return runList(ctx, asJSON)
	case "login", "pair":
		return runPair(ctx, args[1:], asJSON)
	case "playing", "status":
		return runPlaying(ctx, args[1:], asJSON)
	case "apps":
		return runApps(ctx, args[1:], asJSON)
	case "app", "launch":
		return runLaunchApp(ctx, args[1:], asJSON)
	case "on", "off", "play", "pause", "toggle", "stop", "next", "prev", "home", "menu", "select", "up", "down", "left", "right", "vol-up", "vol-down":
		return runControl(ctx, args[0], args[1:], asJSON)
	default:
		return fmt.Errorf("unknown atv command %q (run 'atv help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`atv — Apple TV local CLI (Companion protocol via pyatv)

Usage:
  atv sync                                Discover Apple TVs on LAN
  atv list [--json]                       List Apple TVs & pairing status
  atv login <tv>                          Pair Companion protocol (4-digit PIN on TV)
  atv status|playing <tv> [--json]        Show power state & currently playing media
  atv on|off <tv>                         Wake or sleep Apple TV (and TV via HDMI-CEC)
  atv play|pause|toggle|stop|next|prev <tv>
  atv home|menu|select|up|down|left|right <tv>
  atv vol-up|vol-down <tv>
  atv apps <tv> [--json]                  List installed tvOS apps
  atv app <tv> <name-or-bundle-id>        Launch an app (e.g. youtube, netflix)
`)
}

func runSync(ctx context.Context, asJSON bool) error {
	devs, err := Discover(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, publicDevices(devs))
	}
	printDevices(devs)
	return nil
}

func runList(ctx context.Context, asJSON bool) error {
	devs, err := allDevices(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, publicDevices(devs))
	}
	printDevices(devs)
	return nil
}

func printDevices(devs []Device) {
	rows := make([][]string, 0, len(devs))
	for _, d := range devs {
		paired := "no"
		if d.Credentials != "" {
			paired = "yes"
		}
		rows = append(rows, []string{d.Slug, d.Name, d.IP, d.Model, paired})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "IP", "MODEL", "PAIRED"}, rows)
}

func runPair(ctx context.Context, args []string, asJSON bool) error {
	bin, err := findATVRemote()
	if err != nil {
		return err
	}
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	dev, err := resolveDevice(ctx, query)
	if err != nil {
		return err
	}

	fmt.Fprintf(os.Stderr, "Pairing Companion protocol with %s (%s) — enter the 4-digit PIN shown on TV...\n", dev.Name, dev.IP)
	cmd := exec.CommandContext(ctx, bin, "-s", dev.IP, "--protocol", "companion", "pair")
	cmd.Stdin = os.Stdin
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}

	var creds string
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		line := sc.Text()
		fmt.Fprintln(os.Stderr, line)
		if strings.Contains(line, "You may now use these credentials:") {
			parts := strings.SplitN(line, "You may now use these credentials:", 2)
			if len(parts) == 2 {
				creds = strings.TrimSpace(parts[1])
			}
		}
	}
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("pairing failed: %w", err)
	}
	if creds == "" {
		return errors.New("pairing completed but could not parse credentials from atvremote output")
	}

	dev.Credentials = creds
	cfg := LoadConfig()
	updated := false
	for i := range cfg.Devices {
		if cfg.Devices[i].IP == dev.IP || cfg.Devices[i].Slug == dev.Slug {
			cfg.Devices[i] = dev
			updated = true
			break
		}
	}
	if !updated {
		cfg.Devices = append(cfg.Devices, dev)
	}
	if err := config.Save("atv", cfg); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, "ip": dev.IP, "paired": true})
	}
	fmt.Printf("Paired %s (%s) and saved credentials.\n", dev.Name, dev.IP)
	return nil
}

func runPlaying(ctx context.Context, args []string, asJSON bool) error {
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	dev, err := resolveDevice(ctx, query)
	if err != nil {
		return err
	}
	out, err := runATVRemote(ctx, dev, "power_state", "playing")
	if err != nil {
		return err
	}
	if asJSON {
		fields := map[string]string{"device": dev.Slug, "ip": dev.IP}
		for _, line := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				fields[output.Slug(k)] = strings.TrimSpace(v)
			} else if strings.HasPrefix(line, "PowerState.") {
				fields["power"] = strings.ToLower(strings.TrimPrefix(line, "PowerState."))
			}
		}
		return output.PrintJSON(os.Stdout, fields)
	}
	fmt.Printf("%s (%s)\n%s\n", dev.Name, dev.IP, out)
	return nil
}

func runControl(ctx context.Context, action string, args []string, asJSON bool) error {
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	dev, err := resolveDevice(ctx, query)
	if err != nil {
		return err
	}
	cmdMap := map[string]string{
		"on":       "turn_on",
		"off":      "turn_off",
		"play":     "play",
		"pause":    "pause",
		"toggle":   "play_pause",
		"stop":     "stop",
		"next":     "next",
		"prev":     "previous",
		"home":     "home",
		"menu":     "menu",
		"select":   "select",
		"up":       "up",
		"down":     "down",
		"left":     "left",
		"right":    "right",
		"vol-up":   "volume_up",
		"vol-down": "volume_down",
	}
	if _, err := runATVRemote(ctx, dev, cmdMap[action]); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, "action": action})
	}
	fmt.Printf("%s -> %s\n", dev.Name, action)
	return nil
}

func runApps(ctx context.Context, args []string, asJSON bool) error {
	query := ""
	if len(args) > 0 {
		query = args[0]
	}
	dev, err := resolveDevice(ctx, query)
	if err != nil {
		return err
	}
	out, err := runATVRemote(ctx, dev, "app_list")
	if err != nil {
		return err
	}
	type appItem struct {
		Name string `json:"name"`
		Slug string `json:"slug"`
		ID   string `json:"id"`
	}
	var apps []appItem
	for _, entry := range strings.Split(out, ", ") {
		entry = strings.TrimPrefix(strings.TrimSpace(entry), "App: ")
		if entry == "" {
			continue
		}
		if idx := strings.LastIndex(entry, " ("); idx > 0 && strings.HasSuffix(entry, ")") {
			name := strings.TrimSpace(entry[:idx])
			id := strings.TrimSuffix(entry[idx+2:], ")")
			apps = append(apps, appItem{Name: name, Slug: output.Slug(name), ID: id})
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, apps)
	}
	rows := make([][]string, 0, len(apps))
	for _, a := range apps {
		rows = append(rows, []string{a.Slug, a.Name, a.ID})
	}
	output.Table(os.Stdout, []string{"SLUG", "APP", "BUNDLE ID"}, rows)
	return nil
}

func runLaunchApp(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: atv app <tv> <name-or-bundle-id>")
	}
	dev, err := resolveDevice(ctx, args[0])
	if err != nil {
		return err
	}
	target := strings.Join(args[1:], " ")
	bundleID := target
	if !strings.Contains(target, ".") {
		if out, err := runATVRemote(ctx, dev, "app_list"); err == nil {
			for _, entry := range strings.Split(out, ", ") {
				entry = strings.TrimPrefix(strings.TrimSpace(entry), "App: ")
				if idx := strings.LastIndex(entry, " ("); idx > 0 && strings.HasSuffix(entry, ")") {
					name := strings.TrimSpace(entry[:idx])
					id := strings.TrimSuffix(entry[idx+2:], ")")
					if output.MatchesQuery(target, name, id) {
						bundleID = id
						break
					}
				}
			}
		}
	}
	if _, err := runATVRemote(ctx, dev, "launch_app="+bundleID); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"device": dev.Slug, "app": bundleID})
	}
	fmt.Printf("%s launched %s\n", dev.Name, bundleID)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "sync", Desc: "Discover Apple TVs on LAN"},
			{Value: "list", Desc: "List Apple TVs"},
			{Value: "login", Desc: "Pair Apple TV (4-digit PIN on screen)"},
			{Value: "status", Desc: "Show power & now playing"},
			{Value: "on", Desc: "Wake Apple TV"},
			{Value: "off", Desc: "Sleep Apple TV"},
			{Value: "play", Desc: "Play"},
			{Value: "pause", Desc: "Pause"},
			{Value: "toggle", Desc: "Play/pause toggle"},
			{Value: "home", Desc: "Home button"},
			{Value: "menu", Desc: "Back/menu button"},
			{Value: "select", Desc: "Select button"},
			{Value: "apps", Desc: "List installed apps"},
			{Value: "app", Desc: "Launch app"},
			{Value: "vol-up", Desc: "Volume up"},
			{Value: "vol-down", Desc: "Volume down"},
		})
		return
	}
	var devs []Device
	_ = config.LoadCacheJSON(cacheFile, &devs)
	var cands []complete.Candidate
	for _, d := range devs {
		cands = append(cands, complete.Candidate{Value: d.Slug, Desc: fmt.Sprintf("%s (%s)", d.Name, d.IP)})
	}
	if len(args) == 2 {
		complete.Print(os.Stdout, prefix, cands)
	}
}
