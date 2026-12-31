package lutron

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

type Config struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	Password string `json:"password"`
}

func LoadConfig() (Config, error) {
	var cfg Config
	_ = config.Load("lutron", &cfg)
	cfg.Host = config.EnvOr("LUTRON_HOST", cfg.Host)
	cfg.Username = config.EnvOr("LUTRON_USER", cfg.Username)
	cfg.Password = config.EnvOr("LUTRON_PASSWORD", cfg.Password)
	var err error
	if cfg.Password, err = config.ResolveSecret(cfg.Password); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func IsConfigured() bool {
	if os.Getenv("LUTRON_USER") != "" && os.Getenv("LUTRON_PASSWORD") != "" {
		return true
	}
	return config.Exists("lutron")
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

	cmd := args[0]
	rest := args[1:]

	switch cmd {
	case "login":
		return runLogin(ctx, rest, asJSON)
	case "sync":
		return runSync(ctx, asJSON)
	case "rooms":
		return runRooms(ctx, asJSON)
	case "lights":
		return runListOutputs(ctx, "light", rest, asJSON)
	case "shades", "blinds":
		return runListOutputs(ctx, "shade", rest, asJSON)
	case "ccos", "doors":
		return runListOutputs(ctx, "cco", rest, asJSON)
	case "keypads":
		return runKeypads(ctx, rest, asJSON)
	case "light":
		return runLight(ctx, rest, asJSON)
	case "shade", "blind":
		return runShade(ctx, rest, asJSON)
	case "cco", "door":
		return runCCO(ctx, rest, asJSON)
	case "set":
		return runSet(ctx, "", rest, asJSON)
	case "press":
		return runPress(ctx, rest, asJSON)
	case "watch":
		return runWatch(ctx, asJSON)
	default:
		return fmt.Errorf("unknown lutron command %q (run 'lutron help')", cmd)
	}
}

func printUsage() {
	fmt.Print(`lutron — Lutron HomeWorks QS / RadioRA 2 CLI

Usage:
  lutron login                           Configure host & Telnet credentials and sync topology
  lutron sync                            Fetch & cache DbXmlInfo.xml from processor
  lutron rooms [--json]                  List rooms/areas
  lutron lights [room] [--live] [--json] List lights (add --live to query current levels)
  lutron shades [room] [--live] [--json] List shades/blinds
  lutron ccos [--live] [--json]          List contact closures (garage door, gate, skylights)
  lutron keypads [room] [--json]         List keypads and buttons

  lutron light <on|off|set|dim|brighten> <target> [amount] [--fade sec]
  lutron shade <open|close|stop|set|raise|lower> <target> [amount]
  lutron cco <trigger|on|off> <target> [--pulse 500ms]
  lutron set <target> <0-100|on|off|+N|-N> [--fade sec]
  lutron press <keypad> <button>
  lutron watch [--json]                  Stream live LIP events
`)
}

func getTopology(ctx context.Context) (*Topology, error) {
	if top, err := LoadCachedTopology(); err == nil {
		return top, nil
	}
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "No cached Lutron topology; syncing from %s (takes ~20s)...\n", cfg.Host)
	data, err := FetchDB(ctx, cfg.Host)
	if err != nil {
		return nil, err
	}
	return ParseDB(data)
}

func DialConfigured(ctx context.Context) (*LIPClient, error) {
	return dialConfigured(ctx)
}

func dialConfigured(ctx context.Context) (*LIPClient, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	if cfg.Username == "" || cfg.Password == "" {
		return nil, errors.New("lutron Telnet credentials not configured (run 'lutron login' or set LUTRON_USER/LUTRON_PASSWORD)")
	}
	return DialLIP(ctx, cfg.Host, cfg.Username, cfg.Password)
}

func runLogin(ctx context.Context, args []string, asJSON bool) error {
	cfg, _ := LoadConfig()
	host := cfg.Host
	if len(args) > 0 && args[0] != "" {
		host = args[0]
	}

	// Try standard Lutron local defaults before prompting.
	defaults := [][2]string{
		{"lutron", "integration"},
		{"nwk", "nwk2"},
	}
	var user, pass string
	autoOK := false
	if host != "" {
		for _, pair := range defaults {
			if lip, err := DialLIP(ctx, host, pair[0], pair[1]); err == nil {
				_ = lip.Close()
				user, pass = pair[0], pair[1]
				autoOK = true
				fmt.Fprintf(os.Stderr, "Authenticated to Lutron %s with local default (%s).\n", host, user)
				break
			}
		}
	}

	if !autoOK {
		var err error
		host, err = config.PromptLine("Lutron processor IP/host", host)
		if err != nil {
			return err
		}
		defUser := cfg.Username
		if defUser == "" {
			defUser = "lutron"
		}
		user, err = config.PromptLine("Telnet username", defUser)
		if err != nil {
			return err
		}
		pass, err = config.PromptPassword("Telnet password (or op:// ref)")
		if err != nil {
			return err
		}
		resolvedPass, err := config.ResolveSecret(pass)
		if err != nil {
			return err
		}
		lip, err := DialLIP(ctx, host, user, resolvedPass)
		if err != nil {
			return err
		}
		_ = lip.Close()
	}

	saveCfg := Config{Host: host, Username: user, Password: pass}
	if err := config.Save("lutron", saveCfg); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Verified Telnet login on %s. Syncing DbXmlInfo.xml...\n", host)
	data, err := FetchDB(ctx, host)
	if err != nil {
		return err
	}
	top, err := ParseDB(data)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{
			"host": host, "project": top.Project, "rooms": len(top.Rooms), "outputs": len(top.Outputs),
		})
	}
	fmt.Printf("Connected to %s (%s): %d rooms, %d outputs cached.\n", host, top.Project, len(top.Rooms), len(top.Outputs))
	return nil
}

func runSync(ctx context.Context, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	data, err := FetchDB(ctx, cfg.Host)
	if err != nil {
		return err
	}
	top, err := ParseDB(data)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{
			"host": cfg.Host, "project": top.Project, "rooms": len(top.Rooms), "outputs": len(top.Outputs), "keypads": len(top.Keypads),
		})
	}
	fmt.Printf("Synced %s (%s): %d rooms, %d outputs, %d keypads.\n", cfg.Host, top.Project, len(top.Rooms), len(top.Outputs), len(top.Keypads))
	return nil
}

func runRooms(ctx context.Context, asJSON bool) error {
	top, err := getTopology(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, top.Rooms)
	}
	rows := make([][]string, 0, len(top.Rooms))
	for _, r := range top.Rooms {
		rows = append(rows, []string{r.Slug, r.Path, strconv.Itoa(r.LightCount), strconv.Itoa(r.ShadeCount), strconv.Itoa(r.CCOCount)})
	}
	output.Table(os.Stdout, []string{"SLUG", "PATH", "LIGHTS", "SHADES", "CCOS"}, rows)
	return nil
}

func runListOutputs(ctx context.Context, kind string, args []string, asJSON bool) error {
	live := false
	var filterParts []string
	for _, a := range args {
		if a == "--live" || a == "-l" {
			live = true
			continue
		}
		filterParts = append(filterParts, a)
	}
	filter := strings.Join(filterParts, " ")

	top, err := getTopology(ctx)
	if err != nil {
		return err
	}
	var items []Output
	if filter != "" {
		items = top.MatchOutputs(kind, filter)
	} else {
		for _, o := range top.Outputs {
			if o.Kind == kind {
				items = append(items, o)
			}
		}
	}

	if live && len(items) > 0 {
		lip, err := dialConfigured(ctx)
		if err != nil {
			return err
		}
		defer lip.Close()
		ids := make([]int, len(items))
		for i := range items {
			ids[i] = items[i].ID
		}
		levels := lip.GetOutputLevels(ids)
		for i := range items {
			if lvl, ok := levels[items[i].ID]; ok {
				v := lvl
				items[i].Level = &v
			}
		}
	}

	if asJSON {
		return output.PrintJSON(os.Stdout, items)
	}
	rows := make([][]string, 0, len(items))
	for _, o := range items {
		lvl := "-"
		if o.Level != nil {
			lvl = fmt.Sprintf("%.0f%%", *o.Level)
		}
		rows = append(rows, []string{strconv.Itoa(o.ID), o.Slug, o.Room, o.Name, lvl})
	}
	output.Table(os.Stdout, []string{"ID", "SLUG", "ROOM", "NAME", "LEVEL"}, rows)
	return nil
}

func runKeypads(ctx context.Context, args []string, asJSON bool) error {
	top, err := getTopology(ctx)
	if err != nil {
		return err
	}
	filter := strings.Join(args, " ")
	items := top.Keypads
	if filter != "" {
		items = top.MatchKeypads(filter)
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, items)
	}
	rows := make([][]string, 0, len(items))
	for _, k := range items {
		var bnames []string
		for _, b := range k.Buttons {
			bnames = append(bnames, fmt.Sprintf("%d:%s", b.Number, b.Name))
		}
		rows = append(rows, []string{strconv.Itoa(k.ID), k.Slug, strings.Join(bnames, ", ")})
	}
	output.Table(os.Stdout, []string{"ID", "SLUG", "BUTTONS"}, rows)
	return nil
}

func runLight(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: lutron light <on|off|set|dim|brighten> <target> [amount] [--fade sec]")
	}
	action, target := args[0], args[1]
	rest := args[2:]
	switch action {
	case "on":
		return runSet(ctx, "light", append([]string{target, "100"}, rest...), asJSON)
	case "off":
		return runSet(ctx, "light", append([]string{target, "0"}, rest...), asJSON)
	case "set":
		return runSet(ctx, "light", append([]string{target}, rest...), asJSON)
	case "dim":
		amt := "20"
		if len(rest) > 0 {
			amt = strings.TrimSuffix(rest[0], "%")
			rest = rest[1:]
		}
		return runSet(ctx, "light", append([]string{target, "-" + strings.TrimPrefix(amt, "-")}, rest...), asJSON)
	case "brighten":
		amt := "20"
		if len(rest) > 0 {
			amt = strings.TrimSuffix(rest[0], "%")
			rest = rest[1:]
		}
		return runSet(ctx, "light", append([]string{target, "+" + strings.TrimPrefix(amt, "+")}, rest...), asJSON)
	default:
		return fmt.Errorf("unknown light action %q", action)
	}
}

func runShade(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: lutron shade <open|close|stop|set|raise|lower> <target> [amount]")
	}
	action, target := args[0], args[1]
	rest := args[2:]
	switch action {
	case "open":
		return runSet(ctx, "shade", []string{target, "100"}, asJSON)
	case "close":
		return runSet(ctx, "shade", []string{target, "0"}, asJSON)
	case "set":
		return runSet(ctx, "shade", append([]string{target}, rest...), asJSON)
	case "raise":
		amt := "20"
		if len(rest) > 0 {
			amt = strings.TrimSuffix(rest[0], "%")
		}
		return runSet(ctx, "shade", []string{target, "+" + strings.TrimPrefix(amt, "+")}, asJSON)
	case "lower":
		amt := "20"
		if len(rest) > 0 {
			amt = strings.TrimSuffix(rest[0], "%")
		}
		return runSet(ctx, "shade", []string{target, "-" + strings.TrimPrefix(amt, "-")}, asJSON)
	case "stop":
		top, err := getTopology(ctx)
		if err != nil {
			return err
		}
		matches := top.MatchOutputs("shade", target)
		if len(matches) == 0 {
			return fmt.Errorf("no shades matching %q", target)
		}
		lip, err := dialConfigured(ctx)
		if err != nil {
			return err
		}
		defer lip.Close()
		for _, m := range matches {
			if err := lip.StopOutput(m.ID); err != nil {
				return err
			}
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"action": "stop", "shades": matches})
		}
		fmt.Printf("Stopped %d shade(s).\n", len(matches))
		return nil
	default:
		return fmt.Errorf("unknown shade action %q", action)
	}
}

func runCCO(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: hctl lutron cco <trigger|on|off> <target> [--pulse 500ms]")
	}
	action, target := args[0], args[1]
	switch action {
	case "trigger", "pulse", "toggle", "on", "close", "off", "open":
	default:
		return fmt.Errorf("unknown cco action %q (use trigger, on, or off)", action)
	}
	pulse := 500 * time.Millisecond
	for i := 2; i < len(args); i++ {
		if args[i] == "--pulse" && i+1 < len(args) {
			d, err := time.ParseDuration(args[i+1])
			if err != nil || d < 100*time.Millisecond || d > 10*time.Second {
				return fmt.Errorf("invalid --pulse duration %q (must be between 100ms and 10s)", args[i+1])
			}
			pulse = d
			i++
		}
	}

	top, err := getTopology(ctx)
	if err != nil {
		return err
	}
	matches := top.MatchOutputs("cco", target)
	if len(matches) == 0 {
		return fmt.Errorf("no contact closures matching %q", target)
	}
	if len(matches) > 1 {
		slugs := make([]string, 0, len(matches))
		for _, m := range matches {
			slugs = append(slugs, fmt.Sprintf("%s (id=%d)", m.Slug, m.ID))
		}
		return fmt.Errorf("ambiguous contact closure %q matches %d outputs (%s); specify an exact slug or ID", target, len(matches), strings.Join(slugs, ", "))
	}
	m := matches[0]
	lip, err := dialConfigured(ctx)
	if err != nil {
		return err
	}
	defer lip.Close()

	switch action {
	case "trigger", "pulse", "toggle":
		if err := lip.SetOutputLevel(m.ID, 100, ""); err != nil {
			return err
		}
		var cancelErr error
		select {
		case <-time.After(pulse):
		case <-ctx.Done():
			cancelErr = ctx.Err()
		}
		// Always release the momentary relay, even if ctx was canceled.
		if err := lip.SetOutputLevel(m.ID, 0, ""); err != nil {
			return err
		}
		if cancelErr != nil {
			return cancelErr
		}
	case "on", "close":
		if err := lip.SetOutputLevel(m.ID, 100, ""); err != nil {
			return err
		}
	case "off", "open":
		if err := lip.SetOutputLevel(m.ID, 0, ""); err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"action": action, "outputs": matches})
	}
	fmt.Printf("%s -> %s (id=%d)\n", m.Name, action, m.ID)
	return nil
}

func runSet(ctx context.Context, kind string, args []string, asJSON bool) error {
	fade := ""
	var pos []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--fade" && i+1 < len(args) {
			fade = args[i+1]
			i++
			continue
		}
		pos = append(pos, args[i])
	}
	if err := ValidateFade(fade); err != nil {
		return err
	}
	if len(pos) < 2 {
		return errors.New("usage: hctl lutron set <target> <0-100|on|off|+N|-N> [--fade sec]")
	}
	target, rawVal := pos[0], strings.TrimSuffix(strings.ToLower(strings.TrimSpace(pos[1])), "%")

	relative := false
	var val float64
	switch rawVal {
	case "on", "open":
		val = 100
	case "off", "close":
		val = 0
	default:
		if strings.HasPrefix(rawVal, "+") || strings.HasPrefix(rawVal, "-") {
			relative = true
		}
		v, err := strconv.ParseFloat(rawVal, 64)
		if err != nil {
			return fmt.Errorf("invalid level %q (use 0-100, on, off, +N, or -N)", pos[1])
		}
		val = v
	}

	top, err := getTopology(ctx)
	if err != nil {
		return err
	}
	matches := top.MatchOutputs(kind, target)
	if kind == "" {
		// Never let generic 'lutron set' latch contact closures (garage doors, gates).
		filtered := matches[:0]
		hadCCO := false
		for _, m := range matches {
			if m.Kind == "cco" {
				hadCCO = true
				continue
			}
			filtered = append(filtered, m)
		}
		matches = filtered
		if len(matches) == 0 && hadCCO {
			return fmt.Errorf("%q is a contact closure (door/gate); use 'hctl lutron cco trigger <slug>' instead", target)
		}
	}
	if len(matches) == 0 {
		return fmt.Errorf("no outputs matching %q", target)
	}

	lip, err := dialConfigured(ctx)
	if err != nil {
		return err
	}
	defer lip.Close()

	type result struct {
		Output
		Previous *float64 `json:"previous_level,omitempty"`
		NewLevel float64  `json:"new_level"`
	}
	results := make([]result, 0, len(matches))

	for _, m := range matches {
		targetLevel := val
		var prevPtr *float64
		if relative {
			cur, err := lip.GetOutputLevel(m.ID)
			if err != nil {
				return err
			}
			prevPtr = &cur
			targetLevel = cur + val
		}
		if targetLevel < 0 {
			targetLevel = 0
		}
		if targetLevel > 100 {
			targetLevel = 100
		}
		if err := lip.SetOutputLevel(m.ID, targetLevel, fade); err != nil {
			return err
		}
		results = append(results, result{Output: m, Previous: prevPtr, NewLevel: targetLevel})
	}

	if asJSON {
		return output.PrintJSON(os.Stdout, results)
	}
	for _, r := range results {
		if r.Previous != nil {
			fmt.Printf("%-34s %.0f%% -> %.0f%%\n", r.Slug, *r.Previous, r.NewLevel)
		} else {
			fmt.Printf("%-34s %.0f%%\n", r.Slug, r.NewLevel)
		}
	}
	return nil
}

func runPress(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: lutron press <keypad> <button>")
	}
	top, err := getTopology(ctx)
	if err != nil {
		return err
	}
	kps := top.MatchKeypads(args[0])
	if len(kps) == 0 {
		return fmt.Errorf("no keypad matching %q", args[0])
	}
	if len(kps) > 1 {
		var slugs []string
		for _, k := range kps {
			slugs = append(slugs, k.Slug)
		}
		return fmt.Errorf("ambiguous keypad %q matches %d keypads: %s", args[0], len(kps), strings.Join(slugs, ", "))
	}
	kp := kps[0]

	btnNum, err := strconv.Atoi(args[1])
	if err != nil {
		// Try matching button engraving
		for _, b := range kp.Buttons {
			if output.MatchesQuery(args[1], b.Name) {
				btnNum = b.Number
				err = nil
				break
			}
		}
	}
	if err != nil {
		return fmt.Errorf("invalid button %q for keypad %s", args[1], kp.Slug)
	}

	lip, err := dialConfigured(ctx)
	if err != nil {
		return err
	}
	defer lip.Close()

	if err := lip.PressButton(kp.ID, btnNum); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"keypad": kp.Slug, "id": kp.ID, "button": btnNum})
	}
	fmt.Printf("Pressed button %d on %s (id=%d)\n", btnNum, kp.Slug, kp.ID)
	return nil
}

func runWatch(ctx context.Context, asJSON bool) error {
	lip, err := dialConfigured(ctx)
	if err != nil {
		return err
	}
	defer lip.Close()

	return lip.Watch(ctx, func(ev LIPEvent) {
		if asJSON {
			_ = output.PrintJSON(os.Stdout, ev)
			return
		}
		fmt.Printf("%s  %s\n", ev.Timestamp.Format(time.RFC3339), ev.Raw)
	})
}

// Complete provides setup-aware shell completion backed by the cached DbXmlInfo.xml.
func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}

	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Configure Telnet credentials & sync"},
			{Value: "sync", Desc: "Refresh cached DbXmlInfo.xml"},
			{Value: "rooms", Desc: "List rooms"},
			{Value: "lights", Desc: "List lights"},
			{Value: "shades", Desc: "List shades/blinds"},
			{Value: "ccos", Desc: "List doors, gates & contact closures"},
			{Value: "keypads", Desc: "List Palladiom keypads"},
			{Value: "light", Desc: "Control lights (on/off/set/dim/brighten)"},
			{Value: "shade", Desc: "Control shades (open/close/stop/set/raise/lower)"},
			{Value: "cco", Desc: "Trigger garage door, gate, skylights"},
			{Value: "set", Desc: "Set any output level (0-100, +N, -N)"},
			{Value: "press", Desc: "Press a keypad button"},
			{Value: "watch", Desc: "Stream live LIP events"},
		})
		return
	}

	top, err := LoadCachedTopology()
	sub := args[0]

	switch sub {
	case "light":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "on", Desc: "Turn light(s) on"},
				{Value: "off", Desc: "Turn light(s) off"},
				{Value: "set", Desc: "Set level 0-100 or +/-N"},
				{Value: "dim", Desc: "Decrease brightness"},
				{Value: "brighten", Desc: "Increase brightness"},
			})
			return
		}
		if len(args) == 3 && err == nil {
			complete.Print(os.Stdout, prefix, outputCandidates(top, "light"))
		}
	case "shade", "blind":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "open", Desc: "Open shade(s) to 100%"},
				{Value: "close", Desc: "Close shade(s) to 0%"},
				{Value: "stop", Desc: "Stop moving shade(s)"},
				{Value: "set", Desc: "Set position 0-100"},
				{Value: "raise", Desc: "Raise shade(s) by N%"},
				{Value: "lower", Desc: "Lower shade(s) by N%"},
			})
			return
		}
		if len(args) == 3 && err == nil {
			complete.Print(os.Stdout, prefix, outputCandidates(top, "shade"))
		}
	case "cco", "door":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "trigger", Desc: "Momentary pulse (garage door / gate)"},
				{Value: "on", Desc: "Close contact"},
				{Value: "off", Desc: "Open contact"},
			})
			return
		}
		if len(args) == 3 && err == nil {
			complete.Print(os.Stdout, prefix, outputCandidates(top, "cco"))
		}
	case "lights":
		if len(args) == 2 && err == nil {
			complete.Print(os.Stdout, prefix, roomCandidates(top, "light"))
		}
	case "shades", "blinds":
		if len(args) == 2 && err == nil {
			complete.Print(os.Stdout, prefix, roomCandidates(top, "shade"))
		}
	case "set":
		if len(args) == 2 && err == nil {
			complete.Print(os.Stdout, prefix, outputCandidates(top, ""))
		}
	case "press":
		if len(args) == 2 && err == nil {
			var cands []complete.Candidate
			for _, k := range top.Keypads {
				cands = append(cands, complete.Candidate{Value: k.Slug, Desc: k.Room})
			}
			complete.Print(os.Stdout, prefix, cands)
		}
	}
}

func roomCandidates(top *Topology, kind string) []complete.Candidate {
	var cands []complete.Candidate
	for _, r := range top.Rooms {
		if kind == "light" && r.LightCount == 0 {
			continue
		}
		if kind == "shade" && r.ShadeCount == 0 {
			continue
		}
		cands = append(cands, complete.Candidate{Value: r.Slug, Desc: r.Path})
	}
	return cands
}

func outputCandidates(top *Topology, kind string) []complete.Candidate {
	var cands []complete.Candidate
	if kind != "cco" {
		cands = append(cands, roomCandidates(top, kind)...)
	}
	for _, o := range top.Outputs {
		if kind != "" && o.Kind != kind {
			continue
		}
		cands = append(cands, complete.Candidate{Value: o.Slug, Desc: fmt.Sprintf("%s (%s)", o.Name, o.Room)})
	}
	return cands
}
