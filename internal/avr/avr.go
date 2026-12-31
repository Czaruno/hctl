package avr

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const (
	serviceName = "avr"
	defaultPort = 60128
)

type Receiver struct {
	Name   string            `json:"name"`
	Slug   string            `json:"slug"`
	IP     string            `json:"ip"`
	Port   int               `json:"port,omitempty"`
	Brand  string            `json:"brand,omitempty"`
	Model  string            `json:"model,omitempty"`
	Room   string            `json:"room,omitempty"`
	VolMax int               `json:"vol_max,omitempty"` // raw max step (e.g. 164 for 0.5dB steps up to 82)
	Inputs map[string]string `json:"inputs,omitempty"`  // hex code (upper) -> label
}

type Status struct {
	Name       string            `json:"name"`
	Slug       string            `json:"slug"`
	IP         string            `json:"ip"`
	Brand      string            `json:"brand,omitempty"`
	Model      string            `json:"model,omitempty"`
	Room       string            `json:"room,omitempty"`
	Online     bool              `json:"online"`
	Error      string            `json:"error,omitempty"`
	Power      string            `json:"power"` // on, standby
	Volume     int               `json:"volume"`
	VolumeRaw  int               `json:"volume_raw"`
	VolMax     int               `json:"vol_max"`
	Muted      bool              `json:"muted"`
	SourceCode string            `json:"source_code,omitempty"`
	SourceName string            `json:"source_name,omitempty"`
	Inputs     map[string]string `json:"inputs,omitempty"`
}

func IsConfigured() bool {
	list, err := LoadReceivers()
	return err == nil && len(list) > 0
}

func LoadReceivers() ([]Receiver, error) {
	var list []Receiver
	if err := config.Load(serviceName, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func SaveReceivers(list []Receiver) error {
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
	default:
		return fmt.Errorf("unknown avr command %q (run 'hctl avr help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`avr — Integra / Onkyo local AV receivers (eISCP TCP 60128)

Usage:
  hctl avr add <name> <ip> [--room <room>]      Add receiver & auto-discover inputs
  hctl avr list [--live] [--json]               List configured AV receivers
  hctl avr status [avr] [--json]                Live power, volume, mute & input
  hctl avr on|off [avr]                         Power on or standby
  hctl avr vol [avr] <0-100|+N|-N>              Set or adjust volume (%)
  hctl avr mute|unmute [avr]                    Mute or unmute
  hctl avr source [avr] <input-name-or-hex>     Switch input source
`)
}

func packISCP(cmd string) []byte {
	msg := append([]byte(cmd), '\r')
	hdr := make([]byte, 16)
	copy(hdr[0:4], "ISCP")
	binary.BigEndian.PutUint32(hdr[4:8], 16)
	binary.BigEndian.PutUint32(hdr[8:12], uint32(len(msg)))
	hdr[12] = 1
	return append(hdr, msg...)
}

func queryISCP(ctx context.Context, ip string, port int, cmds ...string) ([]string, error) {
	if port == 0 {
		port = defaultPort
	}
	d := net.Dialer{Timeout: 2500 * time.Millisecond}
	conn, err := d.DialContext(ctx, "tcp", fmt.Sprintf("%s:%d", ip, port))
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(2500 * time.Millisecond))
	var out bytes.Buffer
	for _, c := range cmds {
		out.Write(packISCP(c))
	}
	if _, err := conn.Write(out.Bytes()); err != nil {
		return nil, err
	}

	var replies []string
	// Wait briefly for responses; stop early once we get responses or short idle timeout.
	for i := 0; i < 32; i++ {
		if len(replies) >= len(cmds) {
			_ = conn.SetReadDeadline(time.Now().Add(150 * time.Millisecond))
		} else {
			_ = conn.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		}
		hdr := make([]byte, 16)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			break
		}
		if string(hdr[0:4]) != "ISCP" {
			break
		}
		size := binary.BigEndian.Uint32(hdr[8:12])
		if size == 0 || size > 256*1024 {
			break
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(conn, body); err != nil {
			break
		}
		msg := strings.TrimRight(string(body), "\x1a\r\n")
		replies = append(replies, msg)
	}
	return replies, nil
}

type nriResponse struct {
	Device struct {
		Brand string `xml:"brand"`
		Model string `xml:"model"`
		Zones []struct {
			ID      string `xml:"id,attr"`
			VolMax  int    `xml:"volmax,attr"`
			VolStep string `xml:"volstep,attr"`
		} `xml:"zonelist>zone"`
		Selectors []struct {
			ID    string `xml:"id,attr"`
			Name  string `xml:"name,attr"`
			Value string `xml:"value,attr"`
		} `xml:"selectorlist>selector"`
	} `xml:"device"`
}

func probeReceiver(ctx context.Context, r *Receiver) error {
	replies, err := queryISCP(ctx, r.IP, r.Port, "!1NRIQSTN")
	if err != nil {
		return err
	}
	for _, msg := range replies {
		idx := strings.Index(msg, "<?xml")
		if idx < 0 {
			continue
		}
		var nri nriResponse
		if err := xml.Unmarshal([]byte(msg[idx:]), &nri); err == nil {
			r.Brand = strings.TrimSpace(nri.Device.Brand)
			r.Model = strings.TrimSpace(nri.Device.Model)
			for _, z := range nri.Device.Zones {
				if z.ID == "1" && z.VolMax > 0 {
					if z.VolStep == "0" {
						r.VolMax = z.VolMax * 2 // 0.5 dB steps
					} else {
						r.VolMax = z.VolMax
					}
				}
			}
			inputs := map[string]string{}
			for _, sel := range nri.Device.Selectors {
				if sel.Value == "0" || sel.ID == "" || strings.EqualFold(sel.Name, "Source") {
					continue
				}
				inputs[strings.ToUpper(sel.ID)] = strings.TrimSpace(sel.Name)
			}
			if len(inputs) > 0 {
				r.Inputs = inputs
			}
			return nil
		}
	}
	return nil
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
		return errors.New("usage: hctl avr add <name> <ip> [--room <room>]")
	}
	r := Receiver{
		Name:   pos[0],
		Slug:   output.Slug(pos[0]),
		IP:     pos[1],
		Port:   defaultPort,
		Room:   room,
		VolMax: 164,
	}
	_ = probeReceiver(ctx, &r)
	list, _ := LoadReceivers()
	updated := false
	for i := range list {
		if list[i].Slug == r.Slug || list[i].IP == r.IP {
			list[i] = r
			updated = true
			break
		}
	}
	if !updated {
		list = append(list, r)
	}
	if err := SaveReceivers(list); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, r)
	}
	fmt.Printf("Saved AVR %q (%s %s @ %s, %d inputs)\n", r.Name, r.Brand, r.Model, r.IP, len(r.Inputs))
	return nil
}

func resolveReceiver(args []string) (Receiver, []string, error) {
	list, err := LoadReceivers()
	if err != nil || len(list) == 0 {
		return Receiver{}, nil, errors.New("no AV receivers configured (run 'hctl avr add <name> <ip>')")
	}
	if len(args) == 0 {
		return list[0], nil, nil
	}
	q := output.Slug(args[0])
	for _, r := range list {
		if r.Slug == q || output.Slug(r.Room) == q || r.IP == args[0] || strings.Contains(r.Slug, q) {
			return r, args[1:], nil
		}
	}
	if len(list) == 1 {
		return list[0], args, nil
	}
	return Receiver{}, nil, fmt.Errorf("no AVR matching %q", args[0])
}

func FetchStatus(ctx context.Context, r Receiver) Status {
	volMax := r.VolMax
	if volMax <= 0 {
		volMax = 164
	}
	st := Status{
		Name:   r.Name,
		Slug:   r.Slug,
		IP:     r.IP,
		Brand:  r.Brand,
		Model:  r.Model,
		Room:   r.Room,
		VolMax: volMax,
		Inputs: r.Inputs,
	}
	replies, err := queryISCP(ctx, r.IP, r.Port, "!1PWRQSTN", "!1MVLQSTN", "!1AMTQSTN", "!1SLIQSTN")
	if err != nil {
		st.Error = err.Error()
		return st
	}
	st.Online = true
	st.Power = "standby"
	for _, msg := range replies {
		switch {
		case strings.HasPrefix(msg, "!1PWR"):
			if strings.HasSuffix(msg, "01") {
				st.Power = "on"
			} else {
				st.Power = "standby"
			}
		case strings.HasPrefix(msg, "!1MVL") && len(msg) >= 7:
			if v, err := strconv.ParseInt(msg[5:7], 16, 32); err == nil {
				st.VolumeRaw = int(v)
				st.Volume = int(math.Round(float64(v) * 100.0 / float64(volMax)))
				if st.Volume > 100 {
					st.Volume = 100
				}
			}
		case strings.HasPrefix(msg, "!1AMT"):
			st.Muted = strings.HasSuffix(msg, "01")
		case strings.HasPrefix(msg, "!1SLI") && len(msg) >= 7:
			code := strings.ToUpper(msg[5:7])
			st.SourceCode = code
			if lbl, ok := r.Inputs[code]; ok {
				st.SourceName = lbl
			} else {
				st.SourceName = code
			}
		}
	}
	return st
}

func FetchAll(ctx context.Context) ([]Status, error) {
	list, err := LoadReceivers()
	if err != nil || len(list) == 0 {
		return nil, errors.New("no AV receivers configured")
	}
	out := make([]Status, len(list))
	var wg sync.WaitGroup
	for i, r := range list {
		wg.Add(1)
		go func(idx int, rec Receiver) {
			defer wg.Done()
			out[idx] = FetchStatus(ctx, rec)
		}(i, r)
	}
	wg.Wait()
	return out, nil
}

func runList(ctx context.Context, args []string, asJSON bool) error {
	for _, a := range args {
		if a == "--live" {
			return runStatus(ctx, nil, asJSON)
		}
	}
	list, err := LoadReceivers()
	if err != nil {
		return errors.New("no AV receivers configured")
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	rows := make([][]string, 0, len(list))
	for _, r := range list {
		rows = append(rows, []string{r.Slug, r.Name, r.Room, r.Brand + " " + r.Model, r.IP})
	}
	output.Table(os.Stdout, []string{"SLUG", "NAME", "ROOM", "MODEL", "IP"}, rows)
	return nil
}

func runStatus(ctx context.Context, args []string, asJSON bool) error {
	var statuses []Status
	if len(args) > 0 {
		r, _, err := resolveReceiver(args)
		if err != nil {
			return err
		}
		statuses = []Status{FetchStatus(ctx, r)}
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
		if !s.Online {
			rows = append(rows, []string{s.Name, s.Room, "offline", "-", "-", s.Error})
			continue
		}
		vol := fmt.Sprintf("%d%%", s.Volume)
		if s.Muted {
			vol += " (muted)"
		}
		rows = append(rows, []string{s.Name, s.Room, s.Power, s.SourceName, vol, s.Brand + " " + s.Model})
	}
	output.Table(os.Stdout, []string{"AVR", "ROOM", "POWER", "SOURCE", "VOL", "MODEL"}, rows)
	return nil
}

func runPower(ctx context.Context, action string, args []string, asJSON bool) error {
	r, _, err := resolveReceiver(args)
	if err != nil {
		return err
	}
	cmd := "!1PWR00"
	if action == "on" {
		cmd = "!1PWR01"
	}
	if _, err := queryISCP(ctx, r.IP, r.Port, cmd); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"avr": r.Slug, "power": action})
	}
	fmt.Printf("%s -> %s\n", r.Name, action)
	return nil
}

func runVolume(ctx context.Context, args []string, asJSON bool) error {
	r, rest, err := resolveReceiver(args)
	if err != nil {
		return err
	}
	if len(rest) < 1 {
		return errors.New("usage: hctl avr vol [avr] <0-100|+N|-N>")
	}
	volMax := r.VolMax
	if volMax <= 0 {
		volMax = 164
	}
	arg := rest[0]
	pct := 0
	if strings.HasPrefix(arg, "+") || strings.HasPrefix(arg, "-") {
		delta, err := strconv.Atoi(arg)
		if err != nil {
			return fmt.Errorf("invalid volume delta %q", arg)
		}
		pct = FetchStatus(ctx, r).Volume + delta
	} else {
		v, err := strconv.Atoi(arg)
		if err != nil {
			return fmt.Errorf("invalid volume %q", arg)
		}
		pct = v
	}
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	raw := int(math.Round(float64(pct) * float64(volMax) / 100.0))
	cmd := fmt.Sprintf("!1MVL%02X", raw)
	if _, err := queryISCP(ctx, r.IP, r.Port, cmd); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"avr": r.Slug, "volume": pct, "volume_raw": raw})
	}
	fmt.Printf("%s volume -> %d%%\n", r.Name, pct)
	return nil
}

func runMute(ctx context.Context, mute bool, args []string, asJSON bool) error {
	r, _, err := resolveReceiver(args)
	if err != nil {
		return err
	}
	cmd := "!1AMT00"
	if mute {
		cmd = "!1AMT01"
	}
	if _, err := queryISCP(ctx, r.IP, r.Port, cmd); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"avr": r.Slug, "muted": mute})
	}
	if mute {
		fmt.Printf("%s muted\n", r.Name)
	} else {
		fmt.Printf("%s unmuted\n", r.Name)
	}
	return nil
}

func runSource(ctx context.Context, args []string, asJSON bool) error {
	r, rest, err := resolveReceiver(args)
	if err != nil {
		return err
	}
	if len(rest) < 1 {
		return errors.New("usage: hctl avr source [avr] <input-name-or-hex>")
	}
	q := strings.Join(rest, " ")
	qSlug := output.Slug(q)
	code := ""
	label := q
	for k, v := range r.Inputs {
		if strings.EqualFold(k, q) || output.Slug(v) == qSlug || strings.Contains(output.Slug(v), qSlug) {
			code = strings.ToUpper(k)
			label = v
			break
		}
	}
	if code == "" && len(q) == 2 {
		if _, err := strconv.ParseInt(q, 16, 32); err == nil {
			code = strings.ToUpper(q)
		}
	}
	if code == "" {
		return fmt.Errorf("unknown input %q for %s", q, r.Name)
	}
	if _, err := queryISCP(ctx, r.IP, r.Port, "!1SLI"+code); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"avr": r.Slug, "source_code": code, "source_name": label})
	}
	fmt.Printf("%s source -> %s (%s)\n", r.Name, label, code)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "status", Desc: "Live receiver status"},
			{Value: "list", Desc: "List receivers"},
			{Value: "add", Desc: "Add receiver & auto-discover inputs"},
			{Value: "on", Desc: "Power on"},
			{Value: "off", Desc: "Standby"},
			{Value: "vol", Desc: "Set or adjust volume"},
			{Value: "mute", Desc: "Mute"},
			{Value: "unmute", Desc: "Unmute"},
			{Value: "source", Desc: "Switch input source"},
		})
		return
	}
	if list, err := LoadReceivers(); err == nil {
		var cands []complete.Candidate
		for _, r := range list {
			cands = append(cands, complete.Candidate{Value: r.Slug, Desc: r.Room})
		}
		complete.Print(os.Stdout, prefix, cands)
	}
}
