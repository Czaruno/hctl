package server

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/audit"
	"github.com/dhh/hctl/internal/lutron"
	"github.com/dhh/hctl/internal/output"
	"github.com/dhh/hctl/internal/wiim"
)

// FastExec executes high-frequency local commands directly in-process over warm connections
// (persistent Lutron LIP socket, pooled WiiM HTTP client), avoiding subprocess startup latency.
// Returns handled=false when the command should fall back to standard subprocess execution.
func (s *StateHub) FastExec(ctx context.Context, args []string, src string) (string, bool, error) {
	if s == nil || len(args) < 2 {
		return "", false, nil
	}
	svc := strings.ToLower(strings.TrimSpace(args[0]))
	switch svc {
	case "lutron":
		return s.fastLutron(args[1:], src)
	case "wiim":
		start := time.Now()
		out, handled, err := wiim.QuickCommand(ctx, args[1:])
		if !handled {
			return "", false, nil
		}
		audit.RecordWithSource(src, "hctl", "wiim", args[1:], time.Since(start), err)
		if err == nil {
			s.NotifyServiceChanged("wiim")
		}
		return out, true, err
	default:
		return "", false, nil
	}
}

func (s *StateHub) fastLutron(args []string, src string) (string, bool, error) {
	// Skip JSON requests so CLI formatting stays canonical if a caller explicitly asks for --json.
	for _, a := range args {
		if a == "--json" {
			return "", false, nil
		}
	}
	s.mu.RLock()
	lip := s.lip
	top := s.lutronTop
	s.mu.RUnlock()
	if lip == nil || top == nil {
		return "", false, nil
	}

	sub := strings.ToLower(args[0])
	rest := args[1:]
	var kind string
	var setArgs []string
	stopShades := false

	switch sub {
	case "light":
		if len(rest) < 2 {
			return "", false, nil
		}
		kind = "light"
		action, target, tail := strings.ToLower(rest[0]), rest[1], rest[2:]
		switch action {
		case "on":
			setArgs = append([]string{target, "100"}, tail...)
		case "off":
			setArgs = append([]string{target, "0"}, tail...)
		case "set":
			setArgs = append([]string{target}, tail...)
		case "dim":
			amt := "20"
			if len(tail) > 0 {
				amt = strings.TrimSuffix(tail[0], "%")
				tail = tail[1:]
			}
			setArgs = append([]string{target, "-" + strings.TrimPrefix(amt, "-")}, tail...)
		case "brighten":
			amt := "20"
			if len(tail) > 0 {
				amt = strings.TrimSuffix(tail[0], "%")
				tail = tail[1:]
			}
			setArgs = append([]string{target, "+" + strings.TrimPrefix(amt, "+")}, tail...)
		default:
			return "", false, nil
		}
	case "shade", "blind":
		if len(rest) < 2 {
			return "", false, nil
		}
		kind = "shade"
		action, target, tail := strings.ToLower(rest[0]), rest[1], rest[2:]
		switch action {
		case "open":
			setArgs = []string{target, "100"}
		case "close":
			setArgs = []string{target, "0"}
		case "set":
			setArgs = append([]string{target}, tail...)
		case "raise":
			amt := "20"
			if len(tail) > 0 {
				amt = strings.TrimSuffix(tail[0], "%")
			}
			setArgs = []string{target, "+" + strings.TrimPrefix(amt, "+")}
		case "lower":
			amt := "20"
			if len(tail) > 0 {
				amt = strings.TrimSuffix(tail[0], "%")
			}
			setArgs = []string{target, "-" + strings.TrimPrefix(amt, "-")}
		case "stop":
			stopShades = true
			setArgs = []string{target}
		default:
			return "", false, nil
		}
	case "set":
		setArgs = rest
	default:
		return "", false, nil
	}

	start := time.Now()
	if stopShades {
		matches := top.MatchOutputs("shade", setArgs[0])
		if len(matches) == 0 {
			err := fmt.Errorf("no shades matching %q", setArgs[0])
			audit.RecordWithSource(src, "hctl", "lutron", args, time.Since(start), err)
			return "", true, err
		}
		for _, m := range matches {
			if err := lip.StopOutputNoWait(m.ID); err != nil {
				// Persistent connection dropped; let subprocess fallback recover.
				s.clearLIP(lip)
				return "", false, nil
			}
		}
		audit.RecordWithSource(src, "hctl", "lutron", args, time.Since(start), nil)
		return fmt.Sprintf("Stopped %d shade(s).\n", len(matches)), true, nil
	}

	fade := ""
	var pos []string
	for i := 0; i < len(setArgs); i++ {
		if setArgs[i] == "--fade" && i+1 < len(setArgs) {
			fade = setArgs[i+1]
			i++
			continue
		}
		pos = append(pos, setArgs[i])
	}
	if err := lutron.ValidateFade(fade); err != nil {
		audit.RecordWithSource(src, "hctl", "lutron", args, time.Since(start), err)
		return "", true, err
	}
	if len(pos) < 2 {
		err := errors.New("usage: hctl lutron set <target> <0-100|on|off|+N|-N> [--fade sec]")
		audit.RecordWithSource(src, "hctl", "lutron", args, time.Since(start), err)
		return "", true, err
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
			err = fmt.Errorf("invalid level %q (use 0-100, on, off, +N, or -N)", pos[1])
			audit.RecordWithSource(src, "hctl", "lutron", args, time.Since(start), err)
			return "", true, err
		}
		val = v
	}

	matches := top.MatchOutputs(kind, target)
	if kind == "" {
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
			err := fmt.Errorf("%q is a contact closure (door/gate); use 'hctl lutron cco trigger <slug>' instead", target)
			audit.RecordWithSource(src, "hctl", "lutron", args, time.Since(start), err)
			return "", true, err
		}
	}
	if len(matches) == 0 {
		err := fmt.Errorf("no outputs matching %q", target)
		audit.RecordWithSource(src, "hctl", "lutron", args, time.Since(start), err)
		return "", true, err
	}

	var out strings.Builder
	for _, m := range matches {
		targetLevel := val
		if relative {
			s.mu.RLock()
			cur, known := s.state.LutronLevels[m.Slug]
			s.mu.RUnlock()
			if !known {
				// Fall back to subprocess if we don't know current level yet.
				return "", false, nil
			}
			targetLevel = cur + val
		}
		if targetLevel < 0 {
			targetLevel = 0
		}
		if targetLevel > 100 {
			targetLevel = 100
		}
		if err := lip.SendOutputLevelNoWait(m.ID, targetLevel, fade); err != nil {
			s.clearLIP(lip)
			return "", false, nil
		}
		rounded := math.Round(targetLevel)
		s.mu.Lock()
		prev, existed := s.state.LutronLevels[m.Slug]
		s.state.LutronLevels[m.Slug] = rounded
		s.setUpdatedLocked()
		s.mu.Unlock()

		if (!existed || prev != rounded) && s.events != nil {
			s.events.Publish(HouseEvent{
				ID:     fmt.Sprintf("lutron-%d-%d", m.ID, time.Now().UnixMilli()),
				Source: "lutron",
				Kind:   "output",
				Device: m.Slug,
				Value:  strconv.Itoa(int(rounded)),
			})
		}
		fmt.Fprintf(&out, "%-34s %.0f%%\n", m.Slug, rounded)
	}
	audit.RecordWithSource(src, "hctl", "lutron", args, time.Since(start), nil)
	return out.String(), true, nil
}

// LookupKeypadButton resolves a Lutron ~DEVICE event into a human-friendly keypad slug & button name.
func lookupKeypadButton(top *lutron.Topology, deviceID, buttonNum int) (keypadSlug, keypadName, buttonName string, ok bool) {
	if top == nil {
		return "", "", "", false
	}
	for _, kp := range top.Keypads {
		if kp.ID == deviceID {
			bname := fmt.Sprintf("Button %d", buttonNum)
			for _, b := range kp.Buttons {
				if b.Number == buttonNum && strings.TrimSpace(b.Name) != "" {
					bname = b.Name
					break
				}
			}
			return kp.Slug, kp.Name, bname, true
		}
	}
	return output.Slug(fmt.Sprintf("keypad-%d", deviceID)), fmt.Sprintf("Keypad %d", deviceID), fmt.Sprintf("Button %d", buttonNum), false
}
