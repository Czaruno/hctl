package lutron

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var validFadeRe = regexp.MustCompile(`^[0-9]+(:[0-9]{2})?(\.[0-9]+)?$`)

// LIPClient implements the Lutron Integration Protocol (LIP) over Telnet TCP port 23.
type LIPClient struct {
	conn    net.Conn
	r       *bufio.Reader
	writeMu sync.Mutex
}

type LIPEvent struct {
	Raw       string    `json:"raw"`
	Kind      string    `json:"kind"` // OUTPUT, DEVICE, SYSTEM, etc.
	ID        int       `json:"id,omitempty"`
	Action    int       `json:"action,omitempty"`
	Value     string    `json:"value,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

func DialLIP(ctx context.Context, host, user, pass string) (*LIPClient, error) {
	if !strings.Contains(host, ":") {
		host = net.JoinHostPort(host, "23")
	}
	var d net.Dialer
	d.Timeout = 6 * time.Second
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, fmt.Errorf("connect to Lutron %s: %w", host, err)
	}
	c := &LIPClient{conn: conn, r: bufio.NewReader(conn)}
	if err := c.authenticate(ctx, user, pass); err != nil {
		conn.Close()
		return nil, err
	}
	return c, nil
}

func (c *LIPClient) Close() error {
	if c.conn != nil {
		return c.conn.Close()
	}
	return nil
}

func (c *LIPClient) authenticate(ctx context.Context, user, pass string) error {
	deadline := time.Now().Add(8 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = c.conn.SetDeadline(deadline)
	defer c.conn.SetDeadline(time.Time{})

	if _, err := c.readUntil("login:"); err != nil {
		return fmt.Errorf("waiting for login prompt: %w", err)
	}
	if _, err := fmt.Fprintf(c.conn, "%s\r\n", user); err != nil {
		return err
	}
	buf, err := c.readUntil("password:", "GNET>", "QNET>")
	if err != nil {
		return fmt.Errorf("waiting for password prompt: %w", err)
	}
	if strings.Contains(buf, "password:") {
		if _, err := fmt.Fprintf(c.conn, "%s\r\n", pass); err != nil {
			return err
		}
		buf, err = c.readUntil("GNET>", "QNET>", "bad login", "login:")
		if err != nil {
			return fmt.Errorf("waiting for LIP prompt: %w", err)
		}
		if strings.Contains(strings.ToLower(buf), "bad login") || strings.Contains(strings.ToLower(buf), "login:") {
			return errors.New("lutron telnet login rejected (check username/password)")
		}
	}
	return nil
}

func (c *LIPClient) readUntil(targets ...string) (string, error) {
	var sb strings.Builder
	for {
		b, err := c.r.ReadByte()
		if err != nil {
			return sb.String(), err
		}
		// Skip Telnet IAC sequences (0xFF <cmd> [opt]).
		if b == 0xff {
			cmd, err := c.r.ReadByte()
			if err != nil {
				return sb.String(), err
			}
			if cmd >= 0xfb && cmd <= 0xfe {
				_, _ = c.r.ReadByte()
			}
			continue
		}
		sb.WriteByte(b)
		cur := sb.String()
		for _, t := range targets {
			if strings.Contains(cur, t) {
				return cur, nil
			}
		}
	}
}

func (c *LIPClient) send(cmd string) error {
	if strings.ContainsAny(cmd, "\r\n") {
		return errors.New("invalid LIP command: contains newline")
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := fmt.Fprintf(c.conn, "%s\r\n", cmd)
	return err
}

func cleanLIPLine(line string) string {
	line = strings.ReplaceAll(line, "\x00", "")
	for {
		line = strings.TrimSpace(line)
		if rest, ok := strings.CutPrefix(line, "GNET>"); ok {
			line = rest
			continue
		}
		if rest, ok := strings.CutPrefix(line, "QNET>"); ok {
			line = rest
			continue
		}
		break
	}
	return line
}

func (c *LIPClient) readLine(timeout time.Duration) (string, error) {
	if timeout > 0 {
		_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	} else {
		_ = c.conn.SetReadDeadline(time.Time{})
	}
	line, err := c.r.ReadString('\n')
	if err != nil {
		return "", err
	}
	return cleanLIPLine(line), nil
}

// GetOutputLevels queries multiple outputs using pipelined LIP batches on one connection.
func (c *LIPClient) GetOutputLevels(ids []int) map[int]float64 {
	res := make(map[int]float64, len(ids))
	if len(ids) == 0 {
		return res
	}
	// Deduplicate preserving order.
	seen := make(map[int]bool, len(ids))
	unique := make([]int, 0, len(ids))
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			unique = append(unique, id)
		}
	}

	const batchSize = 16
	for start := 0; start < len(unique); start += batchSize {
		end := start + batchSize
		if end > len(unique) {
			end = len(unique)
		}
		batch := unique[start:end]
		pending := make(map[int]bool, len(batch))
		var sb strings.Builder
		for _, id := range batch {
			pending[id] = true
			fmt.Fprintf(&sb, "?OUTPUT,%d,1\r\n", id)
		}
		_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(c.conn, sb.String()); err != nil {
			break
		}

		remaining := len(batch)
		deadline := time.Now().Add(3 * time.Second)
		for remaining > 0 && time.Now().Before(deadline) {
			line, err := c.readLine(time.Until(deadline))
			if err != nil {
				break
			}
			if strings.HasPrefix(line, "~ERROR,") {
				remaining--
				continue
			}
			if !strings.HasPrefix(line, "~OUTPUT,") {
				continue
			}
			parts := strings.Split(strings.TrimPrefix(line, "~OUTPUT,"), ",")
			if len(parts) < 3 || parts[1] != "1" {
				continue
			}
			oid, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			lvl, err2 := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64)
			if err1 == nil && err2 == nil {
				res[oid] = lvl
				if pending[oid] {
					delete(pending, oid)
					remaining--
				}
			}
		}
	}
	return res
}

// GetOutputLevel queries ?OUTPUT,<id>,1 and waits for ~OUTPUT,<id>,1,<level>.
func (c *LIPClient) GetOutputLevel(id int) (float64, error) {
	if err := c.send(fmt.Sprintf("?OUTPUT,%d,1", id)); err != nil {
		return 0, err
	}
	prefix := fmt.Sprintf("~OUTPUT,%d,1,", id)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		line, err := c.readLine(time.Until(deadline))
		if err != nil {
			return 0, fmt.Errorf("query output %d: %w", id, err)
		}
		if strings.HasPrefix(line, "~ERROR,") {
			return 0, fmt.Errorf("lutron error for output %d: %s", id, line)
		}
		if strings.HasPrefix(line, prefix) {
			valStr := strings.TrimPrefix(line, prefix)
			valStr = strings.Split(valStr, ",")[0]
			return strconv.ParseFloat(strings.TrimSpace(valStr), 64)
		}
	}
	return 0, fmt.Errorf("timeout waiting for output %d level", id)
}

// ValidateFade checks that a Lutron LIP fade time is numeric (e.g. "2", "1.5", "01:30").
func ValidateFade(fade string) error {
	if fade == "" {
		return nil
	}
	if !validFadeRe.MatchString(fade) {
		return fmt.Errorf("invalid fade duration %q (expected seconds like 2, 1.5, or MM:SS)", fade)
	}
	return nil
}

// checkImmediateError briefly peeks for a synchronous ~ERROR reply from the processor.
func (c *LIPClient) checkImmediateError() error {
	line, err := c.readLine(120 * time.Millisecond)
	if err != nil {
		// Timeout is normal when processor accepts without echoing an error.
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return nil
		}
		return nil
	}
	if strings.HasPrefix(line, "~ERROR,") {
		return fmt.Errorf("lutron processor error: %s", line)
	}
	return nil
}

// SetOutputLevel sends #OUTPUT,<id>,1,<level>[,<fade>] (level 0..100).
func (c *LIPClient) SetOutputLevel(id int, level float64, fade string) error {
	if err := ValidateFade(fade); err != nil {
		return err
	}
	if level < 0 {
		level = 0
	}
	if level > 100 {
		level = 100
	}
	cmd := fmt.Sprintf("#OUTPUT,%d,1,%.2f", id, level)
	if fade != "" {
		cmd += "," + fade
	}
	if err := c.send(cmd); err != nil {
		return err
	}
	return c.checkImmediateError()
}

// SendOutputLevelNoWait writes #OUTPUT,<id>,1,<level>[,<fade>] without reading a reply.
// Safe to call concurrently while Watch() is reading from the same LIP connection.
func (c *LIPClient) SendOutputLevelNoWait(id int, level float64, fade string) error {
	if err := ValidateFade(fade); err != nil {
		return err
	}
	if level < 0 {
		level = 0
	}
	if level > 100 {
		level = 100
	}
	cmd := fmt.Sprintf("#OUTPUT,%d,1,%.2f", id, level)
	if fade != "" {
		cmd += "," + fade
	}
	return c.send(cmd)
}

// StopOutputNoWait writes #OUTPUT,<id>,4 without reading a reply (safe alongside Watch).
func (c *LIPClient) StopOutputNoWait(id int) error {
	return c.send(fmt.Sprintf("#OUTPUT,%d,4", id))
}

// StopOutput sends #OUTPUT,<id>,4 (stops moving shades).
func (c *LIPClient) StopOutput(id int) error {
	if err := c.send(fmt.Sprintf("#OUTPUT,%d,4", id)); err != nil {
		return err
	}
	return c.checkImmediateError()
}

// PressButton sends #DEVICE,<id>,<btn>,3 (press) followed by #DEVICE,<id>,<btn>,4 (release).
func (c *LIPClient) PressButton(deviceID, button int) error {
	if err := c.send(fmt.Sprintf("#DEVICE,%d,%d,3", deviceID, button)); err != nil {
		return err
	}
	time.Sleep(120 * time.Millisecond)
	return c.send(fmt.Sprintf("#DEVICE,%d,%d,4", deviceID, button))
}

// Watch reads unsolicited LIP notifications (~OUTPUT, ~DEVICE, etc.) until ctx is canceled.
func (c *LIPClient) Watch(ctx context.Context, onEvent func(LIPEvent)) error {
	go func() {
		<-ctx.Done()
		_ = c.conn.Close()
	}()
	for {
		line, err := c.readLine(0)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if !strings.HasPrefix(line, "~") {
			continue
		}
		parts := strings.Split(strings.TrimPrefix(line, "~"), ",")
		ev := LIPEvent{Raw: line, Kind: parts[0], Timestamp: time.Now().UTC()}
		if len(parts) > 1 {
			ev.ID, _ = strconv.Atoi(parts[1])
		}
		if len(parts) > 2 {
			ev.Action, _ = strconv.Atoi(parts[2])
		}
		if len(parts) > 3 {
			ev.Value = strings.Join(parts[3:], ",")
		}
		onEvent(ev)
	}
}
