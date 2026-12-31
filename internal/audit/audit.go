package audit

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const maxAuditFileBytes = 5 * 1024 * 1024

var secretErrRe = regexp.MustCompile(`(?i)("(?:session_?id|access_?token|refresh_?token|client_?secret|api_?key|token|password|authorization|code)"\s*:\s*"[^"]+"|(?:session_?id|access_?token|refresh_?token|client_?secret|api_?key|token|password|authorization)\s*[=:]\s*(?:Bearer\s+)?[^\s&"';,]+)`)

type Entry struct {
	Timestamp  string   `json:"ts"`
	User       string   `json:"user,omitempty"`
	Host       string   `json:"host,omitempty"`
	Binary     string   `json:"bin"`
	Service    string   `json:"service,omitempty"`
	Args       []string `json:"args"`
	Source     string   `json:"source"` // "cli", "voice", "remote:<client>", etc.
	Phase      string   `json:"phase,omitempty"`
	DurationMs int64    `json:"duration_ms"`
	OK         bool     `json:"ok"`
	Error      string   `json:"error,omitempty"`
}

func LogPath() (string, error) {
	if v := os.Getenv("HCTL_AUDIT_PATH"); v != "" {
		return v, nil
	}
	base := os.Getenv("XDG_STATE_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".local", "state")
	}
	return filepath.Join(base, "hctl", "audit.jsonl"), nil
}

func Record(bin, service string, args []string, dur time.Duration, runErr error) {
	RecordWithSource(os.Getenv("HCTL_AUDIT_SOURCE"), bin, service, args, dur, runErr)
}

func RecordIntent(bin, service string, args []string) {
	if shouldSkip(service, args) {
		return
	}
	writeEntry(os.Getenv("HCTL_AUDIT_SOURCE"), "intent", bin, service, args, 0, nil)
}

func RecordWithSource(src, bin, service string, args []string, dur time.Duration, runErr error) {
	if shouldSkip(service, args) {
		return
	}
	writeEntry(src, "", bin, service, args, dur, runErr)
}

func writeEntry(src, phase, bin, service string, args []string, dur time.Duration, runErr error) {
	p, err := LogPath()
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return
	}
	if src == "" {
		src = "cli"
	}
	uname := ""
	if u, err := user.Current(); err == nil {
		uname = u.Username
	}
	host, _ := os.Hostname()
	e := Entry{
		Timestamp:  time.Now().UTC().Format(time.RFC3339),
		User:       uname,
		Host:       host,
		Binary:     bin,
		Service:    service,
		Args:       sanitizeArgs(args),
		Source:     src,
		Phase:      phase,
		DurationMs: dur.Milliseconds(),
		OK:         runErr == nil,
	}
	if runErr != nil {
		e.Error = RedactSecrets(runErr.Error())
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	_ = config.WithLock("audit", func() error {
		if st, err := os.Stat(p); err == nil && st.Size() >= maxAuditFileBytes {
			_ = os.Rename(p, p+".1")
		}
		f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.Write(append(b, '\n'))
		return err
	})
}

// RedactSecrets scrubs tokens, passwords, API keys, and session IDs from logged error strings.
func RedactSecrets(s string) string {
	return secretErrRe.ReplaceAllStringFunc(s, func(m string) string {
		if strings.HasPrefix(m, `"`) {
			if idx := strings.Index(m, ":"); idx > 0 {
				return m[:idx+1] + `"<redacted>"`
			}
		}
		if idx := strings.IndexAny(m, "=:"); idx > 0 {
			return m[:idx+1] + "<redacted>"
		}
		return "<redacted>"
	})
}

func shouldSkip(service string, args []string) bool {
	if os.Getenv("HCTL_AUDIT_SKIP") == "1" {
		return true
	}
	if service == "audit" || service == "completion" || service == "__complete" {
		return true
	}
	if len(args) == 0 {
		return true
	}
	switch args[0] {
	case "__complete", "help", "-h", "--help":
		return true
	}
	return false
}

func sanitizeArgs(args []string) []string {
	out := make([]string, len(args))
	redactNext := false
	for i, a := range args {
		if redactNext {
			out[i] = "<redacted>"
			redactNext = false
			continue
		}
		low := strings.ToLower(a)
		if low == "--llm-api-key" || low == "--api-key" || low == "--token" || low == "--password" || low == "--client-secret" || low == "--secret" || low == "--pin" || low == "--code" {
			out[i] = a
			redactNext = true
			continue
		}
		if strings.HasPrefix(low, "--llm-api-key=") || strings.HasPrefix(low, "--api-key=") || strings.HasPrefix(low, "--token=") || strings.HasPrefix(low, "--password=") || strings.HasPrefix(low, "--client-secret=") || strings.HasPrefix(low, "--secret=") || strings.HasPrefix(low, "--pin=") || strings.HasPrefix(low, "--code=") {
			k, _, _ := strings.Cut(a, "=")
			out[i] = k + "=<redacted>"
			continue
		}
		out[i] = a
	}
	return out
}

func Run(args []string) error {
	args, asJSON := output.ExtractJSONFlag(args)
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Print(`hctl audit — view executed hctl command audit log

Usage:
  hctl audit [--limit 30] [--service <svc>] [--source cli|voice] [--json]
  hctl audit path
`)
		return nil
	}
	p, err := LogPath()
	if err != nil {
		return err
	}
	if len(args) > 0 && args[0] == "path" {
		fmt.Println(p)
		return nil
	}

	limit := 30
	var filterSvc, filterSrc string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--limit", "-n":
			if i+1 < len(args) {
				if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 {
					limit = n
				}
				i++
			}
		case "--service", "-s":
			if i+1 < len(args) {
				filterSvc = strings.ToLower(args[i+1])
				i++
			}
		case "--source":
			if i+1 < len(args) {
				filterSrc = strings.ToLower(args[i+1])
				i++
			}
		}
	}

	entries, err := ReadRecent(limit, filterSvc, filterSrc)
	if err != nil {
		return err
	}
	if asJSON {
		if entries == nil {
			entries = []Entry{}
		}
		return output.PrintJSON(os.Stdout, entries)
	}
	if len(entries) == 0 {
		fmt.Println("No matching audit entries.")
		return nil
	}
	rows := make([][]string, 0, len(entries))
	for _, e := range entries {
		ts := e.Timestamp
		if t, err := time.Parse(time.RFC3339, e.Timestamp); err == nil {
			ts = t.Local().Format("2006-01-02 15:04:05")
		}
		status := "ok"
		if e.Phase == "intent" {
			status = "started"
		} else if !e.OK {
			status = "err: " + e.Error
		}
		cmd := e.Binary
		if e.Service != "" && e.Binary == "hctl" {
			cmd += " " + e.Service
		}
		if len(e.Args) > 0 {
			cmd += " " + strings.Join(e.Args, " ")
		}
		rows = append(rows, []string{ts, e.Source, fmt.Sprintf("%dms", e.DurationMs), status, cmd})
	}
	output.Table(os.Stdout, []string{"TIME", "SOURCE", "DUR", "STATUS", "COMMAND"}, rows)
	return nil
}

func ReadRecent(limit int, filterSvc, filterSrc string) ([]Entry, error) {
	p, err := LogPath()
	if err != nil {
		return nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	var entries []Entry
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		var e Entry
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if filterSvc != "" && !strings.EqualFold(e.Service, filterSvc) {
			continue
		}
		if filterSrc != "" && !strings.EqualFold(e.Source, filterSrc) {
			continue
		}
		entries = append(entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if limit > 0 && len(entries) > limit {
		entries = entries[len(entries)-limit:]
	}
	return entries, nil
}
