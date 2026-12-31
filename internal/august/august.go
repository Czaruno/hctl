package august

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	baseURL       = "https://api-production.august.com"
	apiKey        = "7cab4bbd-2693-4fc1-b99b-dec0fb20f9d4"
	userAgent     = "August/Luna-22.17.0 (Android; SDK 31; gphone64_arm64)"
	lockCacheFile = "august-locks.json"
)

type Config struct {
	Brand       string `json:"brand,omitempty"`        // "august" (default) or "yale"
	LoginMethod string `json:"login_method,omitempty"` // "email" or "phone"
	Username    string `json:"username"`
	Password    string `json:"password,omitempty"` // optional (supports op://) for silent token renewal
	InstallID   string `json:"install_id"`
	AccessToken string `json:"access_token,omitempty"`
	ExpiresAt   string `json:"expires_at,omitempty"`
}

type LockInfo struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	HouseID   string `json:"house_id,omitempty"`
	HouseName string `json:"house_name,omitempty"`
	Status    string `json:"status,omitempty"`     // locked, unlocked, locking, unlocking, jammed, unknown
	DoorState string `json:"door_state,omitempty"` // open, closed, unknown
	Battery   int    `json:"battery,omitempty"`    // 0..100
	Online    bool   `json:"online,omitempty"`
	Firmware  string `json:"firmware,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type ActivityEvent struct {
	Time       string `json:"time"`
	DeviceName string `json:"device_name,omitempty"`
	Action     string `json:"action"`
	User       string `json:"user,omitempty"`
}

func LoadConfig() (Config, error) {
	var cfg Config
	_ = config.Load("august", &cfg)
	cfg.Username = config.EnvOr("AUGUST_USERNAME", cfg.Username)
	cfg.Password = config.EnvOr("AUGUST_PASSWORD", cfg.Password)
	cfg.Brand = config.EnvOr("AUGUST_BRAND", cfg.Brand)
	if cfg.Brand == "" {
		cfg.Brand = "august"
	}
	if cfg.LoginMethod == "" && cfg.Username != "" {
		cfg.LoginMethod = inferLoginMethod(cfg.Username)
	}
	var err error
	if cfg.Password, err = config.ResolveSecret(cfg.Password); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func IsConfigured() bool {
	return config.Exists("august")
}

func inferLoginMethod(username string) string {
	if strings.Contains(username, "@") {
		return "email"
	}
	return "phone"
}

type client struct {
	cfg  Config
	http *http.Client
}

func newClient(cfg Config) *client {
	if cfg.Brand == "" {
		cfg.Brand = "august"
	}
	return &client{
		cfg:  cfg,
		http: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *client) do(ctx context.Context, method, path string, payload any, version string) ([]byte, http.Header, int, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, nil, 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, baseURL+path, bodyReader)
	if err != nil {
		return nil, nil, 0, err
	}
	if version == "" {
		version = "0.0.1"
	}
	req.Header.Set("x-august-api-key", apiKey)
	req.Header.Set("x-kease-api-key", apiKey)
	req.Header.Set("x-august-branding", c.cfg.Brand)
	req.Header.Set("x-august-country", "US")
	req.Header.Set("Accept-Version", version)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	req.Header.Set("User-Agent", userAgent)
	if c.cfg.AccessToken != "" {
		req.Header.Set("x-august-access-token", c.cfg.AccessToken)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return body, resp.Header, resp.StatusCode, err
}

type sessionResp struct {
	ExpiresAt  string `json:"expiresAt"`
	VPassword  bool   `json:"vPassword"`
	VInstallID bool   `json:"vInstallId"`
}

func (c *client) startSession(ctx context.Context) (*sessionResp, string, error) {
	if c.cfg.InstallID == "" {
		c.cfg.InstallID = config.NewUUID()
	}
	identifier := c.cfg.LoginMethod + ":" + c.cfg.Username
	body, hdr, code, err := c.do(ctx, http.MethodPost, "/session", map[string]string{
		"installId":  c.cfg.InstallID,
		"identifier": identifier,
		"password":   c.cfg.Password,
	}, "")
	if err != nil {
		return nil, "", err
	}
	if code != http.StatusOK {
		return nil, "", fmt.Errorf("august session failed (http %d): %s", code, strings.TrimSpace(string(body)))
	}
	var sr sessionResp
	if err := json.Unmarshal(body, &sr); err != nil {
		return nil, "", err
	}
	token := hdr.Get("x-august-access-token")
	if token == "" {
		token = hdr.Get("x-access-token")
	}
	if token == "" {
		return nil, "", errors.New("august login response missing access token header")
	}
	return &sr, token, nil
}

func (c *client) ensureAuth(ctx context.Context) error {
	if c.cfg.AccessToken != "" && !c.tokenExpiringSoon() {
		return nil
	}
	if c.cfg.Username == "" || c.cfg.Password == "" || c.cfg.InstallID == "" {
		if c.cfg.AccessToken != "" {
			return nil
		}
		return errors.New("august not configured (run 'august login')")
	}
	sr, tok, err := c.startSession(ctx)
	if err != nil {
		return err
	}
	if !sr.VPassword || !sr.VInstallID {
		return errors.New("august session requires re-verification (run 'august login')")
	}
	c.cfg.AccessToken = tok
	c.cfg.ExpiresAt = sr.ExpiresAt
	// Persist renewed token while keeping raw saved password field intact.
	var saved Config
	if config.Load("august", &saved) == nil {
		saved.AccessToken = tok
		saved.ExpiresAt = sr.ExpiresAt
		_ = config.Save("august", saved)
	}
	return nil
}

func (c *client) tokenExpiringSoon() bool {
	if c.cfg.ExpiresAt == "" {
		return false
	}
	t, err := time.Parse(time.RFC3339, c.cfg.ExpiresAt)
	if err != nil {
		t, err = time.Parse("2006-01-02T15:04:05.000Z", c.cfg.ExpiresAt)
		if err != nil {
			return false
		}
	}
	return time.Until(t) < 24*time.Hour
}

func (c *client) getLocks(ctx context.Context, withDetail, livePoll bool) ([]LockInfo, error) {
	if err := c.ensureAuth(ctx); err != nil {
		return nil, err
	}
	body, _, code, err := c.do(ctx, http.MethodGet, "/users/locks/mine", nil, "")
	if err != nil {
		return nil, err
	}
	if code == http.StatusUnauthorized {
		return nil, errors.New("august token expired or rejected (run 'august login')")
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("august GET /users/locks/mine: http %d: %s", code, strings.TrimSpace(string(body)))
	}
	var rawMap map[string]struct {
		LockName  string `json:"LockName"`
		HouseID   string `json:"HouseID"`
		HouseName string `json:"HouseName"`
	}
	if err := json.Unmarshal(body, &rawMap); err != nil {
		return nil, fmt.Errorf("decode locks: %w", err)
	}

	locks := make([]LockInfo, 0, len(rawMap))
	for id, v := range rawMap {
		name := strings.TrimSpace(v.LockName)
		if name == "" {
			name = id
		}
		locks = append(locks, LockInfo{
			ID:        id,
			Name:      name,
			Slug:      output.Slug(name),
			HouseID:   v.HouseID,
			HouseName: v.HouseName,
		})
	}
	sort.Slice(locks, func(i, j int) bool { return locks[i].Slug < locks[j].Slug })

	if withDetail {
		var wg sync.WaitGroup
		for i := range locks {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				c.populateLockDetail(ctx, &locks[idx], livePoll)
			}(i)
		}
		wg.Wait()
	}

	// Cache lightweight metadata for instant autocomplete.
	cached := make([]LockInfo, len(locks))
	for i, l := range locks {
		cached[i] = LockInfo{ID: l.ID, Name: l.Name, Slug: l.Slug, HouseID: l.HouseID, HouseName: l.HouseName}
	}
	_ = config.SaveCacheJSON(lockCacheFile, cached)
	return locks, nil
}

func (c *client) populateLockDetail(ctx context.Context, l *LockInfo, livePoll bool) {
	body, _, code, err := c.do(ctx, http.MethodGet, "/locks/"+l.ID, nil, "")
	if err == nil && code == http.StatusOK {
		var det struct {
			Battery    float64 `json:"battery"`
			Firmware   string  `json:"currentFirmwareVersion"`
			LockStatus struct {
				Status    string `json:"status"`
				DoorState string `json:"doorState"`
				DateTime  string `json:"dateTime"`
			} `json:"LockStatus"`
			Bridge *struct {
				Operative bool `json:"operative"`
				Status    *struct {
					Current string `json:"current"`
				} `json:"status"`
			} `json:"Bridge"`
		}
		if json.Unmarshal(body, &det) == nil {
			l.Battery = int(det.Battery * 100)
			l.Firmware = det.Firmware
			l.Status = normalizeLockStatus(det.LockStatus.Status)
			l.DoorState = normalizeDoorState(det.LockStatus.DoorState)
			l.UpdatedAt = det.LockStatus.DateTime
			if det.Bridge != nil {
				if det.Bridge.Status != nil {
					l.Online = strings.EqualFold(det.Bridge.Status.Current, "online")
				} else {
					l.Online = det.Bridge.Operative
				}
			}
		}
	}
	if livePoll {
		sbody, _, scode, serr := c.do(ctx, http.MethodPut, "/remoteoperate/"+l.ID+"/status", nil, "")
		if serr == nil && scode == http.StatusOK {
			var live struct {
				Status    string `json:"status"`
				DoorState string `json:"doorState"`
			}
			if json.Unmarshal(sbody, &live) == nil {
				if s := normalizeLockStatus(live.Status); s != "unknown" {
					l.Status = s
				}
				if d := normalizeDoorState(live.DoorState); d != "unknown" {
					l.DoorState = d
				}
				l.Online = true
			}
		}
	}
}

func (c *client) operate(ctx context.Context, lockID, action string) (status, doorState string, err error) {
	if err := c.ensureAuth(ctx); err != nil {
		return "", "", err
	}
	path := fmt.Sprintf("/remoteoperate/%s/%s", lockID, action)
	body, _, code, err := c.do(ctx, http.MethodPut, path, nil, "")
	if err != nil {
		return "", "", err
	}
	if code != http.StatusOK {
		return "", "", fmt.Errorf("august %s failed (http %d): %s", action, code, strings.TrimSpace(string(body)))
	}
	var resp struct {
		Status    string `json:"status"`
		DoorState string `json:"doorState"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", "", fmt.Errorf("decode august %s response: %w", action, err)
	}
	return normalizeLockStatus(resp.Status), normalizeDoorState(resp.DoorState), nil
}

func (c *client) getActivities(ctx context.Context, houseID string, limit int) ([]ActivityEvent, error) {
	if err := c.ensureAuth(ctx); err != nil {
		return nil, err
	}
	path := fmt.Sprintf("/houses/%s/activities?limit=%d", houseID, limit)
	body, _, code, err := c.do(ctx, http.MethodGet, path, nil, "4.0.0")
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("august activities failed (http %d): %s", code, strings.TrimSpace(string(body)))
	}
	var rawList []map[string]any
	if json.Unmarshal(body, &rawList) != nil {
		var wrapped struct {
			Events []map[string]any `json:"events"`
		}
		if err := json.Unmarshal(body, &wrapped); err != nil {
			return nil, err
		}
		rawList = wrapped.Events
	}
	events := make([]ActivityEvent, 0, len(rawList))
	for _, m := range rawList {
		ev := ActivityEvent{
			DeviceName: strField(m, "deviceName"),
			Action:     strField(m, "action"),
		}
		if dt, ok := m["dateTime"].(float64); ok && dt > 0 {
			ev.Time = time.UnixMilli(int64(dt)).Local().Format("2006-01-02 15:04:05")
		}
		if cu, ok := m["callingUser"].(map[string]any); ok {
			name := strings.TrimSpace(strField(cu, "FirstName") + " " + strField(cu, "LastName"))
			ev.User = name
		}
		events = append(events, ev)
	}
	return events, nil
}

func strField(m map[string]any, key string) string {
	if v, ok := m[key]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

func normalizeLockStatus(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "lock", "locked", "secure", "securemode", "kauglockstate_locked", "kauglockstate_securemode":
		return "locked"
	case "unlock", "unlocked", "kauglockstate_unlocked":
		return "unlocked"
	case "unlatched", "kauglockstate_unlatched":
		return "unlatched"
	case "kauglockstate_locking":
		return "locking"
	case "kauglockstate_unlocking":
		return "unlocking"
	case "kauglockstate_unknownstaticposition", "failed_bridge_error_lock_jammed":
		return "jammed"
	default:
		if raw == "" {
			return "unknown"
		}
		return strings.ToLower(raw)
	}
}

func normalizeDoorState(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "closed", "kauglockdoorstate_closed", "kaugdoorstate_closed":
		return "closed"
	case "open", "kauglockdoorstate_open", "kaugdoorstate_open":
		return "open"
	default:
		return "unknown"
	}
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
	case "login":
		return runLogin(ctx, asJSON)
	case "status", "list", "ls":
		return runStatus(ctx, args[1:], asJSON)
	case "lock", "unlock", "unlatch":
		return runOperate(ctx, args[0], args[1:], asJSON)
	case "activity", "log":
		return runActivity(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown august command %q (run 'august help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`august — August / Yale Access smart lock CLI

Usage:
  august login                          Sign in (handles email/SMS 2FA once & caches token)
  august status [lock] [--live] [--json] Show lock state, door sensor, battery
  august lock [lock] [--json]           Lock door (defaults to first lock if omitted)
  august unlock [lock] [--json]         Unlock door
  august unlatch [lock] [--json]        Unlatch door (if supported)
  august activity [lock] [--limit 10]   Show recent lock/door events
`)
}

func runLogin(ctx context.Context, asJSON bool) error {
	existing, _ := LoadConfig()
	defBrand := existing.Brand
	if defBrand == "" {
		defBrand = "august"
	}
	brand, err := config.PromptLine("Brand (august or yale)", defBrand)
	if err != nil {
		return err
	}
	brand = strings.ToLower(strings.TrimSpace(brand))
	if brand != "august" && brand != "yale" {
		brand = "august"
	}
	username, err := config.PromptLine("August email or phone (+1...)", existing.Username)
	if err != nil {
		return err
	}
	rawPass, err := config.PromptPassword("August password (or op:// ref)")
	if err != nil {
		return err
	}
	resolvedPass, err := config.ResolveSecret(rawPass)
	if err != nil {
		return err
	}

	installID := existing.InstallID
	if installID == "" {
		installID = config.NewUUID()
	}
	method := inferLoginMethod(username)

	c := newClient(Config{
		Brand:       brand,
		LoginMethod: method,
		Username:    username,
		Password:    resolvedPass,
		InstallID:   installID,
	})

	sr, tok, err := c.startSession(ctx)
	if err != nil {
		return err
	}
	if !sr.VPassword {
		return errors.New("invalid August password")
	}
	c.cfg.AccessToken = tok
	c.cfg.ExpiresAt = sr.ExpiresAt

	if !sr.VInstallID {
		sendPayload := map[string]string{"value": username}
		if method == "phone" {
			sendPayload["smsHashString"] = "anY0ZsRmXw+"
		}
		body, _, code, err := c.do(ctx, http.MethodPost, "/validation/"+method, sendPayload, "")
		if err != nil {
			return err
		}
		if code != http.StatusOK {
			return fmt.Errorf("failed to send %s verification code (http %d): %s", method, code, strings.TrimSpace(string(body)))
		}
		fmt.Fprintf(os.Stderr, "Sent 2FA verification code to %s (%s).\n", username, method)
		codeInput, err := config.PromptLine("Verification code", "")
		if err != nil {
			return err
		}
		vbody, _, vcode, err := c.do(ctx, http.MethodPost, "/validate/"+method, map[string]string{
			method: username,
			"code": strings.TrimSpace(codeInput),
		}, "")
		if err != nil {
			return err
		}
		if vcode != http.StatusOK {
			return fmt.Errorf("verification code rejected (http %d): %s", vcode, strings.TrimSpace(string(vbody)))
		}
		// Refresh session now that installId is verified.
		sr, tok, err = c.startSession(ctx)
		if err != nil {
			return err
		}
		if !sr.VInstallID {
			return errors.New("august install still unverified after 2FA")
		}
		c.cfg.AccessToken = tok
		c.cfg.ExpiresAt = sr.ExpiresAt
	}

	saveCfg := c.cfg
	saveCfg.Password = rawPass // keep op:// ref if used
	if err := config.Save("august", saveCfg); err != nil {
		return err
	}

	locks, err := c.getLocks(ctx, true, false)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, locks)
	}
	fmt.Printf("Signed in to August (%d lock(s) found).\n", len(locks))
	printLocksTable(locks)
	return nil
}

func resolveLocks(ctx context.Context, c *client, query string, needDetail, live bool) ([]LockInfo, error) {
	if !needDetail && query != "" {
		var cached []LockInfo
		if config.LoadCacheJSON(lockCacheFile, &cached) == nil && len(cached) > 0 {
			if matched := matchLocks(cached, query); len(matched) > 0 {
				return matched, nil
			}
		}
	}
	locks, err := c.getLocks(ctx, needDetail, live)
	if err != nil {
		return nil, err
	}
	if len(locks) == 0 {
		return nil, errors.New("no August locks found on this account")
	}
	if query == "" {
		return locks, nil
	}
	matched := matchLocks(locks, query)
	if len(matched) == 0 {
		return nil, fmt.Errorf("no August lock matching %q", query)
	}
	return matched, nil
}

func matchLocks(locks []LockInfo, query string) []LockInfo {
	qTrim := strings.TrimSpace(query)
	if qTrim == "" {
		return nil
	}
	if strings.EqualFold(qTrim, "all") {
		return locks
	}
	qSlug := output.Slug(qTrim)
	if qSlug == "" {
		return nil
	}
	var exact []LockInfo
	for _, l := range locks {
		if l.Slug == qSlug || l.ID == qTrim {
			exact = append(exact, l)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	var out []LockInfo
	for _, l := range locks {
		if output.MatchesQuery(qTrim, l.Slug, l.Name, l.HouseName) {
			out = append(out, l)
		}
	}
	return out
}

func Sync(ctx context.Context) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c := newClient(cfg)
	_, err = c.getLocks(ctx, false, false)
	return err
}

func runStatus(ctx context.Context, args []string, asJSON bool) error {
	live := false
	var queryParts []string
	for _, a := range args {
		if a == "--live" || a == "-l" {
			live = true
			continue
		}
		queryParts = append(queryParts, a)
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c := newClient(cfg)
	locks, err := resolveLocks(ctx, c, strings.Join(queryParts, " "), true, live)
	if err != nil {
		return err
	}
	if asJSON {
		if len(queryParts) > 0 && len(locks) == 1 {
			return output.PrintJSON(os.Stdout, locks[0])
		}
		return output.PrintJSON(os.Stdout, locks)
	}
	printLocksTable(locks)
	return nil
}

func printLocksTable(locks []LockInfo) {
	rows := make([][]string, 0, len(locks))
	for _, l := range locks {
		bat := "-"
		if l.Battery > 0 {
			bat = fmt.Sprintf("%d%%", l.Battery)
		}
		door := l.DoorState
		if door == "" || door == "unknown" {
			door = "-"
		}
		rows = append(rows, []string{l.Slug, l.Name, l.Status, door, bat})
	}
	output.Table(os.Stdout, []string{"SLUG", "LOCK", "STATUS", "DOOR", "BATTERY"}, rows)
}

func runOperate(ctx context.Context, action string, args []string, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c := newClient(cfg)
	query := strings.TrimSpace(strings.Join(args, " "))
	locks, err := resolveLocks(ctx, c, query, false, false)
	if err != nil {
		return err
	}
	if len(locks) > 1 && !strings.EqualFold(query, "all") {
		var names []string
		for _, l := range locks {
			names = append(names, l.Slug)
		}
		if query == "" {
			return fmt.Errorf("multiple locks found (%s); specify one or 'all'", strings.Join(names, ", "))
		}
		return fmt.Errorf("ambiguous lock %q matches %d locks (%s); specify an exact slug or 'all'", query, len(locks), strings.Join(names, ", "))
	}

	for i := range locks {
		st, door, err := c.operate(ctx, locks[i].ID, action)
		if err != nil {
			return err
		}
		locks[i].Status = st
		locks[i].DoorState = door
	}
	if asJSON {
		if len(locks) == 1 {
			return output.PrintJSON(os.Stdout, locks[0])
		}
		return output.PrintJSON(os.Stdout, locks)
	}
	for _, l := range locks {
		if l.DoorState != "" && l.DoorState != "unknown" {
			fmt.Printf("%s -> %s (door: %s)\n", l.Name, l.Status, l.DoorState)
		} else {
			fmt.Printf("%s -> %s\n", l.Name, l.Status)
		}
	}
	return nil
}

func runActivity(ctx context.Context, args []string, asJSON bool) error {
	limit := 10
	var queryParts []string
	for i := 0; i < len(args); i++ {
		if args[i] == "--limit" && i+1 < len(args) {
			if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 {
				limit = n
			}
			i++
			continue
		}
		queryParts = append(queryParts, args[i])
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c := newClient(cfg)
	query := strings.TrimSpace(strings.Join(queryParts, " "))
	locks, err := resolveLocks(ctx, c, query, false, false)
	if err != nil {
		return err
	}
	houseID := locks[0].HouseID
	if houseID == "" {
		return errors.New("lock missing house_id")
	}
	events, err := c.getActivities(ctx, houseID, limit)
	if err != nil {
		return err
	}
	if query != "" && !strings.EqualFold(query, "all") {
		allowed := make(map[string]bool, len(locks))
		for _, l := range locks {
			allowed[output.Slug(l.Name)] = true
			allowed[l.Slug] = true
		}
		filtered := make([]ActivityEvent, 0, len(events))
		for _, e := range events {
			if e.DeviceName == "" || allowed[output.Slug(e.DeviceName)] {
				filtered = append(filtered, e)
			}
		}
		events = filtered
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, events)
	}
	rows := make([][]string, 0, len(events))
	for _, e := range events {
		rows = append(rows, []string{e.Time, e.DeviceName, e.Action, e.User})
	}
	output.Table(os.Stdout, []string{"TIME", "DEVICE", "ACTION", "USER"}, rows)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Sign in to August (email/SMS 2FA)"},
			{Value: "status", Desc: "Show lock status, door state & battery"},
			{Value: "lock", Desc: "Lock door"},
			{Value: "unlock", Desc: "Unlock door"},
			{Value: "unlatch", Desc: "Unlatch door"},
			{Value: "activity", Desc: "Show recent lock activity"},
		})
		return
	}
	var cached []LockInfo
	if config.LoadCacheJSON(lockCacheFile, &cached) != nil {
		return
	}
	var cands []complete.Candidate
	for _, l := range cached {
		cands = append(cands, complete.Candidate{Value: l.Slug, Desc: l.Name})
	}
	if len(args) == 2 {
		switch args[0] {
		case "status", "lock", "unlock", "unlatch", "activity":
			complete.Print(os.Stdout, prefix, cands)
		}
	}
}
