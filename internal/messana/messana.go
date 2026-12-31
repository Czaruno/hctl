package messana

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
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

const cacheFile = "messana-cache.json"

type Config struct {
	Host     string `json:"host"`               // e.g. 192.168.1.50
	Username string `json:"username,omitempty"` // local mBox username (default ADMIN)
	Password string `json:"password,omitempty"` // local mBox password or op:// ref
	Token    string `json:"token,omitempty"`    // cached JWT from POST /api/login
	APIKey   string `json:"api_key,omitempty"`  // optional Messana REST API key
}

type Zone struct {
	ID             int      `json:"id"`
	Name           string   `json:"name"`
	Slug           string   `json:"slug"`
	GroupID        int      `json:"group_id"`
	Season         string   `json:"season,omitempty"` // heating or cooling
	On             *bool    `json:"on,omitempty"`
	Active         bool     `json:"active,omitempty"` // actively calling for heat/cool
	Temperature    *float64 `json:"temperature,omitempty"`
	Setpoint       *float64 `json:"setpoint,omitempty"`
	HeatSetpoint   *float64 `json:"heat_setpoint,omitempty"`
	CoolSetpoint   *float64 `json:"cool_setpoint,omitempty"`
	Humidity       *float64 `json:"humidity,omitempty"`
	SchedHeatOn    bool     `json:"schedule_heat_on"`
	SchedCoolOn    bool     `json:"schedule_cool_on"`
	SchedHeatID    int      `json:"schedule_heat_id,omitempty"`
	SchedCoolID    int      `json:"schedule_cool_id,omitempty"`
	ScheduleName   string   `json:"schedule_name,omitempty"`
	EnergySave     bool     `json:"energy_save,omitempty"`
	HRVOn          bool     `json:"hrv_on,omitempty"`
	HumidityCtrlOn bool     `json:"hum_on,omitempty"`
}

type Schedule struct {
	ID     int    `json:"id"`
	Name   string `json:"name"`
	Slug   string `json:"slug"`
	Type   int    `json:"type"`
	Season int    `json:"season"`
}

type Macrozone struct {
	ID           int     `json:"id"`
	Name         string  `json:"name"`
	Slug         string  `json:"slug"`
	HeatSetpoint float64 `json:"heat_setpoint"`
	CoolSetpoint float64 `json:"cool_setpoint"`
	SchedHeatOn  bool    `json:"schedule_heat_on"`
	SchedCoolOn  bool    `json:"schedule_cool_on"`
	EnergySave   bool    `json:"energy_save"`
}

type Group struct {
	ID            int    `json:"id"`
	Name          string `json:"name"`
	Slug          string `json:"slug"`
	SeasonSetting string `json:"season_setting"` // heat, cool, auto
	ActiveSeason  string `json:"active_season"`  // heating, cooling
}

type EquipmentItem struct {
	Kind   string   `json:"kind"` // atu, fancoil, energy_source, tank
	ID     int      `json:"id"`
	Name   string   `json:"name"`
	Slug   string   `json:"slug"`
	On     bool     `json:"on"`
	Temp   *float64 `json:"temp,omitempty"`
	Status string   `json:"status,omitempty"`
}

type SystemStatus struct {
	Name       string      `json:"name,omitempty"`
	On         bool        `json:"on"`
	TempUnit   string      `json:"temp_unit"`
	ZoneCount  int         `json:"zone_count"`
	Zones      []Zone      `json:"zones"`
	Schedules  []Schedule  `json:"schedules,omitempty"`
	Macrozones []Macrozone `json:"macrozones,omitempty"`
	Groups     []Group     `json:"groups,omitempty"`
}

type CacheData struct {
	Zones      []Zone      `json:"zones"`
	Schedules  []Schedule  `json:"schedules,omitempty"`
	Macrozones []Macrozone `json:"macrozones,omitempty"`
	Groups     []Group     `json:"groups,omitempty"`
}

type Client struct {
	baseURL string
	cfg     Config
	http    *http.Client
	mu      sync.Mutex // protects cfg.Token across concurrent table fetches
	loginMu sync.Mutex // coalesces concurrent re-logins
}

func (c *Client) getToken() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg.Token
}

func (c *Client) setToken(tok string) {
	c.mu.Lock()
	c.cfg.Token = tok
	c.mu.Unlock()
}

func LoadConfig() (Config, error) {
	var cfg Config
	_ = config.Load("messana", &cfg)
	cfg.Host = config.EnvOr("MESSANA_HOST", cfg.Host)
	cfg.Username = config.EnvOr("MESSANA_USERNAME", cfg.Username)
	cfg.Password = config.EnvOr("MESSANA_PASSWORD", cfg.Password)
	cfg.APIKey = config.EnvOr("MESSANA_API_KEY", cfg.APIKey)
	var err error
	if cfg.Password, err = config.ResolveSecret(cfg.Password); err != nil {
		return cfg, err
	}
	if cfg.APIKey, err = config.ResolveSecret(cfg.APIKey); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func IsConfigured() bool {
	if os.Getenv("MESSANA_HOST") != "" && (os.Getenv("MESSANA_API_KEY") != "" || (os.Getenv("MESSANA_USERNAME") != "" && os.Getenv("MESSANA_PASSWORD") != "")) {
		return true
	}
	return config.Exists("messana")
}

func LoadCache() (CacheData, error) {
	var c CacheData
	err := config.LoadCacheJSON(cacheFile, &c)
	return c, err
}

func newClient(cfg Config) (*Client, error) {
	if cfg.Host == "" {
		return nil, errors.New("messana not configured (run 'messana login' or set MESSANA_HOST)")
	}
	if cfg.APIKey == "" && cfg.Token == "" && (cfg.Username == "" || cfg.Password == "") {
		return nil, errors.New("messana credentials not configured (run 'messana login')")
	}
	base := strings.TrimRight(strings.TrimSpace(cfg.Host), "/")
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "http://" + base
	}
	return &Client{
		baseURL: base,
		cfg:     cfg,
		http: &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}, nil
}

// --- Local mBox auth (POST /api/login -> Bearer JWT) ---

func (c *Client) loginLocal(ctx context.Context, failedToken string) error {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()

	// If another goroutine already refreshed the token after failedToken, reuse it.
	if cur := c.getToken(); failedToken != "" && cur != "" && cur != failedToken {
		return nil
	}

	payload := map[string]string{
		"username": c.cfg.Username,
		"password": c.cfg.Password,
	}
	b, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/api/login", bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("messana login %s: %w", c.baseURL, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("messana login failed (http %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var res struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.Token == "" {
		return fmt.Errorf("messana login did not return token: %s", strings.TrimSpace(string(body)))
	}
	c.setToken(res.Token)
	var saved Config
	if config.Load("messana", &saved) == nil && saved.Host != "" {
		saved.Token = res.Token
		_ = config.Save("messana", saved)
	}
	return nil
}

func (c *Client) ensureBearer(ctx context.Context) error {
	if c.getToken() != "" {
		return nil
	}
	if c.cfg.APIKey != "" {
		c.setToken(c.cfg.APIKey)
		return nil
	}
	return c.loginLocal(ctx, "")
}

func (c *Client) getTable(ctx context.Context, table string) ([]map[string]any, error) {
	if err := c.ensureBearer(ctx); err != nil {
		return nil, err
	}
	for attempt := 0; attempt < 2; attempt++ {
		tok := c.getToken()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/table/"+table, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, err
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if rerr != nil {
			return nil, rerr
		}
		if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && attempt == 0 && c.cfg.Password != "" {
			if err := c.loginLocal(ctx, tok); err != nil {
				return nil, err
			}
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("messana GET /api/table/%s: http %d: %s", table, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		return decodeTableContent(body)
	}
	return nil, errors.New("messana unauthorized")
}

func decodeTableContent(body []byte) ([]map[string]any, error) {
	var wrapped struct {
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(body, &wrapped); err != nil {
		return nil, err
	}
	raw := bytes.TrimSpace(wrapped.Content)
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if raw[0] == '[' {
		var rows []map[string]any
		if err := json.Unmarshal(raw, &rows); err != nil {
			return nil, err
		}
		for i := range rows {
			if _, ok := rows[i]["id"]; !ok {
				rows[i]["id"] = float64(i)
			}
		}
		return rows, nil
	}
	if raw[0] == '{' {
		var m map[string]map[string]any
		if err := json.Unmarshal(raw, &m); err == nil {
			var rows []map[string]any
			for k, row := range m {
				if row == nil {
					continue
				}
				if _, ok := row["id"]; !ok {
					if id, err := strconv.Atoi(k); err == nil {
						row["id"] = float64(id)
					}
				}
				rows = append(rows, row)
			}
			sort.Slice(rows, func(i, j int) bool { return asFloat(rows[i]["id"]) < asFloat(rows[j]["id"]) })
			return rows, nil
		}
		var single map[string]any
		if err := json.Unmarshal(raw, &single); err == nil {
			return []map[string]any{single}, nil
		}
	}
	return nil, fmt.Errorf("unexpected table content format")
}

// socketEmit sends a Socket.IO v2 (Engine.IO v3) event over HTTP long-polling.
func (c *Client) socketEmit(ctx context.Context, event string, payload any) error {
	if err := c.ensureBearer(ctx); err != nil {
		return err
	}
	tok := c.getToken()
	openURL := c.baseURL + "/socket.io/?EIO=3&transport=polling"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, openURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("messana socket.io handshake: %w", err)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	resp.Body.Close()
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("messana socket.io handshake: http %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	sid := extractSocketSID(body)
	if sid == "" {
		return fmt.Errorf("messana socket.io handshake missing sid: %s", strings.TrimSpace(string(body)))
	}

	evBytes, err := json.Marshal([]any{event, payload})
	if err != nil {
		return err
	}
	packet := "42" + string(evBytes)
	framed := fmt.Sprintf("%d:%s", len(packet), packet)

	postURL := c.baseURL + "/socket.io/?EIO=3&transport=polling&sid=" + url.QueryEscape(sid)
	preq, err := http.NewRequestWithContext(ctx, http.MethodPost, postURL, strings.NewReader(framed))
	if err != nil {
		return err
	}
	preq.Header.Set("Content-Type", "text/plain;charset=UTF-8")
	preq.Header.Set("Authorization", "Bearer "+tok)
	presp, err := c.http.Do(preq)
	if err != nil {
		return fmt.Errorf("messana socket.io emit %s: %w", event, err)
	}
	pbody, _ := io.ReadAll(io.LimitReader(presp.Body, 4096))
	presp.Body.Close()
	if presp.StatusCode != http.StatusOK {
		return fmt.Errorf("messana socket.io emit %s: http %d: %s", event, presp.StatusCode, strings.TrimSpace(string(pbody)))
	}
	return nil
}

func (c *Client) SetTableValues(ctx context.Context, table string, id int, values map[string]any) error {
	return c.socketEmit(ctx, "tableSetItemValues", map[string]any{
		"table":  table,
		"id":     id,
		"values": values,
	})
}

func extractSocketSID(raw []byte) string {
	idx := bytes.IndexByte(raw, '{')
	if idx < 0 {
		return ""
	}
	end := bytes.IndexByte(raw[idx:], '}')
	if end < 0 {
		return ""
	}
	var m struct {
		SID string `json:"sid"`
	}
	if json.Unmarshal(raw[idx:idx+end+1], &m) == nil {
		return m.SID
	}
	return ""
}

// --- Unified status fetching ---

func (c *Client) FetchStatus(ctx context.Context) (*SystemStatus, error) {
	var (
		rmsRows, mcuRows, grpRows, schRows, mczRows []map[string]any
		rmsErr, grpErr                              error
		wg                                          sync.WaitGroup
	)
	if err := c.ensureBearer(ctx); err != nil {
		return nil, err
	}
	wg.Add(5)
	go func() { defer wg.Done(); rmsRows, rmsErr = c.getTable(ctx, "RMS") }()
	go func() { defer wg.Done(); mcuRows, _ = c.getTable(ctx, "MCU") }()
	go func() { defer wg.Done(); grpRows, grpErr = c.getTable(ctx, "GRP") }()
	go func() { defer wg.Done(); schRows, _ = c.getTable(ctx, "SCH") }()
	go func() { defer wg.Done(); mczRows, _ = c.getTable(ctx, "MCZ") }()
	wg.Wait()
	if rmsErr != nil {
		return nil, rmsErr
	}
	if grpErr != nil {
		return nil, fmt.Errorf("fetch Messana season groups (GRP): %w", grpErr)
	}

	st := &SystemStatus{Name: "mBox", TempUnit: "F"}
	for _, m := range mcuRows {
		if len(m) <= 2 {
			continue
		}
		if n := strVal(m, "CFG_Name"); n != "" {
			st.Name = n
		}
		if v, ok := m["PAR_On"]; ok {
			st.On = asBool(v)
		}
		break
	}

	// Schedules
	schedByID := map[int]string{}
	for _, s := range schRows {
		if v, ok := s["CFG_Valid"]; ok && !asBool(v) {
			continue
		}
		name := strVal(s, "CFG_Name")
		if name == "" {
			continue
		}
		id := int(asFloat(s["id"]))
		schedByID[id] = name
		st.Schedules = append(st.Schedules, Schedule{
			ID:     id,
			Name:   name,
			Slug:   output.Slug(name),
			Type:   int(asFloat(s["CFG_Type"])),
			Season: int(asFloat(s["PAR_Season"])),
		})
	}
	sort.Slice(st.Schedules, func(i, j int) bool { return st.Schedules[i].ID < st.Schedules[j].ID })

	// Groups (heating / cooling / auto)
	grpSeason := map[int]string{}
	for _, g := range grpRows {
		name := strVal(g, "CFG_Name")
		if name == "" {
			continue
		}
		id := int(asFloat(g["id"]))
		active := "heating"
		if v, ok := g["RTU_SeasonRef"]; ok && int(asFloat(v)) == 1 {
			active = "cooling"
		}
		grpSeason[id] = active
		setting := "heat"
		switch int(asFloat(g["PAR_Season"])) {
		case 1:
			setting = "cool"
		case 2:
			setting = "auto"
		}
		st.Groups = append(st.Groups, Group{
			ID:            id,
			Name:          name,
			Slug:          output.Slug(name),
			SeasonSetting: setting,
			ActiveSeason:  active,
		})
	}
	sort.Slice(st.Groups, func(i, j int) bool { return st.Groups[i].ID < st.Groups[j].ID })

	// Macrozones
	for _, m := range mczRows {
		if v, ok := m["CFG_Valid"]; ok && !asBool(v) {
			continue
		}
		name := strVal(m, "CFG_Name")
		if name == "" {
			continue
		}
		st.Macrozones = append(st.Macrozones, Macrozone{
			ID:           int(asFloat(m["id"])),
			Name:         name,
			Slug:         output.Slug(name),
			HeatSetpoint: asFloat(m["PAR_SetTempH"]),
			CoolSetpoint: asFloat(m["PAR_SetTempC"]),
			SchedHeatOn:  asBool(m["PAR_SchedOnH"]),
			SchedCoolOn:  asBool(m["PAR_SchedOnC"]),
			EnergySave:   asBool(m["PAR_ES"]),
		})
	}
	sort.Slice(st.Macrozones, func(i, j int) bool { return st.Macrozones[i].ID < st.Macrozones[j].ID })

	// Zones (RMS)
	for _, r := range rmsRows {
		if v, ok := r["CFG_Valid"]; ok && !asBool(v) {
			continue
		}
		name := strVal(r, "CFG_Name")
		if name == "" {
			continue
		}
		id := int(asFloat(r["id"]))
		grpID := int(asFloat(r["CFG_IdxGRP"]))
		season := grpSeason[grpID]
		if season == "" {
			season = "heating"
		}
		z := Zone{
			ID:             id,
			Name:           name,
			Slug:           output.Slug(name),
			GroupID:        grpID,
			Season:         season,
			Active:         asBool(r["RTU_ThermOnBool"]) || asFloat(r["RTU_ThermOn"]) > 0,
			SchedHeatOn:    asBool(r["PAR_SchedOnH"]),
			SchedCoolOn:    asBool(r["PAR_SchedOnC"]),
			SchedHeatID:    int(asFloat(r["PAR_IdxSCH_H"])),
			SchedCoolID:    int(asFloat(r["PAR_IdxSCH_C"])),
			EnergySave:     asBool(r["PAR_ES"]),
			HRVOn:          asBool(r["PAR_HrvOn"]),
			HumidityCtrlOn: asBool(r["PAR_HumOn"]),
		}
		if v, ok := r["PAR_State"]; ok {
			on := asFloat(v) != 0
			z.On = &on
		} else if v, ok := r["PAR_On"]; ok {
			on := asBool(v)
			z.On = &on
		}
		// Current room air temp (fallback to operative temp)
		if v, ok := r["RTU_AirTemp"]; ok && asFloat(v) > -100 {
			f := asFloat(v)
			z.Temperature = &f
		} else if v, ok := r["RTU_OpTemp"]; ok && asFloat(v) > -100 {
			f := asFloat(v)
			z.Temperature = &f
		}
		if v, ok := r["PAR_SetTempH"]; ok && asFloat(v) > -100 {
			f := asFloat(v)
			z.HeatSetpoint = &f
		}
		if v, ok := r["PAR_SetTempC"]; ok && asFloat(v) > -100 {
			f := asFloat(v)
			z.CoolSetpoint = &f
		}
		if v, ok := r["RTU_SetTemp"]; ok && asFloat(v) > 0 {
			f := asFloat(v)
			z.Setpoint = &f
		} else if season == "cooling" && z.CoolSetpoint != nil {
			z.Setpoint = z.CoolSetpoint
		} else if z.HeatSetpoint != nil {
			z.Setpoint = z.HeatSetpoint
		}
		if v, ok := r["RTU_Hum"]; ok && asFloat(v) > 0 {
			f := asFloat(v)
			z.Humidity = &f
		}
		schedID := z.SchedHeatID
		if season == "cooling" {
			schedID = z.SchedCoolID
		}
		if sn, ok := schedByID[schedID]; ok {
			z.ScheduleName = sn
		}
		st.Zones = append(st.Zones, z)
	}
	sort.Slice(st.Zones, func(i, j int) bool { return st.Zones[i].Slug < st.Zones[j].Slug })
	st.ZoneCount = len(st.Zones)

	// Persist lightweight cache for autocomplete & hctl inventory
	cache := CacheData{
		Schedules:  st.Schedules,
		Macrozones: st.Macrozones,
		Groups:     st.Groups,
	}
	for _, z := range st.Zones {
		cache.Zones = append(cache.Zones, Zone{ID: z.ID, Name: z.Name, Slug: z.Slug, GroupID: z.GroupID, Season: z.Season})
	}
	_ = config.SaveCacheJSON(cacheFile, cache)
	return st, nil
}

func (c *Client) FetchEquipment(ctx context.Context) ([]EquipmentItem, error) {
	if err := c.ensureBearer(ctx); err != nil {
		return nil, err
	}
	var (
		atuRows, fncRows, enrRows, tnkRows []map[string]any
		wg                                 sync.WaitGroup
	)
	wg.Add(4)
	go func() { defer wg.Done(); atuRows, _ = c.getTable(ctx, "ATU") }()
	go func() { defer wg.Done(); fncRows, _ = c.getTable(ctx, "FNC") }()
	go func() { defer wg.Done(); enrRows, _ = c.getTable(ctx, "ENR") }()
	go func() { defer wg.Done(); tnkRows, _ = c.getTable(ctx, "TNK") }()
	wg.Wait()

	var items []EquipmentItem
	add := func(kind string, rows []map[string]any, tempKeys []string) {
		for _, r := range rows {
			if len(r) <= 2 {
				continue
			}
			if v, ok := r["CFG_Valid"]; ok && !asBool(v) {
				continue
			}
			name := strVal(r, "CFG_Name")
			if name == "" {
				continue
			}
			it := EquipmentItem{
				Kind: kind,
				ID:   int(asFloat(r["id"])),
				Name: name,
				Slug: output.Slug(name),
				On:   asBool(r["PAR_On"]) || asBool(r["RTU_On"]) || asBool(r["RTU_HrvOn"]) || asBool(r["RTU_NtdOn"]) || asFloat(r["RTT_State"]) > 0,
			}
			for _, tk := range tempKeys {
				if v, ok := r[tk]; ok && asFloat(v) > -100 {
					f := asFloat(v)
					it.Temp = &f
					break
				}
			}
			items = append(items, it)
		}
	}
	add("atu", atuRows, []string{"RTU_TempAirIn", "RTT_Temp1"})
	add("fancoil", fncRows, []string{"RTU_Temp", "RTU_AirTemp"})
	add("energy_source", enrRows, []string{"RTU_Temp", "RTT_TempOut"})
	add("tank", tnkRows, []string{"RTU_Temp", "RTT_Temp"})
	return items, nil
}

func strVal(m map[string]any, key string) string {
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func asBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case float64:
		return t != 0
	case int:
		return t != 0
	case string:
		return strings.EqualFold(t, "true") || t == "1"
	default:
		return false
	}
}

func asFloat(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case int:
		return float64(t)
	case bool:
		if t {
			return 1
		}
		return 0
	case string:
		f, _ := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return f
	default:
		return 0
	}
}

// Discover scans the local IPv4 /24 subnet concurrently to locate a Messana mBox.
func Discover(ctx context.Context) (string, error) {
	prefix := config.LocalSubnetPrefix()
	if prefix == "" {
		return "", errors.New("no active IPv4 LAN interface found")
	}
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()

	probeClient := &http.Client{
		Timeout: 600 * time.Millisecond,
		Transport: &http.Transport{
			DisableKeepAlives: true,
		},
	}
	foundCh := make(chan string, 1)
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)

	for i := 1; i <= 254; i++ {
		ip := fmt.Sprintf("%s.%d", prefix, i)
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if dctx.Err() != nil {
				return
			}
			req, err := http.NewRequestWithContext(dctx, http.MethodGet, "http://"+ip+"/", nil)
			if err != nil {
				return
			}
			resp, err := probeClient.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
			if strings.Contains(string(body), "<title>Messana</title>") {
				select {
				case foundCh <- ip:
					cancel()
				default:
				}
			}
		}(ip)
	}
	go func() {
		wg.Wait()
		close(foundCh)
	}()
	ip := <-foundCh
	cancel()
	wg.Wait()
	if ip != "" {
		return ip, nil
	}
	return "", errors.New("no Messana mBox found on local subnet")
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
	case "discover":
		ip, err := Discover(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]string{"host": ip})
		}
		fmt.Println(ip)
		return nil
	case "sync", "status", "zones", "list":
		return runStatus(ctx, asJSON)
	case "set", "temp":
		return runSetTemp(ctx, args[1:], asJSON)
	case "on", "off":
		return runPower(ctx, args[0] == "on", args[1:], asJSON)
	case "schedule", "schedules":
		return runSchedule(ctx, args[1:], asJSON)
	case "macrozones", "macrozone", "mcz":
		return runMacrozone(ctx, args[1:], asJSON)
	case "groups", "season":
		return runSeason(ctx, args[0], args[1:], asJSON)
	case "energy-save", "es":
		return runZoneFlag(ctx, "PAR_ES", "energy-save", args[1:], asJSON)
	case "hrv":
		return runZoneFlag(ctx, "PAR_HrvOn", "hrv", args[1:], asJSON)
	case "equipment":
		return runEquipment(ctx, asJSON)
	case "history", "graph", "stats":
		return runHistory(ctx, args[1:], asJSON)
	case "raw":
		return runRaw(ctx, args[1:])
	default:
		return fmt.Errorf("unknown messana command %q (run 'messana help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`messana — Messana mControl / mBox local HVAC CLI

Usage:
  messana login                                     Auto-discover mBox & connect (tries local default first)
  messana status [--json]                           Show system & all zones (temp, setpoint, humidity, schedule)
  messana set <zone|all> <temp|+N|-N> [--heat|--cool] [--keep-schedule]
  messana on|off <zone|all|system>                  Turn zone(s) or whole system on/off

  messana schedule list [--json]                    List named schedules
  messana schedule on|off <zone|all> [--heat|--cool] Enable/disable schedule on zone(s)
  messana schedule assign <zone|all> <sched> [--heat|--cool] Assign & enable a named schedule

  messana macrozones [--json]                       List macrozones (bathrooms, garage, ground, all)
  messana macrozone set <mcz> <temp> [--heat|--cool] Set macrozone target temp
  messana macrozone schedule on|off <mcz>           Enable/disable schedule on macrozone

  messana groups [--json]                           List season groups
  messana season <group|all> <heat|cool|auto>       Set group season mode
  messana energy-save <on|off> <zone|all>           Toggle energy saving on zone(s)
  messana hrv <on|off> <zone|all>                   Toggle HRV ventilation on zone(s)
  messana equipment [--json]                        Show ATUs, fan coils, heat pumps, boiler & buffer tank
  messana history [zone,...] [--range 6h|24h|7d|30d|90d] [--csv|--json] Query native mBox history, duty cycle & overshoot
  messana raw [table]                               Dump raw table JSON (RMS, MCU, GRP, SCH, MCZ, ATU, FNC, ENR, TNK)
`)
}

func runLogin(ctx context.Context, asJSON bool) error {
	cfg, _ := LoadConfig()
	if cfg.Host == "" {
		fmt.Fprintln(os.Stderr, "Scanning LAN for Messana mBox...")
		if ip, err := Discover(ctx); err == nil {
			cfg.Host = ip
			fmt.Fprintf(os.Stderr, "Found Messana mBox at %s\n", ip)
		}
	}
	host := cfg.Host
	if host == "" {
		var err error
		host, err = config.PromptLine("Messana mBox IP or URL", "")
		if err != nil {
			return err
		}
	}

	// Try Messana's documented local mBox default credentials first before prompting.
	if client, err := newClient(Config{Host: host, Username: "ADMIN", Password: "Messana"}); err == nil {
		if err := client.loginLocal(ctx, ""); err == nil {
			if st, serr := client.FetchStatus(ctx); serr == nil {
				if err := config.Save("messana", Config{
					Host:     host,
					Username: "ADMIN",
					Password: "Messana",
					Token:    client.getToken(),
				}); err != nil {
					return err
				}
				if asJSON {
					return output.PrintJSON(os.Stdout, st)
				}
				fmt.Printf("Connected to Messana %s at %s using local default (%d zones, %d schedules cached).\n", st.Name, host, st.ZoneCount, len(st.Schedules))
				return nil
			}
		}
	}

	var err error
	host, err = config.PromptLine("Messana mBox IP or URL", host)
	if err != nil {
		return err
	}
	defUser := cfg.Username
	if defUser == "" {
		defUser = "ADMIN"
	}
	user, err := config.PromptLine("Messana username", defUser)
	if err != nil {
		return err
	}
	rawPass, err := config.PromptPassword("Messana password (or op:// ref)")
	if err != nil {
		return err
	}
	resolvedPass, err := config.ResolveSecret(rawPass)
	if err != nil {
		return err
	}
	client, err := newClient(Config{Host: host, Username: user, Password: resolvedPass})
	if err != nil {
		return err
	}
	if err := client.loginLocal(ctx, ""); err != nil {
		return err
	}
	st, err := client.FetchStatus(ctx)
	if err != nil {
		return err
	}
	if err := config.Save("messana", Config{
		Host:     host,
		Username: user,
		Password: rawPass,
		Token:    client.getToken(),
	}); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	fmt.Printf("Connected to Messana %s (%d zones, %d schedules cached).\n", st.Name, st.ZoneCount, len(st.Schedules))
	return nil
}

func Sync(ctx context.Context) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	client, err := newClient(cfg)
	if err != nil {
		return err
	}
	_, err = client.FetchStatus(ctx)
	return err
}

func mustClient() (*Client, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return nil, err
	}
	return newClient(cfg)
}

func runStatus(ctx context.Context, asJSON bool) error {
	client, err := mustClient()
	if err != nil {
		return err
	}
	st, err := client.FetchStatus(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	sysState := "OFF"
	if st.On {
		sysState = "ON"
	}
	fmt.Printf("Messana %s — System: %s (°%s)\n\n", st.Name, sysState, st.TempUnit)
	rows := make([][]string, 0, len(st.Zones))
	for _, z := range st.Zones {
		state := "-"
		if z.On != nil {
			if *z.On {
				state = "ON"
				if z.Active {
					state = "ON*"
				}
			} else {
				state = "OFF"
			}
		}
		temp, sp, hum := "-", "-", "-"
		if z.Temperature != nil {
			temp = fmt.Sprintf("%.1f°%s", *z.Temperature, st.TempUnit)
		}
		if z.Setpoint != nil {
			sp = fmt.Sprintf("%.1f°%s", *z.Setpoint, st.TempUnit)
		}
		if z.Humidity != nil {
			hum = fmt.Sprintf("%.0f%%", *z.Humidity)
		}
		schedOn := z.SchedHeatOn
		if z.Season == "cooling" {
			schedOn = z.SchedCoolOn
		}
		sched := "off"
		if schedOn {
			if z.ScheduleName != "" {
				sched = "on (" + z.ScheduleName + ")"
			} else {
				sched = "on"
			}
		}
		rows = append(rows, []string{z.Slug, z.Name, state, temp, sp, hum, sched})
	}
	output.Table(os.Stdout, []string{"SLUG", "ZONE", "STATE", "TEMP", "SETPOINT", "HUM", "SCHEDULE"}, rows)
	return nil
}

func runRaw(ctx context.Context, args []string) error {
	table := "RMS"
	if len(args) > 0 {
		table = strings.ToUpper(args[0])
	}
	client, err := mustClient()
	if err != nil {
		return err
	}
	rows, err := client.getTable(ctx, table)
	if err != nil {
		return err
	}
	return output.PrintJSON(os.Stdout, rows)
}

func resolveZones(zones []Zone, query string) ([]Zone, error) {
	if id, err := strconv.Atoi(strings.TrimSpace(query)); err == nil {
		for _, z := range zones {
			if z.ID == id {
				return []Zone{z}, nil
			}
		}
		return nil, fmt.Errorf("no zone with id %d", id)
	}
	if strings.EqualFold(query, "all") {
		return zones, nil
	}
	qSlug := output.Slug(query)
	for _, z := range zones {
		if z.Slug == qSlug {
			return []Zone{z}, nil
		}
	}
	var matches []Zone
	for _, z := range zones {
		if output.MatchesQuery(query, z.Slug, z.Name) {
			matches = append(matches, z)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no Messana zone matching %q", query)
	}
	return matches, nil
}

func parseSeasonFlags(args []string) (pos []string, forceHeat, forceCool, keepSched bool) {
	for _, a := range args {
		switch a {
		case "--heat":
			forceHeat = true
		case "--cool":
			forceCool = true
		case "--keep-schedule":
			keepSched = true
		default:
			pos = append(pos, a)
		}
	}
	return
}

func parseTempValue(input, sysUnit string) (val float64, rel bool, err error) {
	s := strings.TrimSpace(input)
	if s == "" {
		return 0, false, fmt.Errorf("invalid temperature %q", input)
	}
	explicitUnit := ""
	last := s[len(s)-1]
	if last == 'c' || last == 'C' {
		explicitUnit = "C"
		s = strings.TrimRight(s[:len(s)-1], "° ")
	} else if last == 'f' || last == 'F' {
		explicitUnit = "F"
		s = strings.TrimRight(s[:len(s)-1], "° ")
	} else {
		s = strings.TrimRight(s, "° ")
	}
	rel = strings.HasPrefix(s, "+") || strings.HasPrefix(s, "-")
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false, fmt.Errorf("invalid temperature %q", input)
	}
	su := strings.ToUpper(strings.TrimSpace(sysUnit))
	if su == "" {
		su = "F"
	}
	if explicitUnit != "" && explicitUnit != su {
		if rel {
			if explicitUnit == "C" && su == "F" {
				v = v * 9.0 / 5.0
			} else if explicitUnit == "F" && su == "C" {
				v = v * 5.0 / 9.0
			}
		} else {
			if explicitUnit == "C" && su == "F" {
				v = v*9.0/5.0 + 32.0
			} else if explicitUnit == "F" && su == "C" {
				v = (v - 32.0) * 5.0 / 9.0
			}
		}
	}
	return v, rel, nil
}

func validateHVACRange(temp float64, sysUnit string) error {
	if strings.EqualFold(sysUnit, "C") {
		if temp < 5 || temp > 35 {
			return fmt.Errorf("target temperature %.1f°C out of safe HVAC range (5–35°C)", temp)
		}
		return nil
	}
	if temp < 40 || temp > 95 {
		return fmt.Errorf("target temperature %.1f°F out of safe HVAC range (40–95°F)", temp)
	}
	return nil
}

func runSetTemp(ctx context.Context, args []string, asJSON bool) error {
	pos, forceHeat, forceCool, keepSched := parseSeasonFlags(args)
	if len(pos) < 2 {
		return errors.New("usage: messana set <zone|all> <temp|+N|-N> [--heat|--cool] [--keep-schedule]")
	}
	client, err := mustClient()
	if err != nil {
		return err
	}
	st, err := client.FetchStatus(ctx)
	if err != nil {
		return err
	}
	zones, err := resolveZones(st.Zones, pos[0])
	if err != nil {
		return err
	}
	val, rel, err := parseTempValue(pos[1], st.TempUnit)
	if err != nil {
		return err
	}

	type res struct {
		Zone             string  `json:"zone"`
		ID               int     `json:"id"`
		Field            string  `json:"field"`
		Setpoint         float64 `json:"setpoint"`
		ScheduleDisabled bool    `json:"schedule_disabled,omitempty"`
	}
	var results []res
	for _, z := range zones {
		cooling := z.Season == "cooling"
		if forceHeat {
			cooling = false
		} else if forceCool {
			cooling = true
		}
		target := val
		if rel {
			baseSP := z.Setpoint
			if cooling && z.CoolSetpoint != nil {
				baseSP = z.CoolSetpoint
			} else if !cooling && z.HeatSetpoint != nil {
				baseSP = z.HeatSetpoint
			}
			if baseSP == nil {
				return fmt.Errorf("current setpoint unavailable for %s", z.Name)
			}
			target = *baseSP + val
		}
		if err := validateHVACRange(target, st.TempUnit); err != nil {
			return err
		}
		spField := "PAR_SetTempH"
		schedField := "PAR_SchedOnH"
		schedWasOn := z.SchedHeatOn
		if cooling {
			spField = "PAR_SetTempC"
			schedField = "PAR_SchedOnC"
			schedWasOn = z.SchedCoolOn
		}
		vals := map[string]any{spField: target}
		disabledSched := false
		if schedWasOn && !keepSched {
			// Turn off active schedule so the manual setpoint takes effect immediately.
			vals[schedField] = false
			disabledSched = true
		}
		if err := client.SetTableValues(ctx, "RMS", z.ID, vals); err != nil {
			return err
		}
		results = append(results, res{Zone: z.Slug, ID: z.ID, Field: spField, Setpoint: target, ScheduleDisabled: disabledSched})
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, results)
	}
	for _, r := range results {
		extra := ""
		if r.ScheduleDisabled {
			extra = " (schedule paused)"
		}
		fmt.Printf("%s -> %.1f°%s%s\n", r.Zone, r.Setpoint, st.TempUnit, extra)
	}
	return nil
}

func runPower(ctx context.Context, on bool, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: messana on|off <zone|all|system>")
	}
	client, err := mustClient()
	if err != nil {
		return err
	}
	if strings.EqualFold(args[0], "system") {
		if err := client.SetTableValues(ctx, "MCU", 0, map[string]any{"PAR_On": on}); err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"target": "system", "on": on})
		}
		fmt.Printf("Messana system -> %s\n", map[bool]string{true: "ON", false: "OFF"}[on])
		return nil
	}
	st, err := client.FetchStatus(ctx)
	if err != nil {
		return err
	}
	zones, err := resolveZones(st.Zones, args[0])
	if err != nil {
		return err
	}
	stateVal := 0
	if on {
		stateVal = 1
	}
	for _, z := range zones {
		if err := client.SetTableValues(ctx, "RMS", z.ID, map[string]any{"PAR_State": stateVal}); err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"zones": zones, "on": on})
	}
	for _, z := range zones {
		fmt.Printf("%s -> %s\n", z.Name, map[bool]string{true: "ON", false: "OFF"}[on])
	}
	return nil
}

func runSchedule(ctx context.Context, args []string, asJSON bool) error {
	pos, forceHeat, forceCool, _ := parseSeasonFlags(args)
	if len(pos) == 0 || pos[0] == "list" || pos[0] == "ls" {
		client, err := mustClient()
		if err != nil {
			return err
		}
		st, err := client.FetchStatus(ctx)
		if err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, st.Schedules)
		}
		rows := make([][]string, 0, len(st.Schedules))
		for _, s := range st.Schedules {
			rows = append(rows, []string{strconv.Itoa(s.ID), s.Slug, s.Name})
		}
		output.Table(os.Stdout, []string{"ID", "SLUG", "SCHEDULE"}, rows)
		return nil
	}

	action := strings.ToLower(pos[0])
	switch action {
	case "on", "off":
		if len(pos) < 2 {
			return fmt.Errorf("usage: messana schedule %s <zone|all> [--heat|--cool]", action)
		}
		client, err := mustClient()
		if err != nil {
			return err
		}
		st, err := client.FetchStatus(ctx)
		if err != nil {
			return err
		}
		zones, err := resolveZones(st.Zones, pos[1])
		if err != nil {
			return err
		}
		enable := action == "on"
		for _, z := range zones {
			vals := map[string]any{}
			if forceHeat {
				vals["PAR_SchedOnH"] = enable
			} else if forceCool {
				vals["PAR_SchedOnC"] = enable
			} else {
				vals["PAR_SchedOnH"] = enable
				vals["PAR_SchedOnC"] = enable
			}
			if err := client.SetTableValues(ctx, "RMS", z.ID, vals); err != nil {
				return err
			}
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"schedule": enable, "zones": zones})
		}
		for _, z := range zones {
			fmt.Printf("%s schedule -> %s\n", z.Slug, strings.ToUpper(action))
		}
		return nil

	case "assign", "set":
		if len(pos) < 3 {
			return errors.New("usage: messana schedule assign <zone|all> <schedule-slug> [--heat|--cool]")
		}
		client, err := mustClient()
		if err != nil {
			return err
		}
		st, err := client.FetchStatus(ctx)
		if err != nil {
			return err
		}
		zones, err := resolveZones(st.Zones, pos[1])
		if err != nil {
			return err
		}
		schedQuery := strings.Join(pos[2:], " ")
		schedSlug := output.Slug(schedQuery)
		var chosen *Schedule
		for i := range st.Schedules {
			s := &st.Schedules[i]
			if strconv.Itoa(s.ID) == schedQuery || (schedSlug != "" && s.Slug == schedSlug) {
				chosen = s
				break
			}
		}
		if chosen == nil {
			for i := range st.Schedules {
				s := &st.Schedules[i]
				if output.MatchesQuery(schedQuery, s.Slug, s.Name) {
					chosen = s
					break
				}
			}
		}
		if chosen == nil {
			return fmt.Errorf("no schedule matching %q (run 'messana schedule list')", schedQuery)
		}
		for _, z := range zones {
			vals := map[string]any{}
			if forceHeat {
				vals["PAR_IdxSCH_H"] = chosen.ID
				vals["PAR_SchedOnH"] = true
			} else if forceCool {
				vals["PAR_IdxSCH_C"] = chosen.ID
				vals["PAR_SchedOnC"] = true
			} else {
				vals["PAR_IdxSCH_H"] = chosen.ID
				vals["PAR_SchedOnH"] = true
				vals["PAR_IdxSCH_C"] = chosen.ID
				vals["PAR_SchedOnC"] = true
			}
			if err := client.SetTableValues(ctx, "RMS", z.ID, vals); err != nil {
				return err
			}
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"schedule": chosen, "zones": zones})
		}
		for _, z := range zones {
			fmt.Printf("%s -> schedule %q (enabled)\n", z.Slug, chosen.Name)
		}
		return nil

	default:
		return fmt.Errorf("unknown schedule action %q (use list, on, off, or assign)", action)
	}
}

func runMacrozone(ctx context.Context, args []string, asJSON bool) error {
	pos, forceHeat, forceCool, _ := parseSeasonFlags(args)
	client, err := mustClient()
	if err != nil {
		return err
	}
	st, err := client.FetchStatus(ctx)
	if err != nil {
		return err
	}
	if len(pos) == 0 || pos[0] == "list" || pos[0] == "ls" {
		if asJSON {
			return output.PrintJSON(os.Stdout, st.Macrozones)
		}
		rows := make([][]string, 0, len(st.Macrozones))
		for _, m := range st.Macrozones {
			rows = append(rows, []string{
				strconv.Itoa(m.ID), m.Slug, m.Name,
				fmt.Sprintf("%.1f°%s", m.HeatSetpoint, st.TempUnit),
				fmt.Sprintf("%.1f°%s", m.CoolSetpoint, st.TempUnit),
				fmt.Sprintf("H:%v C:%v", m.SchedHeatOn, m.SchedCoolOn),
			})
		}
		output.Table(os.Stdout, []string{"ID", "SLUG", "MACROZONE", "HEAT SP", "COOL SP", "SCHED"}, rows)
		return nil
	}

	findMCZ := func(q string) (*Macrozone, error) {
		qSlug := output.Slug(q)
		for i := range st.Macrozones {
			m := &st.Macrozones[i]
			if strconv.Itoa(m.ID) == q || (qSlug != "" && m.Slug == qSlug) {
				return m, nil
			}
		}
		for i := range st.Macrozones {
			m := &st.Macrozones[i]
			if output.MatchesQuery(q, m.Slug, m.Name) {
				return m, nil
			}
		}
		return nil, fmt.Errorf("no macrozone matching %q", q)
	}

	switch pos[0] {
	case "set":
		if len(pos) < 3 {
			return errors.New("usage: messana macrozone set <mcz> <temp> [--heat|--cool]")
		}
		m, err := findMCZ(pos[1])
		if err != nil {
			return err
		}
		temp, rel, err := parseTempValue(pos[2], st.TempUnit)
		if err != nil || rel {
			return fmt.Errorf("invalid temp %q", pos[2])
		}
		if err := validateHVACRange(temp, st.TempUnit); err != nil {
			return err
		}
		vals := map[string]any{}
		if forceCool {
			vals["PAR_SetTempC"] = temp
		} else if forceHeat {
			vals["PAR_SetTempH"] = temp
		} else {
			vals["PAR_SetTempH"] = temp
			vals["PAR_SetTempC"] = temp
		}
		if err := client.SetTableValues(ctx, "MCZ", m.ID, vals); err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"macrozone": m.Slug, "temp": temp})
		}
		fmt.Printf("macrozone %s -> %.1f°%s\n", m.Slug, temp, st.TempUnit)
		return nil

	case "schedule":
		if len(pos) < 3 || (pos[1] != "on" && pos[1] != "off") {
			return errors.New("usage: messana macrozone schedule <on|off> <mcz>")
		}
		m, err := findMCZ(pos[2])
		if err != nil {
			return err
		}
		on := pos[1] == "on"
		if err := client.SetTableValues(ctx, "MCZ", m.ID, map[string]any{"PAR_SchedOnH": on, "PAR_SchedOnC": on}); err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, map[string]any{"macrozone": m.Slug, "schedule": on})
		}
		fmt.Printf("macrozone %s schedule -> %s\n", m.Slug, strings.ToUpper(pos[1]))
		return nil

	default:
		return fmt.Errorf("unknown macrozone action %q (use list, set, or schedule)", pos[0])
	}
}

func runSeason(ctx context.Context, cmd string, args []string, asJSON bool) error {
	client, err := mustClient()
	if err != nil {
		return err
	}
	st, err := client.FetchStatus(ctx)
	if err != nil {
		return err
	}
	if cmd == "groups" || len(args) == 0 {
		if asJSON {
			return output.PrintJSON(os.Stdout, st.Groups)
		}
		rows := make([][]string, 0, len(st.Groups))
		for _, g := range st.Groups {
			rows = append(rows, []string{strconv.Itoa(g.ID), g.Slug, g.Name, g.SeasonSetting, g.ActiveSeason})
		}
		output.Table(os.Stdout, []string{"ID", "SLUG", "GROUP", "MODE", "ACTIVE"}, rows)
		return nil
	}
	if len(args) < 2 {
		return errors.New("usage: messana season <group|all> <heat|cool|auto>")
	}
	modeMap := map[string]int{"heat": 0, "heating": 0, "cool": 1, "cooling": 1, "auto": 2}
	modeVal, ok := modeMap[strings.ToLower(args[1])]
	if !ok {
		return fmt.Errorf("invalid season %q (use heat, cool, or auto)", args[1])
	}
	var targets []Group
	if strings.EqualFold(args[0], "all") {
		targets = st.Groups
	} else {
		gSlug := output.Slug(args[0])
		for _, g := range st.Groups {
			if strconv.Itoa(g.ID) == args[0] || (gSlug != "" && g.Slug == gSlug) {
				targets = append(targets, g)
			}
		}
		if len(targets) == 0 {
			for _, g := range st.Groups {
				if output.MatchesQuery(args[0], g.Slug, g.Name) {
					targets = append(targets, g)
				}
			}
		}
	}
	if len(targets) == 0 {
		return fmt.Errorf("no group matching %q", args[0])
	}
	for _, g := range targets {
		if err := client.SetTableValues(ctx, "GRP", g.ID, map[string]any{"PAR_Season": modeVal}); err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"groups": targets, "season": args[1]})
	}
	for _, g := range targets {
		fmt.Printf("%s season -> %s\n", g.Name, args[1])
	}
	return nil
}

func runZoneFlag(ctx context.Context, field, label string, args []string, asJSON bool) error {
	if len(args) < 2 || (args[0] != "on" && args[0] != "off") {
		return fmt.Errorf("usage: messana %s <on|off> <zone|all>", label)
	}
	on := args[0] == "on"
	client, err := mustClient()
	if err != nil {
		return err
	}
	st, err := client.FetchStatus(ctx)
	if err != nil {
		return err
	}
	zones, err := resolveZones(st.Zones, args[1])
	if err != nil {
		return err
	}
	var val any = on
	if field == "PAR_ES" {
		if on {
			val = 1
		} else {
			val = 0
		}
	}
	for _, z := range zones {
		if err := client.SetTableValues(ctx, "RMS", z.ID, map[string]any{field: val}); err != nil {
			return err
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{label: on, "zones": zones})
	}
	for _, z := range zones {
		fmt.Printf("%s %s -> %s\n", z.Slug, label, strings.ToUpper(args[0]))
	}
	return nil
}

func runEquipment(ctx context.Context, asJSON bool) error {
	client, err := mustClient()
	if err != nil {
		return err
	}
	items, err := client.FetchEquipment(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, items)
	}
	rows := make([][]string, 0, len(items))
	for _, it := range items {
		state := "OFF"
		if it.On {
			state = "ON"
		}
		temp := "-"
		if it.Temp != nil {
			temp = fmt.Sprintf("%.1f°F", *it.Temp)
		}
		rows = append(rows, []string{it.Kind, strconv.Itoa(it.ID), it.Name, state, temp})
	}
	output.Table(os.Stdout, []string{"KIND", "ID", "NAME", "STATE", "TEMP"}, rows)
	return nil
}

func runHistory(ctx context.Context, args []string, asJSON bool) error {
	rangeStr := "24h"
	asCSV := false
	var zones []string
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--range", "-r":
			if i+1 < len(args) {
				rangeStr = args[i+1]
				i++
			}
		case "--csv":
			asCSV = true
		default:
			for _, part := range strings.Split(args[i], ",") {
				if p := strings.TrimSpace(part); p != "" {
					zones = append(zones, p)
				}
			}
		}
	}
	if asCSV {
		return WriteHistoryCSV(ctx, os.Stdout, zones, rangeStr)
	}
	resp, err := QueryHistory(ctx, zones, rangeStr, 220)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, resp)
	}
	if len(resp.Summary) == 0 {
		fmt.Println("No Messana history found for this range.")
		return nil
	}
	list := resp.Summary
	if len(zones) > 0 {
		list = resp.Series
	}
	rows := make([][]string, 0, len(list))
	for _, z := range list {
		hum := "-"
		if z.AvgHumidity != nil {
			hum = fmt.Sprintf("%.0f%%", *z.AvgHumidity)
		}
		rows = append(rows, []string{
			z.Slug,
			fmt.Sprintf("%.1f°", z.CurTemp),
			fmt.Sprintf("%.1f / %.1f / %.1f°", z.MinTemp, z.AvgTemp, z.MaxTemp),
			fmt.Sprintf("%+.1f°", z.AvgDelta),
			fmt.Sprintf("%.0f%% (%.1fh)", z.DutyPct, z.ActiveHours),
			hum,
		})
	}
	fmt.Printf("Messana mBox history (%s · DBs: %s)\n", resp.Range, strings.Join(resp.Databases, ", "))
	output.Table(os.Stdout, []string{"ZONE", "NOW", "MIN / AVG / MAX", "AVG Δ SP", "DUTY", "HUM"}, rows)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Auto-discover mBox & sign in"},
			{Value: "discover", Desc: "Find Messana mBox IP on LAN"},
			{Value: "status", Desc: "Show system & all zone temps/schedules"},
			{Value: "set", Desc: "Set zone target temperature"},
			{Value: "on", Desc: "Turn zone or system on"},
			{Value: "off", Desc: "Turn zone or system off"},
			{Value: "schedule", Desc: "List, enable, disable, or assign schedules"},
			{Value: "macrozone", Desc: "Control macrozones (bathrooms, garage, ground)"},
			{Value: "groups", Desc: "List season groups"},
			{Value: "season", Desc: "Set group season (heat/cool/auto)"},
			{Value: "energy-save", Desc: "Toggle energy saving on zone(s)"},
			{Value: "hrv", Desc: "Toggle HRV ventilation on zone(s)"},
			{Value: "equipment", Desc: "Show ATUs, fan coils, heat pumps & boiler"},
			{Value: "history", Desc: "Analyze recorded Messana temps, duty cycle & overshoot"},
		})
		return
	}

	cache, _ := LoadCache()
	zoneCands := []complete.Candidate{{Value: "all", Desc: "All zones"}}
	for _, z := range cache.Zones {
		zoneCands = append(zoneCands, complete.Candidate{Value: z.Slug, Desc: fmt.Sprintf("%s (id=%d)", z.Name, z.ID)})
	}
	schedCands := make([]complete.Candidate, 0, len(cache.Schedules))
	for _, s := range cache.Schedules {
		schedCands = append(schedCands, complete.Candidate{Value: s.Slug, Desc: s.Name})
	}
	mczCands := make([]complete.Candidate, 0, len(cache.Macrozones))
	for _, m := range cache.Macrozones {
		mczCands = append(mczCands, complete.Candidate{Value: m.Slug, Desc: m.Name})
	}
	grpCands := []complete.Candidate{{Value: "all", Desc: "All groups"}}
	for _, g := range cache.Groups {
		grpCands = append(grpCands, complete.Candidate{Value: g.Slug, Desc: g.Name})
	}

	switch args[0] {
	case "set", "temp":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, zoneCands)
		}
	case "on", "off":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, append([]complete.Candidate{{Value: "system", Desc: "Whole Messana system"}}, zoneCands...))
		}
	case "schedule", "schedules":
		switch len(args) {
		case 2:
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "list", Desc: "List named schedules"},
				{Value: "on", Desc: "Enable schedule on zone(s)"},
				{Value: "off", Desc: "Disable schedule on zone(s)"},
				{Value: "assign", Desc: "Assign & enable named schedule"},
			})
		case 3:
			if args[1] != "list" {
				complete.Print(os.Stdout, prefix, zoneCands)
			}
		case 4:
			if args[1] == "assign" || args[1] == "set" {
				complete.Print(os.Stdout, prefix, schedCands)
			}
		}
	case "macrozone", "macrozones", "mcz":
		switch len(args) {
		case 2:
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "list", Desc: "List macrozones"},
				{Value: "set", Desc: "Set macrozone target temp"},
				{Value: "schedule", Desc: "Enable/disable macrozone schedule"},
			})
		case 3:
			if args[1] == "set" {
				complete.Print(os.Stdout, prefix, mczCands)
			} else if args[1] == "schedule" {
				complete.Print(os.Stdout, prefix, []complete.Candidate{{Value: "on"}, {Value: "off"}})
			}
		case 4:
			if args[1] == "schedule" {
				complete.Print(os.Stdout, prefix, mczCands)
			}
		}
	case "season":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, grpCands)
		} else if len(args) == 3 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{{Value: "heat"}, {Value: "cool"}, {Value: "auto"}})
		}
	case "energy-save", "es", "hrv":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{{Value: "on"}, {Value: "off"}})
		} else if len(args) == 3 {
			complete.Print(os.Stdout, prefix, zoneCands)
		}
	}
}
