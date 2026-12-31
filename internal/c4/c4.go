package c4

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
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
	authURL        = "https://apis.control4.com/authentication/v1/rest"
	controllerAuth = "https://apis.control4.com/authentication/v1/rest/authorization"
	accountsURL    = "https://apis.control4.com/account/v3/rest/accounts"
	applicationKey = "78f6791373d61bea49fdb9fb8897f1f3af193f11"
	cacheFile      = "c4-items.json"
)

type Config struct {
	Host           string `json:"host"`
	Mode           string `json:"mode,omitempty"` // "soap" (local OS 2.x port 5020, no login) or "rest" (OS 3 HTTPS)
	ControllerName string `json:"controller_name,omitempty"`
	Username       string `json:"username,omitempty"`
	Password       string `json:"password,omitempty"` // supports op://
	DirectorToken  string `json:"director_token,omitempty"`
	TokenExpiresAt string `json:"token_expires_at,omitempty"`
}

type Item struct {
	ID         int      `json:"id"`
	Slug       string   `json:"slug"`
	Name       string   `json:"name"`
	Type       int      `json:"type"`
	TypeName   string   `json:"type_name,omitempty"`
	RoomID     int      `json:"room_id,omitempty"`
	RoomName   string   `json:"room_name,omitempty"`
	RoomSlug   string   `json:"room_slug,omitempty"`
	Categories []string `json:"categories,omitempty"`
	Control    string   `json:"control,omitempty"`
}

type Cache struct {
	Host  string `json:"host,omitempty"`
	Mode  string `json:"mode,omitempty"`
	Rooms []Item `json:"rooms,omitempty"`
	Items []Item `json:"items,omitempty"`
}

type Variable struct {
	VarName string `json:"varName"`
	Value   any    `json:"value"`
}

func IsConfigured() bool {
	return config.Exists("c4")
}

func LoadConfig() (Config, error) {
	var cfg Config
	_ = config.Load("c4", &cfg)
	cfg.Host = config.EnvOr("C4_HOST", cfg.Host)
	cfg.Username = config.EnvOr("C4_USERNAME", cfg.Username)
	cfg.Password = config.EnvOr("C4_PASSWORD", cfg.Password)
	var err error
	if cfg.Password, err = config.ResolveSecret(cfg.Password); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func LoadCache() (Cache, error) {
	var c Cache
	err := config.LoadCacheJSON(cacheFile, &c)
	return c, err
}

// Discover scans the local /24 subnet for a Control4 Director (port 5020 + TLS cert O=Control4 on :443).
func Discover(ctx context.Context) (string, string, error) {
	prefix := config.LocalSubnetPrefix()
	if prefix == "" {
		return "", "", errors.New("could not determine local IPv4 subnet")
	}
	var foundHost, foundCN string
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 64)
	for i := 1; i <= 254; i++ {
		ip := fmt.Sprintf("%s.%d", prefix, i)
		wg.Add(1)
		sem <- struct{}{}
		go func(addr string) {
			defer wg.Done()
			defer func() { <-sem }()
			d := net.Dialer{Timeout: 350 * time.Millisecond}
			conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(addr, "5020"))
			if err != nil {
				return
			}
			_ = conn.Close()
			cn := ""
			if tconn, err := tls.DialWithDialer(&net.Dialer{Timeout: 800 * time.Millisecond}, "tcp", net.JoinHostPort(addr, "443"), &tls.Config{InsecureSkipVerify: true}); err == nil {
				certs := tconn.ConnectionState().PeerCertificates
				if len(certs) > 0 {
					cn = certs[0].Subject.CommonName
				}
				_ = tconn.Close()
			}
			mu.Lock()
			if foundHost == "" {
				foundHost = addr
				foundCN = cn
			}
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	if foundHost == "" {
		return "", "", errors.New("no Control4 Director found on local subnet")
	}
	return foundHost, foundCN, nil
}

// --- Local C4SOAP (port 5020, OS 2.x, zero auth) ---

func soapCall(ctx context.Context, host, payload string) ([]byte, error) {
	d := net.Dialer{Timeout: 4 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "5020"))
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err := conn.Write(append([]byte(payload), 0)); err != nil {
		return nil, err
	}
	r := bufio.NewReaderSize(conn, 64*1024)
	resp, err := r.ReadBytes(0)
	if err != nil && len(resp) == 0 {
		return nil, err
	}
	return bytes.TrimSuffix(resp, []byte{0}), nil
}

func probeLocalSOAP(ctx context.Context, host string) (string, bool) {
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	b, err := soapCall(pctx, host, `<c4soap name="GetVersionInfo" async="False"><param name="id" type="number">0</param></c4soap>`)
	if err != nil || !bytes.Contains(b, []byte(`result="1"`)) || bytes.Contains(b, []byte("<fault>")) {
		return "", false
	}
	var env struct {
		Versions []struct {
			Name    string `xml:"name,attr"`
			Version string `xml:"version,attr"`
		} `xml:"versions>version"`
	}
	_ = xml.Unmarshal(b, &env)
	ver := "OS 2.x"
	if len(env.Versions) > 0 && env.Versions[0].Version != "" {
		ver = env.Versions[0].Version
	}
	return ver, true
}

type xmlItem struct {
	ID       int       `xml:"id"`
	Name     string    `xml:"name"`
	Type     int       `xml:"type"`
	Control  string    `xml:"control"`
	Subitems []xmlItem `xml:"subitems>item"`
}

func fetchSOAPItems(ctx context.Context, host string) (Cache, error) {
	b, err := soapCall(ctx, host, `<c4soap name="GetItems" async="False"><param name="filter" type="number">0</param></c4soap>`)
	if err != nil {
		return Cache{}, err
	}
	var env struct {
		Items []xmlItem `xml:"systemitems>item"`
	}
	if err := xml.Unmarshal(b, &env); err != nil {
		return Cache{}, fmt.Errorf("parse Control4 XML: %w", err)
	}

	var rooms, items []Item
	var walk func(list []xmlItem, roomID int, roomName string)
	walk = func(list []xmlItem, roomID int, roomName string) {
		for _, it := range list {
			if it.Type == 8 {
				rooms = append(rooms, Item{
					ID:       it.ID,
					Slug:     output.Slug(it.Name),
					Name:     it.Name,
					Type:     8,
					TypeName: "room",
				})
				walk(it.Subitems, it.ID, it.Name)
				continue
			}
			if it.Type == 7 && it.Name != "" && roomName != "" {
				rslug := output.Slug(roomName)
				slug := output.Slug(it.Name)
				if rslug != "" && !strings.HasPrefix(slug, rslug+"-") {
					slug = rslug + "/" + slug
				}
				items = append(items, Item{
					ID:       it.ID,
					Slug:     slug,
					Name:     it.Name,
					Type:     it.Type,
					RoomID:   roomID,
					RoomName: roomName,
					RoomSlug: rslug,
					Control:  it.Control,
				})
			}
			if len(it.Subitems) > 0 {
				walk(it.Subitems, roomID, roomName)
			}
		}
	}
	walk(env.Items, 0, "")

	disambiguate(rooms)
	disambiguate(items)
	sort.Slice(rooms, func(i, j int) bool { return rooms[i].Slug < rooms[j].Slug })
	sort.Slice(items, func(i, j int) bool { return items[i].Slug < items[j].Slug })

	cache := Cache{Host: host, Mode: "soap", Rooms: rooms, Items: items}
	_ = config.SaveCacheJSON(cacheFile, cache)
	return cache, nil
}

func fetchSOAPVariables(ctx context.Context, host string, itemID int) ([]Variable, error) {
	b, err := soapCall(ctx, host, `<c4soap name="GetVariables" async="False"></c4soap>`)
	if err != nil {
		return nil, err
	}
	var env struct {
		Vars []struct {
			DeviceID int    `xml:"deviceid,attr"`
			Name     string `xml:"name,attr"`
			Value    string `xml:",chardata"`
		} `xml:"variables>variable"`
	}
	if err := xml.Unmarshal(b, &env); err != nil {
		return nil, err
	}
	var out []Variable
	for _, v := range env.Vars {
		if v.DeviceID == itemID {
			out = append(out, Variable{VarName: v.Name, Value: v.Value})
		}
	}
	return out, nil
}

func sendSOAPCommand(ctx context.Context, host string, itemID int, command string, params map[string]any) error {
	var pbuf strings.Builder
	for k, v := range params {
		typ := "STRING"
		valStr := fmt.Sprint(v)
		switch v.(type) {
		case int, int64:
			typ = "INT"
		case bool:
			typ = "BOOL"
		}
		fmt.Fprintf(&pbuf, `<param><name>%s</name><value type="%s"><static>%s</static></value></param>`,
			xmlEscape(k), typ, xmlEscape(valStr))
	}
	req := fmt.Sprintf(
		`<c4soap name="SendToDevice" async="False"><param name="iddevice" type="number">%d</param><param name="data" type="string"><devicecommand owneridtype="*" owneriditem="-1"><command>%s</command><params>%s</params></devicecommand></param></c4soap>`,
		itemID, xmlEscape(command), pbuf.String(),
	)
	b, err := soapCall(ctx, host, req)
	if err != nil {
		return err
	}
	if bytes.Contains(b, []byte("<fault>")) {
		return fmt.Errorf("Control4 command %s failed: %s", command, strings.TrimSpace(string(b)))
	}
	return nil
}

func xmlEscape(s string) string {
	var buf bytes.Buffer
	_ = xml.EscapeText(&buf, []byte(s))
	return buf.String()
}

// --- OS 3 HTTPS REST client (fallback when local port 5020 SOAP isn't available) ---

type client struct {
	cfg       Config
	cloudHTTP *http.Client
	localHTTP *http.Client
}

func newClient(cfg Config) *client {
	return &client{
		cfg:       cfg,
		cloudHTTP: &http.Client{Timeout: 15 * time.Second},
		localHTTP: &http.Client{
			Timeout: 12 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		},
	}
}

func (c *client) fetchDirectorToken(ctx context.Context) error {
	if c.cfg.Username == "" || c.cfg.Password == "" {
		return errors.New("Control4 credentials missing (run 'hctl c4 login')")
	}
	authPayload := map[string]any{
		"clientInfo": map[string]any{
			"device": map[string]any{
				"deviceName": "hctl",
				"deviceUUID": "0000000000000000",
				"make":       "hctl",
				"model":      "hctl",
				"os":         "Linux",
				"osVersion":  "1.0",
			},
			"userInfo": map[string]any{
				"applicationKey": applicationKey,
				"password":       c.cfg.Password,
				"userName":       c.cfg.Username,
			},
		},
	}
	ab, code, err := doJSON(ctx, c.cloudHTTP, http.MethodPost, authURL, "", authPayload)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("Control4 login failed (http %d): %s", code, strings.TrimSpace(string(ab)))
	}
	var authRes struct {
		AuthToken struct {
			Token string `json:"token"`
		} `json:"authToken"`
	}
	if err := json.Unmarshal(ab, &authRes); err != nil || authRes.AuthToken.Token == "" {
		return fmt.Errorf("Control4 auth token missing: %s", strings.TrimSpace(string(ab)))
	}
	acctToken := authRes.AuthToken.Token

	if c.cfg.ControllerName == "" {
		cb, code, err := doJSON(ctx, c.cloudHTTP, http.MethodGet, accountsURL, acctToken, nil)
		if err != nil {
			return err
		}
		if code < 200 || code >= 300 {
			return fmt.Errorf("Control4 accounts failed (http %d): %s", code, strings.TrimSpace(string(cb)))
		}
		var acctRes struct {
			Account struct {
				ControllerCommonName string `json:"controllerCommonName"`
			} `json:"account"`
		}
		if err := json.Unmarshal(cb, &acctRes); err != nil || acctRes.Account.ControllerCommonName == "" {
			return fmt.Errorf("Control4 controller common name missing: %s", strings.TrimSpace(string(cb)))
		}
		c.cfg.ControllerName = acctRes.Account.ControllerCommonName
	}

	dirPayload := map[string]any{
		"serviceInfo": map[string]any{
			"commonName": c.cfg.ControllerName,
			"services":   "director",
		},
	}
	db, code, err := doJSON(ctx, c.cloudHTTP, http.MethodPost, controllerAuth, acctToken, dirPayload)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("Control4 director auth failed (http %d): %s", code, strings.TrimSpace(string(db)))
	}
	var dirRes struct {
		AuthToken struct {
			Token        string `json:"token"`
			ValidSeconds int    `json:"validSeconds"`
		} `json:"authToken"`
	}
	if err := json.Unmarshal(db, &dirRes); err != nil || dirRes.AuthToken.Token == "" {
		return fmt.Errorf("Control4 director token missing: %s", strings.TrimSpace(string(db)))
	}
	validSec := dirRes.AuthToken.ValidSeconds
	if validSec <= 0 {
		validSec = 86400
	}
	c.cfg.DirectorToken = dirRes.AuthToken.Token
	c.cfg.TokenExpiresAt = time.Now().Add(time.Duration(validSec-300) * time.Second).UTC().Format(time.RFC3339)

	var stored Config
	_ = config.Load("c4", &stored)
	stored.Host = c.cfg.Host
	stored.Mode = "rest"
	stored.ControllerName = c.cfg.ControllerName
	stored.Username = c.cfg.Username
	if stored.Password == "" {
		stored.Password = c.cfg.Password
	}
	stored.DirectorToken = c.cfg.DirectorToken
	stored.TokenExpiresAt = c.cfg.TokenExpiresAt
	return config.Save("c4", stored)
}

func (c *client) ensureToken(ctx context.Context) error {
	if c.cfg.DirectorToken != "" && c.cfg.TokenExpiresAt != "" {
		if t, err := time.Parse(time.RFC3339, c.cfg.TokenExpiresAt); err == nil && time.Now().Before(t) {
			return nil
		}
	}
	return c.fetchDirectorToken(ctx)
}

func (c *client) directorReq(ctx context.Context, method, path string, payload any) ([]byte, error) {
	if c.cfg.Host == "" {
		return nil, errors.New("Control4 host not configured (run 'hctl c4 login')")
	}
	if err := c.ensureToken(ctx); err != nil {
		return nil, err
	}
	u := fmt.Sprintf("https://%s%s", c.cfg.Host, path)
	b, code, err := doJSON(ctx, c.localHTTP, method, u, c.cfg.DirectorToken, payload)
	if err != nil {
		return nil, err
	}
	if code == http.StatusUnauthorized {
		if err := c.fetchDirectorToken(ctx); err != nil {
			return nil, err
		}
		b, code, err = doJSON(ctx, c.localHTTP, method, u, c.cfg.DirectorToken, payload)
		if err != nil {
			return nil, err
		}
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("Control4 %s %s failed (http %d): %s", method, path, code, strings.TrimSpace(string(b)))
	}
	return b, nil
}

func doJSON(ctx context.Context, hc *http.Client, method, fullURL, bearer string, payload any) ([]byte, int, error) {
	var bodyReader io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, 0, err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return b, resp.StatusCode, err
}

func (c *client) fetchItems(ctx context.Context) (Cache, error) {
	if c.cfg.Mode == "soap" {
		return fetchSOAPItems(ctx, c.cfg.Host)
	}
	b, err := c.directorReq(ctx, http.MethodGet, "/api/v1/items", nil)
	if err != nil {
		return Cache{}, err
	}
	var raw []struct {
		ID         int      `json:"id"`
		Name       string   `json:"name"`
		Type       int      `json:"type"`
		TypeName   string   `json:"typeName"`
		RoomID     int      `json:"roomParentId"`
		RoomName   string   `json:"roomName"`
		Categories []string `json:"categories"`
		Control    string   `json:"control"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return Cache{}, err
	}

	roomNames := make(map[int]string)
	var rooms, items []Item
	for _, r := range raw {
		if r.Type == 8 || strings.EqualFold(r.TypeName, "room") {
			roomNames[r.ID] = r.Name
			rooms = append(rooms, Item{ID: r.ID, Slug: output.Slug(r.Name), Name: r.Name, Type: r.Type, TypeName: "room"})
		}
	}
	for _, r := range raw {
		if r.Type == 8 || strings.EqualFold(r.TypeName, "room") || r.Type <= 4 || r.Name == "" {
			continue
		}
		rn := r.RoomName
		if rn == "" && r.RoomID != 0 {
			rn = roomNames[r.RoomID]
		}
		rslug := output.Slug(rn)
		slug := output.Slug(r.Name)
		if rslug != "" && !strings.HasPrefix(slug, rslug+"-") {
			slug = rslug + "/" + slug
		}
		items = append(items, Item{
			ID: r.ID, Slug: slug, Name: r.Name, Type: r.Type, TypeName: r.TypeName,
			RoomID: r.RoomID, RoomName: rn, RoomSlug: rslug, Categories: r.Categories, Control: r.Control,
		})
	}
	disambiguate(rooms)
	disambiguate(items)
	sort.Slice(rooms, func(i, j int) bool { return rooms[i].Slug < rooms[j].Slug })
	sort.Slice(items, func(i, j int) bool { return items[i].Slug < items[j].Slug })

	cache := Cache{Host: c.cfg.Host, Mode: "rest", Rooms: rooms, Items: items}
	_ = config.SaveCacheJSON(cacheFile, cache)
	return cache, nil
}

func (c *client) getVariables(ctx context.Context, itemID int) ([]Variable, error) {
	if c.cfg.Mode == "soap" {
		return fetchSOAPVariables(ctx, c.cfg.Host, itemID)
	}
	b, err := c.directorReq(ctx, http.MethodGet, fmt.Sprintf("/api/v1/items/%d/variables", itemID), nil)
	if err != nil {
		return nil, err
	}
	var vars []Variable
	return vars, json.Unmarshal(b, &vars)
}

func (c *client) sendCommand(ctx context.Context, itemID int, cmd string, params map[string]any) error {
	if c.cfg.Mode == "soap" {
		return sendSOAPCommand(ctx, c.cfg.Host, itemID, cmd, params)
	}
	payload := map[string]any{"async": true, "command": cmd, "tParams": params}
	_, err := c.directorReq(ctx, http.MethodPost, fmt.Sprintf("/api/v1/items/%d/commands", itemID), payload)
	return err
}

func disambiguate(list []Item) {
	counts := make(map[string]int)
	for _, it := range list {
		counts[it.Slug]++
	}
	for i := range list {
		if counts[list[i].Slug] > 1 {
			list[i].Slug = fmt.Sprintf("%s-%d", list[i].Slug, list[i].ID)
		}
	}
}

func Sync(ctx context.Context) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	_, err = newClient(cfg).fetchItems(ctx)
	return err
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
	case "sync":
		return runSync(ctx, asJSON)
	case "rooms":
		return runRooms(ctx, asJSON)
	case "devices", "items", "ls", "list":
		return runDevices(ctx, args[1:], asJSON)
	case "status", "vars":
		return runStatus(ctx, args[1:], asJSON)
	case "room":
		return runRoomCmd(ctx, args[1:], asJSON)
	case "commands":
		return runCommands(ctx, args[1:], asJSON)
	case "cmd", "send":
		return runCmd(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown c4 command %q (run 'c4 help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`c4 — Control4 Director local CLI

Usage:
  c4 login                                 Auto-discover Director & connect (zero-login on OS 2.x)
  c4 sync                                  Refresh rooms & devices from local Director
  c4 rooms [--json]                        List Control4 rooms
  c4 devices [room|category] [--json]      List Control4 devices (TVs, AVRs, projectors, macros)
  c4 status <room|device> [--json]         Read live variables for a room or device
  c4 room <room> <off|play|pause|stop|mute|unmute|vol|source> [val]
  c4 commands <room|device> [--json]       List available commands (OS 3 REST)
  c4 cmd <room|device> <CMD> [k=v ...]     Send any Control4 command to an item
`)
}

func runLogin(ctx context.Context, asJSON bool) error {
	cfg, _ := LoadConfig()
	if cfg.Host == "" {
		fmt.Fprintln(os.Stderr, "Scanning LAN for Control4 Director...")
		if ip, cn, err := Discover(ctx); err == nil {
			fmt.Fprintf(os.Stderr, "Found Control4 Director at %s (%s)\n", ip, cn)
			cfg.Host = ip
			cfg.ControllerName = cn
		}
	}
	if cfg.Host == "" {
		var err error
		cfg.Host, err = config.PromptLine("Control4 Director IP", "")
		if err != nil || cfg.Host == "" {
			return errors.New("Control4 Director IP is required")
		}
	}

	// Try zero-auth local C4SOAP (port 5020, OS 2.x) first before prompting for cloud credentials!
	if ver, ok := probeLocalSOAP(ctx, cfg.Host); ok {
		cfg.Mode = "soap"
		if err := config.Save("c4", cfg); err != nil {
			return err
		}
		cache, err := fetchSOAPItems(ctx, cfg.Host)
		if err != nil {
			return err
		}
		if asJSON {
			return output.PrintJSON(os.Stdout, cache)
		}
		fmt.Printf("Connected to Control4 Director at %s (local C4SOAP %s, no login required): %d rooms, %d devices.\n",
			cfg.Host, ver, len(cache.Rooms), len(cache.Items))
		return nil
	}

	// OS 3 fallback: Control4 cloud account login to mint local Director Bearer JWT.
	host, err := config.PromptLine("Control4 Director IP", cfg.Host)
	if err != nil {
		return err
	}
	user, err := config.PromptLine("Control4 account email", cfg.Username)
	if err != nil {
		return err
	}
	passRaw, err := config.PromptPassword("Control4 password (or op:// ref)")
	if err != nil {
		return err
	}
	passResolved, err := config.ResolveSecret(passRaw)
	if err != nil {
		return err
	}

	_ = config.Save("c4", Config{Host: host, Mode: "rest", Username: user, Password: passRaw})
	cfg.Host = host
	cfg.Mode = "rest"
	cfg.Username = user
	cfg.Password = passResolved
	c := newClient(cfg)
	if err := c.fetchDirectorToken(ctx); err != nil {
		return err
	}
	cache, err := c.fetchItems(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, cache)
	}
	fmt.Printf("Connected to Control4 Director at %s (%s): %d rooms, %d devices.\n", cfg.Host, c.cfg.ControllerName, len(cache.Rooms), len(cache.Items))
	return nil
}

func loadOrFetch(ctx context.Context) (Cache, *client, error) {
	cfg, err := LoadConfig()
	if err != nil {
		return Cache{}, nil, err
	}
	if cfg.Host == "" {
		// Auto-discover & auto-connect if local C4SOAP is present on LAN.
		if ip, cn, derr := Discover(ctx); derr == nil {
			if _, ok := probeLocalSOAP(ctx, ip); ok {
				cfg.Host = ip
				cfg.ControllerName = cn
				cfg.Mode = "soap"
				_ = config.Save("c4", cfg)
			}
		}
	}
	c := newClient(cfg)
	if cache, err := LoadCache(); err == nil && (len(cache.Rooms) > 0 || len(cache.Items) > 0) {
		return cache, c, nil
	}
	cache, err := c.fetchItems(ctx)
	return cache, c, err
}

func runSync(ctx context.Context, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	if cfg.Host == "" {
		return runLogin(ctx, asJSON)
	}
	cache, err := newClient(cfg).fetchItems(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, cache)
	}
	fmt.Printf("Synced Control4 (%s): %d rooms, %d devices.\n", cache.Host, len(cache.Rooms), len(cache.Items))
	return nil
}

func runRooms(ctx context.Context, asJSON bool) error {
	cache, _, err := loadOrFetch(ctx)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, cache.Rooms)
	}
	rows := make([][]string, 0, len(cache.Rooms))
	for _, r := range cache.Rooms {
		rows = append(rows, []string{strconv.Itoa(r.ID), r.Slug, r.Name})
	}
	output.Table(os.Stdout, []string{"ID", "SLUG", "ROOM"}, rows)
	return nil
}

func runDevices(ctx context.Context, args []string, asJSON bool) error {
	cache, _, err := loadOrFetch(ctx)
	if err != nil {
		return err
	}
	filter := strings.ToLower(strings.Join(args, " "))
	var list []Item
	for _, it := range cache.Items {
		if filter == "" {
			list = append(list, it)
			continue
		}
		cats := strings.ToLower(strings.Join(it.Categories, ","))
		if output.MatchesQuery(filter, it.Slug, it.Name, it.RoomSlug, it.RoomName, it.Control, cats) {
			list = append(list, it)
		}
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, list)
	}
	rows := make([][]string, 0, len(list))
	for _, it := range list {
		rows = append(rows, []string{strconv.Itoa(it.ID), it.Slug, it.RoomName, it.Name})
	}
	output.Table(os.Stdout, []string{"ID", "SLUG", "ROOM", "NAME"}, rows)
	return nil
}

func resolveItem(list []Item, query string) (Item, error) {
	if id, err := strconv.Atoi(query); err == nil {
		for _, it := range list {
			if it.ID == id {
				return it, nil
			}
		}
	}
	qSlug := output.Slug(query)
	for _, it := range list {
		if it.Slug == qSlug || it.Slug == query {
			return it, nil
		}
	}
	var matches []Item
	for _, it := range list {
		if output.MatchesQuery(query, it.Slug, it.Name) {
			matches = append(matches, it)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		var slugs []string
		for _, m := range matches {
			slugs = append(slugs, m.Slug)
		}
		return Item{}, fmt.Errorf("ambiguous Control4 target %q: %s", query, strings.Join(slugs, ", "))
	}
	return Item{}, fmt.Errorf("no Control4 item matching %q", query)
}

func runStatus(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: c4 status <room|device>")
	}
	cache, c, err := loadOrFetch(ctx)
	if err != nil {
		return err
	}
	all := append(append([]Item{}, cache.Rooms...), cache.Items...)
	it, err := resolveItem(all, args[0])
	if err != nil {
		return err
	}
	vars, err := c.getVariables(ctx, it.ID)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"item": it, "variables": vars})
	}
	rows := make([][]string, 0, len(vars))
	for _, v := range vars {
		val := strings.TrimSpace(fmt.Sprint(v.Value))
		if val == "" {
			continue
		}
		rows = append(rows, []string{v.VarName, val})
	}
	output.Table(os.Stdout, []string{"VARIABLE", "VALUE"}, rows)
	return nil
}

func runRoomCmd(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: c4 room <room> <off|play|pause|stop|mute|unmute|vol|source> [val]")
	}
	cache, c, err := loadOrFetch(ctx)
	if err != nil {
		return err
	}
	room, err := resolveItem(cache.Rooms, args[0])
	if err != nil {
		return err
	}
	action := strings.ToLower(args[1])
	var cmd string
	params := map[string]any{}
	switch action {
	case "off":
		cmd = "ROOM_OFF"
	case "play":
		cmd = "PLAY"
	case "pause":
		cmd = "PAUSE"
	case "stop":
		cmd = "STOP"
	case "mute":
		cmd = "MUTE_ON"
	case "unmute":
		cmd = "MUTE_OFF"
	case "vol", "volume":
		if len(args) < 3 {
			return errors.New("usage: c4 room <room> vol <0-100|up|down>")
		}
		switch strings.ToLower(args[2]) {
		case "up", "+":
			cmd = "PULSE_VOL_UP"
		case "down", "-":
			cmd = "PULSE_VOL_DOWN"
		default:
			v, err := strconv.Atoi(strings.TrimSuffix(args[2], "%"))
			if err != nil {
				return fmt.Errorf("invalid volume %q", args[2])
			}
			cmd = "SET_VOLUME_LEVEL"
			params["LEVEL"] = v
		}
	case "source":
		if len(args) < 3 {
			return errors.New("usage: c4 room <room> source <device-slug-or-id>")
		}
		src, err := resolveItem(cache.Items, args[2])
		if err != nil {
			return err
		}
		cmd = "SELECT_VIDEO_DEVICE"
		params["deviceid"] = src.ID
	default:
		return fmt.Errorf("unknown room action %q", action)
	}

	if err := c.sendCommand(ctx, room.ID, cmd, params); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"room": room.Slug, "command": cmd, "params": params})
	}
	fmt.Printf("%s -> %s\n", room.Name, cmd)
	return nil
}

func runCommands(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 1 {
		return errors.New("usage: c4 commands <room|device>")
	}
	cache, c, err := loadOrFetch(ctx)
	if err != nil {
		return err
	}
	if c.cfg.Mode == "soap" {
		return errors.New("listing commands is only supported on OS 3 REST Directors; common room commands: ROOM_OFF, SELECT_VIDEO_DEVICE, SELECT_AUDIO_DEVICE, SET_VOLUME_LEVEL, MUTE_ON, MUTE_OFF, PLAY, PAUSE, STOP, ON, OFF")
	}
	all := append(append([]Item{}, cache.Rooms...), cache.Items...)
	it, err := resolveItem(all, args[0])
	if err != nil {
		return err
	}
	b, err := c.directorReq(ctx, http.MethodGet, fmt.Sprintf("/api/v1/items/%d/commands", it.ID), nil)
	if err != nil {
		return err
	}
	if asJSON {
		_, err = os.Stdout.Write(append(bytes.TrimSpace(b), '\n'))
		return err
	}
	var cmds []struct {
		Command     string `json:"command"`
		DisplayName string `json:"display"`
	}
	if err := json.Unmarshal(b, &cmds); err != nil {
		fmt.Println(string(b))
		return nil
	}
	rows := make([][]string, 0, len(cmds))
	for _, cm := range cmds {
		rows = append(rows, []string{cm.Command, cm.DisplayName})
	}
	output.Table(os.Stdout, []string{"COMMAND", "DISPLAY"}, rows)
	return nil
}

func runCmd(ctx context.Context, args []string, asJSON bool) error {
	if len(args) < 2 {
		return errors.New("usage: c4 cmd <room|device> <COMMAND> [key=value ...]")
	}
	cache, c, err := loadOrFetch(ctx)
	if err != nil {
		return err
	}
	all := append(append([]Item{}, cache.Rooms...), cache.Items...)
	it, err := resolveItem(all, args[0])
	if err != nil {
		return err
	}
	cmd := args[1]
	params := map[string]any{}
	for _, kv := range args[2:] {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			return fmt.Errorf("invalid param %q (expected key=value)", kv)
		}
		if n, err := strconv.Atoi(v); err == nil {
			params[k] = n
		} else if v == "true" || v == "false" {
			params[k] = v == "true"
		} else {
			params[k] = v
		}
	}
	if err := c.sendCommand(ctx, it.ID, cmd, params); err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, map[string]any{"target": it.Slug, "command": cmd, "params": params})
	}
	fmt.Printf("%s -> %s\n", it.Name, cmd)
	return nil
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Auto-discover & connect to Control4 Director"},
			{Value: "sync", Desc: "Refresh rooms & devices cache"},
			{Value: "rooms", Desc: "List rooms"},
			{Value: "devices", Desc: "List devices"},
			{Value: "status", Desc: "Read live variables for a room or device"},
			{Value: "room", Desc: "Control room AV (off/vol/mute/source/play/pause)"},
			{Value: "commands", Desc: "List commands for an item"},
			{Value: "cmd", Desc: "Send any command to an item"},
		})
		return
	}
	cache, _ := LoadCache()
	roomCands := make([]complete.Candidate, 0, len(cache.Rooms))
	for _, r := range cache.Rooms {
		roomCands = append(roomCands, complete.Candidate{Value: r.Slug, Desc: r.Name})
	}
	itemCands := make([]complete.Candidate, 0, len(cache.Rooms)+len(cache.Items))
	itemCands = append(itemCands, roomCands...)
	for _, it := range cache.Items {
		itemCands = append(itemCands, complete.Candidate{Value: it.Slug, Desc: it.Name})
	}
	switch args[0] {
	case "status", "vars", "commands", "cmd", "send":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, itemCands)
		}
	case "room":
		if len(args) == 2 {
			complete.Print(os.Stdout, prefix, roomCands)
		} else if len(args) == 3 {
			complete.Print(os.Stdout, prefix, []complete.Candidate{
				{Value: "off"}, {Value: "play"}, {Value: "pause"}, {Value: "stop"},
				{Value: "vol"}, {Value: "mute"}, {Value: "unmute"}, {Value: "source"},
			})
		}
	}
}
