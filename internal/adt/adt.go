package adt

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/complete"
	"github.com/dhh/hctl/internal/config"
	"github.com/dhh/hctl/internal/output"
)

const (
	defaultHost       = "https://portal.adtpulse.com"
	canadaHost        = "https://portal-ca.adtpulse.com"
	cacheFile         = "adt-cache.json"
	userAgent         = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"
	fingerprintLength = 2292
)

type SavedCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Path   string `json:"path,omitempty"`
	Domain string `json:"domain,omitempty"`
}

type Config struct {
	Host        string        `json:"host,omitempty"`
	Username    string        `json:"username"`
	Password    string        `json:"password"` // supports op://
	Fingerprint string        `json:"fingerprint"`
	SiteID      string        `json:"site_id,omitempty"`
	SiteName    string        `json:"site_name,omitempty"`
	APIVersion  string        `json:"api_version,omitempty"`
	Cookies     []SavedCookie `json:"cookies,omitempty"`
}

type Zone struct {
	ID     int    `json:"id"`
	Slug   string `json:"slug"`
	Name   string `json:"name"`
	Type   string `json:"type,omitempty"`   // doorWindow, motion, glass, smoke, co, flood
	State  string `json:"state"`            // OK, Open, Motion, Tamper, Alarm, Unknown
	Status string `json:"status,omitempty"` // Online, Low Battery, Trouble, etc.
}

type Status struct {
	SiteID        string `json:"site_id,omitempty"`
	SiteName      string `json:"site_name,omitempty"`
	GatewayOnline bool   `json:"gateway_online"`
	Alarm         string `json:"alarm"` // disarmed, stay, away, night, arming, disarming, unknown
	RawAlarm      string `json:"raw_alarm,omitempty"`
	Zones         []Zone `json:"zones,omitempty"`
	SAT           string `json:"-"`
}

type HistoryEvent struct {
	Time   string `json:"time"`
	Detail string `json:"detail"`
}

type Cache struct {
	SiteID   string `json:"site_id,omitempty"`
	SiteName string `json:"site_name,omitempty"`
	Alarm    string `json:"alarm,omitempty"`
	Zones    []Zone `json:"zones,omitempty"`
}

func IsConfigured() bool {
	if os.Getenv("ADT_USERNAME") != "" && os.Getenv("ADT_PASSWORD") != "" {
		return true
	}
	return config.Exists("adt")
}

func LoadConfig() (Config, error) {
	var cfg Config
	if err := config.LoadOptional("adt", &cfg); err != nil {
		return cfg, fmt.Errorf("load adt.json: %w", err)
	}
	cfg.Host = config.EnvOr("ADT_HOST", cfg.Host)
	cfg.Username = config.EnvOr("ADT_USERNAME", cfg.Username)
	cfg.Password = config.EnvOr("ADT_PASSWORD", cfg.Password)
	cfg.Fingerprint = config.EnvOr("ADT_FINGERPRINT", cfg.Fingerprint)
	if cfg.Host == "" {
		cfg.Host = defaultHost
	}
	cfg.Host = strings.TrimRight(cfg.Host, "/")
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

func generateFingerprint() string {
	const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	max := big.NewInt(int64(len(chars)))
	var sb strings.Builder
	sb.Grow(fingerprintLength)
	for i := 0; i < fingerprintLength; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			sb.WriteByte(chars[i%len(chars)])
			continue
		}
		sb.WriteByte(chars[n.Int64()])
	}
	return sb.String()
}

type mfaChallenge struct {
	PreAuthToken string
	Login        string
	SAT          string
	ProxyURI     string
	ClientType   string
}

type errMFARequired struct {
	Challenge mfaChallenge
}

func (e *errMFARequired) Error() string {
	return "ADT Pulse requires 2FA verification (run 'hctl adt login')"
}

type client struct {
	cfg  Config
	jar  *cookiejar.Jar
	http *http.Client
}

func newClient(cfg Config) (*client, error) {
	if cfg.Host == "" {
		cfg.Host = defaultHost
	}
	cfg.Host = strings.TrimRight(cfg.Host, "/")
	if cfg.Fingerprint == "" {
		cfg.Fingerprint = generateFingerprint()
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	if len(cfg.Cookies) > 0 {
		if u, err := url.Parse(cfg.Host + "/myhome/" + cfg.APIVersion + "/"); err == nil {
			var cookies []*http.Cookie
			for _, sc := range cfg.Cookies {
				cookies = append(cookies, &http.Cookie{Name: sc.Name, Value: sc.Value, Path: sc.Path, Domain: sc.Domain})
			}
			jar.SetCookies(u, cookies)
		}
	}
	return &client{
		cfg: cfg,
		jar: jar,
		http: &http.Client{
			Jar:     jar,
			Timeout: 30 * time.Second,
		},
	}, nil
}

func (c *client) saveSessionState() {
	var stored Config
	if config.Load("adt", &stored) != nil {
		return
	}
	stored.Host = c.cfg.Host
	stored.Fingerprint = c.cfg.Fingerprint
	if c.cfg.APIVersion != "" {
		stored.APIVersion = c.cfg.APIVersion
	}
	if c.cfg.SiteID != "" {
		stored.SiteID = c.cfg.SiteID
	}
	if c.cfg.SiteName != "" {
		stored.SiteName = c.cfg.SiteName
	}
	if u, err := url.Parse(c.cfg.Host + "/myhome/" + stored.APIVersion + "/"); err == nil {
		var saved []SavedCookie
		for _, ck := range c.jar.Cookies(u) {
			saved = append(saved, SavedCookie{Name: ck.Name, Value: ck.Value, Path: ck.Path, Domain: ck.Domain})
		}
		stored.Cookies = saved
	}
	_ = config.Save("adt", stored)
}

func (c *client) apiURL(uri string) string {
	if strings.HasPrefix(uri, "http://") || strings.HasPrefix(uri, "https://") {
		return uri
	}
	if strings.HasPrefix(uri, "/myhome/") {
		return c.cfg.Host + uri
	}
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	if c.cfg.APIVersion != "" {
		return c.cfg.Host + "/myhome/" + c.cfg.APIVersion + uri
	}
	return c.cfg.Host + "/myhome" + uri
}

func splitVersionedPath(rawURL string) (ver, uri string) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", rawURL
	}
	p := u.Path
	if idx := strings.Index(p, "/myhome/"); idx >= 0 {
		rest := p[idx+len("/myhome/"):]
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) == 2 && len(parts[0]) > 0 && parts[0][0] >= '0' && parts[0][0] <= '9' {
			uri = "/" + parts[1]
			if u.RawQuery != "" {
				uri += "?" + u.RawQuery
			}
			return parts[0], uri
		}
		uri = "/" + rest
		if u.RawQuery != "" {
			uri += "?" + u.RawQuery
		}
		return "", uri
	}
	return "", p
}

func isSignedOutURI(uri string) bool {
	return strings.HasPrefix(uri, "/access/signin.jsp") || strings.HasPrefix(uri, "/access/signout.jsp")
}

func (c *client) doReq(ctx context.Context, method, fullURL string, form url.Values, extraHeaders map[string]string) (int, string, string, error) {
	var bodyReader io.Reader
	if method == http.MethodPost && form != nil {
		bodyReader = strings.NewReader(form.Encode())
	} else if method == http.MethodGet && len(form) > 0 {
		sep := "?"
		if strings.Contains(fullURL, "?") {
			sep = "&"
		}
		fullURL += sep + form.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return 0, "", "", err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	if method == http.MethodPost && form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range extraHeaders {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, "", resp.Request.URL.String(), err
	}
	finalURL := resp.Request.URL.String()
	if ver, _ := splitVersionedPath(finalURL); ver != "" {
		c.cfg.APIVersion = ver
	}
	return resp.StatusCode, string(b), finalURL, nil
}

// login signs into ADT Pulse and returns the summary.jsp HTML body on success.
func (c *client) login(ctx context.Context) (string, error) {
	if c.cfg.Username == "" || c.cfg.Password == "" {
		return "", errors.New("ADT Pulse credentials not configured (run 'hctl adt login')")
	}
	// Reset cookies before fresh login so stale JSESSIONID doesn't bounce back to signin.jsp.
	jar, _ := cookiejar.New(nil)
	c.jar = jar
	c.http.Jar = jar

	// Discover current portal version prefix (e.g. 31.0.0-39).
	if _, _, _, err := c.doReq(ctx, http.MethodGet, c.cfg.Host+"/myhome/access/signin.jsp", nil, nil); err != nil {
		return "", fmt.Errorf("ADT Pulse connect failed: %w", err)
	}

	form := url.Values{
		"usernameForm": {c.cfg.Username},
		"passwordForm": {c.cfg.Password},
		"fingerprint":  {c.cfg.Fingerprint},
	}
	if c.cfg.SiteID != "" {
		form.Set("networkid", c.cfg.SiteID)
	}
	code, body, finalURL, err := c.doReq(ctx, http.MethodPost, c.apiURL("/access/signin.jsp"), form, nil)
	if err != nil {
		return "", fmt.Errorf("ADT Pulse login request failed: %w", err)
	}
	return c.handleLoginLanding(code, body, finalURL)
}

var (
	warnMsgRe      = regexp.MustCompile(`(?is)<div[^>]*id=["']warnMsgContents["'][^>]*>(.*?)</div>`)
	mfaPreAuthRe   = regexp.MustCompile(`xPreAuthToken:\s*['"]([^'"]+)['"]`)
	mfaLoginRe     = regexp.MustCompile(`xLogin:\s*['"]([^'"]+)['"]`)
	mfaSatRe       = regexp.MustCompile(`\bsat:\s*['"]([^'"]+)['"]`)
	mfaProxyURIRe  = regexp.MustCompile(`proxyServletUrl:\s*['"]([^'"]+)['"]`)
	mfaClientTypRe = regexp.MustCompile(`xClientType:\s*['"]([^'"]+)['"]`)
	tagRe          = regexp.MustCompile(`(?s)<[^>]+>`)
)

func stripTags(s string) string {
	s = tagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = strings.ReplaceAll(s, "\u00a0", " ")
	return strings.Join(strings.Fields(s), " ")
}

func parseMFAChallenge(page string) (mfaChallenge, bool) {
	pre := firstSubmatch(mfaPreAuthRe, page)
	login := firstSubmatch(mfaLoginRe, page)
	sat := firstSubmatch(mfaSatRe, page)
	if pre == "" || login == "" || sat == "" {
		return mfaChallenge{}, false
	}
	proxy := firstSubmatch(mfaProxyURIRe, page)
	if proxy == "" {
		proxy = "/nga/serv/RunRRAProxy"
	}
	ctype := firstSubmatch(mfaClientTypRe, page)
	if ctype == "" {
		ctype = "web"
	}
	return mfaChallenge{
		PreAuthToken: pre,
		Login:        login,
		SAT:          sat,
		ProxyURI:     proxy,
		ClientType:   ctype,
	}, true
}

func (c *client) handleLoginLanding(code int, body, finalURL string) (string, error) {
	if code >= 400 {
		return "", fmt.Errorf("ADT Pulse login failed (http %d)", code)
	}
	_, uri := splitVersionedPath(finalURL)
	if strings.HasPrefix(uri, "/summary/summary.jsp") {
		c.saveSessionState()
		return body, nil
	}
	if strings.HasPrefix(uri, "/mfa/mfaSignIn.jsp") {
		if ch, ok := parseMFAChallenge(body); ok {
			return "", &errMFARequired{Challenge: ch}
		}
		return "", errors.New("ADT Pulse requested MFA verification, but challenge parameters could not be parsed")
	}
	if m := warnMsgRe.FindStringSubmatch(body); len(m) > 1 {
		if msg := stripTags(m[1]); msg != "" {
			return "", fmt.Errorf("ADT Pulse login rejected: %s", msg)
		}
	}
	return "", fmt.Errorf("ADT Pulse login landed on unexpected page: %s", uri)
}

func (c *client) mfaQuery(ctx context.Context, ch mfaChallenge, method, href string, form url.Values, xToken string) (map[string]any, int, error) {
	q := "href=" + strings.ReplaceAll(url.QueryEscape(href), "%2F", "/") + "&sat=" + url.QueryEscape(ch.SAT)
	fullURL := c.apiURL(ch.ProxyURI) + "?" + q
	hdrs := map[string]string{
		"Accept":       "application/json",
		"X-format":     "json",
		"X-locale":     "en-US",
		"X-version":    "7.0",
		"X-clientType": ch.ClientType,
		"X-login":      ch.Login,
	}
	if xToken != "" {
		hdrs["X-token"] = xToken
	} else {
		hdrs["X-preAuthToken"] = ch.PreAuthToken
	}
	code, text, _, err := c.doReq(ctx, method, fullURL, form, hdrs)
	if err != nil {
		return nil, code, err
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		return nil, code, fmt.Errorf("ADT Pulse MFA %s returned non-JSON (http %d)", href, code)
	}
	return out, code, nil
}

type mfaOption struct {
	Value string
	Label string
}

func (c *client) mfaRequestOTP(ctx context.Context, ch mfaChallenge) ([]mfaOption, string, error) {
	state, code, err := c.mfaQuery(ctx, ch, http.MethodGet, "rest/icontrol/ui/client/multiFactorAuth", nil, "")
	if err != nil || code != http.StatusOK {
		return nil, "", fmt.Errorf("ADT Pulse MFA state failed (http %d): %w", code, err)
	}
	cmds, _ := state["commands"].(map[string]any)
	reqCmd, _ := cmds["requestOtpForRegisteredProperty"].(map[string]any)
	action, _ := reqCmd["action"].(string)
	if action == "" {
		return nil, "", errors.New("ADT Pulse did not offer MFA OTP request command")
	}
	var opts []mfaOption
	if params, ok := reqCmd["params"].(map[string]any); ok {
		if idParam, ok := params["id"].(map[string]any); ok {
			if rawOpts, ok := idParam["options"].([]any); ok {
				for _, ro := range rawOpts {
					if m, ok := ro.(map[string]any); ok {
						val, _ := m["value"].(string)
						lbl, _ := m["label"].(string)
						if lbl == "" {
							lbl = val
						}
						if val != "" {
							opts = append(opts, mfaOption{Value: val, Label: lbl})
						}
					}
				}
			}
		}
	}
	return opts, action, nil
}

func (c *client) mfaSendOTP(ctx context.Context, ch mfaChallenge, action, methodID string) error {
	res, code, err := c.mfaQuery(ctx, ch, http.MethodPost, action, url.Values{"id": {methodID}}, "")
	if err != nil {
		return err
	}
	if code != http.StatusOK || fmt.Sprint(res["detail"]) != "OK" {
		return fmt.Errorf("ADT Pulse refused to send MFA code (http %d)", code)
	}
	return nil
}

func (c *client) mfaValidateAndTrust(ctx context.Context, ch mfaChallenge, otp, deviceName string) (string, error) {
	state, code, err := c.mfaQuery(ctx, ch, http.MethodGet, "rest/icontrol/ui/client/multiFactorAuth", nil, "")
	if err != nil || code != http.StatusOK {
		return "", fmt.Errorf("ADT Pulse MFA validate state failed (http %d): %w", code, err)
	}
	cmds, _ := state["commands"].(map[string]any)
	valCmd, _ := cmds["validateOtp"].(map[string]any)
	action, _ := valCmd["action"].(string)
	if action == "" {
		return "", errors.New("ADT Pulse did not offer validateOtp command")
	}
	res, code, err := c.mfaQuery(ctx, ch, http.MethodPost, action, url.Values{"otp": {strings.TrimSpace(otp)}}, "")
	if err != nil {
		return "", err
	}
	xToken, _ := res["detail"].(string)
	if code != http.StatusOK || !strings.Contains(xToken, "sig=") {
		return "", errors.New("ADT Pulse rejected the 2FA verification code")
	}

	// Best-effort register this device as trusted so future logins skip MFA.
	if idx := strings.LastIndex(action, "/"); idx > 0 {
		trustHref := action[:idx] + "/addTrustedDevice"
		if len(deviceName) > 25 {
			deviceName = deviceName[:25]
		}
		if deviceName == "" {
			deviceName = "hctl"
		}
		for _, candidate := range []string{deviceName, deviceName + "-" + config.NewUUID()[:4]} {
			_, tcode, terr := c.mfaQuery(ctx, ch, http.MethodPost, trustHref, url.Values{"name": {url.QueryEscape(candidate)}}, xToken)
			if terr == nil && tcode == http.StatusConflict {
				continue
			}
			break
		}
	}

	pcode, body, finalURL, err := c.doReq(ctx, http.MethodGet, c.apiURL("/access/PostSigninProcessServ"), nil, nil)
	if err != nil {
		return "", err
	}
	return c.handleLoginLanding(pcode, body, finalURL)
}

// fetchAuthed fetches a portal URI, re-logging in transparently if the session expired.
func (c *client) fetchAuthed(ctx context.Context, method, uri string, form url.Values, extraHeaders map[string]string) (int, string, string, error) {
	if c.cfg.APIVersion == "" || len(c.cfg.Cookies) == 0 {
		if _, err := c.login(ctx); err != nil {
			return 0, "", "", err
		}
	}
	code, body, finalURL, err := c.doReq(ctx, method, c.apiURL(uri), form, extraHeaders)
	if err != nil {
		return code, body, finalURL, err
	}
	_, landed := splitVersionedPath(finalURL)
	if isSignedOutURI(landed) || strings.HasPrefix(landed, "/mfa/") {
		if _, err := c.login(ctx); err != nil {
			return 0, "", "", err
		}
		code, body, finalURL, err = c.doReq(ctx, method, c.apiURL(uri), form, extraHeaders)
		if err != nil {
			return code, body, finalURL, err
		}
		_, landed = splitVersionedPath(finalURL)
		if isSignedOutURI(landed) {
			return code, body, finalURL, errors.New("ADT Pulse session expired immediately after re-login")
		}
	}
	c.saveSessionState()
	return code, body, finalURL, nil
}

// --- HTML parsers (stdlib-only, matched against live ADT Pulse 31.x markup) ---

var (
	signoutNetRe   = regexp.MustCompile(`networkid=([^&"']+)`)
	siteNameRe     = regexp.MustCompile(`(?is)<div[^>]*id=["']p_siteName["'][^>]*>(.*?)</div>|<span[^>]*id=["']p_siteName["'][^>]*>(.*?)</span>`)
	orbOfflineRe   = regexp.MustCompile(`(?is)<canvas[^>]*id=["']ic_orb["'][^>]*orb=["']([^"']+)["']`)
	alarmBoldRe    = regexp.MustCompile(`(?is)<span[^>]*class=["'][^"']*p_boldNormalTextLarge[^"']*["'][^>]*>(.*?)</span>`)
	orbStatusRe    = regexp.MustCompile(`(?is)<span[^>]*id=["']spanOrbStatusText["'][^>]*>(.*?)</span>`)
	satButtonRe    = regexp.MustCompile(`(?is)<input[^>]*id=["']security_button_0["'][^>]*onclick=["'][^"']*sat=([a-zA-Z0-9-]+)`)
	satAnyRe       = regexp.MustCompile(`sat=([a-zA-Z0-9-]+)`)
	listRowRe      = regexp.MustCompile(`(?is)<tr[^>]*class=["'][^"']*p_listRow[^"']*["'][^>]*>(.*?)</tr>`)
	tdRe           = regexp.MustCompile(`(?is)<td[^>]*>(.*?)</td>`)
	anchorRe       = regexp.MustCompile(`(?is)<a[^>]*>(.*?)</a>`)
	zoneNumRe      = regexp.MustCompile(`(?i)\bZone\s+(\d+)\b`)
	devStatIconRe  = regexp.MustCompile(`(?is)<canvas[^>]*icon=["']devStat([^"']+)["']`)
	canvasTitleRe  = regexp.MustCompile(`(?is)<canvas[^>]*title=["']([^"']+)["']`)
	armWrapperRe   = regexp.MustCompile(`(?is)<div[^>]*class=["'][^"']*p_armDisarmWrapper[^"']*["'][^>]*>(.*)`)
	armMsgRe       = regexp.MustCompile(`(?is)<div[^>]*id=["']armDisarmMsg["'][^>]*>(.*?)</div>`)
	doSubmitRe     = regexp.MustCompile(`doSubmit\(\s*'([^']+)'`)
	orbErrorDivRe  = regexp.MustCompile(`(?is)<div[^>]*id=["']__error_div__["'][^>]*>(.*?)</div>`)
	orbErrorBodyRe = regexp.MustCompile(`(?s)^\s*(\d+),(?:[\d.]+_)?(.*?)\s*$`)
	histTableRe    = regexp.MustCompile(`(?is)<table[^>]*id=["']myTable["'][^>]*>(.*?)</table>`)
	histRowRe      = regexp.MustCompile(`(?is)<tr[^>]*>(.*?)</tr>`)
	histStampRe    = regexp.MustCompile(`(?is)<span[^>]*class=["'][^"']*p_timestampText[^"']*["'][^>]*>(.*?)</span>`)
)

func firstSubmatch(re *regexp.Regexp, s string) string {
	m := re.FindStringSubmatch(s)
	if len(m) > 1 {
		for _, sub := range m[1:] {
			if sub != "" {
				return sub
			}
		}
	}
	return ""
}

func normalizeAlarmText(raw string) string {
	low := strings.ToLower(strings.TrimSpace(raw))
	switch {
	case strings.HasPrefix(low, "disarmed"):
		return "disarmed"
	case strings.HasPrefix(low, "armed away"):
		return "away"
	case strings.HasPrefix(low, "armed stay"), strings.HasPrefix(low, "armed home"):
		return "stay"
	case strings.HasPrefix(low, "armed night"):
		return "night"
	case strings.HasPrefix(low, "arming"):
		return "arming"
	case strings.HasPrefix(low, "disarming"):
		return "disarming"
	default:
		return "unknown"
	}
}

func alarmWireState(mode string) string {
	switch mode {
	case "disarmed", "off":
		return "off"
	case "home", "stay":
		return "stay"
	case "away":
		return "away"
	case "night":
		return "night"
	default:
		return mode
	}
}

func parseSummary(body string) Status {
	st := Status{GatewayOnline: true, Alarm: "unknown"}
	if netID := firstSubmatch(signoutNetRe, body); netID != "" {
		st.SiteID = netID
	}
	if sn := stripTags(firstSubmatch(siteNameRe, body)); sn != "" {
		st.SiteName = sn
	}
	if orb := strings.ToLower(firstSubmatch(orbOfflineRe, body)); orb == "offline" {
		st.GatewayOnline = false
	}

	rawAlarm := stripTags(firstSubmatch(alarmBoldRe, body))
	if rawAlarm == "" {
		rawAlarm = stripTags(firstSubmatch(orbStatusRe, body))
	}
	st.RawAlarm = rawAlarm
	st.Alarm = normalizeAlarmText(rawAlarm)

	st.SAT = firstSubmatch(satButtonRe, body)
	if st.SAT == "" {
		st.SAT = firstSubmatch(satAnyRe, body)
	}
	st.Zones = parseOrbZones(body)
	return st
}

func parseOrbZones(body string) []Zone {
	rows := listRowRe.FindAllStringSubmatch(body, -1)
	byID := map[int]Zone{}
	for _, rm := range rows {
		rowHTML := rm[1]
		zm := zoneNumRe.FindStringSubmatch(stripTags(rowHTML))
		if len(zm) < 2 {
			continue
		}
		id, err := strconv.Atoi(zm[1])
		if err != nil {
			continue
		}
		name := stripTags(firstSubmatch(anchorRe, rowHTML))
		if name == "" {
			// Fallback to text before "Zone N"
			tds := tdRe.FindAllStringSubmatch(rowHTML, -1)
			for _, td := range tds {
				txt := stripTags(td[1])
				if strings.Contains(txt, "Zone ") {
					idx := strings.Index(txt, "Zone ")
					cand := strings.TrimSpace(txt[:idx])
					if cand != "" {
						name = cand
						break
					}
				}
			}
		}
		if name == "" {
			name = fmt.Sprintf("Zone %d", id)
		}
		state := firstSubmatch(devStatIconRe, rowHTML)
		if state == "" {
			state = "Unknown"
		}
		status := "Online"
		tds := tdRe.FindAllStringSubmatch(rowHTML, -1)
		for _, td := range tds {
			txt := stripTags(td[1])
			if strings.HasPrefix(txt, "Trouble") {
				rest := strings.TrimSpace(strings.TrimPrefix(txt, "Trouble"))
				if rest != "" {
					status = rest
				} else {
					status = "Trouble"
				}
				break
			}
		}
		byID[id] = Zone{
			ID:     id,
			Slug:   output.Slug(name),
			Name:   name,
			State:  state,
			Status: status,
		}
	}
	out := make([]Zone, 0, len(byID))
	for _, z := range byID {
		out = append(out, z)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	disambiguateZoneSlugs(out)
	return out
}

func parseSystemZoneTypes(body string) map[int]Zone {
	rows := listRowRe.FindAllStringSubmatch(body, -1)
	res := map[int]Zone{}
	for _, rm := range rows {
		tds := tdRe.FindAllStringSubmatch(rm[1], -1)
		if len(tds) < 5 {
			continue
		}
		idStr := stripTags(tds[2][1])
		id, err := strconv.Atoi(idStr)
		if err != nil {
			continue
		}
		name := stripTags(tds[1][1])
		ztype := classifySensorType(stripTags(tds[4][1]))
		status := strings.TrimSpace(firstSubmatch(canvasTitleRe, tds[0][1]))
		if status == "" {
			status = "Online"
		}
		res[id] = Zone{
			ID:     id,
			Slug:   output.Slug(name),
			Name:   name,
			Type:   ztype,
			Status: status,
		}
	}
	return res
}

func classifySensorType(raw string) string {
	u := strings.ToUpper(raw)
	switch {
	case strings.Contains(u, "MOTION"):
		return "motion"
	case strings.Contains(u, "GLASS"):
		return "glass"
	case strings.Contains(u, "SMOKE"), strings.Contains(u, "FIRE"):
		return "smoke"
	case strings.Contains(u, "CARBON"), strings.Contains(u, "GAS"), strings.Contains(u, "CO"):
		return "co"
	case strings.Contains(u, "FLOOD"), strings.Contains(u, "WATER"), strings.Contains(u, "MOISTURE"):
		return "flood"
	case strings.Contains(u, "DOOR"), strings.Contains(u, "WINDOW"):
		return "doorWindow"
	default:
		return strings.TrimSpace(raw)
	}
}

func disambiguateZoneSlugs(zones []Zone) {
	counts := map[string]int{}
	for _, z := range zones {
		counts[z.Slug]++
	}
	for i := range zones {
		if zones[i].Slug == "" || counts[zones[i].Slug] > 1 {
			zones[i].Slug = fmt.Sprintf("%s-%d", zones[i].Slug, zones[i].ID)
		}
	}
}

func parseHistory(body string, limit int) []HistoryEvent {
	tbl := firstSubmatch(histTableRe, body)
	if tbl == "" {
		tbl = body
	}
	rows := histRowRe.FindAllStringSubmatch(tbl, -1)
	var out []HistoryEvent
	for _, r := range rows {
		stamp := stripTags(firstSubmatch(histStampRe, r[1]))
		if stamp == "" {
			continue
		}
		tds := tdRe.FindAllStringSubmatch(r[1], -1)
		detail := ""
		for _, td := range tds {
			txt := stripTags(td[1])
			if txt != "" && txt != stamp {
				detail = txt
				break
			}
		}
		if detail == "" {
			continue
		}
		out = append(out, HistoryEvent{Time: stamp, Detail: detail})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func parseOrbError(body string) (ts int64, msg string, ok bool) {
	raw := stripTags(firstSubmatch(orbErrorDivRe, body))
	if raw == "" {
		return 0, "", false
	}
	m := orbErrorBodyRe.FindStringSubmatch(raw)
	if len(m) < 3 {
		return 0, "", false
	}
	t, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, "", false
	}
	return t, strings.TrimSpace(m[2]), true
}

func parseArmAnyway(wrapperHTML string) (uri string, form url.Values, ok bool) {
	for _, m := range doSubmitRe.FindAllStringSubmatch(wrapperHTML, -1) {
		raw := strings.ReplaceAll(m[1], `\/`, "/")
		if decoded, err := url.QueryUnescape(raw); err == nil {
			raw = decoded
		}
		pathPart, queryPart, hasQ := strings.Cut(raw, "?")
		if !hasQ {
			continue
		}
		vals, err := url.ParseQuery(queryPart)
		if err != nil {
			continue
		}
		if strings.HasSuffix(vals.Get("href"), "/setForceArm") {
			_, cleanURI := splitVersionedPath(pathPart)
			return cleanURI, vals, true
		}
	}
	return "", nil, false
}

func (c *client) fetchStatus(ctx context.Context, withSystemTypes bool) (Status, error) {
	var st Status
	err := config.WithLock("adt-auth", func() error {
		_, body, _, err := c.fetchAuthed(ctx, http.MethodGet, "/summary/summary.jsp", nil, nil)
		if err != nil {
			return err
		}
		st = parseSummary(body)
		if st.SiteID != "" {
			c.cfg.SiteID = st.SiteID
		}
		if st.SiteName != "" {
			c.cfg.SiteName = st.SiteName
		}
		if withSystemTypes {
			if _, sysBody, _, serr := c.fetchAuthed(ctx, http.MethodGet, "/system/system.jsp", nil, nil); serr == nil {
				sysZones := parseSystemZoneTypes(sysBody)
				if len(st.Zones) == 0 && len(sysZones) > 0 {
					for _, sz := range sysZones {
						st.Zones = append(st.Zones, sz)
					}
					sort.Slice(st.Zones, func(i, j int) bool { return st.Zones[i].ID < st.Zones[j].ID })
					disambiguateZoneSlugs(st.Zones)
				} else {
					for i := range st.Zones {
						if sz, ok := sysZones[st.Zones[i].ID]; ok {
							if sz.Type != "" {
								st.Zones[i].Type = sz.Type
							}
							if sz.Name != "" && strings.HasPrefix(st.Zones[i].Name, "Zone ") {
								st.Zones[i].Name = sz.Name
								st.Zones[i].Slug = output.Slug(sz.Name)
							}
						}
					}
					disambiguateZoneSlugs(st.Zones)
				}
			}
		}
		c.saveSessionState()
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	_ = config.SaveCacheJSON(cacheFile, Cache{
		SiteID:   st.SiteID,
		SiteName: st.SiteName,
		Alarm:    st.Alarm,
		Zones:    st.Zones,
	})
	return st, nil
}

func (c *client) setArmMode(ctx context.Context, targetMode string, force bool) (Status, error) {
	wireTarget := alarmWireState(targetMode)
	var finalSt Status
	err := config.WithLock("adt-auth", func() error {
		_, summaryBody, _, err := c.fetchAuthed(ctx, http.MethodGet, "/summary/summary.jsp", nil, nil)
		if err != nil {
			return err
		}
		st := parseSummary(summaryBody)
		if !st.GatewayOnline {
			return errors.New("ADT Pulse gateway is offline")
		}
		if st.SAT == "" {
			return errors.New("could not read ADT Pulse security token (sat) from portal")
		}
		curWire := alarmWireState(st.Alarm)
		if curWire == wireTarget {
			finalSt = st
			return nil
		}
		if curWire != "off" && wireTarget != "off" {
			return fmt.Errorf("cannot change ADT Pulse directly from %s to %s; disarm first", st.Alarm, targetMode)
		}

		form := url.Values{
			"href":     {"rest/adt/ui/client/security/setArmState"},
			"armstate": {curWire},
			"arm":      {wireTarget},
			"sat":      {st.SAT},
		}
		_, respBody, _, err := c.fetchAuthed(ctx, http.MethodPost, "/quickcontrol/armDisarm.jsp", form, nil)
		if err != nil {
			return err
		}
		wm := armWrapperRe.FindStringSubmatch(respBody)
		if len(wm) < 2 {
			return fmt.Errorf("unexpected ADT Pulse arm/disarm response")
		}
		wrapper := wm[1]
		if strings.Contains(wrapper, "<div") {
			errText := stripTags(firstSubmatch(armMsgRe, wrapper))
			if errText == "" {
				errText = stripTags(wrapper)
			}
			errText = strings.TrimSpace(strings.ReplaceAll(errText, "Arm Anyway Cancel", ""))
			forceURI, forceForm, hasForce := parseArmAnyway(wrapper)
			if !force || wireTarget == "off" || !hasForce {
				if hasForce && wireTarget != "off" {
					return fmt.Errorf("ADT Pulse open zones prevent arming (%s) — retry with --force to bypass", errText)
				}
				return fmt.Errorf("ADT Pulse refused %s: %s", targetMode, errText)
			}
			// Record baseline orb error before sending force-arm so we can detect panel refusal.
			_, beforeOrb, _, err := c.fetchAuthed(ctx, http.MethodGet, "/ajax/orb.jsp", nil, map[string]string{"Accept": "*/*"})
			if err != nil {
				return fmt.Errorf("could not read ADT orb before force arm: %w", err)
			}
			baseTS, _, baseHasErr := parseOrbError(beforeOrb)
			_, forceResp, _, err := c.fetchAuthed(ctx, http.MethodPost, forceURI, forceForm, nil)
			if err != nil {
				return err
			}
			plain := stripTags(forceResp)
			if _, after, hasErr := strings.Cut(plain, "Error:"); hasErr {
				if strings.TrimSpace(after) != "1.0-OKAY" {
					return fmt.Errorf("ADT Pulse force arm refused: %s", strings.TrimSpace(after))
				}
			}
			// Briefly poll orb to confirm panel accepted or catch immediate refusal.
			deadline := time.Now().Add(15 * time.Second)
			for time.Now().Before(deadline) {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(2 * time.Second):
				}
				_, orbBody, _, oerr := c.fetchAuthed(ctx, http.MethodGet, "/ajax/orb.jsp", nil, map[string]string{"Accept": "*/*"})
				if oerr != nil {
					continue
				}
				orbSt := parseSummary(orbBody)
				if alarmWireState(orbSt.Alarm) == wireTarget {
					finalSt = orbSt
					return nil
				}
				if ts, msg, ok := parseOrbError(orbBody); ok && (!baseHasErr || ts != baseTS) {
					return fmt.Errorf("ADT Pulse panel refused force arm: %s", msg)
				}
			}
		}

		// Read updated orb state.
		if _, orbBody, _, oerr := c.fetchAuthed(ctx, http.MethodGet, "/ajax/orb.jsp", nil, map[string]string{"Accept": "*/*"}); oerr == nil {
			finalSt = parseSummary(orbBody)
		} else {
			st.Alarm = targetMode
			finalSt = st
		}
		return nil
	})
	if err != nil {
		return Status{}, err
	}
	return finalSt, nil
}

// --- CLI ---

func Sync(ctx context.Context) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	_, err = c.fetchStatus(ctx, true)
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
		return runStatus(ctx, true, asJSON)
	case "status":
		return runStatus(ctx, false, asJSON)
	case "zones", "sensors", "list", "ls":
		return runZones(ctx, args[1:], asJSON)
	case "arm":
		return runArm(ctx, args[1:], asJSON)
	case "disarm", "off":
		return runDisarm(ctx, asJSON)
	case "history", "events", "log":
		return runHistory(ctx, args[1:], asJSON)
	default:
		return fmt.Errorf("unknown adt command %q (run 'hctl adt help')", args[0])
	}
}

func printUsage() {
	fmt.Print(`hctl adt — ADT Pulse alarm & sensor CLI

Usage:
  hctl adt login                               Sign in (handles 2FA & registers trusted device)
  hctl adt status [--json]                     Show alarm mode, gateway status & open zones
  hctl adt zones [--open] [--json]             List all door/window/motion sensors
  hctl adt arm <stay|away|night> [--force]     Arm the security panel
  hctl adt disarm [--json]                     Disarm the security panel
  hctl adt history [--hours 24] [--limit 20]   Show recent alarm & zone history
  hctl adt sync [--json]                       Refresh cached zones & status
`)
}

func runLogin(ctx context.Context, asJSON bool) error {
	var existing Config
	_ = config.LoadOptional("adt", &existing)
	defHost := existing.Host
	if defHost == "" {
		defHost = defaultHost
	}
	region, err := config.PromptLine("ADT Pulse region (us or ca)", map[bool]string{true: "ca", false: "us"}[defHost == canadaHost])
	if err != nil {
		return err
	}
	host := defaultHost
	if strings.EqualFold(strings.TrimSpace(region), "ca") {
		host = canadaHost
	}
	username, err := config.PromptLine("ADT Pulse email (dedicated sub-account recommended)", existing.Username)
	if err != nil {
		return err
	}
	rawPass, err := config.PromptPassword("ADT Pulse password (or op:// ref)")
	if err != nil {
		return err
	}
	resolvedPass, err := config.ResolveSecret(rawPass)
	if err != nil {
		return err
	}

	fp := existing.Fingerprint
	if fp == "" {
		fp = generateFingerprint()
	}
	c, err := newClient(Config{
		Host:        host,
		Username:    strings.TrimSpace(username),
		Password:    resolvedPass,
		Fingerprint: fp,
		SiteID:      existing.SiteID,
	})
	if err != nil {
		return err
	}

	summaryBody, err := c.login(ctx)
	var mfaErr *errMFARequired
	if errors.As(err, &mfaErr) {
		opts, action, oerr := c.mfaRequestOTP(ctx, mfaErr.Challenge)
		if oerr != nil {
			return oerr
		}
		if len(opts) == 0 {
			return errors.New("no 2FA verification methods registered on ADT Pulse account")
		}
		chosen := opts[0]
		if len(opts) > 1 {
			fmt.Fprintln(os.Stderr, "Available ADT Pulse 2FA methods:")
			for i, o := range opts {
				fmt.Fprintf(os.Stderr, "  %d) %s (%s)\n", i+1, o.Label, o.Value)
			}
			pick, perr := config.PromptLine("Select method number", "1")
			if perr != nil {
				return perr
			}
			if idx, aerr := strconv.Atoi(strings.TrimSpace(pick)); aerr == nil && idx >= 1 && idx <= len(opts) {
				chosen = opts[idx-1]
			}
		}
		if serr := c.mfaSendOTP(ctx, mfaErr.Challenge, action, chosen.Value); serr != nil {
			return serr
		}
		fmt.Fprintf(os.Stderr, "Sent ADT Pulse 2FA code via %s.\n", chosen.Label)
		otp, perr := config.PromptLine("Verification code", "")
		if perr != nil {
			return perr
		}
		devName := "hctl"
		if h, herr := os.Hostname(); herr == nil && h != "" {
			devName = "hctl-" + h
		}
		summaryBody, err = c.mfaValidateAndTrust(ctx, mfaErr.Challenge, otp, devName)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}

	st := parseSummary(summaryBody)
	saveCfg := Config{
		Host:        host,
		Username:    strings.TrimSpace(username),
		Password:    rawPass, // preserve op:// ref if used
		Fingerprint: fp,
		SiteID:      st.SiteID,
		SiteName:    st.SiteName,
		APIVersion:  c.cfg.APIVersion,
	}
	if err := config.Save("adt", saveCfg); err != nil {
		return err
	}
	c.saveSessionState()

	// Pull full zone types from system.jsp.
	fullSt, err := c.fetchStatus(ctx, true)
	if err == nil {
		st = fullSt
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	fmt.Printf("Signed in to ADT Pulse (%s) — Alarm: %s (%d zones cached).\n", siteLabel(st), strings.ToUpper(st.Alarm), len(st.Zones))
	return nil
}

func runStatus(ctx context.Context, syncTypes, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	st, err := c.fetchStatus(ctx, syncTypes)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	gw := "Online"
	if !st.GatewayOnline {
		gw = "OFFLINE"
	}
	fmt.Printf("ADT Pulse (%s) — Alarm: %s | Gateway: %s\n", siteLabel(st), strings.ToUpper(st.Alarm), gw)
	var nonOK []Zone
	for _, z := range st.Zones {
		if !strings.EqualFold(z.State, "OK") || (z.Status != "" && !strings.EqualFold(z.Status, "Online")) {
			nonOK = append(nonOK, z)
		}
	}
	if len(nonOK) > 0 {
		fmt.Println()
		printZonesTable(nonOK)
	} else if len(st.Zones) > 0 {
		fmt.Printf("All %d zones OK.\n", len(st.Zones))
	}
	return nil
}

func runZones(ctx context.Context, args []string, asJSON bool) error {
	onlyOpen := false
	for _, a := range args {
		if a == "--open" || a == "--active" {
			onlyOpen = true
		}
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	st, err := c.fetchStatus(ctx, true)
	if err != nil {
		return err
	}
	zones := st.Zones
	if onlyOpen {
		var filtered []Zone
		for _, z := range zones {
			if !strings.EqualFold(z.State, "OK") || (z.Status != "" && !strings.EqualFold(z.Status, "Online")) {
				filtered = append(filtered, z)
			}
		}
		zones = filtered
	}
	if asJSON {
		if zones == nil {
			zones = []Zone{}
		}
		return output.PrintJSON(os.Stdout, zones)
	}
	if len(zones) == 0 {
		if onlyOpen {
			fmt.Println("No open or trouble zones.")
		} else {
			fmt.Println("No zones found.")
		}
		return nil
	}
	printZonesTable(zones)
	return nil
}

func printZonesTable(zones []Zone) {
	rows := make([][]string, 0, len(zones))
	for _, z := range zones {
		rows = append(rows, []string{strconv.Itoa(z.ID), z.Slug, z.Name, z.Type, z.State, z.Status})
	}
	output.Table(os.Stdout, []string{"ZONE", "SLUG", "NAME", "TYPE", "STATE", "STATUS"}, rows)
}

func runArm(ctx context.Context, args []string, asJSON bool) error {
	force := false
	var mode string
	for _, a := range args {
		switch a {
		case "--force", "-f":
			force = true
		default:
			if mode == "" {
				mode = strings.ToLower(strings.TrimSpace(a))
			}
		}
	}
	switch mode {
	case "home", "stay":
		mode = "stay"
	case "away", "night":
	default:
		return errors.New("usage: hctl adt arm <stay|away|night> [--force]")
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	st, err := c.setArmMode(ctx, mode, force)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	fmt.Printf("ADT Pulse -> %s\n", strings.ToUpper(st.Alarm))
	return nil
}

func runDisarm(ctx context.Context, asJSON bool) error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	st, err := c.setArmMode(ctx, "disarmed", false)
	if err != nil {
		return err
	}
	if asJSON {
		return output.PrintJSON(os.Stdout, st)
	}
	fmt.Printf("ADT Pulse -> %s\n", strings.ToUpper(st.Alarm))
	return nil
}

func runHistory(ctx context.Context, args []string, asJSON bool) error {
	hours := 24
	limit := 20
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--hours":
			if i+1 < len(args) {
				if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 && n <= 168 {
					hours = n
				}
				i++
			}
		case "--limit", "-n":
			if i+1 < len(args) {
				if n, err := strconv.Atoi(args[i+1]); err == nil && n > 0 {
					limit = n
				}
				i++
			}
		}
	}
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	c, err := newClient(cfg)
	if err != nil {
		return err
	}
	var events []HistoryEvent
	err = config.WithLock("adt-auth", func() error {
		_, body, _, err := c.fetchAuthed(ctx, http.MethodGet, "/history/history.jsp", url.Values{
			"filter":     {"All"},
			"timefilter": {strconv.Itoa(hours)},
		}, nil)
		if err != nil {
			return err
		}
		events = parseHistory(body, limit)
		return nil
	})
	if err != nil {
		return err
	}
	if asJSON {
		if events == nil {
			events = []HistoryEvent{}
		}
		return output.PrintJSON(os.Stdout, events)
	}
	if len(events) == 0 {
		fmt.Printf("No ADT Pulse events in the last %d hours.\n", hours)
		return nil
	}
	rows := make([][]string, 0, len(events))
	for _, e := range events {
		rows = append(rows, []string{e.Time, e.Detail})
	}
	output.Table(os.Stdout, []string{"TIME", "EVENT"}, rows)
	return nil
}

func siteLabel(st Status) string {
	if st.SiteName != "" {
		return st.SiteName
	}
	if st.SiteID != "" {
		return st.SiteID
	}
	return "site"
}

func Complete(args []string) {
	prefix := ""
	if len(args) > 0 {
		prefix = args[len(args)-1]
	}
	if len(args) <= 1 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "login", Desc: "Sign in to ADT Pulse (2FA + trusted device)"},
			{Value: "status", Desc: "Show alarm mode, gateway & open zones"},
			{Value: "zones", Desc: "List all door/window/motion sensors"},
			{Value: "arm", Desc: "Arm alarm (stay/away/night)"},
			{Value: "disarm", Desc: "Disarm alarm"},
			{Value: "history", Desc: "Show recent alarm & zone events"},
			{Value: "sync", Desc: "Refresh cached zones & status"},
		})
		return
	}
	if args[0] == "arm" && len(args) == 2 {
		complete.Print(os.Stdout, prefix, []complete.Candidate{
			{Value: "stay", Desc: "Arm Stay (Home)"},
			{Value: "away", Desc: "Arm Away"},
			{Value: "night", Desc: "Arm Night"},
		})
	}
}
