package frame

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	remoteChannel = "samsung.remote.control"
	artChannel    = "com.samsung.art-app"
	clientName    = "hctl"
)

// Test hooks: production uses Samsung's well-known ports. Tests override these.
var (
	restPort     = 8001
	wssPort      = 8002
	wsPort       = 8001
	forcePlainWS = false
	pairTimeout  = 60 * time.Second
	artTimeout   = 10 * time.Second
	wakeTimeout  = 45 * time.Second
	httpTimeout  = 4 * time.Second
)

type restInfo struct {
	Device restDevice `json:"device"`
	Name   string     `json:"name"`
	ID     string     `json:"id"`
}

type restDevice struct {
	FrameTVSupport  string `json:"FrameTVSupport"`
	PowerState      string `json:"PowerState"`
	ModelName       string `json:"modelName"`
	Model           string `json:"model"`
	Name            string `json:"name"`
	WifiMac         string `json:"wifiMac"`
	OS              string `json:"OS"`
	FirmwareVersion string `json:"firmwareVersion"`
	Resolution      string `json:"resolution"`
	NetworkType     string `json:"networkType"`
	IP              string `json:"ip"`
	TokenAuth       string `json:"TokenAuthSupport"`
}

type wsEvent struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

type channel struct {
	ws    *wsConn
	token string
}

func restURL(host string) string {
	return fmt.Sprintf("http://%s:%d/api/v2/", host, restPort)
}

func fetchDeviceInfo(ctx context.Context, host string) (restInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, restURL(host), nil)
	if err != nil {
		return restInfo{}, err
	}
	client := &http.Client{Timeout: httpTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return restInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return restInfo{}, fmt.Errorf("device info http %d", resp.StatusCode)
	}
	var info restInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return restInfo{}, fmt.Errorf("parse device info: %w", err)
	}
	return info, nil
}

func channelPath(endpoint, token string, tls bool) string {
	q := url.Values{}
	q.Set("name", base64.StdEncoding.EncodeToString([]byte(clientName)))
	if tls && token != "" {
		q.Set("token", token)
	}
	return "/api/v2/channels/" + endpoint + "?" + q.Encode()
}

func dialChannel(ctx context.Context, host, endpoint, token string, waitReady bool, timeout time.Duration) (*channel, string, error) {
	pathTLS := channelPath(endpoint, token, true)
	pathPlain := channelPath(endpoint, token, false)

	var ws *wsConn
	var err error
	if !forcePlainWS {
		ws, err = dialWS(ctx, host, wssPort, true, pathTLS)
	}
	if ws == nil {
		ws, err = dialWS(ctx, host, wsPort, false, pathPlain)
		if err != nil {
			return nil, "", fmt.Errorf("connect to Frame TV %s: %w", host, err)
		}
	}

	deadline := time.Now().Add(timeout)
	gotConnect := false
	newToken := token
	for time.Now().Before(deadline) {
		raw, rerr := ws.ReadText(time.Until(deadline))
		if rerr != nil {
			ws.Close()
			if !gotConnect {
				return nil, "", fmt.Errorf("Frame TV pairing/connect failed: %w", rerr)
			}
			return nil, "", rerr
		}
		var ev wsEvent
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		switch ev.Event {
		case "ms.channel.unauthorized":
			ws.Close()
			return nil, "", errors.New("Frame TV denied the connection (Allow was declined, or this client is blocked in Device Connection Manager)")
		case "ms.channel.timeOut":
			ws.Close()
			return nil, "", errors.New("Frame TV pairing timed out (press Allow on the TV, or re-pair if the token is stale)")
		case "ms.channel.connect":
			gotConnect = true
			if tok := tokenFromEvent(ev.Data); tok != "" {
				newToken = tok
			}
			if !waitReady {
				return &channel{ws: ws, token: newToken}, newToken, nil
			}
		case "ms.channel.ready":
			if waitReady {
				if !gotConnect {
					gotConnect = true
				}
				return &channel{ws: ws, token: newToken}, newToken, nil
			}
		case "ed.edenTV.update", "ms.voiceApp.hide", "ms.remote.touchEnable", "ms.remote.touchDisable", "ms.channel.clientConnect":
			// Ignored startup chatter.
		}
	}
	ws.Close()
	if waitReady && gotConnect {
		return nil, "", errors.New("timed out waiting for Frame TV art channel ready")
	}
	return nil, "", errors.New("timed out waiting for Allow on the Frame TV screen")
}

func tokenFromEvent(data json.RawMessage) string {
	if len(data) == 0 {
		return ""
	}
	var obj map[string]any
	if json.Unmarshal(data, &obj) != nil {
		return ""
	}
	switch t := obj["token"].(type) {
	case string:
		return t
	case float64:
		return strconv.FormatInt(int64(t), 10)
	case json.Number:
		return t.String()
	}
	return ""
}

func (c *channel) Close() error {
	if c == nil || c.ws == nil {
		return nil
	}
	return c.ws.Close()
}

func (c *channel) sendJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.ws.WriteText(b)
}

func sendRemoteKey(ctx context.Context, host, token, key, cmd string) (string, error) {
	ch, newTok, err := dialChannel(ctx, host, remoteChannel, token, false, 8*time.Second)
	if err != nil {
		return token, err
	}
	defer ch.Close()
	if cmd == "" {
		cmd = "Click"
	}
	msg := map[string]any{
		"method": "ms.remote.control",
		"params": map[string]any{
			"Cmd":          cmd,
			"DataOfCmd":    key,
			"Option":       "false",
			"TypeOfRemote": "SendRemoteKey",
		},
	}
	if err := ch.sendJSON(msg); err != nil {
		return newTok, err
	}
	time.Sleep(300 * time.Millisecond)
	return newTok, nil
}

func holdRemoteKey(ctx context.Context, host, token, key string, hold time.Duration) (string, error) {
	ch, newTok, err := dialChannel(ctx, host, remoteChannel, token, false, 8*time.Second)
	if err != nil {
		return token, err
	}
	defer ch.Close()
	press := map[string]any{
		"method": "ms.remote.control",
		"params": map[string]any{
			"Cmd":          "Press",
			"DataOfCmd":    key,
			"Option":       "false",
			"TypeOfRemote": "SendRemoteKey",
		},
	}
	if err := ch.sendJSON(press); err != nil {
		return newTok, err
	}
	time.Sleep(hold)
	rel := map[string]any{
		"method": "ms.remote.control",
		"params": map[string]any{
			"Cmd":          "Release",
			"DataOfCmd":    key,
			"Option":       "false",
			"TypeOfRemote": "SendRemoteKey",
		},
	}
	if err := ch.sendJSON(rel); err != nil {
		return newTok, err
	}
	time.Sleep(300 * time.Millisecond)
	return newTok, nil
}

type artClient struct {
	ch *channel
}

func openArt(ctx context.Context, host, token string) (*artClient, string, error) {
	ch, newTok, err := dialChannel(ctx, host, artChannel, token, true, 8*time.Second)
	if err != nil {
		return nil, token, err
	}
	return &artClient{ch: ch}, newTok, nil
}

func (a *artClient) Close() error { return a.ch.Close() }

func newRequestID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (a *artClient) request(payload map[string]any, waitSub string) (map[string]any, error) {
	reqID, _ := payload["id"].(string)
	if reqID == "" {
		reqID = newRequestID()
	}
	payload["id"] = reqID
	payload["request_id"] = reqID
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	msg := map[string]any{
		"method": "ms.channel.emit",
		"params": map[string]any{
			"event": "art_app_request",
			"to":    "host",
			"data":  string(data),
		},
	}
	if err := a.ch.sendJSON(msg); err != nil {
		return nil, err
	}
	return a.waitD2D(reqID, waitSub, artTimeout)
}

func (a *artClient) waitD2D(reqID, waitSub string, timeout time.Duration) (map[string]any, error) {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		raw, err := a.ch.ws.ReadText(time.Until(deadline))
		if err != nil {
			return nil, err
		}
		var ev wsEvent
		if json.Unmarshal(raw, &ev) != nil {
			continue
		}
		if ev.Event != "d2d_service_message" {
			continue
		}
		payload, err := decodeD2D(ev.Data)
		if err != nil || payload == nil {
			continue
		}
		msgID := stringField(payload, "request_id")
		if msgID == "" {
			msgID = stringField(payload, "id")
		}
		if reqID != "" && msgID != "" && msgID != reqID {
			continue
		}
		sub := stringField(payload, "event")
		if sub == "error" {
			req := "unknown_request"
			if rd := stringField(payload, "request_data"); rd != "" {
				var inner map[string]any
				if json.Unmarshal([]byte(rd), &inner) == nil {
					if r := stringField(inner, "request"); r != "" {
						req = r
					}
				}
			}
			return nil, fmt.Errorf("Frame TV art request %s failed (error %v)", req, payload["error_code"])
		}
		if waitSub == "" || sub == waitSub {
			return payload, nil
		}
	}
	return nil, errors.New("timed out waiting for Frame TV art response")
}

func decodeD2D(data json.RawMessage) (map[string]any, error) {
	if len(data) == 0 {
		return nil, nil
	}
	// data may be a JSON object or a JSON-encoded string.
	var asString string
	if json.Unmarshal(data, &asString) == nil && strings.HasPrefix(strings.TrimSpace(asString), "{") {
		var obj map[string]any
		if err := json.Unmarshal([]byte(asString), &obj); err != nil {
			return nil, err
		}
		return obj, nil
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, err
	}
	return obj, nil
}

func stringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return strconv.FormatInt(int64(v), 10)
		}
		return strconv.FormatFloat(v, 'f', -1, 64)
	case json.Number:
		return v.String()
	case bool:
		if v {
			return "true"
		}
		return "false"
	}
	return ""
}

func parseJSONField(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return v
	}
	var out any
	if json.Unmarshal([]byte(s), &out) == nil {
		return out
	}
	return v
}

func (a *artClient) getArtMode() (string, error) {
	p, err := a.request(map[string]any{"request": "get_artmode_status"}, "")
	if err != nil {
		return "", err
	}
	if v := stringField(p, "value"); v != "" {
		return strings.ToLower(v), nil
	}
	return "", nil
}

func (a *artClient) setArtMode(on bool) error {
	val := "off"
	if on {
		val = "on"
	}
	_, err := a.request(map[string]any{"request": "set_artmode_status", "value": val}, "")
	return err
}

func (a *artClient) getCurrent() (map[string]any, error) {
	return a.request(map[string]any{"request": "get_current_artwork"}, "")
}

func (a *artClient) getContentList() ([]map[string]any, error) {
	p, err := a.request(map[string]any{"request": "get_content_list", "category": nil}, "")
	if err != nil {
		return nil, err
	}
	raw := parseJSONField(p["content_list"])
	arr, ok := raw.([]any)
	if !ok {
		return nil, errors.New("Frame TV returned an unexpected content list")
	}
	out := make([]map[string]any, 0, len(arr))
	for _, item := range arr {
		if m, ok := item.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out, nil
}

func (a *artClient) selectImage(contentID string, show bool) error {
	_, err := a.request(map[string]any{
		"request":    "select_image",
		"content_id": contentID,
		"show":       show,
	}, "")
	return err
}

func (a *artClient) getBrightness() (string, error) {
	p, err := a.request(map[string]any{"request": "get_artmode_settings"}, "")
	if err == nil {
		if v := brightnessFromSettings(p); v != "" {
			return v, nil
		}
	}
	p, err = a.request(map[string]any{"request": "get_brightness"}, "")
	if err != nil {
		return "", err
	}
	return stringField(p, "value"), nil
}

func brightnessFromSettings(p map[string]any) string {
	nested := parseJSONField(p["data"])
	arr, ok := nested.([]any)
	if !ok {
		return ""
	}
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if stringField(m, "item") == "brightness" {
			return stringField(m, "value")
		}
	}
	return ""
}

func (a *artClient) setBrightness(value int) error {
	_, err := a.request(map[string]any{"request": "set_brightness", "value": value}, "")
	return err
}

func (a *artClient) changeMatte(contentID, matte string) error {
	if matte == "" {
		matte = "none"
	}
	_, err := a.request(map[string]any{
		"request":    "change_matte",
		"content_id": contentID,
		"matte_id":   matte,
	}, "")
	return err
}

func (a *artClient) apiVersion() string {
	p, err := a.request(map[string]any{"request": "api_version"}, "")
	if err != nil {
		p, err = a.request(map[string]any{"request": "get_api_version"}, "")
		if err != nil {
			return ""
		}
	}
	return stringField(p, "version")
}

func (a *artClient) upload(data []byte, fileType, matte string) (string, error) {
	if matte == "" {
		matte = "none"
	}
	ft := strings.ToLower(fileType)
	if ft == "jpeg" {
		ft = "jpg"
	}
	uploadID := newRequestID()
	date := time.Now().Format("2006:01:02 15:04:05")

	if a.apiVersion() == "0.97" {
		if err := a.uploadWSBinary(uploadID, data, matte, ft); err != nil {
			return "", err
		}
		done, err := a.waitD2D(uploadID, "image_added", 30*time.Second)
		if err != nil {
			return "", err
		}
		return stringField(done, "content_id"), nil
	}

	connID := randomConnID()
	ready, err := a.request(map[string]any{
		"request":           "send_image",
		"id":                uploadID,
		"request_id":        uploadID,
		"file_type":         ft,
		"file_size":         len(data),
		"image_date":        date,
		"matte_id":          matte,
		"portrait_matte_id": matte,
		"conn_info": map[string]any{
			"d2d_mode":      "socket",
			"connection_id": connID,
			"id":            uploadID,
		},
	}, "ready_to_use")
	if err != nil {
		// Older firmware may reject D2D; fall back to a single WS binary frame.
		if err2 := a.uploadWSBinary(uploadID, data, matte, ft); err2 != nil {
			return "", err
		}
		done, werr := a.waitD2D("", "image_added", 30*time.Second)
		if werr != nil {
			return "", err
		}
		return stringField(done, "content_id"), nil
	}

	connInfo := parseConnInfo(ready["conn_info"])
	if err := sendD2DImage(connInfo, data, ft); err != nil {
		return "", err
	}
	done, err := a.waitD2D("", "image_added", 30*time.Second)
	if err != nil {
		return "", err
	}
	return stringField(done, "content_id"), nil
}

func (a *artClient) uploadWSBinary(uploadID string, data []byte, matte, fileType string) error {
	ftHdr := strings.ToUpper(fileType)
	if ftHdr == "JPG" {
		ftHdr = "JPEG"
	}
	inner, _ := json.Marshal(map[string]any{
		"request":   "send_image",
		"file_type": ftHdr,
		"matte_id":  matte,
		"id":        uploadID,
	})
	outer, _ := json.Marshal(map[string]any{
		"method": "ms.channel.emit",
		"params": map[string]any{
			"data":  string(inner),
			"to":    "host",
			"event": "art_app_request",
		},
	})
	if len(outer) > 0xffff {
		return errors.New("upload header too large")
	}
	payload := make([]byte, 2+len(outer)+len(data))
	binary.BigEndian.PutUint16(payload[:2], uint16(len(outer)))
	copy(payload[2:], outer)
	copy(payload[2+len(outer):], data)
	return a.ch.ws.WriteBinary(payload)
}

func parseConnInfo(v any) map[string]any {
	switch t := v.(type) {
	case map[string]any:
		return t
	case string:
		var m map[string]any
		if json.Unmarshal([]byte(t), &m) == nil {
			return m
		}
	}
	return map[string]any{}
}

func sendD2DImage(connInfo map[string]any, data []byte, fileType string) error {
	ip := stringField(connInfo, "ip")
	port := stringField(connInfo, "port")
	key := stringField(connInfo, "key")
	if ip == "" || port == "" {
		return errors.New("Frame TV did not return a D2D upload endpoint")
	}
	header, err := json.Marshal(map[string]any{
		"num":        0,
		"total":      1,
		"fileLength": len(data),
		"fileName":   "image",
		"fileType":   fileType,
		"secKey":     key,
		"version":    "0.0.1",
	})
	if err != nil {
		return err
	}

	addr := net.JoinHostPort(ip, port)
	raw, err := net.DialTimeout("tcp", addr, 8*time.Second)
	if err != nil {
		return fmt.Errorf("connect D2D upload socket: %w", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(30 * time.Second))

	var conn net.Conn = raw
	if secured, _ := connInfo["secured"].(bool); secured || strings.EqualFold(stringField(connInfo, "secured"), "true") {
		tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
		if err := tlsConn.Handshake(); err != nil {
			return fmt.Errorf("D2D TLS handshake: %w", err)
		}
		conn = tlsConn
	}

	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(header)))
	if _, err := conn.Write(lenBuf[:]); err != nil {
		return err
	}
	if _, err := conn.Write(header); err != nil {
		return err
	}
	if _, err := conn.Write(data); err != nil {
		return err
	}
	return nil
}

func randomConnID() int {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return int(binary.BigEndian.Uint32(b[:]) & 0x7fffffff)
}

func waitForAPI(ctx context.Context, host string, timeout time.Duration) (restInfo, error) {
	deadline := time.Now().Add(timeout)
	var last error
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return restInfo{}, ctx.Err()
		}
		info, err := fetchDeviceInfo(ctx, host)
		if err == nil {
			return info, nil
		}
		last = err
		select {
		case <-ctx.Done():
			return restInfo{}, ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
	if last == nil {
		last = errors.New("timed out")
	}
	return restInfo{}, fmt.Errorf("Frame TV API did not answer at %s: %w", host, last)
}

func looksLikeMAC(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || strings.EqualFold(s, "none") {
		return false
	}
	_, err := net.ParseMAC(s)
	return err == nil
}
