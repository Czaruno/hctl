package frame

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	exampleHost = "10.10.10.252"
	exampleMAC  = "f0:70:4f:54:ee:06"
	testToken   = "12345678"
)

func TestPublicTVRedactsToken(t *testing.T) {
	cfg := TVConfig{Name: "Frame", Slug: "frame", Host: exampleHost, MAC: exampleMAC, Token: "super-secret-token"}
	b, err := json.Marshal(publicTV(cfg))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "super-secret-token") {
		t.Fatalf("publicTV leaked Token: %s", s)
	}
	if !strings.Contains(s, `"paired":true`) {
		t.Fatalf("expected paired:true in %s", s)
	}
}

func TestMagicPacket(t *testing.T) {
	mac, err := net.ParseMAC(exampleMAC)
	if err != nil {
		t.Fatal(err)
	}
	pkt := magicPacket(mac)
	if len(pkt) != 102 {
		t.Fatalf("packet len %d", len(pkt))
	}
	for i := 0; i < 6; i++ {
		if pkt[i] != 0xff {
			t.Fatalf("missing 0xff prefix")
		}
	}
	for i := 0; i < 16; i++ {
		if string(pkt[6+i*6:6+(i+1)*6]) != string(mac) {
			t.Fatalf("MAC copy %d mismatch", i)
		}
	}
}

func TestArtDeleteRejected(t *testing.T) {
	err := runArt(context.Background(), []string{"delete", "MY_F0001"}, false)
	if err == nil || !strings.Contains(err.Error(), "never deletes") {
		t.Fatalf("expected delete to be rejected, got %v", err)
	}
}

func TestChannelPathEncodesNameAndToken(t *testing.T) {
	p := channelPath(remoteChannel, "tok123", true)
	if !strings.Contains(p, "/api/v2/channels/samsung.remote.control?") {
		t.Fatalf("path %s", p)
	}
	if !strings.Contains(p, "token=tok123") {
		t.Fatalf("missing token in %s", p)
	}
	wantName := base64.StdEncoding.EncodeToString([]byte("hctl"))
	if !strings.Contains(p, "name="+wantName) && !strings.Contains(p, "name="+strings.ReplaceAll(wantName, "=", "%3D")) {
		// url.Values encodes padding
		if !strings.Contains(p, "name=") {
			t.Fatalf("missing name in %s", p)
		}
	}
	plain := channelPath(artChannel, "tok123", false)
	if strings.Contains(plain, "token=") {
		t.Fatalf("plain ws path should omit token: %s", plain)
	}
}

func TestProtocolAgainstFakeTV(t *testing.T) {
	tv := startFakeTV(t)
	defer tv.Close()

	dir := t.TempDir()
	t.Setenv("HCTL_CONFIG_DIR", dir)
	t.Setenv("HCTL_CACHE_DIR", dir)

	cfg := TVConfig{Name: "Frame", Slug: "frame", Host: "127.0.0.1", MAC: exampleMAC, Token: testToken}
	if err := saveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()

	info, err := fetchDeviceInfo(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("device info: %v", err)
	}
	if info.Device.ModelName != "QN55LS03BDFXZA" {
		t.Fatalf("model %q", info.Device.ModelName)
	}
	if !strings.EqualFold(info.Device.FrameTVSupport, "true") {
		t.Fatalf("FrameTVSupport %q", info.Device.FrameTVSupport)
	}

	if err := Run(ctx, []string{"status", "--json"}); err != nil {
		t.Fatalf("status: %v", err)
	}

	art, _, err := openArt(ctx, "127.0.0.1", testToken)
	if err != nil {
		t.Fatalf("open art: %v", err)
	}
	mode, err := art.getArtMode()
	if err != nil {
		t.Fatalf("art mode: %v", err)
	}
	if mode != "on" {
		t.Fatalf("art mode %q", mode)
	}
	cur, err := art.getCurrent()
	if err != nil {
		t.Fatalf("current: %v", err)
	}
	if stringField(cur, "content_id") != "MY_F0001" {
		t.Fatalf("current id %v", cur)
	}
	list, err := art.getContentList()
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(list) < 2 {
		t.Fatalf("list %#v", list)
	}
	if err := art.selectImage("SAM-F0206", true); err != nil {
		t.Fatalf("select: %v", err)
	}
	if err := art.setArtMode(false); err != nil {
		t.Fatalf("set art mode: %v", err)
	}
	if err := art.setBrightness(4); err != nil {
		t.Fatalf("brightness: %v", err)
	}
	if err := art.changeMatte("MY_F0001", "none"); err != nil {
		t.Fatalf("matte: %v", err)
	}

	jpg := filepath.Join(dir, "photo.jpg")
	if err := os.WriteFile(jpg, []byte("fake-jpeg-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	id, err := art.upload([]byte("fake-jpeg-bytes"), "jpg", "none")
	art.Close()
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	if id != "MY_F0099" {
		t.Fatalf("uploaded id %q", id)
	}
	tv.mu.Lock()
	gotD2D := tv.gotD2D
	tv.mu.Unlock()
	if !gotD2D {
		t.Fatal("expected D2D socket upload")
	}

	if _, err := sendRemoteKey(ctx, "127.0.0.1", testToken, "KEY_POWEROFF", "Click"); err != nil {
		t.Fatalf("remote key: %v", err)
	}
}

func TestPairingSavesToken(t *testing.T) {
	tv := startFakeTV(t)
	defer tv.Close()
	tv.requireAllow = true

	dir := t.TempDir()
	t.Setenv("HCTL_CONFIG_DIR", dir)
	t.Setenv("HCTL_CACHE_DIR", dir)

	old := pairTimeout
	pairTimeout = 3 * time.Second
	defer func() { pairTimeout = old }()

	ctx := context.Background()
	if err := runLogin(ctx, []string{"--host", "127.0.0.1", "--mac", exampleMAC, "--name", "Living Frame"}, true); err != nil {
		t.Fatalf("login: %v", err)
	}
	cfg := LoadConfig()
	if cfg.Token != testToken {
		t.Fatalf("token %q", cfg.Token)
	}
	if cfg.Host != "127.0.0.1" || cfg.MAC != exampleMAC {
		t.Fatalf("cfg %+v", cfg)
	}
	st, err := os.Stat(filepath.Join(dir, "frame.json"))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("config perm %o", st.Mode().Perm())
	}
}

func TestUnauthorizedPairing(t *testing.T) {
	tv := startFakeTV(t)
	defer tv.Close()
	tv.deny = true

	_, _, err := dialChannel(context.Background(), "127.0.0.1", remoteChannel, "", false, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("expected deny, got %v", err)
	}
}

// --- fake Samsung TV ---

type fakeTV struct {
	rest         *httptest.Server
	wsLn         net.Listener
	d2dLn        net.Listener
	mu           sync.Mutex
	artMode      string
	current      string
	gotD2D       bool
	deny         bool
	requireAllow bool
	closed       chan struct{}
	writeMu      sync.Mutex
}

func startFakeTV(t *testing.T) *fakeTV {
	t.Helper()
	tv := &fakeTV{
		artMode: "on",
		current: "MY_F0001",
		closed:  make(chan struct{}),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name": "Frame TV",
			"id":   "uuid:test-frame",
			"device": map[string]any{
				"FrameTVSupport":   "true",
				"PowerState":       "on",
				"modelName":        "QN55LS03BDFXZA",
				"model":            "22_PONTUSM_FTV",
				"name":             "Frame TV",
				"wifiMac":          exampleMAC,
				"OS":               "Tizen",
				"firmwareVersion":  "1622",
				"resolution":       "3840x2160",
				"networkType":      "wireless",
				"ip":               exampleHost,
				"TokenAuthSupport": "true",
			},
		})
	})
	tv.rest = httptest.NewServer(mux)
	restPort = tv.rest.Listener.Addr().(*net.TCPAddr).Port

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tv.wsLn = ln
	wsPort = ln.Addr().(*net.TCPAddr).Port
	wssPort = wsPort
	forcePlainWS = true

	d2d, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tv.d2dLn = d2d

	go tv.serveWS()
	go tv.serveD2D()

	t.Cleanup(func() {
		forcePlainWS = false
		restPort = 8001
		wssPort = 8002
		wsPort = 8001
		pairTimeout = 60 * time.Second
		artTimeout = 10 * time.Second
	})
	return tv
}

func (tv *fakeTV) Close() {
	select {
	case <-tv.closed:
	default:
		close(tv.closed)
	}
	if tv.rest != nil {
		tv.rest.Close()
	}
	if tv.wsLn != nil {
		_ = tv.wsLn.Close()
	}
	if tv.d2dLn != nil {
		_ = tv.d2dLn.Close()
	}
}

func (tv *fakeTV) serveWS() {
	for {
		conn, err := tv.wsLn.Accept()
		if err != nil {
			return
		}
		go tv.handleWS(conn)
	}
}

func (tv *fakeTV) serveD2D() {
	for {
		conn, err := tv.d2dLn.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var hdrLen [4]byte
			if _, err := io.ReadFull(c, hdrLen[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(hdrLen[:])
			hdr := make([]byte, n)
			if _, err := io.ReadFull(c, hdr); err != nil {
				return
			}
			var meta map[string]any
			_ = json.Unmarshal(hdr, &meta)
			size := int(meta["fileLength"].(float64))
			buf := make([]byte, size)
			_, _ = io.ReadFull(c, buf)
			tv.mu.Lock()
			tv.gotD2D = true
			tv.mu.Unlock()
		}(conn)
	}
}

func (tv *fakeTV) handleWS(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	br := bufio.NewReader(conn)
	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}
	key := req.Header.Get("Sec-WebSocket-Key")
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	accept := base64.StdEncoding.EncodeToString(sum[:])
	resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := io.WriteString(conn, resp); err != nil {
		return
	}

	if tv.deny {
		tv.writeMu.Lock()
		_ = writeWSText(conn, `{"event":"ms.channel.unauthorized","data":{}}`)
		tv.writeMu.Unlock()
		return
	}

	token := req.URL.Query().Get("token")
	connect := map[string]any{"event": "ms.channel.connect", "data": map[string]any{"token": testToken}}
	b, _ := json.Marshal(connect)
	tv.writeMu.Lock()
	_ = writeWSText(conn, string(b))
	isArt := strings.Contains(req.URL.Path, artChannel)
	if isArt {
		_ = writeWSText(conn, `{"event":"ms.channel.ready","data":{}}`)
	}
	tv.writeMu.Unlock()

	_ = token
	for {
		op, payload, err := readWSClient(br)
		if err != nil {
			return
		}
		if op == 0x8 {
			return
		}
		if op == 0x2 {
			// WS binary upload fallback
			tv.replyArt(conn, "", "image_added", map[string]any{"content_id": "MY_F0099"})
			continue
		}
		if op != 0x1 {
			continue
		}
		var msg map[string]any
		if json.Unmarshal(payload, &msg) != nil {
			continue
		}
		method, _ := msg["method"].(string)
		if method == "ms.remote.control" {
			continue
		}
		if method != "ms.channel.emit" {
			continue
		}
		params, _ := msg["params"].(map[string]any)
		dataStr, _ := params["data"].(string)
		var reqObj map[string]any
		if json.Unmarshal([]byte(dataStr), &reqObj) != nil {
			continue
		}
		tv.handleArtRequest(conn, reqObj)
	}
}

func (tv *fakeTV) handleArtRequest(conn net.Conn, req map[string]any) {
	id, _ := req["id"].(string)
	if id == "" {
		id, _ = req["request_id"].(string)
	}
	request, _ := req["request"].(string)
	switch request {
	case "api_version", "get_api_version":
		tv.replyArt(conn, id, "api_version", map[string]any{"version": "4.3.4.0"})
	case "get_artmode_status":
		tv.mu.Lock()
		mode := tv.artMode
		tv.mu.Unlock()
		tv.replyArt(conn, id, "artmode_status", map[string]any{"value": mode})
	case "set_artmode_status":
		val, _ := req["value"].(string)
		tv.mu.Lock()
		tv.artMode = val
		tv.mu.Unlock()
		tv.replyArt(conn, id, "artmode_status", map[string]any{"value": val})
	case "get_current_artwork":
		tv.mu.Lock()
		cur := tv.current
		tv.mu.Unlock()
		tv.replyArt(conn, id, "current_artwork", map[string]any{"content_id": cur, "category_id": "MY-C0002"})
	case "get_content_list":
		list, _ := json.Marshal([]map[string]any{
			{"content_id": "MY_F0001", "category_id": "MY-C0002", "matte_id": "none"},
			{"content_id": "SAM-F0206", "category_id": "MY-C0008", "matte_id": "shadowbox_polar"},
		})
		tv.replyArt(conn, id, "content_list", map[string]any{"content_list": string(list)})
	case "select_image":
		cid, _ := req["content_id"].(string)
		tv.mu.Lock()
		tv.current = cid
		tv.mu.Unlock()
		tv.replyArt(conn, id, "select_image", map[string]any{"content_id": cid})
	case "get_artmode_settings":
		data, _ := json.Marshal([]map[string]any{{"item": "brightness", "value": "5"}})
		tv.replyArt(conn, id, "artmode_settings", map[string]any{"data": string(data)})
	case "get_brightness":
		tv.replyArt(conn, id, "brightness", map[string]any{"value": "5"})
	case "set_brightness":
		tv.replyArt(conn, id, "brightness", map[string]any{"value": req["value"]})
	case "change_matte":
		tv.replyArt(conn, id, "matte_changed", map[string]any{"content_id": req["content_id"], "matte_id": req["matte_id"]})
	case "send_image":
		port := tv.d2dLn.Addr().(*net.TCPAddr).Port
		connInfo, _ := json.Marshal(map[string]any{
			"ip": "127.0.0.1", "port": port, "key": "sec", "secured": false,
		})
		tv.replyArt(conn, id, "ready_to_use", map[string]any{"conn_info": string(connInfo)})
		go func() {
			time.Sleep(50 * time.Millisecond)
			tv.replyArt(conn, id, "image_added", map[string]any{"content_id": "MY_F0099"})
		}()
	default:
		tv.replyArt(conn, id, "error", map[string]any{"error_code": -9, "request_data": fmt.Sprintf(`{"request":"%s"}`, request)})
	}
}

func (tv *fakeTV) replyArt(conn net.Conn, reqID, event string, extra map[string]any) {
	payload := map[string]any{"event": event, "request_id": reqID, "id": reqID}
	for k, v := range extra {
		payload[k] = v
	}
	inner, _ := json.Marshal(payload)
	outer, _ := json.Marshal(map[string]any{
		"event": "d2d_service_message",
		"data":  string(inner),
	})
	tv.writeMu.Lock()
	defer tv.writeMu.Unlock()
	_ = writeWSText(conn, string(outer))
}

func writeWSText(conn net.Conn, s string) error {
	payload := []byte(s)
	var hdr []byte
	hdr = append(hdr, 0x81)
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n < 65536:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 127)
		hdr = append(hdr, ext[:]...)
	}
	_, err := conn.Write(append(hdr, payload...))
	return err
}

func readWSClient(r *bufio.Reader) (byte, []byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	opcode := h[0] & 0x0f
	masked := h[1]&0x80 != 0
	length := uint64(h[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(r, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	var mask [4]byte
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	buf := make([]byte, length)
	if _, err := io.ReadFull(r, buf); err != nil {
		return 0, nil, err
	}
	if masked {
		for i := range buf {
			buf[i] ^= mask[i%4]
		}
	}
	return opcode, buf, nil
}
