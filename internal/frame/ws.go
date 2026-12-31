package frame

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/dhh/hctl/internal/config"
)

// wsConn is a minimal RFC 6455 client WebSocket (stdlib only), matching lgtv.
type wsConn struct {
	conn net.Conn
	r    *bufio.Reader
}

func dialWS(ctx context.Context, host string, port int, useTLS bool, path string) (*wsConn, error) {
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	d := &net.Dialer{Timeout: 4 * time.Second}
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	conn := rawConn
	if useTLS {
		tlsConn := tls.Client(rawConn, &tls.Config{InsecureSkipVerify: true})
		_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			rawConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	var keyBytes [16]byte
	_, _ = rand.Read(keyBytes[:])
	wsKey := base64.StdEncoding.EncodeToString(keyBytes[:])

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, addr, wsKey)
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, err
	}

	r := bufio.NewReader(conn)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		return nil, fmt.Errorf("websocket upgrade failed: http %d", resp.StatusCode)
	}
	h := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	wantAccept := base64.StdEncoding.EncodeToString(h[:])
	if got := strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")); got != "" && got != wantAccept {
		conn.Close()
		return nil, fmt.Errorf("websocket handshake Sec-WebSocket-Accept mismatch")
	}
	_ = conn.SetDeadline(time.Time{})
	return &wsConn{conn: conn, r: r}, nil
}

func (w *wsConn) Close() error {
	return w.conn.Close()
}

func (w *wsConn) WriteText(payload []byte) error {
	return w.writeFrame(0x1, payload, 5*time.Second)
}

func (w *wsConn) WriteBinary(payload []byte) error {
	return w.writeFrame(0x2, payload, 60*time.Second)
}

func (w *wsConn) writeFrame(opcode byte, payload []byte, timeout time.Duration) error {
	_ = w.conn.SetWriteDeadline(time.Now().Add(timeout))
	var hdr []byte
	hdr = append(hdr, 0x80|opcode) // FIN + opcode
	n := len(payload)
	switch {
	case n < 126:
		hdr = append(hdr, byte(0x80|n))
	case n < 65536:
		hdr = append(hdr, 0x80|126, byte(n>>8), byte(n))
	default:
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(n))
		hdr = append(hdr, 0x80|127)
		hdr = append(hdr, ext[:]...)
	}
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	hdr = append(hdr, mask[:]...)

	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := w.conn.Write(hdr); err != nil {
		return err
	}
	_, err := w.conn.Write(masked)
	return err
}

func (w *wsConn) ReadText(timeout time.Duration) ([]byte, error) {
	opcode, payload, err := w.ReadMessage(timeout)
	if err != nil {
		return nil, err
	}
	if opcode != 0x1 && opcode != 0x2 {
		return nil, fmt.Errorf("unexpected websocket opcode %d", opcode)
	}
	return payload, nil
}

func (w *wsConn) ReadMessage(timeout time.Duration) (opcode byte, payload []byte, err error) {
	if timeout > 0 {
		_ = w.conn.SetReadDeadline(time.Now().Add(timeout))
	} else {
		_ = w.conn.SetReadDeadline(time.Time{})
	}
	var msg []byte
	var firstOpcode byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.r, h[:]); err != nil {
			return 0, nil, err
		}
		fin := h[0]&0x80 != 0
		op := h[0] & 0x0f
		masked := h[1]&0x80 != 0
		length := uint64(h[1] & 0x7f)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.r, ext[:]); err != nil {
				return 0, nil, err
			}
			length = uint64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.r, ext[:]); err != nil {
				return 0, nil, err
			}
			length = binary.BigEndian.Uint64(ext[:])
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.r, mask[:]); err != nil {
				return 0, nil, err
			}
		}
		if length > 16<<20 {
			return 0, nil, errors.New("websocket frame too large")
		}
		buf := make([]byte, length)
		if _, err := io.ReadFull(w.r, buf); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range buf {
				buf[i] ^= mask[i%4]
			}
		}
		switch op {
		case 0x8: // close
			return 0, nil, io.EOF
		case 0x9: // ping -> reply pong
			_ = w.writePong(buf)
			continue
		case 0xa: // pong
			continue
		case 0x1, 0x2, 0x0: // text / binary / continuation
			if op != 0x0 {
				firstOpcode = op
			}
			if len(msg)+len(buf) > 16<<20 {
				return 0, nil, errors.New("websocket message too large")
			}
			msg = append(msg, buf...)
			if fin {
				if firstOpcode == 0 {
					firstOpcode = op
				}
				return firstOpcode, msg, nil
			}
		}
	}
}

func (w *wsConn) writePong(payload []byte) error {
	var mask [4]byte
	_, _ = rand.Read(mask[:])
	n := len(payload)
	if n > 125 {
		n = 125
		payload = payload[:n]
	}
	hdr := []byte{0x8a, byte(0x80 | n), mask[0], mask[1], mask[2], mask[3]}
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		out[i] = payload[i] ^ mask[i%4]
	}
	_, err := w.conn.Write(append(hdr, out...))
	return err
}

func sendWakeOnLAN(macStr string) error {
	macStr = strings.TrimSpace(macStr)
	mac, err := net.ParseMAC(macStr)
	if err != nil {
		return fmt.Errorf("invalid MAC %q: %w", macStr, err)
	}
	packet := magicPacket(mac)
	targets := []net.IP{}
	if prefix := config.LocalSubnetPrefix(); prefix != "" {
		if ip := net.ParseIP(prefix + ".255").To4(); ip != nil {
			targets = append(targets, ip)
		}
	}
	targets = append(targets, net.IPv4bcast)

	var lastErr error
	sent := false
	for _, bcast := range targets {
		conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: bcast, Port: 9})
		if err != nil {
			lastErr = err
			continue
		}
		_, werr := conn.Write(packet)
		_ = conn.Close()
		if werr != nil {
			lastErr = werr
			continue
		}
		sent = true
	}
	if !sent && lastErr != nil {
		return lastErr
	}
	return nil
}

func magicPacket(mac net.HardwareAddr) []byte {
	packet := make([]byte, 6+16*len(mac))
	for i := 0; i < 6; i++ {
		packet[i] = 0xff
	}
	for i := 0; i < 16; i++ {
		copy(packet[6+i*len(mac):], mac)
	}
	return packet
}
