package lutron

import (
	"bufio"
	"context"
	"net"
	"testing"
)

func TestCleanLIPLine(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{" \x00~OUTPUT,211,1,100.00\r\n", "~OUTPUT,211,1,100.00"},
		{"QNET> \x00~OUTPUT,211,1,100.00\r\n", "~OUTPUT,211,1,100.00"},
		{"GNET> QNET> ~OUTPUT,170,1,0.00\r\n", "~OUTPUT,170,1,0.00"},
		{"\x00~ERROR,1\r\n", "~ERROR,1"},
	}
	for _, tc := range cases {
		if got := cleanLIPLine(tc.in); got != tc.want {
			t.Errorf("cleanLIPLine(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLIPFirstQueryAfterTrailingNUL(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		r := bufio.NewReader(serverConn)
		_, _ = serverConn.Write([]byte("login: "))
		_, _ = r.ReadString('\n')
		_, _ = serverConn.Write([]byte("password: "))
		_, _ = r.ReadString('\n')
		// Exact HomeWorks QS wire sequence: trailing space + NUL after QNET>.
		_, _ = serverConn.Write([]byte("\r\nQNET> \x00"))
		_, _ = r.ReadString('\n')
		_, _ = serverConn.Write([]byte("~OUTPUT,211,1,100.00\r\nQNET> "))
		_, _ = r.ReadString('\n')
		_, _ = serverConn.Write([]byte("~OUTPUT,213,1,0.00\r\nQNET> "))
	}()

	c := &LIPClient{conn: clientConn, r: bufio.NewReader(clientConn)}
	if err := c.authenticate(context.Background(), "lutron", "integration"); err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	lvl1, err := c.GetOutputLevel(211)
	if err != nil || lvl1 != 100 {
		t.Fatalf("GetOutputLevel(211) = %v, %v; want 100, nil", lvl1, err)
	}
	lvl2, err := c.GetOutputLevel(213)
	if err != nil || lvl2 != 0 {
		t.Fatalf("GetOutputLevel(213) = %v, %v; want 0, nil", lvl2, err)
	}
}

func TestLIPGetOutputLevelsPipelined(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	defer serverConn.Close()
	defer clientConn.Close()

	go func() {
		r := bufio.NewReader(serverConn)
		// Read all 3 pipelined queries before replying.
		for i := 0; i < 3; i++ {
			_, _ = r.ReadString('\n')
		}
		_, _ = serverConn.Write([]byte("QNET> \x00~OUTPUT,10,1,25.00\r\n"))
		_, _ = serverConn.Write([]byte("~ERROR,1\r\n"))
		_, _ = serverConn.Write([]byte("QNET> ~OUTPUT,30,1,100.00\r\nQNET> "))
	}()

	c := &LIPClient{conn: clientConn, r: bufio.NewReader(clientConn)}
	got := c.GetOutputLevels([]int{10, 20, 30, 10})
	if len(got) != 2 || got[10] != 25 || got[30] != 100 {
		t.Fatalf("unexpected pipelined levels: %+v", got)
	}
}
