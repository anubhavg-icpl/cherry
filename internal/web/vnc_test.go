package web

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

// fakeVNC accepts one connection, greets like an RFB server, and echoes
// what it receives back with a prefix.
func fakeVNC(t *testing.T) string {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.Write([]byte("RFB 003.008\n"))
		buf := make([]byte, 64)
		n, _ := c.Read(buf)
		c.Write(append([]byte("got:"), buf[:n]...))
		io.Copy(io.Discard, c)
	}()
	return ln.Addr().String()
}

func vncServer(t *testing.T, addr string) string {
	e := newEnv(t, fakeAI{})
	e.srv.d.VNCAddr = addr
	ts := httptest.NewServer(e.srv)
	t.Cleanup(ts.Close)
	return ts.URL
}

func readFull(t *testing.T, ws *websocket.Conn, n int) string {
	t.Helper()
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	b := make([]byte, n)
	if _, err := io.ReadFull(ws, b); err != nil {
		t.Fatalf("read: %v (got %q)", err, b)
	}
	return string(b)
}

// #15: the page's WebSocket reaches the VNC display byte for byte, in
// binary frames, both ways.
func TestVNCBridgeRelaysBothWays(t *testing.T) {
	base := vncServer(t, fakeVNC(t))
	ws, err := websocket.Dial(strings.Replace(base, "http", "ws", 1)+"/api/vnc", "", base)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.Close()
	// Binary frames: a browser fails a text frame that is not UTF-8, and
	// pixel data never is.
	var greeting []byte
	var frameType byte
	codec := websocket.Codec{Unmarshal: func(data []byte, pt byte, v any) error {
		greeting, frameType = data, pt
		return nil
	}}
	ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	if err := codec.Receive(ws, nil); err != nil || string(greeting) != "RFB 003.008\n" || frameType != websocket.BinaryFrame {
		t.Fatalf("greeting %q, frame type %d, %v", greeting, frameType, err)
	}
	ws.PayloadType = websocket.BinaryFrame
	ws.Write([]byte("RFB 003.008\n"))
	if got := readFull(t, ws, 16); got != "got:RFB 003.008\n" {
		t.Fatalf("relay %q", got)
	}
}

// Any web page can open a WebSocket to 127.0.0.1: only the Cherry page
// itself (same origin) may drive the sandbox's keyboard and mouse.
func TestVNCRefusesOtherOrigins(t *testing.T) {
	base := vncServer(t, fakeVNC(t))
	wsURL := strings.Replace(base, "http", "ws", 1) + "/api/vnc"
	for _, origin := range []string{"https://evil.example", "http://localhost:1", "null", "file://"} {
		if ws, err := websocket.Dial(wsURL, "", origin); err == nil {
			ws.Close()
			t.Errorf("origin %q accepted", origin)
		}
	}
	req, _ := http.NewRequest("GET", base+"/api/vnc", nil) // no Origin at all, e.g. a script
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode == http.StatusSwitchingProtocols {
		t.Fatal("upgrade without Origin accepted")
	}
}

// No VM running: the socket closes without a greeting (the page reports it).
func TestVNCClosesWhenTheDisplayIsDown(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	base := vncServer(t, addr)
	ws, err := websocket.Dial(strings.Replace(base, "http", "ws", 1)+"/api/vnc", "", base)
	if err != nil {
		t.Fatal(err)
	}
	ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	if n, err := ws.Read(make([]byte, 16)); err == nil {
		t.Fatalf("read %d bytes from a dead display", n)
	}
}
