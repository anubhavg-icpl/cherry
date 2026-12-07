package rfb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// The screen server's keyboard and mouse are the guest's: it must never
// offer to skip the password, and a client that asks for "None" anyway is
// hung up on before it sees a pixel.
func TestServerOffersOnlyPasswordAuthAndHangsUpOnNone(t *testing.T) {
	sink := &fakeSink{}
	_, addr := startServer(t, newFakeScreen(16, 8), sink)
	c := dial(t, addr)
	c.read(12)
	c.write([]byte("RFB 003.008\n")...)
	if types := c.read(2); !slices.Equal(types, []byte{1, 2}) {
		t.Fatalf("offered %v, want one type, VNC authentication (2)", types)
	}
	c.write(1)                                                        // None
	c.c.Write([]byte{1, 5, 1, 0, 3, 0, 3, 4, 1, 0, 0, 0, 0, 0, 0x61}) // ClientInit, a click, a key: as if authentication had been skipped (the server may already have hung up)
	c.closed()
	if g := sink.got(); len(g) != 0 {
		t.Fatalf("input reached the guest without authentication: %v", g)
	}
}

// A wrong (or stale) session password is refused with a reason, the client
// gets no ServerInit, and nothing it sends afterwards is injected.
func TestWrongPasswordIsRefusedAndInjectsNothing(t *testing.T) {
	sink := &fakeSink{}
	_, addr := startServer(t, newFakeScreen(16, 8), sink)
	c := dial(t, addr)
	if r := c.login("wrong-pw"); r != 1 {
		t.Fatalf("security result %d, want 1 (failed)", r)
	}
	reason := c.read(int(binary.BigEndian.Uint32(c.read(4))))
	if string(reason) != "authentication failed" {
		t.Fatalf("reason %q", reason)
	}
	c.c.Write([]byte{1, 5, 1, 0, 3, 0, 3, 4, 1, 0, 0, 0, 0, 0, 0x61}) // ClientInit, a click, a key
	c.closed()
	if g := sink.got(); len(g) != 0 {
		t.Fatalf("a client with the wrong password injected %v", g)
	}
}

// RFB 3.7 clients have no failure reason in the security result.
func TestWrongPasswordToAVersion37ClientHasNoReasonString(t *testing.T) {
	_, addr := startServer(t, newFakeScreen(16, 8), nil)
	c := dial(t, addr)
	c.read(12)
	c.write([]byte("RFB 003.007\n")...)
	c.read(2)
	c.write(2)
	c.write(refResponse("nope", c.read(16))...)
	if r := binary.BigEndian.Uint32(c.read(4)); r != 1 {
		t.Fatalf("result %d", r)
	}
	c.closed() // not even a reason follows
}

// The whole protocol once: login, ServerInit, the screen's pixels in the
// native format, pointer and key events injected in order, and an
// incremental request that is answered only when something changes, with
// exactly the changed pixel.
func TestRoundTripScreenUpdateAndInput(t *testing.T) {
	screen, sink := newFakeScreen(64, 48), &fakeSink{}
	_, addr := startServer(t, screen, sink)
	c := dial(t, addr)
	in := c.open()
	if in.W != 64 || in.H != 48 || in.PF != NativeFormat || in.Name != "Cherry guest" {
		t.Fatalf("ServerInit %+v", in)
	}

	c.request(false, 0, 0, 64, 48)
	rects := c.update(32)
	if len(rects) != 1 || rects[0].w != 64 || rects[0].h != 48 || rects[0].enc != encRaw {
		t.Fatalf("first update %+v", rects)
	}
	for _, p := range [][2]int{{0, 0}, {5, 7}, {63, 47}} {
		b, g, r := pixelAt(p[0], p[1])
		if got := rects[0].pix[4*(p[1]*64+p[0]):][:4]; !bytes.Equal(got, []byte{b, g, r, 0}) {
			t.Errorf("pixel %v = % x, want % x", p, got, []byte{b, g, r, 0})
		}
	}

	// Pointer: left button down at (10, 20); key 'a' down and up.
	c.write(5, 1)
	c.write(append(u16(10), u16(20)...)...)
	c.write(4, 1, 0, 0, 0, 0, 0, 0x61)
	c.write(4, 0, 0, 0, 0, 0, 0, 0x61)
	if g := sink.waitFor(t, 3); !slices.Equal(g, []string{"ptr 1 10 20", "key 1 61", "key 0 61"}) {
		t.Fatalf("injected %v", g)
	}

	// Nothing changed: an incremental request gets no answer ...
	c.request(true, 0, 0, 64, 48)
	c.silent(150 * time.Millisecond)
	// ... until a pixel does, and then only that pixel comes.
	screen.set(9, 11, 250, 1, 2)
	rects = c.update(32)
	if len(rects) != 1 || !reflect.DeepEqual(rects[0], gotRect{x: 9, y: 11, w: 1, h: 1, enc: encRaw, pix: []byte{2, 1, 250, 0}}) {
		t.Fatalf("incremental update %+v", rects)
	}
}

// A browser tab closed with Shift or the mouse button held would leave them
// stuck down in the guest; the server lets go for the departed client.
func TestHeldKeysAndButtonsAreReleasedWhenTheClientLeaves(t *testing.T) {
	sink := &fakeSink{}
	_, addr := startServer(t, newFakeScreen(32, 32), sink)
	c := dial(t, addr)
	c.open()
	c.write(4, 1, 0, 0, 0, 0, 0xff, 0xe1)        // Shift_L down
	c.write(4, 1, 0, 0, 0, 0, 0, 0x41)           // 'A' down
	c.write(4, 0, 0, 0, 0, 0, 0, 0x41)           // 'A' up: released by the client itself
	c.write(append([]byte{5, 1}, 0, 5, 0, 6)...) // left button down at (5, 6)
	sink.waitFor(t, 4)
	c.c.Close()
	got := sink.waitFor(t, 6)
	if !slices.Contains(got[4:], "key 0 ffe1") || !slices.Contains(got[4:], "ptr 0 5 6") {
		t.Fatalf("after the client left: %v", got)
	}
	if n := slices.Index(got, "key 0 41"); slices.Contains(got[n+1:], "key 0 41") {
		t.Fatalf("released a key the client had already released: %v", got)
	}
}

// An empty password is a DES key of zeros: a server built without one must
// not run, instead of serving whoever connects.
func TestServerWithoutAPasswordRefusesToRun(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second) // a server that wrongly runs ends here, and fails the check below
	defer cancel()
	err = (&Server{Source: newFakeScreen(8, 8)}).Serve(ctx, ln)
	if err == nil || !strings.Contains(err.Error(), "password") {
		t.Fatalf("Serve = %v", err)
	}
	if _, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		t.Fatal("the listener is still open")
	}
}

// The agent stops its server with the session: cancelling Serve's context
// closes the listener and every connected client.
func TestServeStopsWithItsContextAndHangsUpClients(t *testing.T) {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	srv := &Server{Password: testPassword, Source: newFakeScreen(8, 8)}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	c := dial(t, ln.Addr().String())
	c.open()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not stop")
	}
	c.closed()
}

// Clients ask for the pixel format they want; a 16-bit RGB565 client and a
// big-endian 32-bit one each get their own bytes for the same pixel, in Raw
// and inside zlib (whose data is Raw in the client's format, zlib.go).
func TestEachClientGetsItsRequestedPixelFormat(t *testing.T) {
	screen := newFakeScreen(8, 8)
	screen.set(1, 2, 0xff, 0x80, 0x08)
	_, addr := startServer(t, screen, nil)
	for _, tt := range []struct {
		name string
		pf   PixelFormat
		want []byte
	}{
		{"RGB565 little-endian", PixelFormat{BPP: 16, Depth: 16, TrueColour: true, RMax: 31, GMax: 63, BMax: 31, RShift: 11, GShift: 5, BShift: 0}, []byte{0x01, 0xfc}},
		{"RGB565 big-endian", PixelFormat{BPP: 16, Depth: 16, BigEndian: true, TrueColour: true, RMax: 31, GMax: 63, BMax: 31, RShift: 11, GShift: 5, BShift: 0}, []byte{0xfc, 0x01}},
		{"ARGB big-endian 32", PixelFormat{BPP: 32, Depth: 24, BigEndian: true, TrueColour: true, RMax: 255, GMax: 255, BMax: 255, RShift: 16, GShift: 8, BShift: 0}, []byte{0, 0xff, 0x80, 0x08}},
		{"RGB332", PixelFormat{BPP: 8, Depth: 8, TrueColour: true, RMax: 7, GMax: 7, BMax: 3, RShift: 5, GShift: 2, BShift: 0}, []byte{0xf0}},
	} {
		for _, enc := range []int32{encRaw, encZlib} {
			c := dial(t, addr)
			c.open()
			c.write(append([]byte{0, 0, 0, 0}, tt.pf.marshal()...)...)
			c.setEncodings(enc)
			c.request(false, 0, 0, 8, 8)
			rects := c.update(int(tt.pf.BPP))
			if len(rects) != 1 || rects[0].enc != enc {
				t.Fatalf("%s: answered %+v, want one rectangle of encoding %d", tt.name, rects, enc)
			}
			got := rects[0].pix[(2*8+1)*int(tt.pf.BPP)/8:][:tt.pf.BPP/8]
			if !bytes.Equal(got, tt.want) {
				t.Errorf("%s, encoding %d: pixel (1,2) = % x, want % x", tt.name, enc, got, tt.want)
			}
		}
	}
}

// A colour-mapped format cannot be produced; the client is dropped rather
// than sent pixels it would misread.
func TestUnsupportedPixelFormatDropsTheClient(t *testing.T) {
	_, addr := startServer(t, newFakeScreen(8, 8), nil)
	c := dial(t, addr)
	c.open()
	pf := NativeFormat
	pf.TrueColour = false
	c.write(append([]byte{0, 0, 0, 0}, pf.marshal()...)...)
	c.closed()
}

// The guest's resolution can change mid-session. A client that offered
// DesktopSize is told the new size; one that did not is dropped (it would
// otherwise draw the new screen with the old geometry).
func TestScreenResizeIsAnnouncedOrTheClientDropped(t *testing.T) {
	screen := newFakeScreen(32, 24)
	_, addr := startServer(t, screen, nil)

	follow := dial(t, addr)
	follow.open()
	follow.write(2, 0, 0, 2, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0x21) // SetEncodings: Raw, DesktopSize (-223)
	follow.request(false, 0, 0, 32, 24)
	follow.update(32)

	plain := dial(t, addr)
	plain.open()
	plain.request(false, 0, 0, 32, 24)
	plain.update(32)

	screen.resize(48, 36)
	follow.request(true, 0, 0, 32, 24)
	rects := follow.update(32)
	if len(rects) != 1 || rects[0].enc != -223 || rects[0].w != 48 || rects[0].h != 36 {
		t.Fatalf("resize announcement %+v", rects)
	}
	follow.request(false, 0, 0, 48, 36) // the re-request at the new size
	rects = follow.update(32)
	if len(rects) != 1 || rects[0].w != 48 || rects[0].h != 36 || len(rects[0].pix) != 48*36*4 {
		t.Fatalf("update after the resize %+v", rects)
	}

	plain.request(true, 0, 0, 32, 24)
	plain.closed()
}

// Two analysts' tabs plus the screenshot loop must not triple the guest's
// screen-grab cost: clients share a capture for MinFrameInterval.
func TestClientsShareOneCapture(t *testing.T) {
	screen := newFakeScreen(16, 16)
	_, addr := startServer(t, screen, nil, func(s *Server) { s.MinFrameInterval = time.Hour })
	for range 3 {
		c := dial(t, addr)
		c.open()
		c.request(false, 0, 0, 16, 16)
		c.update(32)
	}
	if n := screen.captures.Load(); n != 1 {
		t.Fatalf("3 clients cost %d captures, want 1", n)
	}
}

// Unauthenticated connections hold server resources until their handshake
// deadline; the server bounds how many it will hold, and says why.
func TestConnectionsBeyondTheLimitAreTurnedAwayWithAReason(t *testing.T) {
	_, addr := startServer(t, newFakeScreen(8, 8), nil, func(s *Server) { s.MaxClients = 1 })
	first := dial(t, addr)
	first.read(12) // holds the only slot, mid-handshake
	second := dial(t, addr)
	second.read(12)
	second.write([]byte("RFB 003.008\n")...)
	if n := second.read(1); n[0] != 0 {
		t.Fatalf("security type count %d, want 0 (refused)", n[0])
	}
	if reason := string(second.read(int(binary.BigEndian.Uint32(second.read(4))))); reason != "too many connections" {
		t.Fatalf("reason %q", reason)
	}
}

// A source that fails after the first frame keeps the last picture on the
// clients' screens instead of dropping them.
func TestCaptureFailureKeepsServingTheLastFrame(t *testing.T) {
	screen := newFakeScreen(16, 16)
	_, addr := startServer(t, screen, nil)
	c := dial(t, addr)
	c.open()
	screen.mu.Lock()
	screen.err = errors.New("the display went away")
	screen.mu.Unlock()
	before := screen.captures.Load()
	time.Sleep(5 * time.Millisecond) // past MinFrameInterval, or the server would not even ask the source again
	c.request(false, 0, 0, 16, 16)
	if rects := c.update(32); len(rects) != 1 || len(rects[0].pix) != 16*16*4 {
		t.Fatalf("update %+v", rects)
	}
	if screen.captures.Load() == before {
		t.Fatal("the failing source was never asked again: this test saw no failure to survive")
	}
}
