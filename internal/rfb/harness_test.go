package rfb

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/des"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeScreen is a framebuffer the tests draw on: pixel (x, y) starts as
// B = 3x, G = 5y, R = x+y (mod 256), so any rectangle is checkable by
// formula, and set() changes single pixels.
type fakeScreen struct {
	mu       sync.Mutex
	w, h     int
	pix      []byte
	captures atomic.Int32
	err      error
}

func newFakeScreen(w, h int) *fakeScreen {
	f := &fakeScreen{}
	f.resize(w, h)
	return f
}

func (f *fakeScreen) resize(w, h int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.w, f.h = w, h
	f.pix = make([]byte, 4*w*h)
	for y := range h {
		for x := range w {
			f.pix[4*(y*w+x)], f.pix[4*(y*w+x)+1], f.pix[4*(y*w+x)+2] = byte(3*x), byte(5*y), byte(x+y)
		}
	}
}

func (f *fakeScreen) set(x, y int, r, g, b byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o := 4 * (y*f.w + x)
	f.pix[o], f.pix[o+1], f.pix[o+2] = b, g, r
}

func (f *fakeScreen) Capture([]byte) (Frame, error) {
	f.captures.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Frame{}, f.err
	}
	return Frame{W: f.w, H: f.h, Pix: append([]byte(nil), f.pix...)}, nil
}

// fakeSink records the injected input as "key <down> <keysym hex>" and
// "ptr <buttons> <x> <y>".
type fakeSink struct {
	mu     sync.Mutex
	events []string
}

func (s *fakeSink) Pointer(x, y int, b uint8) { s.add(fmt.Sprintf("ptr %d %d %d", b, x, y)) }
func (s *fakeSink) Key(k uint32, down bool)   { s.add(fmt.Sprintf("key %d %x", boolByte(down), k)) }
func (s *fakeSink) add(e string)              { s.mu.Lock(); s.events = append(s.events, e); s.mu.Unlock() }
func (s *fakeSink) got() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.events...)
}

// waitFor polls until the sink has at least n events.
func (s *fakeSink) waitFor(t *testing.T, n int) []string {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		if g := s.got(); len(g) >= n {
			return g
		}
	}
	t.Fatalf("sink events %v, want %d", s.got(), n)
	return nil
}

const testPassword = "s3cr3t!x"

// startServer serves screen on loopback and returns its address; the server
// stops with the test.
func startServer(t *testing.T, screen FrameSource, sink InputSink, opts ...func(*Server)) (*Server, string) {
	t.Helper()
	srv := &Server{Password: testPassword, Source: screen, Input: sink, MinFrameInterval: time.Millisecond, failDelay: time.Millisecond, Logf: t.Logf}
	for _, o := range opts { // before Serve starts: the server reads its fields without locking
		o(srv)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return srv, ln.Addr().String()
}

// tc is a hand-written RFB client: it shares no code with client.go, so the
// server is tested against the protocol as the RFC words it, not against its
// own other half.
type tc struct {
	t *testing.T
	c net.Conn
	z refInflater // the connection's one zlib stream, for update
}

func dial(t *testing.T, addr string) *tc {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(10 * time.Second))
	return &tc{t: t, c: c}
}

func (c *tc) read(n int) []byte {
	c.t.Helper()
	b := make([]byte, n)
	if _, err := io.ReadFull(c.c, b); err != nil {
		c.t.Fatalf("read %d bytes: %v", n, err)
	}
	return b
}

func (c *tc) write(b ...byte) {
	c.t.Helper()
	if _, err := c.c.Write(b); err != nil {
		c.t.Fatalf("write: %v", err)
	}
}

// refResponse is VNC Authentication as the test's own arithmetic: bit
// reversal by shifting, DES-ECB by block.
func refResponse(password string, challenge []byte) []byte {
	key := make([]byte, 8)
	for i := 0; i < len(password) && i < 8; i++ {
		for bit := 0; bit < 8; bit++ {
			if password[i]&(1<<bit) != 0 {
				key[i] |= 1 << (7 - bit)
			}
		}
	}
	ci, _ := des.NewCipher(key)
	out := make([]byte, 16)
	ci.Encrypt(out[:8], challenge[:8])
	ci.Encrypt(out[8:], challenge[8:])
	return out
}

// login does version and security with password and returns the
// SecurityResult word.
func (c *tc) login(password string) uint32 {
	c.t.Helper()
	if v := string(c.read(12)); v != "RFB 003.008\n" {
		c.t.Fatalf("server version %q", v)
	}
	c.write([]byte("RFB 003.008\n")...)
	if types := c.read(2); types[0] != 1 || types[1] != 2 {
		c.t.Fatalf("security types %v, want exactly [2]", types)
	}
	c.write(2)
	c.write(refResponse(password, c.read(16))...)
	return binary.BigEndian.Uint32(c.read(4))
}

// open is login with the right password, ClientInit and ServerInit.
func (c *tc) open() Init {
	c.t.Helper()
	if r := c.login(testPassword); r != 0 {
		c.t.Fatalf("security result %d", r)
	}
	c.write(1)
	h := c.read(24)
	return Init{W: int(binary.BigEndian.Uint16(h)), H: int(binary.BigEndian.Uint16(h[2:])), PF: parsePixelFormat(h[4:]), Name: string(c.read(int(binary.BigEndian.Uint32(h[20:]))))}
}

func u16(v int) []byte { return binary.BigEndian.AppendUint16(nil, uint16(v)) }

// request writes a FramebufferUpdateRequest.
func (c *tc) request(incremental bool, x, y, w, h int) {
	c.t.Helper()
	b := []byte{3, boolByte(incremental)}
	for _, v := range []int{x, y, w, h} {
		b = append(b, u16(v)...)
	}
	c.write(b...)
}

type gotRect struct {
	x, y, w, h int
	enc        int32
	pix        []byte // the rectangle's pixels: Raw as sent, zlib as the reference inflater decoded them
	zlen       int    // zlib only: the length of zlibData
	zdata      []byte // zlib only: zlibData itself
}

// setEncodings writes a SetEncodings message listing encs, most preferred first.
func (c *tc) setEncodings(encs ...int32) {
	c.t.Helper()
	b := append([]byte{msgSetEncodings, 0}, u16(len(encs))...)
	for _, e := range encs {
		b = binary.BigEndian.AppendUint32(b, uint32(e))
	}
	c.write(b...)
}

// update reads one FramebufferUpdate whose rectangles carry bpp/8 bytes per
// pixel (Raw), a zlib stream chunk that inflates to that many (zlib), or
// nothing (pseudo-encodings).
func (c *tc) update(bpp int) []gotRect {
	c.t.Helper()
	if h := c.read(4); h[0] != 0 {
		c.t.Fatalf("server message %d, want FramebufferUpdate", h[0])
	} else {
		var out []gotRect
		for range binary.BigEndian.Uint16(h[2:]) {
			rh := c.read(12)
			r := gotRect{x: int(binary.BigEndian.Uint16(rh)), y: int(binary.BigEndian.Uint16(rh[2:])), w: int(binary.BigEndian.Uint16(rh[4:])), h: int(binary.BigEndian.Uint16(rh[6:])), enc: int32(binary.BigEndian.Uint32(rh[8:]))}
			switch r.enc {
			case encRaw:
				r.pix = c.read(r.w * r.h * bpp / 8)
			case encZlib:
				r.zlen = int(binary.BigEndian.Uint32(c.read(4)))
				r.zdata = c.read(r.zlen)
				r.pix = c.z.rect(c.t, r.zdata, r.w*r.h*bpp/8)
			}
			out = append(out, r)
		}
		return out
	}
	return nil
}

// refInflater is the reference decoder of the zlib encoding, written from the
// spec's words and sharing nothing with zlib.go: ONE stdlib zlib reader over
// the zlibData of every rectangle, in order ("a single zlib stream object is
// used for a given RFB connection"). Its source is only what the rectangle
// itself carried, so a server that did not flush at the end of a rectangle
// (the reader runs dry: unexpected EOF) or that started a new stream for the
// next one (a second zlib header: corrupt input) fails here.
type refInflater struct {
	src bytes.Buffer
	zr  io.ReadCloser
}

// rect inflates the next rectangle's zlibData, which must be exactly n bytes of pixels.
func (z *refInflater) rect(t *testing.T, data []byte, n int) []byte {
	t.Helper()
	z.src.Write(data)
	if z.zr == nil {
		zr, err := zlib.NewReader(&z.src)
		if err != nil {
			t.Fatalf("zlib header of the first rectangle: %v", err)
		}
		z.zr = zr
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(z.zr, out); err != nil {
		t.Fatalf("inflating a %d byte zlib rectangle into %d pixel bytes: %v", len(data), n, err)
	}
	if z.src.Len() != 0 {
		t.Fatalf("%d bytes of the rectangle's zlibData are left after its %d pixel bytes", z.src.Len(), n)
	}
	return out
}

// silent asserts the server sends nothing within d.
func (c *tc) silent(d time.Duration) {
	c.t.Helper()
	c.c.SetReadDeadline(time.Now().Add(d))
	defer c.c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var b [1]byte
	if n, err := c.c.Read(b[:]); n > 0 || !isTimeout(err) {
		c.t.Fatalf("expected silence, got %d bytes, err %v", n, err)
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// closed asserts the server hangs up (EOF or reset) within the deadline.
func (c *tc) closed() {
	c.t.Helper()
	c.c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if n, err := c.c.Read(b[:]); n != 0 || err == nil || isTimeout(err) {
		c.t.Fatalf("expected the server to hang up, got %d bytes, err %v", n, err)
	}
}

func pixelAt(x, y int) (b, g, r byte) { return byte(3 * x), byte(5 * y), byte(x + y) }
