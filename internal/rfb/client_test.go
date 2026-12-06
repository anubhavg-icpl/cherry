package rfb

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"image/color"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// VNC Authentication against an outside oracle: the response below came from
// `openssl enc -des-ecb -nopad` keyed with the bit-reversed bytes of
// "password" (0e86ceceeef64e26), not from this package. Every real VNC server
// computes it this way; getting the bit reversal or the two-block ECB wrong
// locks the host out of every guest.
func TestAuthResponseMatchesAnIndependentDESImplementation(t *testing.T) {
	var challenge [16]byte
	for i := range challenge {
		challenge[i] = byte(i)
	}
	got := authResponse("password", challenge)
	if want := "b866924125c8eebb9debc1db61c538e2"; hex.EncodeToString(got[:]) != want {
		t.Fatalf("response %x, want %s", got, want)
	}
	// Only the first 8 bytes of a longer password count (RFC 6143 7.2.2).
	if long := authResponse("passwordEXTRA", challenge); long != got {
		t.Fatalf("a password longer than 8 bytes changed the response: %x", long)
	}
}

// scripted runs script as the server end of an in-memory connection.
func scripted(t *testing.T, script func(c net.Conn)) net.Conn {
	t.Helper()
	cl, sv := net.Pipe()
	go func() { defer sv.Close(); script(sv) }()
	t.Cleanup(func() { cl.Close(); sv.Close() })
	cl.SetDeadline(time.Now().Add(10 * time.Second))
	return cl
}

func mustRead(c net.Conn, n int) []byte {
	b := make([]byte, n)
	io.ReadFull(c, b)
	return b
}

// greeting is the server's side of version and the security type list.
func greeting(c net.Conn, types ...byte) {
	io.WriteString(c, "RFB 003.008\n")
	mustRead(c, 12)
	c.Write(append([]byte{byte(len(types))}, types...))
}

// acceptAnything finishes VNC Authentication without checking the response.
func acceptAnything(c net.Conn) {
	mustRead(c, 1) // chosen type
	c.Write(make([]byte, 16))
	mustRead(c, 16)
	c.Write(make([]byte, 4))
	mustRead(c, 1) // ClientInit
}

func serverInit(w, h int, name string) []byte {
	b := append(u16(w), u16(h)...)
	b = append(b, NativeFormat.marshal()...)
	b = binary.BigEndian.AppendUint32(b, uint32(len(name)))
	return append(b, name...)
}

// A server that offers no password authentication (None, or only types this
// client does not speak) is refused on the spot: the client names the types
// and writes nothing after its version, in particular it never selects None.
func TestClientRefusesAServerWithoutPasswordAuthAndSendsNothingMore(t *testing.T) {
	for _, types := range [][]byte{{1}, {1, 19}, {16}} {
		extra := make(chan []byte, 1)
		c := scripted(t, func(c net.Conn) {
			greeting(c, types...)
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			b, _ := io.ReadAll(c)
			extra <- b
		})
		err := Authenticate(c, "pw")
		var np *NoPasswordAuthError
		if !errors.As(err, &np) || !bytes.Equal(np.Offered, types) {
			t.Fatalf("types %v: Authenticate = %v, want *NoPasswordAuthError", types, err)
		}
		if b := <-extra; len(b) != 0 {
			t.Fatalf("types %v: the client wrote % x after refusing", types, b)
		}
	}
}

// A server that declines before authenticating says why (RFC 6143 7.1.2); the
// Screen tab shows the reason to the analyst.
func TestClientReportsTheReasonAServerGivesForRefusing(t *testing.T) {
	c := scripted(t, func(c net.Conn) {
		io.WriteString(c, "RFB 003.008\n")
		mustRead(c, 12)
		const reason = "the desktop is locked"
		c.Write(append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(reason))), reason...))
	})
	var re *RefusedError
	if err := Authenticate(c, "pw"); !errors.As(err, &re) || re.Reason != "the desktop is locked" {
		t.Fatalf("Authenticate = %v", err)
	}
}

func TestClientReportsAWrongPasswordAsErrAuthFailed(t *testing.T) {
	_, addr := startServer(t, newFakeScreen(8, 8), nil)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	err = Authenticate(c, "not-it")
	if !errors.Is(err, ErrAuthFailed) || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("Authenticate = %v", err)
	}
}

// The host's whole path against the real server: Grab returns the screen with
// red and blue the right way round (the wire is B, G, R; image.RGBA is R, G, B).
func TestGrabReturnsTheServersScreenWithColoursInOrder(t *testing.T) {
	screen := newFakeScreen(40, 30)
	screen.set(7, 3, 200, 100, 50)
	_, addr := startServer(t, screen, nil)
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	img, err := Grab(context.Background(), c, testPassword)
	if err != nil {
		t.Fatal(err)
	}
	if b := img.Bounds(); b.Dx() != 40 || b.Dy() != 30 {
		t.Fatalf("bounds %v", b)
	}
	if got := img.RGBAAt(7, 3); got != (color.RGBA{200, 100, 50, 255}) {
		t.Errorf("pixel (7,3) = %v, want {200 100 50 255}", got)
	}
	b, g, r := pixelAt(11, 19)
	if got := img.RGBAAt(11, 19); got != (color.RGBA{r, g, b, 255}) {
		t.Errorf("pixel (11,19) = %v, want {%d %d %d 255}", got, r, g, b)
	}
}

func TestGrabWithAWrongPasswordFailsBeforeAnyPixels(t *testing.T) {
	_, addr := startServer(t, newFakeScreen(8, 8), nil)
	c, _ := net.Dial("tcp", addr)
	defer c.Close()
	if img, err := Grab(context.Background(), c, "wrong"); !errors.Is(err, ErrAuthFailed) || img != nil {
		t.Fatalf("Grab = %v, %v", img, err)
	}
}

// The guest is the adversary here (the sample runs in it): every size and
// rectangle it sends is checked before it can size an allocation or index
// the host's image.
func TestGrabRefusesWhatAHostileGuestSends(t *testing.T) {
	update := func(rects ...[]byte) []byte { // a FramebufferUpdate
		b := append([]byte{0, 0}, u16(len(rects))...)
		for _, r := range rects {
			b = append(b, r...)
		}
		return b
	}
	rectHdr := func(x, y, w, h int, enc int32) []byte {
		b := append(append(u16(x), u16(y)...), append(u16(w), u16(h)...)...)
		return binary.BigEndian.AppendUint32(b, uint32(enc))
	}
	for _, tt := range []struct {
		name string
		init []byte
		then func(c net.Conn) // what the guest sends after ServerInit
		want string
	}{
		{"screen over the pixel limit", serverInit(4097, 4096, "x"), nil, "limit"},
		{"empty screen", serverInit(0, 600, "x"), nil, "limit"},
		{"desktop name over the limit", append(serverInit(8, 8, "")[:20], 0, 0, 0xff, 0xff), nil, "desktop name"},
		{"rectangle past the right edge", serverInit(8, 8, "x"), func(c net.Conn) {
			c.Write(append(update(rectHdr(4, 0, 8, 1, encRaw)), make([]byte, 32)...))
		}, "does not fit"},
		{"rectangle past the bottom edge", serverInit(8, 8, "x"), func(c net.Conn) {
			c.Write(append(update(rectHdr(0, 7, 1, 2, encRaw)), make([]byte, 8)...))
		}, "does not fit"},
		{"encoding that was not asked for", serverInit(8, 8, "x"), func(c net.Conn) {
			c.Write(update(rectHdr(0, 0, 8, 8, 16)))
		}, "encoding 16"},
		{"colour map entries on a true-colour session", serverInit(8, 8, "x"), func(c net.Conn) {
			c.Write([]byte{1, 0, 0, 0, 0, 0})
		}, "unexpected server message 1"},
		{"clipboard text over the limit", serverInit(8, 8, "x"), func(c net.Conn) {
			c.Write(append([]byte{3, 0, 0, 0}, 0xff, 0xff, 0xff, 0xff))
		}, "limit"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := scripted(t, func(c net.Conn) {
				greeting(c, secVNC)
				acceptAnything(c)
				c.Write(tt.init)
				if tt.then != nil {
					mustRead(c, 20+8+10) // SetPixelFormat, SetEncodings, the request
					tt.then(c)
				}
				io.Copy(io.Discard, c)
			})
			img, err := Grab(context.Background(), c, "pw")
			if err == nil || img != nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("Grab = %v, %v; want an error containing %q", img != nil, err, tt.want)
			}
		})
	}
}

// 4096 x 4096 is the largest screen accepted: the limit is on W*H, not on
// either side, and it is exact.
func TestOpenAcceptsExactlyTheLargestScreen(t *testing.T) {
	for _, tt := range []struct {
		w, h int
		ok   bool
	}{{4096, 4096, true}, {4097, 4096, false}, {65535, 256, true}, {65535, 65535, false}} {
		c := scripted(t, func(c net.Conn) {
			greeting(c, secVNC)
			acceptAnything(c)
			c.Write(serverInit(tt.w, tt.h, "x"))
			io.Copy(io.Discard, c)
		})
		if _, err := Open(c, "pw"); (err == nil) != tt.ok {
			t.Errorf("%dx%d: Open = %v, want ok=%v", tt.w, tt.h, err, tt.ok)
		}
	}
}

// A guest that accepts the connection and then says nothing must not hold a
// screenshot grab (or the replay builder behind it) forever.
func TestGrabStopsAtTheContextDeadlineWhenTheGuestStalls(t *testing.T) {
	c := scripted(t, func(c net.Conn) {
		greeting(c, secVNC)
		acceptAnything(c)
		c.Write(serverInit(8, 8, "x"))
		io.Copy(io.Discard, c) // never answers the request
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := Grab(ctx, c, "pw"); err == nil {
		t.Fatal("Grab succeeded against a stalled guest")
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("Grab took %v to give up on a 200ms deadline", d)
	}
}
