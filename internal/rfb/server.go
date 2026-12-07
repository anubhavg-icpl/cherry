// server.go: the RFB screen server. One Server serves any number of clients
// (the analyst's Screen tab and the host's screenshot grabs connect at the
// same time) from one shared, rate-limited capture.
//
// Invariants (the tests are named for them):
//   - Nothing is served or accepted before VNC Authentication succeeded, and
//     security type None is not in the list the server offers (see the
//     package comment for why). A Server without a password refuses to run:
//     an empty password is a DES key of zeros.
//   - Input reaches the InputSink only from authenticated clients, and a
//     client that goes away has every key and button it still holds released,
//     so a dropped browser tab cannot leave Shift or a mouse button stuck
//     down in the guest.
//   - One capture serves all clients (withFrame holds one mutex across
//     capture and the clients' diff), so N clients cost one screen grab per
//     MinFrameInterval, never N. Clients never write while holding it.
//   - The unused fourth byte of every captured pixel is zero (FrameSource):
//     change detection compares whole pixels, so noise there would make every
//     frame look new.
package rfb

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// === the seams and the server ===

// Frame is one captured screen: Pix holds W*H pixels of 4 bytes each, rows
// top to bottom with no padding, bytes B, G, R and a fourth that MUST be 0.
type Frame struct {
	W, H int
	Pix  []byte
}

// FrameSource captures the screen (the agent's GDI capture on Windows).
// reuse is the previous frame's Pix, offered so a source need not allocate a
// frame per call; it may be ignored. Calls are serialized by the Server.
type FrameSource interface {
	Capture(reuse []byte) (Frame, error)
}

// InputSink injects the client's input into the guest (SendInput on
// Windows). Pointer coordinates are framebuffer pixels; buttons is RFB's
// mask: bit 0 left, 1 middle, 2 right, 3 wheel up, 4 wheel down. Key takes an
// X11 keysym (RFC 6143 7.5.4). Calls come from the client's reader only and
// are serialized per client; a sink shared by clients must lock.
type InputSink interface {
	Pointer(x, y int, buttons uint8)
	Key(keysym uint32, down bool)
}

// Server is an RFB screen server. The zero values of the optional fields
// take the defaults noted.
type Server struct {
	Password string // required: 1-8 significant bytes (VNC Authentication)
	Name     string // desktop name shown to clients; "" = "Cherry guest"
	Source   FrameSource
	Input    InputSink // nil = clients can only watch
	// MaxClients bounds simultaneous connections, authenticated or not (a
	// stalled handshake holds a slot until its deadline); 0 = 8.
	MaxClients int
	// MinFrameInterval is the least time between two captures, however many
	// clients ask; 0 = 50 ms.
	MinFrameInterval time.Duration
	Logf             func(string, ...any)

	failDelay time.Duration // a wrong password is answered this late; 0 = authFailDelay; tests shorten it

	once  sync.Once
	slots chan struct{}

	fmu     sync.Mutex // guards fr, at, lastErr: see withFrame
	fr      Frame
	at      time.Time
	lastErr string
}

const (
	handshakeTimeout = 15 * time.Second
	writeTimeout     = 30 * time.Second
	authFailDelay    = 500 * time.Millisecond // slows an online password guesser; costs a legitimate client nothing
	maxEncodings     = 4096
	maxHeldKeys      = 256
)

var errBadPassword = errors.New("rfb: wrong password")

func (s *Server) logf(format string, a ...any) {
	if s.Logf != nil {
		s.Logf(format, a...)
	}
}

func (s *Server) interval() time.Duration {
	if s.MinFrameInterval > 0 {
		return s.MinFrameInterval
	}
	return 50 * time.Millisecond
}

// === serving: accept, handshake, the shared capture ===

// Serve accepts clients on ln until ctx ends, then closes ln and every
// client and returns. It returns an error at once for a Server that could
// serve without authentication.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if s.Password == "" {
		ln.Close()
		return errors.New("rfb: a screen server needs a password")
	}
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		conns = map[net.Conn]struct{}{}
		stop  = make(chan struct{})
		once  sync.Once
	)
	shutdown := func() { // closes the listener and every client, once
		once.Do(func() {
			close(stop)
			ln.Close()
			mu.Lock()
			for c := range conns {
				c.Close()
			}
			mu.Unlock()
		})
	}
	defer shutdown()
	go func() {
		select {
		case <-ctx.Done():
			shutdown()
		case <-stop:
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			shutdown()
			wg.Wait()
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		mu.Lock()
		conns[c] = struct{}{}
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.ServeConn(ctx, c)
			mu.Lock()
			delete(conns, c)
			mu.Unlock()
		}()
	}
}

// ServeConn serves one client until it disconnects or ctx ends, and closes c.
func (s *Server) ServeConn(ctx context.Context, c net.Conn) {
	defer c.Close()
	if s.Password == "" {
		return
	}
	s.once.Do(func() {
		n := s.MaxClients
		if n <= 0 {
			n = 8
		}
		s.slots = make(chan struct{}, n)
	})
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.refuse(c, "too many connections")
		return
	}
	if err := s.handshake(c); err != nil {
		if !errors.Is(err, io.EOF) {
			s.logf("rfb: %s: %v", c.RemoteAddr(), err)
		}
		return
	}
	cl := &clientConn{s: s, c: c, pf: NativeFormat, wake: make(chan struct{}, 1), held: map[uint32]bool{}}
	if err := cl.serverInit(); err != nil {
		s.logf("rfb: %s: %v", c.RemoteAddr(), err)
		return
	}
	cl.serve(ctx)
}

// refuse tells a client that arrived at the security step why it is not
// served: the zero-security-types failure of RFC 6143 7.1.2.
func (s *Server) refuse(c net.Conn, reason string) {
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var v [versionLen]byte
	if _, err := io.WriteString(c, protocolVersion); err != nil {
		return
	}
	if _, err := io.ReadFull(c, v[:]); err != nil {
		return
	}
	out := binary.BigEndian.AppendUint32([]byte{0}, uint32(len(reason)))
	c.Write(append(out, reason...))
}

// handshake is version, security (VNC Authentication only) and ClientInit.
func (s *Server) handshake(c net.Conn) error {
	c.SetDeadline(time.Now().Add(handshakeTimeout))
	defer c.SetDeadline(time.Time{})
	if _, err := io.WriteString(c, protocolVersion); err != nil {
		return err
	}
	var ver [versionLen]byte
	if _, err := io.ReadFull(c, ver[:]); err != nil {
		return err
	}
	minor, err := parseVersion(ver[:])
	if err != nil {
		return err
	}
	if _, err := c.Write([]byte{1, secVNC}); err != nil { // exactly one type; never secNone
		return err
	}
	var sel [1]byte
	if _, err := io.ReadFull(c, sel[:]); err != nil {
		return err
	}
	if sel[0] != secVNC {
		return fmt.Errorf("rfb: client chose security type %d; only %d (VNC authentication) is offered", sel[0], secVNC)
	}
	var challenge, response [authChallengeLength]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return err
	}
	if _, err := c.Write(challenge[:]); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, response[:]); err != nil {
		return err
	}
	want := authResponse(s.Password, challenge)
	if subtle.ConstantTimeCompare(response[:], want[:]) != 1 {
		d := s.failDelay
		if d <= 0 {
			d = authFailDelay
		}
		time.Sleep(d)
		const reason = "authentication failed"
		out := binary.BigEndian.AppendUint32(nil, 1)
		if minor >= 8 { // 3.7 has no reason string
			out = binary.BigEndian.AppendUint32(out, uint32(len(reason)))
			out = append(out, reason...)
		}
		c.Write(out)
		return errBadPassword
	}
	if _, err := c.Write([]byte{0, 0, 0, 0}); err != nil { // SecurityResult: OK
		return err
	}
	var shared [1]byte // ClientInit: every client is served as shared
	_, err = io.ReadFull(c, shared[:])
	return err
}

// withFrame runs fn on a frame at most MinFrameInterval old, capturing a new
// one if needed. fn runs under the frame mutex: it must be CPU-only (diff,
// convert, copy) and must not keep the frame's Pix, which the next capture
// overwrites.
func (s *Server) withFrame(fn func(Frame) error) error {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	if s.fr.Pix == nil || time.Since(s.at) >= s.interval() {
		fr, err := s.Source.Capture(s.fr.Pix)
		if err == nil && !validFrame(fr) {
			err = fmt.Errorf("source returned a %dx%d frame of %d bytes", fr.W, fr.H, len(fr.Pix))
		}
		switch {
		case err == nil:
			s.fr, s.at, s.lastErr = fr, time.Now(), ""
		case s.fr.Pix == nil:
			return fmt.Errorf("rfb: capture: %w", err)
		default: // keep serving the last good frame, and do not hammer a failing source
			s.at = time.Now()
			if msg := err.Error(); msg != s.lastErr {
				s.lastErr = msg
				s.logf("rfb: capture failed, serving the last frame: %v", err)
			}
		}
	}
	return fn(s.fr)
}

func validFrame(f Frame) bool {
	return f.W > 0 && f.H > 0 && f.W <= 0xffff && f.H <= 0xffff && f.W*f.H <= MaxPixels && len(f.Pix) >= 4*f.W*f.H
}

// === one client ===

type clientConn struct {
	s *Server
	c net.Conn

	// Updater-owned.
	sentW, sentH int
	sent         []byte     // BGRX baseline of what this client has been sent; nil until the first update
	payload      []byte     // the Raw update, built under the frame mutex; what zlibMessage compresses
	parts        []wirePart // zlib clients only: where each rectangle's pixels sit in payload
	zs           zlibStream // this connection's one zlib stream (zlib.go)
	zout         []byte     // the zlib update, built after the frame mutex is let go

	mu          sync.Mutex // guards the next four, set by the reader, read by the updater
	pf          PixelFormat
	desktopSize bool
	zlib        bool // the client prefers zlib to Raw: it lists encoding 6 before encoding 0, or lists 6 and no 0
	req         request
	gen         uint64 // bumps with every request: settle drops only the request it served
	wake        chan struct{}

	// Reader-owned.
	held    map[uint32]bool // keysyms pressed and not yet released
	buttons uint8
	px, py  int
}

// request is the pending FramebufferUpdateRequest (merged: the union of the
// rectangles, incremental only if every one was).
type request struct {
	ok   bool
	incr bool
	r    rect
}

func (cl *clientConn) serverInit() error {
	var w, h int
	if err := cl.s.withFrame(func(fr Frame) error { w, h = fr.W, fr.H; return nil }); err != nil {
		return err
	}
	cl.sentW, cl.sentH = w, h
	name := cl.s.Name
	if name == "" {
		name = "Cherry guest"
	}
	msg := binary.BigEndian.AppendUint16(nil, uint16(w))
	msg = binary.BigEndian.AppendUint16(msg, uint16(h))
	msg = append(msg, NativeFormat.marshal()...)
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(name)))
	msg = append(msg, name...)
	cl.c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := cl.c.Write(msg)
	return err
}

func (cl *clientConn) serve(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := cl.updates(ctx); err != nil && ctx.Err() == nil {
			cl.s.logf("rfb: %s: %v", cl.c.RemoteAddr(), err)
		}
		cancel()
		cl.c.Close() // unblocks the reader
	}()
	err := cl.readLoop()
	cancel()
	cl.c.Close()
	<-done
	cl.releaseInput() // after both goroutines: nothing can inject any more
	if err != nil && ctx.Err() == nil && !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
		cl.s.logf("rfb: %s: %v", cl.c.RemoteAddr(), err)
	}
}

// === the client's messages and input ===

// readLoop handles the client's messages (RFC 6143 7.5) until the connection
// ends or the client breaks the protocol.
func (cl *clientConn) readLoop() error {
	var hdr [19]byte
	for {
		if _, err := io.ReadFull(cl.c, hdr[:1]); err != nil {
			return err
		}
		switch hdr[0] {
		case msgSetPixelFormat:
			if _, err := io.ReadFull(cl.c, hdr[:19]); err != nil {
				return err
			}
			pf := parsePixelFormat(hdr[3:19])
			if !pf.usable() {
				return fmt.Errorf("rfb: unsupported pixel format %+v", pf)
			}
			cl.mu.Lock()
			cl.pf = pf
			cl.mu.Unlock()
		case msgSetEncodings:
			if _, err := io.ReadFull(cl.c, hdr[:3]); err != nil {
				return err
			}
			n := int(binary.BigEndian.Uint16(hdr[1:3]))
			if n > maxEncodings {
				return fmt.Errorf("rfb: %d encodings", n)
			}
			encs := make([]byte, 4*n)
			if _, err := io.ReadFull(cl.c, encs); err != nil {
				return err
			}
			// The list is in the client's order of preference (RFC 6143 7.5.2),
			// so the first of Raw and zlib it names is the one it wants.
			resize, zlib, chosen := false, false, false
			for i := range n {
				switch enc := int32(binary.BigEndian.Uint32(encs[4*i:])); enc {
				case encDesktopSize:
					resize = true
				case encRaw, encZlib:
					if !chosen {
						zlib, chosen = enc == encZlib, true
					}
				}
			}
			cl.mu.Lock()
			cl.desktopSize, cl.zlib = resize, zlib
			cl.mu.Unlock()
		case msgUpdateRequest:
			if _, err := io.ReadFull(cl.c, hdr[:9]); err != nil {
				return err
			}
			cl.request(hdr[0] != 0, rect{int(binary.BigEndian.Uint16(hdr[1:])), int(binary.BigEndian.Uint16(hdr[3:])),
				int(binary.BigEndian.Uint16(hdr[5:])), int(binary.BigEndian.Uint16(hdr[7:]))})
		case msgKeyEvent:
			if _, err := io.ReadFull(cl.c, hdr[:7]); err != nil {
				return err
			}
			cl.key(binary.BigEndian.Uint32(hdr[3:7]), hdr[0] != 0)
		case msgPointerEvent:
			if _, err := io.ReadFull(cl.c, hdr[:5]); err != nil {
				return err
			}
			cl.pointer(int(binary.BigEndian.Uint16(hdr[1:])), int(binary.BigEndian.Uint16(hdr[3:])), hdr[0])
		case msgClientCutText:
			if _, err := io.ReadFull(cl.c, hdr[:7]); err != nil {
				return err
			}
			if err := discard(cl.c, binary.BigEndian.Uint32(hdr[3:7]), maxCutText); err != nil {
				return err
			}
		default:
			return fmt.Errorf("rfb: unknown client message %d", hdr[0])
		}
	}
}

func (cl *clientConn) request(incr bool, r rect) {
	cl.mu.Lock()
	if cl.req.ok {
		cl.req.incr = cl.req.incr && incr
		cl.req.r = cl.req.r.union(r)
	} else {
		cl.req = request{ok: true, incr: incr, r: r}
	}
	cl.gen++
	cl.mu.Unlock()
	select {
	case cl.wake <- struct{}{}:
	default:
	}
}

func (cl *clientConn) key(sym uint32, down bool) {
	if cl.s.Input == nil {
		return
	}
	switch {
	case down && (cl.held[sym] || len(cl.held) < maxHeldKeys):
		cl.held[sym] = true
	case !down:
		delete(cl.held, sym)
	}
	cl.s.Input.Key(sym, down)
}

func (cl *clientConn) pointer(x, y int, buttons uint8) {
	if cl.s.Input == nil {
		return
	}
	cl.buttons, cl.px, cl.py = buttons, x, y
	cl.s.Input.Pointer(x, y, buttons)
}

// releaseInput lets go of whatever the departed client still held.
func (cl *clientConn) releaseInput() {
	if cl.s.Input == nil {
		return
	}
	for sym := range cl.held {
		cl.s.Input.Key(sym, false)
	}
	if cl.buttons != 0 {
		cl.s.Input.Pointer(cl.px, cl.py, 0)
	}
}

// === sending screen updates ===

// updates answers update requests until ctx ends or the connection fails.
func (cl *clientConn) updates(ctx context.Context) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-cl.wake:
		}
		for {
			cl.mu.Lock()
			req, gen, pf := cl.req, cl.gen, cl.pf
			cl.mu.Unlock()
			if !req.ok {
				break
			}
			sent, err := cl.update(req, pf)
			if err != nil {
				return err
			}
			if sent {
				cl.settle(gen)
				continue
			}
			// An incremental request and nothing changed: the protocol lets
			// the server answer when there is something to say.
			select {
			case <-ctx.Done():
				return nil
			case <-cl.wake:
			case <-time.After(cl.s.interval()):
			}
		}
	}
}

// settle drops the request gen was read as, unless a newer one arrived.
func (cl *clientConn) settle(gen uint64) {
	cl.mu.Lock()
	if cl.gen == gen {
		cl.req = request{}
	}
	cl.mu.Unlock()
}

var errResized = errors.New("rfb: the screen changed size and the client does not support DesktopSize")

// update builds the answer to req from the current frame and writes it.
// sent is false when the request was incremental and nothing has changed.
func (cl *clientConn) update(req request, pf PixelFormat) (sent bool, err error) {
	cl.mu.Lock()
	resize, zlib := cl.desktopSize, cl.zlib
	cl.mu.Unlock()
	cl.payload, cl.parts = cl.payload[:0], cl.parts[:0]
	err = cl.s.withFrame(func(fr Frame) error {
		if fr.W != cl.sentW || fr.H != cl.sentH {
			if !resize {
				return errResized
			}
			// Announce the new size; the client re-requests at it. What it
			// was sent before no longer maps onto the screen.
			cl.sentW, cl.sentH, cl.sent = fr.W, fr.H, nil
			cl.payload = append(cl.payload, msgFramebufferUpd, 0, 0, 1)
			cl.payload = binary.BigEndian.AppendUint16(cl.payload, 0)
			cl.payload = binary.BigEndian.AppendUint16(cl.payload, 0)
			cl.payload = binary.BigEndian.AppendUint16(cl.payload, uint16(fr.W))
			cl.payload = binary.BigEndian.AppendUint16(cl.payload, uint16(fr.H))
			cl.payload = binary.BigEndian.AppendUint32(cl.payload, desktopSizeWire)
			sent = true
			return nil
		}
		region := req.r.clamp(fr.W, fr.H)
		var rects []rect
		switch {
		case !req.incr || cl.sent == nil:
			rects = []rect{region} // what was asked for, changed or not
			if cl.sent == nil && !region.empty() {
				// Nothing was sent yet: the baseline is "everything differs".
				cl.sent = make([]byte, 4*fr.W*fr.H)
				for i := range cl.sent {
					cl.sent[i] = 0xff
				}
			}
		default:
			rects = changedBands(fr.Pix, cl.sent, 4*fr.W, region)
			if len(rects) == 0 {
				return nil
			}
		}
		sent = true
		n := 0
		for _, r := range rects {
			if !r.empty() {
				n++
			}
		}
		cl.payload = append(cl.payload, msgFramebufferUpd, 0)
		cl.payload = binary.BigEndian.AppendUint16(cl.payload, uint16(n))
		for _, r := range rects {
			if r.empty() {
				continue
			}
			cl.payload = binary.BigEndian.AppendUint16(cl.payload, uint16(r.x))
			cl.payload = binary.BigEndian.AppendUint16(cl.payload, uint16(r.y))
			cl.payload = binary.BigEndian.AppendUint16(cl.payload, uint16(r.w))
			cl.payload = binary.BigEndian.AppendUint16(cl.payload, uint16(r.h))
			cl.payload = binary.BigEndian.AppendUint32(cl.payload, encRaw)
			start := len(cl.payload)
			cl.payload = pf.appendRect(cl.payload, fr.Pix, 4*fr.W, r.x, r.y, r.w, r.h)
			if zlib {
				cl.parts = append(cl.parts, wirePart{r, start, len(cl.payload)})
			}
			for row := r.y; row < r.y+r.h; row++ {
				o := row*4*fr.W + 4*r.x
				copy(cl.sent[o:o+4*r.w], fr.Pix[o:o+4*r.w])
			}
		}
		return nil
	})
	if err != nil || !sent {
		return false, err
	}
	out := cl.payload
	if len(cl.parts) > 0 {
		// Compressed here, after the frame mutex is let go: deflate is CPU-only
		// like everything withFrame allows, but takes 1-30 ms a frame
		// (BenchmarkFirstFrame) and every other client's capture queues on that
		// mutex. It works on cl.payload, this client's own copy of the pixels,
		// since withFrame's frame must not be kept.
		if out, err = cl.zlibMessage(int(pf.BPP) / 8); err != nil {
			return false, err
		}
	}
	cl.c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err = cl.c.Write(out)
	return err == nil, err
}
