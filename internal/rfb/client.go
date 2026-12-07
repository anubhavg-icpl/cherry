// client.go: the host's half. Authenticate runs the security handshake of a
// guest's screen server (the Screen tab's relay uses it and then passes the
// rest of the stream through), Open/Start go on to the server's greeting,
// and Grab/Screenshot fetch one frame (replay screenshots).
//
// Invariants:
//   - The client authenticates with a password or not at all: a server that
//     offers no VNC Authentication (None only, or something exotic) is
//     refused with *NoPasswordAuthError, never talked to without a password.
//     Whoever listens on the guest's screen port is trusted with the analyst's
//     keystrokes only after proving the session password.
//   - The peer is a guest, so its sizes are hostile: the framebuffer is
//     bounded by MaxPixels before anything is allocated, rectangles must lie
//     inside it, and every string and skipped message has a byte limit.
//   - It offers Raw only, never zlib: it runs on the host, beside the guest,
//     and the slow link of #45 is the analyst's tunnel to the UI, which the
//     page's own zlib decoder answers (zlib.go). A decompressor fed by a
//     hostile guest would be one more thing to bound, for nothing gained here.
package rfb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"io"
	"net"
	"time"
)

// ErrAuthFailed: the server refused the password (a wrong or stale one).
var ErrAuthFailed = errors.New("rfb: the server refused the password")

// RefusedError is a server declining the connection before authentication,
// with its reason (RFC 6143 7.1.2: zero security types).
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "rfb: the server refused the connection: " + e.Reason }

// NoPasswordAuthError is a server that offers no VNC Authentication.
type NoPasswordAuthError struct{ Offered []byte }

func (e *NoPasswordAuthError) Error() string {
	return fmt.Sprintf("rfb: the server offers no password authentication (security types %v); refusing to connect without one", e.Offered)
}

// Authenticate runs the RFB version and security handshake over rw as a
// client, with VNC Authentication and password, and returns once the server
// has accepted it: rw is then at ClientInit.
func Authenticate(rw io.ReadWriter, password string) error {
	var ver [versionLen]byte
	if _, err := io.ReadFull(rw, ver[:]); err != nil {
		return err
	}
	minor, err := parseVersion(ver[:])
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(rw, "RFB 003.%03d\n", minor); err != nil {
		return err
	}
	var n [1]byte
	if _, err := io.ReadFull(rw, n[:]); err != nil {
		return err
	}
	if n[0] == 0 {
		reason, err := readString(rw, maxName)
		if err != nil {
			return err
		}
		return &RefusedError{reason}
	}
	types := make([]byte, n[0])
	if _, err := io.ReadFull(rw, types); err != nil {
		return err
	}
	if !bytes.Contains(types, []byte{secVNC}) {
		return &NoPasswordAuthError{types}
	}
	var challenge [authChallengeLength]byte
	if _, err := rw.Write([]byte{secVNC}); err != nil {
		return err
	}
	if _, err := io.ReadFull(rw, challenge[:]); err != nil {
		return err
	}
	resp := authResponse(password, challenge)
	if _, err := rw.Write(resp[:]); err != nil {
		return err
	}
	var res [4]byte
	if _, err := io.ReadFull(rw, res[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(res[:]) != 0 {
		if minor >= 8 {
			if reason, err := readString(rw, maxName); err == nil && reason != "" {
				return fmt.Errorf("%w (%s)", ErrAuthFailed, reason)
			}
		}
		return ErrAuthFailed
	}
	return nil
}

// Init is a server's ServerInit (RFC 6143 7.3.2).
type Init struct {
	W, H int
	PF   PixelFormat
	Name string
}

// Open authenticates, sends ClientInit (shared) and reads ServerInit. A
// framebuffer that is empty or over MaxPixels is an error.
func Open(rw io.ReadWriter, password string) (Init, error) {
	if err := Authenticate(rw, password); err != nil {
		return Init{}, err
	}
	return Start(rw)
}

// Start is Open's second half, for a connection that already authenticated:
// ClientInit (shared), then ServerInit.
func Start(rw io.ReadWriter) (Init, error) {
	if _, err := rw.Write([]byte{1}); err != nil {
		return Init{}, err
	}
	var h [24]byte
	if _, err := io.ReadFull(rw, h[:]); err != nil {
		return Init{}, err
	}
	in := Init{W: int(binary.BigEndian.Uint16(h[0:])), H: int(binary.BigEndian.Uint16(h[2:])), PF: parsePixelFormat(h[4:20])}
	nameLen := binary.BigEndian.Uint32(h[20:])
	if nameLen > maxName {
		return Init{}, fmt.Errorf("rfb: a %d byte desktop name", nameLen)
	}
	name := make([]byte, nameLen)
	if _, err := io.ReadFull(rw, name); err != nil {
		return Init{}, err
	}
	in.Name = string(name)
	if in.W == 0 || in.H == 0 || int64(in.W)*int64(in.H) > MaxPixels { // int64: 65535*65535 overflows a 32-bit int
		return Init{}, fmt.Errorf("rfb: the server announced a %dx%d screen (limit %d pixels)", in.W, in.H, MaxPixels)
	}
	return in, nil
}

// Grab takes c, an open connection to a screen server, authenticates, and
// returns the whole screen once (Screenshot). ctx bounds it (a deadline of 30 s
// applies without one). The caller closes c.
func Grab(ctx context.Context, c net.Conn, password string) (*image.RGBA, error) {
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(30 * time.Second)
	}
	c.SetDeadline(dl)
	defer context.AfterFunc(ctx, func() { c.Close() })()
	in, err := Open(c, password)
	if err != nil {
		return nil, err
	}
	return Screenshot(c, in)
}

// Screenshot asks an opened connection (Open or Start returned in) for the whole
// screen once, in the native format with Raw encoding, and decodes the
// answer. It sets no deadline: the caller bounds the connection.
func Screenshot(c io.ReadWriter, in Init) (*image.RGBA, error) {
	// SetPixelFormat (native), SetEncodings (Raw only), then one
	// non-incremental request for everything.
	req := append([]byte{msgSetPixelFormat, 0, 0, 0}, NativeFormat.marshal()...)
	req = append(req, msgSetEncodings, 0, 0, 1, 0, 0, 0, encRaw)
	req = append(req, msgUpdateRequest, 0, 0, 0, 0, 0)
	req = binary.BigEndian.AppendUint16(req, uint16(in.W))
	req = binary.BigEndian.AppendUint16(req, uint16(in.H))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	img := image.NewRGBA(image.Rect(0, 0, in.W, in.H))
	row := make([]byte, 4*in.W)
	var covered int
	var hdr [12]byte
	for covered < in.W*in.H {
		if _, err := io.ReadFull(c, hdr[:1]); err != nil {
			return nil, err
		}
		switch hdr[0] {
		case msgFramebufferUpd:
			if _, err := io.ReadFull(c, hdr[:3]); err != nil {
				return nil, err
			}
			for range binary.BigEndian.Uint16(hdr[1:3]) {
				if _, err := io.ReadFull(c, hdr[:12]); err != nil {
					return nil, err
				}
				x, y := int(binary.BigEndian.Uint16(hdr[0:])), int(binary.BigEndian.Uint16(hdr[2:]))
				w, h := int(binary.BigEndian.Uint16(hdr[4:])), int(binary.BigEndian.Uint16(hdr[6:]))
				if enc := int32(binary.BigEndian.Uint32(hdr[8:])); enc != encRaw {
					return nil, fmt.Errorf("rfb: the server sent encoding %d; only Raw was asked for", enc)
				}
				if w == 0 || h == 0 || x+w > in.W || y+h > in.H {
					return nil, fmt.Errorf("rfb: a %dx%d rectangle at %d,%d does not fit the %dx%d screen", w, h, x, y, in.W, in.H)
				}
				for r := range h {
					if _, err := io.ReadFull(c, row[:4*w]); err != nil {
						return nil, err
					}
					dst := img.Pix[(y+r)*img.Stride+4*x:]
					for i := range w { // B, G, R, unused -> R, G, B, opaque
						dst[4*i], dst[4*i+1], dst[4*i+2], dst[4*i+3] = row[4*i+2], row[4*i+1], row[4*i], 0xff
					}
				}
				covered += w * h
			}
		case msgBell:
		case msgServerCutText:
			if _, err := io.ReadFull(c, hdr[:7]); err != nil {
				return nil, err
			}
			if err := discard(c, binary.BigEndian.Uint32(hdr[3:7]), maxCutText); err != nil {
				return nil, err
			}
		default: // includes SetColourMapEntries: never asked for, we are true colour
			return nil, fmt.Errorf("rfb: unexpected server message %d", hdr[0])
		}
	}
	return img, nil
}
