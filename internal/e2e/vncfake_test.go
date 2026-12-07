package e2e

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
)

// fakeRFB is a VNC display for the Screen tab (#15): RFB 3.8, security None,
// a 64x48 desktop named "cherry-test" that is red except pixel (1,0), which
// is green. It answers the first full update request with one Raw rectangle,
// whatever encodings the client offered (a server that has never heard of
// zlib, #45), and reports the client's pointer ("ptr <mask> <x> <y>") and key
// ("key <down> <keysym hex>") events on the returned channel.
func fakeRFB(t *testing.T) (addr string, events <-chan string) {
	return fakeRFBWith(t, 64, 48, redWithGreenPixel)
}

// redWithGreenPixel answers with the desktop fakeRFB describes, as one Raw rectangle.
func redWithGreenPixel(c net.Conn, w, h int, _ []int32) {
	msg := []byte{0, 0, 0, 1}
	rect := make([]byte, 12)
	binary.BigEndian.PutUint16(rect[4:], uint16(w))
	binary.BigEndian.PutUint16(rect[6:], uint16(h))
	msg = append(msg, rect...)
	for i := 0; i < w*h; i++ {
		px := []byte{0, 0, 255, 0} // B,G,R,X as the client asked: red
		if i == 1 {
			px = []byte{0, 255, 0, 0}
		}
		msg = append(msg, px...)
	}
	c.Write(msg)
}

// firstUpdate answers a client's first full FramebufferUpdateRequest, given
// the encodings of its last SetEncodings, most preferred first. It may write
// in pieces and block between them (a slow link), and it writes the whole
// message, FramebufferUpdate header included: a test decides what is on the
// wire, hostile or not.
type firstUpdate func(c net.Conn, w, h int, offered []int32)

// fakeRFBWith is fakeRFB with its own answer to the first update request.
func fakeRFBWith(t *testing.T, w, h int, first firstUpdate) (addr string, events <-chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	ch := make(chan string, 256)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveRFB(c, w, h, ch, first)
		}
	}()
	return ln.Addr().String(), ch
}

func serveRFB(c net.Conn, w, h int, ch chan<- string, first firstUpdate) {
	defer c.Close()
	be := binary.BigEndian
	buf := make([]byte, 12)
	c.Write([]byte("RFB 003.008\n"))
	if _, err := io.ReadFull(c, buf[:12]); err != nil {
		return
	}
	c.Write([]byte{1, 1}) // one security type: None
	if _, err := io.ReadFull(c, buf[:1]); err != nil || buf[0] != 1 {
		return
	}
	c.Write([]byte{0, 0, 0, 0})
	if _, err := io.ReadFull(c, buf[:1]); err != nil { // ClientInit
		return
	}
	name := "cherry-test"
	init := make([]byte, 24)
	be.PutUint16(init[0:], uint16(w))
	be.PutUint16(init[2:], uint16(h))
	init[4], init[5], init[7] = 32, 24, 1
	be.PutUint32(init[20:], uint32(len(name)))
	c.Write(append(init, name...))
	sent := false
	var offered []int32
	for {
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		switch buf[0] {
		case 0: // SetPixelFormat
			io.ReadFull(c, make([]byte, 19))
		case 2: // SetEncodings
			io.ReadFull(c, buf[:3])
			encs := make([]byte, 4*int(be.Uint16(buf[1:3])))
			io.ReadFull(c, encs)
			offered = offered[:0]
			for i := 0; i+4 <= len(encs); i += 4 {
				offered = append(offered, int32(be.Uint32(encs[i:])))
			}
		case 3: // FramebufferUpdateRequest
			io.ReadFull(c, make([]byte, 9))
			if sent {
				continue
			}
			sent = true
			first(c, w, h, offered)
		case 4: // KeyEvent
			io.ReadFull(c, buf[:7])
			ch <- fmt.Sprintf("key %d %x", buf[0], be.Uint32(buf[3:7]))
		case 5: // PointerEvent
			io.ReadFull(c, buf[:5])
			ch <- fmt.Sprintf("ptr %d %d %d", buf[0], be.Uint16(buf[1:3]), be.Uint16(buf[3:5]))
		case 6: // ClientCutText
			io.ReadFull(c, buf[:7])
			io.ReadFull(c, make([]byte, be.Uint32(buf[3:7])))
		default:
			return
		}
	}
}
