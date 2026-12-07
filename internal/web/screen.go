// screen.go: the Screen tab for remote guests (#40, #44). GET /api/vnc still
// upgrades to a WebSocket, but the far end is the screen server of the guest
// bound to the running session (internal/guestscreen) instead of the
// hypervisor's loopback display (vnc.go, which stays as it is for libvirt).
//
// Invariants:
//   - The host terminates the guest-side handshake. It dials the bound guest
//     only (guestscreen.Dialer: bound guest, fixed port, inside the guest
//     networks), authenticates with the session's VNC password, and only then
//     starts relaying. The page is shown security type None: this WebSocket is
//     the same hop it has always used for libvirt's passwordless display, same
//     origin and loopback only (the Origin check is the one vnc.go applies),
//     so the password never reaches the browser or the page's JavaScript.
//     None is never spoken toward the guest: that is rfb's invariant.
//   - Why there is no screen is said in-band. An RFB server may refuse before
//     authenticating with "0 security types + a reason" (RFC 6143 7.1.2); the
//     page shows the reason instead of an empty canvas. A WebSocket that just
//     closes tells the page nothing.
//   - The relay ends with its run: when the session it started under stops or
//     is replaced, both connections are closed, so a later run's guest never
//     inherits an open screen.
//   - Bytes from the guest are passed through unparsed, as in vnc.go, but the
//     guest is hostile here: the page bounds every size it is sent (static/
//     index.html, VNC VIEWER section), including how far a zlib rectangle
//     inflates (ZLIB RECTANGLES). That the stream is passed through is also
//     what lets the page's own SetEncodings reach the guest: the page offers
//     zlib, the guest's screen server answers in it, and the slow tunnel to
//     the UI carries it compressed (#45). Parsing it here would mean
//     inflating it here.
package web

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/net/websocket"

	"github.com/anubhavg-icpl/cherry/internal/guestscreen"
)

const (
	screenConnectBudget = 20 * time.Second // dial + guest authentication
	pageHandshakeBudget = 15 * time.Second
)

func (s *Server) relayGuestScreen(ws *websocket.Conn) {
	defer ws.Close()
	ws.PayloadType = websocket.BinaryFrame
	ctx, cancel := context.WithTimeout(s.life, screenConnectBudget)
	guest, run, err := s.d.Screen.Open(ctx)
	cancel()
	if err != nil {
		// Not having a screen yet is a normal state, not a host problem.
		if !errors.Is(err, guestscreen.ErrNoRun) && !errors.Is(err, guestscreen.ErrNoGuest) && !errors.Is(err, guestscreen.ErrNoScreen) {
			s.d.Logf("web: screen: %v", err)
		}
		refusePage(ws, guestscreen.Explain(err))
		return
	}
	defer guest.Close()
	clientInit, err := pageHandshake(ws)
	if err != nil {
		s.d.Logf("web: screen: page handshake: %v", err)
		return
	}
	if _, err := guest.Write([]byte{clientInit}); err != nil {
		return
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() { // the run ending, or the server closing, ends the screen
		t := time.NewTicker(s.screenPoll)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-s.life.Done():
			case <-t.C:
				if s.d.Screen.Running(run) {
					continue
				}
			}
			ws.Close()
			guest.Close()
			return
		}
	}()
	done := make(chan struct{}, 2)
	go func() { io.Copy(guest, ws); done <- struct{}{} }()
	go func() { io.Copy(ws, guest); done <- struct{}{} }()
	<-done // either side closed: the deferred closes end the other copy
}

// pageHandshake is the RFB version and security exchange with the page as
// its server, offering security type None (see the file comment for why that
// is acceptable on this hop). It returns the page's ClientInit byte, which the
// caller forwards to the guest: the guest-side handshake is already done.
func pageHandshake(ws *websocket.Conn) (clientInit byte, err error) {
	ws.SetDeadline(time.Now().Add(pageHandshakeBudget))
	defer ws.SetDeadline(time.Time{})
	if _, err = io.WriteString(ws, "RFB 003.008\n"); err != nil {
		return 0, err
	}
	var v [12]byte
	if _, err = io.ReadFull(ws, v[:]); err != nil {
		return 0, err
	}
	if string(v[:]) != "RFB 003.008\n" && string(v[:]) != "RFB 003.007\n" {
		return 0, fmt.Errorf("the page spoke %q, not RFB 3.7 or 3.8", v[:])
	}
	if _, err = ws.Write([]byte{1, 1}); err != nil { // one security type: None
		return 0, err
	}
	var sel [1]byte
	if _, err = io.ReadFull(ws, sel[:]); err != nil {
		return 0, err
	}
	if sel[0] != 1 {
		return 0, fmt.Errorf("the page chose security type %d, not None", sel[0])
	}
	if v[10] == '8' { // 3.8 answers None with a SecurityResult; 3.7 does not
		if _, err = ws.Write([]byte{0, 0, 0, 0}); err != nil {
			return 0, err
		}
	}
	var ci [1]byte
	if _, err = io.ReadFull(ws, ci[:]); err != nil {
		return 0, err
	}
	return ci[0], nil
}

// refusePage tells the page why there is no screen: the RFB greeting, then
// zero security types and the reason (RFC 6143 7.1.2).
func refusePage(ws *websocket.Conn, reason string) {
	ws.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(ws, "RFB 003.008\n"); err != nil {
		return
	}
	var v [12]byte
	if _, err := io.ReadFull(ws, v[:]); err != nil {
		return
	}
	msg := binary.BigEndian.AppendUint32([]byte{0}, uint32(len(reason)))
	ws.Write(append(msg, reason...))
}
