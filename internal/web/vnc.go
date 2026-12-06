// vnc.go: the VM screen in the browser (#15). GET /api/vnc upgrades to a
// WebSocket and relays raw bytes, both ways, to the VM's VNC display; the
// RFB protocol itself is spoken by the page (static/index.html, VNC
// VIEWER section), so this file never parses guest-controlled pixels.
//
// Invariants:
//   - Same origin only. A WebSocket upgrade is a GET, so the cross-origin
//     guard on unsafe methods does not cover it, and any page the analyst
//     visits could otherwise open the sandbox's keyboard and mouse. The
//     Origin must name the very host:port the request came to; ServeHTTP
//     has already refused non-local Host headers (DNS rebinding).
//   - The VNC display is loopback-only and passwordless (vm/xmlgen.go):
//     this bridge, behind the UI's own loopback listener, is how it is
//     reached from a browser.
//   - Frames to the browser are binary; one relay per connection, closed
//     with the other side.
//
// Remote guests have no hypervisor display: handleVNC hands the same
// same-origin WebSocket to screen.go instead.
package web

import (
	"io"
	"net"
	"net/http"
	"net/url"
	"time"

	"golang.org/x/net/websocket"
)

func (s *Server) handleVNC(w http.ResponseWriter, r *http.Request) {
	relay := s.relayVNC
	switch {
	case s.d.Screen != nil: // remote guests: screen.go; VNCAddr plays no part
		relay = s.relayGuestScreen
	case s.d.VNCAddr == "":
		writeErr(w, 404, "no VNC display configured")
		return
	}
	websocket.Server{
		Handshake: func(cfg *websocket.Config, r *http.Request) error {
			o, err := url.Parse(r.Header.Get("Origin"))
			if err != nil || o.Host == "" || o.Host != r.Host || (o.Scheme != "http" && o.Scheme != "https") {
				return errCrossOrigin
			}
			cfg.Origin = o
			return nil
		},
		Handler: relay,
	}.ServeHTTP(w, r)
}

type vncError string

func (e vncError) Error() string { return string(e) }

const errCrossOrigin = vncError("VNC: cross-origin WebSocket refused")

func (s *Server) relayVNC(ws *websocket.Conn) {
	defer ws.Close()
	ws.PayloadType = websocket.BinaryFrame
	vnc, err := net.DialTimeout("tcp", s.d.VNCAddr, 5*time.Second)
	if err != nil {
		// The page sees the socket close before the RFB greeting and says
		// the VM is not running.
		s.d.Logf("web: vnc: %v", err)
		return
	}
	defer vnc.Close()
	done := make(chan struct{}, 2)
	go func() { io.Copy(vnc, ws); done <- struct{}{} }()
	go func() { io.Copy(ws, vnc); done <- struct{}{} }()
	<-done // either side closed: the deferred closes end the other copy
}
