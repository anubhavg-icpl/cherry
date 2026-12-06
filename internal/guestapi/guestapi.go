// Package guestapi is the HTTP API the guest talks to (port 8000), Windows or Linux.
//
// WIRE CONTRACT with the guest agent (internal/agent); change both together:
//
//	GET  /agent.exe        the Windows guest agent (cmd/cherry-agent, GOOS=windows build)
//	GET  /agent-linux      the Linux guest agent (cmd/cherry-agent, GOOS=linux static build)
//	GET  /install          the bootstrap one-liners, Windows and Linux (vm.InstallCommand)
//	GET  /currentsession*  keepalive; body is the session uuid, or exactly "no"
//	GET  /download*        the sample zip (db/current.zip); 404 on a URL run
//	GET  /url              a URL run's URL as text (db/current.url, #19); 404 on a file run
//	GET  /ca.cer           DER root CA of the host MITM proxy, for certutil -addstore root
//	POST /api/post/<type>  keepalive; body is one JSON value, appended as an event; reply "Data received".
//	                       Outside an active session: 409, nothing stored.
//	POST /api/drop         raw bytes of a file the guest saw appear (drop.go), guest path in
//	                       X-Cherry-Path (path-escaped); stored by SHA-256, recorded as a "drop" event.
//	POST /api/screen       {"password": "..."}: the password of the guest's screen server (RFB on
//	                       config.ScreenPort), remote mode only (screen.go). The host dials the
//	                       caller's own address; the guest never names a host or port.
//
// ONE GUEST PER SESSION (session/guest.go, bind.go): the first guest address
// to GET /currentsession, /download or /url while a session runs claims it
// (or only the address the run named). Every other address gets "no" from
// /currentsession and 409 from /download, /url, /autorun, /api/post,
// /api/drop and /api/screen while that session runs; posts, drops and screen
// reports before any claim are 409 too. The address is r.RemoteAddr: nothing proxies the guest API (it
// is served straight off the netguard listener in cmd/cherry), so it is the
// guest's own. Never put a proxy in front without carrying the guest
// address through, or every guest would look like one.
//
// Host IP: taken from the local address the guest connected to, i.e. the
// bridge IP. That is the address the guest can reach, so no shared "srv_ip"
// state has to be kept in sync with the VM manager (the Python's srv_ip went
// stale or None).
package guestapi

import (
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"strings"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

// MaxPost bounds a guest POST. proctree dumps run to a few MB; the guest
// runs malware, so the bound is what stops it exhausting host memory.
const MaxPost = 64 << 20

type Server struct {
	Store          *session.Store
	AgentExe       string                             // path to the built cherry-agent.exe
	AgentLinux     string                             // path to the built Linux agent
	SampleZip      string                             // path to db/current.zip
	RunURL         string                             // path to db/current.url
	Autorun        string                             // path to db/current.autorun; "" = never
	CACert         []byte                             // DER; nil disables /ca.cer
	InstallCommand func(osName, hostIP string) string // vm.InstallCommand
	DropsDir       func(session string) string        // config.DropsDir; nil refuses drops
	// ScanDrop scans a newly stored drop (#31: YARA, capa, malware
	// configuration extraction #39) and records what it finds in session id;
	// called once per distinct content, before the reply. nil = none.
	ScanDrop func(id, path, sha256 string)
	Logf     func(string, ...any)

	refusals refusals // bind.go
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /agent.exe", func(w http.ResponseWriter, r *http.Request) {
		s.serveAgent(w, r, s.AgentExe, "cherry-agent.exe", "application/vnd.microsoft.portable-executable")
	})
	mux.HandleFunc("GET /agent-linux", func(w http.ResponseWriter, r *http.Request) {
		s.serveAgent(w, r, s.AgentLinux, "cherry-agent", "application/octet-stream")
	})
	mux.HandleFunc("GET /install", s.instCmd)
	mux.HandleFunc("GET /ca.cer", s.ca)
	mux.HandleFunc("POST /api/post/{typ}", s.post)
	mux.HandleFunc("POST /api/drop", s.drop)
	mux.HandleFunc("POST /api/screen", s.screen)
	mux.HandleFunc("GET /url", s.runURL)
	mux.HandleFunc("GET /autorun", s.autorun)
	// Prefix routes: the guest protocol has always matched these with startswith, so
	// keep accepting query strings or suffixes after them.
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/currentsession"):
			s.current(w, r)
		case strings.HasPrefix(r.URL.Path, "/download"):
			s.download(w, r)
		default:
			http.NotFound(w, r)
		}
	})
	return mux
}

func hostIP(r *http.Request) string {
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if h, _, err := net.SplitHostPort(a.String()); err == nil {
			return h
		}
	}
	return "localhost"
}

func text(w http.ResponseWriter, b []byte) {
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write(b)
}

func (s *Server) serveAgent(w http.ResponseWriter, r *http.Request, path, name, ctype string) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		http.Error(w, "guest agent not built: run `just build`", http.StatusNotFound)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", ctype)
	http.ServeContent(w, r, name, fi.ModTime(), f)
}

// instCmd lists both commands: the request does not say which guest it is,
// and the analyst copies the one for the VM in front of them.
func (s *Server) instCmd(w http.ResponseWriter, r *http.Request) {
	ip := hostIP(r)
	text(w, []byte("Windows (Command Prompt as administrator):\n"+s.InstallCommand("win10", ip)+
		"\n\nLinux (terminal, as a user who can sudo):\n"+s.InstallCommand("linux-deb", ip)+"\n"))
}

func (s *Server) ca(w http.ResponseWriter, r *http.Request) {
	if s.CACert == nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	_, _ = w.Write(s.CACert)
}

// current answers "no" to every guest but the session's own, so a second
// guest never learns the session and its agent never starts collecting.
func (s *Server) current(w http.ResponseWriter, r *http.Request) {
	id, err := s.claim(r)
	s.touch(err)
	if err != nil {
		text(w, []byte("no"))
		return
	}
	text(w, []byte(id))
}

// runURL serves the URL only while a session runs: a guest polling between
// runs must not reopen the last one.
func (s *Server) runURL(w http.ResponseWriter, r *http.Request) {
	_, err := s.claim(r)
	s.touch(err)
	if errors.Is(err, session.ErrNotSessionGuest) {
		http.Error(w, conflictText(err), http.StatusConflict)
		return
	}
	b, rerr := os.ReadFile(s.RunURL)
	if err != nil || rerr != nil || s.RunURL == "" {
		http.NotFound(w, r)
		return
	}
	text(w, b)
}

// autorun serves the entry to start, only while a session runs and only to
// its guest.
func (s *Server) autorun(w http.ResponseWriter, r *http.Request) {
	_, err := s.sessionFor(r)
	s.touch(err)
	if errors.Is(err, session.ErrNotSessionGuest) {
		http.Error(w, conflictText(err), http.StatusConflict)
		return
	}
	b, rerr := os.ReadFile(s.Autorun)
	if err != nil || rerr != nil || s.Autorun == "" {
		http.NotFound(w, r)
		return
	}
	text(w, b)
}

// download claims a running session like /currentsession. Outside a
// session it serves the zip as it always has.
func (s *Server) download(w http.ResponseWriter, r *http.Request) {
	if _, err := s.claim(r); errors.Is(err, session.ErrNotSessionGuest) {
		http.Error(w, conflictText(err), http.StatusConflict)
		return
	}
	f, err := os.Open(s.SampleZip)
	if errors.Is(err, os.ErrNotExist) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.fail(w, err)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		s.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	http.ServeContent(w, r, "current.zip", fi.ModTime(), f) // streams; no whole-file buffering
}

// post appends to the ACTIVE session only. The guest runs malware, which can
// forge agent posts; once the analyst stops a run its record must not change
// (the proxy drops traffic outside a session for the same reason). Posts
// still count as keepalives. 409 tells a real agent the session is over.
//
// Only the session's guest may post (bind.go), and never a type the host
// writes itself (hostOnly): the guest runs malware, which could otherwise
// post a fake "yara" match or "samplefile" and steer the verdict.
// hostOnly are the event types the host records itself: guest binding
// (session/guest.go), sample info (web/run.go), sample files and their
// static information (web/samplefiles.go), YARA/capa/IDS results and
// extracted malware configurations (cmd/cherry, internal/malcfg), proxy and
// DNS records (internal/capture) and drops (drop.go). analysis trusts them as
// host-written, so a guest post of any of them is refused. Keep this list in
// step with every Store.Append/AppendTo type outside this handler.
var hostOnly = map[string]bool{
	"guest": true, "sample": true, "samplefile": true, "static": true, "yara": true, "capa": true,
	"malconfig": true, "ids": true, "httpdump": true, "dns": true, "drop": true,
}

func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	_, err := s.sessionFor(r)
	s.touch(err)
	if err != nil {
		http.Error(w, conflictText(err), http.StatusConflict)
		return
	}
	typ := r.PathValue("typ")
	if hostOnly[typ] {
		http.Error(w, "event type reserved for the host", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPost))
	if err != nil {
		http.Error(w, "request too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	switch _, err := s.Store.AppendFrom(guestAddr(r), typ, body); {
	case errors.Is(err, session.ErrNoActiveSession), errors.Is(err, session.ErrNotSessionGuest):
		http.Error(w, conflictText(err), http.StatusConflict) // the session ended while the body arrived
	case err != nil:
		http.Error(w, err.Error(), http.StatusBadRequest)
	default:
		text(w, []byte("Data received"))
	}
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if s.Logf != nil {
		s.Logf("guestapi: %v", err)
	}
	http.Error(w, "internal error", http.StatusInternalServerError)
}
