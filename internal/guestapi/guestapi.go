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
	"sync"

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
	// ScanDrop scans a newly stored drop (#31: YARA) and records what it
	// finds; called once per distinct content, before the reply. nil = none.
	ScanDrop func(path, sha256 string)
	Logf     func(string, ...any)

	dropMu sync.Mutex // one drop at a time: the per-session caps are check-then-write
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

func (s *Server) current(w http.ResponseWriter, _ *http.Request) {
	s.Store.Touch()
	if id, active := s.Store.Current(); active {
		text(w, []byte(id))
		return
	}
	text(w, []byte("no"))
}

// runURL serves the URL only while a session runs: a guest polling between
// runs must not reopen the last one.
func (s *Server) runURL(w http.ResponseWriter, r *http.Request) {
	s.Store.Touch()
	b, err := os.ReadFile(s.RunURL)
	if _, active := s.Store.Current(); err != nil || !active || s.RunURL == "" {
		http.NotFound(w, r)
		return
	}
	text(w, b)
}

// autorun serves the entry to start, only while a session runs.
func (s *Server) autorun(w http.ResponseWriter, r *http.Request) {
	s.Store.Touch()
	b, err := os.ReadFile(s.Autorun)
	if _, active := s.Store.Current(); err != nil || !active || s.Autorun == "" {
		http.NotFound(w, r)
		return
	}
	text(w, b)
}

func (s *Server) download(w http.ResponseWriter, r *http.Request) {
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
func (s *Server) post(w http.ResponseWriter, r *http.Request) {
	s.Store.Touch()
	if _, active := s.Store.Current(); !active {
		http.Error(w, "no active session", http.StatusConflict)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPost))
	if err != nil {
		http.Error(w, "request too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	if _, err := s.Store.Append(r.PathValue("typ"), body); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	text(w, []byte("Data received"))
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	if s.Logf != nil {
		s.Logf("guestapi: %v", err)
	}
	http.Error(w, "internal error", http.StatusInternalServerError)
}
