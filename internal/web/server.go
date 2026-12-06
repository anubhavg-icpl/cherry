// Package web is the analyst UI: one http.Handler serving an embedded
// single-page app plus a small JSON API.
//
// Invariants:
//   - All run state (active run, screenshot loop) lives on Server behind one
//     mutex. The Python UI kept it in process-wide globals shared by every
//     browser tab; two Servers here are fully independent.
//   - Collaborators are consumer-side interfaces (VM, Builder, Classifier) so
//     this package imports no implementation and tests use plain fakes.
//   - Nothing here may block on the VM viewer: /api/stop returns immediately
//     (the Python joined the vncviewer thread and froze the UI).
//   - The page renders event data with textContent only: it is attacker-
//     controlled malware output.
package web

import (
	"context"
	"embed"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/analysis"
	"github.com/anubhavg-icpl/cherry/internal/config"
	"github.com/anubhavg-icpl/cherry/internal/guestos"
	"github.com/anubhavg-icpl/cherry/internal/guestscreen"
	"github.com/anubhavg-icpl/cherry/internal/session"
)

//go:embed static/index.html
var staticFS embed.FS

// VM is what the UI needs from the hypervisor layer.
type VM interface {
	Setup(osName, iso, hostIP string) (string, error)
	InstallRun(osName string) error
	FinishInstall(osName string) error
	Run(osName string, offline bool) error // offline: walled in to the host (#34)
	Stop(osName string) error
	Screenshot(osName string) ([]byte, error) // PNG
	HostIP(osName string) string
	LaunchViewer() error
}

// Builder turns raw events into the cards for one point in time.
type Builder interface {
	Build(events []session.Event, until int64) analysis.View // until = unix ms, 0 = all
}

// Classifier is the LLM verdict on a single observation.
type Classifier interface {
	Classify(ctx context.Context, summary string) (malicious bool, explanation string, err error)
}

// Deps is everything New needs; all fields except Logf, Firewall, VNCAddr and Screen are required.
type Deps struct {
	Cfg            config.Config
	Store          *session.Store
	VM             VM
	Builder        Builder
	AI             Classifier
	InstallCommand func(osName, hostIP string) string
	Logf           func(string, ...any)
	// VNCAddr is the VM's VNC display ("127.0.0.1:5901"), bridged to the
	// page at /api/vnc (#15); "" disables the Screen tab's connection.
	VNCAddr string
	// Screen, when set, is remote-guest mode (#40, #44): /api/vnc bridges to
	// the screen server of the guest bound to the running session instead of
	// VNCAddr, which is then ignored (screen.go). nil = hypervisor mode.
	Screen *guestscreen.Dialer
	// Firewall reports why the capture firewall is not in place (nil error =
	// in place). A sample never runs without it (#23); nil skips the check.
	Firewall func() error
	// PCAP records the running VM's packets into path until ctx ends (#29,
	// pcap.Recorder.Record on the VM's interface); nil = no packet capture.
	PCAP func(ctx context.Context, osName, path string) error
	// AfterPCAP analyses a finished run's capture (#30: Suricata) and records
	// what it finds in session id. Called once PCAP returns; ctx ends when
	// the Server closes. nil = no post-run analysis.
	AfterPCAP func(ctx context.Context, id, path string)
	// ScanFile scans one of the submitted sample's files, stored at path
	// in session id's drops (samplefiles.go), and records what it finds
	// there: the same hook as guestapi.Server.ScanDrop. nil = not scanned.
	ScanFile func(id, path, sha256 string)
	// GuestNets are the guest networks (host address + length, as
	// vm.Manager.GuestNets); a run's optional "guest" must be inside one.
	// nil = a run cannot name its guest.
	GuestNets func() []netip.Prefix
}

// Server implements http.Handler.
type Server struct {
	d   Deps
	mux *http.ServeMux
	// life ends in Close, so post-run work (AfterPCAP) stops instead of
	// holding shutdown for as long as an IDS pass may take.
	life    context.Context
	endLife context.CancelFunc

	// screenshotEvery is a field (not a const) so tests can run the loop fast.
	screenshotEvery time.Duration
	// screenPoll is how often a remote screen relay checks that its run is
	// still the running one (screen.go); a field so tests need not wait.
	screenPoll time.Duration

	// unit scales run limits (time.Second; tests shrink it); now is the clock.
	unit time.Duration
	now  func() time.Time

	mu       sync.Mutex // guards the fields below
	busy     bool       // a run is booting or active; second /api/run gets 409
	offline  bool       // the current run is offline (#34); meaningful only while running
	running  bool       // run fully started
	osName   string
	runID    string             // session id of the run
	cancel   context.CancelFunc // stops the screenshot loop
	deadline time.Time          // zero = no run limit
	timer    *time.Timer        // auto-stop at deadline

	loops sync.WaitGroup

	guarded http.Handler // mux behind cross-origin protection; see ServeHTTP
}

func New(d Deps) *Server {
	if d.Logf == nil {
		d.Logf = func(string, ...any) {}
	}
	s := &Server{d: d, mux: http.NewServeMux(), screenshotEvery: 3 * time.Second, screenPoll: time.Second, unit: time.Second, now: time.Now}
	s.life, s.endLife = context.WithCancel(context.Background())
	sub, _ := fs.Sub(staticFS, "static")
	s.mux.Handle("GET /", http.FileServerFS(sub))
	s.mux.HandleFunc("GET /api/state", s.handleState)
	s.mux.HandleFunc("POST /api/setup", s.handleSetup)
	s.mux.HandleFunc("POST /api/install", s.handleInstall)
	s.mux.HandleFunc("POST /api/finish", s.handleFinish)
	s.mux.HandleFunc("POST /api/run", s.handleRun)
	s.mux.HandleFunc("POST /api/stop", s.handleStop)
	s.mux.HandleFunc("POST /api/extend", s.handleExtend)
	s.mux.HandleFunc("GET /api/sessions", s.handleSessions)
	s.mux.HandleFunc("GET /api/sessions/{id}/view", s.handleView)
	s.mux.HandleFunc("GET /api/sessions/{id}/screenshot", s.handleScreenshot)
	s.mux.HandleFunc("GET /api/sessions/{id}/report", s.handleReport)
	s.mux.HandleFunc("GET /api/sessions/{id}/iocs", s.handleIOCs)
	s.mux.HandleFunc("GET /api/sessions/{id}/drops/{sha256}", s.handleDrop)
	s.mux.HandleFunc("GET /api/sessions/{id}/pcap", s.handlePCAP)
	s.mux.HandleFunc("PATCH /api/sessions/{id}", s.handleSetMeta)
	s.mux.HandleFunc("DELETE /api/sessions/{id}", s.handleDelete)
	s.mux.HandleFunc("POST /api/ai", s.handleAI)
	s.mux.HandleFunc("GET /api/vnc", s.handleVNC)
	s.guarded = http.NewCrossOriginProtection().Handler(s.mux)
	return s
}

// ServeHTTP guards every request before routing (issue #12): the UI drives a
// VM that runs malware, so no other web page may use it.
//   - Host must be an IP literal or "localhost". A DNS-rebinding page reaches
//     127.0.0.1 under ITS OWN domain name, so its requests carry that name and
//     are refused (421), including GETs that would leak session data.
//   - Unsafe methods must be same-origin (http.CrossOriginProtection, using
//     Sec-Fetch-Site / Origin), so a cross-site form cannot start a run.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !localHost(r.Host) {
		http.Error(w, "Cherry answers only on its own address, e.g. http://127.0.0.1:5006", http.StatusMisdirectedRequest)
		return
	}
	s.guarded.ServeHTTP(w, r)
}

// localHost reports whether a Host header names this machine by address or as
// "localhost" (never by a domain name an attacker could point here).
func localHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport // no port
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	_, err = netip.ParseAddr(host)
	return err == nil
}

// Close stops the screenshot loop and waits for it, so no file is written
// after the caller tears the data directory down.
func (s *Server) Close() {
	s.mu.Lock()
	if s.cancel != nil {
		s.cancel()
	}
	if s.timer != nil {
		s.timer.Stop()
	}
	s.mu.Unlock()
	s.endLife()
	s.loops.Wait()
}

// --- helpers ---------------------------------------------------------------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// decode reads a small JSON body; the 1 MiB cap keeps a bad client from
// ballooning memory (uploads use their own streaming path).
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "bad JSON body: "+err.Error())
		return false
	}
	return true
}

func validOS(os string) bool { _, ok := guestos.Lookup(os); return ok }

var badOS = "unsupported os (want one of " + guestos.Names() + ")"

// osBody decodes {os} and rejects anything but a guestos name.
func osBody(w http.ResponseWriter, r *http.Request) (string, bool) {
	var b struct {
		OS string `json:"os"`
	}
	if !decode(w, r, &b) {
		return "", false
	}
	if !validOS(b.OS) {
		writeErr(w, http.StatusBadRequest, badOS)
		return "", false
	}
	return b.OS, true
}

// --- simple VM actions -----------------------------------------------------

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	id, _ := s.d.Store.Current()
	s.mu.Lock()
	running, osName, deadline := s.running, s.osName, s.deadline
	s.mu.Unlock()
	var seen *time.Time
	if t := s.d.Store.LastSeen(); !t.IsZero() {
		seen = &t
	}
	// remaining_ms (null = no limit) is relative so the page's clock skew
	// does not matter; it counts down locally between polls.
	var remaining *int64
	if running && !deadline.IsZero() {
		ms := max(deadline.Sub(s.now()).Milliseconds(), 0)
		remaining = &ms
	}
	fw := ""
	if err := s.firewallErr(); err != nil {
		fw = err.Error()
	}
	writeJSON(w, 200, map[string]any{"running": running, "os": osName, "session": id, "last_seen": seen, "remaining_ms": remaining, "firewall_error": fw})
}

func (s *Server) firewallErr() error {
	if s.d.Firewall == nil {
		return nil
	}
	return s.d.Firewall()
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var b struct{ OS, ISO, IP string }
	if !decode(w, r, &b) {
		return
	}
	if !validOS(b.OS) {
		writeErr(w, 400, badOS)
		return
	}
	msg, err := s.d.VM.Setup(b.OS, b.ISO, b.IP)
	if err != nil {
		writeErr(w, 500, "setup failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"message": msg})
}

func (s *Server) handleInstall(w http.ResponseWriter, r *http.Request) {
	osName, ok := osBody(w, r)
	if !ok {
		return
	}
	if err := s.d.VM.InstallRun(osName); err != nil {
		writeErr(w, 500, "could not start the VM: "+err.Error())
		return
	}
	ip := s.d.VM.HostIP(osName)
	if ip == "" || ip == "localhost" { // no usable host IP, no command
		writeErr(w, 409, "host IP not found; check the VM network connection")
		return
	}
	cmd := ""
	if s.d.InstallCommand != nil {
		cmd = s.d.InstallCommand(osName, ip)
	}
	gos, _ := guestos.Lookup(osName)
	sys, where, svc := "Windows", "open Command Prompt as administrator", "a Windows service"
	if gos.Family == guestos.Linux {
		sys, where, svc = "Linux", "open a terminal as a user who can sudo", "a systemd service"
	}
	writeJSON(w, 200, map[string]string{"message": "The VM is starting. Install " + sys + " in the VM window.\n" +
		"Then " + where + " in the VM and run:\n\n" + cmd + "\n\n" +
		"The same command is at http://" + ip + ":8000/install inside the VM.\n" +
		"It installs the Cherry guest agent as " + svc + " and trusts the capture CA.\n" +
		"When the agent is running, use Save snapshot."})
}

func (s *Server) handleFinish(w http.ResponseWriter, r *http.Request) {
	osName, ok := osBody(w, r)
	if !ok {
		return
	}
	if err := s.d.VM.FinishInstall(osName); err != nil {
		writeErr(w, 500, "finish install failed: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"message": "Install finished; snapshot taken for " + osName + "."})
}
