// Run/stop lifecycle and the screenshot loop.
//
// Invariants:
//   - s.busy is claimed before the upload is read, so two tabs cannot both
//     boot a VM; every failure path before success releases it.
//   - The upload is streamed multipart -> temp file -> rename onto CurrentZip:
//     samples can be huge (never held in memory) and the guest downloading
//     CurrentZip must never see a half-written file.
//   - The "os" form field must precede "sample" (or "url", #19) in the body: a streaming
//     reader can't look ahead, and the OS must be validated before any bytes
//     hit disk. The page appends fields in that order.
//   - Stop never waits on the VM: VM.Stop runs in its own goroutine.
//   - No sample runs without the capture firewall (#23): checked before the
//     upload is read, so a refused run costs nothing.
//   - Run limit (#16): an optional "duration" form field (seconds, between
//     os and sample) arms a timer that stops the run through stopRun, the
//     same path as the Stop button. The timer is bound to its session id so a
//     stale timer can never stop a later run.
package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/runurl"
	"github.com/anubhavg-icpl/cherry/internal/sample"
)

var errBadUpload = errors.New("bad upload")

func (s *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "a VM run is already active; stop it first")
		return
	}
	s.busy = true
	s.mu.Unlock()
	started := false
	defer func() {
		if !started {
			s.mu.Lock()
			s.busy = false
			s.mu.Unlock()
		}
	}()

	if err := s.firewallErr(); err != nil {
		writeErr(w, http.StatusPreconditionFailed, "will not run a sample: "+err.Error())
		return
	}
	osName, dur, upName, runURL, err := s.receiveUpload(r)
	if err != nil {
		code := 500
		if errors.Is(err, errBadUpload) {
			code = 400
		}
		writeErr(w, code, err.Error())
		return
	}
	// Hash before booting: the IOCs are recorded even if the guest never
	// reports (#21). A failure only loses the hashes, never the run.
	info, infoErr := sample.Info{Name: runURL, URL: runURL, Files: []sample.File{}}, error(nil)
	if runURL == "" {
		info, infoErr = sample.Describe(s.d.Cfg.CurrentZip(), upName)
	}
	if err := s.d.VM.Run(osName); err != nil {
		writeErr(w, 500, "failed to start VM: "+err.Error())
		return
	}
	id, err := s.d.Store.Start()
	if err != nil {
		go s.d.VM.Stop(osName) // don't leave a VM running that has no session
		writeErr(w, 500, "could not start session: "+err.Error())
		return
	}

	if infoErr == nil {
		b, _ := json.Marshal(info)
		_, infoErr = s.d.Store.Append("sample", b)
	}
	if infoErr != nil {
		s.d.Logf("web: sample hashes: %v", infoErr)
	}

	// The viewer may block until its window closes, so it must not hold the
	// request; a failure is cosmetic.
	go func() {
		if err := s.d.VM.LaunchViewer(); err != nil {
			s.d.Logf("web: launch viewer: %v", err)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.running, s.osName, s.cancel, s.runID = true, osName, cancel, id
	s.deadline = time.Time{}
	if dur > 0 {
		s.deadline = s.now().Add(dur)
		s.armTimerLocked(id)
	}
	s.loops.Add(1)
	s.mu.Unlock()
	started = true
	go s.screenshotLoop(ctx, osName, s.d.Cfg.ScreenshotsDir(id))
	if s.d.PCAP != nil {
		// Starts after the revert: the guest's first instants after resuming
		// can be missed, the sample (started later by the analyst) is not.
		s.mu.Lock()
		s.loops.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.loops.Done()
			if err := s.d.PCAP(ctx, filepath.Join(s.d.Cfg.PCAPDir(id), pcapName)); err != nil {
				s.d.Logf("web: packet capture: %v", err)
			}
		}()
	}

	writeJSON(w, 200, map[string]string{"session": id})
}

// Run limits, in seconds of the unit (time.Second; tests shrink it).
const (
	minRunSecs = 30
	maxRunSecs = 30 * 60 // also the cap on time left after extending
)

// receiveUpload streams the multipart body and returns the validated OS, run
// limit (0 = none), and either the upload's base file name or the URL of a
// URL run (#19: a "url" field in place of "sample").
func (s *Server) receiveUpload(r *http.Request) (string, time.Duration, string, string, error) {
	mr, err := r.MultipartReader()
	if err != nil {
		return "", 0, "", "", fmt.Errorf("%w: expected multipart form: %v", errBadUpload, err)
	}
	osName, dur := "", time.Duration(0)
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return "", 0, "", "", fmt.Errorf("%w: missing sample file", errBadUpload)
		}
		if err != nil {
			return "", 0, "", "", fmt.Errorf("%w: %v", errBadUpload, err)
		}
		switch part.FormName() {
		case "os":
			b, _ := io.ReadAll(io.LimitReader(part, 64))
			osName = strings.TrimSpace(string(b))
		case "duration":
			b, _ := io.ReadAll(io.LimitReader(part, 16))
			n, err := strconv.Atoi(strings.TrimSpace(string(b)))
			if err != nil || n != 0 && (n < minRunSecs || n > maxRunSecs) {
				return "", 0, "", "", fmt.Errorf("%w: duration must be 0 (no limit) or %d..%d seconds", errBadUpload, minRunSecs, maxRunSecs)
			}
			dur = time.Duration(n) * s.unit
		case "url":
			if !validOS(osName) {
				return "", 0, "", "", fmt.Errorf("%w: unsupported os (send os before url)", errBadUpload)
			}
			raw, _ := io.ReadAll(io.LimitReader(part, runurl.MaxLen+1))
			u, err := runurl.Check(strings.TrimSpace(string(raw)))
			if err != nil {
				return "", 0, "", "", fmt.Errorf("%w: %v", errBadUpload, err)
			}
			if err := s.saveURL(u); err != nil {
				return "", 0, "", "", err
			}
			return osName, dur, "", u, nil
		case "sample":
			if !validOS(osName) {
				return "", 0, "", "", fmt.Errorf("%w: unsupported os (send os before sample)", errBadUpload)
			}
			if !strings.EqualFold(filepath.Ext(part.FileName()), ".zip") {
				return "", 0, "", "", fmt.Errorf("%w: sample must be a .zip", errBadUpload)
			}
			if err := s.saveZip(part); err != nil {
				return "", 0, "", "", err
			}
			return osName, dur, filepath.Base(part.FileName()), "", nil
		}
	}
}

// armTimerLocked (re)starts the auto-stop timer for session id at
// s.deadline. Caller holds s.mu.
func (s *Server) armTimerLocked(id string) {
	if s.timer != nil {
		s.timer.Stop()
	}
	s.timer = time.AfterFunc(s.deadline.Sub(s.now()), func() {
		if s.stopRun(id) {
			s.d.Logf("web: run time is up; stopped session %s", id)
		}
	})
}

// handleExtend adds {"seconds":N} to a running, limited run. Time left is
// capped at maxRunSecs so a stuck tab cannot keep a VM up forever.
func (s *Server) handleExtend(w http.ResponseWriter, r *http.Request) {
	var b struct{ Seconds int }
	if !decode(w, r, &b) {
		return
	}
	if b.Seconds < 1 || b.Seconds > maxRunSecs {
		writeErr(w, 400, fmt.Sprintf("seconds must be 1..%d", maxRunSecs))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running || s.deadline.IsZero() {
		writeErr(w, http.StatusConflict, "no time-limited run is active")
		return
	}
	s.deadline = s.deadline.Add(time.Duration(b.Seconds) * s.unit)
	if max := s.now().Add(maxRunSecs * s.unit); s.deadline.After(max) {
		s.deadline = max
	}
	s.armTimerLocked(s.runID)
	writeJSON(w, 200, map[string]any{"remaining_ms": s.deadline.Sub(s.now()).Milliseconds()})
}

// saveURL makes this a URL run: the guest finds the URL at /url and no zip
// at /download (a stale zip would otherwise be unpacked into the run).
func (s *Server) saveURL(u string) error {
	dst := s.d.Cfg.CurrentURL()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(dst+".part", []byte(u), 0o644); err != nil {
		return err
	}
	if err := os.Rename(dst+".part", dst); err != nil {
		return err
	}
	if err := os.Remove(s.d.Cfg.CurrentZip()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *Server) saveZip(src io.Reader) error {
	// A file run: a URL left from an earlier URL run must not be opened too.
	if err := os.Remove(s.d.Cfg.CurrentURL()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dst := s.d.Cfg.CurrentZip()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), "upload-*.part")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return fmt.Errorf("%w: upload interrupted: %v", errBadUpload, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

func (s *Server) handleStop(w http.ResponseWriter, r *http.Request) {
	osName, ok := osBody(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	id := s.runID
	s.mu.Unlock()
	if !s.stopRun(id) {
		writeErr(w, http.StatusConflict, "no VM is currently running")
		return
	}
	writeJSON(w, 200, map[string]string{"message": "Stopping VM for " + osName + "."})
}

// stopRun ends run id (Stop button or the run timer): session closed, loops
// cancelled, VM powered off in the background. false if id is not the
// running session (already stopped, or a stale timer from an earlier run).
func (s *Server) stopRun(id string) bool {
	s.mu.Lock()
	if !s.running || s.runID != id {
		s.mu.Unlock()
		return false
	}
	s.cancel()
	if s.timer != nil {
		s.timer.Stop()
	}
	osName := s.osName
	s.running, s.busy, s.deadline = false, false, time.Time{}
	s.mu.Unlock()

	s.d.Store.Stop()
	go func() {
		if err := s.d.VM.Stop(osName); err != nil {
			s.d.Logf("web: vm stop: %v", err)
		}
	}()
	return true
}

// screenshotLoop saves a PNG at once and then every screenshotEvery, named
// <unix ms>.png so the replay can pick "newest at or before t" from the
// filename alone. The immediate first capture matters: without it the first
// seconds of a run (when the sample is launched) have no screen in replay.
func (s *Server) screenshotLoop(ctx context.Context, osName, dir string) {
	defer s.loops.Done()
	t := time.NewTicker(s.screenshotEvery)
	defer t.Stop()
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
		png, err := s.d.VM.Screenshot(osName)
		if ctx.Err() != nil { // stopped while the capture was in flight
			return
		}
		if err != nil {
			s.d.Logf("web: screenshot: %v", err)
			continue
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			s.d.Logf("web: screenshot dir: %v", err)
			continue
		}
		name := filepath.Join(dir, fmt.Sprintf("%d.png", time.Now().UnixMilli()))
		if err := os.WriteFile(name, png, 0o644); err != nil {
			s.d.Logf("web: screenshot write: %v", err)
		}
	}
}
