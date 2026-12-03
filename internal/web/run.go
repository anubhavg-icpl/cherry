// Run/stop lifecycle and the screenshot loop.
//
// Invariants:
//   - s.busy is claimed before the upload is read, so two tabs cannot both
//     boot a VM; every failure path before success releases it.
//   - The upload is streamed multipart -> temp file -> rename onto CurrentZip:
//     samples can be huge (never held in memory) and the guest downloading
//     CurrentZip must never see a half-written file.
//   - The "os" form field must precede "sample" in the body: a streaming
//     reader can't look ahead, and the OS must be validated before any bytes
//     hit disk. The page appends fields in that order.
//   - Stop never waits on the VM: VM.Stop runs in its own goroutine.
package web

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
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

	osName, err := s.receiveUpload(r)
	if err != nil {
		code := 500
		if errors.Is(err, errBadUpload) {
			code = 400
		}
		writeErr(w, code, err.Error())
		return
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

	// The viewer may block until its window closes, so it must not hold the
	// request; a failure is cosmetic.
	go func() {
		if err := s.d.VM.LaunchViewer(); err != nil {
			s.d.Logf("web: launch viewer: %v", err)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.running, s.osName, s.cancel = true, osName, cancel
	s.loops.Add(1)
	s.mu.Unlock()
	started = true
	go s.screenshotLoop(ctx, osName, s.d.Cfg.ScreenshotsDir(id))

	writeJSON(w, 200, map[string]string{"session": id})
}

// receiveUpload streams the multipart body and returns the validated OS.
func (s *Server) receiveUpload(r *http.Request) (string, error) {
	mr, err := r.MultipartReader()
	if err != nil {
		return "", fmt.Errorf("%w: expected multipart form: %v", errBadUpload, err)
	}
	osName := ""
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			return "", fmt.Errorf("%w: missing sample file", errBadUpload)
		}
		if err != nil {
			return "", fmt.Errorf("%w: %v", errBadUpload, err)
		}
		switch part.FormName() {
		case "os":
			b, _ := io.ReadAll(io.LimitReader(part, 64))
			osName = strings.TrimSpace(string(b))
		case "sample":
			if !validOS(osName) {
				return "", fmt.Errorf("%w: unsupported os (send os before sample)", errBadUpload)
			}
			if !strings.EqualFold(filepath.Ext(part.FileName()), ".zip") {
				return "", fmt.Errorf("%w: sample must be a .zip", errBadUpload)
			}
			if err := s.saveZip(part); err != nil {
				return "", err
			}
			return osName, nil
		}
	}
}

func (s *Server) saveZip(src io.Reader) error {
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
	if !s.running {
		s.mu.Unlock()
		writeErr(w, http.StatusConflict, "no VM is currently running")
		return
	}
	s.cancel()
	s.running, s.busy = false, false
	s.mu.Unlock()

	s.d.Store.Stop()
	go func() {
		if err := s.d.VM.Stop(osName); err != nil {
			s.d.Logf("web: vm stop: %v", err)
		}
	}()
	writeJSON(w, 200, map[string]string{"message": "Stopping VM for " + osName + "."})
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
