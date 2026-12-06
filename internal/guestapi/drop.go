// drop.go: files the guest saw the sample write, uploaded for the analyst (#18).
//
// The uploader is the guest, so everything is hostile and bounded:
//   - one file at most MaxDrop bytes (larger: 413, nothing kept);
//   - per session at most MaxDropFiles files and MaxDropTotal bytes, so a
//     sample cannot fill the host disk through the agent;
//   - the name on disk is the SHA-256 the HOST computed while streaming,
//     never anything the guest sent; the guest path is only recorded, as
//     data, in the "drop" event ({"SHA256","Size","Path"}).
//
// Same content twice is stored once (content-addressed) but recorded each
// time, since the paths differ.
//
// StoreDrop is the one way bytes enter a session's drops dir: the guest's
// uploads here and the host's copy of the submitted sample's files
// (internal/web, "samplefile" events) both go through it, under one lock,
// so a quota check and a write never interleave between the two.
package guestapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"

	"github.com/anubhavg-icpl/cherry/internal/session"
)

const (
	MaxDrop      = 32 << 20 // matches the agent's dropMax
	MaxDropFiles = 500
	MaxDropTotal = 512 << 20
)

var (
	ErrDropTooLarge = errors.New("file too large")
	ErrDropQuota    = errors.New("drop quota for this session is used up")
	errDropRead     = errors.New("upload interrupted")
)

// dropMu serialises StoreDrop across every caller and session: the
// per-session caps are check-then-write, and the guest API and the web
// server write the same dirs.
var dropMu sync.Mutex

// DropEvent is the recorded shape (wire contract with internal/analysis).
type DropEvent struct {
	SHA256 string `json:"SHA256"`
	Size   int64  `json:"Size"`
	Path   string `json:"Path"`
}

// Stored is one file StoreDrop kept.
type Stored struct {
	Path   string // dir/<SHA256>
	SHA256 string // lower-case hex, computed by the host while streaming
	Size   int64
	Fresh  bool // this content was not stored before: scan it
}

// StoreDrop streams r into dir under its SHA-256, within MaxDrop and the
// session's quota (MaxDropFiles, MaxDropTotal). Errors: ErrDropTooLarge
// (nothing kept), ErrDropQuota, a wrapped read error, or a filesystem error.
func StoreDrop(dir string, r io.Reader) (Stored, error) {
	dropMu.Lock()
	defer dropMu.Unlock()
	files, total := dirUsage(dir)
	if files >= MaxDropFiles || total >= MaxDropTotal {
		return Stored{}, ErrDropQuota
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return Stored{}, err
	}
	tmp, err := os.CreateTemp(dir, "drop-*.part")
	if err != nil {
		return Stored{}, err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	h := sha256.New()
	limit := min(int64(MaxDrop), MaxDropTotal-total)
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(r, limit+1)) // +1: tells "exactly limit" from "more"
	tmp.Close()
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig) || err == nil && n > limit:
		return Stored{}, ErrDropTooLarge
	case err != nil:
		return Stored{}, fmt.Errorf("%w: %v", errDropRead, err)
	}
	st := Stored{SHA256: hex.EncodeToString(h.Sum(nil)), Size: n}
	st.Path = filepath.Join(dir, st.SHA256)
	if _, err := os.Stat(st.Path); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(tmp.Name(), st.Path); err != nil {
			return Stored{}, err
		}
		st.Fresh = true
	}
	return st, nil
}

func (s *Server) drop(w http.ResponseWriter, r *http.Request) {
	id, err := s.sessionFor(r) // only the session's guest (bind.go)
	s.touch(err)
	if err != nil || s.DropsDir == nil {
		if err == nil {
			err = session.ErrNoActiveSession
		}
		http.Error(w, conflictText(err), http.StatusConflict)
		return
	}
	raw := r.Header.Get("X-Cherry-Path")
	guestPath, err := url.PathUnescape(raw)
	if err != nil {
		guestPath = raw // recorded as data either way
	}
	if len(guestPath) > 4096 {
		guestPath = guestPath[:4096]
	}
	st, err := StoreDrop(s.DropsDir(id), http.MaxBytesReader(w, r.Body, MaxDrop+1))
	switch {
	case errors.Is(err, ErrDropQuota):
		http.Error(w, err.Error(), http.StatusInsufficientStorage)
		return
	case errors.Is(err, ErrDropTooLarge):
		http.Error(w, err.Error(), http.StatusRequestEntityTooLarge)
		return
	case errors.Is(err, errDropRead):
		http.Error(w, "upload interrupted", http.StatusBadRequest)
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	b, _ := json.Marshal(DropEvent{SHA256: st.SHA256, Size: st.Size, Path: guestPath})
	switch _, err := s.Store.AppendFrom(guestAddr(r), "drop", b); {
	case errors.Is(err, session.ErrNoActiveSession), errors.Is(err, session.ErrNotSessionGuest):
		http.Error(w, conflictText(err), http.StatusConflict) // session ended during the upload
		return
	case err != nil:
		s.fail(w, err)
		return
	}
	if st.Fresh && s.ScanDrop != nil {
		s.ScanDrop(id, st.Path, st.SHA256) // after "drop" is recorded, so a match never precedes its file
	}
	text(w, []byte("Data received"))
}

// dirUsage counts the stored drops (not temp files) and their bytes.
func dirUsage(dir string) (files int, bytes int64) {
	ents, _ := os.ReadDir(dir) // missing dir: nothing stored yet
	for _, e := range ents {
		if len(e.Name()) != 64 {
			continue
		}
		if fi, err := e.Info(); err == nil {
			files++
			bytes += fi.Size()
		}
	}
	return files, bytes
}
