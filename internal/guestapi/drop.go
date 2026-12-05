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
package guestapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

const (
	MaxDrop      = 32 << 20 // matches the agent's dropMax
	MaxDropFiles = 500
	MaxDropTotal = 512 << 20
)

// DropEvent is the recorded shape (wire contract with internal/analysis).
type DropEvent struct {
	SHA256 string `json:"SHA256"`
	Size   int64  `json:"Size"`
	Path   string `json:"Path"`
}

func (s *Server) drop(w http.ResponseWriter, r *http.Request) {
	s.Store.Touch()
	id, active := s.Store.Current()
	if !active || s.DropsDir == nil {
		http.Error(w, "no active session", http.StatusConflict)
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
	s.dropMu.Lock()
	defer s.dropMu.Unlock()
	dir := s.DropsDir(id)
	files, total := dirUsage(dir)
	if files >= MaxDropFiles || total >= MaxDropTotal {
		http.Error(w, "drop quota for this session is used up", http.StatusInsufficientStorage)
		return
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		s.fail(w, err)
		return
	}
	tmp, err := os.CreateTemp(dir, "drop-*.part")
	if err != nil {
		s.fail(w, err)
		return
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	h := sha256.New()
	limit := min(int64(MaxDrop), MaxDropTotal-total)
	n, err := io.Copy(io.MultiWriter(tmp, h), http.MaxBytesReader(w, r.Body, limit))
	tmp.Close()
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "upload interrupted", http.StatusBadRequest)
		}
		return
	}
	sum := hex.EncodeToString(h.Sum(nil))
	final := filepath.Join(dir, sum)
	fresh := false
	if _, err := os.Stat(final); errors.Is(err, os.ErrNotExist) {
		if err := os.Rename(tmp.Name(), final); err != nil {
			s.fail(w, err)
			return
		}
		fresh = true
	}
	b, _ := json.Marshal(DropEvent{SHA256: sum, Size: n, Path: guestPath})
	if _, err := s.Store.Append("drop", b); err != nil {
		s.fail(w, err)
		return
	}
	if fresh && s.ScanDrop != nil {
		s.ScanDrop(final, sum) // after "drop" is recorded, so a match never precedes its file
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
