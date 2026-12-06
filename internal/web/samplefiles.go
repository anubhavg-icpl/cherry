// samplefiles.go: the submitted sample's own files, stored and scanned like
// drops, so YARA sees the sample itself and not only what it writes.
//
// Found on a real lab run: AsyncRAT and njRAT scored "none 0" while the
// analyst's YARA rules matched the submitted .exe; only guest uploads were
// ever scanned.
//
// Invariants:
//   - Runs after the run has started, in its own goroutine (stashSample):
//     a big zip never delays the VM, and nothing here holds s.mu, so the
//     next run never waits for it. It ends with the Server (s.life) and is
//     counted in s.loops so Close waits before the data dir goes away.
//   - The zip is opened BEFORE the goroutine: the next upload renames a new
//     file onto CurrentZip, and the open file keeps this run's bytes.
//   - Bounded: sample.Each's entry and size limits, guestapi.StoreDrop's
//     per-file and per-session quota, and at most half of that quota (files
//     and bytes) so the guest's own drops always keep room.
//   - Bytes go into the session's drops dir through guestapi.StoreDrop
//     (content-addressed; the download route serves them like any drop).
//     Each stored file is recorded as a host-written "samplefile" event
//     {"Path": zip entry name, "SHA256", "Size"} (analysis/samplefile.go),
//     then handed to Deps.ScanFile (YARA, capa) when its content is new.
//   - New content that is a PE or ELF also gets a host-written "static"
//     event (staticinfo.Info: headers, sections, imports, packer hints),
//     between "samplefile" and the scan. It is computed here, in this
//     goroutine, in pure Go: the file is at most guestapi.MaxDrop bytes and
//     staticinfo bounds its own work, so no queue or subprocess is needed.
package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"

	"github.com/anubhavg-icpl/cherry/internal/guestapi"
	"github.com/anubhavg-icpl/cherry/internal/sample"
	"github.com/anubhavg-icpl/cherry/internal/staticinfo"
)

const (
	sampleMaxFiles = guestapi.MaxDropFiles / 2
	sampleMaxBytes = guestapi.MaxDropTotal / 2
	sampleNameMax  = 4096 // like a drop's guest path
)

// SampleFileEvent is the recorded "samplefile" event (wire contract with
// internal/analysis).
type SampleFileEvent struct {
	Path   string `json:"Path"`
	SHA256 string `json:"SHA256"`
	Size   int64  `json:"Size"`
}

var errSampleShare = errors.New("sample files used their share of the drop quota")

// startSampleStash opens the run's zip and stores its files for session id
// in the background. A failure is logged: it only loses the scan.
func (s *Server) startSampleStash(id, name string) {
	f, err := os.Open(s.d.Cfg.CurrentZip())
	if err != nil {
		s.d.Logf("web: sample files: %v", err)
		return
	}
	s.mu.Lock()
	s.loops.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.loops.Done()
		defer f.Close()
		if err := s.stashSample(s.life, id, f, name); err != nil {
			s.d.Logf("web: sample files of session %s: %v", id, err)
		}
	}()
}

func (s *Server) stashSample(ctx context.Context, id string, f *os.File, name string) error {
	dir := s.d.Cfg.DropsDir(id)
	files, bytes := 0, int64(0)
	err := sample.Each(f, name, func(entry string, r io.Reader) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if files >= sampleMaxFiles || bytes >= sampleMaxBytes {
			return errSampleShare
		}
		st, err := guestapi.StoreDrop(dir, r)
		if errors.Is(err, guestapi.ErrDropTooLarge) {
			s.d.Logf("web: sample file %q is over %d bytes: not stored or scanned", entry, guestapi.MaxDrop)
			return nil
		}
		if err != nil {
			return err
		}
		files, bytes = files+1, bytes+st.Size
		if len(entry) > sampleNameMax {
			entry = entry[:sampleNameMax]
		}
		b, _ := json.Marshal(SampleFileEvent{Path: entry, SHA256: st.SHA256, Size: st.Size})
		if err := s.d.Store.AppendTo(id, "samplefile", b); err != nil {
			return err
		}
		if !st.Fresh {
			return nil
		}
		if err := s.recordStatic(id, st.Path, st.SHA256); err != nil {
			return err
		}
		if s.d.ScanFile != nil {
			s.d.ScanFile(id, st.Path, st.SHA256) // after "samplefile", so a match never precedes its file
		}
		return nil
	})
	return err
}

// recordStatic appends the "static" event for the stored file at path, if
// it is a PE or ELF. A file it cannot read loses only its static card.
func (s *Server) recordStatic(id, path, sum string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		s.d.Logf("web: static info of %s: %v", sum, err)
		return nil
	}
	info := staticinfo.Analyze(b)
	if info == nil {
		return nil
	}
	info.SHA256 = sum
	data, err := json.Marshal(info)
	if err != nil {
		return err
	}
	return s.d.Store.AppendTo(id, "static", data)
}
