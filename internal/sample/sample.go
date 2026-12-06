// Package sample describes an uploaded sample: hashes of the zip and of
// every file inside it, the IOCs a report needs (#21).
//
// Invariants:
//   - Nothing is extracted to disk or executed; entries are streamed through
//     the hashes only.
//   - The archive is attacker-supplied: entry count and the bytes hashed per
//     entry are bounded (a zip bomb yields a Truncated entry, not an
//     exhausted host). A file that is not a readable zip still gets its own
//     hashes, with Note saying why there are no entries.
package sample

import (
	"archive/zip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io"
	"os"
)

const (
	MaxEntries    = 1000
	MaxEntryBytes = 256 << 20
)

// Hashes is the usual IOC triple, lower-case hex.
type Hashes struct {
	SHA256 string `json:"sha256"`
	SHA1   string `json:"sha1"`
	MD5    string `json:"md5"`
}

type File struct {
	Name      string `json:"name"`
	Size      int64  `json:"size"` // bytes hashed
	Truncated bool   `json:"truncated,omitempty"`
	Hashes
}

// Info is recorded as the session's "sample" event.
type Info struct {
	Name string `json:"name"` // upload file name
	Size int64  `json:"size"`
	Hashes
	Files []File `json:"files"`
	Note  string `json:"note,omitempty"`
	URL   string `json:"url,omitempty"` // a URL run (#19): no file, so no hashes
	// Offline: the run had fake internet (#34); nothing left the VM network.
	Offline bool `json:"offline,omitempty"`
	// Autorun: the entry the guest started by itself; "" = the
	// analyst starts the sample.
	Autorun string `json:"autorun,omitempty"`
}

// Describe hashes the zip at path (uploaded as name) and its entries.
func Describe(path, name string) (Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return Info{}, err
	}
	defer f.Close()
	n, h, err := hashAll(f, -1)
	if err != nil {
		return Info{}, err
	}
	info := Info{Name: name, Size: n, Hashes: h, Files: []File{}}
	zr, err := zip.OpenReader(path)
	if err != nil {
		info.Note = "not a readable zip archive: " + err.Error()
		return info, nil
	}
	defer zr.Close()
	for _, e := range zr.File {
		if e.FileInfo().IsDir() {
			continue
		}
		if len(info.Files) == MaxEntries {
			info.Note = "more than 1000 files; the rest are not listed"
			break
		}
		fe := File{Name: e.Name}
		rc, err := e.Open()
		if err != nil { // encrypted or unsupported method: list it without hashes
			info.Files = append(info.Files, fe)
			continue
		}
		fe.Size, fe.Hashes, err = hashAll(rc, MaxEntryBytes)
		rc.Close()
		fe.Truncated = fe.Size == MaxEntryBytes
		if err != nil {
			fe.Hashes = Hashes{}
		}
		info.Files = append(info.Files, fe)
	}
	return info, nil
}

// hashAll hashes r (at most limit bytes, -1 = all).
func hashAll(r io.Reader, limit int64) (int64, Hashes, error) {
	s2, s1, m5 := sha256.New(), sha1.New(), md5.New()
	if limit >= 0 {
		r = io.LimitReader(r, limit)
	}
	n, err := io.Copy(io.MultiWriter(s2, s1, m5), r)
	hx := func(h hash.Hash) string { return hex.EncodeToString(h.Sum(nil)) }
	return n, Hashes{SHA256: hx(s2), SHA1: hx(s1), MD5: hx(m5)}, err
}
