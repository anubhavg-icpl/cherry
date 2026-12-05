package sample

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func writeZip(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for n, c := range files {
		w, _ := zw.Create(n)
		w.Write(c)
	}
	zw.Create("dir/")
	zw.Close()
	p := filepath.Join(t.TempDir(), "s.zip")
	os.WriteFile(p, b.Bytes(), 0o644)
	return p
}

func sum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// The hashes are IOCs an analyst pastes into VirusTotal: they must be the
// hashes of the exact bytes of the zip and of each file inside, known values.
func TestHashesAreOfTheExactZipAndEntryBytes(t *testing.T) {
	p := writeZip(t, map[string][]byte{"evil.exe": []byte("MZ evil"), "readme.txt": []byte("hi")})
	raw, _ := os.ReadFile(p)
	info, err := Describe(p, "sample.zip")
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "sample.zip" || info.Size != int64(len(raw)) || info.SHA256 != sum(raw) || info.Note != "" {
		t.Fatalf("zip info %+v", info)
	}
	if len(info.Files) != 2 { // the directory entry is not a file
		t.Fatalf("files %+v", info.Files)
	}
	for _, f := range info.Files {
		if f.Name == "evil.exe" {
			if f.SHA256 != sum([]byte("MZ evil")) || f.Size != 7 || len(f.SHA1) != 40 || len(f.MD5) != 32 {
				t.Fatalf("entry %+v", f)
			}
		}
	}
	// Known-answer check for the MD5/SHA-1 plumbing: "hi".
	for _, f := range info.Files {
		if f.Name == "readme.txt" && (f.MD5 != "49f68a5c8493ec2c0bf489821c21fc3b" || f.SHA1 != "c22b5f9178342609428d6f51b2c5af4c0bde6a42") {
			t.Fatalf("readme hashes %+v", f.Hashes)
		}
	}
}

// A zip bomb must not be inflated without bound.
func TestHugeEntryIsHashedOnlyUpToTheCap(t *testing.T) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, _ := zw.Create("bomb.bin")
	zero := make([]byte, 1<<20)
	for i := 0; i < MaxEntryBytes>>20+3; i++ {
		w.Write(zero)
	}
	zw.Close()
	p := filepath.Join(t.TempDir(), "bomb.zip")
	os.WriteFile(p, b.Bytes(), 0o644)
	info, err := Describe(p, "bomb.zip")
	if err != nil || len(info.Files) != 1 || !info.Files[0].Truncated || info.Files[0].Size != MaxEntryBytes {
		t.Fatalf("bomb: %+v %v", info.Files, err)
	}
}

// A ".zip" that is not a zip still gets its own hashes and says why it has
// no entries, rather than failing the run's record.
func TestNonZipStillGetsHashesAndANote(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.zip")
	os.WriteFile(p, []byte("MZ not a zip"), 0o644)
	info, err := Describe(p, "x.zip")
	if err != nil || info.SHA256 != sum([]byte("MZ not a zip")) || info.Note == "" || info.Files == nil || len(info.Files) != 0 {
		t.Fatalf("%+v %v", info, err)
	}
}
