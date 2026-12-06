package analysis

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/session"
	"github.com/anubhavg-icpl/cherry/internal/staticinfo"
)

// goWindowsExe builds `package main; func main(){}` for windows/amd64: a
// real, harmless PE the Go toolchain on PATH produces.
func goWindowsExe(t *testing.T) []byte {
	t.Helper()
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go not on PATH")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module fixture\n\ngo 1.22\n"), 0o644)
	cmd := exec.Command(gobin, "build", "-o", "fixture.exe", ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "fixture.exe"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// staticRun is a run whose submitted file is b, as the host records it.
func staticRun(t *testing.T, b []byte) View {
	t.Helper()
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])
	info := staticinfo.Analyze(b)
	evs := []session.Event{ev(1000, "samplefile", `{"Path":"fixture.exe","SHA256":"`+h+`","Size":1}`)}
	if info != nil {
		info.SHA256 = h
		data, _ := json.Marshal(info)
		evs = append(evs, session.Event{TS: 1001, Type: "static", Data: data})
	}
	v := enricher(t).Build(evs, 0)
	if len(v.File) != 1 {
		t.Fatalf("file cards: %+v", v.File)
	}
	return v
}

func detail(c Card, group, key string) string {
	for _, kv := range c.Detail {
		if kv.Group == group && kv.Key == key {
			return kv.Value
		}
	}
	return ""
}

// A plain Go PE is shown as what it is, with no packing tag: Go's .text
// is ordinary code and its compressed .zdebug_* sections are not
// executable, so "high entropy" must mean an EXECUTABLE section. Renaming
// .text to UPX0 (what UPX names its sections) must tag T1027.002 at a
// weight that is suspicious alone, never malicious alone: legitimate
// tools ship packed too.
func TestUPXSectionNameTagsSoftwarePackingAsSuspiciousOnly(t *testing.T) {
	b := goWindowsExe(t)
	c := staticRun(t, b)
	card := c.File[0]
	if len(card.Tags) != 0 || c.Verdict.Level != "none" {
		t.Fatalf("plain Go exe tagged %+v, verdict %+v", card.Tags, c.Verdict)
	}
	if got := detail(card, groupStatic, "Format"); got != "PE32+ (x86-64), executable" {
		t.Fatalf("format %q", got)
	}
	if !strings.HasPrefix(detail(card, groupSections, ".text"), "virtual ") ||
		!strings.Contains(detail(card, groupSections, ".text"), "executable") ||
		!strings.Contains(detail(card, groupImports, "kernel32.dll"), "WriteFile") ||
		len(detail(card, groupStatic, "Imphash")) != 32 ||
		detail(card, groupStatic, "Authenticode") != "absent" {
		t.Fatalf("detail: %+v", card.Detail)
	}

	upx := append([]byte(nil), b...)
	lfanew := binary.LittleEndian.Uint32(upx[0x3c:])
	optSize := binary.LittleEndian.Uint16(upx[lfanew+4+16:])
	first := lfanew + 4 + 20 + uint32(optSize) // first section header: its 8-byte name
	if string(upx[first:first+5]) != ".text" {
		t.Fatalf("first section is %q", upx[first:first+8])
	}
	copy(upx[first:first+8], "UPX0\x00\x00\x00\x00")
	c = staticRun(t, upx)
	card = c.File[0]
	if len(card.Tags) != 1 || card.Tags[0].ID != "T1027.002" || !strings.Contains(card.Tags[0].Why, `section "UPX0" (UPX)`) {
		t.Fatalf("UPX0 tags: %+v", card.Tags)
	}
	if c.Verdict.Level != "suspicious" || c.Verdict.Score != 2 {
		t.Fatalf("verdict %+v, want suspicious 2", c.Verdict)
	}
}
