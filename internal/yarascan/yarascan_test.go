package yarascan

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// The real yr: a rules folder with one good rule and one broken file
// compiles (the broken file skipped), a file with the marker matches with
// its tags and description, a clean file matches nothing.
func TestCompileAndScanWithRealYR(t *testing.T) {
	exe, err := exec.LookPath("yr")
	if err != nil {
		t.Skip("yr (YARA-X) not on PATH")
	}
	dir := t.TempDir()
	rules := filepath.Join(dir, "rules")
	os.MkdirAll(filepath.Join(rules, "community"), 0o755)
	os.WriteFile(filepath.Join(rules, "community", "loader.yar"), []byte(`rule Cherry_Loader : loader c2 {
  meta:
    description = "Cherry test loader marker"
    author = "cherry"
    score = 80
  strings:
    $a = "CHERRY-LOADER-31"
  condition:
    $a
}`), 0o644)
	os.WriteFile(filepath.Join(rules, "broken.yar"), []byte("rule Broken {"), 0o644)
	os.WriteFile(filepath.Join(rules, "README.md"), []byte("not a rule"), 0o644)
	out := filepath.Join(dir, "rules.yarc")
	n, err := Compile(context.Background(), exe, rules, out)
	if err != nil || n != 2 {
		t.Fatalf("compile: %d rule files, %v", n, err)
	}
	s := Scanner{Exe: exe, Compiled: out}
	bad := filepath.Join(dir, "a.bin")
	os.WriteFile(bad, []byte("MZ...CHERRY-LOADER-31..."), 0o644)
	ms, err := s.Scan(context.Background(), bad)
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 1 || ms[0].Rule != "Cherry_Loader" || ms[0].Description != "Cherry test loader marker" ||
		ms[0].Author != "cherry" || len(ms[0].Tags) != 2 || ms[0].Tags[0] != "loader" {
		t.Fatalf("matches = %+v", ms)
	}
	clean := filepath.Join(dir, "b.bin")
	os.WriteFile(clean, []byte("nothing to see"), 0o644)
	if ms, err := s.Scan(context.Background(), clean); err != nil || len(ms) != 0 {
		t.Fatalf("clean file: %+v %v", ms, err)
	}
}

// A CAPE family rule (meta cape_type = "AsyncRAT Payload") must say which
// family it names, or the verdict weighs it like a generic packer rule and
// a real AsyncRAT scores below malicious. Rules without it stay generic.
func TestCapeTypeMetaNamesTheFamily(t *testing.T) {
	out := []byte(`{"path":"a.exe","rules":[` +
		`{"identifier":"AsyncRAT_kingrat","meta":[["author","kevoreilly"],["description","AsyncRAT Payload"],["cape_type","AsyncRAT Payload"]],"tags":[]},` +
		`{"identifier":"UPX_Packed","meta":[["description","UPX"]],"tags":["packer"]}]}` + "\n")
	ms, err := parse(out)
	if err != nil || len(ms) != 2 {
		t.Fatalf("%+v %v", ms, err)
	}
	if ms[0].Family != "AsyncRAT" || ms[1].Family != "" {
		t.Fatalf("families: %q %q", ms[0].Family, ms[1].Family)
	}
}

func TestEmptyRulesFolderCompilesNothing(t *testing.T) {
	n, err := Compile(context.Background(), "/nonexistent/yr", t.TempDir(), filepath.Join(t.TempDir(), "x.yarc"))
	if n != 0 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
}

// The pinned CAPE rules spell cape_type three ways; the AgentTesla lab run
// reported its family as "AgentTesla payload".
func TestCapeTypeSpellingsAllNameTheFamily(t *testing.T) {
	for in, want := range map[string]string{
		"AsyncRAT Payload": "AsyncRAT", "AgentTesla payload": "AgentTesla",
		"PikaBot Loader": "PikaBot", "EternalRomance Exploit": "EternalRomance Exploit",
		" Payload": "Payload",
	} {
		if got := capeFamily(in); got != want {
			t.Errorf("capeFamily(%q) = %q, want %q", in, got, want)
		}
	}
}
