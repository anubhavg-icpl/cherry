package config

import (
	"os"
	"path/filepath"
	"testing"
)

func clearEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"MODEL", "OLLAMA_URL", "CHERRY_UI_ADDR", "CHERRY_NO_BROWSER"} {
		t.Setenv(k, "") // registers restore; then unset so .env can apply
		os.Unsetenv(k)
	}
}

// A fresh checkout has no .env; startup must not fail on that.
func TestMissingDotEnvUsesDefaults(t *testing.T) {
	clearEnv(t)
	c, err := Load(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if c.Model != DefaultModel || c.LLMURL != DefaultLLM || c.UIAddr != DefaultUI || !c.OpenUI {
		t.Fatalf("defaults not applied: %+v", c)
	}
}

// The Python read MODEL at import time and passed None to the API when unset.
func TestDotEnvModelIsUsed(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".env"), []byte("MODEL=llama3:8b"), 0o644) // no trailing newline, like the repo's .env
	c, err := Load(dir)
	if err != nil || c.Model != "llama3:8b" {
		t.Fatalf("model = %q, err %v", c.Model, err)
	}
}

func TestRealEnvironmentWinsOverDotEnv(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".env"), []byte("MODEL=from-file\n"), 0o644)
	t.Setenv("MODEL", "from-env")
	if c, _ := Load(dir); c.Model != "from-env" {
		t.Fatalf("model = %q", c.Model)
	}
}

// The analyst UI must stay on loopback unless explicitly overridden: the
// guest network can reach every host-bound interface.
func TestUIDefaultsToLoopback(t *testing.T) {
	if DefaultUI != "127.0.0.1:5006" {
		t.Fatalf("DefaultUI = %q", DefaultUI)
	}
}

func TestNoBrowserFlag(t *testing.T) {
	clearEnv(t)
	t.Setenv("CHERRY_NO_BROWSER", "1")
	if c, _ := Load(t.TempDir()); c.OpenUI {
		t.Fatal("CHERRY_NO_BROWSER=1 ignored")
	}
}

// Every path must hang off Root so `cherry -root X` works from any cwd.
func TestPathsAreAbsoluteUnderRoot(t *testing.T) {
	clearEnv(t)
	c, _ := Load(".")
	for _, p := range []string{c.SessionsDir(), c.ScreenshotsDir("id"), c.CurrentZip(), c.GeoDB(), c.Countries(),
		c.MsftCSV(), c.DisksDir(), c.NetConfig(), c.CADir(), c.AgentExe()} {
		if !filepath.IsAbs(p) {
			t.Errorf("%q is not absolute", p)
		}
		if rel, err := filepath.Rel(c.Root, p); err != nil || rel == ".." || filepath.IsAbs(rel) || rel[:2] == ".." {
			t.Errorf("%q escapes root %q", p, c.Root)
		}
	}
}
