package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/config"
)

func repoCfg(t *testing.T) config.Config {
	t.Helper()
	root, _ := filepath.Abs("../..")
	return config.Config{Root: root}
}

func lookPathExcept(missing ...string) func(string) (string, error) {
	return func(bin string) (string, error) {
		for _, m := range missing {
			if bin == m {
				return "", errors.New("not found")
			}
		}
		return "/usr/bin/" + bin, nil
	}
}

func TestMissingQemuImgIsFatal(t *testing.T) {
	if _, err := checkRequirements(repoCfg(t), lookPathExcept("qemu-img")); err == nil {
		t.Fatal("started without qemu-img")
	}
}

// vncviewer is only the live window; the Python refused to start without it.
func TestMissingVNCViewerOnlyWarns(t *testing.T) {
	w, err := checkRequirements(repoCfg(t), lookPathExcept("vncviewer"))
	if err != nil {
		t.Fatalf("vncviewer missing must not be fatal: %v", err)
	}
	if !strings.Contains(strings.Join(w, "\n"), "vncviewer") {
		t.Fatalf("no vncviewer warning in %q", w)
	}
}

func TestMissingDataFileIsFatal(t *testing.T) {
	cfg := config.Config{Root: t.TempDir()} // no db/ at all
	os.MkdirAll(filepath.Join(cfg.Root, "db"), 0o755)
	if _, err := checkRequirements(cfg, lookPathExcept()); err == nil {
		t.Fatal("started without GeoLite/countries/CSV data")
	}
}

func TestMissingAgentOnlyWarns(t *testing.T) {
	// Temp root sharing the real db/ but with no bin/, whatever this checkout has built.
	cfg := config.Config{Root: t.TempDir()}
	if err := os.Symlink(filepath.Join(repoCfg(t).Root, "db"), filepath.Join(cfg.Root, "db")); err != nil {
		t.Fatal(err)
	}
	w, err := checkRequirements(cfg, lookPathExcept())
	if err != nil || !strings.Contains(strings.Join(w, "\n"), "just build") {
		t.Fatalf("warnings %q, err %v", w, err)
	}
}
