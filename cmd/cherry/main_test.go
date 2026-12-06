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
	if _, err := checkRequirements(repoCfg(t), lookPathExcept("qemu-img"), false); err == nil {
		t.Fatal("started without qemu-img")
	}
}

// vncviewer is only the live window; the Python refused to start without it.
func TestMissingVNCViewerOnlyWarns(t *testing.T) {
	w, err := checkRequirements(repoCfg(t), lookPathExcept("vncviewer"), false)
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
	if _, err := checkRequirements(cfg, lookPathExcept(), false); err == nil {
		t.Fatal("started without GeoLite/countries/CSV data")
	}
}

func TestMissingAgentOnlyWarns(t *testing.T) {
	// Temp root sharing the real db/ but with no bin/, whatever this checkout has built.
	cfg := config.Config{Root: t.TempDir()}
	if err := os.Symlink(filepath.Join(repoCfg(t).Root, "db"), filepath.Join(cfg.Root, "db")); err != nil {
		t.Fatal(err)
	}
	w, err := checkRequirements(cfg, lookPathExcept(), false)
	if err != nil || !strings.Contains(strings.Join(w, "\n"), "just build") {
		t.Fatalf("warnings %q, err %v", w, err)
	}
}

// Without libvirt the UI must still start (replay works), and every VM
// action must say why it failed instead of a bare error; the guest ports
// must accept nobody.
func TestOfflineVMExplainsEveryActionAndOpensNoGuestPort(t *testing.T) {
	o := offlineVM{errors.New("dial unix /var/run/libvirt/libvirt-sock: connect: no such file or directory")}
	var _ machines = o
	errs := []error{o.Run("win10", false), o.Stop("win10"), o.InstallRun("win10"), o.FinishInstall("win10"), o.LaunchViewer()}
	_, e1 := o.Setup("win10", "/i.iso", "")
	_, e2 := o.Screenshot("win10")
	for _, err := range append(errs, e1, e2) {
		if err == nil || !strings.Contains(err.Error(), "libvirt is not reachable") || !strings.Contains(err.Error(), "libvirt-sock") {
			t.Errorf("action error = %v", err)
		}
	}
	if len(o.GuestNets()) != 0 || o.HostIP("win10") != "" {
		t.Error("offline VM layer must expose no guest network")
	}
}

// Remote guests need no QEMU: a cloud lab host without qemu-img starts.
func TestRemoteHostNeedsNoQEMU(t *testing.T) {
	if _, err := checkRequirements(repoCfg(t), lookPathExcept("qemu-img", "vncviewer"), true); err != nil {
		t.Fatalf("remote host refused: %v", err)
	}
}
