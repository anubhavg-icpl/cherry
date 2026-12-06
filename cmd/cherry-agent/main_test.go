package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/anubhavg-icpl/cherry/internal/agent"
)

type recorder struct{ calls []string }

func (r *recorder) actions() actions {
	return actions{
		install: func(h, home string, o agent.ServiceOptions) error {
			r.calls = append(r.calls, "install "+h+" "+home+optsText(o))
			return nil
		},
		uninstall: func() error { r.calls = append(r.calls, "uninstall"); return nil },
		run: func(h, home string, human bool, o agent.ServiceOptions) error {
			r.calls = append(r.calls, fmt.Sprintf("run %s %s%s human=%v", h, home, optsText(o), human))
			return nil
		},
		human:  func(args []string) error { r.calls = append(r.calls, "human "+strings.Join(args, " ")); return nil },
		screen: func(args []string) error { r.calls = append(r.calls, "screen "+strings.Join(args, " ")); return nil },
	}
}

// optsText is the screen options as the recorder prints them: nothing when
// there are none, so the older assertions keep their exact text.
func optsText(o agent.ServiceOptions) string {
	var b strings.Builder
	if o.Screen {
		b.WriteString(" screen")
	}
	if o.ScreenPasswordFile != "" {
		b.WriteString(" pwfile=" + o.ScreenPasswordFile)
	}
	return b.String()
}

func TestNoArgsIsUsageError(t *testing.T) {
	var r recorder
	if err := dispatch(nil, r.actions()); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("err = %v", err)
	}
}

// Without a host the service would be registered pointing nowhere.
func TestInstallAndRunRequireHost(t *testing.T) {
	for _, cmd := range []string{"install", "run"} {
		var r recorder
		if err := dispatch([]string{cmd}, r.actions()); err == nil || len(r.calls) != 0 {
			t.Errorf("%s without -host: err %v, calls %v", cmd, err, r.calls)
		}
	}
}

// -host is written into the service command line and every URL; a name or
// junk there must be refused before anything is installed.
func TestHostMustBeLiteralIP(t *testing.T) {
	for _, h := range []string{"evil.example", "1.2.3.4 -x", "192.168.222.1:8000"} {
		var r recorder
		if err := dispatch([]string{"install", "-host", h}, r.actions()); err == nil || len(r.calls) != 0 {
			t.Errorf("host %q accepted: calls %v", h, r.calls)
		}
	}
}

func TestFlagsReachTheAction(t *testing.T) {
	var r recorder
	if err := dispatch([]string{"install", "-host", "192.168.222.1", "-home", `C:\Users\analyst`}, r.actions()); err != nil {
		t.Fatal(err)
	}
	if err := dispatch([]string{"uninstall"}, r.actions()); err != nil {
		t.Fatal(err)
	}
	want := []string{`install 192.168.222.1 C:\Users\analyst`, "uninstall"}
	if strings.Join(r.calls, "|") != strings.Join(want, "|") {
		t.Fatalf("calls = %v", r.calls)
	}
}

func TestUnknownCommandIsError(t *testing.T) {
	var r recorder
	if err := dispatch([]string{"pwn"}, r.actions()); err == nil || len(r.calls) != 0 {
		t.Fatalf("err %v calls %v", err, r.calls)
	}
}

// #14: package installs pass -host auto; it resolves to an IP before any
// action runs, and a failed lookup stops with a usable message.
func TestHostAutoResolvesBeforeTheAction(t *testing.T) {
	old := autoHost
	t.Cleanup(func() { autoHost = old })
	autoHost = func() (string, error) { return "192.168.222.1", nil }
	var r recorder
	if err := dispatch([]string{"install", "-host", "auto", "-home", "/home/a"}, r.actions()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.calls, "|") != "install 192.168.222.1 /home/a" {
		t.Fatalf("calls = %v", r.calls)
	}
	autoHost = func() (string, error) { return "", errors.New("no default gateway: pass -host <Cherry host IP>") }
	if err := dispatch([]string{"install", "-host", "auto"}, r.actions()); err == nil || !strings.Contains(err.Error(), "pass -host") || len(r.calls) != 1 {
		t.Fatalf("failed lookup: %v, calls %v", err, r.calls)
	}
}

// The simulated user is on by default and off with either switch; the
// hidden helper subcommand gets its own flags untouched (the shared set
// would refuse -for and -dir).
func TestHumanIsOnByDefaultAndCanBeTurnedOff(t *testing.T) {
	for _, c := range []struct {
		env  string
		args []string
		want string
	}{
		{"", []string{"run", "-host", "192.168.222.1"}, "human=true"},
		{"", []string{"run", "-host", "192.168.222.1", "-human=false"}, "human=false"},
		{"0", []string{"run", "-host", "192.168.222.1"}, "human=false"},
		{"1", []string{"run", "-host", "192.168.222.1"}, "human=true"},
	} {
		t.Setenv("CHERRY_AGENT_HUMAN", c.env)
		var r recorder
		if err := dispatch(c.args, r.actions()); err != nil || len(r.calls) != 1 || !strings.HasSuffix(r.calls[0], c.want) {
			t.Errorf("env %q args %v: err %v calls %v, want %s", c.env, c.args, err, r.calls, c.want)
		}
	}
	var r recorder
	if err := dispatch([]string{"human", "-for", "30m0s", "-dir", `C:\Users\a\Desktop\temp`}, r.actions()); err != nil ||
		strings.Join(r.calls, "|") != `human -for 30m0s -dir C:\Users\a\Desktop\temp` {
		t.Fatalf("human: err %v calls %v", err, r.calls)
	}
}

// The hidden screen helper gets its own flags (-listen), like human does.
func TestScreenHelperSubcommandGetsItsOwnFlags(t *testing.T) {
	var r recorder
	if err := dispatch([]string{"screen", "-listen", "10.77.2.10:5900"}, r.actions()); err != nil ||
		strings.Join(r.calls, "|") != "screen -listen 10.77.2.10:5900" {
		t.Fatalf("screen: err %v calls %v", err, r.calls)
	}
}

// Remote guests opt in: nothing opens a port on a guest that was not
// installed with a screen option, and the option reaches the service's
// command line (install) and the running agent (run).
func TestScreenOptionsReachInstallAndRun(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"install", "-host", "10.77.2.1", "-home", "/h"}, "install 10.77.2.1 /h"},
		{[]string{"install", "-host", "10.77.2.1", "-home", "/h", "-screen"}, "install 10.77.2.1 /h screen"},
		{[]string{"install", "-host", "10.77.2.1", "-home", "/h", "-screen-password-file", "/etc/cherry/vnc-password"}, "install 10.77.2.1 /h pwfile=/etc/cherry/vnc-password"},
		{[]string{"run", "-host", "10.77.2.1", "-home", "/h", "-screen"}, "run 10.77.2.1 /h screen human=true"},
		{[]string{"run", "-host", "10.77.2.1", "-home", "/h", "-screen-password-file", "/etc/cherry/vnc-password"}, "run 10.77.2.1 /h pwfile=/etc/cherry/vnc-password human=true"},
	} {
		var r recorder
		t.Setenv("CHERRY_AGENT_HUMAN", "")
		if err := dispatch(c.args, r.actions()); err != nil || strings.Join(r.calls, "|") != c.want {
			t.Errorf("%v: err %v calls %v, want %q", c.args, err, r.calls, c.want)
		}
	}
}

// The password-file path lands in the service's command line, where a
// relative path means something else; and the two options are one feature.
func TestScreenOptionsAreRefusedBeforeAnythingIsInstalled(t *testing.T) {
	for name, args := range map[string][]string{
		"both ways at once":        {"install", "-host", "10.77.2.1", "-screen", "-screen-password-file", "/etc/p"},
		"a relative password file": {"install", "-host", "10.77.2.1", "-screen-password-file", "vnc-password"},
		"run, both":                {"run", "-host", "10.77.2.1", "-screen", "-screen-password-file", "/etc/p"},
		"run, relative":            {"run", "-host", "10.77.2.1", "-screen-password-file", "p"},
	} {
		var r recorder
		if err := dispatch(args, r.actions()); err == nil || len(r.calls) != 0 {
			t.Errorf("%s: err %v, calls %v", name, err, r.calls)
		}
	}
}
