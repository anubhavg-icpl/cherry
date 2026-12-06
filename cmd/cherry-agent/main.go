// Command cherry-agent is the Cherry guest agent for the sandbox VM, Windows
// or Linux. The host serves it at /agent.exe and /agent-linux, and
// vm.InstallCommand bootstraps it. Cross-compiled by `just build`.
//
//	cherry-agent install -host <ip>   (elevated / sudo) install the binary, trust the host CA, start the service
//	                                  Windows: %ProgramFiles%\Cherry + SCM service; Linux: /usr/local/bin + systemd unit
//	cherry-agent uninstall            stop and delete the service
//	cherry-agent run -host <ip>       the service entry point; also runs in the foreground for debugging
//	                                  -human=false (or CHERRY_AGENT_HUMAN=0) turns off the simulated user
//
// Remote ("cloud") guests have no hypervisor console, so the Screen tab and
// replay screenshots need the guest to serve its own screen (#40, #44). Both
// install and run take one of (internal/agent/screen.go has the contract):
//
//	-screen                           serve this guest's screen to the host on port 5900 (Windows)
//	-screen-password-file <path>      the image runs its own VNC server: report the password in <path> (any OS)
//
// Hidden: `cherry-agent human -for <d> -dir <folder>` is the simulated user
// (internal/agent/human.go) the agent itself starts in the console user's
// session during autorun runs (Windows; a no-op elsewhere), and
// `cherry-agent screen -listen <ip:port>` is the screen server it starts there
// for -screen (internal/agent/screen.go). Not for humans.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/anubhavg-icpl/cherry/internal/agent"
	"github.com/anubhavg-icpl/cherry/internal/config"
)

const usage = "usage: cherry-agent install|uninstall|run -host <ip>|auto [-home <profile dir>] [-screen | -screen-password-file <path>]"

// autoHost is a variable so tests can resolve "auto" without a routing table.
var autoHost = agent.AutoHost

// actions are the side effects behind each subcommand, injectable so the
// argument handling is tested without touching the SCM or the network.
type actions struct {
	install   func(host, home string, o agent.ServiceOptions) error
	uninstall func() error
	run       func(host, home string, human bool, o agent.ServiceOptions) error
	human     func(args []string) error // the hidden helper subcommands
	screen    func(args []string) error
}

func main() {
	err := dispatch(os.Args[1:], actions{install: agent.Install, uninstall: agent.Uninstall, run: run,
		human: agent.RunHuman, screen: agent.RunScreen})
	if err != nil {
		fmt.Fprintln(os.Stderr, "cherry-agent:", err)
		os.Exit(1)
	}
}

func dispatch(args []string, a actions) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] { // the hidden helpers have their own flags: not the shared set below
	case "human":
		return a.human(args[1:])
	case "screen":
		return a.screen(args[1:])
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	host := fs.String("host", "", `Cherry host IP (the bridge address the guest can reach); "auto" = the default gateway (Linux)`)
	homeFlag := fs.String("home", agent.DefaultHome(), "profile directory whose Desktop receives samples")
	humanFlag := fs.Bool("human", true, "run: simulate a user (cursor, dialog buttons) during autorun sessions; also off with CHERRY_AGENT_HUMAN=0")
	screenFlag := fs.Bool("screen", false, "serve this guest's screen to the Cherry host (remote guests; Windows). The host connects to port 5900")
	screenPW := fs.String("screen-password-file", "", "the image runs its own VNC server: report the password in this file (remote guests; any OS)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	// Both words land in the service's command line: a relative path would
	// mean something else to a service whose working directory is not yours.
	opts := func() (agent.ServiceOptions, error) {
		o := agent.ServiceOptions{Screen: *screenFlag, ScreenPasswordFile: *screenPW}
		switch {
		case o.Screen && o.ScreenPasswordFile != "":
			return o, errors.New("-screen and -screen-password-file are two ways to the same thing: pick one")
		case o.ScreenPasswordFile != "" && !filepath.IsAbs(o.ScreenPasswordFile):
			return o, fmt.Errorf("-screen-password-file must be an absolute path, got %q", o.ScreenPasswordFile)
		}
		return o, nil
	}
	needHost := func() error {
		if *host == "auto" {
			ip, err := autoHost()
			if err != nil {
				return err
			}
			*host = ip
		}
		// The host lands in URLs and in the service's command line, so only a
		// literal IP is accepted (the bridge address; there is no DNS for it).
		if _, err := netip.ParseAddr(*host); err != nil {
			return fmt.Errorf("-host must be the Cherry host IP address, got %q", *host)
		}
		return nil
	}
	switch args[0] {
	case "install":
		if err := needHost(); err != nil {
			return err
		}
		o, err := opts()
		if err != nil {
			return err
		}
		return a.install(*host, *homeFlag, o)
	case "uninstall":
		return a.uninstall()
	case "run":
		if err := needHost(); err != nil {
			return err
		}
		o, err := opts()
		if err != nil {
			return err
		}
		return a.run(*host, *homeFlag, *humanFlag && os.Getenv("CHERRY_AGENT_HUMAN") != "0", o)
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
}

func run(host, home string, human bool, o agent.ServiceOptions) error {
	// Under the SCM stderr goes nowhere, so Windows logs beside the binary.
	// systemd sends stderr to the journal (journalctl -u cherry-agent).
	var lf io.Writer = io.Discard
	if runtime.GOOS == "windows" {
		exe, _ := os.Executable()
		if f, err := os.OpenFile(filepath.Join(filepath.Dir(exe), "agent.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644); err == nil {
			lf = f
		}
	}
	logger := log.New(io.MultiWriter(lf, os.Stderr), "", log.LstdFlags)
	var starter agent.HumanStarter // nil: no simulated user
	if human {
		starter = agent.StartHuman // nil on OSes without one
	}
	var screen agent.ScreenStarter // nil: no built-in screen server
	if o.Screen {
		if agent.StartScreen == nil {
			return agent.ErrNoBuiltinScreen
		}
		screen = agent.StartScreen
	}
	a, err := agent.New(agent.Config{
		BaseURL:            fmt.Sprintf("http://%s:%d", host, config.GuestPort),
		Dest:               filepath.Join(home, "Desktop", "temp"), // samples are unpacked where the analyst looks
		Sources:            agent.SystemSources(),
		Files:              agent.FileRoots(home),
		Human:              starter,
		Screen:             screen,
		ScreenPasswordFile: o.ScreenPasswordFile,
		Logf:               logger.Printf,
	})
	if err != nil {
		return err
	}
	handled, err := agent.RunAsService(agent.ServiceName, a.Run)
	if handled || err != nil {
		return err
	}
	// SIGTERM is how systemd stops the Linux service.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	a.Run(ctx)
	return nil
}
