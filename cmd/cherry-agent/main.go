// Command cherry-agent is the Cherry guest agent for the sandbox VM, Windows
// or Linux. The host serves it at /agent.exe and /agent-linux, and
// vm.InstallCommand bootstraps it. Cross-compiled by `just build`.
//
//	cherry-agent install -host <ip>   (elevated / sudo) install the binary, trust the host CA, start the service
//	                                  Windows: %ProgramFiles%\Cherry + SCM service; Linux: /usr/local/bin + systemd unit
//	cherry-agent uninstall            stop and delete the service
//	cherry-agent run -host <ip>       the service entry point; also runs in the foreground for debugging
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

const usage = "usage: cherry-agent install|uninstall|run -host <ip>|auto [-home <profile dir>]"

// autoHost is a variable so tests can resolve "auto" without a routing table.
var autoHost = agent.AutoHost

// actions are the side effects behind each subcommand, injectable so the
// argument handling is tested without touching the SCM or the network.
type actions struct {
	install   func(host, home string) error
	uninstall func() error
	run       func(host, home string) error
}

func main() {
	err := dispatch(os.Args[1:], actions{install: agent.Install, uninstall: agent.Uninstall, run: run})
	if err != nil {
		fmt.Fprintln(os.Stderr, "cherry-agent:", err)
		os.Exit(1)
	}
}

func dispatch(args []string, a actions) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	host := fs.String("host", "", `Cherry host IP (the bridge address the guest can reach); "auto" = the default gateway (Linux)`)
	homeFlag := fs.String("home", agent.DefaultHome(), "profile directory whose Desktop receives samples")
	if err := fs.Parse(args[1:]); err != nil {
		return err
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
		return a.install(*host, *homeFlag)
	case "uninstall":
		return a.uninstall()
	case "run":
		if err := needHost(); err != nil {
			return err
		}
		return a.run(*host, *homeFlag)
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], usage)
	}
}

func run(host, home string) error {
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
	a, err := agent.New(agent.Config{
		BaseURL: fmt.Sprintf("http://%s:%d", host, config.GuestPort),
		Dest:    filepath.Join(home, "Desktop", "temp"), // samples are unpacked where the analyst looks
		Sources: agent.SystemSources(),
		Files:   agent.FileRoots(home),
		Logf:    logger.Printf,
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
