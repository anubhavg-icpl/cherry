//go:build !windows && !linux

// sys_other.go: stand-ins so the agent package builds and tests off Windows.
// Guests are Windows or Linux; elsewhere these only report that.
package agent

import (
	"context"
	"errors"
	"os"
)

var errNotWindows = errors.New("agent: system sources exist only on Windows and Linux")

type unsupported struct{}

func (unsupported) Processes() ([]Proc, error)  { return nil, errNotWindows }
func (unsupported) Conns() ([]Conn, error)      { return nil, errNotWindows }
func (unsupported) Values() ([]RegValue, error) { return nil, errNotWindows }

// SystemSources returns the live observers for this OS.
func SystemSources() Sources {
	return Sources{Procs: unsupported{}, Net: unsupported{}, Reg: unsupported{}}
}

// RunAsService reports handled=false: there is no SCM off Windows.
func RunAsService(string, func(ctx context.Context)) (bool, error) { return false, nil }

// Install / Uninstall are Windows-only.
func Install(string, string, ServiceOptions) error { return errNotWindows }
func Uninstall() error                             { return errNotWindows }

// DefaultHome is the user's home directory.
func DefaultHome() string { h, _ := os.UserHomeDir(); return h }

// FileRoots: no guest OS here, nothing watched.
func FileRoots(string) []FileRoot { return nil }
