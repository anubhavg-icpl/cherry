//go:build !windows

// sys_other.go: stand-ins so the agent package builds and tests off Windows.
// The guest is always Windows; these only report that.
package agent

import (
	"context"
	"errors"
)

var errNotWindows = errors.New("agent: system sources exist only on Windows")

type unsupported struct{}

func (unsupported) Processes() ([]Proc, error)  { return nil, errNotWindows }
func (unsupported) Conns() ([]Conn, error)      { return nil, errNotWindows }
func (unsupported) Values() ([]RegValue, error) { return nil, errNotWindows }

// SystemSources returns the live observers for this OS.
func SystemSources() Sources { return Sources{unsupported{}, unsupported{}, unsupported{}} }

// RunAsService reports handled=false: there is no SCM off Windows.
func RunAsService(string, func(ctx context.Context)) (bool, error) { return false, nil }

// Install / Uninstall are Windows-only.
func Install(string, string) error { return errNotWindows }
func Uninstall() error             { return errNotWindows }
