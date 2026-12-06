//go:build linux

// execwatch_linux.go: the process-connector socket (see execwatch.go).
// Needs CAP_NET_ADMIN (the agent runs as root under systemd); without it,
// or without CONFIG_PROC_EVENTS, Watch fails and the agent polls only.
package agent

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// intermediateExec: binaries that only ever exec something else at once,
// whose own exec is noise. systemd (v256+) starts EVERY unit through
// systemd-executor, which then execs the unit's binary: that second exec
// is the event that matters, and it arrives on its own. Seen flooding the
// Debian guest's feed in the libvirt e2e.
var intermediateExec = map[string]bool{"systemd-executor": true}

// procConnector watches execs and reads each process from root (/proc);
// as a lineageSource it also reports the sample tree's fork-only children
// and renames (lineage.go).
type procConnector struct{ root string }

func (c procConnector) Watch(ctx context.Context, fn func(p, parent Proc)) error {
	return c.watchLineage(ctx, nil, fn)
}

func (c procConnector) watchLineage(ctx context.Context, t procTracker, fn func(p, parent Proc)) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, unix.NETLINK_CONNECTOR)
	if err != nil {
		return fmt.Errorf("proc connector socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK, Groups: cnIdxProc}); err != nil {
		return fmt.Errorf("proc connector bind: %w", err)
	}
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20) // bursts (a fork loop) must not overrun it
	// A receive timeout so the loop notices ctx ending, and hands out the
	// fork-only children whose grace (forkExecGrace) passed on a quiet guest.
	tv := unix.NsecToTimeval(int64(100 * time.Millisecond))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return err
	}
	if err := unix.Sendto(fd, listenMsg(0), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("proc connector listen: %w", err)
	}
	// GUARD: this thread races every child's exit (readExec), so it asks for
	// a raised priority (nice -10; setpriority on a TID is per thread on
	// Linux, setpriority(2) NOTES), locked so the goroutine keeps that
	// thread. Best effort: without CAP_SYS_NICE it stays at 0. Not measured
	// on its own; the fallback records below are what guarantee a report.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	_ = unix.Setpriority(unix.PRIO_PROCESS, unix.Gettid(), -10)
	buf := make([]byte, 64<<10)
	cmdBuf := make([]byte, maxCmdline)
	var forks forkTable
	lin := newLineage(c.root, t)
	for ctx.Err() == nil {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		switch {
		case errors.Is(err, unix.EAGAIN), errors.Is(err, unix.EINTR):
			n = 0
		case errors.Is(err, unix.ENOBUFS):
			n = 0 // events were lost; the poller still catches the long-lived ones
		case err != nil:
			return fmt.Errorf("proc connector: %w", err)
		}
		now := time.Now()
		// Each record is handled here, on the receiving goroutine, before
		// the next recv: batching happens only after Saw (agent.go). The
		// order matters: the exec of the sample reaches fn (which puts it
		// in the tracker) before its own forks are looked at.
		for _, e := range parseProcEvents(buf[:n]) {
			switch {
			case e.rename:
				if p, ok := lin.rename(e.pid, e.comm, now); ok {
					fn(p, Proc{PID: p.PPID, Name: readName(c.root, p.PPID)})
				}
			case !e.exec:
				forks.put(e.pid, e.parent)
				lin.fork(e.pid, e.parent, now)
			default:
				lin.exec(e.pid)
				p, ok := readExec(c.root, e.pid, &forks, cmdBuf)
				if !ok || (intermediateExec[p.Name] && p.Note != noteGone) {
					continue // a kernel thread, or a trampoline
				}
				fn(p, Proc{PID: p.PPID, Name: readName(c.root, p.PPID)})
			}
		}
		for _, r := range lin.due(now) {
			fn(r[0], r[1])
		}
	}
	return nil
}
