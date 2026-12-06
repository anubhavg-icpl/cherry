// screen_inproc.go: a ScreenStarter whose "helper" is the screen server run
// inside the calling process, for tests of the whole chain from another
// package (internal/e2e: the real agent loop, the real guest API, the real
// host relay and a real browser) on a machine that has no console session to
// start a helper process in. No agent ever uses it.
//
// What is real: serveScreenHelper itself, with the same stdin password line,
// "ready" and "input" lines and RFB server as the process; the agent loop
// above it cannot tell the difference. What is not: the process boundary and
// the OS capture/injection (the backend is the test's).
package agent

import (
	"bufio"
	"context"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/anubhavg-icpl/cherry/internal/rfb"
)

// inProcPIDs hands out PIDs that cannot be a real process of the test
// machine's guest model: the agent hides them like any helper's.
var inProcPIDs atomic.Uint32

// InProcessScreen returns the ScreenStarter. The server listens on bind (an
// ip:port the test chose) instead of the spec's address, so a test never
// needs the real screen port to be free.
func InProcessScreen(backend func() (rfb.FrameSource, rfb.InputSink, error), bind string) ScreenStarter {
	return func(spec ScreenSpec, hide func(pid uint32)) (ScreenHelper, error) {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		ctx, cancel := context.WithCancel(context.Background())
		h := &inProcScreen{pid: 0x7f000000 + inProcPIDs.Add(1), events: make(chan string, 16), inW: inW, cancel: cancel, exited: make(chan struct{})}
		hide(h.pid)
		go func() {
			defer close(h.exited)
			serveScreenHelper(ctx, inR, outW, bind, backend)
			outW.Close()
		}()
		go func() {
			defer close(h.events)
			sc := bufio.NewScanner(outR)
			for sc.Scan() {
				select {
				case h.events <- sc.Text():
				default: // the agent fell behind; like the process's pipe reader
				}
			}
		}()
		if _, err := io.WriteString(inW, spec.Password+"\n"); err != nil {
			h.Stop()
			return nil, err
		}
		return h, nil
	}
}

type inProcScreen struct {
	pid    uint32
	events chan string
	inW    *io.PipeWriter
	cancel context.CancelFunc
	exited chan struct{}
	once   sync.Once
}

func (h *inProcScreen) PID() uint32           { return h.pid }
func (h *inProcScreen) Events() <-chan string { return h.events }

func (h *inProcScreen) Stop() {
	h.once.Do(func() {
		h.inW.Close() // EOF on its stdin: the server stops, as the process does
		h.cancel()
		select {
		case <-h.exited:
		case <-time.After(3 * time.Second):
		}
	})
}
