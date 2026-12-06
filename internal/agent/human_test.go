package agent

import (
	"context"
	"encoding/json"
	"io"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// glidesFor chains n glides on a w x h screen, each starting where the
// last ended, as runHuman does.
func glidesFor(seed uint64, n, w, h int) []glide {
	rng := mrand.New(mrand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	p := pt{float64(w) / 2, float64(h) / 2}
	var out []glide
	for range n {
		g := newGlide(rng, p, w, h)
		out = append(out, g)
		p = g[len(g)-1]
	}
	return out
}

var humanScreens = [][2]int{{1024, 768}, {1920, 1080}, {800, 600}, {1280, 1024}}

// LummaC2 v4.0 (Outpost24, Nov 2023): 5 GetCursorPos samples 50 ms apart,
// every one different from the one before, and the angle between
// successive displacement vectors under 45 degrees. The test reads the
// cursor the way the helper sets it (a move every tick, held until the
// next) at every phase, with a 10 ms tick and a coarse 16 ms one, and holds
// the path to 30 degrees for margin. Most glides must also last a whole
// Lumma window (4 x 50 ms), or a check would rarely see one through.
func TestGlideLooksHumanToALummaStyleCheck(t *testing.T) {
	const window = 50 * time.Millisecond
	glides, long := 0, 0
	for _, scr := range humanScreens {
		for seed := uint64(1); seed <= 25; seed++ {
			for gi, g := range glidesFor(seed, 30, scr[0], scr[1]) {
				glides++
				if g.dur() >= 4*window {
					long++
				}
				for _, tick := range []time.Duration{10 * time.Millisecond, 16 * time.Millisecond} {
					for phase := time.Duration(0); phase < window; phase += 10 * time.Millisecond {
						var xs, ys []int
						for at := phase; at <= g.dur(); at += window {
							x, y := g.at(at / tick * tick) // the last move made before the sample
							xs, ys = append(xs, x), append(ys, y)
						}
						for i := 1; i < len(xs); i++ {
							if xs[i] == xs[i-1] && ys[i] == ys[i-1] {
								t.Fatalf("screen %v seed %d glide %d tick %v phase %v: cursor still between samples %d and %d at (%d,%d)",
									scr, seed, gi, tick, phase, i-1, i, xs[i], ys[i])
							}
							if i < 2 {
								continue
							}
							a := math.Atan2(float64(ys[i-1]-ys[i-2]), float64(xs[i-1]-xs[i-2]))
							b := math.Atan2(float64(ys[i]-ys[i-1]), float64(xs[i]-xs[i-1]))
							if deg := math.Abs(wrapAngle(b-a)) * 180 / math.Pi; deg >= 30 {
								t.Fatalf("screen %v seed %d glide %d tick %v phase %v: %.1f degrees between steps %d and %d",
									scr, seed, gi, tick, phase, deg, i-1, i)
							}
						}
					}
				}
			}
		}
	}
	if float64(long) < 0.8*float64(glides) {
		t.Fatalf("only %d of %d glides last a 200 ms Lumma window", long, glides)
	}
}

// A sandbox mouse that moves in straight lines is a fingerprint (and not
// what the curved model promises): most longer glides must turn.
func TestGlidesCurve(t *testing.T) {
	n, curved := 0, 0
	for _, scr := range humanScreens {
		for seed := uint64(1); seed <= 25; seed++ {
			for _, g := range glidesFor(seed, 20, scr[0], scr[1]) {
				if len(g) < 40 {
					continue
				}
				n++
				turned := 0.0
				for i := 2; i < len(g); i++ {
					a := math.Atan2(g[i-1].Y-g[i-2].Y, g[i-1].X-g[i-2].X)
					b := math.Atan2(g[i].Y-g[i-1].Y, g[i].X-g[i-1].X)
					turned += math.Abs(wrapAngle(b - a))
				}
				if turned > 0.15 {
					curved++
				}
			}
		}
	}
	if n == 0 || float64(curved) < 0.8*float64(n) {
		t.Fatalf("%d of %d glides curve", curved, n)
	}
}

// Every point of every glide is on screen, inside the margin, even when
// the cursor starts in a corner or off the screen (a stale position).
func TestGlidesStayOnScreen(t *testing.T) {
	for _, scr := range humanScreens {
		w, h := scr[0], scr[1]
		for seed := uint64(1); seed <= 25; seed++ {
			rng := mrand.New(mrand.NewPCG(seed, 7))
			for _, start := range []pt{{0, 0}, {float64(w - 1), float64(h - 1)}, {-50, float64(h + 300)}, {float64(w) / 2, 1}} {
				p := start
				for range 20 {
					g := newGlide(rng, p, w, h)
					for _, q := range g {
						if q.X < glideMargin || q.Y < glideMargin || q.X > float64(w-1-glideMargin) || q.Y > float64(h-1-glideMargin) {
							t.Fatalf("screen %dx%d seed %d from %v: point %v off screen", w, h, seed, start, q)
						}
					}
					p = g[len(g)-1]
				}
			}
		}
	}
}

// Only confirming captions are clicked; a refusal word anywhere wins.
func TestConfirmCaption(t *testing.T) {
	for _, c := range []struct {
		caption string
		click   bool
	}{
		{"OK", true}, {"&OK", true}, {"Yes", true}, {"&Yes", true}, {"Run", true}, {"&Run", true},
		{"Open", true}, {"Allow", true}, {"Install", true}, {"&Install", true}, {"Next >", true},
		{"&Next >", true}, {"I Agree", true}, {"I &accept the agreement", true}, {"Continue", true},
		{"Yes to &All", true}, {"Run anyway", true}, {"ok", true},
		{"Ne&xt >", true}, {"&Continue", true}, {"Can&cel", false}, {"N&o", false}, {"De&ny", false},
		{"No", false}, {"&No", false}, {"Cancel", false}, {"Don't Save", false}, {"Don’t install", false},
		{"Deny", false}, {"I do not agree", false}, {"I Disagree", false}, {"Not now", false},
		{"Uninstall", false}, {"< Back", false}, {"Close", false}, {"Delete", false},
		{"Save", false}, {"", false}, {"&&", false}, {"Okay-ish", false}, {"Runtime", false},
	} {
		if got := confirmCaption(c.caption); got != c.click {
			t.Errorf("confirmCaption(%q) = %v, want %v", c.caption, got, c.click)
		}
	}
}

// fakeDesk is a screen the loop drives on a fake clock: sleep advances it.
type fakeDesk struct {
	now      time.Time
	x, y     int
	moves    int
	lastMove time.Time
	jumpAt   time.Time // the analyst grabs the mouse at this time (zero: never)
	jumped   bool
	stamps   []time.Time // when the agent says the analyst used the desktop (keyboard, wheel, a click in place)
	acts     []deskAct   // everything the helper did to the desktop, in order
}

// deskAct is one thing the helper did to the desktop: "move", "scroll",
// "click" (the bare desktop) or "dialog" (a dialog-button scan).
type deskAct struct {
	what string
	at   time.Time
}

func (d *fakeDesk) did(what string) { d.acts = append(d.acts, deskAct{what, d.now}) }

// actsIn counts what the helper did in [from, to) after t0, by kind.
func (d *fakeDesk) actsIn(t0 time.Time, from, to time.Duration) map[string]int {
	out := map[string]int{}
	for _, a := range d.acts {
		if el := a.at.Sub(t0); el >= from && el < to {
			out[a.what]++
		}
	}
	return out
}

func (d *fakeDesk) Screen() (int, int) { return 1024, 768 }
func (d *fakeDesk) Cursor() (int, int) {
	if !d.jumpAt.IsZero() && !d.jumped && !d.now.Before(d.jumpAt) {
		d.jumped = true
		d.x, d.y = d.x+200, d.y+100 // not where the helper put it
	}
	return d.x, d.y
}
func (d *fakeDesk) MoveTo(x, y int)         { d.x, d.y = x, y; d.moves++; d.lastMove = d.now; d.did("move") }
func (d *fakeDesk) Scroll(int)              { d.did("scroll") }
func (d *fakeDesk) ClickDesktop()           { d.did("click") }
func (d *fakeDesk) ClickDialogButtons() int { d.did("dialog"); return 0 }
func (d *fakeDesk) analystAt() time.Time {
	var last time.Time
	for _, s := range d.stamps {
		if !s.After(d.now) && s.After(last) {
			last = s
		}
	}
	return last
}
func (d *fakeDesk) life(deadline time.Duration, alive func() bool) humanLife {
	start := d.now
	return humanLife{deadline: start.Add(deadline), parentAlive: alive, analystAt: d.analystAt,
		now: func() time.Time { return d.now }, sleep: func(s time.Duration) { d.now = d.now.Add(s) }}
}

// The helper can never outlive its session: it returns at its deadline,
// and within a pause slice of the agent going away, even with hours left.
func TestHumanEndsAtItsDeadlineAndWithTheAgent(t *testing.T) {
	d := &fakeDesk{now: time.Unix(1e9, 0)}
	start := d.now
	runHuman(d.life(90*time.Second, func() bool { return true }), d, mrand.New(mrand.NewPCG(1, 2)))
	if el := d.now.Sub(start); el < 90*time.Second || el > 90*time.Second+humanPauseStep {
		t.Fatalf("deadline 90s: returned after %v", el)
	}
	if d.moves == 0 {
		t.Fatal("never moved the cursor")
	}

	d = &fakeDesk{now: time.Unix(1e9, 0)}
	start = d.now
	gone := start.Add(37 * time.Second)
	runHuman(d.life(2*time.Hour, func() bool { return d.now.Before(gone) }), d, mrand.New(mrand.NewPCG(3, 4)))
	if el := d.now.Sub(gone); el < 0 || el > humanPauseStep {
		t.Fatalf("agent gone at 37s: returned %v later", el)
	}
	if d.lastMove.After(gone) {
		t.Fatalf("moved the cursor at %v, after the agent went away", d.lastMove.Sub(start))
	}
}

// This is an interactive sandbox: when someone else moves the cursor, the
// helper leaves it alone for humanYield.
func TestHumanYieldsToTheAnalyst(t *testing.T) {
	d := &fakeDesk{now: time.Unix(1e9, 0)}
	d.jumpAt = d.now.Add(10 * time.Second)
	var movesAfterJump []time.Duration
	act := &recordingDesk{fakeDesk: d, onMove: func() {
		if d.jumped {
			movesAfterJump = append(movesAfterJump, d.now.Sub(d.jumpAt))
		}
	}}
	runHuman(d.life(60*time.Second, func() bool { return true }), act, mrand.New(mrand.NewPCG(5, 6)))
	if len(movesAfterJump) == 0 {
		t.Fatal("never moved again after yielding")
	}
	if first := movesAfterJump[0]; first < humanYield {
		t.Fatalf("moved %v after the analyst took the mouse; want >= %v", first, humanYield)
	}
}

// The cursor does not show everything an analyst does: typing, a click in
// place and the wheel leave it where it was. The agent says so through the
// helper's stdin (screen.go) and the helper then touches nothing, not the
// cursor, not the bare desktop and not the dialog buttons, until humanYield
// after the LAST input: every new input pushes that out again.
func TestHumanStandsAsideWhileTheAnalystTypesAndNotJustWhileTheCursorMoves(t *testing.T) {
	d := &fakeDesk{now: time.Unix(1e9, 0)}
	t0 := d.now
	for _, at := range []time.Duration{10 * time.Second, 25 * time.Second, 40 * time.Second} {
		d.stamps = append(d.stamps, t0.Add(at)) // each within humanYield of the one before it
	}
	runHuman(d.life(150*time.Second, func() bool { return true }), d, mrand.New(mrand.NewPCG(11, 12)))

	if before := d.actsIn(t0, 0, 10*time.Second); len(before) == 0 {
		t.Fatal("never did anything before the analyst arrived")
	}
	// From the first input until humanYield after the last one (40 s + 20 s)
	// the desktop is the analyst's. A tolerance of one pause slice covers
	// the tick in which the input arrived.
	if during := d.actsIn(t0, 10*time.Second+humanPauseStep, 40*time.Second+humanYield); len(during) != 0 {
		t.Fatalf("acted on the desktop while the analyst was typing: %v", during)
	}
	if after := d.actsIn(t0, 40*time.Second+humanYield, 150*time.Second); len(after) == 0 {
		t.Fatal("never resumed after the analyst stopped")
	}
}

// A dialog on the screen is the analyst's to read or fill in while they are
// driving; the helper only confirms dialogs nobody is looking at.
func TestHumanDoesNotClickDialogButtonsDuringAYield(t *testing.T) {
	d := &fakeDesk{now: time.Unix(1e9, 0)}
	t0 := d.now
	d.jumpAt = t0.Add(10 * time.Second)                                        // the analyst takes the mouse...
	d.stamps = []time.Time{t0.Add(10 * time.Second), t0.Add(22 * time.Second)} // ...and keeps typing
	runHuman(d.life(90*time.Second, func() bool { return true }), d, mrand.New(mrand.NewPCG(13, 14)))
	if during := d.actsIn(t0, 10*time.Second+humanPauseStep, 22*time.Second+humanYield); len(during) != 0 {
		t.Fatalf("acted during the yield: %v", during)
	}
	if after := d.actsIn(t0, 22*time.Second+humanYield, 90*time.Second); after["dialog"] == 0 {
		t.Fatalf("never went back to confirming dialogs after the yield: %v", after)
	}
}

type recordingDesk struct {
	*fakeDesk
	onMove func()
}

func (r *recordingDesk) MoveTo(x, y int) { r.onMove(); r.fakeDesk.MoveTo(x, y) }

// fakeHelper is a started helper whose process shows in the guest's table.
type fakeHelper struct {
	pid     uint32
	stopped atomic.Bool
}

func (f *fakeHelper) PID() uint32 { return f.pid }
func (f *fakeHelper) Stop()       { f.stopped.Store(true) }

// The helper is the agent's own process: it starts with an autorun sample,
// is never reported as a process nor dumped as a target (its image is
// outside the system dirs, so without hiding it would be both), and is
// stopped with the session.
func TestHumanHelperIsHiddenAndStoppedWithTheSession(t *testing.T) {
	h := newHost(t, makeZip(t, map[string]string{"payload.exe": "MZ"}))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /autorun", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("payload.exe")) })
	mux.Handle("/", h.srv.Config.Handler)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	dest := filepath.Join(t.TempDir(), "home", "Desktop", "temp")
	src := &fakeSrc{procs: []Proc{{PID: 1, Name: "init"}}}
	helper := &fakeHelper{pid: 900}
	var mu sync.Mutex
	var dumped []uint32
	var gotDir string
	a, _ := New(Config{BaseURL: srv.URL, Dest: dest, Sources: Sources{Procs: src, Net: src, Reg: src},
		PollIdle: 5 * time.Millisecond, PollActive: 5 * time.Millisecond, TreeEvery: time.Hour, SniffEvery: 5 * time.Millisecond,
		Logf: t.Logf, DumpDir: t.TempDir(), MemdumpAt: []time.Duration{20 * time.Millisecond}, MemdumpEarly: []time.Duration{time.Millisecond},
		Human: func(dir string, _ time.Duration, hide func(uint32)) (HumanHelper, error) {
			gotDir = dir
			hide(helper.pid)
			src.set(func(f *fakeSrc) {
				f.procs = append(f.procs, Proc{PID: helper.pid, PPID: 1, Name: "cherry-agent.exe", Path: "/opt/cherry/cherry-agent.exe"})
			})
			return helper, nil
		},
		StartSample: func(p, _ string) error {
			src.set(func(f *fakeSrc) { f.procs = append(f.procs, Proc{PID: 77, PPID: 1, Name: "payload.exe", Path: p}) })
			return nil
		},
		DumpMemory: func(pid uint32, _ string, w io.Writer, max int64) (int, error) {
			mu.Lock()
			dumped = append(dumped, pid)
			mu.Unlock()
			_, err := w.Write([]byte{byte(pid)})
			return 1, err
		}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.Run(ctx); close(done) }()
	h.session.Store("s1")
	waitFor(t, "the sample reported and dumped", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return h.count("proc") > 0 && len(dumped) > 0
	})
	time.Sleep(60 * time.Millisecond) // more polls and the timed round
	if helper.stopped.Load() {
		t.Fatal("helper stopped while the session runs")
	}
	h.session.Store("no")
	waitFor(t, "the helper stopped with the session", helper.stopped.Load)
	cancel()
	<-done

	if gotDir != dest {
		t.Errorf("helper dir %q, want %q", gotDir, dest)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	sawSample := false
	for _, b := range h.posts["proc"] {
		var evs []ProcEvent
		json.Unmarshal(b, &evs)
		for _, e := range evs {
			if e.Id == helper.pid {
				t.Fatalf("helper reported as a process: %+v", e)
			}
			sawSample = sawSample || e.Id == 77
		}
	}
	if !sawSample {
		t.Fatal("the sample itself was not reported")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, pid := range dumped {
		if pid == helper.pid {
			t.Fatalf("helper dumped as a target: %v", dumped)
		}
	}
	if a.hidden.has(helper.pid) {
		t.Fatal("helper PID still hidden after the session: a sample reusing it would vanish")
	}
}
