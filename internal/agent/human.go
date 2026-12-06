// human.go: simulate a person at the guest's mouse during autorun sessions.
//
// WHY: evasive samples wait for a human before they do anything. On a lab
// run (Windows Server 2025 guests, autologon, offline) Lumma Stealer,
// Formbook and Vidar started, stayed alive 3-10 minutes and did nothing
// observable; Vidar's memory did not change between its 30 s and 120 s
// dumps. LummaC2 v4.0 is publicly documented (Outpost24 KrakenLabs, Nov
// 2023) to sample GetCursorPos 5 times 50 ms apart, require every sample
// to differ from the one before (the cursor must be MOVING), and accept the
// user as human only when the angle between successive displacement
// vectors stays below 45 degrees; anything else and it starts over. CAPE's
// auxiliary "human" module (moves the mouse, clicks dialog buttons,
// scrolls) is the prior art for the same problem. This is written from
// scratch: CAPEv2 is GPL-3.0, Cherry is MIT OR Apache-2.0.
//
// So the agent starts `cherry-agent human` in the console user's session
// (human_windows.go; a SYSTEM service in session 0 has no access to the
// user's desktop) for the length of an autorun session. It:
//   - glides the cursor along long, smooth curves (newGlide): the heading
//     turns at most glideMaxTurn rad/s and the speed never drops below
//     glideMinSpeed inside a glide, so ANY 5 cursor samples 50 ms apart
//     taken during a glide all differ and turn well under 45 degrees
//     between successive steps. Pauses happen only BETWEEN glides.
//   - randomizes speed, curvature, glide length and pauses from a
//     crypto/rand seed: sandbox human modules are fingerprinted by their
//     statistical regularity (Check Point Research, 2025), so nothing here
//     is a fixed period or a straight line.
//   - clicks confirmation buttons (confirmCaption: OK, Yes, Run, Install,
//     ...; never No/Cancel/Don't/Deny) of dialogs (#32770) and of the
//     sample's own windows, occasionally clicks the bare desktop, and
//     scrolls a little.
//   - steps aside while the analyst drives the desktop (this is an
//     interactive sandbox): no cursor move, scroll, click or dialog button
//     until humanYield after the analyst's LAST sign. Two signs count: the
//     cursor is not where the helper left it (a local mouse, or the screen
//     server's pointer events), and a byte on the helper's stdin, which the
//     agent writes when the screen server (screen.go) injected any input at
//     all: that is what covers keyboard-only typing, a click without a
//     move and the wheel, none of which the cursor shows.
//   - can never outlive the session (humanLife): it exits at its -for
//     deadline and as soon as its stdin pipe from the agent closes (the
//     agent ended the session, or died).
//
// The helper is the agent's binary: its process must never show up as the
// sample's. The agent hides its PID (Agent.hidden, pidSet) from every
// process report and from memory-dump targets for as long as it runs; see
// startHuman.
package agent

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"math"
	mrand "math/rand/v2"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

// HumanHelper is a running `cherry-agent human` process.
type HumanHelper interface {
	PID() uint32
	Stop() // ends it and waits for it (bounded); safe to call twice
}

// Yielder is implemented by a HumanHelper that can be told the analyst is
// using the desktop (screen.go calls it when the screen server injected
// input). Optional: a helper without it still yields to a moved cursor.
// Yield must not block: the Windows helper's is one byte on its stdin pipe.
type Yielder interface{ Yield() }

// HumanStarter starts the helper for an autorun session whose samples are
// in dir. It MUST call hide(pid) before the helper's first instruction runs
// (Windows: created suspended, hidden, then resumed), so no collector can
// see the PID first. maxLife is the helper's own deadline.
type HumanStarter func(dir string, maxLife time.Duration, hide func(pid uint32)) (HumanHelper, error)

// StartHuman is this OS's HumanStarter (human_windows.go); nil where there
// is no helper (Linux: no evasive-sample evidence yet, and no one desktop
// session to drive).
var StartHuman HumanStarter

// humanMaxLife caps the helper even if the pipe never closes. The host's
// longest timed run is 30 min (web/run.go maxRunSecs, extensions included);
// a run without a limit loses the helper after this, which is acceptable.
const humanMaxLife = 2 * time.Hour

// startHuman starts the helper for this session, or returns nil.
func (a *Agent) startHuman() HumanHelper {
	if a.cfg.Human == nil {
		return nil
	}
	var pid uint32
	h, err := a.cfg.Human(a.cfg.Dest, humanMaxLife, func(p uint32) { pid = p; a.hidden.add(p) })
	if err != nil {
		if pid != 0 {
			a.hidden.remove(pid) // never leave a stale PID hidden: a sample may reuse it
		}
		a.cfg.Logf("human: not started: %v", err)
		return nil
	}
	a.cfg.Logf("human: started (pid %d)", h.PID())
	return h
}

// stopHuman ends the helper and only THEN unhides its PID: on Windows a PID
// is not reused while a handle to the process is open (the helper's Stop
// closes it last), so a sample process can never inherit the hiding.
func (a *Agent) stopHuman(h HumanHelper) {
	if h == nil {
		return
	}
	h.Stop()
	a.hidden.remove(h.PID())
}

// === hidden PIDs ===

// pidSet holds the PIDs of the agent's own helper processes. They are
// treated like the agent itself (targetRule.Self): dropped from the proc
// and proctree posts, the exec watcher's reports and memdump targets, so
// the helper's mouse events never read as sample activity.
type pidSet struct {
	mu sync.Mutex
	m  map[uint32]bool
}

func (s *pidSet) add(pid uint32) {
	s.mu.Lock()
	if s.m == nil {
		s.m = map[uint32]bool{}
	}
	s.m[pid] = true
	s.mu.Unlock()
}

func (s *pidSet) remove(pid uint32) { s.mu.Lock(); delete(s.m, pid); s.mu.Unlock() }

func (s *pidSet) has(pid uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.m[pid]
}

// drop returns ps without the hidden PIDs; ps itself when none is hidden.
func (s *pidSet) drop(ps []Proc) []Proc {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.m) == 0 {
		return ps
	}
	out := make([]Proc, 0, len(ps))
	for _, p := range ps {
		if !s.m[p.PID] {
			out = append(out, p)
		}
	}
	return out
}

// === the helper process ===

// humanActor is the desktop the helper drives (human_windows.go; a fake in
// tests). Coordinates are screen pixels.
type humanActor interface {
	Screen() (w, h int)
	Cursor() (x, y int)
	MoveTo(x, y int)
	Scroll(notches int)      // positive = away from the user
	ClickDesktop()           // left click at the cursor, only on the bare desktop
	ClickDialogButtons() int // clicks confirmation buttons; how many
}

// newHumanActor returns this OS's actor for samples in dir; nil = none
// (the helper is a no-op).
var newHumanActor func(dir string) (humanActor, error)

// RunHuman is `cherry-agent human -for <duration> -dir <sample dir>`. It
// exits at the deadline, or when stdin reaches EOF (the agent closed its
// pipe or died). A no-op where there is no actor (every OS but Windows).
func RunHuman(args []string) error {
	fs := flag.NewFlagSet("human", flag.ContinueOnError)
	life := fs.Duration("for", 30*time.Minute, "exit after this long")
	dir := fs.String("dir", "", "the session's sample folder: windows of processes started from it are the sample's")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if newHumanActor == nil {
		return nil
	}
	act, err := newHumanActor(*dir)
	if err != nil {
		return err
	}
	// stdin carries one byte per "the analyst is at the desktop" (Yielder);
	// its EOF = the agent closed the pipe or exited.
	var gone sync.Once
	dead := make(chan struct{})
	var analyst atomic.Int64 // unix nanoseconds of the newest byte; 0 = none yet
	go func() {
		buf := make([]byte, 64)
		for {
			n, err := os.Stdin.Read(buf)
			if n > 0 {
				analyst.Store(time.Now().UnixNano())
			}
			if err != nil {
				break
			}
		}
		gone.Do(func() { close(dead) })
	}()
	runHuman(humanLife{
		deadline: time.Now().Add(*life),
		parentAlive: func() bool {
			select {
			case <-dead:
				return false
			default:
				return true
			}
		},
		analystAt: func() time.Time {
			if ns := analyst.Load(); ns != 0 {
				return time.Unix(0, ns)
			}
			return time.Time{}
		},
		now:   time.Now,
		sleep: time.Sleep,
	}, act, newHumanRand())
	return nil
}

// newHumanRand is seeded from crypto/rand: two runs must not move alike.
func newHumanRand() *mrand.Rand {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		binary.LittleEndian.PutUint64(seed[:], uint64(time.Now().UnixNano()))
	}
	return mrand.New(mrand.NewChaCha8(seed))
}

// humanLife is when the helper must stop. Checked before every cursor move
// and at least every humanTick-ish slice of a pause.
type humanLife struct {
	deadline    time.Time
	parentAlive func() bool
	// analystAt is when the agent last said the analyst used the desktop
	// (the zero Time: never); nil = the agent never says.
	analystAt func() time.Time
	now       func() time.Time
	sleep     func(time.Duration)
}

func (l humanLife) over() bool { return !l.now().Before(l.deadline) || !l.parentAlive() }

func (l humanLife) analyst() time.Time {
	if l.analystAt == nil {
		return time.Time{}
	}
	return l.analystAt()
}

const (
	humanTick      = 10 * time.Millisecond // how often the cursor moves during a glide
	humanPauseStep = 50 * time.Millisecond // pause slice: the lifetime is rechecked this often
	humanDialogGap = 2 * time.Second       // dialog scans at most this often
	humanYield     = 20 * time.Second      // leave the desktop alone until this long after the analyst's last input
	humanForeign   = 3                     // px the cursor may be off where we put it (DPI rounding)
)

// runHuman drives act until life is over.
func runHuman(life humanLife, act humanActor, rng *mrand.Rand) {
	w, h := act.Screen()
	if w < 64 || h < 64 {
		return // no usable screen (no interactive desktop)
	}
	cx, cy := act.Cursor() // where the helper last put the cursor
	var seen time.Time     // the newest analyst stamp already acted on
	// handsOn: somebody else is using the desktop. Each sign is reported
	// once (cx, cy and seen move on), so a yield is renewed only by NEW
	// input, never by the cursor staying where the analyst left it.
	handsOn := func() bool {
		hit := false
		if t := life.analyst(); t.After(seen) {
			seen, hit = t, true
		}
		if x, y := act.Cursor(); abs(x-cx) > humanForeign || abs(y-cy) > humanForeign {
			cx, cy, hit = x, y, true
		}
		return hit
	}
	// standAside leaves the desktop alone until humanYield after the
	// analyst's LAST sign: no moves, no scrolls, no clicks, and above all no
	// dialog buttons (the analyst may be reading, or typing into, the
	// dialog). false = the helper's life is over.
	standAside := func() bool {
		until := life.now().Add(humanYield)
		for life.now().Before(until) {
			if life.over() {
				return false
			}
			life.sleep(humanPauseStep)
			if handsOn() {
				until = life.now().Add(humanYield)
			}
		}
		cx, cy = act.Cursor()
		return !life.over()
	}
	var nextDialogs time.Time
	for !life.over() {
		g := newGlide(rng, pt{float64(cx), float64(cy)}, w, h)
		start := life.now()
		aside := false
		for {
			if life.over() {
				return
			}
			if handsOn() {
				aside = true
				break
			}
			el := life.now().Sub(start)
			cx, cy = g.at(el)
			act.MoveTo(cx, cy)
			if el >= g.dur() {
				break
			}
			life.sleep(humanTick)
		}
		if !aside {
			// Re-checked before acting: a scroll or a click on the bare
			// desktop would take the focus from whatever the analyst is
			// typing into.
			aside = handsOn()
		}
		if !aside {
			switch r := rng.Float64(); {
			case r < 0.2:
				n := 1 + rng.IntN(3)
				if rng.IntN(2) == 0 {
					n = -n
				}
				act.Scroll(n)
			case r < 0.3:
				act.ClickDesktop()
			}
			for end := life.now().Add(humanPause(rng)); life.now().Before(end); {
				if life.over() {
					return
				}
				if handsOn() {
					aside = true
					break
				}
				if now := life.now(); !now.Before(nextDialogs) {
					act.ClickDialogButtons()
					nextDialogs = now.Add(humanDialogGap)
				}
				life.sleep(min(humanPauseStep, end.Sub(life.now())))
			}
		}
		if aside && !standAside() {
			return
		}
	}
}

// humanPause is the rest between two glides: 0.25 s to 4 s, mostly short,
// never periodic.
func humanPause(rng *mrand.Rand) time.Duration {
	s := 0.25 + rng.ExpFloat64()*0.9
	return time.Duration(min(s, 4) * float64(time.Second))
}

func abs(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

// === glides ===

// The numbers that make a glide pass a LummaC2-style check (see the top of
// the file). Over any ~50 ms (40-66 ms with timer jitter) the heading turns
// at most glideMaxTurn*0.066 = ~15 degrees, and the cursor moves at least
// glideMinSpeed*0.034 = ~13 px, so rounding to whole pixels adds at most
// ~6 degrees per displacement vector: successive vectors stay under ~30
// degrees, against Lumma's 45. TestGlideLooksHumanToALummaStyleCheck.
const (
	glideStep     = 5 * time.Millisecond // path resolution
	glideMinSpeed = 400.0                // px/s; also what keeps 50 ms samples distinct
	glideMaxSpeed = 1100.0               // px/s
	glideMaxTurn  = 4.0                  // rad/s
	glideMaxDur   = 4 * time.Second
	glideMargin   = 8   // px kept from the screen's edges
	glideArrive   = 30. // px: a waypoint this close is reached
)

type pt struct{ X, Y float64 }

// glide is one continuous movement: the cursor's position every glideStep.
type glide []pt

func (g glide) dur() time.Duration { return time.Duration(len(g)-1) * glideStep }

// at is the whole-pixel position t into the glide (the end after it).
func (g glide) at(t time.Duration) (int, int) {
	i := min(int(t/glideStep), len(g)-1)
	if i < 0 {
		i = 0
	}
	return int(math.Round(g[i].X)), int(math.Round(g[i].Y))
}

// newGlide plans one glide from p on a w x h screen through 1-3 random
// waypoints. The heading steers toward the next waypoint plus a slow random
// wander (so no glide is a straight line), with the turn rate capped; the
// speed swings around a random base. A step that would leave the screen
// (minus glideMargin) ends the glide there instead of bending sharply.
func newGlide(rng *mrand.Rand, p pt, w, h int) glide {
	inside := func(q pt) bool {
		return q.X >= glideMargin && q.Y >= glideMargin && q.X <= float64(w-1-glideMargin) && q.Y <= float64(h-1-glideMargin)
	}
	if !inside(p) { // started off the safe area (the cursor was in a corner): come back in first
		p.X = math.Min(math.Max(p.X, glideMargin), float64(w-1-glideMargin))
		p.Y = math.Min(math.Max(p.Y, glideMargin), float64(h-1-glideMargin))
	}
	rf := func(lo, hi float64) float64 { return lo + rng.Float64()*(hi-lo) }
	waypoints := 1 + rng.IntN(3)
	target := pickTarget(rng, p, w, h)
	heading := math.Atan2(target.Y-p.Y, target.X-p.X) + rf(-0.6, 0.6) // up to ~35 degrees off
	base := rf(450, 950)
	spA, spF, spP := rf(0.1, 0.35), rf(0.4, 1.4), rf(0, 2*math.Pi)
	wA, wF, wP := rf(0.8, 2.5), rf(0.3, 1.2), rf(0, 2*math.Pi)
	gain := rf(2, 4)
	dt := glideStep.Seconds()
	out := glide{p}
	for t := 0.0; t < glideMaxDur.Seconds(); t += dt {
		d := math.Hypot(target.X-p.X, target.Y-p.Y)
		if d < glideArrive {
			if waypoints--; waypoints == 0 {
				break
			}
			target = pickTarget(rng, p, w, h)
			continue
		}
		turn := gain*wrapAngle(math.Atan2(target.Y-p.Y, target.X-p.X)-heading) + wA*math.Sin(2*math.Pi*wF*t+wP)
		heading += math.Max(-glideMaxTurn, math.Min(glideMaxTurn, turn)) * dt
		v := base * (1 + spA*math.Sin(2*math.Pi*spF*t+spP))
		if waypoints == 1 {
			v = math.Min(v, 5*d) // ease into the last waypoint
		}
		v = math.Max(glideMinSpeed, math.Min(glideMaxSpeed, v))
		next := pt{p.X + v*dt*math.Cos(heading), p.Y + v*dt*math.Sin(heading)}
		if !inside(next) {
			break
		}
		p = next
		out = append(out, p)
	}
	return out
}

// pickTarget is a random point in the screen's inner 80 %, preferably at
// least a quarter of the screen's short side away from p.
func pickTarget(rng *mrand.Rand, p pt, w, h int) pt {
	mx, my := math.Max(glideMargin, 0.1*float64(w)), math.Max(glideMargin, 0.1*float64(h))
	far := math.Min(float64(w), float64(h)) / 4
	var q pt
	for range 8 {
		q = pt{mx + rng.Float64()*(float64(w)-2*mx), my + rng.Float64()*(float64(h)-2*my)}
		if math.Hypot(q.X-p.X, q.Y-p.Y) >= far {
			break
		}
	}
	return q
}

// wrapAngle maps a to (-pi, pi].
func wrapAngle(a float64) float64 {
	for a > math.Pi {
		a -= 2 * math.Pi
	}
	for a <= -math.Pi {
		a += 2 * math.Pi
	}
	return a
}

// === buttons ===

// Words of a button caption, whole words, case-insensitive. A deny word
// anywhere wins ("Don't install", "I do not agree"), so a dialog is only
// ever confirmed, never dismissed or refused: a sample that asks "Run?"
// gets "Run"; an "Uninstall"/"Delete" button is left alone.
var (
	clickWords = map[string]bool{"ok": true, "yes": true, "run": true, "open": true, "allow": true,
		"install": true, "next": true, "accept": true, "agree": true, "continue": true}
	denyWords = map[string]bool{"no": true, "cancel": true, "don't": true, "dont": true, "not": true,
		"deny": true, "decline": true, "disagree": true, "never": true, "abort": true, "quit": true,
		"exit": true, "close": true, "back": true, "uninstall": true, "remove": true, "delete": true, "stop": true}
)

// confirmCaption reports whether a button captioned s confirms. '&' marks
// a mnemonic ("&OK", "&Yes"); curly apostrophes count as straight ones.
func confirmCaption(s string) bool {
	s = strings.NewReplacer("&", "", "’", "'", "‘", "'").Replace(strings.ToLower(s))
	words := strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '\'' })
	click := false
	for _, w := range words {
		w = strings.Trim(w, "'")
		if denyWords[w] {
			return false
		}
		click = click || clickWords[w]
	}
	return click
}
