package rfb

import (
	"reflect"
	"testing"
)

func TestPixelFormatUsable(t *testing.T) {
	rgb565 := PixelFormat{BPP: 16, Depth: 16, TrueColour: true, RMax: 31, GMax: 63, BMax: 31, RShift: 11, GShift: 5}
	bad := func(mod func(*PixelFormat)) PixelFormat { p := rgb565; mod(&p); return p }
	for _, tt := range []struct {
		name string
		pf   PixelFormat
		ok   bool
	}{
		{"native", NativeFormat, true},
		{"rgb565", rgb565, true},
		{"rgb332", PixelFormat{BPP: 8, Depth: 8, TrueColour: true, RMax: 7, GMax: 7, BMax: 3, RShift: 5, GShift: 2}, true},
		{"colour-mapped", bad(func(p *PixelFormat) { p.TrueColour = false }), false},
		{"24 bits per pixel", bad(func(p *PixelFormat) { p.BPP = 24 }), false},
		{"channel max not 2^n-1", bad(func(p *PixelFormat) { p.GMax = 60 }), false},
		{"channel max zero", bad(func(p *PixelFormat) { p.BMax = 0 }), false},
		{"channel past the pixel", bad(func(p *PixelFormat) { p.RShift = 12 }), false},
	} {
		if got := tt.pf.usable(); got != tt.ok {
			t.Errorf("%s: usable = %v, want %v", tt.name, got, tt.ok)
		}
	}
}

// frame builds a w x h BGRX frame, all one colour.
func frame(w, h int) []byte { return make([]byte, 4*w*h) }

func poke(f []byte, w, x, y int) { f[4*(y*w+x)+2] = 0xff }

func TestChangedBands(t *testing.T) {
	const w, h = 100, 100
	whole := rect{0, 0, w, h}
	for _, tt := range []struct {
		name   string
		pokes  [][2]int
		region rect
		want   []rect
	}{
		{"nothing changed", nil, whole, nil},
		{"one pixel", [][2]int{{40, 30}}, whole, []rect{{40, 30, 1, 1}}},
		{"one pixel in the corner", [][2]int{{99, 99}}, whole, []rect{{99, 99, 1, 1}}},
		{"a row's extent is first to last changed pixel", [][2]int{{10, 5}, {70, 5}}, whole, []rect{{10, 5, 61, 1}}},
		{"changes a few rows apart are one band", [][2]int{{10, 5}, {20, 5 + bandGap}}, whole, []rect{{10, 5, 11, bandGap + 1}}},
		{"changes far apart are two bands", [][2]int{{10, 5}, {50, 5 + bandGap + 2}}, whole, []rect{{10, 5, 1, 1}, {50, 5 + bandGap + 2, 1, 1}}},
		{"a change outside the requested region is not reported", [][2]int{{5, 5}, {60, 60}}, rect{50, 50, 30, 30}, []rect{{60, 60, 1, 1}}},
		{"the region's first and last pixel are in, its neighbours out", [][2]int{{49, 49}, {50, 50}, {79, 79}, {80, 80}}, rect{50, 50, 30, 30}, []rect{{50, 50, 1, 1}, {79, 79, 1, 1}}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cur, prev := frame(w, h), frame(w, h)
			for _, p := range tt.pokes {
				poke(cur, w, p[0], p[1])
			}
			if got := changedBands(cur, prev, 4*w, tt.region); !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("bands %v, want %v", got, tt.want)
			}
		})
	}
}

// A noisy screen (animated wallpaper, a video) must not become dozens of
// rectangles per update: past maxBands they collapse into one bounding box.
func TestChangedBandsCollapseIntoTheirBoundingBoxPastTheCap(t *testing.T) {
	const w, h = 64, 400
	cur, prev := frame(w, h), frame(w, h)
	n := maxBands + 1
	for i := range n {
		poke(cur, w, 3+i, i*(bandGap+2)) // each change more than bandGap rows from the last
	}
	got := changedBands(cur, prev, 4*w, rect{0, 0, w, h})
	want := []rect{{3, 0, n, (n-1)*(bandGap+2) + 1}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("bands %v, want %v", got, want)
	}
	// One band fewer stays separate.
	cur, prev = frame(w, h), frame(w, h)
	for i := range maxBands {
		poke(cur, w, 3+i, i*(bandGap+2))
	}
	if got := changedBands(cur, prev, 4*w, rect{0, 0, w, h}); len(got) != maxBands {
		t.Fatalf("%d bands at the cap, want %d", len(got), maxBands)
	}
}

// The fourth byte of a pixel is not colour, but a source that leaves noise in
// it would make every frame "change"; the server compares whole pixels, so
// FrameSource's rule that it is zero is load-bearing, and this pins that the
// comparison does see it.
func TestChangedBandsSeeTheUnusedByte(t *testing.T) {
	cur, prev := frame(8, 8), frame(8, 8)
	cur[4*(3*8+2)+3] = 1
	if got := changedBands(cur, prev, 32, rect{0, 0, 8, 8}); !reflect.DeepEqual(got, []rect{{2, 3, 1, 1}}) {
		t.Fatalf("bands %v", got)
	}
}

func TestRectClampAndUnion(t *testing.T) {
	for _, tt := range []struct {
		r, want rect
	}{
		{rect{0, 0, 10, 10}, rect{0, 0, 10, 10}},
		{rect{-5, -5, 10, 10}, rect{0, 0, 5, 5}},
		{rect{15, 15, 10, 10}, rect{15, 15, 5, 5}},
		{rect{20, 0, 5, 5}, rect{}},
		{rect{0, 0, 0, 5}, rect{}},
		{rect{0, 0, 65535, 65535}, rect{0, 0, 20, 20}},
	} {
		if got := tt.r.clamp(20, 20); got != tt.want {
			t.Errorf("clamp(%v) = %v, want %v", tt.r, got, tt.want)
		}
	}
	if got := (rect{}).union(rect{3, 4, 5, 6}); got != (rect{3, 4, 5, 6}) {
		t.Errorf("empty.union = %v", got)
	}
	if got := (rect{0, 0, 2, 2}).union(rect{8, 8, 2, 2}); got != (rect{0, 0, 10, 10}) {
		t.Errorf("union = %v", got)
	}
}
