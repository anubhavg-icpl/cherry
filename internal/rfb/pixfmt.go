// pixfmt.go: pixel-format conversion and change detection, the two pure
// computations of the server's framebuffer updates.
//
// Frames are B, G, R, unused bytes (see FrameSource). A client may ask for
// any true-colour format with 8, 16 or 32 bits per pixel (SetPixelFormat);
// the one the Screen tab's page and the host's client ask for is the native
// one, which is a plain copy.
package rfb

import (
	"bytes"
	"math/bits"
)

// usable reports whether the server can produce this format: true colour,
// 8/16/32 bits per pixel, every channel max of the form 2^n-1 that fits at
// its shift. Anything else (colour-mapped, 24 bpp, odd maxima) is a protocol
// refusal: converting it would need a palette or arithmetic no real client
// uses.
func (p PixelFormat) usable() bool {
	if !p.TrueColour || (p.BPP != 8 && p.BPP != 16 && p.BPP != 32) {
		return false
	}
	for _, c := range [3]struct {
		max   uint16
		shift uint8
	}{{p.RMax, p.RShift}, {p.GMax, p.GShift}, {p.BMax, p.BShift}} {
		if c.max == 0 || c.max&(c.max+1) != 0 || int(c.shift)+bits.Len16(c.max) > int(p.BPP) {
			return false
		}
	}
	return true
}

// appendRect appends the w x h pixels at (x, y) of src, a frame whose rows
// are stride bytes apart, converted to p.
func (p PixelFormat) appendRect(dst, src []byte, stride, x, y, w, h int) []byte {
	if p == NativeFormat {
		for r := range h {
			o := (y+r)*stride + 4*x
			dst = append(dst, src[o:o+4*w]...)
		}
		return dst
	}
	scale := func(c byte, max uint16) uint32 { return (uint32(c)*uint32(max) + 127) / 255 }
	for r := range h {
		line := src[(y+r)*stride+4*x:]
		for i := range w {
			v := scale(line[4*i+2], p.RMax)<<p.RShift | scale(line[4*i+1], p.GMax)<<p.GShift | scale(line[4*i], p.BMax)<<p.BShift
			switch {
			case p.BPP == 8:
				dst = append(dst, byte(v))
			case p.BPP == 16 && p.BigEndian:
				dst = append(dst, byte(v>>8), byte(v))
			case p.BPP == 16:
				dst = append(dst, byte(v), byte(v>>8))
			case p.BigEndian:
				dst = append(dst, byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
			default:
				dst = append(dst, byte(v), byte(v>>8), byte(v>>16), byte(v>>24))
			}
		}
	}
	return dst
}

// rect is a rectangle in framebuffer pixels.
type rect struct{ x, y, w, h int }

func (r rect) empty() bool { return r.w <= 0 || r.h <= 0 }

// union is the smallest rectangle holding both (an empty one is ignored).
func (r rect) union(o rect) rect {
	switch {
	case r.empty():
		return o
	case o.empty():
		return r
	}
	x0, y0 := min(r.x, o.x), min(r.y, o.y)
	x1, y1 := max(r.x+r.w, o.x+o.w), max(r.y+r.h, o.y+o.h)
	return rect{x0, y0, x1 - x0, y1 - y0}
}

// clamp cuts r to a w x h framebuffer.
func (r rect) clamp(w, h int) rect {
	x0, y0 := max(r.x, 0), max(r.y, 0)
	x1, y1 := min(r.x+r.w, w), min(r.y+r.h, h)
	if x1 <= x0 || y1 <= y0 {
		return rect{}
	}
	return rect{x0, y0, x1 - x0, y1 - y0}
}

// Change detection splits what changed inside a region into row bands, so a
// ticking clock and a taskbar button are two small rectangles instead of one
// screen-sized one (Raw is what the Screen tab can decode, and the page is
// often reached through an SSH tunnel). Bands closer than bandGap unchanged
// rows merge (fewer, larger rectangles); more than maxBands rectangles
// collapse into their bounding box.
const (
	bandGap  = 8
	maxBands = 16
)

// changedBands returns the rectangles of region where cur differs from prev
// (both W-pixel-wide frames of the same size, stride 4*W). Empty = no change.
func changedBands(cur, prev []byte, stride int, region rect) []rect {
	var bands []rect
	open := false
	var band rect
	idle := 0
	for y := region.y; y < region.y+region.h; y++ {
		o := y*stride + 4*region.x
		a, b := cur[o:o+4*region.w], prev[o:o+4*region.w]
		first, last := diffSpan(a, b)
		if first < 0 {
			if idle++; open && idle > bandGap {
				bands, open = append(bands, band), false
			}
			continue
		}
		idle = 0
		row := rect{region.x + first, y, last - first + 1, 1}
		if open {
			band = band.union(row)
		} else {
			band, open = row, true
		}
	}
	if open {
		bands = append(bands, band)
	}
	if len(bands) > maxBands {
		all := bands[0]
		for _, b := range bands[1:] {
			all = all.union(b)
		}
		return []rect{all}
	}
	return bands
}

// diffSpan returns the first and last differing pixel of two equal-length
// rows of 4-byte pixels, or -1, -1 when they are equal. The fourth byte of a
// pixel is unused and compared too: FrameSource requires it to be zero.
func diffSpan(a, b []byte) (first, last int) {
	if bytes.Equal(a, b) { // memcmp speed: most rows of most updates
		return -1, -1
	}
	n := len(a) / 4
	first = -1
	for i := range n {
		if a[4*i] != b[4*i] || a[4*i+1] != b[4*i+1] || a[4*i+2] != b[4*i+2] || a[4*i+3] != b[4*i+3] {
			first = i
			break
		}
	}
	if first < 0 {
		return -1, -1
	}
	for i := n - 1; i >= first; i-- {
		if a[4*i] != b[4*i] || a[4*i+1] != b[4*i+1] || a[4*i+2] != b[4*i+2] || a[4*i+3] != b[4*i+3] {
			return first, i
		}
	}
	return first, first
}
