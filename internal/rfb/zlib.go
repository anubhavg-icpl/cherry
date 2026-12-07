// zlib.go: the screen server's zlib encoding (RFB encoding 6) for one client.
// A desktop's first frame goes out about 20-60x smaller than Raw, which is
// what made the Screen tab usable through a slow tunnel (#45: 1.9 MB took
// 30 s at 80 KB/s).
//
// Wire format, from the RFB community spec, section "zlib Encoding"
// (https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst; RFC 6143 8.4
// lists type 6 only as a historic assignment, it does not describe it):
//
//	rectangle header   x, y, w, h (U16 each), encoding (S32) = 6
//	length             U32: the byte count of zlibData
//	zlibData           `length` bytes of ONE zlib stream shared by every zlib
//	                   rectangle of the connection ("zlib rectangles must be
//	                   encoded and decoded strictly in order"); uncompressed it
//	                   is the rectangle as Raw would send it, in the client's
//	                   pixel format
//
// The spec does not say where a rectangle's compressed bytes end. Every real
// server flushes with Z_SYNC_FLUSH after each rectangle (libvncserver and so
// x11vnc, QEMU's vnc-enc-zlib.c): each rectangle then ends on the marker
// 00 00 ff ff and a client can inflate it without waiting for the next one.
// The page does exactly that (internal/web/static/index.html, ZLIB
// RECTANGLES), and the reading is checked against a real x11vnc twice:
// TestX11vncSendsZlibTheWayTheServerAndPageRead here and, for the page,
// TestScreenTabReadsARealX11vncsZlibRectangles in internal/e2e.
package rfb

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"encoding/binary"
)

const (
	// zlibLevel is BestSpeed on purpose. The agent runs inside the guest, next
	// to the sample under analysis, so what it must bound is the worst case,
	// not the typical frame. BenchmarkFirstFrame, a first 800x600 frame on one
	// core of an i7-13620H, go1.27.3, BestSpeed (the code as it stands) against
	// the default level (the same benchmark with zlibLevel edited to
	// flate.DefaultCompression, not kept):
	//
	//	Linux desktop screenshot    1.3 ms,  34.8 KB   against   3.3 ms,  30.7 KB
	//	Windows desktop screenshot  1.6 ms,  75.0 KB   against   3.4 ms,  65.3 KB
	//	photo-like (grain)          1.9 ms, 1.85 MB    against  30.3 ms, 1.39 MB
	//
	// A desktop frame shrinks only 12-13% more (0.05-0.12 s at 80 KB/s) for
	// two to two and a half times the CPU, and a frame full of video or
	// photographs costs 16x the CPU for 25%. Level 3 is no bargain either: 33.2
	// and 68.9 KB on the desktops, 18 ms on the photo.
	zlibLevel = flate.BestSpeed

	// zlibBandRaw is the most raw pixel bytes one zlib rectangle carries: a
	// full frame goes out as horizontal bands, so the page draws the desktop
	// top-down as it arrives instead of showing nothing until the last byte,
	// and it never has to buffer or inflate more than a band at once. 128 KiB
	// is libvncserver's own limit (x11vnc sends 800x40 bands). Each band costs
	// about 20 bytes, its rectangle header and its sync flush: under 1% of a
	// first frame (15 bands made the Linux frame 0.9% larger than one).
	zlibBandRaw = 128 << 10
)

// zlibStream is one client's compressor. GUARD: it is created once and never
// reset or recreated while the connection lives. The client keeps ONE inflater
// for the connection (the page's DecompressionStream, which cannot be told to
// start over), and a second zlib header in the middle of its stream is
// corrupt data to it. TestZlibRectanglesShareOneStreamAcrossUpdates breaks if
// this resets per rectangle.
type zlibStream struct {
	buf bytes.Buffer // what the compressor wrote since the last appendRect
	w   *zlib.Writer
}

// appendRect appends the body of one zlib rectangle (the length, then
// zlibData) for raw, the rectangle's pixels in the client's format. The
// stream is flushed to a byte boundary at the end, so the client has the
// whole rectangle without waiting for the next write (see the file comment).
func (z *zlibStream) appendRect(dst, raw []byte) ([]byte, error) {
	if z.w == nil {
		w, err := zlib.NewWriterLevel(&z.buf, zlibLevel)
		if err != nil {
			return dst, err
		}
		z.w = w
	}
	z.buf.Reset()
	if _, err := z.w.Write(raw); err != nil {
		return dst, err
	}
	if err := z.w.Flush(); err != nil {
		return dst, err
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(z.buf.Len()))
	return append(dst, z.buf.Bytes()...), nil
}

// wirePart is one rectangle of an update as update() converted it: its pixels
// are payload[off:end] in the client's pixel format.
type wirePart struct {
	r        rect
	off, end int
}

// zlibMessage rewrites the Raw update held in cl.payload as a zlib one: the
// same rectangles, cut into bands of at most zlibBandRaw bytes, each
// compressed on the client's stream. It runs outside the frame mutex (the
// compressor is the one expensive step of an update), so it reads only what
// update() copied into cl.payload.
func (cl *clientConn) zlibMessage(bytesPerPixel int) ([]byte, error) {
	rowsPerBand := func(r rect) int { return max(1, zlibBandRaw/(r.w*bytesPerPixel)) }
	n := 0
	for _, p := range cl.parts {
		n += (p.r.h + rowsPerBand(p.r) - 1) / rowsPerBand(p.r)
	}
	// n fits the U16: a screen is at most MaxPixels (64 MiB of pixels), so its
	// bands number at most 512 (zlibBandRaw each; where a row alone is wider
	// than that there are at most 512 rows), and an update has at most
	// maxBands rectangles besides, each adding one partial band.
	out := append(cl.zout[:0], msgFramebufferUpd, 0)
	out = binary.BigEndian.AppendUint16(out, uint16(n))
	for _, p := range cl.parts {
		rowBytes := p.r.w * bytesPerPixel
		rows := rowsPerBand(p.r)
		for y := 0; y < p.r.h; y += rows {
			h := min(rows, p.r.h-y)
			out = binary.BigEndian.AppendUint16(out, uint16(p.r.x))
			out = binary.BigEndian.AppendUint16(out, uint16(p.r.y+y))
			out = binary.BigEndian.AppendUint16(out, uint16(p.r.w))
			out = binary.BigEndian.AppendUint16(out, uint16(h))
			out = binary.BigEndian.AppendUint32(out, encZlib)
			var err error
			if out, err = cl.zs.appendRect(out, cl.payload[p.off+y*rowBytes:p.off+(y+h)*rowBytes]); err != nil {
				return nil, err
			}
		}
	}
	cl.zout = out
	return out, nil
}
