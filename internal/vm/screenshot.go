// Converts libvirt screenshots to PNG.
//
// Invariants:
//   - QEMU's screendump is binary PPM (P6), which the Go stdlib cannot decode,
//     so it is parsed here. The web layer and the analysis step only want PNG.
//   - Input is bounded (maxDim) so a corrupt header cannot make us allocate
//     gigabytes.
package vm

import (
	"bufio"
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"strings"
)

const maxDim = 16384

func toPNG(mime string, data []byte) ([]byte, error) {
	if strings.Contains(mime, "png") || bytes.HasPrefix(data, []byte("\x89PNG")) {
		return data, nil
	}
	img, err := decodePPM(data)
	if err != nil {
		return nil, fmt.Errorf("screenshot (%s): %w", mime, err)
	}
	var out bytes.Buffer
	if err := png.Encode(&out, img); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func decodePPM(data []byte) (image.Image, error) {
	r := bufio.NewReader(bytes.NewReader(data))
	var magic string
	var w, h, maxv int
	// PPM header: whitespace-separated tokens, '#' comments to end of line.
	tok := func() (string, error) {
		var sb strings.Builder
		for {
			c, err := r.ReadByte()
			if err != nil {
				return "", err
			}
			switch {
			case c == '#':
				if _, err := r.ReadString('\n'); err != nil {
					return "", err
				}
			case c == ' ' || c == '\n' || c == '\t' || c == '\r':
				if sb.Len() > 0 {
					return sb.String(), nil // exactly one whitespace byte follows maxval; consumed here
				}
			default:
				sb.WriteByte(c)
			}
		}
	}
	var err error
	if magic, err = tok(); err != nil || magic != "P6" {
		return nil, fmt.Errorf("not a P6 PPM")
	}
	for _, p := range []*int{&w, &h, &maxv} {
		t, err := tok()
		if err != nil {
			return nil, err
		}
		if _, err := fmt.Sscanf(t, "%d", p); err != nil {
			return nil, fmt.Errorf("bad header field %q", t)
		}
	}
	if w <= 0 || h <= 0 || w > maxDim || h > maxDim || maxv <= 0 || maxv > 255 {
		return nil, fmt.Errorf("unsupported PPM %dx%d maxval %d", w, h, maxv)
	}
	pix := make([]byte, w*h*3)
	if _, err := io.ReadFull(r, pix); err != nil {
		return nil, fmt.Errorf("short pixel data: %w", err)
	}
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < w*h; i++ {
		img.SetNRGBA(i%w, i/w, color.NRGBA{pix[3*i], pix[3*i+1], pix[3*i+2], 255})
	}
	return img, nil
}
