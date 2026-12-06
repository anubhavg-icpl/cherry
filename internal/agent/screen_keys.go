// screen_keys.go: the portable half of the screen server's input injection
// (screen_windows.go has the SendInput half): what an RFB client's key and
// pointer events mean on Windows. Pure functions of numbers, so they are
// unit-tested on any OS; nothing here touches the system.
//
// Keys: RFB sends X11 keysyms (RFC 6143 7.5.4); Windows wants virtual-key
// codes or Unicode packets. The rule (keyFor):
//   - named keys (Enter, arrows, F1-F12, modifiers, Space...) are virtual keys:
//     some controls only react to the real key (Space on a button, Esc on a
//     dialog);
//   - a printable character is typed as a Unicode packet (KEYEVENTF_UNICODE):
//     the browser already turned the analyst's keystroke into the character
//     they meant, so this is correct for any keyboard layout on either side;
//   - EXCEPT while Ctrl, Alt or a Windows key is held: a hotkey needs a real
//     virtual key (Ctrl+C, Alt+F4, Win+R), so ASCII letters and digits become
//     VK_A..VK_Z and VK_0..VK_9 then. Other punctuation under a modifier stays
//     a packet (screen_windows.go refines it with VkKeyScan).
//
// Pointer: buttonEdges turns two RFB button masks into the edges SendInput
// needs, so a held button is not re-pressed on every move.
package agent

import "unicode/utf16"

// Virtual-key codes (winuser.h) the table below and screen_windows.go use.
const (
	vkBack     = 0x08
	vkTab      = 0x09
	vkReturn   = 0x0D
	vkShift    = 0x10
	vkControl  = 0x11
	vkMenu     = 0x12 // Alt
	vkPause    = 0x13
	vkCapital  = 0x14
	vkEscape   = 0x1B
	vkSpace    = 0x20
	vkPrior    = 0x21 // Page Up
	vkNext     = 0x22 // Page Down
	vkEnd      = 0x23
	vkHome     = 0x24
	vkLeft     = 0x25
	vkUp       = 0x26
	vkRight    = 0x27
	vkDown     = 0x28
	vkSnap     = 0x2C // Print Screen
	vkInsert   = 0x2D
	vkDelete   = 0x2E
	vkLWin     = 0x5B
	vkRWin     = 0x5C
	vkApps     = 0x5D // the context-menu key
	vkNumpad0  = 0x60
	vkMultiply = 0x6A
	vkAdd      = 0x6B
	vkSubtract = 0x6D
	vkDecimal  = 0x6E
	vkDivide   = 0x6F
	vkF1       = 0x70
	vkNumLock  = 0x90
	vkScroll   = 0x91
	vkLShift   = 0xA0
	vkRShift   = 0xA1
	vkLControl = 0xA2
	vkRControl = 0xA3
	vkLMenu    = 0xA4
	vkRMenu    = 0xA5
)

// winKey is how to type one keysym with SendInput.
type winKey struct {
	vk   uint16    // virtual-key code; 0 = type text instead
	ext  bool      // KEYEVENTF_EXTENDEDKEY: the key is in the extended block (arrows, Insert/Delete cluster, right Ctrl/Alt, Windows keys)
	text [2]uint16 // UTF-16 code units for KEYEVENTF_UNICODE (two for a character outside the BMP); text[0] == 0: none
}

// named maps the keysyms of keys that are not characters. ext marks the keys
// Windows reports with the extended-key flag; getting it wrong turns the
// arrow cluster into the numeric pad (with NumLock off) or the reverse.
var named = map[uint32]winKey{
	0xff08: {vk: vkBack}, 0xff09: {vk: vkTab}, 0xff0d: {vk: vkReturn}, 0xff1b: {vk: vkEscape},
	0xff13: {vk: vkPause}, 0xff14: {vk: vkScroll}, 0xff61: {vk: vkSnap}, 0xff67: {vk: vkApps, ext: true},
	0xff7f: {vk: vkNumLock, ext: true},
	0xffff: {vk: vkDelete, ext: true}, 0xff63: {vk: vkInsert, ext: true},
	0xff50: {vk: vkHome, ext: true}, 0xff57: {vk: vkEnd, ext: true},
	0xff55: {vk: vkPrior, ext: true}, 0xff56: {vk: vkNext, ext: true},
	0xff51: {vk: vkLeft, ext: true}, 0xff52: {vk: vkUp, ext: true},
	0xff53: {vk: vkRight, ext: true}, 0xff54: {vk: vkDown, ext: true},
	0x0020: {vk: vkSpace},
	// Modifiers. The browser reports Right Ctrl/Shift distinctly and the
	// others as the left key.
	0xffe1: {vk: vkLShift}, 0xffe2: {vk: vkRShift},
	0xffe3: {vk: vkLControl}, 0xffe4: {vk: vkRControl, ext: true},
	0xffe9: {vk: vkLMenu}, 0xffea: {vk: vkRMenu, ext: true},
	0xffe7: {vk: vkLMenu}, 0xffe8: {vk: vkRMenu, ext: true}, // Meta: Alt on a PC
	0xffeb: {vk: vkLWin, ext: true}, 0xffec: {vk: vkRWin, ext: true},
	0xffe5: {vk: vkCapital},
	// The numeric pad.
	0xff8d: {vk: vkReturn, ext: true},
	0xffaa: {vk: vkMultiply}, 0xffab: {vk: vkAdd}, 0xffad: {vk: vkSubtract},
	0xffae: {vk: vkDecimal}, 0xffaf: {vk: vkDivide, ext: true},
}

func init() {
	for i := range 10 { // KP_0..KP_9
		named[0xffb0+uint32(i)] = winKey{vk: vkNumpad0 + uint16(i)}
	}
	for i := range 12 { // F1..F12
		named[0xffbe+uint32(i)] = winKey{vk: vkF1 + uint16(i)}
	}
}

// keysymAltGr is ISO_Level3_Shift, what a browser reports for AltGraph. It
// is ignored: the browser has already composed the character AltGr produced
// and sends that, and a synthetic right Alt alone is not AltGr on Windows
// (which is Ctrl+Alt) but a stuck Alt.
const keysymAltGr = 0xfe03

// isCommandKey reports whether a keysym is Ctrl, Alt or a Windows key: the
// keys that make keyFor's "command" argument true. Shift is deliberately not
// one: Shift+letter is text.
func isCommandKey(sym uint32) bool {
	switch sym {
	case 0xffe3, 0xffe4, 0xffe9, 0xffea, 0xffe7, 0xffe8, 0xffeb, 0xffec:
		return true
	}
	return false
}

// keyFor is how to type keysym sym. command is whether Ctrl, Alt or a Windows
// key is held at that moment (see the file comment). ok is false for a
// keysym with no meaning here (dead keys, AltGr, unassigned): it is dropped.
func keyFor(sym uint32, command bool) (k winKey, ok bool) {
	if k, ok := named[sym]; ok {
		return k, true
	}
	if sym == keysymAltGr {
		return winKey{}, false
	}
	cp, ok := keysymRune(sym)
	if !ok {
		return winKey{}, false
	}
	if command {
		switch {
		case cp >= 'a' && cp <= 'z':
			return winKey{vk: uint16(cp - 'a' + 'A')}, true
		case cp >= 'A' && cp <= 'Z', cp >= '0' && cp <= '9':
			return winKey{vk: uint16(cp)}, true
		}
	}
	if cp < 0x10000 {
		return winKey{text: [2]uint16{uint16(cp)}}, true
	}
	hi, lo := utf16.EncodeRune(rune(cp))
	return winKey{text: [2]uint16{uint16(hi), uint16(lo)}}, true
}

// keysymRune is the character a keysym stands for: Latin-1 keysyms equal
// their code point, and 0x01000000+U is the Unicode keysym range (X11
// keysymdef.h). Controls, surrogates and out-of-range values are refused.
func keysymRune(sym uint32) (rune, bool) {
	var cp uint32
	switch {
	case sym >= 0x20 && sym <= 0x7e, sym >= 0xa0 && sym <= 0xff:
		cp = sym
	case sym >= 0x01000100 && sym <= 0x0110ffff:
		cp = sym - 0x01000000
	default:
		return 0, false
	}
	if cp >= 0xd800 && cp <= 0xdfff {
		return 0, false
	}
	return rune(cp), true
}

// MOUSEEVENTF_* flags (winuser.h) shared with screen_windows.go.
const (
	mouseMove       = 0x0001
	mouseLeftDown   = 0x0002
	mouseLeftUp     = 0x0004
	mouseRightDown  = 0x0008
	mouseRightUp    = 0x0010
	mouseMiddleDown = 0x0020
	mouseMiddleUp   = 0x0040
	mouseWheel      = 0x0800
	mouseAbsolute   = 0x8000
	wheelNotch      = 120 // WHEEL_DELTA
)

// buttonEdges is what changed between two RFB button masks (bit 0 left,
// 1 middle, 2 right, 3 wheel up, 4 wheel down): the MOUSEEVENTF_ button
// flags, and the wheel movement in WHEEL_DELTA units (positive = away from
// the user). A wheel bit counts once, on the press; its release is nothing
// (RFB clients send the wheel as a press and a release).
func buttonEdges(prev, cur uint8) (flags uint32, wheel int32) {
	edge := func(bit uint8, down, up uint32) {
		switch {
		case cur&bit != 0 && prev&bit == 0:
			flags |= down
		case cur&bit == 0 && prev&bit != 0:
			flags |= up
		}
	}
	edge(1<<0, mouseLeftDown, mouseLeftUp)
	edge(1<<1, mouseMiddleDown, mouseMiddleUp)
	edge(1<<2, mouseRightDown, mouseRightUp)
	if cur&(1<<3) != 0 && prev&(1<<3) == 0 {
		wheel += wheelNotch
	}
	if cur&(1<<4) != 0 && prev&(1<<4) == 0 {
		wheel -= wheelNotch
	}
	return flags, wheel
}
