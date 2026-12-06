package agent

import "testing"

// What the analyst types on the Screen tab must arrive as what they meant.
// keyFor is the decision table; the SendInput calls that carry it out are
// Windows-only (screen_windows.go) and were not run in this lab.
func TestKeyForTypesCharactersAsTextAndHotkeysAsVirtualKeys(t *testing.T) {
	type want struct {
		vk   uint16
		ext  bool
		text [2]uint16
		ok   bool
	}
	for _, c := range []struct {
		name    string
		sym     uint32
		command bool
		want    want
	}{
		{"plain letter is text", 'a', false, want{text: [2]uint16{'a'}, ok: true}},
		{"capital is text, whatever the guest's Shift state", 'A', false, want{text: [2]uint16{'A'}, ok: true}},
		{"ctrl+c is the virtual key", 'c', true, want{vk: 0x43, ok: true}},
		{"ctrl+shift+c: the capital is the same virtual key", 'C', true, want{vk: 0x43, ok: true}},
		{"alt+4", '4', true, want{vk: 0x34, ok: true}},
		{"punctuation under a modifier stays text", '!', true, want{text: [2]uint16{'!'}, ok: true}},
		{"space is a real key, text or not", ' ', false, want{vk: vkSpace, ok: true}},
		{"space under ctrl", ' ', true, want{vk: vkSpace, ok: true}},
		{"a latin-1 character", 0xe9, false, want{text: [2]uint16{0xe9}, ok: true}},
		{"a unicode keysym", 0x010020ac, false, want{text: [2]uint16{0x20ac}, ok: true}},
		{"a character outside the BMP is a surrogate pair", 0x0101f600, false, want{text: [2]uint16{0xd83d, 0xde00}, ok: true}},
		{"enter", 0xff0d, false, want{vk: vkReturn, ok: true}},
		{"escape", 0xff1b, false, want{vk: vkEscape, ok: true}},
		{"left arrow carries the extended flag", 0xff51, false, want{vk: vkLeft, ext: true, ok: true}},
		{"delete carries the extended flag", 0xffff, false, want{vk: vkDelete, ext: true, ok: true}},
		{"F1", 0xffbe, false, want{vk: 0x70, ok: true}},
		{"F12", 0xffc9, false, want{vk: 0x7b, ok: true}},
		{"left ctrl", 0xffe3, false, want{vk: vkLControl, ok: true}},
		{"right ctrl is extended", 0xffe4, false, want{vk: vkRControl, ext: true, ok: true}},
		{"super is the windows key", 0xffeb, false, want{vk: vkLWin, ext: true, ok: true}},
		{"keypad 0", 0xffb0, false, want{vk: 0x60, ok: true}},
		{"keypad 9", 0xffb9, false, want{vk: 0x69, ok: true}},
		{"AltGr is the browser's composition marker, not a key", 0xfe03, false, want{}},
		{"a control character", 0x01, false, want{}},
		{"DEL as a character", 0x7f, false, want{}},
		{"F13 has no meaning here", 0xffca, false, want{}},
		{"a surrogate code point", 0x0100d800, false, want{}},
		{"past the last code point", 0x01110000, false, want{}},
	} {
		k, ok := keyFor(c.sym, c.command)
		if got := (want{k.vk, k.ext, k.text, ok}); got != c.want {
			t.Errorf("%s: keyFor(%#x, %v) = %+v, want %+v", c.name, c.sym, c.command, got, c.want)
		}
	}
}

func TestOnlyCtrlAltAndWindowsCountAsCommandKeys(t *testing.T) {
	for _, sym := range []uint32{0xffe3, 0xffe4, 0xffe9, 0xffea, 0xffeb, 0xffec} {
		if !isCommandKey(sym) {
			t.Errorf("%#x should make the next letter a hotkey", sym)
		}
	}
	for _, sym := range []uint32{0xffe1, 0xffe2, 0xffe5, 'a', 0xff0d} { // Shift, Caps Lock, text
		if isCommandKey(sym) {
			t.Errorf("%#x should not", sym)
		}
	}
}

// RFB sends the whole button mask with every pointer event. Turning each one
// into presses would hold a button's press on every mouse move; edges are
// what SendInput needs.
func TestButtonEdgesSendOnlyWhatChanged(t *testing.T) {
	for _, c := range []struct {
		name      string
		prev, cur uint8
		flags     uint32
		wheel     int32
	}{
		{"nothing changed", 0, 0, 0, 0},
		{"a held button is not re-pressed on every move", 1, 1, 0, 0},
		{"left down", 0, 1, mouseLeftDown, 0},
		{"left up", 1, 0, mouseLeftUp, 0},
		{"right is bit 2", 0, 4, mouseRightDown, 0},
		{"middle is bit 1", 0, 2, mouseMiddleDown, 0},
		{"left released while right is pressed", 1, 4, mouseLeftUp | mouseRightDown, 0},
		{"wheel up is one notch away from the user", 0, 8, 0, 120},
		{"wheel down is one notch towards the user", 0, 16, 0, -120},
		{"the wheel's release is nothing", 8, 0, 0, 0},
		{"a held wheel bit does not scroll again", 8, 8, 0, 0},
		{"wheel while the left button is held", 1, 1 | 8, 0, 120},
		{"both wheel bits cancel", 0, 8 | 16, 0, 0},
	} {
		flags, wheel := buttonEdges(c.prev, c.cur)
		if flags != c.flags || wheel != c.wheel {
			t.Errorf("%s: buttonEdges(%#b, %#b) = (%#x, %d), want (%#x, %d)", c.name, c.prev, c.cur, flags, wheel, c.flags, c.wheel)
		}
	}
}
