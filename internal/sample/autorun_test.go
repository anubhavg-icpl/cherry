package sample

import "testing"

func TestAutorunEntryPicksTheOneProgram(t *testing.T) {
	files := func(names ...string) Info {
		var i Info
		for _, n := range names {
			i.Files = append(i.Files, File{Name: n})
		}
		return i
	}
	for _, c := range []struct {
		info      Info
		want, got string
		ok        bool
	}{
		{files("only.txt"), "1", "only.txt", true},
		{files("bot"), "1", "bot", true}, // an ELF without an extension
		{files("dir/", "dir/a.exe", "dir/notes.txt"), "1", "dir/a.exe", true},
		{files("a.exe", "b.js"), "1", "", false},
		{files("a.exe", "b.exe"), "b.exe", "b.exe", true},
		{files("a.exe"), "c.exe", "", false},
		{files(), "1", "", false},
		{files(`we"ird.exe`, "ok.dll"), "1", "ok.dll", true}, // a name the agent refuses is never picked
	} {
		got, err := c.info.AutorunEntry(c.want)
		if got != c.got || (err == nil) != c.ok {
			t.Errorf("%+v %q: %q %v", c.info.Files, c.want, got, err)
		}
	}
}

func TestValidEntryRefusesEscapesAndQuotes(t *testing.T) {
	for name, ok := range map[string]bool{
		"a.exe": true, "dir/a.exe": true, "../a.exe": false, "/etc/x": false, "a/../../b": false,
		`a"b.exe`: false, `dir\a.exe`: false, "a\nb": false, "": false, "./a": false,
	} {
		if (ValidEntry(name) == nil) != ok {
			t.Errorf("%q: want ok=%v", name, ok)
		}
	}
}
