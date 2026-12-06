package toolenv

import (
	"slices"
	"testing"
)

func TestMissingOrEmptyHomeIsFilledIn(t *testing.T) {
	for _, env := range [][]string{{"PATH=/bin"}, {"PATH=/bin", "HOME="}} {
		got := with(env, "/tmp")
		if !slices.Contains(got, "HOME=/tmp") || slices.Contains(got, "HOME=") || !slices.Contains(got, "PATH=/bin") {
			t.Errorf("%q -> %q", env, got)
		}
	}
	if got := with([]string{"HOME=/root", "A=1"}, "/tmp"); !slices.Equal(got, []string{"HOME=/root", "A=1"}) {
		t.Errorf("a set HOME was changed: %q", got)
	}
}
