package runurl

import (
	"strings"
	"testing"
)

// The URL ends up on a guest command line: anything that could break out of
// its argument must be refused, while ordinary phishing/drive-by URLs pass.
func TestOnlyPlainHTTPURLsPass(t *testing.T) {
	ok := []string{
		"http://203.0.113.7/a.exe",
		"https://login-micr0soft.example/oauth?client_id=1&redirect=https%3A%2F%2Fx%2F%22",
		"https://xn--80ak6aa92e.example:8443/path;p=1#frag",
		"http://[2001:db8::1]/x",
	}
	bad := []string{
		"", "ftp://x/y", "file:///C:/Windows/System32/calc.exe", "javascript:alert(1)", "//x/y", "x/y",
		`https://x/" & calc.exe & "`, "https://x/a b", "https://x/a\tb", "https://x/a\nb", "https://x/%s'",
		`https://x/a\..\b`, "https://x/^calc", "https://x/|calc", "https://x/<a>", "https://x/`id`",
		"https://user:pass@x/", "https:///nohost", "https://x/é", "https://x/" + strings.Repeat("a", MaxLen),
	}
	for _, u := range ok {
		if got, err := Check(u); err != nil || got != u {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	for _, u := range bad {
		if _, err := Check(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}
