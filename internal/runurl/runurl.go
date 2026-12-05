// Package runurl validates a URL submitted as a run (#19). The host checks
// it before storing it and the guest agent checks it again before handing
// it to a browser, because it becomes a command-line argument there
// (explorer.exe on Windows, xdg-open on Linux).
//
// Accepted: absolute http or https, a host, at most MaxLen bytes, and no
// character that a command line or a shell could treat specially: no
// whitespace, quotes, control characters, backslashes or carets. Such
// characters are legal only percent-encoded, so real URLs are unaffected.
package runurl

import (
	"errors"
	"net/url"
	"strings"
)

const MaxLen = 2048

// Check returns the URL unchanged when it is acceptable.
func Check(raw string) (string, error) {
	if raw == "" || len(raw) > MaxLen {
		return "", errors.New("the URL must be 1 to 2048 characters")
	}
	if strings.ContainsFunc(raw, func(r rune) bool {
		return r <= ' ' || r == 0x7f || strings.ContainsRune("\"'`\\^<>|", r) || r > 0x7e
	}) {
		return "", errors.New("the URL contains spaces, quotes or other characters that must be percent-encoded")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", errors.New("the URL does not parse: " + err.Error())
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("only http:// and https:// URLs can be opened")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("the URL has no host")
	}
	if u.User != nil {
		return "", errors.New("the URL must not carry a user name or password")
	}
	return raw, nil
}
