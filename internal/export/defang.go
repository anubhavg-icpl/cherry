// defang.go: the one defang rule, used by the IOC endpoint (which sends
// both forms, so the UI never re-implements it) and the HTML report.
//
// Format, the common SOC convention: "http" / "https" schemes become
// "hxxp" / "hxxps", and every "." of an IPv4 address, a domain, or a URL's
// host becomes "[.]". The path and query stay as they are: they cannot
// resolve or be clicked once the host is broken, and analysts search
// tickets by them. IPv6 addresses carry no dot and are left alone.
package export

import "strings"

// Defang makes an IP, domain or URL safe to paste where text auto-links
// (tickets, mail): it neither resolves nor opens.
func Defang(s string) string {
	scheme, rest, isURL := strings.Cut(s, "://")
	if !isURL {
		return strings.ReplaceAll(s, ".", "[.]")
	}
	switch strings.ToLower(scheme) {
	case "http":
		scheme = "hxxp"
	case "https":
		scheme = "hxxps"
	}
	host, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host, tail = rest[:i], rest[i:]
	}
	return scheme + "://" + strings.ReplaceAll(host, ".", "[.]") + tail
}
