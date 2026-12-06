// samplefile.go: File-lane cards for content the host scans that the guest
// did not report as a written file: the submitted sample's own files and
// process memory dumps. Both carry a SHA-256 the host stored bytes under,
// so withContent joins YARA, capa and the download to them like any drop.
//
//   - "samplefile" is HOST-written (internal/web samplefiles.go) at run
//     start: {"Path": zip entry name, "SHA256", "Size"}.
//   - "memdump" is GUEST-written (the agent, after uploading the dump via
//     POST /api/drop as "memory:<pid>:<image>"):
//     {"Process","PID","Path","SHA256","Size","Regions","Reason"}, Reason
//     one of exit | interval | end. Every field is attacker-controlled:
//     strings are truncated, numbers must parse, the hash must be 64 hex.
//     A YARA match only counts because the HOST scanned the bytes it holds
//     under that hash; a forged hash can at most borrow a match the host
//     really found in this session.
//
// Export (internal/export) leaves both kinds out of the dropped-file IOCs:
// the sample's files come from the "sample" event, and a memory dump's hash
// is no file anyone will meet on disk.
package analysis

import (
	"strconv"
	"strings"
)

// Card titles, also how internal/export tells these cards from drops.
const (
	TitleSampleFile = "Submitted file"
	TitleMemdump    = "Process memory dump"
)

// guestStrMax bounds a guest-supplied string kept in Details.
const guestStrMax = 1024

// validSHA256 returns s when it is 64 lower-case hex digits, else "".
func validSHA256(s string) string {
	if len(s) == 64 && strings.Trim(s, "0123456789abcdef") == "" {
		return s
	}
	return ""
}

// count returns a non-negative integer field as text, else "?".
func count(o obj, k string) string {
	n, err := strconv.ParseInt(o.get(k), 10, 64)
	if err != nil || n < 0 {
		return "?"
	}
	return strconv.FormatInt(n, 10)
}

func sampleFileCard(o obj, at int64) Card {
	path := trunc(o.or("Path", "?"), guestStrMax)
	hash := or(validSHA256(o.get("SHA256")), "none")
	size := count(o, "Size")
	return Card{
		Kind: "file", At: at, Title: TitleSampleFile, Tags: []Tag{},
		Fields: []KV{
			{Key: "Path", Value: trunc(path, cardValueMax)},
			{Key: "Size", Value: size + " bytes"},
			{Key: "SHA-256", Value: hash},
		},
		Detail: []KV{
			{Key: "Path", Value: path},
			{Key: "Size", Value: size},
			{Key: "SHA-256", Value: hash},
			{Key: "Source", Value: "the submitted sample, scanned by the host"},
		},
		Summary: "Submitted file: " + path + "\nSHA256: " + hash + "\n",
	}
}

var dumpReasons = map[string]string{
	"exit":     "the process was exiting",
	"interval": "periodic dump while running",
	"end":      "the run ended",
}

func memdumpCard(o obj, at int64) Card {
	proc := trunc(o.or("Process", "?"), guestStrMax)
	path := trunc(o.or("Path", "?"), guestStrMax)
	hash := or(validSHA256(o.get("SHA256")), "none")
	reason := o.get("Reason")
	why, ok := dumpReasons[reason]
	if !ok {
		reason, why = "unknown", "unknown"
	}
	pid, size, regions := count(o, "PID"), count(o, "Size"), count(o, "Regions")
	return Card{
		Kind: "file", At: at, Title: TitleMemdump, Tags: []Tag{},
		Fields: []KV{
			{Key: "Process", Value: trunc(proc, cardValueMax) + " (" + pid + ")"},
			{Key: "Size", Value: size + " bytes, " + regions + " regions"},
			{Key: "SHA-256", Value: hash},
		},
		Detail: []KV{
			{Key: "Process", Value: proc},
			{Key: "PID", Value: pid},
			{Key: "Path", Value: path},
			{Key: "Size", Value: size},
			{Key: "Regions", Value: regions},
			{Key: "Reason", Value: reason + " (" + why + ")"},
			{Key: "SHA-256", Value: hash},
		},
		Summary: "Memory dump of " + proc + " (PID " + pid + ", " + path + "), " + why + "\nSHA256: " + hash + "\n",
	}
}
