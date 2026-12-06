// autorun.go: which file of a sample the guest starts by itself.
//
// Like any.run, a run can start the sample automatically once the guest's
// baselines are taken, instead of waiting for the analyst to double-click
// it. The host picks the entry here and serves its name at GET /autorun;
// the agent re-validates it (it becomes a command-line argument).
package sample

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

// startable: extensions the guest can start with a double-click (Windows
// shell associations) or execute (Linux; ELF samples usually have none).
var startable = map[string]bool{
	".exe": true, ".com": true, ".scr": true, ".pif": true, ".cpl": true, ".msi": true,
	".bat": true, ".cmd": true, ".ps1": true, ".vbs": true, ".vbe": true, ".js": true, ".jse": true,
	".wsf": true, ".hta": true, ".lnk": true, ".sh": true, ".elf": true, ".bin": true, ".run": true, "": true,
}

// ValidEntry: a name the agent may start, relative and quote-free. Zip
// names use '/'; the agent applies the same rule after FromSlash.
func ValidEntry(name string) error {
	switch {
	case name == "" || len(name) > 255:
		return errors.New("empty or too long")
	case strings.ContainsAny(name, "\"\\\x00\r\n\t") || strings.HasPrefix(name, "/") || path.Clean(name) != name ||
		name == ".." || strings.HasPrefix(name, "../"):
		return errors.New("must be a plain relative path inside the zip")
	}
	return nil
}

// AutorunEntry returns the entry to start: want itself when it names an entry,
// or with want == "1" the single entry, else the single startable one.
func (i Info) AutorunEntry(want string) (string, error) {
	var names, start []string
	for _, f := range i.Files {
		if strings.HasSuffix(f.Name, "/") || ValidEntry(f.Name) != nil {
			continue // directories; names the agent would refuse
		}
		names = append(names, f.Name)
		if startable[strings.ToLower(path.Ext(f.Name))] {
			start = append(start, f.Name)
		}
	}
	if want != "1" {
		for _, n := range names {
			if n == want {
				return n, nil
			}
		}
		return "", fmt.Errorf("autorun: %q is not a file in the zip", want)
	}
	switch {
	case len(names) == 1:
		return names[0], nil
	case len(start) == 1:
		return start[0], nil
	case len(names) == 0:
		return "", errors.New("autorun: the zip has no file to start")
	}
	return "", fmt.Errorf("autorun: %d files could be the sample; name the one to start", max(len(start), len(names)))
}
