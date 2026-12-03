//go:build windows

// registry_windows.go: reads the persistence keys the PowerShell script watched.
//
// Deliberate choices:
//   - "HKCU" is expanded to every loaded real-user hive under HKEY_USERS. The
//     agent runs as LocalSystem, where HKCU is SYSTEM's own hive and would
//     never show the logged-on user's Run keys.
//   - AppInit_DLLs is read as a VALUE of ...\Windows (it is not a key).
//
// Only the values directly under each key are read (not subkeys), as before.
package agent

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/sys/windows/registry"
)

type watch struct {
	hklm  bool   // false = per-user (HKCU) key
	path  string // below the hive
	value string // if set, watch only this value
}

var watches = []watch{
	{false, `Software\Microsoft\Windows\CurrentVersion\Run`, ""},
	{true, `Software\Microsoft\Windows\CurrentVersion\Run`, ""},
	{false, `Software\Microsoft\Windows\CurrentVersion\RunOnce`, ""},
	{true, `Software\Microsoft\Windows\CurrentVersion\RunOnce`, ""},
	{true, `SYSTEM\CurrentControlSet\Services`, ""},
	{false, `Software\Microsoft\Windows NT\CurrentVersion\Winlogon`, ""},
	{true, `Software\Microsoft\Windows NT\CurrentVersion\Windows`, "AppInit_DLLs"},
}

type regSource struct{}

func (regSource) Values() ([]RegValue, error) {
	var out []RegValue
	for _, w := range watches {
		if w.hklm {
			out = append(out, readKey(registry.LOCAL_MACHINE, "", "HKEY_LOCAL_MACHINE", w)...)
			continue
		}
		for _, sid := range userHives() {
			out = append(out, readKey(registry.USERS, sid+`\`, `HKEY_USERS\`+sid, w)...)
		}
	}
	return out, nil
}

// userHives lists loaded local/domain user hives (S-1-5-21-*), skipping the
// *_Classes companions and the built-in service accounts.
func userHives() []string {
	k, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1)
	var out []string
	for _, n := range names {
		if strings.HasPrefix(n, "S-1-5-21-") && !strings.HasSuffix(n, "_Classes") {
			out = append(out, n)
		}
	}
	return out
}

// prefix is the path below root that precedes w.path (a SID for HKEY_USERS);
// shown is the hive name reported to the host.
func readKey(root registry.Key, prefix, shown string, w watch) []RegValue {
	k, err := registry.OpenKey(root, prefix+w.path, registry.QUERY_VALUE)
	if err != nil {
		return nil // key absent: nothing persisted there
	}
	defer k.Close()
	names := []string{w.value}
	if w.value == "" {
		if names, err = k.ReadValueNames(-1); err != nil {
			return nil
		}
	}
	full := shown + `\` + w.path
	var out []RegValue
	for _, n := range names {
		v, err := formatValue(k, n)
		if err != nil {
			continue // value vanished or unreadable between enumerate and read
		}
		disp := n
		if n == "" {
			disp = "(default)"
		}
		out = append(out, RegValue{Path: full, Name: disp, Value: v})
	}
	return out
}

func formatValue(k registry.Key, name string) (string, error) {
	_, typ, err := k.GetValue(name, nil)
	if err != nil {
		return "", err
	}
	switch typ {
	case registry.SZ, registry.EXPAND_SZ:
		s, _, err := k.GetStringValue(name)
		return s, err
	case registry.DWORD, registry.QWORD:
		n, _, err := k.GetIntegerValue(name)
		return fmt.Sprint(n), err
	case registry.MULTI_SZ:
		ss, _, err := k.GetStringsValue(name)
		return strings.Join(ss, "\n"), err
	}
	b, _, err := k.GetBinaryValue(name)
	if errors.Is(err, registry.ErrUnexpectedType) {
		return "", err
	}
	return fmt.Sprintf("%x", b), err
}
