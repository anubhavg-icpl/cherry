// linuxsetup.go: the pure parts of the Linux installer (service_linux.go):
// the systemd unit, the CA trust-store choice and the Firefox policy. No
// build tag, so they are unit-tested on any OS; nothing here touches the
// system.
package agent

import (
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
)

const (
	linuxBin     = "/usr/local/bin/cherry-agent"
	linuxUnit    = "/etc/systemd/system/cherry-agent.service"
	linuxService = "cherry-agent.service"
)

// systemdQuote quotes one ExecStart argument (systemd.syntax(7)): double
// quotes with C escapes, and "%" doubled because systemd expands specifiers
// like %h inside ExecStart. A home path is user input.
func systemdQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "%", "%%", "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}

// unitFile is the agent's service. Restart=always: the agent is the only
// capture channel, so a crash (or a sample killing it) must not end the run
// silently. After=network-online: it polls the host from the first second.
func unitFile(bin, host, home string) string {
	args := []string{bin, "run", "-host", host, "-home", home}
	for i, a := range args {
		args[i] = systemdQuote(a)
	}
	return `[Unit]
Description=Cherry guest agent (reports activity to the Cherry host)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart=` + strings.Join(args, " ") + `
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
`
}

// trustStore is one distribution family's system CA store: drop a PEM file
// in Dir, then run Update. Order matters: the first whose Dir exists wins.
type trustStore struct {
	Dir, File string
	Update    []string
}

var trustStores = []trustStore{
	// Debian/Ubuntu: update-ca-certificates reads only *.crt here.
	{"/usr/local/share/ca-certificates", "cherry-ca.crt", []string{"update-ca-certificates"}},
	// Fedora/RHEL/Rocky/Alma (p11-kit).
	{"/etc/pki/ca-trust/source/anchors", "cherry-ca.pem", []string{"update-ca-trust", "extract"}},
}

// pickTrustStore returns the store whose directory exists under root.
func pickTrustStore(root string) (trustStore, bool) {
	for _, s := range trustStores {
		if fi, err := os.Stat(filepath.Join(root, s.Dir)); err == nil && fi.IsDir() {
			return s, true
		}
	}
	return trustStore{}, false
}

func derToPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// Firefox on Linux ignores the system store and does not implement the
// ImportEnterpriseRoots policy there; Certificates.Install with a file path
// works. The file sits next to policies.json because the Ubuntu Firefox snap
// may read /etc/firefox/policies but not /usr/local/share.
const (
	firefoxPolicyDir = "/etc/firefox/policies"
	firefoxCAFile    = "cherry-ca.pem"
)

func firefoxPolicy() []byte {
	b, _ := json.MarshalIndent(map[string]any{"policies": map[string]any{
		"Certificates": map[string]any{"Install": []string{firefoxPolicyDir + "/" + firefoxCAFile}},
	}}, "", "  ")
	return append(b, '\n')
}
