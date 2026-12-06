// Package toolenv is the environment Cherry gives the external analysis
// tools it runs (yr, capa, suricata).
//
// Cherry often runs as a systemd service, which has no HOME unless the
// unit sets one. YARA-X's yr (1.25.0) then dies with SIGFPE on a real
// ruleset (seen on the AWS lab host: `yr compile` exit 136 with `env -i`,
// fine with HOME set), and Python tools (capa) look for HOME too. So a
// missing HOME is filled in; everything else is passed through.
package toolenv

import (
	"os"
	"strings"
)

// Env returns os.Environ() with HOME set if it was unset or empty.
func Env() []string { return with(os.Environ(), os.TempDir()) }

func with(env []string, home string) []string {
	out := make([]string, 0, len(env)+1)
	for _, kv := range env {
		if strings.HasPrefix(kv, "HOME=") {
			if kv == "HOME=" {
				continue
			}
			return env
		}
		out = append(out, kv)
	}
	return append(out, "HOME="+home)
}
