// Package yarascan matches files against the analyst's YARA rules (#31).
//
// The engine is VirusTotal's YARA-X command-line tool, `yr`, run as a
// separate process: one static binary, no cgo, and Cherry stays a pure-Go
// build. The rules are whatever the analyst puts under the rules folder
// (config.YaraDir): their own, signature-base, YARA Forge... Cherry ships
// none, so their licences stay the analyst's business.
//
// Invariants:
//   - Rules are compiled once (Compile), at startup; each scan loads the
//     compiled file, so a big rule set costs its parse once, not per file.
//     A rule file that does not parse is skipped, not fatal: community sets
//     carry rules for modules or syntax this yr version lacks.
//   - Scans are bounded: per-file timeout and maximum size, so a hostile
//     dropped file cannot stall the host.
//   - The output format is yr's --output-format=ndjson with -m (meta) and
//     -g (tags): one object per MATCHING file,
//     {"path":..,"rules":[{"identifier":..,"meta":[[k,v],..],"tags":[..]}]}.
package yarascan

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/anubhavg-icpl/cherry/internal/toolenv"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	scanTimeout = 30 * time.Second // per file, inside yr (-a) and around it
	maxFileSize = 64 << 20         // larger files are not scanned (-z); drops are capped at 32 MiB anyway
)

// Match is one rule that matched, as the analyst sees it on the file card.
type Match struct {
	Rule        string   `json:"rule"`
	Tags        []string `json:"tags,omitempty"`
	Description string   `json:"description,omitempty"` // the rule's meta "description", if any
	Author      string   `json:"author,omitempty"`
	// Family: the malware family the rule names, from CAPE's meta
	// cape_type = "<Family> Payload" (the " Payload" dropped). Such rules
	// identify one family, so analysis.withYaraVerdict weighs one alone as
	// malicious. "" = a generic rule. Added later: old events lack it.
	Family string `json:"family,omitempty"`
}

// Scanner scans with compiled rules.
type Scanner struct {
	Exe      string // path to yr
	Compiled string // compiled rules (Compile's output)
}

// Compile compiles every rule file under dir into out. It reports how many
// rule files it found; zero means there is nothing to scan with.
func Compile(ctx context.Context, exe, dir, out string) (int, error) {
	n := 0
	filepath.WalkDir(dir, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if ext := strings.ToLower(filepath.Ext(d.Name())); ext == ".yar" || ext == ".yara" {
				n++
			}
		}
		return nil
	})
	if n == 0 {
		return 0, nil
	}
	if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
		return n, err
	}
	cmd := exec.CommandContext(ctx, exe, "compile", "--disable-warnings", "--ignore-invalid-rules", "--path-as-namespace", "-o", out, dir)
	cmd.Env = toolenv.Env() // a service has no HOME: yr crashes without one
	if b, err := cmd.CombinedOutput(); err != nil {
		return n, fmt.Errorf("yr compile: %v: %s", err, lastLines(b, 5))
	}
	return n, nil
}

// Scan matches one file. No match is an empty result, not an error.
func (s Scanner) Scan(ctx context.Context, file string) ([]Match, error) {
	ctx, cancel := context.WithTimeout(ctx, scanTimeout+5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.Exe, "scan", "--disable-console-logs", "-o", "ndjson", "-m", "-g",
		"-a", strconv.Itoa(int(scanTimeout/time.Second)), "-z", strconv.Itoa(maxFileSize), "-C", s.Compiled, file)
	cmd.Env = toolenv.Env() // a service has no HOME: yr crashes without one
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("yr scan: %v: %s", err, lastLines(stderr.Bytes(), 3))
	}
	return parse(out)
}

func parse(out []byte) ([]Match, error) {
	var ms []Match
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var r struct {
			Rules []struct {
				Identifier string   `json:"identifier"`
				Meta       [][2]any `json:"meta"`
				Tags       []string `json:"tags"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(line, &r); err != nil {
			return nil, fmt.Errorf("yr output: %v", err)
		}
		for _, x := range r.Rules {
			m := Match{Rule: x.Identifier, Tags: x.Tags}
			for _, kv := range x.Meta {
				k, _ := kv[0].(string)
				v := fmt.Sprint(kv[1])
				switch strings.ToLower(k) {
				case "description":
					m.Description = v
				case "author":
					m.Author = v
				case "cape_type":
					m.Family = capeFamily(v)
				}
			}
			ms = append(ms, m)
		}
	}
	return ms, sc.Err()
}

func lastLines(b []byte, n int) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " | ")
}

// capeFamily is the family in a CAPE cape_type: "<Family> Payload", but the
// pinned CAPEv2 rules also write "<Family> payload" (AgentTesla, XWorm,
// XenoRAT) and "<Family> Loader" (PikaBot, Blister, Rhadamanthys, ...).
// Anything else ("EternalRomance Exploit") is kept whole.
func capeFamily(v string) string {
	v = strings.TrimSpace(v)
	for _, suf := range []string{" payload", " loader"} {
		if len(v) > len(suf) && strings.EqualFold(v[len(v)-len(suf):], suf) {
			return strings.TrimSpace(v[:len(v)-len(suf)])
		}
	}
	return v
}
