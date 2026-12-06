// yara.go: YARA matches on stored content (#31).
//
// internal/yarascan scans every file the host stores for a session: the
// guest's uploads (drops, including process memory dumps the agent sends
// as "memory:<pid>:<image>") and the submitted sample's own files
// (internal/web samplefiles.go). cmd/cherry records each result as a
// host-written "yara" event, {"SHA256": .., "Matches": [..]}, keyed by
// content, so every File-lane card with that hash shows it: "file" cards,
// "samplefile" cards and "memdump" cards (samplefile.go). Rule names and
// descriptions come from the analyst's own rules, not from the guest.
//
// Verdict: each distinct matching rule adds yaraWeight, so a generic rule
// alone makes a run suspicious and two make it malicious: a single
// community rule can be generic (a packer, an installer framework), two
// rarely are. A FAMILY rule (Family set: CAPE's meta cape_type, e.g.
// AsyncRAT_kingrat) names one malware family and weighs yaraFamilyWeight,
// malicious on its own: a real AsyncRAT whose sample matched its family
// rule scored "none 0" before the sample itself was scanned, and would
// have been only "suspicious" at yaraWeight.
package analysis

import (
	"sort"
	"strings"
)

const (
	yaraWeight       = 3
	yaraFamilyWeight = scoreMalicious
)

// YaraMatch is one rule that matched (wire contract with internal/yarascan.Match).
type YaraMatch struct {
	Rule        string   `json:"rule"`
	Tags        []string `json:"tags,omitempty"`
	Description string   `json:"description,omitempty"`
	Author      string   `json:"author,omitempty"`
	Family      string   `json:"family,omitempty"` // malware family the rule names; "" = generic (and every older event)
}

// YaraEvent is the recorded "yara" event.
type YaraEvent struct {
	SHA256  string      `json:"SHA256"`
	Matches []YaraMatch `json:"Matches"`
}

// withYara puts the matches on a file card: a "YARA" field with the rule
// names, one Details row per rule, and the matches themselves for the UI.
func withYara(c Card, ms []YaraMatch) Card {
	names := make([]string, 0, len(ms))
	for _, m := range ms {
		names = append(names, m.Rule)
		v := m.Description
		if m.Family != "" {
			v = strings.TrimSpace(v + " (family " + m.Family + ")")
		}
		if len(m.Tags) > 0 {
			v = strings.TrimSpace(v + " [" + strings.Join(m.Tags, ", ") + "]")
		}
		if m.Author != "" {
			v += " (by " + m.Author + ")"
		}
		c.Detail = append(c.Detail, KV{Key: m.Rule, Value: v, Group: "YARA"})
	}
	c.Fields = append(c.Fields, KV{Key: "YARA", Value: trunc(strings.Join(names, ", "), cardValueMax)})
	c.Summary += "YARA: " + strings.Join(names, ", ") + "\n"
	c.Yara = ms
	return c
}

// withYaraVerdict adds the distinct matching rules to the verdict.
func withYaraVerdict(v Verdict, files []Card) Verdict {
	seen := map[string]YaraMatch{}
	for _, c := range files {
		for _, m := range c.Yara {
			if old, ok := seen[m.Rule]; !ok || old.Family == "" && m.Family != "" {
				seen[m.Rule] = m
			}
		}
	}
	rules := make([]string, 0, len(seen))
	for r := range seen {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	// One family counts once: rule packs overlap (YARA Forge ships CAPE's
	// rules under its own names, so CAPE_Quasarrat_Kingrat and CAPE's
	// quasarrat_kingrat both fire on one Quasar payload). Each still gets a
	// reason line, as corroboration, but only the first adds weight.
	scored := map[string]bool{}
	for _, r := range rules {
		m := seen[r]
		why := "YARA " + r
		if fam := strings.ToLower(m.Family); fam != "" {
			if !scored[fam] {
				v.Score += yaraFamilyWeight
			}
			scored[fam] = true
			why += " (" + m.Family + " family)"
		} else {
			v.Score += yaraWeight
		}
		if m.Description != "" {
			why += ": " + m.Description
		}
		v.Reasons = append(v.Reasons, why)
	}
	v.Level = levelOf(v.Score)
	return v
}
