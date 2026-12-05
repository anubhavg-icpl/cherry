// yara.go: YARA matches on dropped files (#31).
//
// internal/yarascan scans each file the guest uploads; cmd/cherry records the
// result as a host-written "yara" event, {"SHA256": .., "Matches": [..]},
// keyed by content so every file card with that hash shows it. Rule names
// and descriptions come from the analyst's own rules, not from the guest.
//
// Verdict: each distinct matching rule adds yaraWeight. One match makes a
// run suspicious and two make it malicious: a single community rule can be
// generic (a packer, an installer framework), two rarely are.
package analysis

import (
	"sort"
	"strings"
)

const yaraWeight = 3

// YaraMatch is one rule that matched (wire contract with internal/yarascan.Match).
type YaraMatch struct {
	Rule        string   `json:"rule"`
	Tags        []string `json:"tags,omitempty"`
	Description string   `json:"description,omitempty"`
	Author      string   `json:"author,omitempty"`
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
	seen := map[string]string{}
	for _, c := range files {
		for _, m := range c.Yara {
			if _, ok := seen[m.Rule]; !ok {
				seen[m.Rule] = m.Description
			}
		}
	}
	rules := make([]string, 0, len(seen))
	for r := range seen {
		rules = append(rules, r)
	}
	sort.Strings(rules)
	for _, r := range rules {
		v.Score += yaraWeight
		why := "YARA " + r
		if d := seen[r]; d != "" {
			why += ": " + d
		}
		v.Reasons = append(v.Reasons, why)
	}
	v.Level = levelOf(v.Score)
	return v
}
