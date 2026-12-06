// proctags.go: per-process threat marks on the process tree, like ANY.RUN's
// tree: each node gets the ATT&CK techniques and YARA families of the cards
// attributed to it, and a level scored exactly like the session verdict
// (verdictOf + withYaraVerdict, same weights and thresholds), over that
// process's cards only.
//
// Attribution is by PID, and only when the event itself names the process:
// a proc card's Id, a connection's OwningProcess, a memory dump's PID
// (Card.PID). Registry, file, DNS and HTTP events name no process and are
// never attributed (guessing from timing or parentage would put one
// process's evidence on another). A PID matching no node is attributed to
// no one. Known limit: the tree is the latest snapshot, so a PID the guest
// reused for a later process collects the earlier one's cards too.
package analysis

import (
	"sort"
	"strconv"
	"strings"
)

// canonPID returns a guest PID as canonical decimal, or "" when it is not a
// positive integer (guest data: "1; rm", "", -1 and 0 = unknown).
func canonPID(s string) string {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 32)
	if err != nil || n == 0 {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

func withPID(c Card, pid string) Card {
	c.PID = canonPID(pid)
	return c
}

// markTree fills each node's Level, Score, Tags and Families from the cards
// whose PID is the node's.
func markTree(tree []ProcNode, lanes ...[]Card) {
	byPID := map[string][]Card{}
	for _, cards := range lanes {
		for _, c := range cards {
			if c.PID != "" {
				byPID[c.PID] = append(byPID[c.PID], c)
			}
		}
	}
	for i := range tree {
		cards := byPID[canonPID(tree[i].PID)]
		if len(cards) == 0 {
			continue
		}
		v := withYaraVerdict(verdictOf(cards), cards)
		tree[i].Score = v.Score
		if v.Level != "none" {
			tree[i].Level = v.Level
		}
		tree[i].Tags = distinctTags(cards)
		tree[i].Families = familiesOf(cards)
	}
}

// familiesOf: the distinct YARA family names on these cards (first
// spelling, case-insensitive), sorted.
func familiesOf(cards []Card) []string {
	seen := map[string]bool{}
	var out []string
	for _, c := range cards {
		for _, m := range c.Yara {
			if k := strings.ToLower(m.Family); k != "" && !seen[k] {
				seen[k] = true
				out = append(out, m.Family)
			}
		}
	}
	sort.Strings(out)
	return out
}
