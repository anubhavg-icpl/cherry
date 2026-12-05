package analysis

import "testing"

// A technique Cherry tags but this ATT&CK release lacks (typo, revoked,
// renumbered) would silently vanish from the matrix.
func TestEveryTaggedTechniqueIsInTheMatrix(t *testing.T) {
	if len(weights) < 30 {
		t.Fatalf("catalogue has %d techniques", len(weights))
	}
	for id := range weights {
		if tech, ok := attack.Techniques[id]; !ok || len(tech.Tactics) == 0 {
			t.Errorf("%s: not in ATT&CK v%s", id, attack.Version)
		}
	}
}

// Columns are every tactic in MITRE's order; a technique sits under each
// of its tactics with the number of cards that carry it.
func TestMatrixGroupsTechniquesByTactic(t *testing.T) {
	sysd := Card{Tags: []Tag{tSystemd.tag("unit file")}}
	sh := Card{Tags: []Tag{tUnixShell.tag("sh -c"), tSysInfo.tag("uname")}}
	cols := matrixOf([]Card{sh, sh}, []Card{sysd})
	if len(cols) != 15 || cols[0].Name != "Reconnaissance" || cols[len(cols)-1].Name != "Impact" {
		t.Fatalf("columns: %d, %+v ... %+v", len(cols), cols[0], cols[len(cols)-1])
	}
	cells := map[string][]MatrixCell{}
	for _, c := range cols {
		if c.Techniques == nil {
			t.Fatalf("%s: null techniques", c.Name)
		}
		cells[c.Name] = c.Techniques
	}
	if e := cells["Execution"]; len(e) != 1 || e[0].ID != "T1059.004" || e[0].Count != 2 {
		t.Fatalf("execution: %+v", e)
	}
	for _, tac := range []string{"Persistence", "Privilege Escalation"} {
		if p := cells[tac]; len(p) != 1 || p[0].ID != "T1543.002" || p[0].Count != 1 || p[0].Name != "Systemd Service" {
			t.Fatalf("%s: %+v", tac, p)
		}
	}
	if d := cells["Discovery"]; len(d) != 1 || d[0].ID != "T1082" {
		t.Fatalf("discovery: %+v", d)
	}
	if len(cells["Impact"]) != 0 {
		t.Fatalf("impact: %+v", cells["Impact"])
	}
}
