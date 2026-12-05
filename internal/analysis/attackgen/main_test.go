package main

import "testing"

// Columns follow the matrix's tactic_refs, not file order; revoked and
// deprecated techniques and other kill chains are left out.
func TestBuildKeepsMatrixOrderAndLiveTechniques(t *testing.T) {
	bundle := `{"objects":[
 {"type":"x-mitre-tactic","id":"x--b","name":"Execution","x_mitre_shortname":"execution","external_references":[{"source_name":"mitre-attack","external_id":"TA0002"}]},
 {"type":"x-mitre-tactic","id":"x--a","name":"Persistence","x_mitre_shortname":"persistence","external_references":[{"source_name":"mitre-attack","external_id":"TA0003"}]},
 {"type":"x-mitre-matrix","id":"m","tactic_refs":["x--b","x--a"]},
 {"type":"attack-pattern","id":"p1","name":"Cron","external_references":[{"source_name":"mitre-attack","external_id":"T1053.003"}],
  "kill_chain_phases":[{"kill_chain_name":"mitre-attack","phase_name":"persistence"},{"kill_chain_name":"mitre-attack","phase_name":"execution"},{"kill_chain_name":"other","phase_name":"x"}]},
 {"type":"attack-pattern","id":"p2","name":"Old","revoked":true,"external_references":[{"source_name":"mitre-attack","external_id":"T9999"}]},
 {"type":"attack-pattern","id":"p3","name":"Gone","x_mitre_deprecated":true,"external_references":[{"source_name":"mitre-attack","external_id":"T9998"}]}
]}`
	tb, err := build([]byte(bundle))
	if err != nil {
		t.Fatal(err)
	}
	if len(tb.Tactics) != 2 || tb.Tactics[0].Short != "execution" || tb.Tactics[1].ID != "TA0003" {
		t.Fatalf("tactics: %+v", tb.Tactics)
	}
	c := tb.Techniques["T1053.003"]
	if len(tb.Techniques) != 1 || c.Name != "Cron" || len(c.Tactics) != 2 || c.Tactics[0] != "execution" {
		t.Fatalf("techniques: %+v", tb.Techniques)
	}
}
