package analysis

import "testing"

// Overlapping rule packs (YARA Forge ships CAPE's rules renamed) fire twice
// on one payload; the Quasar lab run scored the family twice.
func TestOneFamilyMatchedByTwoRulePacksCountsOnce(t *testing.T) {
	files := []Card{{Yara: []YaraMatch{
		{Rule: "CAPE_Quasarrat_Kingrat", Family: "QuasarRAT"},
		{Rule: "quasarrat_kingrat", Family: "Quasarrat"},
	}}}
	v := withYaraVerdict(Verdict{}, files)
	if v.Score != yaraFamilyWeight || len(v.Reasons) != 2 {
		t.Fatalf("score %d reasons %q: want %d with both rules listed", v.Score, v.Reasons, yaraFamilyWeight)
	}
}
