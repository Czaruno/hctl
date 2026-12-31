package output

import "testing"

func TestMatchesQueryRejectsEmpty(t *testing.T) {
	for _, q := range []string{"", "   ", "---", "!!!"} {
		if MatchesQuery(q, "office/ceiling", "Office") {
			t.Errorf("MatchesQuery(%q) should be false", q)
		}
	}
	if !MatchesQuery("office ceiling", "office/ceiling", "Office") {
		t.Error("expected matching query to return true")
	}
}

func TestSanitizeLabel(t *testing.T) {
	got := SanitizeLabel("Main&#xA;Lights\r\n  On ")
	if got != "Main Lights On" {
		t.Fatalf("SanitizeLabel = %q, want %q", got, "Main Lights On")
	}
}
