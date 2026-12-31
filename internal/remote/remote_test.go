package remote

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPublicViewRedactsTokens(t *testing.T) {
	st := Store{
		Active: "home",
		Houses: map[string]House{
			"home": {Name: "Home", URL: "https://hub.ts.net:8787", Token: "super-secret-bearer"},
		},
	}
	b, err := json.Marshal(PublicView(st))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "super-secret-bearer") {
		t.Fatalf("PublicView leaked token in JSON: %s", s)
	}
	if !strings.Contains(s, `"has_token":true`) {
		t.Fatalf("PublicView missing has_token: %s", s)
	}
}
