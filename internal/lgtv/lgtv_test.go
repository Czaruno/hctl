package lgtv

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPublicTVsRedactsClientKey(t *testing.T) {
	tvs := []TVConfig{
		{Name: "Living Room", Slug: "living-room", IP: "192.0.2.50", ClientKey: "super-secret-client-key"},
	}
	b, err := json.Marshal(publicTVs(tvs))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if strings.Contains(s, "super-secret-client-key") {
		t.Fatalf("publicTVs leaked ClientKey: %s", s)
	}
	if !strings.Contains(s, `"paired":true`) {
		t.Fatalf("expected paired:true in %s", s)
	}
}
