package unifi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestAssignDeviceSlugs(t *testing.T) {
	in := []Device{
		{Name: "Office AP", MACAddress: "aa:bb:cc:dd:ee:01"},
		{Name: "Office AP", MACAddress: "aa:bb:cc:dd:ee:02"},
		{Name: "Core Switch", MACAddress: "aa:bb:cc:dd:ee:03"},
	}
	out := assignDeviceSlugs(in)
	seen := map[string]bool{}
	for _, d := range out {
		if seen[d.Slug] {
			t.Fatalf("duplicate slug %q", d.Slug)
		}
		seen[d.Slug] = true
	}
	if !seen["office-ap"] || !seen["office-ap-ee02"] || !seen["core-switch"] {
		t.Fatalf("unexpected slugs: %+v", out)
	}
}

func TestIntegrationV1PaginationAndAuthHeader(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-KEY") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/proxy/network/integration/v1/sites/s1/devices":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"offset": 0, "limit": 200, "count": 1, "totalCount": 1,
				"data": []Device{{ID: "d1", Name: "UDM Pro", Model: "UDMPRO", IPAddress: "192.168.1.1", State: "ONLINE"}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	cfg := Config{Host: srv.URL, APIKey: "test-key", SiteID: "s1"}
	devs, err := getPaged[Device](context.Background(), cfg, "sites/s1/devices")
	if err != nil {
		t.Fatalf("getPaged: %v", err)
	}
	if len(devs) != 1 || devs[0].Name != "UDM Pro" {
		t.Fatalf("unexpected devices: %+v", devs)
	}
}
