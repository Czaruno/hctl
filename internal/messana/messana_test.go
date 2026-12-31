package messana

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestConcurrentTokenRefreshNoRace(t *testing.T) {
	t.Setenv("HCTL_CONFIG_DIR", t.TempDir())
	t.Setenv("HCTL_CACHE_DIR", t.TempDir())

	var loginCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/login" {
			loginCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "fresh-jwt"})
			return
		}
		if r.Header.Get("Authorization") != "Bearer fresh-jwt" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/table/RMS":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []map[string]any{
					{"id": 1, "CFG_Valid": true, "CFG_Name": "Office", "CFG_IdxGRP": 0, "PAR_SetTempH": 70.0, "PAR_SetTempC": 74.0},
				},
			})
		case "/api/table/GRP":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []map[string]any{
					{"id": 0, "CFG_Name": "Main", "PAR_Season": 1, "RTU_SeasonRef": 1},
				},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"content": []any{}})
		}
	}))
	defer srv.Close()

	c, err := newClient(Config{
		Host:     srv.URL,
		Username: "ADMIN",
		Password: "secret",
		Token:    "expired-jwt",
	})
	if err != nil {
		t.Fatal(err)
	}

	st, err := c.FetchStatus(context.Background())
	if err != nil {
		t.Fatalf("FetchStatus: %v", err)
	}
	if len(st.Zones) != 1 || st.Zones[0].Season != "cooling" {
		t.Fatalf("unexpected zones: %+v", st.Zones)
	}
	if n := loginCalls.Load(); n != 1 {
		t.Fatalf("expected coalesced single /api/login call, got %d", n)
	}
}

func TestTempUnitConversionAndRange(t *testing.T) {
	v, rel, err := parseTempValue("20C", "F")
	if err != nil || rel || v != 68 {
		t.Fatalf("parseTempValue(20C, F) = (%v, %v, %v), want (68, false, nil)", v, rel, err)
	}
	if err := validateHVACRange(120, "F"); err == nil {
		t.Fatal("expected 120F to fail HVAC range")
	}
	if err := validateHVACRange(72, "F"); err != nil {
		t.Fatalf("expected 72F to pass, got %v", err)
	}
}
