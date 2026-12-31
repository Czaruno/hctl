package pool

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestRequireOnlineAndSwitchValidation(t *testing.T) {
	if err := requireOnline(&Status{Serial: "Q1", Status: "Offline"}); err == nil {
		t.Fatal("expected offline controller to fail closed")
	}
	if err := requireOnline(&Status{Serial: "Q1", Status: ""}); err == nil {
		t.Fatal("expected empty status to fail closed")
	}
	if err := requireOnline(&Status{Serial: "Q1", Status: "Online"}); err != nil {
		t.Fatalf("expected Online to pass, got %v", err)
	}
	for _, ok := range []string{"on", "off", "toggle"} {
		if err := validateSwitchAction(ok); err != nil {
			t.Errorf("validateSwitchAction(%q): %v", ok, err)
		}
	}
	if err := validateSwitchAction("invalid"); err == nil {
		t.Fatal("expected invalid switch action to fail")
	}
}

func TestTempParsingAndRange(t *testing.T) {
	v, rel, err := parsePoolTemp("38C", "F")
	if err != nil || rel || v != 100 {
		t.Fatalf("parsePoolTemp(38C, F) = (%d, %v, %v), want (100, false, nil)", v, rel, err)
	}
	if err := validatePoolTempRange(0, "F"); err == nil {
		t.Fatal("expected 0F to fail range check")
	}
	if err := validatePoolTempRange(102, "F"); err != nil {
		t.Fatalf("expected 102F to pass, got %v", err)
	}
}

func TestSanitizeURLRedactsSessionID(t *testing.T) {
	ue := &url.Error{
		Op:  "Get",
		URL: "https://p-api.iaqualink.net/v2/mobile/session.json?command=get_home&sessionID=SECRET12345",
		Err: errors.New("timeout"),
	}
	out := sanitizeURL(ue).Error()
	if strings.Contains(out, "SECRET12345") {
		t.Fatalf("sessionID leaked in error: %s", out)
	}
	if !strings.Contains(out, "REDACTED") {
		t.Fatalf("expected REDACTED marker in error: %s", out)
	}
}

func TestFindDeviceExactBeforeFuzzy(t *testing.T) {
	devs := []DeviceItem{
		{ID: "1", Slug: "pool-light-north", Label: "Pool Light North"},
		{ID: "2", Slug: "pool-light", Label: "Pool Light"},
	}
	got, err := findDevice(devs, "pool-light")
	if err != nil || got.ID != "2" {
		t.Fatalf("expected exact match ID=2, got %+v err=%v", got, err)
	}
	if _, err := findDevice(devs, "light"); err == nil {
		t.Fatal("expected ambiguous fuzzy query 'light' to fail")
	}
}
