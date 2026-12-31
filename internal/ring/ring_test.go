package ring

import "testing"

func TestParseDevicesAndLocations(t *testing.T) {
	raw := []byte(`{
		"doorbots": [
			{"id": 100000001, "description": "Driveway Gate", "kind": "jbox_v1", "location_id": "loc-1", "battery_life": "95", "led_status": "off", "siren_status": {"seconds_remaining": 0}}
		],
		"stickup_cams": [
			{"id": 202, "description": "Driveway Floodlight", "kind": "floodlight_v2", "location_id": "loc-1", "battery_life": null, "led_status": "on", "siren_status": {"seconds_remaining": 15}}
		],
		"other": [
			{"id": 100000002, "description": "Driveway Gate", "kind": "racp", "location_id": "loc-1", "battery_life": null}
		],
		"chimes": [
			{"id": 404, "description": "Kitchen", "kind": "chime_v3", "location_id": "loc-1"}
		]
	}`)

	devs, err := parseDevices(raw)
	if err != nil {
		t.Fatalf("parseDevices: %v", err)
	}
	if len(devs) != 4 {
		t.Fatalf("got %d devices, want 4", len(devs))
	}

	bySlug := map[string]Device{}
	for _, d := range devs {
		bySlug[d.Slug] = d
	}
	if d, ok := bySlug["driveway-gate-doorbell"]; !ok || d.Battery != "95%" || d.Category != "doorbell" {
		t.Errorf("unexpected doorbell: %+v", d)
	}
	if d, ok := bySlug["driveway-gate-access"]; !ok || d.Category != "access" {
		t.Errorf("unexpected racp access controller: %+v", d)
	}
	if d := bySlug["driveway-floodlight"]; !d.HasLight || !d.LightOn || !d.HasSiren || !d.SirenOn {
		t.Errorf("unexpected floodlight flags: %+v", d)
	}
	if d := bySlug["kitchen"]; d.Category != "chime" {
		t.Errorf("unexpected chime: %+v", d)
	}

	// Category-filtered lookup resolves short "driveway-gate" unambiguously.
	cam, err := resolveDevice(filterDevices(devs, isCamera), "driveway-gate")
	if err != nil || cam.Slug != "driveway-gate-doorbell" {
		t.Fatalf("camera resolve got %+v, err=%v", cam, err)
	}
	opener, err := resolveDevice(filterDevices(devs, isOpener), "driveway-gate")
	if err != nil || opener.Slug != "driveway-gate-access" {
		t.Fatalf("opener resolve got %+v, err=%v", opener, err)
	}
	if cams := filterDevices(devs, isCamera); len(cams) != 2 {
		t.Fatalf("expected 2 cameras (excluding chime & access), got %d", len(cams))
	}

	locRaw := []byte(`{"user_locations":[{"location_id":"loc-1","name":"Main House"}]}`)
	locs := parseLocations(locRaw)
	if len(locs) != 1 || locs[0].Slug != "main-house" {
		t.Fatalf("unexpected locations: %+v", locs)
	}
}
