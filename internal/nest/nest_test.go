package nest

import (
	"testing"
)

func TestAssignUniqueSlugs(t *testing.T) {
	in := []Device{
		{ShortID: "aaaa1111", Slug: "driveway", Name: "Driveway", Room: "Front"},
		{ShortID: "bbbb2222", Slug: "driveway", Name: "Driveway", Room: "Back"},
		{ShortID: "cccc3333", Slug: "pool", Name: "Pool", Room: "Yard"},
	}
	out := assignUniqueSlugs(in)
	seen := map[string]bool{}
	for _, d := range out {
		if seen[d.Slug] {
			t.Fatalf("duplicate slug %q in %+v", d.Slug, out)
		}
		seen[d.Slug] = true
	}
	if !seen["front"] || !seen["back"] || !seen["pool"] {
		t.Fatalf("unexpected slugs: %+v", out)
	}
}

func TestParsePubSubEvent(t *testing.T) {
	raw := []byte(`{
		"eventId": "ev-1",
		"timestamp": "2026-12-29T19:00:00Z",
		"resourceUpdate": {
			"name": "enterprises/p1/devices/d1",
			"events": {
				"sdm.devices.events.CameraPerson.Person": {"eventId": "img-99"}
			}
		}
	}`)
	byID := map[string]Device{
		"enterprises/p1/devices/d1": {ID: "enterprises/p1/devices/d1", Slug: "driveway-cam", Name: "Driveway Cam"},
	}
	evs := parsePubSubEvent(raw, byID)
	if len(evs) != 1 {
		t.Fatalf("expected 1 event, got %d", len(evs))
	}
	if evs[0].Kind != "person" || evs[0].ImageID != "img-99" || evs[0].DeviceSlug != "driveway-cam" {
		t.Fatalf("unexpected event: %+v", evs[0])
	}
}

func TestExtractAuthCode(t *testing.T) {
	if got := extractAuthCode("http://127.0.0.1:8789/callback?code=4/0Axyz&scope=sdm"); got != "4/0Axyz" {
		t.Fatalf("got %q, want 4/0Axyz", got)
	}
	if got := extractAuthCode("  4/0Araw  "); got != "4/0Araw" {
		t.Fatalf("got %q, want 4/0Araw", got)
	}
}

func TestSplitAnnexBNALsAndSprop(t *testing.T) {
	stream := []byte{0, 0, 0, 1, 0x67, 0x42, 0, 0, 0, 1, 0x68, 0xce, 0, 0, 0, 1, 0x65, 0x88}
	nals := splitAnnexBNALs(stream)
	if len(nals) != 3 || (nals[0][0]&0x1f) != 7 || (nals[1][0]&0x1f) != 8 || (nals[2][0]&0x1f) != 5 {
		t.Fatalf("unexpected NAL split: %+v", nals)
	}
	sdp := "a=fmtp:96 packetization-mode=1;sprop-parameter-sets=Z0IA,aM4=\r\n"
	ps := extractSpropParameterSets(sdp)
	if len(splitAnnexBNALs(ps)) != 2 {
		t.Fatalf("expected 2 parameter sets from sprop, got %x", ps)
	}
}
