package lutron

import "testing"

func TestValidateFade(t *testing.T) {
	for _, ok := range []string{"", "0", "2", "1.5", "01:30", "10:00.5"} {
		if err := ValidateFade(ok); err != nil {
			t.Errorf("ValidateFade(%q) unexpected error: %v", ok, err)
		}
	}
	for _, bad := range []string{"1\r\n#OUTPUT,1,1,100", "2s", "abc", "-1", "1,2"} {
		if err := ValidateFade(bad); err == nil {
			t.Errorf("ValidateFade(%q) expected error", bad)
		}
	}
}

func TestParseDBAndMatchSafety(t *testing.T) {
	xmlData := []byte(`<Project>
  <ProjectName ProjectName="Test House"/>
  <Areas>
    <Area Name="Garage" IntegrationID="10">
      <Outputs>
        <Output Name="Car Gate" IntegrationID="101" OutputType="CCO_PULSED"/>
        <Output Name="Garage Door" IntegrationID="102" OutputType="CCO_PULSED"/>
        <Output Name="Ceiling" IntegrationID="103" OutputType="INC"/>
      </Outputs>
      <Devices>
        <Device Name="Keypad" IntegrationID="201" DeviceType="PALLADIOM_KEYPAD">
          <Components>
            <Component ComponentNumber="1"><Button Name="B1" Engraving="All&#xA;Off"/></Component>
          </Components>
        </Device>
      </Devices>
    </Area>
  </Areas>
</Project>`)

	top, err := ParseDB(xmlData)
	if err != nil {
		t.Fatalf("ParseDB: %v", err)
	}
	if len(top.Keypads) != 1 || len(top.Keypads[0].Buttons) != 1 {
		t.Fatalf("unexpected keypads: %+v", top.Keypads)
	}
	if got := top.Keypads[0].Buttons[0].Name; got != "All Off" {
		t.Fatalf("keypad engraving not sanitized: %q", got)
	}
	// Empty/punctuation queries must never match outputs.
	if m := top.MatchOutputs("cco", "---"); len(m) != 0 {
		t.Fatalf("punctuation query matched CCOs: %+v", m)
	}
	if m := top.MatchOutputs("", ""); len(m) != 0 {
		t.Fatalf("empty query matched outputs: %+v", m)
	}
	// Ambiguous fuzzy query returns both CCOs so runCCO can refuse.
	if m := top.MatchOutputs("cco", "garage"); len(m) != 2 {
		t.Fatalf("expected 2 CCOs matching garage room, got %d", len(m))
	}
	if m := top.MatchOutputs("cco", "garage door"); len(m) != 1 || m[0].ID != 102 {
		t.Fatalf("expected garage door id 102, got %+v", m)
	}
	if kps := top.MatchKeypads("keypad"); len(kps) != 1 || kps[0].ID != 201 {
		t.Fatalf("expected keypad id 201, got %+v", kps)
	}
}
