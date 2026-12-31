package complete

import (
	"bytes"
	"strings"
	"testing"
)

func TestSanitizesShellMetacharacters(t *testing.T) {
	var buf bytes.Buffer
	Print(&buf, "", []Candidate{
		{Value: "office$(id)`whoami`;rm", Desc: "Room\t$(evil)\nline2"},
		{Value: "kitchen", Desc: "Kitchen Lights"},
	})
	out := buf.String()
	for _, bad := range []string{"$(", "`", ";"} {
		if strings.Contains(out, bad) {
			t.Fatalf("completion output contained unsafe %q: %q", bad, out)
		}
	}
	if !strings.Contains(out, "kitchen\tKitchen Lights\n") {
		t.Fatalf("expected clean kitchen candidate, got %q", out)
	}
}
