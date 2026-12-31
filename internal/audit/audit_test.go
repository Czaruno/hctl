package audit

import (
	"path/filepath"
	"testing"
	"time"
)

func TestAuditRecordAndRead(t *testing.T) {
	p := filepath.Join(t.TempDir(), "audit.jsonl")
	t.Setenv("HCTL_AUDIT_PATH", p)
	t.Setenv("HCTL_AUDIT_SOURCE", "voice")

	Record("hctl", "lutron", []string{"light", "set", "office/ceiling", "20"}, 42*time.Millisecond, nil)
	Record("hctl", "serve", []string{"--llm-api-key", "supersecret"}, 10*time.Millisecond, nil)
	Record("hctl", "unifi", []string{"login", "--api-key", "unifi-secret", "--token=tok123"}, 10*time.Millisecond, nil)
	Record("hctl", "audit", []string{"--limit", "10"}, 5*time.Millisecond, nil) // skipped

	entries, err := ReadRecent(10, "", "")
	if err != nil {
		t.Fatalf("ReadRecent: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(entries), entries)
	}
	if entries[0].Source != "voice" || entries[0].Service != "lutron" || entries[0].Timestamp == "" {
		t.Errorf("unexpected entry 0: %+v", entries[0])
	}
	if entries[1].Args[1] != "<redacted>" {
		t.Errorf("expected redacted api key, got %+v", entries[1].Args)
	}
	if entries[2].Args[2] != "<redacted>" || entries[2].Args[3] != "--token=<redacted>" {
		t.Errorf("expected redacted unifi secrets, got %+v", entries[2].Args)
	}
}
