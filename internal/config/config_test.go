package config

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestSaveLoadOptionalAndCorrupt(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HCTL_CONFIG_DIR", dir)

	type sample struct {
		Name string `json:"name"`
	}
	var s sample
	if err := LoadOptional("sample", &s); err != nil || s.Name != "" {
		t.Fatalf("missing file: err=%v val=%+v", err, s)
	}

	if err := Save("sample", sample{Name: "home"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := LoadOptional("sample", &s); err != nil || s.Name != "home" {
		t.Fatalf("LoadOptional after save: err=%v val=%+v", err, s)
	}

	// Corrupt JSON must return an error instead of silently looking missing.
	if err := os.WriteFile(filepath.Join(dir, "sample.json"), []byte("{corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := LoadOptional("sample", &s); err == nil {
		t.Fatalf("expected corrupt JSON error")
	}
}

func TestWithLockSerializes(t *testing.T) {
	t.Setenv("HCTL_CONFIG_DIR", t.TempDir())
	counter := 0
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := WithLock("test", func() error {
				counter++
				return nil
			}); err != nil {
				t.Errorf("WithLock: %v", err)
			}
		}()
	}
	wg.Wait()
	if counter != 8 {
		t.Fatalf("expected 8, got %d", counter)
	}
}

func TestAvahiHelpers(t *testing.T) {
	if got := UnescapeAvahi(`Living\032Room\032TV`); got != "Living Room TV" {
		t.Fatalf("UnescapeAvahi = %q", got)
	}
	txt := `"fn=Pool East" "md=WiiM Pro"`
	if got := ExtractAvahiTXT(txt, "fn"); got != "Pool East" {
		t.Fatalf("ExtractAvahiTXT(fn) = %q", got)
	}
}
