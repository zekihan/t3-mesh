package fsretry

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A reader holding the target open must not make an atomic replace fail.
func TestRenameOverOpenFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "cache.json")
	tmp := filepath.Join(dir, "cache.tmp")

	for path, data := range map[string]string{target: "old", tmp: "new"} {
		err := os.WriteFile(path, []byte(data), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	reader, err := os.Open(target)
	if err != nil {
		t.Fatal(err)
	}

	go func() {
		<-time.After(100 * time.Millisecond)

		_ = reader.Close()
	}()

	err = Rename(tmp, target)
	if err != nil {
		t.Fatal(err)
	}

	data, err := ReadFile(target)
	if err != nil || string(data) != "new" {
		t.Fatalf("read %q, %v", data, err)
	}
}

func TestMissingFileFailsAtOnce(t *testing.T) {
	start := time.Now()

	_, err := ReadFile(filepath.Join(t.TempDir(), "missing"))
	if !os.IsNotExist(err) {
		t.Fatalf("err = %v", err)
	}

	if time.Since(start) > time.Second {
		t.Fatal("a missing file was retried")
	}
}
