package logfile

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestRotate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "agent.log")

	file, err := Open(path, 10)
	if err != nil {
		t.Fatal(err)
	}

	for _, line := range []string{"aaaa\n", "bbbb\n", "cccc\n", "dddddddddddddd\n"} {
		_, err = file.Write([]byte(line))
		if err != nil {
			t.Fatal(err)
		}
	}

	err = file.Close()
	if err != nil {
		t.Fatal(err)
	}

	cur, _ := os.ReadFile(path)
	old, _ := os.ReadFile(path + ".1")

	if string(cur) != "dddddddddddddd\n" || string(old) != "cccc\n" {
		t.Fatalf("current %q, rotated %q", cur, old)
	}

	// Reopening appends and counts the existing size.
	file, err = Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}

	_, _ = file.Write([]byte("e\n"))
	_ = file.Close()

	cur, _ = os.ReadFile(path)
	if !strings.HasSuffix(string(cur), "dddddddddddddd\ne\n") {
		t.Fatalf("append: %q", cur)
	}

	_, err = file.Write([]byte("x"))
	if err == nil {
		t.Fatal("write after close accepted")
	}
}

func TestOpenModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no Unix permission bits")
	}

	dir := filepath.Join(t.TempDir(), "logs")
	path := filepath.Join(dir, "agent.log")

	file, err := Open(path, 100)
	if err != nil {
		t.Fatal(err)
	}

	_ = file.Close()

	for name, want := range map[string]os.FileMode{dir: 0o700, path: 0o600} {
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}

		if info.Mode().Perm() != want {
			t.Errorf("%s mode = %o, want %o", name, info.Mode().Perm(), want)
		}
	}
}
