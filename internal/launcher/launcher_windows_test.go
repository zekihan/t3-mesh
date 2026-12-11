package launcher

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func stagedMode(info os.FileInfo) bool { return info.Mode().IsRegular() }

func checkLinkTarget(t *testing.T, lay Layout, name, version string) {
	t.Helper()

	target, err := os.Readlink(filepath.Join(lay.Dir, name))
	mustNoErr(t, err)

	want, err := filepath.Abs(filepath.Join(lay.Dir, versionsDir, version))
	mustNoErr(t, err)

	if !strings.EqualFold(filepath.Clean(target), want) {
		t.Fatalf("target = %s, want %s", target, want)
	}
}

// A crash between moving the old junction aside and renaming the new one into
// place leaves only <name>.old; the link still resolves from it.
func TestLinkRecoversFromInterruptedSwap(t *testing.T) {
	lay := newLayout(t, "1", "2")
	mustNoErr(t, lay.SetCurrent("1"))

	path := filepath.Join(lay.Dir, linkCurrent)
	mustNoErr(t, os.Rename(path, path+oldLinkSuffix))

	cur, err := lay.Current()
	mustNoErr(t, err)
	wantLink(t, "current from .old", cur, "1")

	mustNoErr(t, lay.SetCurrent("2"))

	cur, err = lay.Current()
	mustNoErr(t, err)
	wantLink(t, "current after swap", cur, "2")

	_, err = os.Lstat(path + oldLinkSuffix)
	if !os.IsNotExist(err) {
		t.Fatalf(".old left behind: %v", err)
	}

	// Removing a junction leaves its target alone.
	_, err = os.Stat(lay.Binary("1"))
	mustNoErr(t, err)
}

func TestLinkRejectsForeignTarget(t *testing.T) {
	lay := newLayout(t, "1")
	outside := t.TempDir()

	mustNoErr(t, createJunction(filepath.Join(lay.Dir, linkCurrent), outside))

	_, err := lay.Current()
	if err == nil {
		t.Fatal("junction outside versions accepted")
	}
}
