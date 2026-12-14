//go:build !windows

package launcher

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// BinaryName is the file name of the agent binary inside a version directory.
const BinaryName = "t3-mesh-agent"

// readLink returns the raw target of an install link.
func (lay Layout) readLink(name string) (string, error) {
	//nolint:wrapcheck // link adds context
	return os.Readlink(filepath.Join(lay.Dir, name))
}

// linkVersion returns the version a link target names: versions/<version>.
func (lay Layout) linkVersion(target string) (string, bool) {
	clean := filepath.Clean(target)
	if filepath.Dir(clean) != versionsDir {
		return "", false
	}

	return filepath.Base(clean), true
}

// swapLink atomically points the link name at versions/<version> by renaming a
// new symlink over it.
func (lay Layout) swapLink(name, version string) error {
	tmp := filepath.Join(lay.Dir, "."+name+".tmp")

	_ = os.Remove(tmp)

	err := os.Symlink(filepath.Join(versionsDir, version), tmp)
	if err != nil {
		return fmt.Errorf("launcher: create temp link: %w", err)
	}

	err = setSymlinkMode(tmp)
	if err != nil {
		_ = os.Remove(tmp)

		return fmt.Errorf("launcher: set temp link permissions: %w", err)
	}

	err = os.Rename(tmp, filepath.Join(lay.Dir, name))
	if err != nil {
		_ = os.Remove(tmp)

		return fmt.Errorf("launcher: swap link %s: %w", name, err)
	}

	return nil
}

// FixVersionModes makes existing owned version directories accessible to local users.
func (lay Layout) FixVersionModes() error {
	dir := filepath.Join(lay.Dir, versionsDir)

	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("launcher: list versions: %w", err)
	}

	var errs []error

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			errs = append(errs, err)

			continue
		}

		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || int(stat.Uid) != os.Geteuid() {
			continue
		}

		//nolint:gosec // login users run the agent CLI from version dirs
		err = os.Chmod(filepath.Join(dir, entry.Name()), dirMode)
		if err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
