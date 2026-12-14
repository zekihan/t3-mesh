package launcher

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf16"

	"golang.org/x/sys/windows"

	"github.com/zekihan/t3-mesh/internal/fsretry"
)

// BinaryName is the file name of the agent binary inside a version directory.
const BinaryName = "t3-mesh-agent.exe"

// Install links are directory junctions: unlike symlinks they need no privilege,
// and the service's image path resolves through them. A directory cannot be
// renamed over another, so swapLink moves the old link aside first; readLink
// finds it there if a crash came between the two renames.
const oldLinkSuffix = ".old"

func (lay Layout) readLink(name string) (string, error) {
	path := filepath.Join(lay.Dir, name)

	target, err := os.Readlink(path)
	if errors.Is(err, os.ErrNotExist) {
		target, err = os.Readlink(path + oldLinkSuffix)
		if err != nil {
			return "", fmt.Errorf("%w: %s", os.ErrNotExist, path)
		}
	}

	//nolint:wrapcheck // link adds context
	return target, err
}

// linkVersion returns the version an absolute junction target names:
// <install dir>\versions\<version>.
func (lay Layout) linkVersion(target string) (string, bool) {
	clean := filepath.Clean(target)

	want, err := filepath.Abs(filepath.Join(lay.Dir, versionsDir))
	if err != nil {
		return "", false
	}

	dir := filepath.Dir(clean)
	if !strings.EqualFold(dir, want) {
		a, errA := os.Stat(dir)
		b, errB := os.Stat(want)

		if errA != nil || errB != nil || !os.SameFile(a, b) {
			return "", false
		}
	}

	return filepath.Base(clean), true
}

// swapLink points the junction name at versions\<version>.
func (lay Layout) swapLink(name, version string) error {
	dir, err := filepath.Abs(lay.Dir)
	if err != nil {
		return fmt.Errorf("launcher: resolve install dir: %w", err)
	}

	tmp := filepath.Join(dir, "."+name+".tmp")
	dst := filepath.Join(dir, name)
	old := dst + oldLinkSuffix

	_ = os.Remove(tmp)

	err = createJunction(tmp, filepath.Join(dir, versionsDir, version))
	if err != nil {
		return fmt.Errorf("launcher: create temp link: %w", err)
	}

	_ = os.Remove(old)

	err = fsretry.Rename(dst, old)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = os.Remove(tmp)

		return fmt.Errorf("launcher: move link %s aside: %w", name, err)
	}

	err = fsretry.Rename(tmp, dst)
	if err != nil {
		restoreErr := fsretry.Rename(old, dst)
		_ = os.Remove(tmp)

		if restoreErr != nil && !errors.Is(restoreErr, os.ErrNotExist) {
			// The old link stays reachable at .old for readLink.
			err = errors.Join(err, restoreErr)
		}

		return fmt.Errorf("launcher: swap link %s: %w", name, err)
	}

	// Remove deletes the junction itself, never its target.
	_ = os.Remove(old)

	return nil
}

// createJunction makes link a directory junction to the absolute path target.
func createJunction(link, target string) error {
	err := os.Mkdir(link, dirMode) //nolint:gosec // Windows ignores the mode; ACLs are inherited
	if err != nil {
		return fmt.Errorf("create %s: %w", link, err)
	}

	path, err := windows.UTF16PtrFromString(link)
	if err != nil {
		_ = os.Remove(link)

		return fmt.Errorf("encode %s: %w", link, err)
	}

	handle, err := windows.CreateFile(
		path,
		windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	if err != nil {
		_ = os.Remove(link)

		return fmt.Errorf("open %s: %w", link, err)
	}

	buf := junctionData(target)

	var returned uint32

	err = windows.DeviceIoControl(
		handle,
		windows.FSCTL_SET_REPARSE_POINT,
		&buf[0],
		uint32(len(buf)), //nolint:gosec // bounded by the path length
		nil,
		0,
		&returned,
		nil,
	)
	closeErr := windows.CloseHandle(handle)

	err = errors.Join(err, closeErr)
	if err != nil {
		_ = os.Remove(link)

		return fmt.Errorf("set junction %s: %w", link, err)
	}

	return nil
}

// junctionData builds a REPARSE_DATA_BUFFER for a mount point: the tag, the data
// length, then the MountPointReparseBuffer with the NT substitute name and the
// print name, each NUL-terminated.
func junctionData(target string) []byte {
	const (
		header   = 8 // ReparseTag, ReparseDataLength, Reserved
		offsets  = 8 // substitute and print name offsets and lengths
		charSize = 2 // bytes per UTF-16 code unit
	)

	sub := utf16.Encode([]rune(`\??\` + target))
	printName := utf16.Encode([]rune(target))

	names := make([]uint16, 0, len(sub)+len(printName)+charSize)
	names = append(names, sub...)
	names = append(names, 0)
	names = append(names, printName...)
	names = append(names, 0)

	dataLen := offsets + charSize*len(names)
	buf := make([]byte, header+dataLen)
	le := binary.LittleEndian

	// Install paths are far shorter than the 16 KiB reparse buffer limit, so
	// every length fits in a uint16.
	le.PutUint32(buf[0:], windows.IO_REPARSE_TAG_MOUNT_POINT)
	le.PutUint16(buf[4:], uint16(dataLen))                  //nolint:gosec // see above
	le.PutUint16(buf[10:], uint16(charSize*len(sub)))       //nolint:gosec // see above
	le.PutUint16(buf[12:], uint16(charSize*(len(sub)+1)))   //nolint:gosec // see above
	le.PutUint16(buf[14:], uint16(charSize*len(printName))) //nolint:gosec // see above

	for i, c := range names {
		le.PutUint16(buf[header+offsets+charSize*i:], c)
	}

	return buf
}

// FixVersionModes is a no-op: access is controlled by the install directory's ACL.
func (lay Layout) FixVersionModes() error { return nil }
