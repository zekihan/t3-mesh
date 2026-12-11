package state

// syncDir does nothing: Windows cannot flush a directory handle. NTFS journals
// the rename itself, so a crash leaves either the old or the new file.
func syncDir(string) error { return nil }
