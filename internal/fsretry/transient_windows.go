package fsretry

import (
	"errors"

	"golang.org/x/sys/windows"
)

// transient reports the errors Windows returns while another handle holds the
// file open.
func transient(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
