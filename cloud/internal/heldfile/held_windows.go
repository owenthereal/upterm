//go:build windows

package heldfile

import (
	"errors"

	"golang.org/x/sys/windows"
)

// held reports whether err is how Windows refuses a rename or remove while
// another handle on the file, or on the file a rename would replace, does
// not share delete access: ERROR_ACCESS_DENIED or ERROR_SHARING_VIOLATION.
func held(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION)
}
