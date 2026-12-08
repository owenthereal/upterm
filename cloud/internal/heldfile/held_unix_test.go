//go:build !windows

package heldfile

import (
	"errors"
	"os"
	"syscall"
	"testing"
)

// Off Windows a rename or remove that fails has not met another program's
// hold, so it is never tried again, whatever the error.
func TestRetryRunsOnceOffWindows(t *testing.T) {
	for _, want := range []error{
		&os.LinkError{Op: "rename", Old: "a", New: "b", Err: syscall.EACCES},
		&os.PathError{Op: "remove", Path: "a", Err: syscall.EBUSY},
	} {
		calls := 0
		err := Retry(func() error { calls++; return want })
		if !errors.Is(err, want) || calls != 1 {
			t.Fatalf("Retry = %v after %d calls; want %v after 1", err, calls, want)
		}
	}
}
