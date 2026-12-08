//go:build windows

package heldfile

import (
	"os"
	"testing"

	"golang.org/x/sys/windows"
)

// A rename or remove refused because another handle holds the file is tried
// again; one refused for any other reason is not.
func TestRetryRunsAgainOnlyWhileWindowsSaysTheFileIsHeld(t *testing.T) {
	for _, tc := range []struct {
		err       error
		wantCalls int
	}{
		{&os.LinkError{Op: "renameat", Old: "a", New: "b", Err: windows.ERROR_ACCESS_DENIED}, 2},
		{&os.PathError{Op: "removeat", Path: "a", Err: windows.ERROR_SHARING_VIOLATION}, 2},
		{&os.PathError{Op: "removeat", Path: "a", Err: windows.ERROR_FILE_NOT_FOUND}, 1},
		{&os.LinkError{Op: "renameat", Old: "a", New: "b", Err: windows.ERROR_PATH_NOT_FOUND}, 1},
	} {
		calls := 0
		err := Retry(func() error {
			if calls++; calls == 1 {
				return tc.err
			}
			return nil
		})
		if calls != tc.wantCalls {
			t.Fatalf("%v: ran %d times, want %d", tc.err, calls, tc.wantCalls)
		}
		if want := map[int]error{1: tc.err, 2: nil}[tc.wantCalls]; err != want {
			t.Fatalf("%v: Retry = %v, want %v", tc.err, err, want)
		}
	}
}
