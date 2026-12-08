//go:build !windows

package heldfile

// held is false: a POSIX rename or unlink does not care who has the file
// open, so a failure is never another program's hold.
func held(error) bool { return false }
