//go:build darwin || dragonfly || freebsd || netbsd || openbsd

package tty

import (
	"os"

	"golang.org/x/sys/unix"
)

// fread is FREAD from <sys/fcntl.h>, which golang.org/x/sys doesn't name:
// given to TIOCFLUSH, it selects the input queue.
const fread = 1

// FlushInput drops what was typed at the terminal f and not yet read.
func FlushInput(f *os.File) error {
	return unix.IoctlSetPointerInt(int(f.Fd()), unix.TIOCFLUSH, fread)
}
