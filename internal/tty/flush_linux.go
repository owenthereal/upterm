package tty

import (
	"os"

	"golang.org/x/sys/unix"
)

// FlushInput drops what was typed at the terminal f and not yet read.
func FlushInput(f *os.File) error {
	return unix.IoctlSetInt(int(f.Fd()), unix.TCFLSH, unix.TCIFLUSH)
}
