package command

import "golang.org/x/sys/unix"

// The termios requests, as golang.org/x/term names them for Linux.
const (
	ioctlReadTermios  = unix.TCGETS
	ioctlWriteTermios = unix.TCSETS
)
