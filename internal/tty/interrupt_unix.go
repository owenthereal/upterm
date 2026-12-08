//go:build !windows

package tty

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// Interrupt does what Ctrl-C at a terminal does, and does not return. It
// sends SIGINT to this process's own group, which is its terminal's
// foreground group whenever it owns that terminal (see Owned). The group is
// named by 0, not by its negated number: a process running as PID 1 is in
// group 1, and kill(-1) would signal every process it may in its PID
// namespace. A process with no handler for SIGINT ends by it. One that
// started with SIGINT ignored exits a second later with 130, a shell's
// status for an interrupted command.
func Interrupt() {
	_ = unix.Kill(0, unix.SIGINT)
	time.Sleep(time.Second)
	os.Exit(130)
}
