package tty

import (
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Interrupt does what Ctrl-C at the console does, and does not return. It
// sends a Ctrl-C event to the processes attached to this console. A process
// with no handler for it ends with STATUS_CONTROL_C_EXIT. One whose Ctrl-C
// is disabled exits a second later with that status itself.
func Interrupt() {
	_ = windows.GenerateConsoleCtrlEvent(windows.CTRL_C_EVENT, 0)
	time.Sleep(time.Second)
	// os.Exit takes an int, and Windows reads its low 32 bits as the
	// process's exit code; on 386 the NTSTATUS doesn't fit a positive int.
	status := uint32(windows.STATUS_CONTROL_C_EXIT)
	os.Exit(int(int32(status)))
}
