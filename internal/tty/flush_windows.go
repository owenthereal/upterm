package tty

import (
	"os"

	"golang.org/x/sys/windows"
)

// FlushInput drops what was typed at the console f and not yet read.
func FlushInput(f *os.File) error {
	return windows.FlushConsoleInputBuffer(windows.Handle(f.Fd()))
}
