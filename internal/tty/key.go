package tty

import (
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/term"
)

// ErrNoRawMode is ReadKey's error when f could not be put in raw mode, so
// that nothing was read from it.
var ErrNoRawMode = errors.New("the terminal could not be put in raw mode")

// ReadKey reads one key from the terminal f, without waiting for Enter. It
// puts f in raw mode, in which Ctrl-C is the byte 0x03 rather than a
// signal, does one read, and restores f's modes before it returns. key is
// the read's first byte; rest counts the bytes that came with it in the same
// read, such as the tail of an arrow key's escape sequence, which are
// consumed and dropped. Whatever is typed after that read is left unread.
func ReadKey(f *os.File) (key byte, rest int, err error) {
	fd := int(f.Fd())
	modes, err := term.MakeRaw(fd)
	if err != nil {
		return 0, 0, fmt.Errorf("%w: %w", ErrNoRawMode, err)
	}
	defer func() {
		if restoreErr := term.Restore(fd, modes); restoreErr != nil && err == nil {
			err = restoreErr
		}
	}()
	buf := make([]byte, 4096)
	n, err := f.Read(buf)
	if n == 0 {
		if err == nil {
			err = io.EOF
		}
		return 0, 0, err
	}
	return buf[0], n - 1, nil
}
