//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package tty

import (
	"testing"

	ptylib "github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// A line typed before FlushInput is gone, and the next read sees only what
// was typed after it.
func TestFlushInputDropsWhatWasTypedBefore(t *testing.T) {
	ptmx, tty, err := ptylib.Open()
	require.NoError(t, err)
	defer func() { _ = ptmx.Close(); _ = tty.Close() }()

	_, err = ptmx.Write([]byte("before\n"))
	require.NoError(t, err)
	// The kernel may hand the line to the terminal's input queue after the
	// write returns: wait until it is there, or the flush could pass for
	// one that dropped nothing.
	fds := []unix.PollFd{{Fd: int32(tty.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 5000)
	for err == unix.EINTR {
		n, err = unix.Poll(fds, 5000)
	}
	require.NoError(t, err)
	require.Equal(t, 1, n, "the typed line never reached the terminal's input queue")

	require.NoError(t, FlushInput(tty))

	_, err = ptmx.Write([]byte("after\n"))
	require.NoError(t, err)
	buf := make([]byte, 64)
	n, err = tty.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "after\n", string(buf[:n]))
}
