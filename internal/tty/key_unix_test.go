//go:build !windows

package tty

import (
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	ptylib "github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"golang.org/x/term"
)

type readKeyResult struct {
	key  byte
	rest int
	err  error
}

// readKeyOn starts ReadKey on f, waits until it has put f in raw mode, and
// returns where its result arrives. Typing earlier could land before raw
// mode and be read as a line.
func readKeyOn(t *testing.T, f *os.File, modes *term.State) <-chan readKeyResult {
	t.Helper()
	got := make(chan readKeyResult, 1)
	go func() {
		key, rest, err := ReadKey(f)
		got <- readKeyResult{key, rest, err}
	}()
	require.Eventually(t, func() bool {
		now, err := term.GetState(int(f.Fd()))
		return err == nil && !reflect.DeepEqual(now, modes)
	}, 10*time.Second, 5*time.Millisecond, "ReadKey never put the terminal in raw mode")
	return got
}

func awaitKey(t *testing.T, got <-chan readKeyResult) readKeyResult {
	t.Helper()
	select {
	case r := <-got:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("ReadKey never returned")
		return readKeyResult{}
	}
}

// One read decides: a key needs no Enter, Ctrl-C is a byte rather than a
// signal, the rest of that read is counted and consumed, and the modes are
// as they were once ReadKey returns.
func TestReadKeyTakesOneReadInRawMode(t *testing.T) {
	for _, tc := range []struct {
		name, typed string
		key         byte
		rest        int
	}{
		{"a letter without Enter", "y", 'y', 0},
		{"Ctrl-C", "\x03", 0x03, 0},
		{"an arrow key", "\x1b[A", 0x1b, 2},
		{"a multi-byte character", "ſ", 0xc5, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ptmx, tty, err := ptylib.Open()
			require.NoError(t, err)
			defer func() { _ = ptmx.Close(); _ = tty.Close() }()
			modes, err := term.GetState(int(tty.Fd()))
			require.NoError(t, err)

			got := readKeyOn(t, tty, modes)
			_, err = ptmx.Write([]byte(tc.typed))
			require.NoError(t, err)
			r := awaitKey(t, got)
			require.NoError(t, r.err)
			require.Equal(t, tc.key, r.key)
			require.Equal(t, tc.rest, r.rest)

			after, err := term.GetState(int(tty.Fd()))
			require.NoError(t, err)
			require.Equal(t, modes, after, "ReadKey left the terminal's modes changed")
		})
	}
}

// What is typed after the read is left for whoever reads next.
func TestReadKeyLeavesWhatIsTypedAfterItsRead(t *testing.T) {
	ptmx, tty, err := ptylib.Open()
	require.NoError(t, err)
	defer func() { _ = ptmx.Close(); _ = tty.Close() }()
	modes, err := term.GetState(int(tty.Fd()))
	require.NoError(t, err)

	got := readKeyOn(t, tty, modes)
	_, err = ptmx.Write([]byte("y"))
	require.NoError(t, err)
	r := awaitKey(t, got)
	require.NoError(t, r.err)
	require.Equal(t, byte('y'), r.key)

	_, err = ptmx.Write([]byte("next\n"))
	require.NoError(t, err)
	buf := make([]byte, 64)
	n, err := tty.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "next\n", string(buf[:n]))
}

// A file that can't be put in raw mode is not read at all, and the error
// says that raw mode is what failed.
func TestReadKeyReadsNothingWithoutRawMode(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	defer func() { _ = r.Close(); _ = w.Close() }()
	_, err = w.Write([]byte("y\n"))
	require.NoError(t, err)

	_, _, err = ReadKey(r)
	require.True(t, errors.Is(err, ErrNoRawMode), "%v", err)

	buf := make([]byte, 64)
	n, err := r.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "y\n", string(buf[:n]))
}

// A terminal that goes away while ReadKey waits is an error, not a key.
func TestReadKeyFailsWhenTheTerminalCloses(t *testing.T) {
	ptmx, tty, err := ptylib.Open()
	require.NoError(t, err)
	defer func() { _ = tty.Close() }()
	modes, err := term.GetState(int(tty.Fd()))
	require.NoError(t, err)

	got := readKeyOn(t, tty, modes)
	require.NoError(t, ptmx.Close())
	r := awaitKey(t, got)
	require.Error(t, r.err)
}
