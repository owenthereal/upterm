package sessiondir

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLockFileExcludes(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file.lock")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	release, err := LockFile(ctx, path)
	require.NoError(t, err)
	defer release()
	info, err := os.Stat(path)
	require.NoError(t, err)
	if runtime.GOOS != "windows" {
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	}

	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	other, err := LockFile(short, path)
	if other != nil {
		other()
	}
	require.ErrorIs(t, err, context.DeadlineExceeded)

	next := make(chan error, 1)
	go func() {
		unlock, err := LockFile(ctx, path)
		if err == nil {
			unlock()
		}
		next <- err
	}()
	release()
	select {
	case err := <-next:
		require.NoError(t, err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_, err = os.Stat(path)
	require.NoError(t, err, "releasing a lock leaves its file")
}

func TestLockFileAcrossProcesses(t *testing.T) {
	if path := os.Getenv("UPTERM_TEST_FILE_LOCK"); path != "" {
		release, err := LockFile(context.Background(), path)
		require.NoError(t, err)
		defer release()
		_, err = fmt.Fprintln(os.Stdout, "locked")
		require.NoError(t, err)
		_, err = bufio.NewReader(os.Stdin).ReadString('\n')
		require.NoError(t, err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	path := filepath.Join(t.TempDir(), "file.lock")
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLockFileAcrossProcesses$")
	cmd.Env = append(os.Environ(), "UPTERM_TEST_FILE_LOCK="+path)
	out, err := cmd.StdoutPipe()
	require.NoError(t, err)
	in, err := cmd.StdinPipe()
	require.NoError(t, err)
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())
	defer func() { _ = cmd.Process.Kill() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	require.NoError(t, err)
	require.Equal(t, "locked\n", line)

	short, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	release, err := LockFile(short, path)
	if release != nil {
		release()
	}
	require.ErrorIs(t, err, context.DeadlineExceeded)
	_, err = fmt.Fprintln(in, "release")
	require.NoError(t, err)
	require.NoError(t, in.Close())
	require.NoError(t, cmd.Wait())
	release, err = LockFile(ctx, path)
	require.NoError(t, err)
	release()
}

func TestLockFileCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	release, err := LockFile(ctx, filepath.Join(t.TempDir(), "file.lock"))
	if release != nil {
		release()
	}
	require.ErrorIs(t, err, context.Canceled)
}
