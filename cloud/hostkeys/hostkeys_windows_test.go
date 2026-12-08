//go:build windows

package hostkeys_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/hostkeys"
	"github.com/owenthereal/upterm/cloud/internal/heldfile"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

// holdOpen opens file as ssh or another reader might, without sharing delete
// access (os.Open asks Windows for read and write sharing only), and keeps it
// open until release is called or limit has passed, whichever comes first.
func holdOpen(t *testing.T, file string, limit time.Duration) (release func()) {
	t.Helper()
	f, err := os.Open(file)
	require.NoError(t, err)
	stop, closed := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(closed)
		select {
		case <-stop:
		case <-time.After(limit):
		}
		_ = f.Close()
	}()
	var once sync.Once
	release = func() {
		once.Do(func() { close(stop) })
		<-closed
	}
	t.Cleanup(release)
	return release
}

// holdNewFile watches dir until a file whose name matches appears, and opens
// it as a virus scan of a new file might, without sharing delete access, for
// hold. The returned wait stops the watch and reports when the file was let
// go, or false if none appeared.
func holdNewFile(t *testing.T, dir string, match func(name string) bool, hold time.Duration) (wait func() (time.Time, bool)) {
	t.Helper()
	stop := make(chan struct{})
	released := make(chan time.Time, 1)
	go func() {
		defer close(released)
		for {
			select {
			case <-stop:
				return
			default:
			}
			entries, _ := os.ReadDir(dir)
			for _, entry := range entries {
				if !match(entry.Name()) {
					continue
				}
				f, err := os.Open(filepath.Join(dir, entry.Name()))
				if err != nil {
					continue
				}
				time.Sleep(hold)
				released <- time.Now()
				_ = f.Close()
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	var once sync.Once
	wait = func() (time.Time, bool) {
		once.Do(func() { close(stop) })
		at, ok := <-released
		return at, ok
	}
	t.Cleanup(func() { _, _ = wait() })
	return wait
}

func lockedSync(t *testing.T, file string, a hostkeys.Address, sequence uint64, keys ...ssh.PublicKey) (bool, error) {
	t.Helper()
	release, err := hostkeys.Lock(context.Background(), file)
	require.NoError(t, err)
	defer release()
	return hostkeys.Sync(file, service, a, sequence, keys)
}

func entryNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// Sync waits out a reader holding known_hosts open for a moment, and then
// replaces it.
func TestSyncWaitsForKnownHostsHeldOpen(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "known_hosts")
	a := hostkeys.Address{Host: "relay.example", Port: 22}
	next := key(t)
	require.True(t, syncKeys(t, file, a, 1, key(t)))
	brief := heldfile.MaxWait / 8
	start := time.Now()
	holdOpen(t, file, brief)
	changed, err := lockedSync(t, file, a, 2, next)
	elapsed := time.Since(start)
	require.NoError(t, err, "with known_hosts held for %v", brief)
	require.True(t, changed)
	require.True(t, elapsed >= brief, "done after %v, before the %v hold ended: the hold did not stand in its way", elapsed, brief)
	require.Equal(t, line(a.Host, next, "upterm "+service+" 2"), read(t, file))
	require.Equal(t, []string{"known_hosts", "known_hosts.upterm.lock"}, entryNames(t, filepath.Dir(file)))
}

// Held past MaxWait, Sync gives up with the error Windows gave it, leaving
// known_hosts as it was and no temporary file beside it.
func TestSyncGivesUpOnKnownHostsHeldTooLong(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "known_hosts")
	a := hostkeys.Address{Host: "relay.example", Port: 22}
	require.True(t, syncKeys(t, file, a, 1, key(t)))
	original := read(t, file)
	release := holdOpen(t, file, 3*heldfile.MaxWait)
	changed, err := lockedSync(t, file, a, 2, key(t))
	require.False(t, changed)
	require.True(t, errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION),
		"with known_hosts held past %v: %v; want access denied or a sharing violation", heldfile.MaxWait, err)
	require.Equal(t, original, read(t, file))
	require.Equal(t, []string{"known_hosts", "known_hosts.upterm.lock"}, entryNames(t, filepath.Dir(file)))
	release()
}

// A Sync that gives up also waits out a program holding its temporary file,
// as a virus scan of the new file might, and then removes it.
func TestFailedSyncRemovesATemporaryFileHeldOpen(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	a := hostkeys.Address{Host: "relay.example", Port: 22}
	require.True(t, syncKeys(t, file, a, 1, key(t)))
	original := read(t, file)
	// known_hosts held past MaxWait makes Sync give up. Its temporary file,
	// held from its creation until well after that, is in the way of the
	// clean-up that follows.
	release := holdOpen(t, file, 3*heldfile.MaxWait)
	wait := holdNewFile(t, filepath.Dir(file), func(name string) bool { return strings.HasPrefix(name, ".known_hosts-upterm-") }, heldfile.MaxWait*3/2)
	changed, err := lockedSync(t, file, a, 2, key(t))
	done := time.Now()
	require.False(t, changed)
	require.True(t, errors.Is(err, windows.ERROR_ACCESS_DENIED) || errors.Is(err, windows.ERROR_SHARING_VIOLATION),
		"with known_hosts held past %v: %v; want access denied or a sharing violation", heldfile.MaxWait, err)
	releasedAt, held := wait()
	require.True(t, held, "Sync's temporary file never appeared")
	require.False(t, done.Before(releasedAt), "Sync returned %v before its temporary file was let go", releasedAt.Sub(done))
	require.Equal(t, original, read(t, file))
	require.Equal(t, []string{"known_hosts", "known_hosts.upterm.lock"}, entryNames(t, filepath.Dir(file)))
	release()
}
