//go:build windows

package hostkeys_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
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
