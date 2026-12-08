//go:build windows

package credential_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/internal/heldfile"
	"golang.org/x/sys/windows"
)

// holdOpen opens path as another program might, without sharing delete
// access (os.Open asks Windows for read and write sharing only), and keeps it
// open until release is called or limit has passed, whichever comes first.
func holdOpen(t *testing.T, path string, limit time.Duration) (release func()) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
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

// heldCase is a change to one state file: a save that replaces it or a
// delete that removes it.
type heldCase struct {
	name string
	// setup saves the file and returns the store and the file's path.
	setup func(t *testing.T) (*credential.Store, string)
	// change replaces or removes the file.
	change func(*credential.Store) error
	// after is the file's content once changed: "" when it is removed.
	after string
}

func heldCases() []heldCase {
	return []heldCase{{
		name: "current",
		setup: func(t *testing.T) (*credential.Store, string) {
			root := t.TempDir()
			s := credential.New(root)
			if err := s.SetCurrent(service); err != nil {
				t.Fatal(err)
			}
			return s, filepath.Join(root, "cloud", "current")
		},
		change: func(s *credential.Store) error { return s.SetCurrent("https://other.example") },
		after:  "https://other.example\n",
	}, {
		name: "relay",
		setup: func(t *testing.T) (*credential.Store, string) {
			root := t.TempDir()
			s := credential.New(root)
			if err := s.SaveRelayTrust(service, relayTrust()); err != nil {
				t.Fatal(err)
			}
			return s, relayTrustPath(root, service)
		},
		change: func(s *credential.Store) error {
			next := relayTrust()
			next.Sequence = 4
			return s.SaveRelayTrust(service, next)
		},
		after: "{\"version\":1,\"service_url\":\"https://cloud.example\",\"host\":\"relay.example\",\"port\":22,\"sequence\":4}\n",
	}, {
		name: "delete",
		setup: func(t *testing.T) (*credential.Store, string) {
			root := t.TempDir()
			s := credential.New(root)
			if err := s.Save(service, profile()); err != nil {
				t.Fatal(err)
			}
			return s, profilePath(root, service)
		},
		change: func(s *credential.Store) error { return s.Delete(service) },
	}}
}

// requireEntries fails unless dir holds exactly the named entries.
func requireEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !slices.Equal(names, want) {
		t.Fatalf("%s holds %q, want %q", dir, names, want)
	}
}

// A save or delete waits out another program holding the file open for a
// moment, as ssh or a virus scan might, and then succeeds.
func TestStateChangesWaitForAFileHeldOpen(t *testing.T) {
	for _, tc := range heldCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, path := tc.setup(t)
			brief := heldfile.MaxWait / 8
			start := time.Now()
			holdOpen(t, path, brief)
			err := tc.change(s)
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("with the file held for %v: %v", brief, err)
			}
			if elapsed < brief {
				t.Fatalf("done after %v, before the %v hold ended: the hold did not stand in its way", elapsed, brief)
			}
			data, err := os.ReadFile(path)
			if tc.after == "" {
				if !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("file remains: %q, %v", data, err)
				}
				requireEntries(t, filepath.Dir(path))
				return
			}
			if err != nil || string(data) != tc.after {
				t.Fatalf("file = %q, %v; want %q", data, err, tc.after)
			}
			requireEntries(t, filepath.Dir(path), filepath.Base(path))
		})
	}
}

// Held past MaxWait, a save or delete gives up with the error Windows gave
// it, leaving the file as it was and no temporary file beside it.
func TestStateChangesGiveUpOnAFileHeldTooLong(t *testing.T) {
	for _, tc := range heldCases() {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, path := tc.setup(t)
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			release := holdOpen(t, path, 3*heldfile.MaxWait)
			err = tc.change(s)
			if !errors.Is(err, windows.ERROR_ACCESS_DENIED) && !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
				t.Fatalf("with the file held past %v: %v; want access denied or a sharing violation", heldfile.MaxWait, err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != string(original) {
				t.Fatalf("file = %q, %v; want it unchanged, %q", data, err, original)
			}
			requireEntries(t, filepath.Dir(path), filepath.Base(path))
			release()
		})
	}
}
