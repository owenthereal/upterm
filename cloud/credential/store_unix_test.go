//go:build !windows

package credential_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/owenthereal/upterm/cloud/credential"
)

// A save that fails names the file by its full path, so a person can find it,
// and still carries the system's reason.
func TestSaveErrorNamesTheFullPath(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	root := t.TempDir()
	s := credential.New(root)
	if err := s.Save(service, login()); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(loginPath(root, service))
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

	next := login()
	next.Credential = "utc1_other-bearer"
	err := s.Save(service, next)
	if err == nil {
		t.Fatal("Save into a read-only directory succeeded")
	}
	if !strings.Contains(err.Error(), dir+string(filepath.Separator)) {
		t.Fatalf("Save = %v; want it to name a file in %s", err, dir)
	}
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("Save = %v; want a permission error", err)
	}
}

// A package directory this user can't open is refused as insecure, as one
// another user owns would be, and nothing in it is read, replaced or removed.
func TestStateRefusesADirectoryItCannotOpen(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	for _, target := range []string{"logins", "cloud"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			s := credential.New(root)
			if err := s.Save(service, login()); err != nil {
				t.Fatal(err)
			}
			path := loginPath(root, service)
			dir := map[string]string{"logins": filepath.Dir(path), "cloud": filepath.Join(root, "cloud")}[target]
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// Write and search, but no read: the directory can't be opened.
			if err := os.Chmod(dir, 0o300); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })

			next := login()
			next.LoginID = otherID
			want := credential.ErrInsecure.Error() + ": " + dir
			for _, op := range []struct {
				name string
				run  func() error
			}{
				{"Load", func() error { _, err := s.Load(service); return err }},
				{"Save", func() error { return s.Save(service, next) }},
				{"Delete", func() error { return s.Delete(service) }},
			} {
				if err := op.run(); !errors.Is(err, credential.ErrInsecure) || err.Error() != want {
					t.Errorf("%s = %v; want %q", op.name, err, want)
				}
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != string(original) {
				t.Fatalf("login = %q, %v; want it unchanged, %q", data, err, original)
			}
		})
	}
}

// A login only this user may write, but not read, is still replaced by a
// save and removed by a delete: neither needs to read it.
func TestSaveAndDeleteHandleAnUnreadablePrivateLogin(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses file permissions")
	}
	root := t.TempDir()
	s := credential.New(root)
	if err := s.Save(service, login()); err != nil {
		t.Fatal(err)
	}
	path := loginPath(root, service)
	if err := os.Chmod(path, 0o200); err != nil {
		t.Fatal(err)
	}
	next := login()
	next.LoginID = otherID
	if err := s.Save(service, next); err != nil {
		t.Fatalf("Save over a login this user can't read: %v", err)
	}
	if got, err := s.Load(service); err != nil || got != next {
		t.Fatalf("Load = %+v, %v; want %+v", got, err, next)
	}

	if err := os.Chmod(path, 0o200); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(service); err != nil {
		t.Fatalf("Delete of a login this user can't read: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the login remains: %v", err)
	}
}

// A state file other users can reach is refused as insecure whatever it
// holds: its content is never judged, so it is not reported as invalid, and
// the lock does not look past it.
func TestAnInsecureFileIsRefusedBeforeItsContentIsJudged(t *testing.T) {
	for name, content := range map[string]string{
		"malformed": "not valid",
		"oversized": strings.Repeat("x", 64*1024+1),
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			s := credential.New(root)
			if err := s.SetCurrent(service); err != nil {
				t.Fatal(err)
			}
			if err := s.SaveRelayTrust(service, relayTrust()); err != nil {
				t.Fatal(err)
			}
			if err := s.Save(service, login()); err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{
				filepath.Join(root, "cloud", "current"),
				relayTrustPath(root, service),
				loginPath(root, service),
			} {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(path, 0o644); err != nil {
					t.Fatal(err)
				}
			}

			if _, err := s.Current(); !errors.Is(err, credential.ErrInsecure) || errors.Is(err, credential.ErrInvalidCurrent) {
				t.Errorf("Current = %v; want ErrInsecure, not ErrInvalidCurrent", err)
			}
			if _, err := s.LoadRelayTrust(service); !errors.Is(err, credential.ErrInsecure) || errors.Is(err, credential.ErrInvalidRelayTrust) {
				t.Errorf("LoadRelayTrust = %v; want ErrInsecure, not ErrInvalidRelayTrust", err)
			}
			if _, err := s.Load(service); !errors.Is(err, credential.ErrInsecure) || errors.Is(err, credential.ErrInvalidLogin) {
				t.Errorf("Load = %v; want ErrInsecure, not ErrInvalidLogin", err)
			}
			release, err := s.LockCurrent(t.Context())
			if err == nil {
				release()
			}
			if !errors.Is(err, credential.ErrInsecure) {
				t.Errorf("LockCurrent = %v; want ErrInsecure", err)
			}
		})
	}
}
