package credential

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A save replaces, and a clear removes, a state file this package is reading,
// without waiting for the reader, which keeps the file it opened whole.
func TestStateChangesDoNotWaitForThisPackagesReaders(t *testing.T) {
	const service, other = "https://cloud.example", "https://other.example"
	for _, tc := range []struct {
		name   string
		change func(*Store) error
		want   string
	}{
		{"save", func(s *Store) error { return s.SetCurrent(other) }, other},
		{"clear", func(s *Store) error { return s.ClearCurrent(service) }, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(t.TempDir())
			if err := s.SetCurrent(service); err != nil {
				t.Fatal(err)
			}
			path, err := s.cloudPath("current")
			if err != nil {
				t.Fatal(err)
			}
			root, err := os.OpenRoot(filepath.Dir(path))
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = root.Close() }()
			f, _, err := openFile(root, path)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()

			if err := tc.change(s); err != nil {
				t.Fatalf("with the file open for reading: %v", err)
			}
			if got, err := s.Current(); err != nil || got != tc.want {
				t.Fatalf("Current = %q, %v; want %q", got, err, tc.want)
			}
			if data, err := io.ReadAll(f); err != nil || string(data) != service+"\n" {
				t.Fatalf("the reader read %q, %v; want the file it opened, %q", data, err, service+"\n")
			}
		})
	}
}

// A directory is checked as the one its name was looked up as: one opened in
// its place is refused, whatever its own permissions. Both directories are
// ones the store made, so either would pass the privacy rule by itself.
func TestAnOpenedDirectoryMustBeTheOneLookedUp(t *testing.T) {
	const service = "https://cloud.example"
	p := Login{
		Version:             LoginVersion,
		ServiceURL:          service,
		AccountID:           "11111111-1111-4111-8111-111111111111",
		Username:            "owner",
		LoginID:             "66666666-6666-4666-8666-666666666666",
		Credential:          "utc1_sentinel-bearer",
		CredentialExpiresAt: time.Date(2026, 11, 22, 13, 0, 0, 0, time.UTC),
	}
	var dirs []string
	for _, s := range []*Store{New(t.TempDir()), New(t.TempDir())} {
		if err := s.Save(service, p); err != nil {
			t.Fatal(err)
		}
		path, err := s.Path(service)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, filepath.Dir(path))
	}
	a, b := dirs[0], dirs[1]
	looked, err := os.Lstat(a)
	if err != nil {
		t.Fatal(err)
	}

	rb, err := os.OpenRoot(b)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rb.Close() }()
	if err := checkOpenedDir(a, looked, rb); !errors.Is(err, ErrInsecure) || err.Error() != ErrInsecure.Error()+": "+a {
		t.Fatalf("checking %s, opened in place of %s = %v; want ErrInsecure naming %s", b, a, err, a)
	}

	ra, err := os.OpenRoot(a)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ra.Close() }()
	if err := checkOpenedDir(a, looked, ra); err != nil {
		t.Fatalf("checking %s, opened as itself = %v", a, err)
	}
}
