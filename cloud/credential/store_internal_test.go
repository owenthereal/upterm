package credential

import (
	"io"
	"os"
	"path/filepath"
	"testing"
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
