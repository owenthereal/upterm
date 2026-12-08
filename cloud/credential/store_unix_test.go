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
