//go:build windows

package credential

import (
	"io/fs"
	"os"
	"path/filepath"

	"github.com/owenthereal/upterm/host/sessiondir"
)

// privateHandle defers to the directory: mode bits mean nothing on Windows,
// and the DACL mkdirPrivate sets on this package's directories, which their
// files inherit, is the boundary.
func privateHandle(*os.File, fs.FileInfo, bool) (bool, error) { return true, nil }

// privateEntry defers to the directory, as privateHandle does.
func privateEntry(*os.Root, string, fs.FileInfo) (bool, error) { return true, nil }

// passesLabel accepts every directory: the label mkdirPrivate sets is the one
// the directory's files inherit.
func passesLabel(*os.File) (bool, error) { return true, nil }

// creatorTrusted accepts the owner Windows gives what this process creates.
func creatorTrusted() (bool, error) { return true, nil }

// mkdirPrivate creates name in parent and gives it the DACL and integrity
// label of a session directory: protected, granting this user alone,
// inherited by the files created in it. A directory it created and could not
// secure is removed rather than left looking usable.
func mkdirPrivate(parent *os.Root, name string) error {
	if err := parent.Mkdir(name, 0o700); err != nil {
		return err
	}
	if err := sessiondir.SecureDir(filepath.Join(parent.Name(), name)); err != nil {
		_ = parent.Remove(name)
		return err
	}
	return nil
}
