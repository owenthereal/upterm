//go:build windows

package credential

import (
	"io/fs"

	"github.com/owenthereal/upterm/host/sessiondir"
)

// noFollow has no Windows flag; Load checks for a symlink before opening.
const noFollow = 0

// private defers to the directory: mode bits mean nothing on Windows, and the
// DACL secureDir sets on the profiles' directories, which their files
// inherit, is the boundary.
func private(fs.FileInfo) bool { return true }

// secureDir gives dir the DACL and integrity label of a session directory:
// protected, granting this user alone, inherited by the files created in it.
func secureDir(dir string) error { return sessiondir.SecureDir(dir) }
