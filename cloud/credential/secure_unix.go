//go:build !windows

package credential

import (
	"io/fs"
	"os"
	"syscall"
)

// noFollow makes opening the profile fail if it has become a symlink since
// it was checked.
const noFollow = syscall.O_NOFOLLOW

// private reports whether info is this user's own and grants nobody else any
// access: on a POSIX filesystem, owner and mode are the boundary.
func private(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && info.Mode().Perm()&0o077 == 0
}

// secureDir adds nothing here: the directory is 0700 and private checked it.
// See secure_windows.go.
func secureDir(string) error { return nil }
