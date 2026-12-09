//go:build !windows

package credential

import (
	"io/fs"
	"os"
	"syscall"
)

// privateHandle reports whether the object open as f, whose Stat is info, is
// this user's own and grants nobody else any access: on a POSIX filesystem,
// owner and mode are the boundary, and info holds both.
func privateHandle(_ *os.File, info fs.FileInfo, _ bool) (bool, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid() && info.Mode().Perm()&0o077 == 0, nil
}

// privateEntry is privateHandle's rule for name in dir, applied to looked, its
// Lstat, without opening it.
func privateEntry(_ *os.Root, _ string, looked fs.FileInfo) (bool, error) {
	return privateHandle(nil, looked, false)
}

// mkdirPrivate creates name in parent 0700: private from the start.
func mkdirPrivate(parent *os.Root, name string) error { return parent.Mkdir(name, 0o700) }

// passesLabel accepts every directory: there are no integrity labels here.
// See secure_windows.go.
func passesLabel(*os.File) (bool, error) { return true, nil }

// creatorTrusted is true: what this process creates is owned by its
// effective uid, the owner privateHandle wants.
func creatorTrusted() (bool, error) { return true, nil }
