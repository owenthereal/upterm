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

// privateEntry looks name up in dir, without following a link or opening it
// for its data, and applies privateHandle's rule to what it found. An Lstat
// here never opens the file.
func privateEntry(dir *os.Root, name string) (looked fs.FileInfo, private bool, err error) {
	looked, err = dir.Lstat(name)
	if err != nil {
		return nil, false, err
	}
	private, _ = privateHandle(nil, looked, false)
	return looked, private, nil
}

// mkdirPrivate creates name in parent 0700: private from the start.
func mkdirPrivate(parent *os.Root, name string) error { return parent.Mkdir(name, 0o700) }

// passesLabel accepts every directory: there are no integrity labels here.
// See secure_windows.go.
func passesLabel(*os.File) (bool, error) { return true, nil }

// creatorTrusted is true: what this process creates is owned by its
// effective uid, the owner privateHandle wants.
func creatorTrusted() (bool, error) { return true, nil }
