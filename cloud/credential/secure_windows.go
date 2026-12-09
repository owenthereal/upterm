//go:build windows

package credential

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/owenthereal/upterm/host/sessiondir"
	"golang.org/x/sys/windows"
)

// trustedOwner reports whether sid is trusted with this package's state, as
// its owner or as anyone its DACL grants: this process's user,
// Administrators or SYSTEM. Only an administrator can make an object owned by
// Administrators or SYSTEM, and an administrator can already read or replace
// this user's files.
func trustedOwner(sid *windows.SID) (bool, error) {
	if sid == nil {
		return false, nil
	}
	if sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid) {
		return true, nil
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false, err
	}
	return sid.Equals(user.User.Sid), nil
}

// privateHandle reports whether the object open as f is private, judged by
// the security of the object itself: see privateSecurity.
func privateHandle(f *os.File, _ fs.FileInfo, dir bool) (bool, error) {
	conn, err := f.SyscallConn()
	if err != nil {
		return false, err
	}
	var private bool
	var checkErr error
	if err := conn.Control(func(fd uintptr) { private, checkErr = privateSecurity(windows.Handle(fd), dir) }); err != nil {
		return false, err
	}
	return private, checkErr
}

// privateSecurity reports whether the object open as h is private: its owner
// is trusted, and it has a DACL whose every allow entry names a trusted
// principal, counting the entries only what it holds inherits. Deny entries
// are ignored, since they only take access away; any other kind of entry
// fails. A directory must also pass an allow entry on to the files created in
// it; otherwise Windows gives a new file the creating token's default DACL,
// which this package doesn't control. Security this user isn't allowed to
// read fails, as an object others can reach would.
func privateSecurity(h windows.Handle, dir bool) (bool, error) {
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	if trusted, err := trustedOwner(owner); err != nil || !trusted {
		return false, err
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		// No DACL at all.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if dacl == nil {
		// A null DACL, which grants everyone everything.
		return false, nil
	}
	passedOn := false
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false, err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return false, nil
		}
		if trusted, err := trustedOwner((*windows.SID)(unsafe.Pointer(&ace.SidStart))); err != nil || !trusted {
			return false, err
		}
		if ace.Header.AceFlags&windows.OBJECT_INHERIT_ACE != 0 {
			passedOn = true
		}
	}
	return !dir || passedOn, nil
}

// privateEntry looks name up in dir and applies privateHandle's rule to it,
// through one handle opened for inspection alone: it reads the object's
// attributes and security but none of its data, so a private file this user
// can't read is still found, and a file held open by others is no sharing
// conflict. A link or other reparse point is opened as itself, never
// followed, and anything but a regular file is refused whatever its security.
// An object this user isn't allowed to inspect fails the rule.
func privateEntry(dir *os.Root, name string) (looked fs.FileInfo, private bool, err error) {
	h, err := openRelative(dir, name, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES|windows.SYNCHRONIZE,
		windows.FILE_OPEN, windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, nil)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	f := os.NewFile(uintptr(h), name)
	defer func() { _ = f.Close() }()
	looked, err = f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !looked.Mode().IsRegular() {
		return looked, false, nil
	}
	private, err = privateHandle(f, looked, false)
	return looked, private, err
}

// openRelative opens or creates name in dir through dir's own handle, not by
// path, with NtCreateFile, never following a reparse point. sd, when not nil,
// is the security of what it creates. Like dir's own opens, it shares read,
// write and delete, and looks name up regardless of case. An error is a
// *fs.PathError naming name.
func openRelative(dir *os.Root, name string, access, disposition, options uint32, sd *windows.SECURITY_DESCRIPTOR) (windows.Handle, error) {
	d, err := dir.Open(".")
	if err != nil {
		return windows.InvalidHandle, err
	}
	defer func() { _ = d.Close() }()
	conn, err := d.SyscallConn()
	if err != nil {
		return windows.InvalidHandle, err
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return windows.InvalidHandle, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	h := windows.InvalidHandle
	var openErr error
	if err := conn.Control(func(fd uintptr) {
		attrs := windows.OBJECT_ATTRIBUTES{
			RootDirectory:      windows.Handle(fd),
			ObjectName:         objectName,
			Attributes:         windows.OBJ_DONT_REPARSE | windows.OBJ_CASE_INSENSITIVE,
			SecurityDescriptor: sd,
		}
		attrs.Length = uint32(unsafe.Sizeof(attrs))
		openErr = windows.NtCreateFile(&h, access, &attrs, &windows.IO_STATUS_BLOCK{}, nil,
			windows.FILE_ATTRIBUTE_NORMAL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
			disposition, options, 0, 0)
	}); err != nil {
		return windows.InvalidHandle, err
	}
	if openErr != nil {
		if status, ok := openErr.(windows.NTStatus); ok {
			openErr = status.Errno()
		}
		return windows.InvalidHandle, &fs.PathError{Op: "open", Path: name, Err: openErr}
	}
	return h, nil
}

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
