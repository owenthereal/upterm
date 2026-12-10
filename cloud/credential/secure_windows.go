//go:build windows

package credential

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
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
// write and delete, and looks name up regardless of case. Only the open or
// create itself fails with a *fs.PathError naming name; an error reaching
// dir's own handle is returned as it is.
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

// The mandatory label pieces x/sys/windows doesn't export: the ACE type, the
// policy bit denying read-up, and Medium, the level of a normal prompt.
const (
	labelACEType    = 0x11
	noReadUp        = 0x2
	mediumIntegrity = 0x2000
)

// passesLabel reports whether the label every file created in the directory
// open as dir ends up with keeps processes below Medium from reading it. A
// new file inherits each label entry the directory passes on to files, and
// Windows enforces only one of them, so the directory must pass on at least
// one, and every one it passes on must be at Medium or above and deny
// read-up. A directory that passes on none leaves a new file the implicit
// Medium label, which denies write-up alone. A process below Medium can't
// set a label at Medium, so every directory passes for it.
func passesLabel(dir *os.File) (bool, error) {
	level, err := sessiondir.ProcessIntegrityLevel()
	if err != nil {
		return false, err
	}
	if level < mediumIntegrity {
		return true, nil
	}
	conn, err := dir.SyscallConn()
	if err != nil {
		return false, err
	}
	var sd *windows.SECURITY_DESCRIPTOR
	var readErr error
	if err := conn.Control(func(fd uintptr) {
		sd, readErr = windows.GetSecurityInfo(windows.Handle(fd), windows.SE_FILE_OBJECT, windows.LABEL_SECURITY_INFORMATION)
	}); err != nil {
		return false, err
	}
	if readErr != nil {
		return false, readErr
	}
	sacl, _, err := sd.SACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		// No label at all.
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if sacl == nil {
		return false, nil
	}
	passedOn := false
	for i := range uint32(sacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(sacl, i, &ace); err != nil {
			return false, err
		}
		if ace.Header.AceType != labelACEType || ace.Header.AceFlags&windows.OBJECT_INHERIT_ACE == 0 {
			// Not a label, or not one a file inherits.
			continue
		}
		labelled, ok := sessiondir.IntegrityLevelOf((*windows.SID)(unsafe.Pointer(&ace.SidStart)))
		if !ok || labelled < mediumIntegrity || ace.Mask&noReadUp == 0 {
			return false, nil
		}
		passedOn = true
	}
	return passedOn, nil
}

// creatorTrusted reports whether Windows gives what this process creates an
// owner trusted with this package's state. That owner is the process token's
// default owner, TokenOwner, whatever the parent directory says.
func creatorTrusted() (bool, error) {
	// []uint64 rather than []byte keeps the TOKEN_OWNER at the buffer's start,
	// which holds a pointer, aligned for checkptr, as tokenIntegrityRID in
	// host/sessiondir explains.
	buf := make([]uint64, 16)
	var n uint32
	token := windows.GetCurrentProcessToken()
	for {
		err := windows.GetTokenInformation(token, windows.TokenOwner, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8), &n)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || int(n) <= len(buf)*8 {
			return false, fmt.Errorf("read the token's default owner: %w", err)
		}
		buf = make([]uint64, (int(n)+7)/8)
	}
	return trustedOwner(*(**windows.SID)(unsafe.Pointer(&buf[0])))
}

// cloudDirSecurity is the security of a directory this package creates: a
// protected DACL granting this user alone, passed on to the files and folders
// in it, and a mandatory label denying read-up, write-up and execute-up,
// passed on the same way. The label is at this process's integrity level, but
// no higher than Medium, so a login saved from an elevated prompt is still
// this user's from a normal one.
func cloudDirSecurity() (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("current user: %w", err)
	}
	level, err := sessiondir.ProcessIntegrityLevel()
	if err != nil {
		return nil, err
	}
	level = min(level, mediumIntegrity)
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;OICI;GA;;;%s)S:(ML;OICI;NRNWNX;;;S-1-16-%d)", user.User.Sid, level))
	if err != nil {
		return nil, fmt.Errorf("build the security of a new directory: %w", err)
	}
	sacl, _, err := sd.SACL()
	if err != nil {
		return nil, fmt.Errorf("integrity label S-1-16-%d has no SACL: %w", level, err)
	}
	if sacl == nil {
		// A present but empty SACL would create the directory with no label.
		return nil, fmt.Errorf("integrity label S-1-16-%d parsed to an empty SACL", level)
	}
	return sd, nil
}

// mkdirPrivate creates name in parent, through parent's handle, with
// cloudDirSecurity in the create itself, so the directory is never anything
// but private and there is nothing half-made to remove. An existing name is an
// error satisfying fs.ErrExist.
func mkdirPrivate(parent *os.Root, name string) error {
	sd, err := cloudDirSecurity()
	if err != nil {
		return err
	}
	h, err := openRelative(parent, name, windows.SYNCHRONIZE|windows.FILE_LIST_DIRECTORY, windows.FILE_CREATE,
		windows.FILE_DIRECTORY_FILE|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_OPEN_REPARSE_POINT, sd)
	if err != nil {
		// openRelative reports the create as an open; it is a mkdir. An
		// error reaching parent's handle names something else, and stays.
		if e, ok := err.(*fs.PathError); ok && e.Path == name {
			return &fs.PathError{Op: "mkdir", Path: name, Err: e.Err}
		}
		return err
	}
	_ = windows.CloseHandle(h)
	return nil
}
