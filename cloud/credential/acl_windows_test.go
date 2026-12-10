//go:build windows

package credential_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"github.com/owenthereal/upterm/cloud/credential"
	"golang.org/x/sys/windows"
)

// privateDACL grants this user alone what this package's own directories
// grant it. Tests restore it to whatever they narrowed, so the object can be
// read and removed afterwards.
const privateDACL = "D:P(A;OICI;FA;;;%U%)"

// userSID is this process's user.
func userSID(t *testing.T) *windows.SID {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatalf("reading this process's user: %v", err)
	}
	return user.User.Sid
}

// wellKnown is the well-known SID k, such as Guests.
func wellKnown(t *testing.T, k windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(k)
	if err != nil {
		t.Fatalf("creating well-known SID %d: %v", k, err)
	}
	return sid
}

// descriptor parses sddl, in which "%U%" stands for this process's user.
func descriptor(sddl string) (*windows.SECURITY_DESCRIPTOR, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("reading this process's user: %w", err)
	}
	sd, err := windows.SecurityDescriptorFromString(strings.ReplaceAll(sddl, "%U%", user.User.Sid.String()))
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", sddl, err)
	}
	return sd, nil
}

// applyDACL gives path the DACL sddl describes, protected from its parent's
// entries. Its inheritable entries reach what path holds, as they would
// anywhere.
func applyDACL(path, sddl string) error {
	sd, err := descriptor(sddl)
	if err != nil {
		return err
	}
	// nil, with no error, for "D:NO_ACCESS_CONTROL": a null DACL.
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("%s holds no DACL: %w", sddl, err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("giving %s the DACL %s: %w", path, sddl, err)
	}
	return nil
}

// setDACL gives path the DACL sddl describes, as applyDACL does.
func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	if err := applyDACL(path, sddl); err != nil {
		t.Fatal(err)
	}
}

// withDACL gives path the DACL sddl, after registering a cleanup that gives
// it privateDACL back. The restore it returns does that early, for a test
// that reads path's bytes afterwards; the cleanup repeats it harmlessly, and
// a path gone by then needs nothing.
func withDACL(t *testing.T, path, sddl string) (restore func()) {
	t.Helper()
	restore = func() {
		if _, err := os.Lstat(path); errors.Is(err, fs.ErrNotExist) {
			return
		}
		if err := applyDACL(path, privateDACL); err != nil {
			t.Errorf("restoring access: %v", err)
		}
	}
	t.Cleanup(restore)
	setDACL(t, path, sddl)
	return restore
}

// withUnreadableSecurity gives path the DACL sddl, which denies this user and
// Administrators READ_CONTROL and leaves the owner WRITE_DAC alone, after
// registering a cleanup that restores privateDACL through that one right. The
// restore it returns does that early; the cleanup repeats it harmlessly.
func withUnreadableSecurity(t *testing.T, path, sddl string) (restore func()) {
	t.Helper()
	restore = func() {
		if err := restoreThroughWriteDAC(path); err != nil {
			t.Errorf("restoring access: %v", err)
		}
	}
	t.Cleanup(restore)
	setDACL(t, path, sddl)
	return restore
}

// restoreThroughWriteDAC gives path privateDACL through a handle opened for
// WRITE_DAC alone. SetKernelObjectSecurity needs nothing more; the
// SetSecurityInfo family may read the current descriptor first, which needs
// the READ_CONTROL path denies. The entries restored are the ones path's
// children inherited already, so nothing needs propagating.
func restoreThroughWriteDAC(path string) (err error) {
	sd, err := descriptor(privateDACL)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(name, windows.WRITE_DAC,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return fmt.Errorf("opening %s for WRITE_DAC: %w", path, err)
	}
	defer func() {
		if closeErr := windows.CloseHandle(h); err == nil && closeErr != nil {
			err = fmt.Errorf("closing %s: %w", path, closeErr)
		}
	}()
	if err := windows.SetKernelObjectSecurity(h, windows.DACL_SECURITY_INFORMATION, sd); err != nil {
		return fmt.Errorf("giving %s the DACL %s: %w", path, privateDACL, err)
	}
	return nil
}

// applyLabel gives path the mandatory label sddl describes, an "S:(ML;…)"
// string, in place of the label it has.
func applyLabel(path, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parsing %s: %w", sddl, err)
	}
	sacl, _, err := sd.SACL()
	if err != nil || sacl == nil {
		return fmt.Errorf("%s holds no label (%v)", sddl, err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.LABEL_SECURITY_INFORMATION, nil, nil, nil, sacl); err != nil {
		return fmt.Errorf("giving %s the label %s: %w", path, sddl, err)
	}
	return nil
}

// setLabel gives path the label sddl describes, as applyLabel does.
func setLabel(t *testing.T, path, sddl string) {
	t.Helper()
	if err := applyLabel(path, sddl); err != nil {
		t.Fatal(err)
	}
}

// x/sys/windows exports neither the mandatory label ACE type nor the policy
// bits that make up its mask.
const (
	labelACEType = 0x11
	noWriteUp    = 0x1
	noReadUp     = 0x2
	noExecuteUp  = 0x4
)

// label is one mandatory label entry: the integrity SID of its level, its
// policy and its flags.
type label struct {
	sid   string
	mask  windows.ACCESS_MASK
	flags uint8
}

// labels are the mandatory label entries on path, in order, and its label as
// SDDL for a failure message. The levels are read from the SIDs' string form:
// the SubAuthority accessors fault under -race, as host/sessiondir explains.
func labels(t *testing.T, path string) (found []label, sddl string) {
	t.Helper()
	sd := securityOf(t, path, windows.LABEL_SECURITY_INFORMATION)
	sacl, _, err := sd.SACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || err == nil && sacl == nil {
		return nil, sd.String()
	}
	if err != nil {
		t.Fatalf("reading %s's label: %v", path, err)
	}
	for i := range uint32(sacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(sacl, i, &ace); err != nil {
			t.Fatalf("reading entry %d of %s's label %s: %v", i, path, sd, err)
		}
		if ace.Header.AceType != labelACEType {
			continue
		}
		found = append(found, label{
			sid:   (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String(),
			mask:  ace.Mask,
			flags: ace.Header.AceFlags,
		})
	}
	return found, sd.String()
}

// securityOf is the part si names of path's security descriptor.
func securityOf(t *testing.T, path string, si windows.SECURITY_INFORMATION) *windows.SECURITY_DESCRIPTOR {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, si)
	if err != nil {
		t.Fatalf("reading %s's security: %v", path, err)
	}
	if sd == nil {
		t.Fatalf("%s has no security descriptor", path)
	}
	return sd
}

// security is path's owner and DACL as SDDL, or why they can't be read, for a
// failure message.
func security(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Sprintf("unreadable: %v", err)
	}
	if sd == nil {
		return "none"
	}
	return sd.String()
}

// wantInsecure fails unless err refuses the object at path as insecure,
// naming it by its full path.
func wantInsecure(t *testing.T, err error, path string) {
	t.Helper()
	want := credential.ErrInsecure.Error() + ": " + path
	if !errors.Is(err, credential.ErrInsecure) || err.Error() != want {
		t.Errorf("got %v; want %q (%s's security: %s)", err, want, path, security(path))
	}
}

// withoutBackupPrivileges runs the rest of the calling test, its cleanups
// included, with SeBackupPrivilege and SeRestorePrivilege disabled in this
// process's token. With SeBackupPrivilege enabled, opens for backup, as Go's
// read-only opens and security lookups make, bypass the DACL a test sets for
// reading; with SeRestorePrivilege enabled, they bypass it for writing and
// deleting. It changes the process's token rather than one thread's, because
// subtests, and the operations wantRefused runs in them, run on goroutines of
// their own, which may run on other threads. That is safe only because no
// other test runs meanwhile: callers and their subtests must not call
// t.Parallel, and the parallel subtests elsewhere in this package finish
// before their own top-level test returns. Call it before registering the
// cleanups that restore access, so that they run first, still without the
// privileges. Its own cleanup enables again whichever of them were enabled
// before.
func withoutBackupPrivileges(t *testing.T) {
	t.Helper()
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES, &token); err != nil {
		t.Fatalf("opening this process's token: %v", err)
	}
	// wasEnabled are the privileges disabled here that were enabled before.
	type privilegeID struct {
		name string
		luid windows.LUID
	}
	var wasEnabled []privilegeID
	t.Cleanup(func() {
		for _, p := range wasEnabled {
			enable := windows.Tokenprivileges{PrivilegeCount: 1}
			enable.Privileges[0] = windows.LUIDAndAttributes{Luid: p.luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
			if err := windows.AdjustTokenPrivileges(token, false, &enable, 0, nil, nil); err != nil {
				t.Errorf("enabling %s again: %v", p.name, err)
				continue
			}
			if enabled, err := privilegeEnabled(token, p.luid); err != nil || !enabled {
				t.Errorf("%s is still disabled (%t, %v) after enabling it again", p.name, enabled, err)
			}
		}
		if err := token.Close(); err != nil {
			t.Errorf("closing this process's token: %v", err)
		}
	})
	for _, privilege := range []string{"SeBackupPrivilege", "SeRestorePrivilege"} {
		name, err := windows.UTF16PtrFromString(privilege)
		if err != nil {
			t.Fatalf("%s: %v", privilege, err)
		}
		var luid windows.LUID
		if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
			t.Fatalf("looking up %s: %v", privilege, err)
		}
		enabled, err := privilegeEnabled(token, luid)
		if err != nil {
			t.Fatalf("reading whether %s is enabled: %v", privilege, err)
		}
		t.Logf("this process's token had %s enabled: %t", privilege, enabled)
		if enabled {
			wasEnabled = append(wasEnabled, privilegeID{privilege, luid})
		}
		disable := windows.Tokenprivileges{PrivilegeCount: 1}
		disable.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: 0}
		if err := windows.AdjustTokenPrivileges(token, false, &disable, 0, nil, nil); err != nil {
			t.Fatalf("disabling %s: %v", privilege, err)
		}
		if enabled, err := privilegeEnabled(token, luid); err != nil || enabled {
			t.Fatalf("%s is still enabled (%t, %v) after disabling it", privilege, enabled, err)
		}
	}
}

// setOwner makes owner own path, through SeRestorePrivilege, which lets a
// token assign any owner. With that privilege enabled, opens for backup also
// bypass DACLs, so it is enabled only in an impersonation token on one locked
// OS thread, which reverts to the process's token before it is unlocked.
// Without the privilege the test is skipped, except on CI, where it fails.
func setOwner(t *testing.T, path string, owner *windows.SID) {
	t.Helper()
	runtime.LockOSThread()
	if err := windows.ImpersonateSelf(windows.SecurityImpersonation); err != nil {
		runtime.UnlockOSThread()
		t.Fatalf("impersonating this process: %v", err)
	}
	held, err := ownWithRestorePrivilege(path, owner)
	if revertErr := windows.RevertToSelf(); revertErr != nil {
		// The thread may still hold the privilege: leave it locked, so that
		// it ends with this goroutine rather than serve another.
		t.Fatalf("reverting to this process's token: %v", revertErr)
	}
	runtime.UnlockOSThread()
	if err != nil {
		t.Fatalf("making %s own %s: %v", owner, path, err)
	}
	if !held {
		const reason = "this token can't enable SeRestorePrivilege, which giving a file someone else's ownership needs"
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal(reason)
		}
		t.Skip(reason)
	}
	if got, _, err := securityOf(t, path, windows.OWNER_SECURITY_INFORMATION).Owner(); err != nil || got == nil || !got.Equals(owner) {
		t.Fatalf("%s is owned by %v, %v; want %s", path, got, err, owner)
	}
}

// ownWithRestorePrivilege enables SeRestorePrivilege in this thread's token
// and makes owner own path. The thread must be impersonating, so the token is
// its own. It reports false, changing nothing, when the token doesn't hold the
// privilege.
func ownWithRestorePrivilege(path string, owner *windows.SID) (held bool, err error) {
	var token windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY|windows.TOKEN_ADJUST_PRIVILEGES, false, &token); err != nil {
		return false, fmt.Errorf("opening this thread's token: %w", err)
	}
	defer func() {
		if closeErr := token.Close(); err == nil && closeErr != nil {
			err = fmt.Errorf("closing this thread's token: %w", closeErr)
		}
	}()
	name, err := windows.UTF16PtrFromString("SeRestorePrivilege")
	if err != nil {
		return false, err
	}
	var luid windows.LUID
	if err := windows.LookupPrivilegeValue(nil, name, &luid); err != nil {
		return false, fmt.Errorf("looking up SeRestorePrivilege: %w", err)
	}
	enable := windows.Tokenprivileges{PrivilegeCount: 1}
	enable.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	if err := windows.AdjustTokenPrivileges(token, false, &enable, 0, nil, nil); err != nil {
		return false, fmt.Errorf("enabling SeRestorePrivilege: %w", err)
	}
	// AdjustTokenPrivileges succeeds for a privilege the token doesn't hold,
	// setting ERROR_NOT_ALL_ASSIGNED, which x/sys's wrapper drops: read the
	// privileges back instead.
	held, err = privilegeEnabled(token, luid)
	if err != nil || !held {
		return false, err
	}
	return true, windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
}

// privilegeEnabled reports whether token holds the privilege luid, enabled.
func privilegeEnabled(token windows.Token, luid windows.LUID) (bool, error) {
	// []uint64 keeps the buffer aligned for the cast below, as the token
	// readers in host/sessiondir explain.
	buf := make([]uint64, 64)
	var n uint32
	for {
		err := windows.GetTokenInformation(token, windows.TokenPrivileges, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8), &n)
		if err == nil {
			break
		}
		if !errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) || int(n) <= len(buf)*8 {
			return false, fmt.Errorf("reading the token's privileges: %w", err)
		}
		buf = make([]uint64, (int(n)+7)/8)
	}
	for _, p := range (*windows.Tokenprivileges)(unsafe.Pointer(&buf[0])).AllPrivileges() {
		if p.Luid == luid {
			return p.Attributes&windows.SE_PRIVILEGE_ENABLED != 0, nil
		}
	}
	return false, nil
}
