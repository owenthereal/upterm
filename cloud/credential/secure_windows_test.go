//go:build windows

package credential_test

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"github.com/owenthereal/upterm/cloud/credential"
	"golang.org/x/sys/windows"
)

const otherService = "https://other.example"

// stateKind is one kind of state this package keeps, and how a test reaches
// it.
type stateKind struct {
	name string
	// dir is the package directory under cloud\ holding the file, or "" when
	// cloud\ holds it itself.
	dir string
	// save saves this kind's state for service.
	save func(*credential.Store) error
	// file is where save writes it under root.
	file func(root string) string
	// refusing are the operations that must refuse the state when anything
	// on its path isn't private.
	refusing func(*credential.Store) []stateOp
}

type stateOp struct {
	name string
	run  func() error
}

// stateObject is one object on a kind's path: its file, or a directory it is
// read and written through.
type stateObject struct {
	name string
	dir  bool
	path func(root string) string
}

func loginKind() stateKind {
	return stateKind{
		name: "login",
		dir:  "logins",
		save: func(s *credential.Store) error { return s.Save(service, login()) },
		file: func(root string) string { return loginPath(root, service) },
		refusing: func(s *credential.Store) []stateOp {
			next := login()
			next.LoginID = otherID
			return []stateOp{
				{"Load", func() error { _, err := s.Load(service); return err }},
				{"Save", func() error { return s.Save(service, next) }},
				{"Delete", func() error { return s.Delete(service) }},
			}
		},
	}
}

func stateKinds() []stateKind {
	return []stateKind{loginKind(), {
		name: "relay",
		dir:  "relays",
		save: func(s *credential.Store) error { return s.SaveRelayTrust(service, relayTrust()) },
		file: func(root string) string { return relayTrustPath(root, service) },
		refusing: func(s *credential.Store) []stateOp {
			next := relayTrust()
			next.Sequence++
			return []stateOp{
				{"LoadRelayTrust", func() error { _, err := s.LoadRelayTrust(service); return err }},
				{"SaveRelayTrust", func() error { return s.SaveRelayTrust(service, next) }},
			}
		},
	}, {
		name: "current",
		save: func(s *credential.Store) error { return s.SetCurrent(service) },
		file: func(root string) string { return filepath.Join(root, "cloud", "current") },
		refusing: func(s *credential.Store) []stateOp {
			return []stateOp{
				{"Current", func() error { _, err := s.Current(); return err }},
				{"SetCurrent", func() error { return s.SetCurrent(otherService) }},
				{"ClearCurrent", func() error { return s.ClearCurrent(service) }},
			}
		},
	}}
}

// objects are the file and the directories on k's path, innermost first.
func (k stateKind) objects() []stateObject {
	objects := []stateObject{{name: "file", path: k.file}}
	if k.dir != "" {
		objects = append(objects, stateObject{name: k.dir, dir: true, path: func(root string) string { return filepath.Join(root, "cloud", k.dir) }})
	}
	return append(objects, stateObject{name: "cloud", dir: true, path: func(root string) string { return filepath.Join(root, "cloud") }})
}

// ops are the operations that must refuse k's state when o isn't private:
// k's own, and LockCurrent too when o is cloud\.
func (k stateKind) ops(t *testing.T, s *credential.Store, o stateObject) []stateOp {
	ops := k.refusing(s)
	if o.name == "cloud" {
		ops = append(ops, stateOp{"LockCurrent", func() error {
			release, err := s.LockCurrent(t.Context())
			if err == nil {
				release()
			}
			return err
		}})
	}
	return ops
}

// saved is a fresh state root holding k's state, as the store saved it.
func (k stateKind) saved(t *testing.T) (root string, s *credential.Store) {
	t.Helper()
	root = t.TempDir()
	s = credential.New(root)
	if err := k.save(s); err != nil {
		t.Fatal(err)
	}
	return root, s
}

// wantRefused runs each op in a subtest, which fails unless the op refuses
// the object at path as insecure.
func wantRefused(t *testing.T, ops []stateOp, path string) {
	t.Helper()
	for _, op := range ops {
		t.Run(op.name, func(t *testing.T) { wantInsecure(t, op.run(), path) })
	}
}

// contents is path's bytes.
func contents(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// wantContents fails unless path still holds want.
func wantContents(t *testing.T, path string, want []byte) {
	t.Helper()
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Errorf("%s holds %q, %v; want it unchanged, %q", path, got, err, want)
	}
}

// entryNames are the names dir holds.
func entryNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// roundTrips saves each kind of state in s, replaces it, and reads it back.
func roundTrips(t *testing.T, s *credential.Store) {
	t.Helper()
	next := login()
	next.LoginID = otherID
	for _, p := range []credential.Login{login(), next} {
		if err := s.Save(service, p); err != nil {
			t.Fatalf("Save: %v", err)
		}
	}
	if got, err := s.Load(service); err != nil || got != next {
		t.Fatalf("Load = %+v, %v; want %+v", got, err, next)
	}
	nextTrust := relayTrust()
	nextTrust.Sequence++
	for _, trust := range []credential.RelayTrust{relayTrust(), nextTrust} {
		if err := s.SaveRelayTrust(service, trust); err != nil {
			t.Fatalf("SaveRelayTrust: %v", err)
		}
	}
	if got, err := s.LoadRelayTrust(service); err != nil || got != nextTrust {
		t.Fatalf("LoadRelayTrust = %+v, %v; want %+v", got, err, nextTrust)
	}
	for _, origin := range []string{service, otherService} {
		if err := s.SetCurrent(origin); err != nil {
			t.Fatalf("SetCurrent(%s): %v", origin, err)
		}
	}
	if got, err := s.Current(); err != nil || got != otherService {
		t.Fatalf("Current = %q, %v; want %q", got, err, otherService)
	}
}

// defaultOwner is the owner Windows gives what this process creates: its
// token's TokenOwner.
func defaultOwner(t *testing.T) *windows.SID {
	t.Helper()
	// []uint64 keeps the TOKEN_OWNER at the buffer's start, which holds a
	// pointer, aligned for checkptr, as host/sessiondir's token readers
	// explain.
	buf := make([]uint64, 16)
	var n uint32
	token := windows.GetCurrentProcessToken()
	err := windows.GetTokenInformation(token, windows.TokenOwner, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8), &n)
	if errors.Is(err, windows.ERROR_INSUFFICIENT_BUFFER) {
		buf = make([]uint64, (int(n)+7)/8)
		err = windows.GetTokenInformation(token, windows.TokenOwner, (*byte)(unsafe.Pointer(&buf[0])), uint32(len(buf)*8), &n)
	}
	if err != nil {
		t.Fatalf("reading this process's default owner: %v", err)
	}
	return *(**windows.SID)(unsafe.Pointer(&buf[0]))
}

// State the store saved passes its own rule: every kind reads back what was
// saved, and is replaced. Who owns it is Windows' choice, so the test logs
// the owners for the record, even when a step fails: on CI, they show whether
// an elevated account's files belong to it or to Administrators.
func TestSavedStateIsTrustedAndItsOwnersAreLogged(t *testing.T) {
	t.Logf("this process's user is %s; what it creates is owned by %s", userSID(t), defaultOwner(t))
	root := t.TempDir()
	file := loginPath(root, service)
	t.Cleanup(func() {
		for _, path := range []string{file, filepath.Dir(file), filepath.Join(root, "cloud")} {
			t.Logf("%s is owned by %s", path, ownerOf(path))
		}
	})
	roundTrips(t, credential.New(root))
}

// ownerOf is path's owner, or why it can't be read.
func ownerOf(path string) string {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Sprintf("unknown: %v", err)
	}
	if sd == nil {
		return "nobody: no security descriptor"
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Sprintf("unknown: %v", err)
	}
	if owner == nil {
		return "nobody"
	}
	return owner.String()
}

// State another user owns is refused, whatever its DACL grants, whether that
// is the file or a directory it is read or written through, and the file
// stays as it was.
func TestStateOwnedBySomeoneElseIsRefused(t *testing.T) {
	guests := wellKnown(t, windows.WinBuiltinGuestsSid)
	for _, k := range stateKinds() {
		for _, o := range k.objects() {
			t.Run(k.name+"/"+o.name, func(t *testing.T) {
				root, s := k.saved(t)
				file, object := k.file(root), o.path(root)
				original := contents(t, file)
				setOwner(t, object, guests)
				wantRefused(t, k.ops(t, s, o), object)
				wantContents(t, file, original)
			})
		}
	}
}

type dacl struct{ name, sddl string }

const nullDACL = "D:NO_ACCESS_CONTROL"

// grants are DACLs that let Guests read o, in each form o can carry: on o
// itself, and for a directory, inherited only, which reaches the files
// created in it. cloud\ also gets a null DACL, which grants everyone
// everything.
func grants(o stateObject) []dacl {
	if !o.dir {
		return []dacl{{"applies", "D:P(A;;FA;;;%U%)(A;;FR;;;BG)"}}
	}
	forms := []dacl{
		{"applies", "D:P(A;OICI;FA;;;%U%)(A;;FR;;;BG)"},
		{"inherits", "D:P(A;OICI;FA;;;%U%)(A;OIIO;FR;;;BG)"},
	}
	if o.name == "cloud" {
		forms = append(forms, dacl{"null", nullDACL})
	}
	return forms
}

// State whose DACL grants another user anything is refused, the same way. A
// directory is checked before what it holds, outermost first, so the
// directory is the one named even when an entry it passes on reached the file
// too.
func TestStateGrantingSomeoneElseIsRefused(t *testing.T) {
	for _, k := range stateKinds() {
		for _, o := range k.objects() {
			for _, form := range grants(o) {
				t.Run(k.name+"/"+o.name+"/"+form.name, func(t *testing.T) {
					root, s := k.saved(t)
					file, object := k.file(root), o.path(root)
					original := contents(t, file)
					restore := withDACL(t, object, form.sddl)
					if form.sddl == nullDACL {
						sd := securityOf(t, object, windows.DACL_SECURITY_INFORMATION)
						if got, _, err := sd.DACL(); err != nil || got != nil {
							t.Fatalf("%s's DACL is not null but %s (%v)", object, sd, err)
						}
					}
					wantRefused(t, k.ops(t, s, o), object)
					restore()
					wantContents(t, file, original)
				})
			}
		}
	}
}

// A login this user may do anything to but read is still replaced by a save
// and removed by a delete: neither needs to read it, nor to open it in a way
// that would.
func TestSaveAndDeleteHandleAnUnreadablePrivateLogin(t *testing.T) {
	const unreadable = "D:P(A;;0x1F01FE;;;%U%)" // every right but FILE_READ_DATA
	root := t.TempDir()
	s := credential.New(root)
	if err := s.Save(service, login()); err != nil {
		t.Fatal(err)
	}
	path := loginPath(root, service)
	withDACL(t, path, unreadable)
	if _, err := os.ReadFile(path); !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("reading the login after denying it: %v; want a permission error (%s)", err, security(path))
	}
	next := login()
	next.LoginID = otherID
	if err := s.Save(service, next); err != nil {
		t.Fatalf("Save over a login this user can't read: %v", err)
	}
	if got, err := s.Load(service); err != nil || got != next {
		t.Fatalf("Load = %+v, %v; want %+v", got, err, next)
	}

	withDACL(t, path, unreadable)
	if err := s.Delete(service); err != nil {
		t.Fatalf("Delete of a login this user can't read: %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the login remains: %v", err)
	}
}

// State whose security this user can't read is refused as insecure, never
// with a raw access-denied error, whether that is the file or a directory on
// its way. The DACL denies READ_CONTROL to this user and to Administrators,
// and the OWNER RIGHTS entry takes away the owner's implicit READ_CONTROL,
// leaving it the WRITE_DAC the cleanup restores access with.
func TestStateWhoseSecurityCannotBeReadIsRefused(t *testing.T) {
	k := loginKind()
	for _, o := range k.objects() {
		t.Run(o.name, func(t *testing.T) {
			root, s := k.saved(t)
			file, object := k.file(root), o.path(root)
			original := contents(t, file)
			sddl := "D:P(D;;RC;;;%U%)(D;;RC;;;BA)(A;;WD;;;OW)(A;;FA;;;%U%)"
			if o.dir {
				sddl = "D:P(D;;RC;;;%U%)(D;;RC;;;BA)(A;;WD;;;OW)(A;OICI;FA;;;%U%)"
			}
			restore := withUnreadableSecurity(t, object, sddl)
			if _, err := windows.GetNamedSecurityInfo(object, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				t.Fatalf("reading %s's security after denying it: %v; want access denied", object, err)
			}
			wantRefused(t, k.ops(t, s, o), object)
			restore()
			wantContents(t, file, original)
		})
	}
}

// A save into a directory whose files wouldn't be private refuses before it
// creates anything there: when the directory passes on a grant to another
// user, or passes on nothing, which leaves a new file the creating token's
// default DACL. Each DACL also denies this user FILE_ADD_FILE, so a save that
// got as far as creating its temporary file would fail with access denied
// instead.
func TestSaveRefusesADirectoryNewFilesWouldNotBePrivateIn(t *testing.T) {
	for _, c := range []struct {
		name string
		dir  func(root string) string
		// empty leaves the directory in place without the save's
		// destination.
		empty func(t *testing.T, s *credential.Store, root string)
		save  func(*credential.Store) error
	}{{
		name: "logins",
		dir:  func(root string) string { return filepath.Join(root, "cloud", "logins") },
		empty: func(t *testing.T, s *credential.Store, _ string) {
			if err := s.Save(service, login()); err != nil {
				t.Fatal(err)
			}
			if err := s.Delete(service); err != nil {
				t.Fatal(err)
			}
		},
		save: func(s *credential.Store) error { return s.Save(service, login()) },
	}, {
		name: "relays",
		dir:  func(root string) string { return filepath.Join(root, "cloud", "relays") },
		empty: func(t *testing.T, s *credential.Store, root string) {
			if err := s.SaveRelayTrust(service, relayTrust()); err != nil {
				t.Fatal(err)
			}
			if err := os.Remove(relayTrustPath(root, service)); err != nil {
				t.Fatal(err)
			}
		},
		save: func(s *credential.Store) error { return s.SaveRelayTrust(service, relayTrust()) },
	}, {
		name: "cloud",
		dir:  func(root string) string { return filepath.Join(root, "cloud") },
		empty: func(t *testing.T, s *credential.Store, _ string) {
			release, err := s.LockCurrent(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			release()
		},
		save: func(s *credential.Store) error { return s.SetCurrent(service) },
	}} {
		for _, form := range []dacl{
			{"passes a grant on", "D:P(D;;0x2;;;%U%)(A;OICI;FA;;;%U%)(A;OIIO;FR;;;BG)"},
			{"passes nothing on", "D:P(D;;0x2;;;%U%)(A;;FA;;;%U%)"},
		} {
			t.Run(c.name+"/"+form.name, func(t *testing.T) {
				root := t.TempDir()
				s := credential.New(root)
				c.empty(t, s, root)
				dir := c.dir(root)
				before := entryNames(t, dir)
				withDACL(t, dir, form.sddl)
				wantInsecure(t, c.save(s), dir)
				requireEntries(t, dir, before...)
			})
		}
	}
}

// Using existing directories leaves their DACL and label as they were: a
// lock, a save and a current-service change neither tidy nor relabel them.
func TestExistingDirectoriesAreNotModified(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	if err := s.Save(service, login()); err != nil {
		t.Fatal(err)
	}
	dirs := []string{filepath.Join(root, "cloud"), filepath.Join(root, "cloud", "logins")}
	before := map[string]string{}
	for _, dir := range dirs {
		setDACL(t, dir, "D:P(A;OICI;FA;;;%U%)(A;;FR;;;%U%)")
		before[dir] = securityOf(t, dir, windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION).String()
	}

	release, err := s.LockCurrent(t.Context())
	if err != nil {
		t.Fatalf("LockCurrent: %v", err)
	}
	release()
	next := login()
	next.LoginID = otherID
	if err := s.Save(service, next); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := s.SetCurrent(otherService); err != nil {
		t.Fatalf("SetCurrent: %v", err)
	}

	for _, dir := range dirs {
		if after := securityOf(t, dir, windows.DACL_SECURITY_INFORMATION|windows.LABEL_SECURITY_INFORMATION).String(); after != before[dir] {
			t.Errorf("%s's security changed from %s to %s", dir, before[dir], after)
		}
	}
}

// State works under a root nested deeper than Windows' old path limit, and a
// refusal there names the whole path.
func TestLongStatePathsWork(t *testing.T) {
	root := t.TempDir()
	for len(root) <= 300 {
		root = filepath.Join(root, strings.Repeat("d", 40))
	}
	s := credential.New(root)
	roundTrips(t, s)

	logins := filepath.Join(root, "cloud", "logins")
	withDACL(t, logins, "D:P(A;OICI;FA;;;%U%)(A;;FR;;;BG)")
	_, err := s.Load(service)
	wantInsecure(t, err, logins)
}
