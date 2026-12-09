//go:build windows

package credential_test

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/host/sessiondir"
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

// destination is a package directory a save writes its file into.
type destination struct {
	name string
	dir  func(root string) string
	// empty leaves the directory in place without the save's destination.
	empty func(t *testing.T, s *credential.Store, root string)
	save  func(*credential.Store) error
}

// destinations are the directories each kind of save writes into.
func destinations() []destination {
	return []destination{{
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
	}}
}

// A save into a directory whose files wouldn't be private refuses before it
// creates anything there: when the directory passes on a grant to another
// user, or passes on nothing, which leaves a new file the creating token's
// default DACL. Each DACL also denies this user FILE_ADD_FILE, so a save that
// got as far as creating its temporary file would fail with access denied
// instead.
func TestSaveRefusesADirectoryNewFilesWouldNotBePrivateIn(t *testing.T) {
	for _, c := range destinations() {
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

// A save refuses a link or a directory where its file goes, naming the file,
// and changes nothing: the link stays a link, the file it leads to keeps its
// bytes, the directory stays empty, and nothing is left beside them. The
// store made every directory on the way, so only what is at the file's name
// stands in the save's way. The link leads to the same kind of state saved by
// another store, private and regular, which a check that followed the link
// would pass. Links need a privilege CI's runner holds, so there the test
// fails rather than skip when it can't make one.
func TestSavesRefuseALinkOrDirectoryWhereTheFileGoes(t *testing.T) {
	for _, k := range stateKinds() {
		// emptied is a store k saved in, with the file then removed, and
		// where that file went.
		emptied := func(t *testing.T) (*credential.Store, string) {
			t.Helper()
			root, s := k.saved(t)
			file := k.file(root)
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
			return s, file
		}
		t.Run(k.name+"/link", func(t *testing.T) {
			s, file := emptied(t)
			elsewhere := t.TempDir()
			if err := k.save(credential.New(elsewhere)); err != nil {
				t.Fatal(err)
			}
			target := k.file(elsewhere)
			original := contents(t, target)
			if err := os.Symlink(target, file); err != nil {
				reason := fmt.Sprintf("can't create a symlink here: %v", err)
				if os.Getenv("GITHUB_ACTIONS") == "true" {
					t.Fatal(reason)
				}
				t.Skip(reason)
			}
			wantInsecure(t, k.save(s), file)
			info, err := os.Lstat(file)
			if err != nil {
				t.Fatalf("the link is gone: %v", err)
			}
			if info.Mode().Type() != fs.ModeSymlink {
				t.Errorf("%s is %v, no longer a link to %s", file, info.Mode(), target)
			}
			wantContents(t, target, original)
			requireEntries(t, filepath.Dir(file), filepath.Base(file))
		})
		t.Run(k.name+"/directory", func(t *testing.T) {
			s, file := emptied(t)
			if err := os.Mkdir(file, 0o700); err != nil {
				t.Fatal(err)
			}
			wantInsecure(t, k.save(s), file)
			info, err := os.Lstat(file)
			if err != nil {
				t.Fatalf("the directory is gone: %v", err)
			}
			if !info.IsDir() {
				t.Errorf("%s is %v, no longer a directory", file, info.Mode())
			} else {
				requireEntries(t, file)
			}
			requireEntries(t, filepath.Dir(file), filepath.Base(file))
		})
	}
}

// mediumLevel is the integrity SID of Medium, the level of a normal prompt.
const mediumLevel = "S-1-16-8192"

// mediumRID is Medium as a level, the way sessiondir.ProcessIntegrityLevel
// reads one.
const mediumRID = 0x2000

// The directories the store creates are private from the moment they exist:
// a protected DACL granting this user alone, and one mandatory label at
// Medium denying read-up, write-up and execute-up, on the directory and
// passed on to what it holds, so the login saved in it inherits that label.
// Medium and no higher, whatever this process's level, so a login saved from
// an elevated prompt stays usable from a normal one. CI's runner is elevated,
// so there this shows the cap, and the test fails if the process isn't above
// Medium.
func TestNewDirectoriesCarryAMediumLabel(t *testing.T) {
	level, err := sessiondir.ProcessIntegrityLevel()
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("this process runs at integrity level %#x", level)
	if level <= mediumRID && os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Fatalf("this process runs at integrity level %#x, not above Medium, so its new directories can't show that their label stops at Medium", level)
	}
	root := t.TempDir()
	if err := credential.New(root).Save(service, login()); err != nil {
		t.Fatal(err)
	}
	user := userSID(t)
	const policy = noReadUp | noWriteUp | noExecuteUp
	const bothKinds = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	for _, dir := range []string{filepath.Join(root, "cloud"), filepath.Join(root, "cloud", "logins")} {
		found, sddl := labels(t, dir)
		if len(found) != 1 {
			t.Errorf("%s holds %d label entries, want one: %s", dir, len(found), sddl)
		} else if l := found[0]; l.sid != mediumLevel || l.mask != policy ||
			l.flags&bothKinds != bothKinds || l.flags&(windows.INHERIT_ONLY_ACE|windows.INHERITED_ACE) != 0 {
			t.Errorf("%s is labelled %s, policy %#x, flags %#x; want %s, policy %#x, its own, on the directory and inherited by files and folders: %s",
				dir, l.sid, l.mask, l.flags, mediumLevel, policy, sddl)
		}

		sd := securityOf(t, dir, windows.DACL_SECURITY_INFORMATION)
		if control, _, err := sd.Control(); err != nil || control&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("%s's DACL inherits from its parent (%v): %s", dir, err, sd)
		}
		dacl, _, err := sd.DACL()
		if err != nil || dacl == nil {
			t.Errorf("%s has no DACL that grants anything (%v): %s", dir, err, sd)
			continue
		}
		allows := 0
		for i := range uint32(dacl.AceCount) {
			var ace *windows.ACCESS_ALLOWED_ACE
			if err := windows.GetAce(dacl, i, &ace); err != nil {
				t.Fatalf("reading entry %d of %s's DACL %s: %v", i, dir, sd, err)
			}
			if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
				continue
			}
			allows++
			if sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)); !sid.Equals(user) {
				t.Errorf("%s's DACL grants %s, not only this user %s: %s", dir, sid, user, sd)
			}
		}
		if allows == 0 {
			t.Errorf("%s's DACL grants nobody: %s", dir, sd)
		}
	}

	file := loginPath(root, service)
	found, sddl := labels(t, file)
	if len(found) != 1 {
		t.Fatalf("%s holds %d label entries, want one: %s", file, len(found), sddl)
	}
	if l := found[0]; l.sid != mediumLevel || l.mask != policy || l.flags&windows.INHERITED_ACE == 0 {
		t.Errorf("%s is labelled %s, policy %#x, flags %#x; want %s, policy %#x, inherited: %s",
			file, l.sid, l.mask, l.flags, mediumLevel, policy, sddl)
	}
}

// lowLevel is the integrity SID of Low.
const lowLevel = "S-1-16-4096"

// A save into a directory whose label wouldn't keep a lower-integrity process
// from reading the new file refuses before it creates anything there: a label
// below Medium, a Medium one that doesn't deny read-up, no label at all, which
// leaves a new file the implicit Medium label, denying write-up alone, and a
// label that would do beside one below Medium, since a new file inherits both
// and Windows enforces only one. Each DACL passes, but denies this user
// FILE_ADD_FILE, so a save that got as far as creating its temporary file
// would fail with access denied instead. A process below Medium can't set a
// label at Medium, so its saves don't check the label, and the test needs a
// process at Medium or above; on CI it fails rather than skip.
func TestSaveRefusesADirectoryWithoutANoReadUpLabel(t *testing.T) {
	level, err := sessiondir.ProcessIntegrityLevel()
	if err != nil {
		t.Fatal(err)
	}
	if level < mediumRID {
		reason := fmt.Sprintf("this process runs at integrity level %#x, below Medium, where a save doesn't check the label", level)
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal(reason)
		}
		t.Skip(reason)
	}
	const denyAdd = "D:P(D;;0x2;;;%U%)(A;OICI;FA;;;%U%)"
	const bothKinds = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	const policy = noReadUp | noWriteUp | noExecuteUp
	for _, c := range destinations() {
		for _, form := range []struct {
			name, apply string
			// set are the entries apply gives the directory.
			set []label
		}{
			{"low", "S:(ML;OICI;NRNWNX;;;LW)", []label{{lowLevel, policy, bothKinds}}},
			{"inherited only without no-read-up", "S:(ML;OICIIO;NW;;;ME)",
				[]label{{mediumLevel, noWriteUp, bothKinds | windows.INHERIT_ONLY_ACE}}},
			{"unlabelled", "", nil},
		} {
			t.Run(c.name+"/"+form.name, func(t *testing.T) {
				root := t.TempDir()
				s := credential.New(root)
				dir := c.dir(root)
				if form.apply == "" {
					handMadeStore(t, root)
				} else {
					c.empty(t, s, root)
				}
				before := entryNames(t, dir)
				withDACL(t, dir, denyAdd)
				if form.apply != "" {
					setLabel(t, dir, form.apply)
				}
				found, sddl := labels(t, dir)
				if form.apply == "" {
					if len(found) != 0 {
						t.Fatalf("the fixture is wrong: %s carries a label: %s", dir, sddl)
					}
					// Whether Windows reports no SACL here, or an empty one,
					// decides which way the save refuses it.
					t.Logf("%s's label reads as %q", dir, sddl)
				}
				// A label the parent passes on may sit beside the ones set.
				// Each form sets at least one that fails, and one is enough
				// to refuse the save.
				for _, want := range form.set {
					if !slices.Contains(found, want) {
						t.Fatalf("the fixture is wrong: %s doesn't carry %+v, set by %s: %s", dir, want, form.apply, sddl)
					}
				}
				wantInsecure(t, c.save(s), dir)
				requireEntries(t, dir, before...)
			})
		}
		t.Run(c.name+"/medium beside low", func(t *testing.T) {
			root := t.TempDir()
			s := credential.New(root)
			dir := c.dir(root)
			c.empty(t, s, root)
			before := entryNames(t, dir)
			withDACL(t, dir, denyAdd)
			labelMediumBesideLow(t, dir)
			wantInsecure(t, c.save(s), dir)
			requireEntries(t, dir, before...)
		})
	}
}

// labelMediumBesideLow gives dir, a directory the store made, a Medium label
// that would do beside a Low one, both passed on to the files created in it.
// It first sets the two as dir's own. Windows may not keep two labels set
// that way, so when dir doesn't hold both, dir gets the store's own Medium
// label back and inherits a Low one from its parent instead. It logs which
// form it built, and fails, with both forms' labels, when neither holds both.
func labelMediumBesideLow(t *testing.T, dir string) {
	t.Helper()
	const both = "S:(ML;OICI;NRNWNX;;;ME)(ML;OICI;NRNWNX;;;LW)"
	err := applyLabel(dir, both)
	found, own := labels(t, dir)
	if err == nil && lowBesideAnother(found) {
		t.Logf("%s holds both labels as its own: %s", dir, own)
		return
	}
	t.Logf("setting %s on %s left %s (%v); inheriting the Low label from its parent instead", both, dir, own, err)
	parent := filepath.Dir(dir)
	setLabel(t, dir, "S:(ML;OICI;NRNWNX;;;ME)")
	setLabel(t, parent, "S:(ML;OICI;NRNWNX;;;LW)")
	found, inherited := labels(t, dir)
	if !lowBesideAnother(found) {
		t.Fatalf("the fixture is wrong: %s doesn't pass on a label below Medium beside another, whether both are set as its own (%v): %s, or the Low one is inherited from %s: %s",
			dir, err, own, parent, inherited)
	}
	t.Logf("%s inherits the Low label from %s beside its own Medium one: %s", dir, parent, inherited)
}

// lowBesideAnother reports whether found holds at least two labels that the
// files created under them inherit, one of them below Medium.
func lowBesideAnother(found []label) bool {
	passedOn, low := 0, false
	for _, l := range found {
		if l.flags&windows.OBJECT_INHERIT_ACE == 0 {
			continue
		}
		passedOn++
		sid, err := windows.StringToSid(l.sid)
		if err != nil {
			continue
		}
		if level, ok := sessiondir.IntegrityLevelOf(sid); ok && level < mediumRID {
			low = true
		}
	}
	return passedOn >= 2 && low
}

// handMadeStore makes cloud\ and its package directories under root as the
// store doesn't: with os.Mkdir, so that they carry no label, and with a DACL
// on cloud\ granting this user alone.
func handMadeStore(t *testing.T, root string) {
	t.Helper()
	for _, dir := range []string{"cloud", filepath.Join("cloud", "logins"), filepath.Join("cloud", "relays")} {
		if err := os.Mkdir(filepath.Join(root, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	setDACL(t, filepath.Join(root, "cloud"), privateDACL)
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

// highLevel is the integrity SID of High, the level of an elevated prompt.
const highLevel = "S-1-16-12288"

// highRID is High as a level, as mediumRID is Medium.
const highRID = 0x3000

// recoveryCommand lowers an older store's label to Medium, run once from an
// elevated Command Prompt, so that a normal prompt can use the store again.
// Owners are given this exact text, so the test runs it as written.
const recoveryCommand = `icacls "%LOCALAPPDATA%\upterm\cloud" /setintegritylevel "(OI)(CI)M:(NW)(NR)(NX)" /T`

// Builds that labelled the store's directories at the creating process's own
// level left a store saved from an elevated prompt High, which a normal prompt
// refuses. recoveryCommand lowers every label in it to Medium, keeping read-up,
// write-up and execute-up denied; the login saved there still loads, and a
// login saved afterwards inherits a label that keeps lower readers out. The
// test sets High labels, which only a process at High or above can, so it
// needs one; on CI it fails rather than skip.
func TestLoweringAnOlderStoresLabelKeepsItsLogin(t *testing.T) {
	level, err := sessiondir.ProcessIntegrityLevel()
	if err != nil {
		t.Fatal(err)
	}
	if level < highRID {
		reason := fmt.Sprintf("this process runs at integrity level %#x, below High, so it can't label a store High", level)
		if os.Getenv("GITHUB_ACTIONS") == "true" {
			t.Fatal(reason)
		}
		t.Skip(reason)
	}

	base := t.TempDir()
	root := filepath.Join(base, "upterm")
	s := credential.New(root)
	if err := s.Save(service, login()); err != nil {
		t.Fatal(err)
	}
	cloud := filepath.Join(root, "cloud")
	logins := filepath.Join(cloud, "logins")
	file := loginPath(root, service)

	// The store an elevated first save left: High, on the directories and
	// passed on to what they hold, and on the login.
	const policy = noReadUp | noWriteUp | noExecuteUp
	const bothKinds = windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE
	for _, older := range []struct {
		path, apply string
		set         label
	}{
		{cloud, "S:(ML;OICI;NRNWNX;;;HI)", label{highLevel, policy, bothKinds}},
		{logins, "S:(ML;OICI;NRNWNX;;;HI)", label{highLevel, policy, bothKinds}},
		{file, "S:(ML;;NRNWNX;;;HI)", label{highLevel, policy, 0}},
	} {
		setLabel(t, older.path, older.apply)
		if found, sddl := labels(t, older.path); !slices.Contains(found, older.set) {
			t.Fatalf("the fixture is wrong: %s doesn't carry %+v, set by %s: %s", older.path, older.set, older.apply, sddl)
		}
	}

	cmd := exec.Command("cmd.exe")
	cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: `cmd.exe /d /c ` + recoveryCommand}
	cmd.Env = append(slices.DeleteFunc(os.Environ(), func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		return strings.EqualFold(name, "LOCALAPPDATA")
	}), "LOCALAPPDATA="+base)
	out, err := cmd.CombinedOutput()
	t.Logf("%s, with LOCALAPPDATA=%s, printed:\n%s", recoveryCommand, base, out)
	lowered := []string{cloud, logins, file}
	if err != nil {
		// What the command left behind, for the record.
		for _, path := range lowered {
			found, sddl := labels(t, path)
			t.Logf("after the failed command, %s holds the labels %+v: %s", path, found, sddl)
		}
		t.Fatalf("%s: %v", recoveryCommand, err)
	}

	// An elevated process reads a High login as easily as a Medium one, so
	// the labels themselves show the store was lowered.
	for _, path := range lowered {
		found, sddl := labels(t, path)
		t.Logf("after the command, %s's label is %s", path, sddl)
		applying := 0
		for _, l := range found {
			if l.flags&windows.INHERIT_ONLY_ACE != 0 {
				continue
			}
			applying++
			if l.sid != mediumLevel || l.mask != policy {
				t.Errorf("%s is labelled %s, policy %#x, flags %#x; want %s, policy %#x: %s",
					path, l.sid, l.mask, l.flags, mediumLevel, policy, sddl)
			}
			if path != file && l.flags&windows.OBJECT_INHERIT_ACE == 0 {
				t.Errorf("%s's label %s, flags %#x, isn't passed on to the files it holds: %s", path, l.sid, l.flags, sddl)
			}
		}
		if applying == 0 {
			t.Errorf("%s holds no label entry that applies to it: %s", path, sddl)
		}
	}

	if got, err := s.Load(service); err != nil || got != login() {
		_, sddl := labels(t, file)
		t.Fatalf("Load = %+v, %v; want %+v (%s's label: %s)", got, err, login(), file, sddl)
	}
	next := login()
	next.LoginID = otherID
	if err := s.Save(service, next); err != nil {
		_, sddl := labels(t, logins)
		t.Fatalf("Save: %v (%s's label: %s)", err, logins, sddl)
	}
	found, sddl := labels(t, file)
	t.Logf("the login saved afterwards has the label %s", sddl)
	inherited := false
	for _, l := range found {
		if l.sid != mediumLevel || l.mask&noReadUp == 0 {
			t.Errorf("%s is labelled %s, policy %#x, flags %#x; want %s, denying read-up: %s",
				file, l.sid, l.mask, l.flags, mediumLevel, sddl)
		}
		if l.flags&windows.INHERITED_ACE != 0 {
			inherited = true
		}
	}
	if !inherited {
		t.Errorf("%s inherits no label from %s: %s", file, logins, sddl)
	}
}
