// Package credential keeps the Upterm Cloud CLI login: one file per service,
// under upterm's state directory, that only this user can reach. It holds the
// login's bearer credential, so it is never read or written through a symlink,
// nor kept where anyone else could read or replace it.
package credential

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/owenthereal/upterm/cloud/internal/heldfile"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/host/sessiondir"
)

// LoginVersion is the format of the login this package writes and reads.
const LoginVersion = 1

// maxLogin bounds a login file, which is far smaller.
const maxLogin = 64 * 1024

var (
	ErrNotFound          = errors.New("no Upterm Cloud CLI login")
	ErrInsecure          = errors.New("the Upterm Cloud credential path is a symlink, or other users can reach it")
	ErrInvalidLogin      = errors.New("invalid Upterm Cloud CLI login")
	ErrInvalidCurrent    = errors.New("invalid Upterm Cloud current service")
	ErrInvalidRelayTrust = errors.New("invalid Upterm Cloud relay trust")
)

// Login is one CLI login. Credential is its bearer; copying the file
// copies the login's authority.
type Login struct {
	Version             uint32    `json:"version"`
	ServiceURL          string    `json:"service_url"`
	AccountID           string    `json:"account_id"`
	Username            string    `json:"username"`
	LoginID             string    `json:"login_id"`
	Credential          string    `json:"credential"`
	CredentialExpiresAt time.Time `json:"credential_expires_at"`
}

// RelayTrust is the relay a person let upterm trust for a service, and the
// newest published key set upterm has used for it.
type RelayTrust struct {
	Version    uint32 `json:"version"`
	ServiceURL string `json:"service_url"`
	Host       string `json:"host"`
	Port       uint16 `json:"port"`
	Sequence   uint64 `json:"sequence"`
}

// valid is the approved identity's own rule, for exactly this service.
func (p Login) valid(origin string) bool {
	identity := protocol.LoginStatus{Status: protocol.LoginApproved, AccountID: p.AccountID, Username: p.Username, LoginID: p.LoginID, CredentialExpiresAt: p.CredentialExpiresAt}
	return p.Version == LoginVersion && p.ServiceURL == origin && identity.Validate() == nil && protocol.ValidPollSecret(p.Credential) && p.CredentialExpiresAt.Location() == time.UTC
}

// Store keeps logins, the current service and relay trust under a state root.
type Store struct{ root string }

// New is the store under stateRoot, upterm's state directory.
func New(stateRoot string) *Store { return &Store{root: stateRoot} }

// LockCurrent serializes login and current-service mutations by the CLI.
// It establishes the private cloud directory before creating the empty lock
// file, which stays in place so waiting callers always lock the same inode.
// An invalid current-service file, ErrInvalidCurrent from Current, does not
// stop it, so a login can replace that file; any other error from Current
// does.
func (s *Store) LockCurrent(ctx context.Context) (func(), error) {
	path, err := s.cloudPath("current.lock")
	if err != nil {
		return nil, err
	}
	dir, err := s.openDirs(true, "cloud")
	if err != nil {
		return nil, err
	}
	_ = dir.Close()
	if _, err := s.Current(); err != nil && !errors.Is(err, ErrInvalidCurrent) {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Size() != 0 || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return nil, insecure(path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else if err := mayCreate(path); err != nil {
		// There is none yet, so LockFile would create it.
		return nil, err
	}
	return sessiondir.LockFile(ctx, path)
}

// Current is the service the last login recorded, as its canonical origin:
// "" when there is none, and ErrInvalidCurrent when the file holds anything
// else or is too large.
func (s *Store) Current() (string, error) {
	path, err := s.cloudPath("current")
	if err != nil {
		return "", err
	}
	data, err := s.readState(path, ErrInvalidCurrent, "cloud")
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	line := strings.TrimSuffix(string(data), "\n")
	origin, err := protocol.CanonicalServiceURL(line)
	if err != nil || origin != line {
		return "", fmt.Errorf("%w: %s", ErrInvalidCurrent, path)
	}
	return origin, nil
}

// SetCurrent records service as the current one.
func (s *Store) SetCurrent(service string) error {
	origin, err := protocol.CanonicalServiceURL(service)
	if err != nil {
		return err
	}
	path, err := s.cloudPath("current")
	if err != nil {
		return err
	}
	return s.writeState(path, []byte(origin+"\n"), "cloud")
}

// ClearCurrent forgets the current service when it is service. When Current
// fails, with ErrInvalidCurrent for an invalid file, it returns that error
// and removes nothing.
func (s *Store) ClearCurrent(service string) error {
	origin, err := protocol.CanonicalServiceURL(service)
	if err != nil {
		return err
	}
	current, err := s.Current()
	if err != nil || current != origin {
		return err
	}
	path, err := s.cloudPath("current")
	if err != nil {
		return err
	}
	return s.removeState(path, "cloud")
}

// LoadRelayTrust is ErrNotFound when the person authorized none, and
// ErrInvalidRelayTrust when the file is not a valid trust for service or is
// too large.
func (s *Store) LoadRelayTrust(service string) (RelayTrust, error) {
	origin, path, err := s.locate(service, "relays")
	if err != nil {
		return RelayTrust{}, err
	}
	data, err := s.readState(path, ErrInvalidRelayTrust, "cloud", "relays")
	if err != nil {
		return RelayTrust{}, err
	}
	var trust RelayTrust
	fields := []string{"version", "service_url", "host", "port", "sequence"}
	present, err := protocol.DecodeFields(data, &trust, fields, false)
	if err != nil || len(present) != len(fields) || !trust.valid(origin) {
		return RelayTrust{}, fmt.Errorf("%w: %s", ErrInvalidRelayTrust, path)
	}
	return trust, nil
}

// SaveRelayTrust records the relay and newest key set authorized for service.
// It is ErrInvalidRelayTrust, and writes nothing, when t is not valid for
// service.
func (s *Store) SaveRelayTrust(service string, t RelayTrust) error {
	origin, path, err := s.locate(service, "relays")
	if err != nil {
		return err
	}
	if !t.valid(origin) {
		return ErrInvalidRelayTrust
	}
	data, err := json.Marshal(t)
	if err != nil {
		return ErrInvalidRelayTrust
	}
	return s.writeState(path, append(data, '\n'), "cloud", "relays")
}

func (t RelayTrust) valid(origin string) bool {
	address := protocol.RelayAddress{Host: t.Host, Port: t.Port}
	return t.Version == LoginVersion && t.ServiceURL == origin && t.Sequence > 0 && address.Validate() == nil
}

// Path is the file for service: named by the SHA-256 of its canonical
// origin, so every spelling of one origin names the same file.
func (s *Store) Path(service string) (string, error) {
	_, path, err := s.locate(service, "logins")
	return path, err
}

func (s *Store) locate(service, directory string) (origin, path string, err error) {
	origin, err = protocol.CanonicalServiceURL(service)
	if err != nil {
		return "", "", err
	}
	dir, err := s.cloudPath(directory)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(origin))
	return origin, filepath.Join(dir, hex.EncodeToString(sum[:])+".json"), nil
}

func (s *Store) cloudPath(name string) (string, error) {
	if s == nil || s.root == "" {
		return "", errors.New("no state directory for the Upterm Cloud credential")
	}
	return filepath.Join(s.root, "cloud", name), nil
}

// Load reads the login saved for service: ErrNotFound when there is none,
// and ErrInvalidLogin when the file is not a valid login for service or is
// too large.
func (s *Store) Load(service string) (Login, error) {
	origin, path, err := s.locate(service, "logins")
	if err != nil {
		return Login{}, err
	}
	data, err := s.readState(path, ErrInvalidLogin, "cloud", "logins")
	if err != nil {
		return Login{}, err
	}
	p, err := decodeLogin(data)
	if err != nil || !p.valid(origin) {
		return Login{}, fmt.Errorf("%w: %s", ErrInvalidLogin, path)
	}
	return p, nil
}

// readState reads the state file at path, in the package directory names
// lead to: ErrNotFound when it, or a directory on the way, is absent, and
// invalid, the error for the file's kind, when it is too large to be one.
func (s *Store) readState(path string, invalid error, names ...string) ([]byte, error) {
	dir, err := s.openDirs(false, names...)
	if errors.Is(err, errAbsent) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = dir.Close() }()
	return readIn(dir, filepath.Base(path), invalid)
}

// readIn applies the login's privacy and size rules to the state file name in
// dir, a checked package directory: ErrNotFound when there is none, and
// invalid, wrapped with the file's path, when it is over the size bound. On
// Windows it opens the file so that a save can still replace it meanwhile.
func readIn(dir *os.Root, name string, invalid error) ([]byte, error) {
	path := filepath.Join(dir.Name(), name)
	f, _, err := openFile(dir, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxLogin+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxLogin {
		return nil, fmt.Errorf("%w: %s", invalid, path)
	}
	return data, nil
}

// openAttempts bounds how often openFile starts over because a save replaced
// the file between its check and its opening.
const openAttempts = 10

// openFile opens the state file at path for reading, in root, its directory,
// and checks it is private before the caller reads a byte. A root follows a
// link that stays inside it, so the name is looked up first and the file
// opened must be the one looked up; when a save replaced it in between,
// openFile starts over.
func openFile(root *os.Root, path string) (*os.File, fs.FileInfo, error) {
	name := filepath.Base(path)
	for attempt := 1; ; attempt++ {
		looked, err := root.Lstat(name)
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil, ErrNotFound
		}
		if err != nil {
			return nil, nil, inspecting(path, inDir(root.Name(), err))
		}
		if !looked.Mode().IsRegular() {
			return nil, nil, insecure(path)
		}
		f, err := root.Open(name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil, ErrNotFound
			}
			// Most likely a link leading out of the directory, put in its
			// place since the look-up.
			return nil, nil, insecure(path)
		}
		opened, err := f.Stat()
		if err == nil && os.SameFile(looked, opened) {
			ok, err := privateHandle(f, opened, false)
			if err == nil && ok {
				return f, opened, nil
			}
			_ = f.Close()
			if err != nil {
				return nil, nil, inspecting(path, err)
			}
			return nil, nil, insecure(path)
		}
		_ = f.Close()
		if err != nil {
			return nil, nil, err
		}
		if attempt == openAttempts {
			return nil, nil, insecure(path)
		}
	}
}

// decodeLogin reads exactly the login's fields, each once, under its
// exact name. The file is this package's own, so anything else is damage.
func decodeLogin(data []byte) (Login, error) {
	var wire struct {
		Version             uint32 `json:"version"`
		ServiceURL          string `json:"service_url"`
		AccountID           string `json:"account_id"`
		Username            string `json:"username"`
		LoginID             string `json:"login_id"`
		Credential          string `json:"credential"`
		CredentialExpiresAt string `json:"credential_expires_at"`
	}
	fields := []string{"version", "service_url", "account_id", "username", "login_id", "credential", "credential_expires_at"}
	present, err := protocol.DecodeFields(data, &wire, fields, false)
	if err != nil || len(present) != len(fields) {
		return Login{}, ErrInvalidLogin
	}
	expires, err := protocol.ParseTimestamp(wire.CredentialExpiresAt)
	if err != nil {
		return Login{}, ErrInvalidLogin
	}
	return Login{Version: wire.Version, ServiceURL: wire.ServiceURL, AccountID: wire.AccountID, Username: wire.Username, LoginID: wire.LoginID, Credential: wire.Credential, CredentialExpiresAt: expires}, nil
}

// Save replaces the login for service with p, atomically: a reader finds
// the old login or the new one, whole. The directories are created 0700
// and the file 0600, private to this user; an existing one that isn't, or
// is a symlink, is refused rather than written through.
func (s *Store) Save(service string, p Login) error {
	origin, path, err := s.locate(service, "logins")
	if err != nil {
		return err
	}
	p.CredentialExpiresAt = p.CredentialExpiresAt.UTC()
	if !p.valid(origin) {
		return ErrInvalidLogin
	}
	data, err := json.Marshal(p)
	if err != nil {
		return ErrInvalidLogin
	}
	data = append(data, '\n')
	return s.writeState(path, data, "cloud", "logins")
}

// writeState replaces the state file at path, in the package directory names
// lead to, creating what is missing on the way.
func (s *Store) writeState(path string, data []byte, names ...string) error {
	dir, err := s.openDirs(true, names...)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return replaceIn(dir, filepath.Base(path), data)
}

// replaceIn uses the same atomic replacement for all state, so a reader finds
// either the old file or the new file, whole. Everything it does is through
// dir, a checked package directory, which on Windows renames with POSIX
// semantics: readers of the old file keep it, and the name moves to the new
// one. Whatever would make the new file reachable by anyone else is refused
// before the temporary file exists.
func replaceIn(dir *os.Root, name string, data []byte) error {
	// Cleaned, as filepath.Join names every other object refused.
	dirPath := filepath.Clean(dir.Name())
	d, err := dir.Open(".")
	if err != nil {
		return inspecting(dirPath, inDir(dir.Name(), err))
	}
	labelled, err := passesLabel(d)
	_ = d.Close()
	if err != nil {
		return inspecting(dirPath, err)
	}
	if !labelled {
		return insecure(dirPath)
	}
	if err := checkIn(dir, name); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if err := mayCreate(filepath.Join(dir.Name(), name)); err != nil {
		return err
	}

	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	tmp := "." + hex.EncodeToString(random) + ".tmp"
	f, err := dir.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return inDir(dir.Name(), err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = inDir(dir.Name(), heldfile.Retry(func() error { return dir.Rename(tmp, name) }))
	}
	if err != nil {
		// A virus scan may be holding the new temporary file too.
		_ = heldfile.Retry(func() error { return dir.Remove(tmp) })
		return err
	}
	return nil
}

// Delete removes the login for service. There being none is not an error.
func (s *Store) Delete(service string) error {
	_, path, err := s.locate(service, "logins")
	if err != nil {
		return err
	}
	return s.removeState(path, "cloud", "logins")
}

// removeState removes the state file at path, in the package directory names
// lead to. Its being absent, or a directory on the way, is not an error, and
// creates nothing.
func (s *Store) removeState(path string, names ...string) error {
	dir, err := s.openDirs(false, names...)
	if errors.Is(err, errAbsent) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return removeIn(dir, filepath.Base(path))
}

// removeIn removes the state file name from dir, a checked package
// directory, as replaceIn replaces it, once checkIn accepts it. Its being gone
// already is not an error.
func removeIn(dir *os.Root, name string) error {
	if err := checkIn(dir, name); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	err := inDir(dir.Name(), heldfile.Retry(func() error { return dir.Remove(name) }))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// inDir names the files in err, from an operation in a root on dir, by their
// full paths, as an operation on the paths themselves would. The error it
// wraps is unchanged, so errors.Is and errors.As still find it.
func inDir(dir string, err error) error {
	switch e := err.(type) {
	case *os.LinkError:
		return &os.LinkError{Op: e.Op, Old: filepath.Join(dir, e.Old), New: filepath.Join(dir, e.New), Err: e.Err}
	case *fs.PathError:
		return &fs.PathError{Op: e.Op, Path: filepath.Join(dir, e.Path), Err: e.Err}
	}
	return err
}

// errAbsent is the walk finding no state root or package directory where one
// would be. Each public method turns it into its own answer for state that
// isn't there, so none returns it.
var errAbsent = errors.New("no such state directory")

// openDirs opens the package directory that names lead to, outermost first,
// each looked up and opened through its parent and checked as opened. The
// state root above them is opened by path: it is the user's to place, through
// a symlink if they like, and is not checked. With create, what is missing is
// made, private from the start; without it, anything missing is errAbsent.
// The caller closes the directory returned.
func (s *Store) openDirs(create bool, names ...string) (*os.Root, error) {
	if create {
		if _, err := os.Stat(s.root); errors.Is(err, fs.ErrNotExist) {
			if err := mayCreate(s.root); err != nil {
				return nil, err
			}
		}
		if err := os.MkdirAll(s.root, 0o700); err != nil {
			return nil, err
		}
	}
	dir, err := os.OpenRoot(s.root)
	if err != nil {
		if !create && errors.Is(err, fs.ErrNotExist) {
			return nil, errAbsent
		}
		return nil, err
	}
	for _, name := range names {
		next, err := openDir(dir, name, create)
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

// openDir opens the package directory name in parent, without following a
// link, and checks the directory it opened. With create, a missing one is
// made private from the start. It never removes a directory: after a
// mismatch, the name may hold someone else's.
func openDir(parent *os.Root, name string, create bool) (*os.Root, error) {
	path := filepath.Join(parent.Name(), name)
	looked, err := parent.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		if !create {
			return nil, errAbsent
		}
		if err := mayCreate(path); err != nil {
			return nil, err
		}
		// Another process may have made it meanwhile. Either way, what is
		// there now is what gets checked.
		if err := mkdirPrivate(parent, name); err != nil && !errors.Is(err, fs.ErrExist) {
			return nil, inDir(parent.Name(), err)
		}
		looked, err = parent.Lstat(name)
	}
	if err != nil {
		return nil, inspecting(path, inDir(parent.Name(), err))
	}
	if looked.Mode().Type() != fs.ModeDir {
		return nil, insecure(path)
	}
	dir, err := parent.OpenRoot(name)
	if err != nil {
		return nil, inspecting(path, inDir(parent.Name(), err))
	}
	if err := checkOpenedDir(path, looked, dir); err != nil {
		_ = dir.Close()
		return nil, err
	}
	return dir, nil
}

// checkOpenedDir checks dir, opened as path, where the look-up found looked.
// A root follows a link that stays inside it, so the directory opened must be
// the one looked up; then it must be private, judged through a handle to it.
func checkOpenedDir(path string, looked fs.FileInfo, dir *os.Root) error {
	info, err := dir.Stat(".")
	if err != nil {
		return inspecting(path, inDir(dir.Name(), err))
	}
	if !os.SameFile(looked, info) {
		return insecure(path)
	}
	f, err := dir.Open(".")
	if err != nil {
		return inspecting(path, inDir(dir.Name(), err))
	}
	defer func() { _ = f.Close() }()
	ok, err := privateHandle(f, info, true)
	if err != nil {
		return inspecting(path, err)
	}
	if !ok {
		return insecure(path)
	}
	return nil
}

// checkIn checks the state file name in dir, a checked package directory,
// without opening it for its data, so a private file this user can't read can
// still be replaced or removed: ErrNotFound when there is none, ErrInsecure
// when it is anything but a private regular file. The look-up itself is
// privateEntry's, since how to look a name up without reading it differs by
// platform.
func checkIn(dir *os.Root, name string) error {
	path := filepath.Join(dir.Name(), name)
	looked, private, err := privateEntry(dir, name)
	if errors.Is(err, fs.ErrNotExist) {
		return ErrNotFound
	}
	if err != nil {
		return inspecting(path, inDir(dir.Name(), err))
	}
	if !private || !looked.Mode().IsRegular() {
		return insecure(path)
	}
	return nil
}

// mayCreate refuses to create path unless what this process creates gets an
// owner it trusts.
func mayCreate(path string) error {
	ok, err := creatorTrusted()
	if err != nil {
		return err
	}
	if !ok {
		return insecure(path)
	}
	return nil
}

// insecure is ErrInsecure for the object at path.
func insecure(path string) error { return fmt.Errorf("%w: %s", ErrInsecure, path) }

// inspecting is err from looking at, or opening to look at, the object at
// path. An object this user isn't allowed to inspect is refused as one other
// users can reach would be; any other error is unchanged.
func inspecting(path string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return insecure(path)
	}
	return err
}
