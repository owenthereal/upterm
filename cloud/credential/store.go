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
	ErrNotFound     = errors.New("no Upterm Cloud CLI login")
	ErrInsecure     = errors.New("the Upterm Cloud credential path is a symlink, or other users can reach it")
	ErrInvalidLogin = errors.New("invalid Upterm Cloud CLI login")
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
func (s *Store) LockCurrent(ctx context.Context) (func(), error) {
	path, err := s.cloudPath("current.lock")
	if err != nil {
		return nil, err
	}
	if err := s.prepareDirs(s.dirs("")); err != nil {
		return nil, err
	}
	if _, err := s.Current(); err != nil && !errors.Is(err, ErrInvalidLogin) {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if !info.Mode().IsRegular() || info.Size() != 0 || runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("%w: %s", ErrInsecure, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return sessiondir.LockFile(ctx, path)
}

// Current is the service the last login recorded, as its canonical origin:
// "" when there is none.
func (s *Store) Current() (string, error) {
	path, err := s.cloudPath("current")
	if err != nil {
		return "", err
	}
	data, err := readFile(path, s.dirs(""))
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	line := strings.TrimSuffix(string(data), "\n")
	origin, err := protocol.CanonicalServiceURL(line)
	if err != nil || origin != line {
		return "", fmt.Errorf("%w: %s", ErrInvalidLogin, path)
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
	return s.writeFile(path, []byte(origin+"\n"), s.dirs(""))
}

// ClearCurrent forgets the current service when it is service.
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
	if _, err := checkFile(path); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	return removeFile(path)
}

// LoadRelayTrust is ErrNotFound when the person authorized none.
func (s *Store) LoadRelayTrust(service string) (RelayTrust, error) {
	origin, path, err := s.locate(service, "relays")
	if err != nil {
		return RelayTrust{}, err
	}
	data, err := readFile(path, s.dirs("relays"))
	if err != nil {
		return RelayTrust{}, err
	}
	var trust RelayTrust
	fields := []string{"version", "service_url", "host", "port", "sequence"}
	present, err := protocol.DecodeFields(data, &trust, fields, false)
	if err != nil || len(present) != len(fields) || !trust.valid(origin) {
		return RelayTrust{}, fmt.Errorf("%w: %s", ErrInvalidLogin, path)
	}
	return trust, nil
}

// SaveRelayTrust records the relay and newest key set authorized for service.
func (s *Store) SaveRelayTrust(service string, t RelayTrust) error {
	origin, path, err := s.locate(service, "relays")
	if err != nil {
		return err
	}
	if !t.valid(origin) {
		return ErrInvalidLogin
	}
	data, err := json.Marshal(t)
	if err != nil {
		return ErrInvalidLogin
	}
	return s.writeFile(path, append(data, '\n'), s.dirs("relays"))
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

// dirs are the directories this package owns, outermost first. The state
// root above them is the user's to place, through a symlink if they like.
func (s *Store) dirs(directory string) []string {
	cloud := filepath.Join(s.root, "cloud")
	if directory == "" {
		return []string{cloud}
	}
	return []string{cloud, filepath.Join(cloud, directory)}
}

// Load reads the login saved for service: ErrNotFound when there is none.
func (s *Store) Load(service string) (Login, error) {
	origin, path, err := s.locate(service, "logins")
	if err != nil {
		return Login{}, err
	}
	data, err := readFile(path, s.dirs("logins"))
	if err != nil {
		return Login{}, err
	}
	p, err := decodeLogin(data)
	if err != nil || !p.valid(origin) {
		return Login{}, fmt.Errorf("%w: %s", ErrInvalidLogin, path)
	}
	return p, nil
}

// readFile applies the login's privacy and size rules to each state file.
// It reads through a root on the file's directory, which on Windows opens the
// file so that a save can still replace it meanwhile.
func readFile(path string, dirs []string) ([]byte, error) {
	for _, dir := range dirs {
		if exists, err := checkDir(dir); err != nil || !exists {
			if err == nil {
				err = ErrNotFound
			}
			return nil, err
		}
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, info, err := openFile(root, path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if !info.Mode().IsRegular() || !private(info) {
		return nil, fmt.Errorf("%w: %s", ErrInsecure, path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxLogin+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxLogin {
		return nil, fmt.Errorf("%w: %s", ErrInvalidLogin, path)
	}
	return data, nil
}

// openAttempts bounds how often openFile starts over because a save replaced
// the file between its check and its opening.
const openAttempts = 10

// openFile opens the state file at path for reading, in root, its directory.
// A root follows a link that stays inside it, so the name is checked first
// and the file opened must be the one checked; when a save replaced it in
// between, openFile starts over.
func openFile(root *os.Root, path string) (*os.File, fs.FileInfo, error) {
	name := filepath.Base(path)
	for attempt := 1; ; attempt++ {
		info, err := root.Lstat(name)
		checked, err := privateFile(path, info, inDir(root.Name(), err))
		if err != nil {
			return nil, nil, err
		}
		f, err := root.Open(name)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil, nil, ErrNotFound
			}
			// Most likely a link leading out of the directory, put in its
			// place since the check.
			return nil, nil, fmt.Errorf("%w: %s", ErrInsecure, path)
		}
		opened, err := f.Stat()
		if err == nil && os.SameFile(checked, opened) {
			return f, opened, nil
		}
		_ = f.Close()
		if err != nil {
			return nil, nil, err
		}
		if attempt == openAttempts {
			return nil, nil, fmt.Errorf("%w: %s", ErrInsecure, path)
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
	return s.writeFile(path, data, s.dirs("logins"))
}

// writeFile uses the same private directories and atomic replacement for all
// state, so a reader finds either the old file or the new file, whole. It
// replaces through a root on the file's directory, which on Windows renames
// with POSIX semantics: readers of the old file keep it, and the name moves
// to the new one.
func (s *Store) writeFile(path string, data []byte, dirs []string) error {
	if err := s.prepareDirs(dirs); err != nil {
		return err
	}
	if _, err := checkFile(path); err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	random := make([]byte, 8)
	if _, err := rand.Read(random); err != nil {
		return err
	}
	tmp := "." + hex.EncodeToString(random) + ".tmp"
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return inDir(root.Name(), err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = inDir(root.Name(), heldfile.Retry(func() error { return root.Rename(tmp, filepath.Base(path)) }))
	}
	if err != nil {
		// A virus scan may be holding the new temporary file too.
		_ = heldfile.Retry(func() error { return root.Remove(tmp) })
		return err
	}
	return nil
}

func (s *Store) prepareDirs(dirs []string) error {
	if err := os.MkdirAll(s.root, 0o700); err != nil {
		return err
	}
	for _, dir := range dirs {
		if err := makeDir(dir); err != nil {
			return err
		}
	}
	return nil
}

// Delete removes the login for service. There being none is not an error.
func (s *Store) Delete(service string) error {
	_, path, err := s.locate(service, "logins")
	if err != nil {
		return err
	}
	for _, dir := range s.dirs("logins") {
		if exists, err := checkDir(dir); err != nil || !exists {
			return err
		}
	}
	if _, err := checkFile(path); err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		return err
	}
	return removeFile(path)
}

// removeFile removes the state file at path through a root on its directory,
// as writeFile replaces it. Its being gone already is not an error.
func removeFile(path string) error {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err == nil {
		defer func() { _ = root.Close() }()
		err = inDir(root.Name(), heldfile.Retry(func() error { return root.Remove(filepath.Base(path)) }))
	}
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

// checkDir reports whether dir exists, as a directory private to this user
// and not a symlink.
func checkDir(dir string) (bool, error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if info.Mode().Type() != fs.ModeDir || !private(info) {
		return true, fmt.Errorf("%w: %s", ErrInsecure, dir)
	}
	return true, nil
}

// checkFile is checkDir for the login itself: ErrNotFound when it is
// absent, ErrInsecure when it is anything but a private regular file.
func checkFile(path string) (fs.FileInfo, error) {
	info, err := os.Lstat(path)
	return privateFile(path, info, err)
}

// privateFile is checkFile's rule for path, given what an Lstat of it said.
func privateFile(path string, info fs.FileInfo, err error) (fs.FileInfo, error) {
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !private(info) {
		return nil, fmt.Errorf("%w: %s", ErrInsecure, path)
	}
	return info, nil
}

// makeDir creates dir 0700, or accepts it when it is already private, and
// then secures it as the platform requires. A directory it created and could
// not secure is removed rather than left looking usable.
func makeDir(dir string) error {
	created := true
	if err := os.Mkdir(dir, 0o700); err != nil {
		if !errors.Is(err, fs.ErrExist) {
			return err
		}
		created = false
		if _, err := checkDir(dir); err != nil {
			return err
		}
	}
	if err := secureDir(dir); err != nil {
		if created {
			_ = os.Remove(dir)
		}
		return err
	}
	return nil
}
