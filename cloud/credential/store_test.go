package credential_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/credential"
)

const (
	service   = "https://cloud.example"
	accountID = "11111111-1111-4111-8111-111111111111"
	loginID   = "66666666-6666-4666-8666-666666666666"
	otherID   = "77777777-7777-4777-8777-777777777777"
)

func profile() credential.Profile {
	return credential.Profile{
		Version:             1,
		ServiceURL:          service,
		AccountID:           accountID,
		Username:            "owner",
		LoginID:             loginID,
		Credential:          "utc1_sentinel-bearer",
		CredentialExpiresAt: time.Date(2026, 11, 22, 13, 0, 0, 500, time.UTC),
	}
}

// profilePath is where the file for service lives under root, by the rule
// itself rather than by asking the store.
func profilePath(root, origin string) string {
	sum := sha256.Sum256([]byte(origin))
	return filepath.Join(root, "cloud", "profiles", hex.EncodeToString(sum[:])+".json")
}

func requirePerm(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return // the directory's DACL is the boundary there, not mode bits
	}
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != want {
		t.Fatalf("%s has mode %v, want %v", path, got, want)
	}
}

// openedFileInfo is path's FileInfo from an open handle. On Windows a Stat by
// path looks up the file's identity only when os.SameFile compares it, so two
// of them taken at one path always match; a handle's Stat holds the identity
// of the file it was taken from. The handle is closed before this returns, so
// it never holds the file against a save.
func openedFileInfo(t *testing.T, path string) os.FileInfo {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestProfileModeAndAtomicWrite(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	p := profile()
	if err := s.Save(service, p); err != nil {
		t.Fatal(err)
	}
	path := profilePath(root, service)
	if got, err := s.Path("https://Cloud.Example:443/"); err != nil || got != path {
		t.Fatalf("Path = %q, %v; want %q", got, err, path)
	}
	requirePerm(t, filepath.Join(root, "cloud"), 0o700)
	requirePerm(t, filepath.Join(root, "cloud", "profiles"), 0o700)
	requirePerm(t, path, 0o600)

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(data, &fields); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"version": 1.0, "service_url": service, "account_id": accountID, "username": "owner", "login_id": loginID, "credential": "utc1_sentinel-bearer", "credential_expires_at": "2026-11-22T13:00:00.0000005Z"}
	if len(fields) != len(want) {
		t.Fatalf("file has fields %v, want exactly %v", fields, want)
	}
	for k, v := range want {
		if fields[k] != v {
			t.Fatalf("%s = %v, want %v", k, fields[k], v)
		}
	}
	if got, err := s.Load("https://CLOUD.example/"); err != nil || got != p {
		t.Fatalf("Load = %+v, %v", got, err)
	}

	// A save replaces the file by rename: never rewritten in place, and no
	// temporary file is left beside it.
	before := openedFileInfo(t, path)
	next := p
	next.LoginID = otherID
	if err := s.Save(service, next); err != nil {
		t.Fatal(err)
	}
	after := openedFileInfo(t, path)
	if os.SameFile(before, after) {
		t.Fatal("the profile was rewritten in place")
	}
	requirePerm(t, path, 0o600)
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 {
		t.Fatalf("profiles directory holds %v, %v", entries, err)
	}

	// A reader sees one whole profile or the other, never a partial file.
	var wg sync.WaitGroup
	stop := make(chan struct{})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			q := p
			if i%2 == 1 {
				q = next
			}
			if err := s.Save(service, q); err != nil {
				t.Error(err)
				break
			}
		}
		close(stop)
	}()
	for done := false; !done; {
		select {
		case <-stop:
			done = true
		default:
		}
		got, err := s.Load(service)
		if err != nil || (got != p && got != next) {
			t.Fatalf("reader saw %+v, %v", got, err)
		}
	}
	wg.Wait()
}

// A credential file, or a directory holding one, that anyone but this user
// can reach is refused, never read or written through.
func TestProfileRejectsInsecureFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not the boundary on Windows")
	}
	for _, target := range []string{"file", "profiles", "cloud"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			s := credential.New(root)
			if err := s.Save(service, profile()); err != nil {
				t.Fatal(err)
			}
			path := profilePath(root, service)
			insecure, mode := map[string]string{"file": path, "profiles": filepath.Dir(path), "cloud": filepath.Dir(filepath.Dir(path))}[target], os.FileMode(0o755)
			if target == "file" {
				mode = 0o644
			}
			if err := os.Chmod(insecure, mode); err != nil {
				t.Fatal(err)
			}
			original, _ := os.ReadFile(path)
			if _, err := s.Load(service); !errors.Is(err, credential.ErrInsecure) {
				t.Fatalf("Load: %v", err)
			}
			next := profile()
			next.LoginID = otherID
			if err := s.Save(service, next); !errors.Is(err, credential.ErrInsecure) {
				t.Fatalf("Save: %v", err)
			}
			if err := s.Delete(service); !errors.Is(err, credential.ErrInsecure) {
				t.Fatalf("Delete: %v", err)
			}
			if data, _ := os.ReadFile(path); string(data) != string(original) {
				t.Fatal("an insecure profile was changed")
			}
		})
	}
}

func TestProfileRejectsSymlink(t *testing.T) {
	for _, target := range []string{"file", "profiles", "cloud"} {
		t.Run(target, func(t *testing.T) {
			root, elsewhere := t.TempDir(), t.TempDir()
			path := profilePath(root, service)
			// The link's target is a well-formed private profile, so only the
			// link itself can be the reason it is refused.
			if err := credential.New(elsewhere).Save(service, profile()); err != nil {
				t.Fatal(err)
			}
			real := profilePath(elsewhere, service)
			link, to := path, real
			switch target {
			case "profiles":
				link, to = filepath.Dir(path), filepath.Dir(real)
			case "cloud":
				link, to = filepath.Dir(filepath.Dir(path)), filepath.Dir(filepath.Dir(real))
			}
			if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(to, link); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("can't create a symlink here: %v", err)
				}
				t.Fatal(err)
			}
			original, _ := os.ReadFile(real)
			s := credential.New(root)
			if _, err := s.Load(service); !errors.Is(err, credential.ErrInsecure) {
				t.Fatalf("Load: %v", err)
			}
			next := profile()
			next.LoginID = otherID
			if err := s.Save(service, next); !errors.Is(err, credential.ErrInsecure) {
				t.Fatalf("Save: %v", err)
			}
			if err := s.Delete(service); !errors.Is(err, credential.ErrInsecure) {
				t.Fatalf("Delete: %v", err)
			}
			if data, _ := os.ReadFile(real); string(data) != string(original) {
				t.Fatal("wrote through a symlink")
			}
			if _, err := os.Lstat(link); err != nil {
				t.Fatalf("removed the symlink: %v", err)
			}
			entries, _ := os.ReadDir(filepath.Dir(real))
			if len(entries) != 1 {
				t.Fatalf("left files beside the link's target: %v", entries)
			}
		})
	}
}

func TestProfileDelete(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	if _, err := s.Load(service); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("Load before any save: %v", err)
	}
	if err := s.Delete(service); err != nil {
		t.Fatalf("Delete before any save: %v", err)
	}
	if err := s.Save(service, profile()); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(service); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(service); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("Load after delete: %v", err)
	}
	if _, err := os.Lstat(profilePath(root, service)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("file remains: %v", err)
	}
}

// Only a complete, well-formed profile for exactly this service is saved or
// loaded.
func TestProfileRejectsInvalidContent(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	for name, change := range map[string]func(*credential.Profile){
		"version":    func(p *credential.Profile) { p.Version = 2 },
		"service":    func(p *credential.Profile) { p.ServiceURL = "https://other.example" },
		"spelling":   func(p *credential.Profile) { p.ServiceURL = "https://CLOUD.example" },
		"account":    func(p *credential.Profile) { p.AccountID = "account" },
		"username":   func(p *credential.Profile) { p.Username = "Owner" },
		"login":      func(p *credential.Profile) { p.LoginID = "" },
		"credential": func(p *credential.Profile) { p.Credential = "bearer token" },
		"no expiry":  func(p *credential.Profile) { p.CredentialExpiresAt = time.Time{} },
	} {
		p := profile()
		change(&p)
		if err := s.Save(service, p); !errors.Is(err, credential.ErrInvalidProfile) {
			t.Errorf("%s: saved: %v", name, err)
		}
	}
	if _, err := s.Load(service); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("an invalid profile was written: %v", err)
	}
	// A time in another zone is the same instant, stored in UTC.
	p := profile()
	p.CredentialExpiresAt = p.CredentialExpiresAt.In(time.FixedZone("x", 3600))
	if err := s.Save(service, p); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Load(service); err != nil || got != profile() {
		t.Fatalf("Load = %+v, %v", got, err)
	}

	valid, err := os.ReadFile(profilePath(root, service))
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"unknown field":  strings.Replace(string(valid), `{`, `{"extra":1,`, 1),
		"duplicate":      strings.Replace(string(valid), `{`, `{"login_id":"`+otherID+`",`, 1),
		"case alias":     strings.Replace(string(valid), `"username"`, `"Username"`, 1),
		"missing":        strings.Replace(string(valid), `"username":"owner",`, ``, 1),
		"offset expiry":  strings.Replace(string(valid), `0005Z"`, `0005+00:00"`, 1),
		"other service":  strings.Replace(string(valid), service, "https://other.example", 1),
		"trailing":       string(valid) + "{}",
		"empty":          "",
		"null":           "null",
		"oversized":      string(valid) + strings.Repeat(" ", 64*1024),
		"newer version":  strings.Replace(string(valid), `"version":1`, `"version":2`, 1),
		"string version": strings.Replace(string(valid), `"version":1`, `"version":"1"`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if content == string(valid) {
				t.Fatal("the edit did not apply")
			}
			if err := os.WriteFile(profilePath(root, service), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := s.Load(service); !errors.Is(err, credential.ErrInvalidProfile) {
				t.Fatalf("Load = %+v, %v", got, err)
			}
		})
	}
	for _, bad := range []string{"", "http://cloud.example", "https://cloud.example/path"} {
		if _, err := s.Path(bad); err == nil {
			t.Errorf("Path(%q) accepted", bad)
		}
	}
}
