package credential_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/owenthereal/upterm/cloud/credential"
)

func relayTrust() credential.RelayTrust {
	return credential.RelayTrust{Version: 1, ServiceURL: service, Host: "relay.example", Port: 22, Sequence: 3}
}

func relayTrustPath(root, origin string) string {
	sum := sha256.Sum256([]byte(origin))
	return filepath.Join(root, "cloud", "relays", hex.EncodeToString(sum[:])+".json")
}

func TestCurrentServiceRoundTrip(t *testing.T) {
	root := filepath.Join(t.TempDir(), "state")
	s := credential.New(root)
	if got, err := s.Current(); err != nil || got != "" {
		t.Fatalf("Current before any set = %q, %v", got, err)
	}
	if err := s.ClearCurrent(service); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(root); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reading or clearing missing state created it: %v", err)
	}
	for _, spelling := range []string{"https://Cloud.Example:443/", service} {
		if err := s.SetCurrent(spelling); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Current(); err != nil || got != service {
			t.Fatalf("Current = %q, %v; want %q", got, err, service)
		}
	}
	path := filepath.Join(root, "cloud", "current")
	if data, err := os.ReadFile(path); err != nil || string(data) != service+"\n" {
		t.Fatalf("current file = %q, %v", data, err)
	}
	requirePerm(t, filepath.Dir(path), 0o700)
	requirePerm(t, path, 0o600)
	if err := s.ClearCurrent("https://other.example"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Current(); err != nil || got != service {
		t.Fatalf("Current after clearing another service = %q, %v", got, err)
	}
	if err := s.SetCurrent("https://other.example/"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Current(); err != nil || got != "https://other.example" {
		t.Fatalf("Current after switching = %q, %v", got, err)
	}
	if err := s.ClearCurrent("https://OTHER.example:443/"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Current(); err != nil || got != "" {
		t.Fatalf("Current after clearing the same service = %q, %v", got, err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("current file remains: %v", err)
	}
	for _, bad := range []string{"", "http://cloud.example", "https://cloud.example/path"} {
		if err := s.SetCurrent(bad); err == nil {
			t.Errorf("SetCurrent(%q) accepted", bad)
		}
		if err := s.ClearCurrent(bad); err == nil {
			t.Errorf("ClearCurrent(%q) accepted", bad)
		}
	}
}

func TestCurrentServiceRefusesAnInsecureFile(t *testing.T) {
	t.Run("permissions", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("mode bits are not the boundary on Windows")
		}
		for _, target := range []string{"current", "cloud"} {
			t.Run(target, func(t *testing.T) {
				root := t.TempDir()
				s := credential.New(root)
				if err := s.SetCurrent(service); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(root, "cloud", "current")
				insecure, mode := path, os.FileMode(0o644)
				if target == "cloud" {
					insecure, mode = filepath.Dir(path), 0o755
				}
				if err := os.Chmod(insecure, mode); err != nil {
					t.Fatal(err)
				}
				if _, err := s.Current(); !errors.Is(err, credential.ErrInsecure) {
					t.Fatalf("Current: %v", err)
				}
				if err := s.SetCurrent("https://other.example"); !errors.Is(err, credential.ErrInsecure) {
					t.Fatalf("SetCurrent: %v", err)
				}
				if err := s.ClearCurrent(service); !errors.Is(err, credential.ErrInsecure) {
					t.Fatalf("ClearCurrent: %v", err)
				}
				if data, err := os.ReadFile(path); err != nil || string(data) != service+"\n" {
					t.Fatalf("insecure current file changed: %q, %v", data, err)
				}
			})
		}
	})
	for name, content := range map[string]string{
		"empty": "", "two origins": service + "\nhttps://other.example\n",
		"blank line": service + "\n\n", "space": service + " \n",
		"path": service + "/path\n", "http": "http://cloud.example\n",
		"noncanonical": "https://Cloud.Example:443/\n", "json": `{"service_url":"https://cloud.example"}`,
		"oversized": strings.Repeat("x", 64*1024+1),
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "cloud"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, "cloud", "current"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := credential.New(root).Current(); !errors.Is(err, credential.ErrInvalidCurrent) || errors.Is(err, credential.ErrInvalidLogin) {
				t.Fatalf("Current = %q, %v", got, err)
			}
		})
	}
}

func TestRelayTrustRoundTrip(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	if _, err := s.LoadRelayTrust(service); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("LoadRelayTrust before save: %v", err)
	}
	trust := relayTrust()
	if err := s.SaveRelayTrust("https://Cloud.Example:443/", trust); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LoadRelayTrust("https://CLOUD.example/"); err != nil || got != trust {
		t.Fatalf("LoadRelayTrust = %+v, %v", got, err)
	}
	path := relayTrustPath(root, service)
	want := "{\"version\":1,\"service_url\":\"https://cloud.example\",\"host\":\"relay.example\",\"port\":22,\"sequence\":3}\n"
	if data, err := os.ReadFile(path); err != nil || string(data) != want {
		t.Fatalf("relay file = %q, %v; want %q", data, err, want)
	}
	requirePerm(t, filepath.Join(root, "cloud"), 0o700)
	requirePerm(t, filepath.Dir(path), 0o700)
	requirePerm(t, path, 0o600)
	trust.Host, trust.Port, trust.Sequence = "::1", 2222, 4
	if err := s.SaveRelayTrust(service, trust); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LoadRelayTrust(service); err != nil || got != trust {
		t.Fatalf("replacement = %+v, %v", got, err)
	}
	if _, err := s.LoadRelayTrust("https://other.example"); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("another service found the record: %v", err)
	}
}

func TestRelayTrustRejectsAnotherServicesFile(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	trust := relayTrust()
	trust.ServiceURL = "https://other.example"
	if err := s.SaveRelayTrust(trust.ServiceURL, trust); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(relayTrustPath(root, trust.ServiceURL))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(relayTrustPath(root, service), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.LoadRelayTrust(service); !errors.Is(err, credential.ErrInvalidRelayTrust) || errors.Is(err, credential.ErrInvalidLogin) {
		t.Fatalf("LoadRelayTrust = %+v, %v", got, err)
	}
}

func TestRelayTrustRejectsInvalidContent(t *testing.T) {
	for name, change := range map[string]func(*credential.RelayTrust){
		"version":          func(p *credential.RelayTrust) { p.Version = 2 },
		"service":          func(p *credential.RelayTrust) { p.ServiceURL = "https://other.example" },
		"service spelling": func(p *credential.RelayTrust) { p.ServiceURL = "https://CLOUD.example" },
		"no host":          func(p *credential.RelayTrust) { p.Host = "" },
		"host spelling":    func(p *credential.RelayTrust) { p.Host = "Relay.Example" },
		"host port":        func(p *credential.RelayTrust) { p.Host = "relay.example:22" },
		"no port":          func(p *credential.RelayTrust) { p.Port = 0 },
		"no sequence":      func(p *credential.RelayTrust) { p.Sequence = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			s := credential.New(t.TempDir())
			trust := relayTrust()
			change(&trust)
			if err := s.SaveRelayTrust(service, trust); !errors.Is(err, credential.ErrInvalidRelayTrust) || errors.Is(err, credential.ErrInvalidLogin) {
				t.Fatalf("SaveRelayTrust: %v", err)
			}
			if _, err := s.LoadRelayTrust(service); !errors.Is(err, credential.ErrNotFound) {
				t.Fatalf("invalid record was saved: %v", err)
			}
		})
	}
	valid := `{"version":1,"service_url":"https://cloud.example","host":"relay.example","port":22,"sequence":3}`
	for name, content := range map[string]string{
		"unknown":         strings.Replace(valid, `{`, `{"extra":1,`, 1),
		"duplicate":       strings.Replace(valid, `{`, `{"port":2222,`, 1),
		"case alias":      strings.Replace(valid, `"host"`, `"Host"`, 1),
		"missing":         strings.Replace(valid, `,"sequence":3`, ``, 1),
		"null field":      strings.Replace(valid, `"port":22`, `"port":null`, 1),
		"version value":   strings.Replace(valid, `"version":1`, `"version":2`, 1),
		"host value":      strings.Replace(valid, `relay.example`, `Relay.Example`, 1),
		"zero sequence":   strings.Replace(valid, `"sequence":3`, `"sequence":0`, 1),
		"string sequence": strings.Replace(valid, `"sequence":3`, `"sequence":"3"`, 1),
		"empty":           "", "null": "null", "trailing": valid + "{}",
		"oversized": valid + strings.Repeat(" ", 64*1024),
	} {
		t.Run("file/"+name, func(t *testing.T) {
			root := t.TempDir()
			path := relayTrustPath(root, service)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := credential.New(root).LoadRelayTrust(service); !errors.Is(err, credential.ErrInvalidRelayTrust) || errors.Is(err, credential.ErrInvalidLogin) {
				t.Fatalf("LoadRelayTrust = %+v, %v", got, err)
			}
		})
	}
}

// An invalid state file is reported as what it is, at its path, whether its
// content is malformed or too large to be one.
func TestInvalidStateFilesNameTheirKind(t *testing.T) {
	for name, content := range map[string]string{
		"malformed": "not valid",
		"oversized": strings.Repeat("x", 64*1024+1),
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			s := credential.New(root)
			if err := s.SetCurrent(service); err != nil {
				t.Fatal(err)
			}
			if err := s.SaveRelayTrust(service, relayTrust()); err != nil {
				t.Fatal(err)
			}
			if err := s.Save(service, login()); err != nil {
				t.Fatal(err)
			}
			current := filepath.Join(root, "cloud", "current")
			relay := relayTrustPath(root, service)
			saved := loginPath(root, service)
			for _, path := range []string{current, relay, saved} {
				if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.Current(); err == nil || err.Error() != "invalid Upterm Cloud current service: "+current {
				t.Errorf("Current: %v", err)
			}
			if _, err := s.LoadRelayTrust(service); err == nil || err.Error() != "invalid Upterm Cloud relay trust: "+relay {
				t.Errorf("LoadRelayTrust: %v", err)
			}
			if _, err := s.Load(service); err == nil || err.Error() != "invalid Upterm Cloud CLI login: "+saved {
				t.Errorf("Load: %v", err)
			}
		})
	}
}

// A current-service file without the trailing newline is still read.
func TestCurrentReadsAnOriginWithoutATrailingNewline(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	if err := s.SetCurrent(service); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cloud", "current"), []byte(service), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Current(); err != nil || got != service {
		t.Fatalf("Current = %q, %v", got, err)
	}
}

// A login takes the lock and replaces a current-service file that is invalid.
func TestALoginCanReplaceAnInvalidCurrentService(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	if err := s.SetCurrent(service); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "cloud", "current"), []byte("not an origin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Current(); !errors.Is(err, credential.ErrInvalidCurrent) {
		t.Fatalf("Current = %q, %v", got, err)
	}
	release, err := s.LockCurrent(t.Context())
	if err != nil {
		t.Fatalf("LockCurrent over an invalid current service: %v", err)
	}
	defer release()
	if err := s.SetCurrent(service); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Current(); err != nil || got != service {
		t.Fatalf("Current after the login = %q, %v", got, err)
	}
}

// The lock is refused when what stands at the current-service file's place
// is not a file: only an invalid one is the lock's to look past.
func TestLockCurrentRefusesACurrentServiceThatIsNotAFile(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	if err := s.SetCurrent(service); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "cloud", "current")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Current(); !errors.Is(err, credential.ErrInsecure) {
		t.Fatalf("Current: %v", err)
	}
	release, err := s.LockCurrent(t.Context())
	if !errors.Is(err, credential.ErrInsecure) {
		if release != nil {
			release()
		}
		t.Fatalf("LockCurrent: %v", err)
	}
}

func TestRelayTrustRejectsInsecureFiles(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("mode bits are not the boundary on Windows")
	}
	for _, target := range []string{"file", "relays", "cloud"} {
		t.Run(target, func(t *testing.T) {
			root := t.TempDir()
			s := credential.New(root)
			if err := s.SaveRelayTrust(service, relayTrust()); err != nil {
				t.Fatal(err)
			}
			path := relayTrustPath(root, service)
			insecure, mode := path, os.FileMode(0o644)
			switch target {
			case "relays":
				insecure, mode = filepath.Dir(path), 0o755
			case "cloud":
				insecure, mode = filepath.Join(root, "cloud"), 0o755
			}
			original, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(insecure, mode); err != nil {
				t.Fatal(err)
			}
			if _, err := s.LoadRelayTrust(service); !errors.Is(err, credential.ErrInsecure) {
				t.Fatalf("LoadRelayTrust: %v", err)
			}
			next := relayTrust()
			next.Sequence++
			if err := s.SaveRelayTrust(service, next); !errors.Is(err, credential.ErrInsecure) {
				t.Fatalf("SaveRelayTrust: %v", err)
			}
			if data, err := os.ReadFile(path); err != nil || string(data) != string(original) {
				t.Fatalf("insecure relay file changed: %q, %v", data, err)
			}
		})
	}
}

func TestStateRejectsSymlinksAndDirectories(t *testing.T) {
	for _, kind := range []string{"current", "relay"} {
		for _, target := range []string{"file", "directory", "cloud", "file is directory"} {
			t.Run(kind+"/"+target, func(t *testing.T) {
				root, elsewhere := t.TempDir(), t.TempDir()
				path := filepath.Join(root, "cloud", "current")
				real := filepath.Join(elsewhere, "cloud", "current")
				if kind == "relay" {
					path, real = relayTrustPath(root, service), relayTrustPath(elsewhere, service)
					if err := credential.New(elsewhere).SaveRelayTrust(service, relayTrust()); err != nil {
						t.Fatal(err)
					}
				} else if err := credential.New(elsewhere).SetCurrent(service); err != nil {
					t.Fatal(err)
				}
				link, to := path, real
				switch target {
				case "directory":
					link, to = filepath.Dir(path), filepath.Dir(real)
				case "cloud":
					link, to = filepath.Join(root, "cloud"), filepath.Join(elsewhere, "cloud")
				}
				if err := os.MkdirAll(filepath.Dir(link), 0o700); err != nil {
					t.Fatal(err)
				}
				if target == "file is directory" {
					if err := os.Mkdir(path, 0o700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Symlink(to, link); err != nil {
					if runtime.GOOS == "windows" {
						t.Skipf("can't create a symlink here: %v", err)
					}
					t.Fatal(err)
				}
				original, err := os.ReadFile(real)
				if err != nil {
					t.Fatal(err)
				}
				s := credential.New(root)
				if kind == "relay" {
					if _, err := s.LoadRelayTrust(service); !errors.Is(err, credential.ErrInsecure) {
						t.Fatalf("LoadRelayTrust: %v", err)
					}
					next := relayTrust()
					next.Sequence++
					if err := s.SaveRelayTrust(service, next); !errors.Is(err, credential.ErrInsecure) {
						t.Fatalf("SaveRelayTrust: %v", err)
					}
				} else {
					if _, err := s.Current(); !errors.Is(err, credential.ErrInsecure) {
						t.Fatalf("Current: %v", err)
					}
					if err := s.SetCurrent("https://other.example"); !errors.Is(err, credential.ErrInsecure) {
						t.Fatalf("SetCurrent: %v", err)
					}
					if err := s.ClearCurrent(service); !errors.Is(err, credential.ErrInsecure) {
						t.Fatalf("ClearCurrent: %v", err)
					}
				}
				if data, err := os.ReadFile(real); err != nil || string(data) != string(original) {
					t.Fatalf("link target changed: %q, %v", data, err)
				}
				if _, err := os.Lstat(link); err != nil {
					t.Fatalf("removed the refused path: %v", err)
				}
			})
		}
	}
}

// A link to another private file in the same directory is refused too, not
// only one that leads out of it.
func TestStateRefusesALinkToAFileBesideIt(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	if err := s.SetCurrent(service); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(root, "cloud")
	if err := os.Rename(filepath.Join(dir, "current"), filepath.Join(dir, "target")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("target", filepath.Join(dir, "current")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("can't create a symlink here: %v", err)
		}
		t.Fatal(err)
	}
	if got, err := s.Current(); !errors.Is(err, credential.ErrInsecure) {
		t.Fatalf("Current = %q, %v", got, err)
	}
}

func TestDeleteKeepsTheRelayTrust(t *testing.T) {
	root := t.TempDir()
	s := credential.New(root)
	if err := s.Save(service, login()); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveRelayTrust(service, relayTrust()); err != nil {
		t.Fatal(err)
	}
	if err := s.SetCurrent(service); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(service); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(service); !errors.Is(err, credential.ErrNotFound) {
		t.Fatalf("login remains: %v", err)
	}
	if got, err := s.LoadRelayTrust(service); err != nil || got != relayTrust() {
		t.Fatalf("relay trust after delete = %+v, %v", got, err)
	}
	if got, err := s.Current(); err != nil || got != service {
		t.Fatalf("current service after delete = %q, %v", got, err)
	}
}

func TestStateWritesAreAtomic(t *testing.T) {
	for _, kind := range []string{"current", "relay"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			s := credential.New(root)
			first, next := relayTrust(), relayTrust()
			next.Sequence++
			save := func(second bool) error {
				if kind == "current" {
					if second {
						return s.SetCurrent("https://other.example")
					}
					return s.SetCurrent(service)
				}
				if second {
					return s.SaveRelayTrust(service, next)
				}
				return s.SaveRelayTrust(service, first)
			}
			if err := save(false); err != nil {
				t.Fatal(err)
			}
			var wg sync.WaitGroup
			stop, writerErr := make(chan struct{}), make(chan error, 1)
			wg.Go(func() {
				defer close(stop)
				for i := 0; i < 100; i++ {
					if err := save(i%2 == 0); err != nil {
						writerErr <- err
						return
					}
				}
			})
			defer wg.Wait()
			for done := false; !done; {
				select {
				case <-stop:
					done = true
				default:
				}
				if kind == "current" {
					if got, err := s.Current(); err != nil || got != service && got != "https://other.example" {
						t.Fatalf("reader saw %q, %v", got, err)
					}
				} else if got, err := s.LoadRelayTrust(service); err != nil || got != first && got != next {
					t.Fatalf("reader saw %+v, %v", got, err)
				}
			}
			select {
			case err := <-writerErr:
				t.Fatal(err)
			default:
			}
			dir := filepath.Join(root, "cloud")
			if kind == "relay" {
				dir = filepath.Join(dir, "relays")
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatalf("state directory has leftover files: %v, %v", entries, err)
			}
		})
	}
}

// Saves that race to make a fresh state root and its directories all
// succeed, each keeping its own record.
func TestConcurrentFirstSavesAllSucceed(t *testing.T) {
	const saves = 8
	s := credential.New(filepath.Join(t.TempDir(), "state"))
	trust := func(i int) credential.RelayTrust {
		r := relayTrust()
		r.ServiceURL = fmt.Sprintf("https://c%d.example", i)
		return r
	}
	start := make(chan struct{})
	errs := make([]error, saves)
	var wg sync.WaitGroup
	for i := range saves {
		wg.Go(func() {
			<-start
			errs[i] = s.SaveRelayTrust(trust(i).ServiceURL, trust(i))
		})
	}
	close(start)
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Errorf("SaveRelayTrust(%s): %v", trust(i).ServiceURL, err)
		}
	}
	for i := range saves {
		want := trust(i)
		if got, err := s.LoadRelayTrust(want.ServiceURL); err != nil || got != want {
			t.Errorf("LoadRelayTrust(%s) = %+v, %v; want %+v", want.ServiceURL, got, err, want)
		}
	}
}
