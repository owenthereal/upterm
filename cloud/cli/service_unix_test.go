//go:build !windows

package cli

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/host/sessiondir"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
)

// rememberingService adds the login/logout endpoints to the existing real
// relay fixture. Session requests still reach its original start endpoint.
func rememberingService(t *testing.T) (*cloudFixture, *fakeCloud) {
	t.Helper()
	f := startCloudService(t)
	target, err := url.Parse(f.origin)
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = cloudTransport
	api := &fakeCloud{interval: 5, polls: []pollAnswer{approved}, logout: http.StatusNoContent}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/logins" || r.URL.Path == pollPath || r.URL.Path == "/v1/logout" {
			api.ServeHTTP(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	f.origin = srv.URL
	f.caFile = writeCA(t, srv)
	api.mu.Lock()
	api.origin = srv.URL
	api.mu.Unlock()
	return f, api
}

func TestLoginRemembersItsService(t *testing.T) {
	f, api := rememberingService(t)
	isolateCloud(t, "")
	_, stderr, code := f.upterm(t, "login", "--no-browser", "--login-server", f.origin)
	require.Equal(t, 0, code, stderr)
	current, err := credential.New(utils.UptermStateDir()).Current()
	require.NoError(t, err)
	require.Equal(t, f.origin, current)
	require.Equal(t, 1, api.count(pollPath))
	_, stderr, code = f.upterm(t, "host", "--as", "work", "--detach", "--accept", "--", "true")
	require.Equal(t, 0, code, stderr)
	f.awaitExit(t)
	starts, _ := f.sent()
	require.Len(t, starts, 1)
	registrations, _ := f.policy.seen()
	require.Len(t, registrations, 1)
}

func TestTheEnvironmentAndConfigOverrideTheRememberedService(t *testing.T) {
	for _, source := range []string{"environment", "config", "command line"} {
		t.Run(source, func(t *testing.T) {
			a, b, c := startCloudService(t), startCloudService(t), startCloudService(t)
			config := serviceConfig(a.origin)
			if source == "environment" || source == "command line" {
				config = serviceConfig(c.origin)
			}
			isolateCloud(t, config)
			for _, f := range []*cloudFixture{a, b, c} {
				saveTestLogin(t, f.origin)
			}
			require.NoError(t, credential.New(utils.UptermStateDir()).SetCurrent(b.origin))
			chosen := a
			var env []string
			args := []string{"host", "--as", "work", "--detach", "--accept"}
			if source != "config" {
				env = append(env, "UPTERM_LOGIN_SERVER="+a.origin)
			}
			if source == "command line" {
				chosen = c
				args = append(args, "--login-server", c.origin)
			}
			env = append(env, "UPTERMTEST_CA_FILE="+chosen.caFile)
			_, stderr, code := runBuilt(t, trustingBinary(t), env, append(args, "--", "true")...)
			require.Equal(t, 0, code, stderr)
			chosen.awaitExit(t)
			for _, f := range []*cloudFixture{a, b, c} {
				starts, _ := f.sent()
				want := 0
				if f == chosen {
					want = 1
				}
				require.Len(t, starts, want)
			}
		})
	}
}

func TestLogoutForgetsTheCurrentService(t *testing.T) {
	for _, same := range []bool{true, false} {
		t.Run(fmt.Sprint(same), func(t *testing.T) {
			a, apiA := rememberingService(t)
			b, apiB := rememberingService(t)
			isolateCloud(t, "")
			saveTestLogin(t, a.origin)
			saveTestLogin(t, b.origin)
			store := credential.New(utils.UptermStateDir())
			require.NoError(t, store.SetCurrent(b.origin))
			target, api := b, apiB
			args := []string{"logout"}
			if !same {
				target, api = a, apiA
				args = append(args, "--login-server", a.origin)
			}
			stdout, stderr, code := target.upterm(t, args...)
			require.Equal(t, 0, code, stderr)
			require.Equal(t, "Logged out of "+target.origin+".\n", stdout)
			require.Equal(t, 1, api.count("/v1/logout"))
			_, err := store.Load(target.origin)
			require.ErrorIs(t, err, credential.ErrNotFound)
			current, err := store.Current()
			require.NoError(t, err)
			if same {
				require.Empty(t, current)
				proxy, proxied := refusingProxy(t)
				stdout, stderr, code = runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + b.caFile, "HTTPS_PROXY=" + proxy}, "host", "--as", "work", "--accept", "--", "true")
				require.Equal(t, 1, code)
				require.Empty(t, stdout)
				require.Equal(t, "upterm: Not logged in to https://cloud.upterm.dev. Run upterm login first.\n(see "+utils.UptermLogFilePath()+")\n", stderr)
				require.Empty(t, proxied())
				return
			}
			require.Equal(t, b.origin, current)
			_, stderr, code = b.upterm(t, "host", "--as", "work", "--detach", "--accept", "--", "true")
			require.Equal(t, 0, code, stderr)
			b.awaitExit(t)
		})
	}
}

func TestLoggingOutOfAnotherServiceReturnsToTheDefaultAccount(t *testing.T) {
	f, api := rememberingService(t)
	isolateCloud(t, "")
	saved := saveTestLogin(t, defaultLoginServer)
	_, stderr, code := f.upterm(t, "login", "--no-browser", "--login-server", f.origin)
	require.Equal(t, 0, code, stderr)
	store := credential.New(utils.UptermStateDir())
	current, err := store.Current()
	require.NoError(t, err)
	require.Equal(t, f.origin, current)
	stdout, stderr, code := f.upterm(t, "logout")
	require.Equal(t, 0, code, stderr)
	require.Equal(t, "Logged out of "+f.origin+".\n", stdout)
	require.Equal(t, 1, api.count("/v1/logout"))
	current, err = store.Current()
	require.NoError(t, err)
	require.Empty(t, current)
	requests := len(api.seen())
	starts, _ := f.sent()
	proxy, proxied := refusingProxy(t)
	stdout, stderr, code = runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + f.caFile, "HTTPS_PROXY=" + proxy}, "whoami")
	require.Equal(t, 1, code)
	require.Equal(t, "owner at https://cloud.upterm.dev (expires "+saved.CredentialExpiresAt.UTC().Format("2006-01-02")+")\n", stdout)
	require.Equal(t, "upterm: Upterm Cloud could not confirm this login just now.\n", stderr)
	targets := proxied()
	require.NotEmpty(t, targets)
	for _, target := range targets {
		require.Equal(t, "cloud.upterm.dev:443", target)
	}
	require.Len(t, api.seen(), requests)
	startsAfter, _ := f.sent()
	require.Equal(t, starts, startsAfter)
}

func TestARememberedServiceWithNoLoginSaysSo(t *testing.T) {
	f := startCloudService(t)
	isolateCloud(t, "")
	saveTestLogin(t, f.origin)
	store := credential.New(utils.UptermStateDir())
	require.NoError(t, store.SetCurrent(f.origin))
	require.NoError(t, store.Delete(f.origin))
	stdout, stderr, code := f.upterm(t, "host", "--as", "work", "--detach", "--accept", "--", "true")
	require.Equal(t, 1, code)
	require.Empty(t, stdout)
	require.Equal(t, "upterm: Not logged in to "+f.origin+". Run upterm login first.\n(see "+utils.UptermLogFilePath()+")\n", stderr)
	starts, _ := f.sent()
	require.Empty(t, starts)
}

func TestAnExplicitlyEmptyCloudURLChangesNothing(t *testing.T) {
	for _, cmd := range []string{"login", "logout", "host"} {
		for _, flag := range [][]string{{"--login-server", ""}, {"--login-server="}} {
			t.Run(cmd+fmt.Sprint(flag), func(t *testing.T) {
				f, api := rememberingService(t)
				isolateCloud(t, "")
				login := saveTestLogin(t, f.origin)
				store := credential.New(utils.UptermStateDir())
				require.NoError(t, store.SetCurrent(f.origin))
				before, err := os.ReadFile(loginFile(t, f.origin))
				require.NoError(t, err)
				args := append([]string{cmd}, flag...)
				if cmd == "host" {
					args = append(args, "--as", "work", "--accept", "--", "true")
				}
				stdout, stderr, code := f.upterm(t, args...)
				require.Equal(t, 1, code)
				require.Empty(t, stdout)
				require.Equal(t, "upterm: --login-server is empty. Give the service's HTTPS origin, or leave the flag out to use the remembered service.\n", stderr)
				after, err := os.ReadFile(loginFile(t, f.origin))
				require.NoError(t, err)
				require.Equal(t, before, after)
				got, err := store.Load(f.origin)
				require.NoError(t, err)
				require.Equal(t, login, got)
				current, err := store.Current()
				require.NoError(t, err)
				require.Equal(t, f.origin, current)
				require.Empty(t, api.seen())
				starts, _ := f.sent()
				require.Empty(t, starts)
			})
		}
	}
}

func TestTheStartFailureNamesTheListForItsOwnService(t *testing.T) {
	isolateCloud(t, serviceConfig(serviceA))
	a := &startAPI{answers: []startAnswer{conflictAnswer(protocol.CodePredecessorChanged, testCloudSessionID, testLoginID)}}
	srv := httptest.NewTLSServer(a)
	t.Cleanup(srv.Close)
	saveTestLogin(t, srv.URL)
	stdout, stderr, code := runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + writeCA(t, srv)}, "host", "--as", "work", "--login-server", srv.URL, "--detach", "--accept", "--", "true")
	require.Equal(t, 1, code)
	require.Empty(t, stdout)
	require.Equal(t, "upterm: owner+work changed while starting. No session was replaced.\nRun upterm session list --login-server "+srv.URL+" --all to see it, then try again.\n(see "+utils.UptermLogFilePath()+")\n", stderr)
	require.Len(t, startsOf(t, a), 1)
}

func serviceCommand(t *testing.T, f *cloudFixture, args ...string) <-chan cliResult {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	cmd := exec.CommandContext(ctx, trustingBinary(t), args...)
	cmd.Env = builtEnv("UPTERMTEST_CA_FILE=" + f.caFile)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	require.NoError(t, cmd.Start())
	done, exited := make(chan cliResult, 1), make(chan struct{})
	go func() {
		_ = cmd.Wait()
		done <- cliResult{stdout: out.String(), stderr: errOut.String(), code: cmd.ProcessState.ExitCode()}
		close(exited)
	}()
	t.Cleanup(func() { cancel(); <-exited })
	return done
}

func TestConcurrentLoginAndLogoutKeepTheNewCurrentService(t *testing.T) {
	a, apiA := rememberingService(t)
	b, apiB := rememberingService(t)
	isolateCloud(t, "")
	saveTestLogin(t, a.origin)
	store := credential.New(utils.UptermStateDir())
	require.NoError(t, store.SetCurrent(a.origin))
	release, err := sessiondir.LockFile(context.Background(), filepath.Join(utils.UptermStateDir(), "cloud", "current.lock"))
	require.NoError(t, err)
	t.Cleanup(release)
	logoutDone := serviceCommand(t, a, "logout", "--login-server", a.origin)
	require.Eventually(t, func() bool { return apiA.count("/v1/logout") == 1 }, 10*time.Second, 10*time.Millisecond)
	loginDone := serviceCommand(t, b, "login", "--no-browser", "--login-server", b.origin)
	require.Eventually(t, func() bool { return apiB.count(pollPath) == 1 }, 10*time.Second, 10*time.Millisecond)
	for label, done := range map[string]<-chan cliResult{"logout": logoutDone, "login": loginDone} {
		select {
		case result := <-done:
			t.Fatalf("%s passed the held current-service lock: %+v", label, result)
		case <-time.After(100 * time.Millisecond):
		}
	}
	current, err := store.Current()
	require.NoError(t, err)
	require.Equal(t, a.origin, current)
	// Model B's current selection inside the held critical section before A
	// can clear it. B's actual login still finishes after the lock is released.
	require.NoError(t, store.SetCurrent(b.origin))
	release()
	for _, done := range []<-chan cliResult{logoutDone, loginDone} {
		result := <-done
		require.Equal(t, 0, result.code, result.stderr)
	}
	current, err = store.Current()
	require.NoError(t, err)
	require.Equal(t, b.origin, current)
	_, err = store.Load(a.origin)
	require.ErrorIs(t, err, credential.ErrNotFound)
	_, err = store.Load(b.origin)
	require.NoError(t, err)
}

func TestLogoutKeepsALoginReplacedDuringItsRequest(t *testing.T) {
	isolateCloud(t, "")
	old := saveTestLogin(t, testCloudURL)
	store := credential.New(utils.UptermStateDir())
	require.NoError(t, store.SetCurrent(testCloudURL))
	arrived, proceed := make(chan struct{}), make(chan struct{})
	api := &fakeCloud{origin: testCloudURL, logout: http.StatusNoContent}
	useCloudTransport(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		close(arrived)
		select {
		case <-proceed:
			return api.RoundTrip(r)
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
	}))
	done := startCLI(t, "logout", "--login-server", testCloudURL)
	select {
	case <-arrived:
	case <-time.After(10 * time.Second):
		t.Fatal("logout never reached the service")
	}
	newer := old
	newer.LoginID = testOtherLoginID
	newer.Credential = "utc1_newer-login"
	require.NoError(t, store.Save(testCloudURL, newer))
	require.NoError(t, store.SetCurrent(testCloudURL))
	close(proceed)
	result := <-done
	require.Equal(t, 0, result.code, result.stderr)
	require.Empty(t, result.stderr)
	got, err := store.Load(testCloudURL)
	require.NoError(t, err)
	require.Equal(t, newer, got)
	current, err := store.Current()
	require.NoError(t, err)
	require.Equal(t, testCloudURL, current)
	require.Equal(t, "Logged out of the earlier login for "+testCloudURL+"; the newer local login was kept.\n", result.stdout)
	requests := api.seen()
	require.Len(t, requests, 1)
	require.Equal(t, "Bearer "+old.Credential, requests[0].auth)
}

type heldServiceOutput struct {
	writing, resume chan struct{}
}

func (w heldServiceOutput) Write(p []byte) (int, error) {
	close(w.writing)
	<-w.resume
	return len(p), nil
}

func TestLogoutReleasesCurrentBeforeWritingOutput(t *testing.T) {
	isolateCloud(t, "")
	saveTestLogin(t, testCloudURL)
	store := credential.New(utils.UptermStateDir())
	require.NoError(t, store.SetCurrent(testCloudURL))
	useCloudTransport(t, &fakeCloud{origin: testCloudURL, logout: http.StatusNoContent})
	w := heldServiceOutput{writing: make(chan struct{}), resume: make(chan struct{})}
	resume := sync.OnceFunc(func() { close(w.resume) })
	done, exited := make(chan error, 1), make(chan struct{})
	go func() {
		defer close(exited)
		done <- logout(context.Background(), w, testCloudURL, true)
	}()
	t.Cleanup(func() { resume(); <-exited })
	select {
	case <-w.writing:
	case <-time.After(10 * time.Second):
		t.Fatal("logout never wrote its result")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	release, err := lockCurrentService(ctx)
	require.NoError(t, err, "blocked output must not hold the current-service coordinator")
	release()
	current, err := store.Current()
	require.NoError(t, err)
	require.Empty(t, current)
	resume()
	require.NoError(t, <-done)
}
