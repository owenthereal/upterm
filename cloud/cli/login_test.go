//go:build !windows

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/host/sessiondir"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
)

// pollAnswer is the fake service's reply to one poll: an HTTP status, with
// approved or pending JSON for a 200, or a connection that drops before any
// reply.
type pollAnswer struct {
	status   int
	approved bool
	drop     bool
}

var (
	pending  = pollAnswer{status: http.StatusOK}
	approved = pollAnswer{status: http.StatusOK, approved: true}
)

type cloudRequest struct {
	at                      time.Time
	method, uri, auth, body string
}

// fakeCloud speaks the login contract: a challenge for each login, the poll
// answers in turn (the last one repeating), and logout's status. Every reply
// carries a field this client doesn't know, as a newer service's would. It
// serves over loopback TLS as an http.Handler, or in-process, inside a
// synctest bubble, as an http.RoundTripper.
type fakeCloud struct {
	origin    string
	interval  uint32
	expiresIn time.Duration
	polls     []pollAnswer
	logout    int

	mu       sync.Mutex
	requests []cloudRequest
	expires  time.Time // the credential expiry of the last approval
}

func (f *fakeCloud) answer(r *http.Request) (status int, body string, drop bool) {
	data, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests = append(f.requests, cloudRequest{time.Now(), r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), string(data)})
	switch r.URL.Path {
	case "/v1/logins":
		expiresIn := f.expiresIn
		if expiresIn == 0 {
			expiresIn = 10 * time.Minute
		}
		return http.StatusCreated, fmt.Sprintf(`{"future":{"poll_secret":"x"},"verification_url":%q,"user_code":"ABCD2345","poll_secret":%q,"expires_at":%q,"poll_interval_seconds":%d}`,
			f.origin+"/activate", testPollSecret, time.Now().Add(expiresIn).UTC().Format(time.RFC3339Nano), f.interval), false
	case pollPath:
		polls := 0
		for _, req := range f.requests {
			if req.uri == pollPath {
				polls++
			}
		}
		a := f.polls[min(polls, len(f.polls))-1]
		switch {
		case a.drop:
			return 0, "", true
		case a.status != http.StatusOK:
			return a.status, `{"code":"` + testPollSecret + `"}`, false
		case !a.approved:
			return http.StatusOK, `{"future":[{"status":"approved"}],"status":"pending"}`, false
		}
		f.expires = time.Now().Add(30 * 24 * time.Hour).UTC()
		return http.StatusOK, fmt.Sprintf(`{"status":"approved","account_id":%q,"username":"owner","login_id":%q,"credential_expires_at":%q,"future":{}}`,
			testAccountID, testLoginID, f.expires.Format(time.RFC3339Nano)), false
	case protocol.RelayKeysPath:
		data, _ := json.Marshal(protocol.RelayKeyManifest{Nonce: r.URL.Query().Get("nonce"), Sequence: 1, HostKeys: [][]byte{testRelayKey.Marshal()}})
		return http.StatusOK, string(data), false
	case "/v1/logout":
		return f.logout, "", false
	}
	return http.StatusNotFound, "", false
}

func (f *fakeCloud) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	status, body, drop := f.answer(r)
	if drop {
		panic(http.ErrAbortHandler)
	}
	if body != "" {
		w.Header().Set("Content-Type", "application/json")
	}
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

func (f *fakeCloud) RoundTrip(r *http.Request) (*http.Response, error) {
	status, body, drop := f.answer(r)
	if drop {
		return nil, errors.New("connection reset by peer")
	}
	header := http.Header{}
	if body != "" {
		header.Set("Content-Type", "application/json")
	}
	return &http.Response{StatusCode: status, Header: header, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func (f *fakeCloud) seen() []cloudRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]cloudRequest(nil), f.requests...)
}

func (f *fakeCloud) count(uri string) int {
	n := 0
	for _, r := range f.seen() {
		if r.uri == uri {
			n++
		}
	}
	return n
}

// serveCloud serves f over loopback TLS and makes the commands trust it.
func serveCloud(t *testing.T, f *fakeCloud) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(f)
	t.Cleanup(srv.Close)
	f.origin = srv.URL
	useCloudTransport(t, srv.Client().Transport)
	return srv
}

func TestLoginSavesTheCLILoginAndPrintsNoSecret(t *testing.T) {
	isolateCloud(t, "")
	api := &fakeCloud{interval: 5, polls: []pollAnswer{approved}}
	srv := serveCloud(t, api)

	stdout, stderr, code := runCLI(t, "login", "--debug", "--login-server", strings.ToUpper(srv.URL[:8])+srv.URL[8:]+"/")
	require.Equal(t, 0, code, stderr)
	require.Empty(t, stderr)
	require.Equal(t, "To log in, open "+srv.URL+"/activate and enter:\n\n    ABCD-2345\n\nLogged in as owner. No SSH key was found on this computer, so none was added: create one with ssh-keygen, then run upterm login again.\nPlain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", stdout)

	got, err := credential.New(utils.UptermStateDir()).Load(srv.URL)
	require.NoError(t, err)
	require.Equal(t, credential.Login{Version: 1, ServiceURL: srv.URL, AccountID: testAccountID, Username: "owner", LoginID: testLoginID, Credential: testPollSecret, CredentialExpiresAt: api.expires}, got)

	requests := api.seen()
	require.Len(t, requests, 2)
	begin, poll := requests[0], requests[1]
	require.Equal(t, []string{"POST", "/v1/logins", ""}, []string{begin.method, begin.uri, begin.auth})
	label, ok := strings.CutPrefix(begin.body, `{"label":`)
	require.True(t, ok, begin.body)
	require.NoError(t, protocol.LoginRequest{Label: strings.Trim(label, `"}`)}.Validate(), begin.body)
	require.Equal(t, cloudRequest{poll.at, "POST", pollPath, "Bearer " + testPollSecret, "{}"}, poll)
	require.GreaterOrEqual(t, poll.at.Sub(begin.at), 5*time.Second, "polled sooner than the interval")

	log, err := os.ReadFile(utils.UptermLogFilePath())
	require.NoError(t, err)
	for what, text := range map[string]string{"stdout": stdout, "stderr": stderr, "log": string(log), "begin URL": begin.uri, "poll URL": poll.uri, "label": begin.body} {
		require.NotContains(t, text, testPollSecret, what)
		require.NotContains(t, text, strings.TrimPrefix(testPollSecret, protocol.PollSecretPrefix), what)
	}
}

func TestLoginExplainsSignInNotSetUp(t *testing.T) {
	isolateCloud(t, "")
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/logins" || r.Method != http.MethodPost {
			t.Errorf("unexpected login request: %s %s", r.Method, r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprint(w, `{"code":"local_oauth_unconfigured"}`)
	}))
	t.Cleanup(srv.Close)
	useCloudTransport(t, srv.Client().Transport)
	stdout, stderr, code := runCLI(t, "login", "--login-server", srv.URL+"/")
	require.Equal(t, 1, code)
	require.Empty(t, stdout)
	require.Equal(t, "upterm: This service's GitHub sign-in is not set up yet. Open "+srv.URL+"/setup to finish, then run upterm login --login-server "+srv.URL+" again.\n", stderr)
}

func TestLoginNeedsAnHTTPSCloudURL(t *testing.T) {
	isolateCloud(t, "")
	useCloudTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("a request was sent")
		return nil, errors.New("refused")
	}))
	for _, cmd := range []string{"login", "logout"} {
		_, stderr, code := runCLI(t, cmd)
		require.Equal(t, 1, code, cmd)
		require.Equal(t, "upterm: No Upterm Cloud service is set. Run upterm login --login-server URL.\n", stderr, cmd)

		for _, bad := range []string{"http://cloud.example", "https://user:secret@cloud.example", "https://cloud.example/v1?token=secret"} {
			_, stderr, code = runCLI(t, cmd, "--login-server", bad)
			require.Equal(t, 1, code, bad)
			require.Equal(t, "upterm: --login-server: the Upterm Cloud service must be an HTTPS origin without credentials, path, query or fragment\n", stderr, bad)
		}
	}
}

func TestTheOldFlagIsUnknown(t *testing.T) {
	isolateCloud(t, "")
	useCloudTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
		t.Error("a request was sent")
		return nil, errors.New("refused")
	}))
	_, stderr, code := runCLI(t, "login", "--cloud-url", testCloudURL)
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "unknown flag: --cloud-url")
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// --login-server is a setting like --server, not a choice for one run: env and
// config supply it, and the command line wins over both. In config it is the
// Cloud extension's, as upterm host's --login-server is.
func TestCloudURLComesFromEnvOrConfig(t *testing.T) {
	for _, source := range []string{"env", "config", "flag over env"} {
		t.Run(source, func(t *testing.T) {
			isolateCloud(t, "")
			api := &fakeCloud{logout: http.StatusNoContent}
			srv := serveCloud(t, api)
			saveTestLogin(t, srv.URL)
			args := []string{"logout"}
			switch source {
			case "env":
				t.Setenv("UPTERM_LOGIN_SERVER", srv.URL)
			case "config":
				withConfig(t, "extensions:\n  cloud:\n    login-server: "+srv.URL+"\n")
			case "flag over env":
				t.Setenv("UPTERM_LOGIN_SERVER", "https://unused.example")
				args = append(args, "--login-server", srv.URL)
			}
			stdout, stderr, code := runCLI(t, args...)
			require.Equal(t, 0, code, stderr)
			require.Equal(t, "Logged out of "+srv.URL+".\n", stdout)
			require.Equal(t, 1, api.count("/v1/logout"))
		})
	}
}

// --login-server is one setting of upterm login and upterm host, as it is of
// logout: each takes it from UPTERM_LOGIN_SERVER and from the Cloud extension's
// entry in config.yaml, upterm host handing it to the session's process, and
// a top-level login-server key is no setting of either, but an unknown key.
func TestCloudURLIsOneSetting(t *testing.T) {
	for _, source := range []struct {
		name, config string
		env          []string
	}{
		{name: "env", env: []string{"UPTERM_LOGIN_SERVER=" + testCloudURL}},
		{name: "config", config: "extensions:\n  cloud:\n    login-server: " + testCloudURL + "\n"},
	} {
		t.Run("login from "+source.name, func(t *testing.T) {
			isolateCloud(t, source.config)
			for _, kv := range source.env {
				name, value, _ := strings.Cut(kv, "=")
				t.Setenv(name, value)
			}
			synctest.Test(t, func(t *testing.T) {
				api := &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}
				useCloudTransport(t, api)
				res := <-startCLI(t, "login")
				require.Equal(t, 0, res.code, res.stderr)
				require.Equal(t, "To log in, open "+testCloudURL+"/activate and enter:\n\n    ABCD-2345\n\nLogged in as owner. No SSH key was found on this computer, so none was added: create one with ssh-keygen, then run upterm login again.\nPlain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", res.stdout)
			})
		})
		t.Run("host from "+source.name, func(t *testing.T) {
			isolateCloud(t, source.config)
			// The session's process reads the login for the service it was
			// handed: there is none.
			stdout, stderr, code := runBuilt(t, uptermBinary(t), source.env, "host", "--as", "work", "--detach", "--accept", "--", "true")
			require.Equal(t, 1, code)
			require.Empty(t, stdout)
			require.Equal(t, "upterm: Not logged in to "+testCloudURL+". Run upterm login first.\n(see "+utils.UptermLogFilePath()+")\n", stderr)
		})
	}

	unknown := func() string {
		return "upterm: unknown config key \"login-server\" in " + utils.UptermConfigFilePath() + "; remove it or correct the spelling\n"
	}
	t.Run("a top-level key for login", func(t *testing.T) {
		isolateCloud(t, "login-server: "+testCloudURL+"\n")
		useCloudTransport(t, roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Error("a request was sent")
			return nil, errors.New("refused")
		}))
		stdout, stderr, code := runCLI(t, "login")
		require.Equal(t, 1, code)
		require.Empty(t, stdout)
		require.Equal(t, unknown(), stderr)
	})
	t.Run("a top-level key for host", func(t *testing.T) {
		isolateCloud(t, "login-server: "+testCloudURL+"\n")
		stdout, stderr, code := runBuilt(t, uptermBinary(t), nil, "host", "--as", "work", "--detach", "--accept", "--", "true")
		require.Equal(t, 1, code)
		require.Empty(t, stdout)
		require.Equal(t, unknown(), stderr)
	})
}

// Logout revokes only the bearer it sends and removes only the CLI login;
// a session already running here is not touched. The CLI login goes only
// once Upterm Cloud confirms, so an unconfirmed logout can be retried.
func TestLogoutKeepsExistingRun(t *testing.T) {
	for _, tc := range []struct {
		name    string
		status  int
		closed  bool
		removed bool
		stdout  string
		stderr  string
	}{
		{name: "confirmed", status: http.StatusNoContent, removed: true, stdout: "Logged out of ORIGIN.\n"},
		{name: "unknown credential", status: http.StatusUnauthorized, removed: true, stdout: "Upterm Cloud did not recognize the CLI login for ORIGIN; removed it.\n"},
		{name: "unavailable", status: http.StatusServiceUnavailable, stderr: unconfirmed},
		{name: "rate limited", status: http.StatusTooManyRequests, stderr: unconfirmed},
		{name: "server error", status: http.StatusInternalServerError, stderr: unconfirmed},
		{name: "network failure", closed: true, stderr: unconfirmed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, "")
			run := claimSession(t, "build")
			releaseAtEnd(t, run)
			record, err := os.ReadFile(run.RecordPath())
			require.NoError(t, err)

			api := &fakeCloud{logout: tc.status}
			srv := serveCloud(t, api)
			saveTestLogin(t, srv.URL)
			saved, err := os.ReadFile(loginFile(t, srv.URL))
			require.NoError(t, err)
			if tc.closed {
				srv.Close()
			}

			stdout, stderr, code := runCLI(t, "logout", "--login-server", srv.URL)
			require.Equal(t, strings.ReplaceAll(tc.stdout, "ORIGIN", srv.URL), stdout)
			require.Equal(t, tc.stderr, stderr)
			require.Equal(t, map[bool]int{true: 0, false: 1}[tc.removed], code)

			if !tc.closed {
				requests := api.seen()
				require.Len(t, requests, 1)
				require.Equal(t, cloudRequest{requests[0].at, "POST", "/v1/logout", "Bearer " + testPollSecret, "{}"}, requests[0])
			}
			if tc.removed {
				_, err := os.Lstat(loginFile(t, srv.URL))
				require.ErrorIs(t, err, fs.ErrNotExist)
			} else {
				kept, err := os.ReadFile(loginFile(t, srv.URL))
				require.NoError(t, err)
				require.Equal(t, saved, kept)
			}

			rec, held, err := sessiondir.Inspect(context.Background(), utils.UptermStateDir(), "build")
			require.NoError(t, err)
			require.True(t, held, "the running session was released")
			require.Equal(t, sessiondir.StatusStarting, rec.Status)
			after, err := os.ReadFile(run.RecordPath())
			require.NoError(t, err)
			require.Equal(t, record, after, "the running session's record changed")
		})
	}
}

func TestLogoutWithoutASavedLogin(t *testing.T) {
	isolateCloud(t, "")
	api := &fakeCloud{logout: http.StatusNoContent}
	srv := serveCloud(t, api)
	stdout, stderr, code := runCLI(t, "logout", "--login-server", srv.URL)
	require.Equal(t, 1, code)
	require.Empty(t, stdout)
	require.Equal(t, "upterm: Not logged in to "+srv.URL+".\n", stderr)
	require.Empty(t, api.seen())
}

// errHostSettingsRead ends the upterm host hostSettings runs, once Prepare
// has been told the run's flags.
var errHostSettingsRead = errors.New("host settings read")

// hostSettings is what upterm host would run with here: each flag's value
// once env and config are applied, and which of them were supplied, as the
// Cloud command line's Prepare is told them.
func hostSettings(t *testing.T) (map[string]string, map[string]bool) {
	t.Helper()
	ext := Extension()
	var opts command.HostOptions
	ext.Prepare = func(_ context.Context, o command.HostOptions) (command.Prepared, error) {
		opts = o
		return command.Prepared{}, errHostSettingsRead
	}
	res := <-startCLIWith(t, ext, "host", "--", "true")
	require.Equal(t, 1, res.code, res.stderr)
	require.Equal(t, "upterm: "+errHostSettingsRead.Error()+"\n", res.stderr)
	values, supplied := make(map[string]string), make(map[string]bool)
	for _, flags := range []map[string]command.FlagValue{opts.Flags, opts.Extension} {
		for name, v := range flags {
			values[name] = v.Value
			if v.Source != command.SourceDefault {
				supplied[name] = true
			}
		}
	}
	return values, supplied
}

// Logging in saves two files and a lock file. Host's relay, its authorization
// and every other default stay as env and config set them, in the same precedence.
func TestLoginDoesNotChangeHostDefaults(t *testing.T) {
	isolateCloud(t, "server: ssh://relay.test:22\nread-only: true\n")
	t.Setenv("UPTERM_HIDE_CLIENT_IP", "true")
	t.Setenv("UPTERM_AUTHORIZED_USER", "github:octocat")
	configPath := utils.UptermConfigFilePath()
	config, err := os.ReadFile(configPath)
	require.NoError(t, err)
	values, supplied := hostSettings(t)
	require.Equal(t, "ssh://relay.test:22", values["server"])

	api := &fakeCloud{interval: 5, polls: []pollAnswer{approved}}
	srv := serveCloud(t, api)
	_, stderr, code := runCLI(t, "login", "--login-server", srv.URL)
	require.Equal(t, 0, code, stderr)

	afterValues, afterSupplied := hostSettings(t)
	require.Equal(t, values, afterValues)
	require.Equal(t, supplied, afterSupplied)
	afterConfig, err := os.ReadFile(configPath)
	require.NoError(t, err)
	require.Equal(t, config, afterConfig)

	sum := sha256.Sum256([]byte(srv.URL))
	var files []string
	require.NoError(t, filepath.WalkDir(utils.UptermStateDir(), func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(utils.UptermStateDir(), path)
			files = append(files, filepath.ToSlash(rel))
		}
		return err
	}))
	require.ElementsMatch(t, []string{"upterm.log", "cloud/current", "cloud/current.lock", "cloud/logins/" + hex.EncodeToString(sum[:]) + ".json"}, files)
}

// The client sends its next poll exactly one interval after the last answer:
// the advertised one, but never faster than every 5s.
func TestLoginPollIntervalBoundary(t *testing.T) {
	for _, tc := range []struct {
		name       string
		advertised uint32
		interval   time.Duration
	}{
		{"as advertised", 5, 5 * time.Second},
		{"never faster than 5s", 1, 5 * time.Second},
		{"slower when advertised", 7, 7 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, "")
			synctest.Test(t, func(t *testing.T) {
				api := &fakeCloud{origin: testCloudURL, interval: tc.advertised, polls: []pollAnswer{pending, approved}}
				useCloudTransport(t, api)
				done := startCLI(t, "login", "--login-server", testCloudURL)
				synctest.Wait()
				require.Equal(t, 1, api.count("/v1/logins"))
				require.Zero(t, api.count(pollPath), "polled before an interval passed")
				for n := 1; n <= 2; n++ {
					time.Sleep(tc.interval - time.Nanosecond)
					synctest.Wait()
					require.Equal(t, n-1, api.count(pollPath), "poll %d was scheduled before its interval", n)
					time.Sleep(time.Nanosecond)
					synctest.Wait()
					require.Equal(t, n, api.count(pollPath), "poll %d wasn't sent at its interval", n)
				}
				res := <-done
				require.Equal(t, 0, res.code, res.stderr)
				got, err := credential.New(utils.UptermStateDir()).Load(testCloudURL)
				require.NoError(t, err)
				require.Equal(t, testLoginID, got.LoginID)
			})
		})
	}
}

// heldTransport holds each request until the test answers it or its
// context ends.
type heldTransport struct {
	arrived chan *http.Request
	answer  chan *http.Response
}

func (h *heldTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	h.arrived <- r
	select {
	case res := <-h.answer:
		return res, nil
	case <-r.Context().Done():
		return nil, r.Context().Err()
	}
}

// An Upterm Cloud request may take up to 15s. At 15s it is canceled, and a
// logout whose outcome is then unknown keeps the CLI login.
func TestCLIRequestDeadlineBoundary(t *testing.T) {
	for _, answered := range []bool{true, false} {
		t.Run(map[bool]string{true: "answered at 15s-1ns", false: "canceled at 15s"}[answered], func(t *testing.T) {
			isolateCloud(t, "")
			saveTestLogin(t, testCloudURL)
			synctest.Test(t, func(t *testing.T) {
				held := &heldTransport{arrived: make(chan *http.Request, 1), answer: make(chan *http.Response)}
				useCloudTransport(t, held)
				done := startCLI(t, "logout", "--login-server", testCloudURL)
				synctest.Wait()
				var req *http.Request
				select {
				case req = <-held.arrived:
				default:
					t.Fatal("logout sent no request")
				}

				time.Sleep(15*time.Second - time.Nanosecond)
				synctest.Wait()
				require.NoError(t, req.Context().Err(), "canceled before 15s")
				if answered {
					held.answer <- &http.Response{StatusCode: http.StatusNoContent, Header: http.Header{}, Body: http.NoBody, Request: req}
					res := <-done
					require.Equal(t, 0, res.code, res.stderr)
					require.Equal(t, "Logged out of "+testCloudURL+".\n", res.stdout)
					_, err := os.Lstat(loginFile(t, testCloudURL))
					require.ErrorIs(t, err, fs.ErrNotExist)
					return
				}

				time.Sleep(time.Nanosecond)
				synctest.Wait()
				require.Error(t, req.Context().Err(), "not canceled at 15s")
				res := <-done
				require.Equal(t, 1, res.code)
				require.Equal(t, unconfirmed, res.stderr)
				_, err := os.Lstat(loginFile(t, testCloudURL))
				require.NoError(t, err, "the unconfirmed logout removed the CLI login")
			})
		})
	}
}

// A refusal ends the login with what Upterm Cloud said, and saves nothing.
func TestLoginEndsWhenRefused(t *testing.T) {
	for _, tc := range []struct {
		status int
		stderr string
	}{
		{http.StatusForbidden, "upterm: Upterm Cloud login was denied.\n"},
		{http.StatusGone, "upterm: The login code expired. Run upterm login --login-server " + testCloudURL + " again.\n"},
		{http.StatusUnauthorized, "upterm: Upterm Cloud did not accept this login. Run upterm login --login-server " + testCloudURL + " again.\n"},
		{http.StatusBadRequest, "upterm: Upterm Cloud refused the login (HTTP 400).\n"},
	} {
		t.Run(fmt.Sprint(tc.status), func(t *testing.T) {
			isolateCloud(t, "")
			synctest.Test(t, func(t *testing.T) {
				api := &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{{status: tc.status}}}
				useCloudTransport(t, api)
				done := startCLI(t, "login", "--login-server", testCloudURL)
				time.Sleep(5 * time.Second)
				res := <-done
				require.Equal(t, 1, res.code)
				require.Equal(t, tc.stderr, res.stderr)
				require.NotContains(t, res.stdout+res.stderr, testPollSecret)
				require.Equal(t, 1, api.count(pollPath))
				_, err := credential.New(utils.UptermStateDir()).Load(testCloudURL)
				require.ErrorIs(t, err, credential.ErrNotFound)
			})
		})
	}
}

// No poll is sent at or after the code's expiry, and the login ends there.
func TestLoginStopsPollingAtExpiry(t *testing.T) {
	isolateCloud(t, "")
	synctest.Test(t, func(t *testing.T) {
		api := &fakeCloud{origin: testCloudURL, interval: 5, expiresIn: 12 * time.Second, polls: []pollAnswer{pending}}
		useCloudTransport(t, api)
		done := startCLI(t, "login", "--login-server", testCloudURL)
		time.Sleep(12*time.Second - time.Nanosecond)
		synctest.Wait()
		require.Equal(t, 2, api.count(pollPath))
		select {
		case res := <-done:
			t.Fatalf("ended before the code expired: %+v", res)
		default:
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		res := <-done
		require.Equal(t, 1, res.code)
		require.Equal(t, "upterm: The login code expired. Run upterm login --login-server "+testCloudURL+" again.\n", res.stderr)
		require.Equal(t, 2, api.count(pollPath))
	})
}

// A poll whose answer is lost, or that Upterm Cloud can't serve right now, is
// sent again an interval later: polling repeats safely until approval.
func TestLoginPollsAgainAfterATransientFailure(t *testing.T) {
	isolateCloud(t, "")
	synctest.Test(t, func(t *testing.T) {
		api := &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{{drop: true}, {status: http.StatusServiceUnavailable}, {status: http.StatusTooManyRequests}, pending, approved}}
		useCloudTransport(t, api)
		done := startCLI(t, "login", "--login-server", testCloudURL)
		res := <-done
		require.Equal(t, 0, res.code, res.stderr)
		require.Empty(t, res.stderr)
		var polls []time.Time
		for _, r := range api.seen() {
			if r.uri == pollPath {
				polls = append(polls, r.at)
			}
		}
		require.Len(t, polls, 5)
		for i := 1; i < len(polls); i++ {
			require.Equal(t, 5*time.Second, polls[i].Sub(polls[i-1]), "poll %d", i+1)
		}
		_, err := credential.New(utils.UptermStateDir()).Load(testCloudURL)
		require.NoError(t, err)
	})
}

// upterm login's and logout's help end with when each exits with what, as
// every upterm command's does.
func TestLoginAndLogoutEndWithTheirExitStatuses(t *testing.T) {
	root := command.RootWith(Extension())
	for path, want := range map[string]string{
		"login":  "Exit status: 0 once the login is saved; 1 when it is denied, its code expires, it can't be saved, or for a usage or configuration error.",
		"logout": "Exit status: 0 once the CLI login is removed; 1 when there is none, when Upterm Cloud can't confirm the logout, or for a usage or configuration error.",
	} {
		c, _, err := root.Find([]string{path})
		require.NoError(t, err, path)
		require.Equal(t, path, c.Name())
		require.True(t, strings.HasSuffix(strings.Join(strings.Fields(c.Long), " "), want), "upterm %s's help doesn't end with its exit statuses:\n%s", path, c.Long)
	}
}
