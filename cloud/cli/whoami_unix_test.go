//go:build !windows

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/hostkeys"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
)

type whoamiRequest struct{ method, path, query, auth, body string }
type whoamiAPI struct {
	status   int
	code     string
	drop     bool
	info     protocol.LoginInfo
	manifest protocol.RelayKeyManifest
	keys     func(http.ResponseWriter, *http.Request)
	mu       sync.Mutex
	requests []whoamiRequest
}

func (a *whoamiAPI) setManifest(m protocol.RelayKeyManifest) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.manifest = m
}

func whoamiInfo() protocol.LoginInfo {
	return protocol.LoginInfo{AccountID: testAccountID, Username: "octo", LoginID: testLoginID, Label: "work laptop", CredentialExpiresAt: time.Date(2035, 4, 2, 0, 30, 0, 0, time.UTC)}
}
func (a *whoamiAPI) serve(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.requests = append(a.requests, whoamiRequest{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), string(data)})
	a.mu.Unlock()
	switch r.URL.Path {
	case protocol.LoginPath:
		if a.drop {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Type", "application/json")
		if a.status != 0 && a.status != http.StatusOK {
			w.WriteHeader(a.status)
			_ = json.NewEncoder(w).Encode(map[string]string{"code": a.code, "message": testPollSecret})
			return
		}
		data, _ := json.Marshal(a.info)
		var wire map[string]any
		_ = json.Unmarshal(data, &wire)
		wire["future"] = map[string]string{"credential": testPollSecret}
		_ = json.NewEncoder(w).Encode(wire)
	case protocol.RelayKeysPath:
		if a.keys != nil {
			a.keys(w, r)
			return
		}
		a.mu.Lock()
		m := a.manifest
		a.mu.Unlock()
		whoamiManifest(w, r, m)
	default:
		http.NotFound(w, r)
	}
}
func whoamiManifest(w http.ResponseWriter, r *http.Request, m protocol.RelayKeyManifest) {
	m.Nonce = r.URL.Query().Get("nonce")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m)
}
func (a *whoamiAPI) seen() []whoamiRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]whoamiRequest(nil), a.requests...)
}
func whoamiServer(t *testing.T, a *whoamiAPI) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(a.serve))
	t.Cleanup(srv.Close)
	return srv
}
func whoamiLogin(t *testing.T, origin string) credential.Login {
	t.Helper()
	p := saveTestLogin(t, origin)
	p.CredentialExpiresAt = time.Date(2034, 7, 8, 20, 30, 0, 0, time.FixedZone("UTC-7", -7*60*60)).UTC()
	require.NoError(t, credential.New(utils.UptermStateDir()).Save(origin, p))
	require.Equal(t, "2034-07-09", p.CredentialExpiresAt.Format("2006-01-02"))
	return p
}
func whoamiConfirmed(origin string) string {
	return "octo at " + origin + " (login \"work laptop\", expires 2035-04-02)\n"
}
func whoamiFallback(origin string) string { return "owner at " + origin + " (expires 2034-07-09)\n" }
func whoamiRun(t *testing.T, srv *httptest.Server, args ...string) (string, string, int) {
	t.Helper()
	return whoamiRunWith(t, srv, nil, args...)
}

// whoamiRunWith is whoamiRun with extra in the built upterm's environment too.
func whoamiRunWith(t *testing.T, srv *httptest.Server, extra []string, args ...string) (string, string, int) {
	t.Helper()
	extra = append([]string{"UPTERMTEST_CA_FILE=" + writeCA(t, srv)}, extra...)
	if value, set := os.LookupEnv("UPTERM_LOGIN_SERVER"); set {
		extra = append(extra, "UPTERM_LOGIN_SERVER="+value)
	}
	return runBuilt(t, trustingBinary(t), extra, args...)
}
func whoamiNoSecret(t *testing.T, stdout, stderr string) {
	t.Helper()
	require.NotContains(t, stdout+stderr, testPollSecret)
	require.NotContains(t, stdout+stderr, strings.TrimPrefix(testPollSecret, protocol.PollSecretPrefix))
	if log, err := os.ReadFile(utils.UptermLogFilePath()); err == nil {
		require.NotContains(t, string(log), testPollSecret)
		require.NotContains(t, string(log), strings.TrimPrefix(testPollSecret, protocol.PollSecretPrefix))
	}
}
func whoamiRequests(t *testing.T, a *whoamiAPI, logins, keys int) {
	t.Helper()
	seen := a.seen()
	require.Len(t, seen, logins+keys)
	gotLogin, gotKeys := 0, 0
	for _, r := range seen {
		require.Equal(t, "GET", r.method)
		require.Empty(t, r.body)
		switch r.path {
		case protocol.LoginPath:
			gotLogin++
			require.Empty(t, r.query)
			require.Equal(t, "Bearer "+testPollSecret, r.auth)
		case protocol.RelayKeysPath:
			gotKeys++
			require.Empty(t, r.auth)
			q, err := url.ParseQuery(r.query)
			require.NoError(t, err)
			require.Len(t, q, 1)
			require.True(t, protocol.ValidManifestNonce(q.Get("nonce")))
		default:
			t.Fatalf("unexpected request: %+v", r)
		}
	}
	require.Equal(t, logins, gotLogin)
	require.Equal(t, keys, gotKeys)
}
func whoamiTrust(t *testing.T, origin string, m protocol.RelayKeyManifest) relayTestHome {
	t.Helper()
	file, err := hostkeys.UserFile()
	require.NoError(t, err)
	e := relayTestHome{home: os.Getenv("HOME"), root: utils.UptermStateDir(), file: file, store: credential.New(utils.UptermStateDir())}
	require.NoError(t, e.store.SaveRelayTrust(origin, relayRecord(origin, m)))
	key, err := protocol.RelayHostKeys(m.HostKeys)
	require.NoError(t, err)
	relaySeed(t, e, origin, m, key[0])
	return e
}

func TestWhoamiOutcomes(t *testing.T) {
	for _, tc := range []struct {
		name                                                                          string
		status                                                                        int
		code                                                                          string
		drop, noService, noLogin, emptyEquals, emptyArgument, envService, otherConfig bool
		wantStatus, requests                                                          int
		fallback                                                                      bool
		message                                                                       string
	}{
		{name: "confirmed", status: 200, wantStatus: 0, requests: 1},
		{name: "no service", noService: true, wantStatus: 1, message: "no service"},
		{name: "no CLI login", noLogin: true, wantStatus: 1, message: "not logged in"},
		{name: "no CLI login from environment", noLogin: true, envService: true, wantStatus: 1, message: "not logged in bare"},
		{name: "explicitly empty equals", emptyEquals: true, wantStatus: 1, message: "empty"},
		{name: "explicitly empty argument", emptyArgument: true, wantStatus: 1, message: "empty"},
		{name: "not accepted", status: 401, otherConfig: true, wantStatus: 1, requests: 1, message: "not accepted"},
		{name: "account suspended", status: 403, code: protocol.CodeAccountSuspended, wantStatus: 1, requests: 1, fallback: true, message: "suspended"},
		{name: "unreachable", drop: true, wantStatus: 1, requests: 1, fallback: true, message: "unconfirmed"},
		{name: "too many requests", status: 429, wantStatus: 1, requests: 1, fallback: true, message: "unconfirmed"},
		{name: "service unavailable", status: 503, wantStatus: 1, requests: 1, fallback: true, message: "unconfirmed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := ""
			if tc.otherConfig {
				config = serviceConfig("https://other.example")
			}
			isolateCloud(t, config)
			a := &whoamiAPI{status: tc.status, code: tc.code, drop: tc.drop, info: whoamiInfo()}
			srv := whoamiServer(t, a)
			store := credential.New(utils.UptermStateDir())
			var saved credential.Login
			var before []byte
			if !tc.noLogin {
				saved = whoamiLogin(t, srv.URL)
				var err error
				before, err = os.ReadFile(loginFile(t, srv.URL))
				require.NoError(t, err)
			}
			var trust *relayTestHome
			var old protocol.RelayKeyManifest
			var oldBytes string
			if tc.requests == 1 && tc.wantStatus != 0 {
				old = relayManifest(t, 5, relayPublic(t))
				e := whoamiTrust(t, srv.URL, old)
				trust = &e
				oldBytes = relayRead(t, e.file)
				a.setManifest(relayManifest(t, 7, relayPublic(t)))
			}
			args := []string{"whoami", "--login-server", srv.URL}
			if tc.noService {
				args = []string{"whoami"}
			}
			if tc.envService {
				t.Setenv("UPTERM_LOGIN_SERVER", srv.URL)
				args = []string{"whoami"}
			}
			if tc.emptyEquals || tc.emptyArgument {
				require.NoError(t, store.SetCurrent(srv.URL))
				args = []string{"whoami", "--login-server="}
				if tc.emptyArgument {
					args = []string{"whoami", "--login-server", ""}
				}
			}
			current, err := store.Current()
			require.NoError(t, err)
			proxy, proxied := refusingProxy(t)
			stdout, stderr, code := whoamiRunWith(t, srv, []string{"HTTPS_PROXY=" + proxy}, args...)
			detail := fmt.Sprintf("stdout=%q stderr=%q requests=%+v", stdout, stderr, a.seen())
			require.Equal(t, tc.wantStatus, code, detail)
			require.Empty(t, proxied())
			whoamiRequests(t, a, tc.requests, 0)
			wantOut := ""
			if tc.wantStatus == 0 {
				wantOut = whoamiConfirmed(srv.URL)
			} else if tc.fallback {
				wantOut = whoamiFallback(srv.URL)
			}
			require.Equal(t, wantOut, stdout)
			wantErr := ""
			switch tc.message {
			case "no service":
				wantErr = "upterm: Not logged in. Run upterm login.\n"
			case "not logged in":
				wantErr = "upterm: Not logged in. Run upterm login --login-server " + srv.URL + ".\n"
			case "not logged in bare":
				wantErr = "upterm: Not logged in. Run upterm login.\n"
			case "empty":
				wantErr = "upterm: --login-server is empty. Give the service's HTTPS origin, or leave the flag out to use the remembered service.\n"
			case "not accepted":
				wantErr = "upterm: Upterm Cloud did not accept the CLI login for " + srv.URL + ". Run upterm login --login-server " + srv.URL + " again.\n"
			case "suspended":
				wantErr = "upterm: This account is suspended.\n"
			case "unconfirmed":
				wantErr = "upterm: Upterm Cloud could not confirm this login just now.\n"
			}
			require.Equal(t, wantErr, stderr)
			if !tc.noLogin {
				after, err := os.ReadFile(loginFile(t, srv.URL))
				require.NoError(t, err)
				require.Equal(t, before, after)
				got, err := store.Load(srv.URL)
				require.NoError(t, err)
				require.Equal(t, saved, got)
			} else {
				_, err := store.Load(srv.URL)
				require.ErrorIs(t, err, credential.ErrNotFound)
			}
			afterCurrent, err := store.Current()
			require.NoError(t, err)
			require.Equal(t, current, afterCurrent)
			if trust != nil {
				relaySaved(t, *trust, srv.URL, old)
				require.Equal(t, oldBytes, relayRead(t, trust.file))
			}
			whoamiNoSecret(t, stdout, stderr)
		})
	}
}
func TestWhoamiUsesTheRememberedService(t *testing.T) {
	isolateCloud(t, "")
	a := &whoamiAPI{info: whoamiInfo()}
	srv := whoamiServer(t, a)
	whoamiLogin(t, srv.URL)
	store := credential.New(utils.UptermStateDir())
	require.NoError(t, store.SetCurrent(srv.URL))
	stdout, stderr, code := whoamiRun(t, srv, "whoami")
	require.Equal(t, 0, code, stderr)
	require.Equal(t, whoamiConfirmed(srv.URL), stdout)
	require.Empty(t, stderr)
	whoamiRequests(t, a, 1, 0)
	current, err := store.Current()
	require.NoError(t, err)
	require.Equal(t, srv.URL, current)
	whoamiNoSecret(t, stdout, stderr)
}
func TestWhoamiRefreshesAnAuthorizedRelay(t *testing.T) {
	for _, older := range []bool{false, true} {
		t.Run(fmt.Sprint(older), func(t *testing.T) {
			isolateCloud(t, "")
			a := &whoamiAPI{info: whoamiInfo()}
			srv := whoamiServer(t, a)
			p := whoamiLogin(t, srv.URL)
			oldKey, key := relayPublic(t), relayPublic(t)
			old := relayManifest(t, 6, oldKey)
			e := whoamiTrust(t, srv.URL, old)
			next := relayManifest(t, 7, key)
			if older {
				next = relayManifest(t, 5, key)
			}
			a.setManifest(next)
			stdout, stderr, code := whoamiRun(t, srv, "whoami", "--login-server", srv.URL)
			require.Equal(t, 0, code, stderr)
			require.Equal(t, whoamiConfirmed(srv.URL), stdout)
			whoamiRequests(t, a, 1, 1)
			if older {
				require.Equal(t, "upterm: "+relayOlder(srv.URL)+"\n", stderr)
				relaySaved(t, e, srv.URL, old)
				require.Equal(t, relayBytes(srv.URL, old, oldKey), relayRead(t, e.file))
			} else {
				require.Empty(t, stderr)
				relaySaved(t, e, srv.URL, next)
				require.Equal(t, relayBytes(srv.URL, next, key), relayRead(t, e.file))
			}
			got, err := e.store.Load(srv.URL)
			require.NoError(t, err)
			require.Equal(t, p, got)
			whoamiNoSecret(t, stdout, stderr)
		})
	}
}
func TestWhoamiReportsTheRelayHolderOnStderr(t *testing.T) {
	isolateCloud(t, "")
	a := &whoamiAPI{info: whoamiInfo()}
	srv := whoamiServer(t, a)
	whoamiLogin(t, srv.URL)
	old := relayManifest(t, 6, relayPublic(t))
	file, err := hostkeys.UserFile()
	require.NoError(t, err)
	e := relayTestHome{home: os.Getenv("HOME"), root: utils.UptermStateDir(), file: file, store: credential.New(utils.UptermStateDir())}
	require.NoError(t, e.store.SaveRelayTrust(srv.URL, relayRecord(srv.URL, old)))
	other := "https://other.example"
	key := relayPublic(t)
	held := relayManifest(t, 6, key)
	relaySeed(t, e, other, held, key)
	before := relayRead(t, file)
	a.setManifest(relayManifest(t, 7, relayPublic(t)))
	stdout, stderr, code := whoamiRun(t, srv, "whoami", "--login-server", srv.URL)
	require.Equal(t, 0, code, stderr)
	require.Equal(t, whoamiConfirmed(srv.URL), stdout)
	require.Equal(t, "upterm: relay.example:22 is already trusted for "+other+", so upterm added nothing for "+srv.URL+".\n", stderr)
	whoamiRequests(t, a, 1, 1)
	require.Equal(t, before, relayRead(t, file))
	relaySaved(t, e, srv.URL, old)
	whoamiNoSecret(t, stdout, stderr)
}
func TestWhoamiHelpAndArguments(t *testing.T) {
	root := command.RootWith(Extension())
	cmd, _, err := root.Find([]string{"whoami"})
	require.NoError(t, err)
	require.Equal(t, "whoami", cmd.Name())
	require.Nil(t, cmd.Flags().Lookup("output"))
	require.Nil(t, cmd.Flags().ShorthandLookup("o"))
	require.Contains(t, cmd.Long, "Upterm Cloud")
	require.Contains(t, cmd.Long, "preview and may change")
	require.True(t, strings.HasSuffix(strings.Join(strings.Fields(cmd.Long), " "), "Exit status: 0 when Upterm Cloud confirms the login; 1 when there is no CLI login, Upterm Cloud does not accept or cannot confirm it, the account is suspended, or for a usage or configuration error."))
	for _, args := range [][]string{{"whoami", "-o", "json"}, {"whoami", "extra"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			isolateCloud(t, "")
			a := &whoamiAPI{info: whoamiInfo()}
			srv := whoamiServer(t, a)
			stdout, stderr, code := whoamiRun(t, srv, args...)
			require.Equal(t, 1, code)
			require.Empty(t, stdout)
			require.NotEmpty(t, stderr)
			whoamiRequests(t, a, 0, 0)
		})
	}
}

type whoamiProcessResult struct {
	code           int
	stdout, stderr string
}

func TestTwoCommandsRotatingAtOnceKeepTheNewest(t *testing.T) {
	for attempt := 0; attempt < 10; attempt++ {
		t.Run(fmt.Sprintf("pair %02d", attempt+1), func(t *testing.T) {
			isolateCloud(t, "")
			key6, key7 := relayPublic(t), relayPublic(t)
			m6, m7 := relayManifest(t, 6, key6), relayManifest(t, 7, key7)
			both := make(chan struct{})
			replies := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
			release6, release7 := sync.OnceFunc(func() { close(replies[0]) }), sync.OnceFunc(func() { close(replies[1]) })
			defer release6()
			defer release7()
			var arrived atomic.Int32
			a := &whoamiAPI{info: whoamiInfo(), keys: func(w http.ResponseWriter, r *http.Request) {
				n := arrived.Add(1)
				if n == 2 {
					close(both)
				}
				if n > 2 {
					http.Error(w, "too many key requests", 500)
					return
				}
				select {
				case <-replies[n-1]:
				case <-r.Context().Done():
					return
				}
				m := m6
				if n == 2 {
					m = m7
				}
				whoamiManifest(w, r, m)
			}}
			srv := whoamiServer(t, a)
			whoamiLogin(t, srv.URL)
			old := relayManifest(t, 5, relayPublic(t))
			e := whoamiTrust(t, srv.URL, old)
			bin, ca := trustingBinary(t), writeCA(t, srv)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			var wg sync.WaitGroup
			done := make(chan whoamiProcessResult, 2)
			t.Cleanup(func() { cancel(); wg.Wait() })
			for range 2 {
				cmd := exec.CommandContext(ctx, bin, "whoami", "--login-server", srv.URL)
				cmd.Env = builtEnv("UPTERMTEST_CA_FILE=" + ca)
				cmd.WaitDelay = time.Second
				var out, errOut bytes.Buffer
				cmd.Stdout = &out
				cmd.Stderr = &errOut
				require.NoError(t, cmd.Start())
				wg.Add(1)
				go func() {
					defer wg.Done()
					_ = cmd.Wait()
					done <- whoamiProcessResult{cmd.ProcessState.ExitCode(), out.String(), errOut.String()}
				}()
			}
			var early *whoamiProcessResult
			select {
			case <-both:
			case result := <-done:
				early = &result
			case <-time.After(8 * time.Second):
				release6()
				release7()
				t.Fatal("both real key GETs did not arrive within the coordination deadline")
			}
			if early != nil {
				release6()
				release7()
				select {
				case other := <-done:
					t.Fatalf("process exited before overlapping key fetches: first=%+v other=%+v requests=%+v", *early, other, a.seen())
				case <-time.After(3 * time.Second):
					t.Fatalf("process exited before key-fetch barrier: %+v requests=%+v", *early, a.seen())
				}
			}
			require.EqualValues(t, 2, arrived.Load(), "both answers are still held until both requests exist")
			first := m6
			firstKey := key6
			if attempt%2 == 0 {
				release6()
			} else {
				first = m7
				firstKey = key7
				release7()
			}
			require.Eventually(t, func() bool {
				record, err := e.store.LoadRelayTrust(srv.URL)
				if err != nil || record.Sequence != first.Sequence {
					return false
				}
				data, err := os.ReadFile(e.file)
				return err == nil && string(data) == relayBytes(srv.URL, first, firstKey)
			}, 3*time.Second, 5*time.Millisecond, "first released key set was not applied; requests=%+v", a.seen())
			release6()
			release7()
			for range 2 {
				select {
				case result := <-done:
					require.Equal(t, 0, result.code, result.stderr)
					require.Equal(t, whoamiConfirmed(srv.URL), result.stdout)
					require.Contains(t, []string{"", "upterm: " + relayOlder(srv.URL) + "\n"}, result.stderr)
					whoamiNoSecret(t, result.stdout, result.stderr)
				case <-time.After(8 * time.Second):
					t.Fatal("whoami process did not finish after both replies were released")
				}
			}
			whoamiRequests(t, a, 2, 2)
			relaySaved(t, e, srv.URL, m7)
			require.Equal(t, relayBytes(srv.URL, m7, key7), relayRead(t, e.file))
		})
	}
}
