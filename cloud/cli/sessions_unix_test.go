//go:build !windows

package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/host/sessiondir"
	uptermctx "github.com/owenthereal/upterm/internal/context"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
)

type sessionsAPI struct {
	mu       sync.Mutex
	requests []whoamiRequest
	page     func(http.ResponseWriter, *http.Request)
	manifest protocol.RelayKeyManifest
}

func (a *sessionsAPI) serve(w http.ResponseWriter, r *http.Request) {
	data, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.requests = append(a.requests, whoamiRequest{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization"), string(data)})
	a.mu.Unlock()
	if r.URL.Path == protocol.RelayKeysPath {
		a.mu.Lock()
		m := a.manifest
		a.mu.Unlock()
		whoamiManifest(w, r, m)
		return
	}
	if r.URL.Path != protocol.SessionsPath {
		http.NotFound(w, r)
		return
	}
	a.page(w, r)
}
func (a *sessionsAPI) seen() []whoamiRequest {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]whoamiRequest(nil), a.requests...)
}
func sessionsServer(t *testing.T, a *sessionsAPI) *httptest.Server {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(a.serve))
	t.Cleanup(s.Close)
	return s
}
func sessionsPage(w http.ResponseWriter, p protocol.SessionList) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(p)
}
func sessionsUUID(n int) string { return fmt.Sprintf("%08x-0000-4000-8000-%012x", n, n) }
func sessionsSummary(n int) protocol.SessionSummary {
	return protocol.SessionSummary{SessionID: sessionsUUID(n), CanonicalAddress: fmt.Sprintf("owner+work-%d", n), CommandLabel: "make test", Phase: "ready", LoginID: testOtherLoginID, LoginLabel: "build-01"}
}
func sessionsOne() protocol.SessionList {
	return protocol.SessionList{Relay: protocol.RelayAddress{Host: "relay.example", Port: 22}, Sessions: []protocol.SessionSummary{sessionsSummary(1)}}
}
func sessionsRun(t *testing.T, s *httptest.Server, args ...string) (string, string, int) {
	t.Helper()
	return runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + writeCA(t, s)}, args...)
}
func sessionsRequests(t *testing.T, a *sessionsAPI, after []string, keys int) {
	t.Helper()
	got := []string{}
	k := 0
	for _, r := range a.seen() {
		require.Equal(t, "GET", r.method)
		require.Empty(t, r.body)
		if r.path == protocol.RelayKeysPath {
			k++
			require.Empty(t, r.auth)
			q, err := url.ParseQuery(r.query)
			require.NoError(t, err)
			require.Len(t, q, 1)
			require.True(t, protocol.ValidManifestNonce(q.Get("nonce")))
			continue
		}
		require.Equal(t, protocol.SessionsPath, r.path)
		require.Equal(t, "Bearer "+testPollSecret, r.auth)
		q, err := url.ParseQuery(r.query)
		require.NoError(t, err)
		if r.query != "" {
			require.Len(t, q, 1)
			require.NotEmpty(t, q.Get("after"))
		}
		got = append(got, q.Get("after"))
	}
	require.Equal(t, after, got)
	require.Equal(t, keys, k)
}
func sessionsLocal(t *testing.T) {
	t.Helper()
	d := claimSession(t, "local")
	releaseAtEnd(t, d)
	require.NoError(t, d.Update(func(r *sessiondir.Record) {
		r.Status = sessiondir.StatusStarting
		r.Command = []string{"local-command"}
		r.Pid = os.Getpid()
	}))
}
func sessionsRows(t *testing.T, out string) []map[string]any {
	t.Helper()
	var rows []map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &rows), out)
	return rows
}

const sessionsUnavailable = "upterm: The sessions on your other computers could not be listed: Upterm Cloud is unavailable or refused.\n"

func TestListAllShowsAnotherLoginsSession(t *testing.T) {
	f := startCloudService(t)
	isolateCloud(t, "")
	target, err := url.Parse(f.origin)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(f.caFile)
	require.NoError(t, err)
	require.True(t, roots.AppendCertsFromPEM(pem))
	proxy := httputil.NewSingleHostReverseProxy(target)
	transport := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}
	proxy.Transport = transport
	t.Cleanup(transport.CloseIdleConnections)
	local := sessionsSummary(1)
	local.SessionID = testCloudSessionID
	local.CanonicalAddress = "owner+work"
	local.LoginID = testLoginID
	local.LoginLabel = "this login"
	successor := sessionsSummary(2)
	successor.CanonicalAddress = "owner+work"
	successor.Phase = "starting"
	a := &sessionsAPI{page: func(w http.ResponseWriter, r *http.Request) {
		sessionsPage(w, protocol.SessionList{Relay: protocol.RelayAddress{Host: "relay.example", Port: 2222}, Sessions: []protocol.SessionSummary{local, successor}})
	}}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			proxy.ServeHTTP(w, r)
			return
		}
		a.serve(w, r)
	}))
	t.Cleanup(srv.Close)
	saveTestLogin(t, srv.URL)
	_, stderr, code := sessionsRun(t, srv, "host", "--as", "work", "--login-server", srv.URL, "--detach", "--accept", "--", "cat")
	require.Equal(t, 0, code, stderr)
	stopAtEnd(t, "work")
	awaitRecord(t, "work", "is ready", runningAs(sessiondir.StatusReady))
	for _, jsonOutput := range []bool{false, true} {
		args := []string{"session", "list", "--all", "--login-server", srv.URL}
		if jsonOutput {
			args = append(args, "-o", "json")
		}
		out, stderr, code := sessionsRun(t, srv, args...)
		require.Equal(t, 0, code, stderr)
		require.Empty(t, stderr)
		whoamiNoSecret(t, out, stderr)
		if !jsonOutput {
			lines := strings.Split(strings.TrimSpace(out), "\n")
			require.Len(t, lines, 3)
			require.Contains(t, lines[0], "COMPUTER")
			require.True(t, strings.HasSuffix(lines[1], "this one"), out)
			require.Equal(t, []string{"work", "starting", "owner+work", "make", "test", "relay.example:2222", "build-01"}, strings.Fields(lines[2]))
			require.Equal(t, 2, strings.Count(out, "owner+work"))
		} else {
			rows := sessionsRows(t, out)
			require.Len(t, rows, 2)
			remote := rows[1]
			require.Equal(t, "work", remote["name"])
			require.Equal(t, "starting", remote["status"])
			require.Equal(t, "make test", remote["command"])
			require.Equal(t, "relay.example:2222", remote["host"])
			require.Equal(t, "build-01", remote["computer"])
			require.NotContains(t, remote, "adminSocket")
			d := remote["delegation"].(map[string]any)
			require.Equal(t, "Upterm Cloud", d["authority"])
			require.Equal(t, srv.URL, d["service"])
			require.Equal(t, testAccountID, d["account"])
			require.Equal(t, testOtherLoginID, d["login"])
			require.Equal(t, successor.SessionID, d["externalSessionId"])
			require.Equal(t, "owner+work", d["guestAddress"])
			require.Equal(t, "ssh owner+work@relay.example -p 2222", d["sshCommand"])
		}
	}
	sessionsRequests(t, a, []string{"", ""}, 0)
	_, stderr, code = sessionsRun(t, srv, "session", "stop", "work")
	require.Equal(t, 0, code, stderr)
	f.awaitExit(t)
}
func TestListAllFollowsEveryPage(t *testing.T) {
	isolateCloud(t, "")
	a := &sessionsAPI{}
	a.page = func(w http.ResponseWriter, r *http.Request) {
		page := 0
		after := r.URL.Query().Get("after")
		if after != "" {
			for n := 1; n < 150; n++ {
				if after == sessionsUUID(1000+n) {
					page = n
					break
				}
			}
		}
		p := sessionsOne()
		p.Sessions = []protocol.SessionSummary{sessionsSummary(2*page + 1), sessionsSummary(2*page + 2)}
		if page < 149 {
			p.Next = sessionsUUID(1001 + page)
		}
		sessionsPage(w, p)
	}
	srv := sessionsServer(t, a)
	saveTestLogin(t, srv.URL)
	out, stderr, code := sessionsRun(t, srv, "session", "list", "--all", "--login-server", srv.URL, "-o", "json")
	require.Equal(t, 0, code, stderr)
	require.Empty(t, stderr)
	rows := sessionsRows(t, out)
	require.Len(t, rows, 300)
	byName := map[string]bool{}
	for _, r := range rows {
		byName[r["name"].(string)] = true
		require.Equal(t, "relay.example", r["host"])
	}
	for n := 1; n <= 300; n++ {
		require.True(t, byName[fmt.Sprintf("work-%d", n)])
	}
	after := []string{""}
	for n := 1; n < 150; n++ {
		after = append(after, sessionsUUID(1000+n))
	}
	sessionsRequests(t, a, after, 0)
	whoamiNoSecret(t, out, stderr)
}
func TestListAllStopsOnACursorLoop(t *testing.T) {
	isolateCloud(t, "")
	sessionsLocal(t)
	a := &sessionsAPI{page: func(w http.ResponseWriter, r *http.Request) {
		p := sessionsOne()
		p.Next = sessionsUUID(1001)
		if r.URL.Query().Get("after") == sessionsUUID(1001) {
			p.Next = sessionsUUID(1002)
		}
		sessionsPage(w, p)
	}}
	srv := sessionsServer(t, a)
	saveTestLogin(t, srv.URL)
	out, stderr, code := sessionsRun(t, srv, "session", "list", "--all", "--login-server", srv.URL, "-o", "json")
	require.Equal(t, 1, code)
	require.Equal(t, sessionsUnavailable, stderr)
	rows := sessionsRows(t, out)
	require.Len(t, rows, 1)
	require.Equal(t, "local", rows[0]["name"])
	sessionsRequests(t, a, []string{"", sessionsUUID(1001), sessionsUUID(1002)}, 0)
}
func TestListAllStopsWhenCancelled(t *testing.T) {
	isolateCloud(t, "")
	sessionsLocal(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	second := make(chan struct{})
	a := &sessionsAPI{page: func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("after") != "" {
			close(second)
			cancel()
			<-r.Context().Done()
			return
		}
		p := sessionsOne()
		p.Next = sessionsUUID(1001)
		sessionsPage(w, p)
	}}
	srv := sessionsServer(t, a)
	saveTestLogin(t, srv.URL)
	useCloudTransport(t, srv.Client().Transport)
	// Execute the public command with a cancellable context; native list writes to os.Stdout.
	outFile, err := os.Create(filepath.Join(t.TempDir(), "stdout"))
	require.NoError(t, err)
	defer func() { _ = outFile.Close() }()
	old := os.Stdout
	os.Stdout = outFile
	defer func() { os.Stdout = old }()
	var stderr bytes.Buffer
	root := command.RootWith(Extension())
	root.SetOut(outFile)
	root.SetErr(&stderr)
	root.SetArgs([]string{"session", "list", "--all", "--login-server", srv.URL, "-o", "json"})
	done := make(chan int, 1)
	go func() {
		cmd, err := root.ExecuteContextC(ctx)
		code := command.Exit(cmd, err, &stderr)
		if l := uptermctx.Logger(cmd.Context()); l != nil {
			_ = l.Close()
		}
		done <- code
	}()
	select {
	case code := <-done:
		require.Equal(t, 1, code)
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("session list did not finish promptly after cancellation")
	}
	select {
	case <-second:
	default:
		t.Fatal("second page was not requested")
	}
	require.Equal(t, sessionsUnavailable, stderr.String())
	data, err := os.ReadFile(outFile.Name())
	require.NoError(t, err)
	rows := sessionsRows(t, string(data))
	require.Len(t, rows, 1)
	sessionsRequests(t, a, []string{"", sessionsUUID(1001)}, 0)
}
func TestListAllTakesItsServiceFromTheFlag(t *testing.T) {
	isolateCloud(t, "")
	a := &sessionsAPI{page: func(w http.ResponseWriter, r *http.Request) { sessionsPage(w, sessionsOne()) }}
	b := &sessionsAPI{page: func(w http.ResponseWriter, r *http.Request) { sessionsPage(w, sessionsOne()) }}
	sa, sb := sessionsServer(t, a), sessionsServer(t, b)
	saveTestLogin(t, sa.URL)
	saveTestLogin(t, sb.URL)
	require.NoError(t, os.MkdirAll(filepath.Dir(utils.UptermConfigFilePath()), 0o700))
	require.NoError(t, os.WriteFile(utils.UptermConfigFilePath(), []byte(serviceConfig(sa.URL)), 0o600))
	for _, tc := range []struct {
		name string
		args []string
		code int
		err  string
	}{{"B", []string{"--all", "--login-server", sb.URL}, 0, ""}, {"without all", []string{"--login-server", sb.URL}, 1, "upterm: --login-server applies only with --all\n"}, {"empty equals", []string{"--all", "--login-server="}, 1, "upterm: " + string(errEmptyService) + "\n"}, {"empty argument", []string{"--all", "--login-server", ""}, 1, "upterm: " + string(errEmptyService) + "\n"}} {
		t.Run(tc.name, func(t *testing.T) {
			out, stderr, code := sessionsRun(t, sb, append([]string{"session", "list", "-o", "json"}, tc.args...)...)
			require.Equal(t, tc.code, code, stderr)
			require.Equal(t, tc.err, stderr)
			if tc.code == 0 {
				require.Len(t, sessionsRows(t, out), 1)
			}
			require.Empty(t, a.seen())
		})
	}
	sessionsRequests(t, b, []string{""}, 0)
}
func TestListAllWhenNotLoggedIn(t *testing.T) {
	for _, service := range []bool{false, true} {
		t.Run(fmt.Sprint(service), func(t *testing.T) {
			isolateCloud(t, "")
			sessionsLocal(t)
			a := &sessionsAPI{page: func(w http.ResponseWriter, r *http.Request) { t.Error("unexpected request") }}
			srv := sessionsServer(t, a)
			args := []string{"session", "list", "--all", "-o", "json"}
			hint := "upterm login"
			if service {
				args = append(args, "--login-server", srv.URL)
				hint = "upterm login --login-server " + srv.URL
			}
			proxy, proxied := refusingProxy(t)
			out, stderr, code := runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + writeCA(t, srv), "HTTPS_PROXY=" + proxy}, args...)
			require.Equal(t, 1, code)
			require.Equal(t, "upterm: Not logged in, so the sessions on your other computers are not listed. Run "+hint+".\n", stderr)
			require.Len(t, sessionsRows(t, out), 1)
			sessionsRequests(t, a, []string{}, 0)
			require.Empty(t, proxied())
		})
	}
}
func TestListAllWhenCloudIsDown(t *testing.T) {
	for _, status := range []int{401, 403, 429, 503, 0} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			isolateCloud(t, "")
			sessionsLocal(t)
			a := &sessionsAPI{page: func(w http.ResponseWriter, r *http.Request) {
				if status == 0 {
					panic(http.ErrAbortHandler)
				}
				w.WriteHeader(status)
				_ = json.NewEncoder(w).Encode(map[string]string{"code": protocol.CodeUnavailable, "message": testPollSecret})
			}}
			srv := sessionsServer(t, a)
			p := saveTestLogin(t, srv.URL)
			before, err := os.ReadFile(loginFile(t, srv.URL))
			require.NoError(t, err)
			out, stderr, code := sessionsRun(t, srv, "session", "list", "--all", "--login-server", srv.URL, "-o", "json")
			require.Equal(t, 1, code)
			want := sessionsUnavailable
			if status == 401 {
				want = "upterm: Upterm Cloud did not accept the CLI login for " + srv.URL + ", so the sessions on your other computers are not listed. Run upterm login --login-server " + srv.URL + " again.\n"
			}
			require.Equal(t, want, stderr)
			require.Len(t, sessionsRows(t, out), 1)
			sessionsRequests(t, a, []string{""}, 0)
			after, err := os.ReadFile(loginFile(t, srv.URL))
			require.NoError(t, err)
			require.Equal(t, before, after)
			got, err := credential.New(utils.UptermStateDir()).Load(srv.URL)
			require.NoError(t, err)
			require.Equal(t, p, got)
			whoamiNoSecret(t, out, stderr)
		})
	}
}
func TestListWithoutAllAsksCloudNothing(t *testing.T) {
	a := &sessionsAPI{page: func(w http.ResponseWriter, r *http.Request) { t.Error("ordinary list contacted Upterm Cloud") }}
	srv := sessionsServer(t, a)
	isolateCloud(t, serviceConfig(srv.URL))
	sessionsLocal(t)
	saveTestLogin(t, srv.URL)
	for _, args := range [][]string{{"session", "list"}, {"session", "list", "-o", "json"}} {
		out, stderr, code := sessionsRun(t, srv, args...)
		require.Equal(t, 0, code, stderr)
		require.Empty(t, stderr)
		if len(args) == 2 {
			require.Contains(t, out, "local")
			require.NotContains(t, out, "COMPUTER")
		} else {
			require.Len(t, sessionsRows(t, out), 1)
		}
	}
	sessionsRequests(t, a, []string{}, 0)
}
func TestListAllRefreshDiagnosticsKeepJSONAndStatus(t *testing.T) {
	for _, mode := range []string{"rotation", "older", "holder"} {
		t.Run(mode, func(t *testing.T) {
			isolateCloud(t, "")
			oldKey := relayPublic(t)
			old := relayManifest(t, 6, oldKey)
			next := relayManifest(t, 7, relayPublic(t))
			a := &sessionsAPI{manifest: next, page: func(w http.ResponseWriter, r *http.Request) { sessionsPage(w, sessionsOne()) }}
			srv := sessionsServer(t, a)
			saveTestLogin(t, srv.URL)
			e := whoamiTrust(t, srv.URL, old)
			want := ""
			before := relayRead(t, e.file)
			if mode == "older" {
				a.mu.Lock()
				a.manifest = relayManifest(t, 5, relayPublic(t))
				a.mu.Unlock()
				want = "upterm: " + relayOlder(srv.URL) + "\n"
			}
			if mode == "holder" {
				require.NoError(t, os.Remove(e.file))
				held := relayManifest(t, 6, relayPublic(t))
				keys, err := protocol.RelayHostKeys(held.HostKeys)
				require.NoError(t, err)
				relaySeed(t, e, "https://other.example", held, keys[0])
				before = relayRead(t, e.file)
				want = "upterm: relay.example:22 is already trusted for https://other.example, so upterm added nothing for " + srv.URL + ".\n"
			}
			out, stderr, code := sessionsRun(t, srv, "session", "list", "--all", "--login-server", srv.URL, "-o", "json")
			require.Equal(t, 0, code, stderr)
			require.Equal(t, want, stderr)
			require.Len(t, sessionsRows(t, out), 1)
			sessionsRequests(t, a, []string{""}, 1)
			if mode == "rotation" {
				relaySaved(t, e, srv.URL, next)
				keys, err := protocol.RelayHostKeys(next.HostKeys)
				require.NoError(t, err)
				require.Equal(t, relayBytes(srv.URL, next, keys[0]), relayRead(t, e.file))
			} else {
				relaySaved(t, e, srv.URL, old)
				require.Equal(t, before, relayRead(t, e.file))
			}
			whoamiNoSecret(t, out, stderr)
		})
	}
}
