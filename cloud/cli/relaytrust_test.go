package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/hostkeys"
	"github.com/owenthereal/upterm/cloud/protocol"
	uptermctx "github.com/owenthereal/upterm/internal/context"
	"github.com/owenthereal/upterm/internal/logging"
	"github.com/owenthereal/upterm/internal/tty"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const relayTestOrigin = "https://cloud.example"

type relayTestHome struct {
	home, root, file string
	store            *credential.Store
}

func relayHome(t *testing.T) relayTestHome {
	t.Helper()
	dir := t.TempDir()
	home := filepath.Join(dir, "home")
	require.NoError(t, os.Mkdir(home, 0700))
	for name, value := range map[string]string{"HOME": home, "USERPROFILE": home, "XDG_STATE_HOME": filepath.Join(dir, "state"), "XDG_CONFIG_HOME": filepath.Join(dir, "config"), "XDG_RUNTIME_DIR": filepath.Join(dir, "runtime"), "SSH_AUTH_SOCK": "", "UPTERM_LOGIN_SERVER": relayTestOrigin} {
		t.Setenv(name, value)
	}
	root := filepath.Join(dir, "state", "upterm")
	require.Equal(t, root, utils.UptermStateDir())
	file, err := hostkeys.UserFile()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(home, ".ssh", "known_hosts"), file)
	return relayTestHome{home: home, root: root, file: file, store: credential.New(root)}
}
func relayPublic(t *testing.T) ssh.PublicKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(priv.Public())
	require.NoError(t, err)
	return key
}
func relayManifest(t *testing.T, seq uint64, key ssh.PublicKey) protocol.RelayKeyManifest {
	t.Helper()
	nonce, err := protocol.NewManifestNonce()
	require.NoError(t, err)
	return protocol.RelayKeyManifest{Nonce: nonce, Sequence: seq, HostKeys: [][]byte{key.Marshal()}, Relay: protocol.RelayAddress{Host: "relay.example", Port: 22}}
}
func relayRecord(origin string, m protocol.RelayKeyManifest) credential.RelayTrust {
	return credential.RelayTrust{Version: credential.LoginVersion, ServiceURL: origin, Host: m.Relay.Host, Port: m.Relay.Port, Sequence: m.Sequence}
}
func relayBytes(origin string, m protocol.RelayKeyManifest, key ssh.PublicKey) string {
	return knownhosts.Normalize(net.JoinHostPort(m.Relay.Host, strconv.Itoa(int(m.Relay.Port)))) + " " + strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n") + fmt.Sprintf(" upterm %s %d\n", origin, m.Sequence)
}
func relayRead(t *testing.T, file string) string {
	t.Helper()
	b, err := os.ReadFile(file)
	require.NoError(t, err)
	return string(b)
}
func relaySaved(t *testing.T, e relayTestHome, origin string, m protocol.RelayKeyManifest) {
	t.Helper()
	got, err := e.store.LoadRelayTrust(origin)
	require.NoError(t, err)
	require.Equal(t, relayRecord(origin, m), got)
}
func relayAbsent(t *testing.T, e relayTestHome, origin string) {
	t.Helper()
	_, err := e.store.LoadRelayTrust(origin)
	require.ErrorIs(t, err, credential.ErrNotFound)
	_, err = os.Stat(e.file)
	require.ErrorIs(t, err, os.ErrNotExist)
}
func relaySeed(t *testing.T, e relayTestHome, origin string, m protocol.RelayKeyManifest, key ssh.PublicKey) {
	t.Helper()
	release, err := hostkeys.Lock(context.Background(), e.file)
	require.NoError(t, err)
	defer release()
	_, err = hostkeys.Sync(e.file, origin, hostkeys.Address{Host: m.Relay.Host, Port: m.Relay.Port}, m.Sequence, []ssh.PublicKey{key})
	require.NoError(t, err)
}
func relayNoReport(t *testing.T, r relayReport) {
	t.Helper()
	require.Empty(t, r.said)
	require.Empty(t, r.warnings)
}
func relayOlder(origin string) string {
	return origin + " published an older set of relay keys than upterm has already used; known_hosts was left as it is."
}
func relayChanged(origin string, a protocol.RelayAddress) string {
	return fmt.Sprintf("%s now names a different relay, %s. Run upterm login in a terminal to set up plain ssh for it.", origin, net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))))
}
func relayAdded(file, host string) string {
	return fmt.Sprintf("Added the relay's host keys to %s. Plain ssh to %s will not ask about them; upterm refreshes them whenever you use your Upterm account.", file, host)
}

const relayNoTerminal = "Plain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up."

type relayAsker struct {
	terminal, yes bool
	questions     []string
	onConfirm     func()
}

func (a *relayAsker) interactive() bool { return a.terminal }
func (a *relayAsker) confirm(q string) bool {
	a.questions = append(a.questions, q)
	if a.onConfirm != nil {
		a.onConfirm()
	}
	return a.yes
}

type relayTransport struct {
	base   http.RoundTripper
	target *url.URL
}

func (r relayTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	next := req.Clone(req.Context())
	u := *req.URL
	u.Scheme = r.target.Scheme
	u.Host = r.target.Host
	next.URL = &u
	return r.base.RoundTrip(next)
}

type relayAPI struct {
	calls     atomic.Int32
	mu        sync.Mutex
	manifest  protocol.RelayKeyManifest
	status    int
	stall     bool
	onRequest func()
}

func (a *relayAPI) serve(w http.ResponseWriter, r *http.Request) {
	a.calls.Add(1)
	if a.onRequest != nil {
		a.onRequest()
	}
	if a.stall {
		<-r.Context().Done()
		return
	}
	if a.status != 0 {
		w.WriteHeader(a.status)
		return
	}
	if r.Method != "GET" || r.URL.Path != protocol.RelayKeysPath || r.Header.Get("Authorization") != "" || !protocol.ValidManifestNonce(r.URL.Query().Get("nonce")) {
		http.Error(w, "invalid fixture request", 500)
		return
	}
	a.mu.Lock()
	m := a.manifest
	a.mu.Unlock()
	m.Nonce = r.URL.Query().Get("nonce")
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(m)
}
func relayClient(t *testing.T, a *relayAPI, origin string) *client.Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(a.serve))
	t.Cleanup(srv.Close)
	target, err := url.Parse(srv.URL)
	require.NoError(t, err)
	c, err := client.New(origin, &http.Client{Transport: relayTransport{base: srv.Client().Transport, target: target}})
	require.NoError(t, err)
	return c
}

func TestNoLineIsWrittenWithoutAYes(t *testing.T) {
	for _, host := range []string{"cloud.example", "relay.cloud.example", "github.com", "127.0.0.1"} {
		for _, mode := range []string{"no command prompt", "no terminal", "declined"} {
			t.Run(host+"/"+mode, func(t *testing.T) {
				e := relayHome(t)
				m := relayManifest(t, 1, relayPublic(t))
				m.Relay.Host = host
				a := &relayAPI{manifest: m}
				c := relayClient(t, a, relayTestOrigin)
				var ask prompter
				var fake *relayAsker
				if mode != "no command prompt" {
					fake = &relayAsker{terminal: mode == "declined"}
					ask = fake
				}
				r := refreshRelayTrust(context.Background(), c, relayTestOrigin, ask)
				require.Empty(t, r.warnings)
				switch mode {
				case "no command prompt":
					require.Empty(t, r.said)
					require.Zero(t, a.calls.Load())
				case "no terminal":
					require.Equal(t, []string{relayNoTerminal}, r.said)
					require.Zero(t, a.calls.Load())
				default:
					require.Equal(t, []string{"Nothing was added. Run upterm login again to be asked again."}, r.said)
					require.EqualValues(t, 1, a.calls.Load())
					require.Len(t, fake.questions, 1)
				}
				relayAbsent(t, e, relayTestOrigin)
				_, err := os.Stat(filepath.Join(e.home, ".ssh"))
				require.ErrorIs(t, err, os.ErrNotExist)
				_, err = os.Stat(filepath.Join(e.root, "cloud", "relays"))
				require.ErrorIs(t, err, os.ErrNotExist)
			})
		}
	}
}
func TestRelayQuestionAndSuccessfulAuthorization(t *testing.T) {
	e := relayHome(t)
	key := relayPublic(t)
	m := relayManifest(t, 3, key)
	a := &relayAPI{manifest: m}
	c := relayClient(t, a, relayTestOrigin)
	ask := &relayAsker{terminal: true, yes: true}
	r := refreshRelayTrust(context.Background(), c, relayTestOrigin, ask)
	require.Equal(t, []string{fmt.Sprintf("%s says its sessions are reached through the relay relay.example (port 22).\nTrust that relay's host keys for plain ssh? upterm would keep them in %s. [y/N]", relayTestOrigin, e.file)}, ask.questions)
	require.Equal(t, []string{relayAdded(e.file, m.Relay.Host)}, r.said)
	require.Empty(t, r.warnings)
	require.Equal(t, relayBytes(relayTestOrigin, m, key), relayRead(t, e.file))
	relaySaved(t, e, relayTestOrigin, m)
	require.EqualValues(t, 1, a.calls.Load())
	r = refreshRelayTrust(context.Background(), c, relayTestOrigin, ask)
	relayNoReport(t, r)
	require.Len(t, ask.questions, 1, "same authorized pair needs no question")
	require.EqualValues(t, 2, a.calls.Load())
	relaySaved(t, e, relayTestOrigin, m)
}
func TestAManifestWithNoRelayChangesNothing(t *testing.T) {
	e := relayHome(t)
	m := relayManifest(t, 2, relayPublic(t))
	m.Relay = protocol.RelayAddress{}
	a := &relayAPI{manifest: m}
	ask := &relayAsker{terminal: true, yes: true}
	r := refreshRelayTrust(context.Background(), relayClient(t, a, relayTestOrigin), relayTestOrigin, ask)
	relayNoReport(t, r)
	require.EqualValues(t, 1, a.calls.Load())
	require.Empty(t, ask.questions)
	relayAbsent(t, e, relayTestOrigin)
}
func TestRelayFetchIsOnceAndBounded(t *testing.T) {
	for _, later := range []bool{false, true} {
		for _, stall := range []bool{false, true} {
			t.Run(fmt.Sprintf("later=%v/stall=%v", later, stall), func(t *testing.T) {
				e := relayHome(t)
				m := relayManifest(t, 1, relayPublic(t))
				if later {
					require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, m)))
				}
				a := &relayAPI{status: 503, stall: stall}
				var ask prompter = &relayAsker{terminal: true}
				if later {
					ask = nil
				}
				var logs bytes.Buffer
				ctx := uptermctx.WithLogger(context.Background(), &logging.Logger{Logger: slog.New(slog.NewJSONHandler(&logs, nil))})
				start := time.Now()
				r := refreshRelayTrust(ctx, relayClient(t, a, relayTestOrigin), relayTestOrigin, ask)
				require.Less(t, time.Since(start), 6*time.Second)
				require.EqualValues(t, 1, a.calls.Load())
				require.Empty(t, r.said)
				if later {
					require.Empty(t, r.warnings)
					relaySaved(t, e, relayTestOrigin, m)
					decoder := json.NewDecoder(&logs)
					var entry map[string]any
					require.NoError(t, decoder.Decode(&entry))
					require.Equal(t, "WARN", entry["level"])
					require.Equal(t, relayTestOrigin, entry["service"])
					expectedError := (&client.APIError{StatusCode: 503}).Error()
					if stall {
						expectedError = context.DeadlineExceeded.Error()
					}
					require.Equal(t, expectedError, entry["error"])
					require.NotEmpty(t, entry["msg"])
					require.ErrorIs(t, decoder.Decode(&entry), io.EOF, "later fetch failure must log exactly once")
				} else {
					require.Equal(t, []string{"Could not fetch " + relayTestOrigin + "'s relay keys, so plain ssh was not set up. Run upterm login again to retry."}, r.warnings)
					require.Empty(t, logs.String(), "login failure is reported to the person, not logged again")
				}
				_, err := os.Stat(e.file)
				require.ErrorIs(t, err, os.ErrNotExist)
			})
		}
	}
}
func TestRelayMessagesSelectTheirOwnOrigin(t *testing.T) {
	e := relayHome(t)
	t.Setenv("UPTERM_LOGIN_SERVER", "https://other.example")
	a := &relayAPI{status: 503}
	r := refreshRelayTrust(context.Background(), relayClient(t, a, relayTestOrigin), relayTestOrigin, &relayAsker{terminal: true})
	require.Equal(t, []string{"Could not fetch " + relayTestOrigin + "'s relay keys, so plain ssh was not set up. Run upterm login --login-server " + relayTestOrigin + " again to retry."}, r.warnings)
	relayAbsent(t, e, relayTestOrigin)
	r = refreshRelayTrust(context.Background(), relayClient(t, a, relayTestOrigin), relayTestOrigin, &relayAsker{})
	require.Equal(t, []string{"Plain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login --login-server " + relayTestOrigin + " in a terminal to set it up."}, r.said)
	relayAbsent(t, e, relayTestOrigin)
}
func TestAnAuthorizedRelayRefreshesWithoutAQuestion(t *testing.T) {
	e := relayHome(t)
	old, key := relayPublic(t), relayPublic(t)
	m := relayManifest(t, 2, old)
	relaySeed(t, e, relayTestOrigin, m, old)
	require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, m)))
	next := relayManifest(t, 3, key)
	a := &relayAPI{manifest: next}
	ask := &relayAsker{terminal: true}
	r := refreshRelayTrust(context.Background(), relayClient(t, a, relayTestOrigin), relayTestOrigin, ask)
	relayNoReport(t, r)
	require.Empty(t, ask.questions)
	require.Equal(t, relayBytes(relayTestOrigin, next, key), relayRead(t, e.file))
	relaySaved(t, e, relayTestOrigin, next)
}
func TestAChangedRelayNeedsFreshConsent(t *testing.T) {
	for _, portOnly := range []bool{false, true} {
		for _, login := range []bool{false, true} {
			t.Run(fmt.Sprintf("port=%v/login=%v", portOnly, login), func(t *testing.T) {
				e := relayHome(t)
				key := relayPublic(t)
				old := relayManifest(t, 2, key)
				relaySeed(t, e, relayTestOrigin, old, key)
				require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, old)))
				next := relayManifest(t, 3, relayPublic(t))
				if portOnly {
					next.Relay.Port = 2222
				} else {
					next.Relay.Host = "new.relay.example"
				}
				a := &relayAPI{manifest: next}
				var ask prompter
				if login {
					ask = &relayAsker{}
				}
				r := refreshRelayTrust(context.Background(), relayClient(t, a, relayTestOrigin), relayTestOrigin, ask)
				require.Empty(t, r.said)
				require.Equal(t, []string{relayChanged(relayTestOrigin, next.Relay)}, r.warnings)
				require.Equal(t, relayBytes(relayTestOrigin, old, key), relayRead(t, e.file))
				relaySaved(t, e, relayTestOrigin, old)
				require.EqualValues(t, 1, a.calls.Load())
			})
		}
	}
}
func TestAnOlderManifestIsRefused(t *testing.T) {
	e := relayHome(t)
	key := relayPublic(t)
	m := relayManifest(t, 7, key)
	relaySeed(t, e, relayTestOrigin, m, key)
	require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, m)))
	r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, relayManifest(t, 6, relayPublic(t)), true)
	require.Equal(t, []string{relayOlder(relayTestOrigin)}, r.warnings)
	require.Empty(t, r.said)
	require.Equal(t, relayBytes(relayTestOrigin, m, key), relayRead(t, e.file))
	relaySaved(t, e, relayTestOrigin, m)
}
func TestTheFloorIsTheNewerOfTheRecordAndTheFile(t *testing.T) {
	for _, tc := range []struct {
		name                string
		record, file, offer uint64
		accept              bool
	}{{"file newer", 5, 8, 7, false}, {"record newer", 8, 5, 7, false}, {"missing lines older", 5, 0, 4, false}, {"missing lines equal", 5, 0, 5, true}} {
		t.Run(tc.name, func(t *testing.T) {
			e := relayHome(t)
			old, key := relayPublic(t), relayPublic(t)
			record := relayManifest(t, tc.record, old)
			require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, record)))
			before := ""
			if tc.file != 0 {
				m := relayManifest(t, tc.file, old)
				relaySeed(t, e, relayTestOrigin, m, old)
				before = relayRead(t, e.file)
			}
			m := relayManifest(t, tc.offer, key)
			r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, m, false)
			if tc.accept {
				relayNoReport(t, r)
				relaySaved(t, e, relayTestOrigin, m)
				require.Equal(t, relayBytes(relayTestOrigin, m, key), relayRead(t, e.file))
			} else {
				require.Equal(t, []string{relayOlder(relayTestOrigin)}, r.warnings)
				require.Empty(t, r.said)
				relaySaved(t, e, relayTestOrigin, record)
				if tc.file != 0 {
					require.Equal(t, before, relayRead(t, e.file))
				} else {
					_, err := os.Stat(e.file)
					require.ErrorIs(t, err, os.ErrNotExist)
				}
			}
		})
	}
}
func TestASecondServiceGetsNoLineForAHeldRelay(t *testing.T) {
	e := relayHome(t)
	key := relayPublic(t)
	m := relayManifest(t, 3, key)
	relaySeed(t, e, relayTestOrigin, m, key)
	require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, m)))
	other := "https://other.example"
	r := applyRelayKeys(context.Background(), e.store, e.file, other, relayManifest(t, 4, relayPublic(t)), true)
	require.Empty(t, r.warnings)
	require.Equal(t, []string{"relay.example:22 is already trusted for " + relayTestOrigin + ", so upterm added nothing for " + other + "."}, r.said)
	require.Equal(t, relayBytes(relayTestOrigin, m, key), relayRead(t, e.file))
	_, err := e.store.LoadRelayTrust(other)
	require.ErrorIs(t, err, credential.ErrNotFound)
	relaySaved(t, e, relayTestOrigin, m)
}
func TestOverlappingRotationsKeepTheNewest(t *testing.T) {
	e := relayHome(t)
	keys := make([]ssh.PublicKey, 16)
	for i := range keys {
		keys[i] = relayPublic(t)
	}
	m := relayManifest(t, 7, keys[0])
	r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, m, true)
	require.Empty(t, r.warnings)
	r = applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, relayManifest(t, 6, keys[1]), false)
	require.Equal(t, []string{relayOlder(relayTestOrigin)}, r.warnings)
	require.Equal(t, relayBytes(relayTestOrigin, m, keys[0]), relayRead(t, e.file))
	relaySaved(t, e, relayTestOrigin, m)
	manifests := make([]protocol.RelayKeyManifest, 16)
	for i, key := range keys {
		manifests[i] = relayManifest(t, uint64(10+i), key)
	}
	var wg sync.WaitGroup
	reports := make(chan relayReport, 16)
	for _, m := range manifests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			reports <- applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, m, false)
		}()
	}
	wg.Wait()
	close(reports)
	for r := range reports {
		require.Empty(t, r.said)
		for _, w := range r.warnings {
			require.Equal(t, relayOlder(relayTestOrigin), w)
		}
	}
	last := manifests[15]
	require.Equal(t, relayBytes(relayTestOrigin, last, keys[15]), relayRead(t, e.file))
	relaySaved(t, e, relayTestOrigin, last)
}
func TestTwoServicesClaimOneRelayAtOnce(t *testing.T) {
	e := relayHome(t)
	base := t.TempDir()
	origins := []string{relayTestOrigin, "https://other.example"}
	for i := 0; i < 100; i++ {
		store := credential.New(filepath.Join(base, fmt.Sprint(i), "state"))
		file := filepath.Join(base, fmt.Sprint(i), "ssh", "known_hosts")
		keys := []ssh.PublicKey{relayPublic(t), relayPublic(t)}
		manifests := []protocol.RelayKeyManifest{relayManifest(t, 1, keys[0]), relayManifest(t, 1, keys[1])}
		var reports [2]relayReport
		start := make(chan struct{})
		var wg sync.WaitGroup
		for n := range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				reports[n] = applyRelayKeys(context.Background(), store, file, origins[n], manifests[n], true)
			}()
		}
		close(start)
		wg.Wait()
		holder, err := hostkeys.Holder(file, hostkeys.Address{Host: "relay.example", Port: 22})
		require.NoError(t, err)
		require.Contains(t, origins, holder)
		winner := 0
		if holder == origins[1] {
			winner = 1
		}
		loser := 1 - winner
		require.Equal(t, relayBytes(holder, manifests[winner], keys[winner]), relayRead(t, file))
		saved, err := store.LoadRelayTrust(holder)
		require.NoError(t, err)
		require.Equal(t, relayRecord(holder, manifests[winner]), saved)
		_, err = store.LoadRelayTrust(origins[loser])
		require.ErrorIs(t, err, credential.ErrNotFound)
		require.Equal(t, []string{relayAdded(file, "relay.example")}, reports[winner].said)
		require.Empty(t, reports[winner].warnings)
		require.Equal(t, []string{"relay.example:22 is already trusted for " + holder + ", so upterm added nothing for " + origins[loser] + "."}, reports[loser].said)
		require.Empty(t, reports[loser].warnings)
	}
	relayAbsent(t, e, relayTestOrigin)
}
func TestAStateWriteThatFailsWritesNoLine(t *testing.T) {
	e := relayHome(t)
	require.NoError(t, os.MkdirAll(filepath.Join(e.root, "cloud"), 0700))
	require.NoError(t, os.WriteFile(filepath.Join(e.root, "cloud", "relays"), []byte("not a directory"), 0600))
	_, beforeErr := e.store.LoadRelayTrust(relayTestOrigin)
	require.Error(t, beforeErr)
	r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, relayManifest(t, 1, relayPublic(t)), true)
	require.Empty(t, r.said)
	require.Equal(t, []string{fmt.Sprintf("Could not update %s: %s. Plain ssh may ask about the relay's host key.", e.file, beforeErr)}, r.warnings)
	_, err := os.Stat(e.file)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = e.store.LoadRelayTrust(relayTestOrigin)
	require.EqualError(t, err, beforeErr.Error())
	require.Equal(t, "not a directory", relayRead(t, filepath.Join(e.root, "cloud", "relays")))
}
func TestALockFailureWritesNothing(t *testing.T) {
	e := relayHome(t)
	release, err := hostkeys.Lock(context.Background(), e.file)
	require.NoError(t, err)
	defer release()
	lockFile, err := filepath.EvalSymlinks(e.file + ".upterm.lock")
	require.NoError(t, err)
	m := relayManifest(t, 1, relayPublic(t))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	r := applyRelayKeys(ctx, e.store, e.file, relayTestOrigin, m, true)
	require.Empty(t, r.said)
	wantError := fmt.Sprintf("waiting for the file lock %s: %s", lockFile, context.DeadlineExceeded)
	require.Equal(t, []string{fmt.Sprintf("Could not update %s: %s. Plain ssh may ask about the relay's host key.", e.file, wantError)}, r.warnings)
	relayAbsent(t, e, relayTestOrigin)
}
func TestRelayFetchAndConsentHoldNoFileLock(t *testing.T) {
	e := relayHome(t)
	probe := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		release, err := hostkeys.Lock(ctx, e.file)
		if err == nil {
			release()
		}
		return err
	}
	results := make(chan error, 2)
	a := &relayAPI{manifest: relayManifest(t, 1, relayPublic(t)), onRequest: func() { results <- probe() }}
	ask := &relayAsker{terminal: true, yes: true, onConfirm: func() { results <- probe() }}
	r := refreshRelayTrust(context.Background(), relayClient(t, a, relayTestOrigin), relayTestOrigin, ask)
	require.Empty(t, r.warnings)
	require.Len(t, ask.questions, 1)
	require.Len(t, results, 2, "the network and consent probes must both finish before refresh returns")
	require.NoError(t, <-results)
	require.NoError(t, <-results)
}
func TestApplyingRechecksThePairUnderTheLock(t *testing.T) {
	e := relayHome(t)
	key := relayPublic(t)
	old := relayManifest(t, 1, key)
	require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, old)))
	relaySeed(t, e, relayTestOrigin, old, key)
	release, err := hostkeys.Lock(context.Background(), e.file)
	require.NoError(t, err)
	unlock := sync.OnceFunc(release)
	defer unlock()
	entered := make(chan struct{})
	done := make(chan relayReport, 1)
	next := relayManifest(t, 2, relayPublic(t))
	go func() {
		close(entered)
		done <- applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, next, false)
	}()
	<-entered
	select {
	case <-done:
		t.Fatal("apply completed while the known-hosts lock was held")
	case <-time.After(50 * time.Millisecond):
	}
	changed := old
	changed.Relay.Host = "changed.relay.example"
	require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, changed)))
	unlock()
	select {
	case r := <-done:
		require.Empty(t, r.said)
		require.Equal(t, []string{relayChanged(relayTestOrigin, next.Relay)}, r.warnings)
	case <-time.After(6 * time.Second):
		t.Fatal("apply did not finish")
	}
	relaySaved(t, e, relayTestOrigin, changed)
	require.Equal(t, relayBytes(relayTestOrigin, old, key), relayRead(t, e.file))
}
func TestRotationLeavesAnUnmarkedLineAndWarns(t *testing.T) {
	e := relayHome(t)
	old, key := relayPublic(t), relayPublic(t)
	raw := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(old)), "\n")
	prefix := "relay.example " + raw + " personal\r\n@cert-authority relay.example " + raw + " personal CA\n"
	require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
	require.NoError(t, os.WriteFile(e.file, []byte(prefix), 0600))
	m := relayManifest(t, 1, old)
	relaySeed(t, e, relayTestOrigin, m, old)
	require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, m)))
	next := relayManifest(t, 2, key)
	r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, next, false)
	require.Empty(t, r.said)
	require.Equal(t, prefix+relayBytes(relayTestOrigin, next, key), relayRead(t, e.file))
	fp := ssh.FingerprintSHA256(old)
	require.Equal(t, []string{fmt.Sprintf("%s:1 trusts another key (%s) for relay.example:22 that %s does not publish. Review that line and remove it by hand if it is not yours.", e.file, fp, relayTestOrigin), fmt.Sprintf("%s:2 trusts host certificates signed by a key (%s) that %s does not publish, for relay.example:22. Review that line and remove it by hand if it is not yours.", e.file, fp, relayTestOrigin)}, r.warnings)
	relaySaved(t, e, relayTestOrigin, next)
}
func TestRelayRefreshWarnsAboutASecondSearchFile(t *testing.T) {
	e := relayHome(t)
	old, key := relayPublic(t), relayPublic(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
	extra := e.file + "2"
	raw := "relay.example " + strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(old)), "\n") + " unchanged\n"
	require.NoError(t, os.WriteFile(extra, []byte(raw), 0600))
	m := relayManifest(t, 1, key)
	r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, m, true)
	require.Equal(t, []string{fmt.Sprintf("%s:1 trusts another key (%s) for relay.example:22 that %s does not publish. Review that line and remove it by hand if it is not yours.", extra, ssh.FingerprintSHA256(old), relayTestOrigin)}, r.warnings)
	require.Equal(t, raw, relayRead(t, extra))
	relaySaved(t, e, relayTestOrigin, m)
}
func TestSameKeysStillAdvanceTheRelayFloor(t *testing.T) {
	e := relayHome(t)
	key := relayPublic(t)
	old := relayManifest(t, 2, key)
	relaySeed(t, e, relayTestOrigin, old, key)
	require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, old)))
	next := relayManifest(t, 3, key)
	r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, next, false)
	relayNoReport(t, r)
	relaySaved(t, e, relayTestOrigin, next)
	require.Equal(t, relayBytes(relayTestOrigin, next, key), relayRead(t, e.file))
	r = applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, old, false)
	require.Equal(t, []string{relayOlder(relayTestOrigin)}, r.warnings)
}

// relayKeys is a terminal the relay question reads one key from. It notes
// each step confirm takes, and what had been printed when it flushed.
type relayKeys struct {
	out        *bytes.Buffer
	background bool
	flushErr   error
	typed      string
	readErr    error
	steps      []string
	shown      string
}

func (k *relayKeys) owned() bool {
	k.steps = append(k.steps, "owned")
	return !k.background
}
func (k *relayKeys) flush() error {
	k.steps = append(k.steps, "flush")
	k.shown = k.out.String()
	return k.flushErr
}
func (k *relayKeys) readKey() (byte, int, error) {
	k.steps = append(k.steps, "read")
	if k.readErr != nil {
		return 0, 0, k.readErr
	}
	if k.typed == "" {
		return 0, 0, io.EOF
	}
	return k.typed[0], len(k.typed) - 1, nil
}
func (k *relayKeys) interrupt() { k.steps = append(k.steps, "interrupt") }

func TestTheRelayQuestionTakesOneKey(t *testing.T) {
	for _, tc := range []struct {
		name, typed string
		readErr     error
		yes         bool
	}{
		{"y", "y", nil, true},
		{"Y", "Y", nil, true},
		{"n", "n", nil, false},
		{"N", "N", nil, false},
		{"Enter", "\r", nil, false},
		{"Esc", "\x1b", nil, false},
		{"space", " ", nil, false},
		{"x", "x", nil, false},
		{"Ctrl-D", "\x04", nil, false},
		{"multi-byte character", "ſ", nil, false},
		{"arrow key", "\x1b[A", nil, false},
		{"end of file", "", nil, false},
		{"read error", "", errors.New("input/output error"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			keys := &relayKeys{out: &out, typed: tc.typed, readErr: tc.readErr}
			p := &relayTerminal{in: strings.NewReader("y\n"), out: &out, terminal: true, keys: keys}
			require.Equal(t, tc.yes, p.confirm("Confirm? [y/N]"))
			echo := "n\n"
			if tc.yes {
				echo = "y\n"
			}
			require.Equal(t, "Confirm? [y/N] "+echo, out.String())
			require.Equal(t, "Confirm? [y/N] ", keys.shown, "the question is on the terminal before typed-ahead input is dropped")
			require.Equal(t, []string{"owned", "flush", "read"}, keys.steps)
		})
	}
}

// Ctrl-C ends the line the question is on and interrupts; it is not an
// answer, so nothing is echoed.
func TestCtrlCAtTheRelayQuestionInterrupts(t *testing.T) {
	var out bytes.Buffer
	keys := &relayKeys{out: &out, typed: "\x03"}
	p := &relayTerminal{in: strings.NewReader("y\n"), out: &out, terminal: true, keys: keys}
	require.False(t, p.confirm("Confirm? [y/N]"))
	require.Equal(t, "Confirm? [y/N] \n", out.String())
	require.Equal(t, []string{"owned", "flush", "read", "interrupt"}, keys.steps)
}

// A terminal whose typed-ahead input can't be dropped is not read: the
// answer is no.
func TestTheRelayQuestionIsNoWhenTypeAheadCannotBeDropped(t *testing.T) {
	var out bytes.Buffer
	keys := &relayKeys{out: &out, typed: "y", flushErr: errors.New("inappropriate ioctl for device")}
	p := &relayTerminal{in: strings.NewReader("y\n"), out: &out, terminal: true, keys: keys}
	require.False(t, p.confirm("Confirm? [y/N]"))
	require.Equal(t, "Confirm? [y/N] n\n", out.String())
	require.Equal(t, []string{"owned", "flush"}, keys.steps)
}

// Where upterm doesn't put the terminal in raw mode, the answer is a line,
// and y or yes in any ASCII case is yes: a terminal this process is not in
// the foreground of, one that refuses raw mode, or input with no keyboard.
func TestTheRelayQuestionReadsALineWithoutRawMode(t *testing.T) {
	for _, terminal := range []struct {
		name  string
		keys  func(out *bytes.Buffer) *relayKeys
		steps []string
	}{
		{"not in the foreground", func(out *bytes.Buffer) *relayKeys { return &relayKeys{out: out, background: true, typed: "n"} }, []string{"owned"}},
		{"raw mode refused", func(out *bytes.Buffer) *relayKeys {
			return &relayKeys{out: out, typed: "n", readErr: fmt.Errorf("%w: operation not supported", tty.ErrNoRawMode)}
		}, []string{"owned", "flush", "read"}},
		{"no keyboard", nil, nil},
	} {
		for _, tc := range []struct {
			input string
			yes   bool
		}{
			{"y\n", true}, {"Y\n", true}, {"yes\n", true}, {"yEs\n", true}, {"YES\n", true}, {"y\r\n", true},
			{"n\n", false}, {"yess\n", false}, {"\n", false}, {" yes\n", false}, {"yes \n", false}, {"yes", false}, {"yeſ\n", false},
		} {
			t.Run(terminal.name+"/"+strconv.Quote(tc.input), func(t *testing.T) {
				var out bytes.Buffer
				p := &relayTerminal{in: strings.NewReader(tc.input), out: &out, terminal: true}
				var keys *relayKeys
				if terminal.keys != nil {
					keys = terminal.keys(&out)
					p.keys = keys
				}
				require.Equal(t, tc.yes, p.confirm("Confirm? [y/N]"))
				require.Equal(t, "Confirm? [y/N] ", out.String(), "the terminal echoes the line; upterm adds nothing")
				if keys != nil {
					require.Equal(t, terminal.steps, keys.steps)
				}
			})
		}
	}
}

func relayAsk(origin, file string, between ...string) string {
	lines := append([]string{fmt.Sprintf("%s says its sessions are reached through the relay relay.example (port 22).", origin)}, between...)
	return strings.Join(append(lines, fmt.Sprintf("Trust that relay's host keys for plain ssh? upterm would keep them in %s. [y/N]", file)), "\n")
}

func TestTheRelayQuestionNamesAKeyAlreadyTrusted(t *testing.T) {
	for _, yes := range []bool{false, true} {
		t.Run(fmt.Sprint(yes), func(t *testing.T) {
			e := relayHome(t)
			old, key := relayPublic(t), relayPublic(t)
			raw := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(old)), "\n")
			prefix := "relay.example " + raw + " personal\n@cert-authority * " + raw + " personal CA\n"
			require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
			require.NoError(t, os.WriteFile(e.file, []byte(prefix), 0600))
			m := relayManifest(t, 1, key)
			ask := &relayAsker{terminal: true, yes: yes}
			r := refreshRelayTrust(context.Background(), relayClient(t, &relayAPI{manifest: m}, relayTestOrigin), relayTestOrigin, ask)
			fp := ssh.FingerprintSHA256(old)
			require.Equal(t, []string{relayAsk(relayTestOrigin, e.file,
				fmt.Sprintf("%s:1 already trusts a different key (%s) for relay.example:22.", e.file, fp),
				fmt.Sprintf("%s:2 already trusts host certificates signed by a key (%s) for relay.example:22.", e.file, fp),
			)}, ask.questions)
			if !yes {
				require.Equal(t, prefix, relayRead(t, e.file))
				_, err := e.store.LoadRelayTrust(relayTestOrigin)
				require.ErrorIs(t, err, credential.ErrNotFound)
				require.Empty(t, r.warnings)
				return
			}
			require.Equal(t, prefix+relayBytes(relayTestOrigin, m, key), relayRead(t, e.file))
			require.Equal(t, []string{relayAdded(e.file, m.Relay.Host)}, r.said)
			require.Len(t, r.warnings, 2, "the refresh's own warnings still follow a yes")
			relaySaved(t, e, relayTestOrigin, m)
		})
	}
}

func TestTheRelayQuestionNamesEveryLineThatApplies(t *testing.T) {
	for _, yes := range []bool{false, true} {
		t.Run(fmt.Sprint(yes), func(t *testing.T) {
			e := relayHome(t)
			old, key := relayPublic(t), relayPublic(t)
			rawOld := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(old)), "\n")
			rawKey := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(key)), "\n")
			prefix := "relay.example " + rawOld + " personal\nrelay.example " + rawKey + " mine\n@cert-authority * " + rawKey + " personal CA\n@cert-authority *.example " + rawOld + "\nother.example " + rawOld + "\n"
			second := knownhosts.HashHostname("relay.example") + " " + rawKey + "\n"
			require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
			require.NoError(t, os.WriteFile(e.file, []byte(prefix), 0600))
			require.NoError(t, os.WriteFile(e.file+"2", []byte(second), 0600))
			m := relayManifest(t, 1, key)
			ask := &relayAsker{terminal: true, yes: yes}
			r := refreshRelayTrust(context.Background(), relayClient(t, &relayAPI{manifest: m}, relayTestOrigin), relayTestOrigin, ask)
			fpOld, fpKey := ssh.FingerprintSHA256(old), ssh.FingerprintSHA256(key)
			require.Equal(t, []string{relayAsk(relayTestOrigin, e.file,
				fmt.Sprintf("%s:1 already trusts a different key (%s) for relay.example:22.", e.file, fpOld),
				fmt.Sprintf("%s:2 already trusts a key (%s) for relay.example:22 that %s also publishes.", e.file, fpKey, relayTestOrigin),
				fmt.Sprintf("%s:3 already trusts host certificates signed by a key (%s) for relay.example:22.", e.file, fpKey),
				fmt.Sprintf("%s:4 already trusts host certificates signed by a key (%s) for relay.example:22.", e.file, fpOld),
				fmt.Sprintf("%s2:1 already trusts a key (%s) for relay.example:22 that %s also publishes.", e.file, fpKey, relayTestOrigin),
			)}, ask.questions)
			if !yes {
				require.Equal(t, prefix, relayRead(t, e.file))
				require.Equal(t, second, relayRead(t, e.file+"2"))
				_, err := e.store.LoadRelayTrust(relayTestOrigin)
				require.ErrorIs(t, err, credential.ErrNotFound)
				require.Empty(t, r.warnings)
				return
			}
			require.Equal(t, prefix+relayBytes(relayTestOrigin, m, key), relayRead(t, e.file))
			require.Equal(t, []string{relayAdded(e.file, m.Relay.Host)}, r.said)
			require.Len(t, r.warnings, 2, "the refresh's own warnings name only the keys not published")
			for _, warning := range r.warnings {
				require.NotContains(t, warning, fpKey)
			}
			relaySaved(t, e, relayTestOrigin, m)
		})
	}
}

func TestTheRelayQuestionNamesAPublishedKeyAlreadyTrusted(t *testing.T) {
	e := relayHome(t)
	key := relayPublic(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
	require.NoError(t, os.WriteFile(e.file, []byte("relay.example "+string(ssh.MarshalAuthorizedKey(key))), 0600))
	ask := &relayAsker{terminal: true}
	refreshRelayTrust(context.Background(), relayClient(t, &relayAPI{manifest: relayManifest(t, 1, key)}, relayTestOrigin), relayTestOrigin, ask)
	require.Equal(t, []string{relayAsk(relayTestOrigin, e.file,
		fmt.Sprintf("%s:1 already trusts a key (%s) for relay.example:22 that %s also publishes.", e.file, ssh.FingerprintSHA256(key), relayTestOrigin),
	)}, ask.questions)
}

func TestTheRelayQuestionIsUnchangedWhenNoLineApplies(t *testing.T) {
	for name, seed := range map[string]func(t *testing.T, e relayTestHome, key ssh.PublicKey){
		"another host's key": func(t *testing.T, e relayTestHome, key ssh.PublicKey) {
			require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
			require.NoError(t, os.WriteFile(e.file, []byte("other.example "+string(ssh.MarshalAuthorizedKey(relayPublic(t)))), 0600))
		},
		"a search file that is a directory": func(t *testing.T, e relayTestHome, key ssh.PublicKey) {
			require.NoError(t, os.MkdirAll(e.file+"2", 0700))
		},
		"a line upterm wrote for another service": func(t *testing.T, e relayTestHome, key ssh.PublicKey) {
			relaySeed(t, e, "https://other.example", relayManifest(t, 1, key), key)
		},
		"a revoked key": func(t *testing.T, e relayTestHome, key ssh.PublicKey) {
			require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
			require.NoError(t, os.WriteFile(e.file, []byte("@revoked relay.example "+string(ssh.MarshalAuthorizedKey(key))), 0600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := relayHome(t)
			key := relayPublic(t)
			seed(t, e, key)
			ask := &relayAsker{terminal: true}
			refreshRelayTrust(context.Background(), relayClient(t, &relayAPI{manifest: relayManifest(t, 1, key)}, relayTestOrigin), relayTestOrigin, ask)
			require.Equal(t, []string{relayAsk(relayTestOrigin, e.file)}, ask.questions)
		})
	}
}

func TestTheRelayQuestionWritesTheAddressWithItsPort(t *testing.T) {
	got := relayQuestion(relayTestOrigin, "/home/octo/.ssh/known_hosts", protocol.RelayAddress{Host: "2001:db8::1", Port: 2222}, []hostkeys.AppliedLine{
		{StrayLine: hostkeys.StrayLine{File: "/home/octo/.ssh/known_hosts", Line: 3, Fingerprint: "SHA256:one"}},
		{StrayLine: hostkeys.StrayLine{File: "/etc/ssh/ssh_known_hosts", Line: 4, Fingerprint: "SHA256:two", Authority: true}},
		{StrayLine: hostkeys.StrayLine{File: "/home/octo/.ssh/known_hosts", Line: 5, Fingerprint: "SHA256:three"}, Published: true},
		{StrayLine: hostkeys.StrayLine{File: "/home/octo/.ssh/known_hosts", Line: 6, Fingerprint: "SHA256:four", Authority: true}, Published: true},
		{StrayLine: hostkeys.StrayLine{File: "/home/octo/.ssh/known_hosts", Line: 7, Fingerprint: "SHA256:five"}, HostOnly: true},
		{StrayLine: hostkeys.StrayLine{File: "/home/octo/.ssh/known_hosts", Line: 8, Fingerprint: "SHA256:six", Authority: true}, HostOnly: true},
		{StrayLine: hostkeys.StrayLine{File: "/home/octo/.ssh/known_hosts", Line: 9, Fingerprint: "SHA256:seven"}, Published: true, HostOnly: true},
	})
	require.Equal(t, strings.Join([]string{
		"https://cloud.example says its sessions are reached through the relay 2001:db8::1 (port 2222).",
		"/home/octo/.ssh/known_hosts:3 already trusts a different key (SHA256:one) for [2001:db8::1]:2222.",
		"/etc/ssh/ssh_known_hosts:4 already trusts host certificates signed by a key (SHA256:two) for [2001:db8::1]:2222.",
		"/home/octo/.ssh/known_hosts:5 already trusts a key (SHA256:three) for [2001:db8::1]:2222 that https://cloud.example also publishes.",
		"/home/octo/.ssh/known_hosts:6 already trusts host certificates signed by a key (SHA256:four) for [2001:db8::1]:2222.",
		"/home/octo/.ssh/known_hosts:7 already trusts a different key (SHA256:five) for 2001:db8::1.",
		"/home/octo/.ssh/known_hosts:8 already trusts host certificates signed by a key (SHA256:six) for 2001:db8::1.",
		"/home/octo/.ssh/known_hosts:9 already trusts a key (SHA256:seven) for 2001:db8::1 that https://cloud.example also publishes.",
		"Trust that relay's host keys for plain ssh? upterm would keep them in /home/octo/.ssh/known_hosts. [y/N]",
	}, "\n"), got)
}

func TestTheRelayQuestionNamesABareHostLineWithoutAPort(t *testing.T) {
	e := relayHome(t)
	old, key := relayPublic(t), relayPublic(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
	require.NoError(t, os.WriteFile(e.file, []byte("relay.example "+string(ssh.MarshalAuthorizedKey(old))), 0600))
	m := relayManifest(t, 1, key)
	m.Relay.Port = 2222
	ask := &relayAsker{terminal: true}
	refreshRelayTrust(context.Background(), relayClient(t, &relayAPI{manifest: m}, relayTestOrigin), relayTestOrigin, ask)
	require.Equal(t, []string{strings.Join([]string{
		fmt.Sprintf("%s says its sessions are reached through the relay relay.example (port 2222).", relayTestOrigin),
		fmt.Sprintf("%s:1 already trusts a different key (%s) for relay.example.", e.file, ssh.FingerprintSHA256(old)),
		fmt.Sprintf("Trust that relay's host keys for plain ssh? upterm would keep them in %s. [y/N]", e.file),
	}, "\n")}, ask.questions)
}

func TestTheRelayQuestionNamesAPublishedKeyOnABareHostLine(t *testing.T) {
	e := relayHome(t)
	key := relayPublic(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(e.file), 0700))
	require.NoError(t, os.WriteFile(e.file, []byte("relay.example "+string(ssh.MarshalAuthorizedKey(key))), 0600))
	m := relayManifest(t, 1, key)
	m.Relay.Port = 2222
	ask := &relayAsker{terminal: true}
	refreshRelayTrust(context.Background(), relayClient(t, &relayAPI{manifest: m}, relayTestOrigin), relayTestOrigin, ask)
	require.Equal(t, []string{strings.Join([]string{
		fmt.Sprintf("%s says its sessions are reached through the relay relay.example (port 2222).", relayTestOrigin),
		fmt.Sprintf("%s:1 already trusts a key (%s) for relay.example that %s also publishes.", e.file, ssh.FingerprintSHA256(key), relayTestOrigin),
		fmt.Sprintf("Trust that relay's host keys for plain ssh? upterm would keep them in %s. [y/N]", e.file),
	}, "\n")}, ask.questions)
}

func TestTheRelayQuestionNamesTheServiceThatPublishesTheKey(t *testing.T) {
	got := relayQuestion("https://other.example", "/home/octo/.ssh/known_hosts", protocol.RelayAddress{Host: "relay.example", Port: 22}, []hostkeys.AppliedLine{
		{StrayLine: hostkeys.StrayLine{File: "/home/octo/.ssh/known_hosts", Line: 4, Fingerprint: "SHA256:one"}, Published: true},
		{StrayLine: hostkeys.StrayLine{File: "/home/octo/.ssh/known_hosts", Line: 5, Fingerprint: "SHA256:two"}, Published: true, HostOnly: true},
	})
	require.Equal(t, strings.Join([]string{
		"https://other.example says its sessions are reached through the relay relay.example (port 22).",
		"/home/octo/.ssh/known_hosts:4 already trusts a key (SHA256:one) for relay.example:22 that https://other.example also publishes.",
		"/home/octo/.ssh/known_hosts:5 already trusts a key (SHA256:two) for relay.example that https://other.example also publishes.",
		"Trust that relay's host keys for plain ssh? upterm would keep them in /home/octo/.ssh/known_hosts. [y/N]",
	}, "\n"), got)
}

func TestTheRelayQuestionMakesEveryAddedLineSafe(t *testing.T) {
	file := "/home/octo/ho\x1b[31m\nme/known_hosts"
	got := relayQuestion(relayTestOrigin, "/home/octo/.ssh/known_hosts", protocol.RelayAddress{Host: "relay.example", Port: 22}, []hostkeys.AppliedLine{
		{StrayLine: hostkeys.StrayLine{File: file, Line: 1, Fingerprint: "SHA256:one"}},
		{StrayLine: hostkeys.StrayLine{File: file, Line: 2, Fingerprint: "SHA256:two"}, Published: true},
		{StrayLine: hostkeys.StrayLine{File: file, Line: 3, Fingerprint: "SHA256:three", Authority: true}},
	})
	require.NotContains(t, got, "\x1b")
	lines := strings.Split(got, "\n")
	require.Len(t, lines, 5)
	require.True(t, strings.HasSuffix(lines[1], "already trusts a different key (SHA256:one) for relay.example:22."), lines[1])
	require.True(t, strings.HasSuffix(lines[2], "already trusts a key (SHA256:two) for relay.example:22 that https://cloud.example also publishes."), lines[2])
	require.True(t, strings.HasSuffix(lines[3], "already trusts host certificates signed by a key (SHA256:three) for relay.example:22."), lines[3])
}
