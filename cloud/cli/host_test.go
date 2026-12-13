//go:build !windows

package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/creack/pty"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/cloud/relaytest"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/host"
	"github.com/owenthereal/upterm/host/sessiondir"
	"github.com/owenthereal/upterm/server"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const (
	testCloudSessionID = "33333333-3333-4333-8333-333333333333"
	testCloudAddressID = "55555555-5555-4555-8555-555555555555"
	testOtherLoginID   = "77777777-7777-4777-8777-777777777777"
	// testCloudSuccessorID is the session a start that supersedes another
	// is given.
	testCloudSuccessorID = "88888888-8888-4888-8888-888888888888"
)

// testRunCapabilities is what a test run lets its guests do, as upterm's
// host tells its broker: the defaults of upterm host.
var testRunCapabilities = []string{"shell", "exec", "sftp", "direct-tcpip"}

// What a Cloud host's banner shows comes from the delegation its placement
// puts in its record: the session address as the address guests reach it at,
// the relay the start returned, its port included whichever it is, which
// upterm builds the SSH command and URI from, and the service's setup page,
// with the line about verifying the relay's key there.
func TestCloudHostOutput(t *testing.T) {
	for _, tc := range []struct {
		name  string
		port  uint16
		relay string
	}{
		{"the default port", 22, "relay.example:22"},
		{"another port", 2222, "relay.example:2222"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, "")
			saveTestLogin(t, "https://cloud.example")
			useCloudTransport(t, &startAPI{answers: []startAnswer{{status: http.StatusCreated}}, port: tc.port, deadline: time.Now().Add(2 * time.Minute)})
			p, err := startPublished(t, "https://cloud.example", "work")
			require.NoError(t, err)
			require.Equal(t, tc.relay, p.Relay)
			require.Equal(t, "owner+work", p.GuestAddress)
			require.Equal(t, sessiondir.DelegationDisplay{
				Authority: "Upterm Cloud",
				Links:     []sessiondir.DelegationLink{{Label: "Add another device", URL: "https://cloud.example/setup"}},
				Notes:     []string{},
			}, p.Display)
		})
	}
}

// A run is placed where its start reserved it: on the relay the start named,
// trusting only the keys it pinned there, of the manifest sequence it said, as
// fresh as the request that returned them was sent; registering as the Cloud
// session it started, in Upterm Cloud's protocol, under the run's own routing
// ID.
func TestPlacementTrustsTheStartsRelayKeys(t *testing.T) {
	isolateCloud(t, "")
	saveTestLogin(t, testCloudURL)
	var arrived time.Time
	useCloudTransport(t, roundTripFunc(func(r *http.Request) (*http.Response, error) {
		arrived = time.Now()
		var req protocol.StartRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			return nil, err
		}
		var result protocol.StartResult
		if err := json.Unmarshal([]byte(startResultJSON(req, "relay.example", 2222, time.Now().Add(2*time.Minute))), &result); err != nil {
			return nil, err
		}
		result.RelayManifestSequence = 1793361600000
		body, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: http.StatusCreated, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(body))), Request: r}, nil
	}))
	run := testCloudRun(t)
	before := time.Now()
	p, err := testBroker(t, testCloudURL, "work").Place(context.Background(), run)
	require.NoError(t, err)
	p.Published()
	require.Equal(t, run.RoutingID, p.RoutingID)
	require.Equal(t, "relay.example:2222", p.Relay)
	require.Equal(t, [][]byte{testRelayKey.Marshal()}, p.Trust.Keys)
	require.Equal(t, uint64(1793361600000), p.Trust.Sequence)
	require.False(t, p.Trust.SentAt.Before(before), "the keys are older than the start that returned them")
	require.False(t, p.Trust.SentAt.After(arrived), "the keys are dated after the start that returned them was sent")
	require.Nil(t, p.Refresh)
	require.Equal(t, "cloud_v1", p.Protocol)
	require.Equal(t, testCloudSessionID, p.ExternalID)
	require.Equal(t, "owner+work", p.GuestAddress)
	require.Equal(t, sessiondir.DelegationAssociation{Service: testCloudURL, Account: testAccountID, Login: testLoginID}, p.Association)
}

// Cloud mode refuses the anonymous-session options that pick a relay, trust
// one or decide who joins, from any origin, naming the first in a fixed
// order, and where its value came from.
func TestCloudModeRefusesAnonymousSessionFlags(t *testing.T) {
	// upterm host reads an authorized_keys file before Prepare is told the
	// run, so the file is one it can read.
	authorizedKeysFile := filepath.Join(t.TempDir(), "authorized_keys")
	require.NoError(t, os.WriteFile(authorizedKeysFile, ssh.MarshalAuthorizedKey(newSigner().PublicKey()), 0o600))
	refusal := func(source string) string {
		return "upterm: Hosting on Upterm Cloud (--as) cannot be combined with " + source + ".\n" +
			"Run without --as to use that option.\n"
	}
	for _, tc := range []struct {
		name   string
		args   []string
		env    map[string]string
		config string
		// source is where the refused value came from, as the refusal names
		// it: a flag, a variable, or with configKey, a key of the config
		// file's.
		source    string
		configKey bool
	}{
		{name: "server", args: []string{"--server", "ssh://relay.example"}, source: "--server"},
		{name: "known-hosts", args: []string{"--known-hosts", "/dev/null"}, source: "--known-hosts"},
		{name: "skip-host-key-check", args: []string{"--skip-host-key-check"}, source: "--skip-host-key-check"},
		{name: "proxy", args: []string{"--proxy", "http://127.0.0.1:1"}, source: "--proxy"},
		{name: "authorized-keys", args: []string{"--authorized-keys", authorizedKeysFile}, source: "--authorized-keys"},
		{name: "authorized-user", args: []string{"--authorized-user", "github:alice"}, source: "--authorized-user"},
		{name: "github-user", args: []string{"--github-user", "alice"}, source: "--github-user"},
		{name: "codeberg-user", args: []string{"--codeberg-user", "alice"}, source: "--codeberg-user"},
		{name: "gitlab-user", args: []string{"--gitlab-user", "alice"}, source: "--gitlab-user"},
		{name: "srht-user", args: []string{"--srht-user", "alice"}, source: "--srht-user"},
		{name: "from the command line and the environment", args: []string{"--server", "ssh://relay.example"}, env: map[string]string{"UPTERM_SERVER": "ssh://other.example"}, source: "--server"},
		{name: "the first of several", args: []string{"--authorized-user", "github:alice", "--proxy", "http://127.0.0.1:1"}, source: "--proxy"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, tc.config)
			var env []string
			for k, v := range tc.env {
				env = append(env, k+"="+v)
			}
			args := append([]string{"host", "--as", "work", "--login-server", testCloudURL, "--accept"}, tc.args...)
			stdout, stderr, code := runBuilt(t, uptermBinary(t), env, append(args, "--", "true")...)
			require.Equal(t, 1, code)
			require.Empty(t, stdout)
			source := tc.source
			if tc.configKey {
				source = "the " + source + " key in " + utils.UptermConfigFilePath()
			}
			require.Equal(t, refusal(source), stderr)
		})
	}
}

// --as needs a session name and an Upterm Cloud service, and selects
// Upterm Cloud only from the command line.
func TestCloudModeNeedsItsService(t *testing.T) {
	for _, tc := range []struct {
		name   string
		args   []string
		stderr string
	}{
		{"not logged in", []string{"--as", "work"}, "upterm: Not logged in to https://cloud.upterm.dev. Run upterm login first.\n(see LOG)\n"},
		{"an invalid name", []string{"--as", "no/such", "--login-server", testCloudURL}, "upterm: invalid --as: give a name of up to 63 letters, digits, \".\", \"_\" or \"-\", starting with a letter or digit and not ending in \".\", such as --as work. Your username is added for you; leave it out.\n"},
		{"a plain HTTP service", []string{"--as", "work", "--login-server", "http://cloud.test"}, "upterm: --login-server: the Upterm Cloud service must be an HTTPS origin without credentials, path, query or fragment\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, "")
			proxy, proxied := refusingProxy(t)
			_, stderr, code := runBuilt(t, uptermBinary(t), []string{"HTTPS_PROXY=" + proxy}, append(append([]string{"host", "--accept"}, tc.args...), "--", "true")...)
			require.Equal(t, 1, code)
			require.Equal(t, strings.ReplaceAll(tc.stderr, "LOG", utils.UptermLogFilePath()), stderr)
			require.Empty(t, proxied())
		})
	}
}

// --as is one run's choice: a value for it in the environment or in
// config.yaml is ignored, with upterm's notice, and the run is no Cloud run.
func TestAsIsPerRun(t *testing.T) {
	for _, tc := range []struct {
		name, config, notice string
		env                  []string
	}{
		{name: "from the environment", env: []string{"UPTERM_AS=work"}, notice: "upterm: ignoring UPTERM_AS; pass --as\n"},
		{name: "from the config file", config: "extensions:\n  cloud:\n    as: work\n", notice: "upterm: ignoring the extensions.cloud.as key in CONFIG; pass --as\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, tc.config)
			_, stderr, _ := runBuilt(t, uptermBinary(t), tc.env, "host", "--login-server", testCloudURL, "--server", "ssh://127.0.0.1:1", "--accept", "--", "true")
			require.True(t, strings.HasPrefix(stderr, strings.ReplaceAll(tc.notice, "CONFIG", utils.UptermConfigFilePath())), stderr)
			require.NotContains(t, stderr, "Hosting on Upterm Cloud", "a run of a session name upterm host wasn't given on its command line")
		})
	}
}

// upterm upgrade is upterm's own in a build with the Cloud commands: run from
// Homebrew's Cellar it gives upterm's own refusal, before anything is looked
// up or downloaded.
func TestUpgradeIsUptermsOwn(t *testing.T) {
	require.Nil(t, Extension().Upgrade)
	dir := isolateCloud(t, "")
	built, err := os.ReadFile(uptermBinary(t))
	require.NoError(t, err)
	bin := filepath.Join(dir, "Cellar", "upterm", "0.0.0", "bin", "upterm")
	require.NoError(t, os.MkdirAll(filepath.Dir(bin), 0o755))
	require.NoError(t, os.WriteFile(bin, built, 0o755))
	stdout, stderr, code := runBuilt(t, bin, nil, "upgrade")
	require.Equal(t, 1, code)
	require.Empty(t, stdout)
	require.Equal(t, "upterm: this upterm was installed by Homebrew; upgrade it with brew upgrade upterm\n", stderr)
}

// startAnswer is the fake start endpoint's reply to one request: a status and
// body, or a connection that drops after the request arrived.
type startAnswer struct {
	status int
	body   string
	drop   bool
}

// startAPI is the Upterm Cloud start endpoint, in-process: it records each
// request and answers them in turn, the last answer repeating. A 201 with no
// body is the reservation the request asked for, at relay.example on port (22
// when it is 0), ending at deadline. received, when set, is called with each
// request's number, from 1, before it is answered.
type startAPI struct {
	answers  []startAnswer
	port     uint16
	deadline time.Time
	received func(n int)

	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
}

func (a *startAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(r.Body)
	a.mu.Lock()
	a.requests = append(a.requests, r)
	a.bodies = append(a.bodies, body)
	n := len(a.requests)
	answer := a.answers[min(n, len(a.answers))-1]
	a.mu.Unlock()
	if a.received != nil {
		a.received(n)
	}
	if answer.drop {
		return nil, errors.New("connection reset by peer")
	}
	if answer.status == http.StatusCreated && answer.body == "" {
		var req protocol.StartRequest
		if err := json.Unmarshal(body, &req); err != nil {
			return nil, err
		}
		port := a.port
		if port == 0 {
			port = 22
		}
		answer.body = startResultJSON(req, "relay.example", port, a.deadline)
	}
	header := http.Header{}
	if answer.body != "" {
		header.Set("Content-Type", "application/json")
	}
	return &http.Response{StatusCode: answer.status, Header: header, Body: io.NopCloser(strings.NewReader(answer.body)), Request: r}, nil
}

// ServeHTTP serves a's answers over HTTP, as a deployed service would; a
// dropped connection is one closed with no answer.
func (a *startAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	resp, err := a.RoundTrip(r)
	if err != nil {
		panic(http.ErrAbortHandler)
	}
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (a *startAPI) seen() ([]*http.Request, [][]byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]*http.Request(nil), a.requests...), append([][]byte(nil), a.bodies...)
}

func newSigner() ssh.Signer {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		panic(err)
	}
	return signer
}

// testRelayKey is the relay key a test reservation pins.
var testRelayKey = newSigner().PublicKey()

// startResultJSON is a reservation answering req at host:port, pinning
// testRelayKey, with a field this client doesn't know, as a newer service's
// answer would carry.
func startResultJSON(req protocol.StartRequest, relayHost string, port uint16, deadline time.Time) string {
	return startResultPinning(req, relayHost, port, deadline, testRelayKey)
}

// startResultPinning is the reservation answering req: testCloudSessionID,
// or for a start superseding another, testCloudSuccessorID in its place.
func startResultPinning(req protocol.StartRequest, relayHost string, port uint16, deadline time.Time, key ssh.PublicKey) string {
	session := testCloudSessionID
	if req.SupersedeSessionID != "" {
		session = testCloudSuccessorID
	}
	result := protocol.StartResult{
		OperationID:         req.OperationID,
		Session:             protocol.SessionRef{AccountID: testAccountID, SessionID: session},
		AddressID:           testCloudAddressID,
		RoutingID:           req.RoutingID,
		CanonicalAddress:    "owner+" + req.SessionName,
		ActivationDeadline:  deadline.UTC(),
		Protocol:            protocol.CloudProtocol,
		Relay:               protocol.RelayDescriptor{Host: relayHost, Port: port, HostKeys: [][]byte{key.Marshal()}},
		SupersededSessionID: req.SupersedeSessionID,
	}
	b, err := json.Marshal(result)
	if err != nil {
		panic(err)
	}
	return strings.Replace(string(b), "{", `{"future":{"relay":1},`, 1)
}

// testCloudRun is a run as upterm's host tells its broker about it: a run
// key and a routing ID of its own, the command, and the defaults' guest
// capabilities.
func testCloudRun(t *testing.T) host.Run {
	t.Helper()
	key, err := host.NewHostKey()
	require.NoError(t, err)
	return host.Run{RunKey: key.PublicKey(), RoutingID: strings.ToLower(rand.Text()[:20]), Command: []string{"/bin/bash", "-l"}, Capabilities: testRunCapabilities}
}

// testBroker is the Broker a Cloud run's daemon has for the session name name
// on the service origin.
func testBroker(t *testing.T, origin, name string) host.Broker {
	t.Helper()
	b, err := Extension().Broker(context.Background(), command.Handoff{Payload: []byte(origin), Options: command.HostOptions{Extension: map[string]command.FlagValue{
		"as":            {Value: name, Source: command.SourceCommandLine},
		loginServerFlag: {Value: origin, Source: command.SourceCommandLine},
	}}})
	require.NoError(t, err)
	return b
}

// startOnce places a run as a daemon would for the session name name,
// against api, and once it is placed, says it was published, as the daemon's
// Host does.
func startOnce(t *testing.T, a *startAPI, name string) (host.Placement, error) {
	t.Helper()
	useCloudTransport(t, a)
	return startPublished(t, testCloudURL, name)
}

// startPublished places a run as a daemon would for the session name name on
// the service origin, through the Cloud transport the test set, and once it is
// placed, says it was published, as the daemon's Host does.
func startPublished(t *testing.T, origin, name string) (host.Placement, error) {
	t.Helper()
	p, err := testBroker(t, origin, name).Place(context.Background(), testCloudRun(t))
	if err == nil {
		require.NotNil(t, p.Published, "a start holds the next one off until it is published")
		p.Published()
	}
	return p, err
}

// conflictAnswer is Upterm Cloud refusing a start with code, naming the
// session holding the session address and the login that started it.
func conflictAnswer(code, session, login string) startAnswer {
	return startAnswer{status: http.StatusConflict, body: fmt.Sprintf(`{"code":%q,"current_session_id":%q,"current_login_id":%q}`, code, session, login)}
}

// startsOf decodes the starts a sent.
func startsOf(t *testing.T, a *startAPI) []protocol.StartRequest {
	t.Helper()
	_, bodies := a.seen()
	starts := make([]protocol.StartRequest, len(bodies))
	for i, b := range bodies {
		require.NoError(t, json.Unmarshal(b, &starts[i]))
	}
	return starts
}

// A start whose answer is lost is sent again, byte for byte, under the same
// operation, by the invocation that sent it: the service answers a repeat with
// what it committed. A new invocation is a new operation.
func TestStartLostResponseReusesOperation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		isolateCloud(t, "")
		saveTestLogin(t, testCloudURL)
		a := &startAPI{answers: []startAnswer{{drop: true}, {status: http.StatusServiceUnavailable}, {status: http.StatusCreated}}, deadline: time.Now().Add(2 * time.Minute)}
		p, err := startOnce(t, a, "Work")
		require.NoError(t, err)
		require.Equal(t, testCloudSessionID, p.ExternalID)
		require.Equal(t, "owner+work", p.GuestAddress)
		require.Equal(t, testCloudURL, p.Association.Service)
		require.Equal(t, testLoginID, p.Association.Login)

		requests, bodies := a.seen()
		require.Len(t, requests, 3)
		for i := range requests[1:] {
			require.Equal(t, bodies[0], bodies[i+1], "a retry repeats its request exactly")
			require.Equal(t, requests[0].Header.Get("Idempotency-Key"), requests[i+1].Header.Get("Idempotency-Key"))
		}
		var req protocol.StartRequest
		require.NoError(t, json.Unmarshal(bodies[0], &req))
		require.Equal(t, req.OperationID, requests[0].Header.Get("Idempotency-Key"))
		require.Equal(t, "work", req.SessionName)
		require.Equal(t, "bash", req.CommandLabel, "the label names the command, not its arguments")
		require.Equal(t, testRunCapabilities, req.Capabilities, "the run's own capabilities, as its host computed them")

		again := &startAPI{answers: []startAnswer{{status: http.StatusCreated}}, deadline: time.Now().Add(2 * time.Minute)}
		_, err = startOnce(t, again, "work")
		require.NoError(t, err)
		_, againBodies := again.seen()
		var next protocol.StartRequest
		require.NoError(t, json.Unmarshal(againBodies[0], &next))
		require.NotEqual(t, req.OperationID, next.OperationID, "another invocation is another operation")
	})
}

// What each refused or unfinished start tells the operator: the start's own
// text, never the service's body.
func TestCloudStartFailureText(t *testing.T) {
	const (
		otherLogin  = "owner+work is held by a session from an earlier or different login.\nStop that session at " + testCloudURL + ", then try again."
		unverified  = "Could not verify local session ownership. No Cloud session was replaced."
		changed     = "owner+work changed while starting. No session was replaced.\nRun upterm session list --login-server " + testCloudURL + " --all to see it, then try again."
		expired     = "The Upterm Cloud reservation expired before startup. No command was launched. Run the host command again."
		unknown     = "Upterm Cloud start outcome is unknown. No command was launched. Run the host command again; Upterm Cloud will check the address before starting."
		notAccepted = "Upterm Cloud did not accept the CLI login for " + testCloudURL + ". Run upterm login --login-server " + testCloudURL + " again."
	)
	conflict := func(code, login string) startAnswer { return conflictAnswer(code, testCloudSessionID, login) }
	ours := conflict(protocol.CodeAddressOccupied, testLoginID)
	for _, tc := range []struct {
		name    string
		answers []startAnswer
		expired bool
		want    string
		// sent, when not 0, is how many starts are sent.
		sent int
	}{
		{name: "occupied by another login", answers: []startAnswer{conflict(protocol.CodeAddressOccupied, testOtherLoginID)}, want: otherLogin, sent: 1},
		// This login's own session, not running here, is replaced, once;
		// whatever stops that replacement is said, and nothing else is tried.
		{name: "occupied by this login, and still once replaced", answers: []startAnswer{ours, ours}, want: unverified, sent: 2},
		{name: "occupied by this login, replaced as another's", answers: []startAnswer{ours, conflict(protocol.CodeDifferentLogin, testOtherLoginID)}, want: otherLogin, sent: 2},
		{name: "occupied by this login, changed before it was replaced", answers: []startAnswer{ours, conflict(protocol.CodePredecessorChanged, testLoginID)}, want: changed, sent: 2},
		{name: "occupied by this login, replaced with no answer", answers: []startAnswer{ours, {drop: true}}, want: unknown, sent: 1 + startAttempts},
		{name: "occupied by this login, naming no session", answers: []startAnswer{{status: http.StatusConflict, body: `{"code":"destination_occupied","current_login_id":"` + testLoginID + `"}`}}, want: unverified, sent: 1},
		{name: "occupied by no login it names", answers: []startAnswer{{status: http.StatusConflict, body: `{"code":"destination_occupied"}`}}, want: unverified, sent: 1},
		// Only an occupied session address is replaced: no other refusal, even
		// one naming this login's own session, is sent again.
		{name: "a different login", answers: []startAnswer{conflict(protocol.CodeDifferentLogin, testOtherLoginID)}, want: otherLogin, sent: 1},
		{name: "a changed predecessor", answers: []startAnswer{conflict(protocol.CodePredecessorChanged, testLoginID)}, want: changed, sent: 1},
		{name: "a reservation that arrived expired", answers: []startAnswer{{status: http.StatusCreated}}, expired: true, want: expired},
		{name: "an expired code", answers: []startAnswer{{status: http.StatusGone, body: `{"code":"expired"}`}}, want: expired},
		{name: "no answer", answers: []startAnswer{{drop: true}}, want: unknown},
		{name: "an unusable answer", answers: []startAnswer{{status: http.StatusCreated, body: `{"operation_id":"nope"}`}}, want: unknown},
		{name: "a refused credential", answers: []startAnswer{{status: http.StatusUnauthorized, body: `{"code":"invalid_credential"}`}}, want: notAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				isolateCloud(t, "")
				saveTestLogin(t, testCloudURL)
				deadline := time.Now().Add(2 * time.Minute)
				if tc.expired {
					deadline = time.Now()
				}
				a := &startAPI{answers: tc.answers, deadline: deadline}
				_, err := startOnce(t, a, "work")
				require.Error(t, err)
				require.Equal(t, tc.want, err.Error())
				if tc.sent != 0 {
					require.Len(t, startsOf(t, a), tc.sent)
				}
			})
		})
	}

	t.Run("not logged in", func(t *testing.T) {
		isolateCloud(t, "")
		a := &startAPI{answers: []startAnswer{{status: http.StatusCreated}}}
		_, err := startOnce(t, a, "work")
		require.EqualError(t, err, "Not logged in to "+testCloudURL+". Run upterm login --login-server "+testCloudURL+" first.")
		requests, _ := a.seen()
		require.Empty(t, requests, "nothing is started without a login")
	})
}

// cloudPolicy is the authority of a Cloud relay for the CLI's tests: it
// decides every registration current and acknowledges every report,
// recording both, until refuse is set, when it refuses registrations as
// invalid. It claims no guest: these tests are about hosts.
type cloudPolicy struct {
	mu            sync.Mutex
	registrations []server.DelegatedRegistration
	controls      []*server.DelegatedControlRequest
	refuse        bool
}

func (p *cloudPolicy) Register(_ context.Context, r server.DelegatedRegistration) (server.RegistrationResult, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refuse {
		return server.RegistrationResult{}, &server.DelegatedRefusedError{Code: server.DelegatedErrorCode_DELEGATED_INVALID_REQUEST}
	}
	p.registrations = append(p.registrations, r)
	return server.RegistrationResult{AccountID: testAccountID, Disposition: server.DelegatedDisposition_DELEGATED_CURRENT, DecisionRevision: 1}, nil
}

func (p *cloudPolicy) Control(_ context.Context, r server.Report) (*server.DelegatedControlReply, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.controls = append(p.controls, r.Request)
	return &server.DelegatedControlReply{ExternalSessionId: r.Request.ExternalSessionId, Generation: r.Request.Generation,
		AcknowledgedSequence: r.Request.Sequence, Disposition: server.DelegatedDisposition_DELEGATED_CURRENT, DecisionRevision: 1}, nil
}

func (*cloudPolicy) Claims(string) bool { return false }

// Admit admits no guest: these tests are about hosts.
func (*cloudPolicy) Admit(context.Context, *server.Guest, server.GuestRequest) (server.Admission, error) {
	return server.Admission{}, nil
}

func (*cloudPolicy) Unreachable(context.Context, *server.Guest, server.Target) []byte { return nil }

func (p *cloudPolicy) seen() ([]server.DelegatedRegistration, []*server.DelegatedControlRequest) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]server.DelegatedRegistration(nil), p.registrations...), append([]*server.DelegatedControlRequest(nil), p.controls...)
}

func (p *cloudPolicy) refuseRegistrations() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refuse = true
}

// forwarder carries TCP connections on to an address, as the network
// between hosts and the relay does: it can be cut, and redirected.
type forwarder struct {
	ln    net.Listener
	wg    sync.WaitGroup
	mu    sync.Mutex
	to    string
	conns map[net.Conn]struct{}
}

func newForwarder(t *testing.T, to string) *forwarder {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	f := &forwarder{ln: ln, to: to, conns: map[net.Conn]struct{}{}}
	f.wg.Add(1)
	go f.serve()
	t.Cleanup(func() {
		_ = ln.Close()
		f.Cut()
		f.wg.Wait()
	})
	return f
}

func (f *forwarder) Addr() string { return f.ln.Addr().String() }

// Redirect carries the connections that come from now on to to.
func (f *forwarder) Redirect(to string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.to = to
}

// Cut closes every connection carried now, as a network that failed would.
func (f *forwarder) Cut() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for c := range f.conns {
		_ = c.Close()
	}
}

func (f *forwarder) serve() {
	defer f.wg.Done()
	for {
		in, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.mu.Lock()
		to := f.to
		f.mu.Unlock()
		out, err := net.DialTimeout("tcp", to, 5*time.Second)
		if err != nil {
			_ = in.Close()
			continue
		}
		f.mu.Lock()
		f.conns[in], f.conns[out] = struct{}{}, struct{}{}
		f.mu.Unlock()
		f.wg.Add(2)
		go f.pipe(in, out)
		go f.pipe(out, in)
	}
}

func (f *forwarder) pipe(dst, src net.Conn) {
	defer f.wg.Done()
	_, _ = io.Copy(dst, src)
	_ = dst.Close()
	_ = src.Close()
	f.mu.Lock()
	delete(f.conns, dst)
	delete(f.conns, src)
	f.mu.Unlock()
}

// cloudFixture is an Upterm Cloud service for the CLI to host through: a Cloud
// relay on loopback, behind a forwarder a test can cut, and a start endpoint
// over loopback TLS that reserves starts there, pinning the relay's key.
//
// The endpoint keeps the session address's binding as Upterm Cloud does: a
// start is refused as occupied while a session is bound, naming it and this
// login, and one superseding exactly the bound session replaces it; any other
// is refused as changed. An operation sent again is answered as it was the
// first time.
type cloudFixture struct {
	origin string
	port   uint16
	relay  *relaytest.Relay
	policy *cloudPolicy
	fwd    *forwarder
	// caFile holds the endpoint's certificate, PEM-encoded, for a built
	// upterm to trust.
	caFile string

	mu       sync.Mutex
	starts   []protocol.StartRequest
	keys     []string
	bound    string
	answered map[string]startAnswer
}

// sent is every start the endpoint was sent, in order, with each one's
// Idempotency-Key.
func (f *cloudFixture) sent() ([]protocol.StartRequest, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]protocol.StartRequest(nil), f.starts...), append([]string(nil), f.keys...)
}

// answer is the endpoint's answer to req, sent under key, as Upterm Cloud
// would give it, reserving at relayPort pinning relayKey.
func (f *cloudFixture) answer(req protocol.StartRequest, key string, relayPort uint16, relayKey ssh.PublicKey) startAnswer {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, req)
	f.keys = append(f.keys, key)
	if a, ok := f.answered[req.OperationID]; ok {
		return a
	}
	var a startAnswer
	switch {
	case req.SupersedeSessionID == "" && f.bound != "":
		a = conflictAnswer(protocol.CodeAddressOccupied, f.bound, testLoginID)
	case req.SupersedeSessionID != f.bound:
		a = conflictAnswer(protocol.CodePredecessorChanged, f.bound, testLoginID)
	default:
		a = startAnswer{status: http.StatusCreated, body: startResultPinning(req, "127.0.0.1", relayPort, time.Now().Add(2*time.Minute), relayKey)}
		var result protocol.StartResult
		if err := json.Unmarshal([]byte(a.body), &result); err != nil {
			panic(err)
		}
		f.bound = result.Session.SessionID
	}
	if f.answered == nil {
		f.answered = map[string]startAnswer{}
	}
	f.answered[req.OperationID] = a
	return a
}

func startCloudService(t *testing.T) *cloudFixture {
	t.Helper()
	key := newSigner()
	policy := &cloudPolicy{}
	relay := relaytest.Start(t, relaytest.Options{
		Extensions: server.Extensions{Authority: policy, Enabled: true, Protocols: []string{protocol.CloudProtocol}},
		NodeID:     "test-machine", BootID: "55555555-5555-4555-8555-555555555555",
		HostKeys: []ssh.Signer{key}, Hostnames: []string{"127.0.0.1"},
	})
	fwd := newForwarder(t, relay.Addr)
	_, port, err := net.SplitHostPort(fwd.Addr())
	require.NoError(t, err)
	p, err := strconv.ParseUint(port, 10, 16)
	require.NoError(t, err)
	f := &cloudFixture{port: uint16(p), relay: relay, policy: policy, fwd: fwd}

	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req protocol.StartRequest
		if r.URL.Path != "/v1/sessions" || r.Header.Get("Authorization") != "Bearer "+testPollSecret || json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		a := f.answer(req, r.Header.Get("Idempotency-Key"), f.port, key.PublicKey())
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
	}))
	t.Cleanup(api.Close)
	useCloudTransport(t, api.Client().Transport)
	f.origin, err = protocol.CanonicalServiceURL(api.URL)
	require.NoError(t, err)
	f.caFile = writeCA(t, api)
	return f
}

// writeCA writes srv's certificate, PEM-encoded, to a file for a built
// upterm to trust.
func writeCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "api.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600))
	return path
}

// awaitExit waits for the relay to be told the command's exit.
func (f *cloudFixture) awaitExit(t *testing.T) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, controls := f.policy.seen()
		return len(controls) > 0 && controls[len(controls)-1].GetExit() != nil
	}, 30*time.Second, 10*time.Millisecond, "the relay was never told the command's exit")
}

// push has the relay tell the session at generation 1 that Upterm Cloud
// decided d at revision.
func (f *cloudFixture) push(t *testing.T, d server.DelegatedDisposition, revision uint64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ack, err := f.relay.Runtime.PushDecision(ctx, &server.DelegatedDecision{ExternalSessionId: testCloudSessionID, Generation: 1, Disposition: d, DecisionRevision: revision})
	require.NoError(t, err)
	require.Equal(t, revision, ack.DecisionRevision)
}

// cloudHostEnv is isolateCloud with a login saved for f's service. It
// returns the home directory.
func cloudHostEnv(t *testing.T, f *cloudFixture) string {
	t.Helper()
	isolateCloud(t, "")
	saveTestLogin(t, f.origin)
	return os.Getenv("HOME")
}

// cloudHost runs upterm host with args, built to trust f's service, as the
// session name when it isn't empty, and stops what is left of that session
// when the test ends.
func (f *cloudFixture) cloudHost(t *testing.T, name string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	if name != "" {
		args = append([]string{"--name", name}, args...)
	}
	stdout, stderr, code = runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + f.caFile}, append([]string{"host", "--as", "work", "--login-server", f.origin}, args...)...)
	if name != "" {
		stopAtEnd(t, name)
	}
	return stdout, stderr, code
}

// upterm runs another upterm command, built to trust f's service.
func (f *cloudFixture) upterm(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	return runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + f.caFile}, args...)
}

// stopAtEnd stops the session name when the test ends, if the daemon its
// record names now still runs then, and makes sure that daemon is gone. The
// daemon is the one named now, since a test may rewrite the record's pid.
func stopAtEnd(t *testing.T, name string) {
	t.Helper()
	rec, err := sessiondir.ReadRecord(utils.UptermStateDir(), name)
	if err != nil || rec.Pid == 0 || rec.Pid == os.Getpid() {
		return
	}
	pid := rec.Pid
	t.Cleanup(func() {
		if !alive(pid) {
			return
		}
		_, _, _ = runBuilt(t, uptermBinary(t), nil, "session", "stop", name)
		deadline := time.Now().Add(10 * time.Second)
		for alive(pid) && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if alive(pid) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Errorf("session %s's daemon %d outlived its stop", name, pid)
		}
	})
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// A Cloud host started from the command line trusts only the keys its start
// listed: nothing prompts, and known_hosts is neither read nor written.
func TestNoCloudTOFU(t *testing.T) {
	f := startCloudService(t)
	home := cloudHostEnv(t, f)
	knownHosts := filepath.Join(home, ".ssh", "known_hosts")

	stdout, stderr, code := f.cloudHost(t, "", "--detach", "--accept", "-o", "json", "--", "sh", "-c", "exit 0")
	require.Equal(t, 0, code, stderr)
	require.Empty(t, stderr, "nothing to confirm, and no warning")
	f.awaitExit(t)
	_, err := os.Stat(knownHosts)
	require.ErrorIs(t, err, os.ErrNotExist, "a Cloud host never touches known_hosts")
	_, err = os.Stat(filepath.Dir(knownHosts))
	require.ErrorIs(t, err, os.ErrNotExist)

	var info map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &info), stdout)
	require.Equal(t, fmt.Sprintf("ssh owner+work@127.0.0.1 -p %d", f.port), info["sshCommand"])
	require.NotContains(t, info, "open")
	require.Equal(t, "delegated", info["access"], "a Cloud session's guests are Upterm Cloud's to decide")
	require.Equal(t, map[string]any{
		"authority":         "Upterm Cloud",
		"service":           f.origin,
		"account":           testAccountID,
		"login":             testLoginID,
		"externalSessionId": testCloudSessionID,
		"guestAddress":      "owner+work",
		"sshCommand":        fmt.Sprintf("ssh owner+work@127.0.0.1 -p %d", f.port),
		"uri":               fmt.Sprintf("ssh://owner%%2Bwork@127.0.0.1:%d", f.port),
		"links":             []any{map[string]any{"label": "Add another device", "url": f.origin + "/setup"}},
		"notes":             []any{},
	}, info["delegation"])
	registrations, _ := f.policy.seen()
	require.Len(t, registrations, 1)
}

// bannerOf is the lines of a delegated banner a Cloud host prints for the
// session name at the session address USERNAME+work on f, from its title to
// the line about verifying the relay's key: the title, the name, who decides
// its guests, how guests reach it, and the service's setup page.
func bannerOf(f *cloudFixture, name string) []string {
	return []string{
		"Session: owner+work",
		"Name: " + name,
		"Access: decided by Upterm Cloud",
		"➤ SSH:",
		fmt.Sprintf("ssh owner+work@127.0.0.1 -p %d", f.port),
		"➤ URI:",
		fmt.Sprintf("ssh://owner%%2Bwork@127.0.0.1:%d", f.port),
		"➤ Add another device: " + f.origin + "/setup",
	}
}

// requireLinesInOrder checks that out has each of want's lines, trimmed and
// with each run of white space one space, in order, with any other lines
// between them.
func requireLinesInOrder(t *testing.T, out string, want []string) {
	t.Helper()
	next := 0
	for _, line := range strings.Split(out, "\n") {
		if next < len(want) && strings.Join(strings.Fields(line), " ") == want[next] {
			next++
		}
	}
	require.Equal(t, len(want), next, "missing %q, in order, from:\n%s", want[min(next, len(want)-1)], out)
}

// What a detached Cloud host prints, against a relay on a port of its own:
// upterm's banner of the delegated session, then where the session is
// running.
func TestCloudHostOutputFromTheCommandLine(t *testing.T) {
	f := startCloudService(t)
	cloudHostEnv(t, f)

	stdout, stderr, code := f.cloudHost(t, "home", "--detach", "--accept", "--", "sh", "-c", "exit 0")
	require.Equal(t, 0, code, stderr)
	f.awaitExit(t)
	require.True(t, strings.HasPrefix(stdout, "Session: owner+work\n"), stdout)
	requireLinesInOrder(t, stdout, bannerOf(f, "home"))
	_, after, _ := strings.Cut(stdout, "➤ Add another device: "+f.origin+"/setup\n")
	require.Contains(t, after, "Session home is running in the background.")
	require.NotContains(t, stdout, "➤ Join:")
}

// What upterm host prints for a start Upterm Cloud refuses before anything is
// launched: Upterm Cloud's own lines, each as it is, so that a command one of
// them gives can be copied whole, and the log on a line of its own after them.
func TestCloudStartRefusalFromTheCommandLine(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer startAnswer
		want   string
	}{
		{"one line", startAnswer{status: http.StatusGone, body: `{"code":"expired"}`},
			"The Upterm Cloud reservation expired before startup. No command was launched. Run the host command again."},
		{"two lines", conflictAnswer(protocol.CodeDifferentLogin, testCloudSessionID, testOtherLoginID),
			"owner+work is held by a session from an earlier or different login.\nStop that session at ORIGIN, then try again."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, "")
			a := &startAPI{answers: []startAnswer{tc.answer}}
			api := httptest.NewTLSServer(a)
			t.Cleanup(api.Close)
			origin, err := protocol.CanonicalServiceURL(api.URL)
			require.NoError(t, err)
			saveTestLogin(t, origin)

			stdout, stderr, code := runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + writeCA(t, api)},
				"host", "--name", "home", "--as", "work", "--login-server", origin, "--detach", "--accept", "--", "true")
			require.Equal(t, 1, code)
			require.Empty(t, stdout)
			require.Equal(t, "upterm: "+strings.ReplaceAll(tc.want, "ORIGIN", origin)+"\n(see "+utils.UptermLogFilePath()+")\n", stderr)
			require.Len(t, startsOf(t, a), 1)
		})
	}
}

// awaitRecord waits for the record of the session name to be one ok accepts,
// held or not as its lock says, and returns it.
func awaitRecord(t *testing.T, name, what string, ok func(rec *sessiondir.Record, held bool) bool) *sessiondir.Record {
	t.Helper()
	var rec *sessiondir.Record
	require.Eventually(t, func() bool {
		r, held, err := sessiondir.Inspect(context.Background(), utils.UptermStateDir(), name)
		if err != nil || r == nil || !ok(r, held) {
			return false
		}
		rec = r
		return true
	}, 30*time.Second, 20*time.Millisecond, "session %s %s", name, what)
	return rec
}

// runningAs is awaitRecord's check for a session running with status, as a
// Cloud session.
func runningAs(status string) func(*sessiondir.Record, bool) bool {
	return func(r *sessiondir.Record, held bool) bool { return held && r.Status == status && r.Delegation != nil }
}

// withdrawnHere is awaitRecord's check for a session Upterm Cloud withdrew,
// still running here.
func withdrawnHere(r *sessiondir.Record, held bool) bool {
	return held && r.Status == sessiondir.StatusDisconnected && r.TunnelReason == sessiondir.TunnelReasonWithdrawn &&
		r.Delegation != nil && r.Delegation.Decision == sessiondir.DecisionWithdrawn
}

// logged reports whether upterm's log has a record whose message is msg.
func logged(t *testing.T, msg string) bool {
	t.Helper()
	b, err := os.ReadFile(utils.UptermLogFilePath())
	require.NoError(t, err)
	for _, line := range strings.Split(string(b), "\n") {
		var entry struct {
			Msg string `json:"msg"`
		}
		if json.Unmarshal([]byte(line), &entry) == nil && entry.Msg == msg {
			return true
		}
	}
	return false
}

// What upterm says when Upterm Cloud stops or withdraws a running session,
// where its daemon says it: in its log, as the desktop notice's title and
// body.
func TestCloudDecisionNotices(t *testing.T) {
	for _, tc := range []struct {
		name        string
		disposition server.DelegatedDisposition
		notice      string
	}{
		{"stopped", server.DelegatedDisposition_DELEGATED_STOPPED, "Upterm Cloud stopped the session. Terminating the hosted command."},
		{"withdrawn", server.DelegatedDisposition_DELEGATED_WITHDRAWN, "Upterm Cloud withdrew remote access. The command is still running locally as home.\n" +
			"Use upterm attach home to return, or upterm session stop home to stop it."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startCloudService(t)
			cloudHostEnv(t, f)
			_, stderr, code := f.cloudHost(t, "home", "--detach", "--accept", "--", "sh", "-c", "while :; do sleep 0.05; done")
			require.Equal(t, 0, code, stderr)
			awaitRecord(t, "home", "is ready", runningAs(sessiondir.StatusReady))

			f.push(t, tc.disposition, 2)
			require.Eventually(t, func() bool { return logged(t, tc.notice) }, 30*time.Second, 20*time.Millisecond, "the daemon never said %q", tc.notice)
		})
	}
}

// A Cloud session is nobody's to join with its ID: Upterm Cloud decides its
// guests. Every view that says who can join says so, and leaves the anonymous
// session's "anyone" out; an anonymous session's views are as they were.
func TestCloudSessionAccess(t *testing.T) {
	f := startCloudService(t)
	cloudHostEnv(t, f)
	_, stderr, code := f.cloudHost(t, "cloud", "--detach", "--accept", "--", "sh", "-c", "while :; do sleep 0.05; done")
	require.Equal(t, 0, code, stderr)
	_, stderr, code = f.upterm(t, "host", "--name", "plain", "--server", "ssh://"+f.fwd.Addr(), "--skip-host-key-check", "--detach", "--accept", "--", "sh", "-c", "while :; do sleep 0.05; done")
	stopAtEnd(t, "plain")
	require.Equal(t, 0, code, stderr)

	for name, want := range map[string]string{"cloud": "delegated", "plain": "anyone"} {
		stdout, stderr, code := f.upterm(t, "session", "info", name, "-o", "json")
		require.Equal(t, 0, code, stderr)
		var info map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &info), stdout)
		require.Equal(t, want, info["access"], name)
		admin, ok := info["adminSocket"].(string)
		require.True(t, ok, stdout)
		stdout, stderr, code = f.upterm(t, "session", "current", "--admin-socket", admin, "-o", "json")
		require.Equal(t, 0, code, stderr)
		var current map[string]any
		require.NoError(t, json.Unmarshal([]byte(stdout), &current), stdout)
		require.Equal(t, want, current["access"], name)
	}

	stdout, stderr, code := f.upterm(t, "session", "info", "cloud")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, strings.Join(strings.Fields(stdout), " "), "Access: decided by Upterm Cloud")
	require.NotContains(t, stdout, "anyone with the session ID")
	stdout, stderr, code = f.upterm(t, "session", "info", "plain")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, strings.Join(strings.Fields(stdout), " "), "Access: open: anyone with the session ID can join")
}

// How a withdrawn Cloud session reads where its state is shown: the hint under
// its status says Upterm Cloud withdrew it and how to return to it, and a
// session whose registration the relay refused says so of Upterm Cloud.
func TestCloudWithdrawnIsSaid(t *testing.T) {
	t.Run("withdrawn", func(t *testing.T) {
		f := startCloudService(t)
		cloudHostEnv(t, f)
		_, stderr, code := f.cloudHost(t, "home", "--detach", "--accept", "--", "sh", "-c", "while :; do sleep 0.05; done")
		require.Equal(t, 0, code, stderr)
		awaitRecord(t, "home", "is ready", runningAs(sessiondir.StatusReady))
		f.push(t, server.DelegatedDisposition_DELEGATED_WITHDRAWN, 2)
		awaitRecord(t, "home", "is withdrawn", withdrawnHere)

		stdout, stderr, code := f.upterm(t, "session", "info", "home")
		require.Equal(t, 0, code, stderr)
		require.Contains(t, strings.Join(strings.Fields(stdout), " "), "Hint: Upterm Cloud withdrew remote access. The command is still running locally as home. "+
			"Use upterm attach home to return, or upterm session stop home to stop it.")
		require.NotContains(t, stdout, "can't reconnect")
	})

	t.Run("refused", func(t *testing.T) {
		f := startCloudService(t)
		cloudHostEnv(t, f)
		_, stderr, code := f.cloudHost(t, "home", "--detach", "--accept", "--", "sh", "-c", "while :; do sleep 0.05; done")
		require.Equal(t, 0, code, stderr)
		awaitRecord(t, "home", "is ready", runningAs(sessiondir.StatusReady))
		f.policy.refuseRegistrations()
		f.fwd.Cut()
		awaitRecord(t, "home", "is refused", func(r *sessiondir.Record, held bool) bool {
			return held && r.Status == sessiondir.StatusReconnecting && r.TunnelReason == sessiondir.TunnelReasonAuthorityRefused
		})

		stdout, stderr, code := f.upterm(t, "session", "info", "home")
		require.Equal(t, 0, code, stderr)
		require.Contains(t, strings.Join(strings.Fields(stdout), " "), "Hint: the relay refused this session's registration with Upterm Cloud; upterm keeps retrying, slowly.")
	})

	t.Run("the attached terminal's ~?", func(t *testing.T) {
		f := startCloudService(t)
		cloudHostEnv(t, f)
		fg := f.foregroundHost(t, "home", "sh", "-c", "while :; do sleep 0.05; done")
		awaitRecord(t, "home", "is ready", runningAs(sessiondir.StatusReady))
		fg.awaitShows(t, "Session: owner+work")
		f.push(t, server.DelegatedDisposition_DELEGATED_WITHDRAWN, 2)
		awaitRecord(t, "home", "is withdrawn", withdrawnHere)

		fg.typeIn(t, "\r~?")
		fg.awaitShows(t, "upterm: session home: 0 guests; Upterm Cloud withdrew remote access. The command is still running locally as home.\n"+
			"upterm: Use upterm attach home to return, or upterm session stop home to stop it.\n")
		require.NotContains(t, fg.output(), "can't reconnect")
	})
}

// foreground is a foreground upterm host on a terminal of its own.
type foreground struct {
	pty  *os.File
	out  *lockedBuffer
	done chan int
}

// lockedBuffer is a buffer a terminal writes while a test reads it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// cursorQuery asks a terminal where its cursor is, and cursorAnswer is a real
// terminal's answer: at the top left.
const cursorQuery, cursorAnswer = "\x1b[6n", "\x1b[1;1R"

// screen is what a terminal shows: it passes what the program on the
// terminal writes on to out, and answers each cursorQuery in it by typing
// cursorAnswer at the terminal, as a real terminal does. An upterm starting
// in a terminal's foreground asks the terminal for its background colour and
// then for its cursor, and waits five seconds for an answer to either.
type screen struct {
	out      io.Writer
	terminal io.Writer
	// seen is how much of a cursorQuery ends what was written so far, so
	// that a query split across writes is answered too.
	seen int
}

func (s *screen) Write(p []byte) (int, error) {
	for _, b := range p {
		switch b {
		case cursorQuery[s.seen]:
			s.seen++
		case cursorQuery[0]:
			s.seen = 1
		default:
			s.seen = 0
		}
		if s.seen == len(cursorQuery) {
			s.seen = 0
			_, _ = io.WriteString(s.terminal, cursorAnswer)
		}
	}
	return s.out.Write(p)
}

// show copies what the terminal at ptmx shows to out until the terminal
// closes, answering its cursor queries.
func show(out io.Writer, ptmx *os.File) {
	_, _ = io.Copy(&screen{out: out, terminal: ptmx}, ptmx)
}

// foregroundHost runs upterm host, built to trust f's service, as the session
// name at the session address USERNAME+work, attached to a terminal of its
// own, with command, and stops what is left of the session when the test ends.
func (f *cloudFixture) foregroundHost(t *testing.T, name string, command ...string) *foreground {
	t.Helper()
	cmd := exec.Command(trustingBinary(t), append([]string{"host", "--name", name, "--as", "work", "--login-server", f.origin, "--accept", "--"}, command...)...)
	cmd.Env = builtEnv("UPTERMTEST_CA_FILE="+f.caFile, "TERM=xterm")
	fg := startForeground(t, cmd)
	t.Cleanup(func() { stopAtEndNow(t, name) })
	return fg
}

func startForeground(t *testing.T, cmd *exec.Cmd) *foreground {
	t.Helper()
	ptmx, err := pty.StartWithSize(cmd, &pty.Winsize{Rows: 40, Cols: 200})
	require.NoError(t, err)
	fg := &foreground{pty: ptmx, out: &lockedBuffer{}, done: make(chan int, 1)}
	copied := make(chan struct{})
	go func() {
		defer close(copied)
		show(fg.out, ptmx)
	}()
	go func() {
		_ = cmd.Wait()
		fg.done <- cmd.ProcessState.ExitCode()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = ptmx.Close()
		<-copied
	})
	return fg
}

// controlSequence is a terminal's control sequence: CSI, as erasing to the
// end of a line is, or OSC, as asking for the background colour is.
var controlSequence = regexp.MustCompile("\x1b\\[[0-9;?]*[A-Za-z]|\x1b\\][^\x1b\a]*(\x1b\\\\|\a)")

// output is the text the terminal has shown: its carriage returns and
// control sequences left out.
func (fg *foreground) output() string {
	return controlSequence.ReplaceAllString(strings.ReplaceAll(fg.out.String(), "\r", ""), "")
}

// typeIn types s at the terminal.
func (fg *foreground) typeIn(t *testing.T, s string) {
	t.Helper()
	_, err := fg.pty.WriteString(s)
	require.NoError(t, err)
}

// awaitShows waits for the terminal to have shown text.
func (fg *foreground) awaitShows(t *testing.T, text string) {
	t.Helper()
	require.Eventually(t, func() bool { return strings.Contains(fg.output(), text) }, 30*time.Second, 20*time.Millisecond,
		"the terminal never showed %q:\n%s", text, fg.output())
}

// awaitExit waits for upterm host to exit, and returns its status.
func (fg *foreground) awaitExit(t *testing.T) int {
	t.Helper()
	select {
	case code := <-fg.done:
		return code
	case <-time.After(30 * time.Second):
		t.Fatalf("upterm host never exited:\n%s", fg.output())
		return 0
	}
}

// stopAtEndNow is stopAtEnd, run where the test is ending.
func stopAtEndNow(t *testing.T, name string) {
	rec, err := sessiondir.ReadRecord(utils.UptermStateDir(), name)
	if err != nil || rec.Pid == 0 || rec.Pid == os.Getpid() || !alive(rec.Pid) {
		return
	}
	_, _, _ = runBuilt(t, uptermBinary(t), nil, "session", "stop", name)
	deadline := time.Now().Add(10 * time.Second)
	for alive(rec.Pid) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if alive(rec.Pid) {
		_ = syscall.Kill(rec.Pid, syscall.SIGKILL)
		t.Errorf("session %s's daemon %d outlived its stop", name, rec.Pid)
	}
}

// What a foreground Cloud host says as its terminal lets go, from what the
// record of its launch confirms: Upterm Cloud's stop in place of the generic
// one, and Upterm Cloud's withdrawal of a session that goes on running.
func TestCloudEndLines(t *testing.T) {
	const (
		withdrawal = "upterm: Upterm Cloud withdrew remote access. The command is still running locally as s.\n" +
			"Use upterm attach s to return, or upterm session stop s to stop it."
		detached = "upterm: detached; the session continues. Reattach with upterm attach s, or stop it with upterm session stop s"
	)
	for _, tc := range []struct {
		name        string
		disposition server.DelegatedDisposition
		// detach, when set, detaches the terminal once the decision is
		// recorded, and the host exits 0; otherwise it exits 1.
		detach bool
		want   string
	}{
		{"stopped by Upterm Cloud", server.DelegatedDisposition_DELEGATED_STOPPED, false, "upterm: Upterm Cloud stopped the session. Terminating the hosted command."},
		{"detached once withdrawn", server.DelegatedDisposition_DELEGATED_WITHDRAWN, true, detached + "\n" + withdrawal},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startCloudService(t)
			cloudHostEnv(t, f)
			fg := f.foregroundHost(t, "s", "sh", "-c", "while :; do sleep 0.05; done")
			awaitRecord(t, "s", "is ready", runningAs(sessiondir.StatusReady))
			fg.awaitShows(t, "Session: owner+work")

			f.push(t, tc.disposition, 2)
			status := 1
			if tc.detach {
				awaitRecord(t, "s", "is withdrawn", withdrawnHere)
				fg.typeIn(t, "\r~.")
				status = 0
			}
			require.Equal(t, status, fg.awaitExit(t), fg.output())
			require.True(t, strings.HasSuffix(fg.output(), "\n"+tc.want+"\n"), "the terminal's last lines aren't %q:\n%s", tc.want, fg.output())
		})
	}
}

// session info and session current of a running Cloud session, from the
// command line: who can join is Upterm Cloud's, and session info's JSON
// carries the Cloud session as host --detach -o json does.
func TestCloudSessionInfo(t *testing.T) {
	f := startCloudService(t)
	cloudHostEnv(t, f)

	_, stderr, code := f.cloudHost(t, "home", "--detach", "--accept", "--", "sh", "-c", "sleep 60")
	require.Equal(t, 0, code, stderr)

	stdout, stderr, code := f.upterm(t, "session", "info", "home", "-o", "json")
	require.Equal(t, 0, code, stderr)
	var info map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &info), stdout)
	require.Equal(t, "delegated", info["access"])
	delegation, ok := info["delegation"].(map[string]any)
	require.True(t, ok, stdout)
	require.Equal(t, "owner+work", delegation["guestAddress"])
	require.Equal(t, testCloudSessionID, delegation["externalSessionId"])
	require.Equal(t, fmt.Sprintf("ssh://owner%%2Bwork@127.0.0.1:%d", f.port), delegation["uri"])

	stdout, stderr, code = f.upterm(t, "session", "info", "home")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, strings.Join(strings.Fields(stdout), " "), "Access: decided by Upterm Cloud")
	require.NotContains(t, stdout, "anyone with the session ID")

	admin, ok := info["adminSocket"].(string)
	require.True(t, ok, stdout)
	stdout, stderr, code = f.upterm(t, "session", "current", "--admin-socket", admin, "-o", "json")
	require.Equal(t, 0, code, stderr)
	var current map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &current), stdout)
	require.Equal(t, "delegated", current["access"])

	_, stderr, code = f.upterm(t, "session", "stop", "home")
	require.Equal(t, 0, code, stderr)
	f.awaitExit(t)
}

// startHostProcess starts a Cloud host of the session name, at the session
// address USERNAME+work on f, in the background, and returns once its session
// runs. The test stops it, if nothing has, on its way out.
func startHostProcess(t *testing.T, f *cloudFixture, name string) {
	t.Helper()
	stdout, stderr, code := f.cloudHost(t, name, "--detach", "--accept", "--", "cat")
	require.Equal(t, 0, code, "stdout %q stderr %q", stdout, stderr)
}

// killDaemon kills the daemon of the session name as kill -9 does, and
// reports whether it is gone within 10s.
func killDaemon(t *testing.T, name string) bool {
	t.Helper()
	rec, err := sessiondir.ReadRecord(utils.UptermStateDir(), name)
	require.NoError(t, err)
	require.NoError(t, syscall.Kill(rec.Pid, syscall.SIGKILL))
	deadline := time.Now().Add(10 * time.Second)
	for alive(rec.Pid) {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(20 * time.Millisecond)
	}
	return true
}

// closedAddr is a loopback address nothing listens on.
func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := ln.Addr().String()
	require.NoError(t, ln.Close())
	return addr
}

// setRecordPid rewrites the pid the record of the session name gives, as a
// reboot leaves it: the pid of a process that may be anyone's.
func setRecordPid(t *testing.T, name string, pid int) {
	t.Helper()
	path := filepath.Join(sessiondir.ResultsRoot(utils.UptermStateDir()), name, "session.json")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var fields map[string]any
	require.NoError(t, json.Unmarshal(raw, &fields))
	fields["pid"] = pid
	raw, err = json.Marshal(fields)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o600))
}

// runningFirst is what a start says of the session address USERNAME+work while
// the session first is running here as it.
const runningFirst = "owner+work is already running on this computer as first.\nStop it with: upterm session stop first"

// A session address running here, ready or reconnecting to its relay, is never
// replaced: a start of it says where it runs and sends Upterm Cloud nothing.
// One that turns up only once Upterm Cloud has named this login's session
// there is found all the same, before anything replaces it.
func TestLiveReconnectingProcessBlocksSupersede(t *testing.T) {
	for _, tc := range []struct {
		name string
		lose bool
	}{{"ready", false}, {"reconnecting", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := startCloudService(t)
			cloudHostEnv(t, f)
			startHostProcess(t, f, "first")
			status := sessiondir.StatusReady
			if tc.lose {
				f.fwd.Redirect(closedAddr(t))
				f.fwd.Cut()
				status = sessiondir.StatusReconnecting
			}
			awaitRecord(t, "first", "is "+status, runningAs(status))

			_, err := startPublished(t, f.origin, "work")
			require.EqualError(t, err, runningFirst)
			starts, _ := f.sent()
			require.Len(t, starts, 1, "a start of a session address running here sends Upterm Cloud nothing")
		})
	}

	t.Run("found once Upterm Cloud named this login's session", func(t *testing.T) {
		isolateCloud(t, "")
		saveTestLogin(t, testCloudURL)
		a := &startAPI{answers: []startAnswer{conflictAnswer(protocol.CodeAddressOccupied, testCloudSessionID, testLoginID)}}
		a.received = func(n int) {
			if n != 1 {
				return
			}
			dir := claimSession(t, "first")
			releaseAtEnd(t, dir)
			require.NoError(t, dir.Update(func(r *sessiondir.Record) {
				r.Status = sessiondir.StatusReady
				r.Delegation = &sessiondir.Delegation{DelegationAssociation: sessiondir.DelegationAssociation{Service: testCloudURL, Account: testAccountID, Login: testLoginID},
					ExternalSessionID: testCloudSessionID, GuestAddress: "owner+work"}
			}))
		}
		_, err := startOnce(t, a, "work")
		require.EqualError(t, err, runningFirst)
		require.Len(t, startsOf(t, a), 1, "nothing replaced the session running here")
	})
}

// A Cloud host killed with -9, or gone with a reboot, holds nothing: its
// record still says ready, after a reboot under a pid some live process has
// now, and the next start replaces exactly the session it held, as an
// operation of its own once Upterm Cloud has said the session address is
// occupied.
func TestRebootAndKillReleaseOwnership(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reboot bool
	}{{"kill -9", false}, {"reboot", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := startCloudService(t)
			cloudHostEnv(t, f)
			startHostProcess(t, f, "first")
			awaitRecord(t, "first", "is ready", runningAs(sessiondir.StatusReady))
			require.True(t, killDaemon(t, "first"), "the host process did not die")

			rec, held, err := sessiondir.Inspect(context.Background(), utils.UptermStateDir(), "first")
			require.NoError(t, err)
			require.False(t, held)
			require.Equal(t, sessiondir.StatusReady, rec.Status, "the dead host's record still says ready")
			require.NotNil(t, rec.Delegation)
			if tc.reboot {
				// The runtime directory goes with a reboot, and the pid the
				// record gives may be anyone's: here, this test's own.
				require.NoError(t, os.RemoveAll(filepath.Join(sessiondir.SessionsRoot(utils.UptermRuntimeDir()), "first")))
				setRecordPid(t, "first", os.Getpid())
			}

			p, err := startPublished(t, f.origin, "work")
			require.NoError(t, err)
			starts, keys := f.sent()
			require.Len(t, starts, 3)
			require.Empty(t, starts[1].SupersedeSessionID, "a start asks for the session address as it is first")
			require.Equal(t, rec.Delegation.ExternalSessionID, starts[2].SupersedeSessionID, "and replaces exactly the session the dead host held")
			require.NotEqual(t, keys[1], keys[2], "the replacement is an operation of its own")
			require.Equal(t, rec.Delegation.ExternalSessionID, p.Association.SupersededSessionID)
			require.Equal(t, testCloudSuccessorID, p.ExternalID)
		})
	}
}

// A host started again after its process died is a new operation with a new
// run key: nothing of the dead process's start is sent again. Upterm Cloud
// finds the session address occupied by the session the dead process held, and
// the new host replaces it under one more operation of its own and its own run
// key, and keeps it in the record.
func TestCrashRecoveryUsesNewOperation(t *testing.T) {
	f := startCloudService(t)
	cloudHostEnv(t, f)
	startHostProcess(t, f, "first")
	awaitRecord(t, "first", "is ready", runningAs(sessiondir.StatusReady))
	require.True(t, killDaemon(t, "first"), "the host process did not die")

	stdout, stderr, code := f.cloudHost(t, "second", "--detach", "--accept", "--", "sh", "-c", "exit 0")
	starts, _ := f.sent()
	require.NotEmpty(t, starts)
	for _, s := range starts[1:] {
		require.NotEqual(t, starts[0].OperationID, s.OperationID, "a new process never sends the dead process's operation")
		require.NotEqual(t, starts[0].RunPublicKey, s.RunPublicKey, "nor its run key")
	}
	require.Equal(t, 0, code, stderr)
	f.awaitExit(t)

	starts, keys := f.sent()
	require.Len(t, starts, 3)
	dead, refused, replacement := starts[0], starts[1], starts[2]
	for i, s := range starts {
		require.Equal(t, s.OperationID, keys[i])
	}
	require.Len(t, map[string]bool{dead.OperationID: true, refused.OperationID: true, replacement.OperationID: true}, 3,
		"every start is an operation of its own")
	require.NotEqual(t, dead.RunPublicKey, refused.RunPublicKey, "a new process has a new run key")
	require.NotEqual(t, dead.RoutingID, refused.RoutingID)
	require.Empty(t, refused.SupersedeSessionID)
	require.Equal(t, testCloudSessionID, replacement.SupersedeSessionID)
	require.Equal(t, refused.RunPublicKey, replacement.RunPublicKey, "the replacement is this run's")
	require.Equal(t, refused.RoutingID, replacement.RoutingID)

	require.True(t, strings.HasPrefix(stdout, "Session: owner+work\n"), stdout)
	requireLinesInOrder(t, stdout, bannerOf(f, "second")[:5])

	stdout, stderr, code = f.upterm(t, "session", "info", "second", "-o", "json")
	require.Equal(t, 0, code, stderr)
	var info map[string]any
	require.NoError(t, json.Unmarshal([]byte(stdout), &info), stdout)
	delegation, ok := info["delegation"].(map[string]any)
	require.True(t, ok, stdout)
	require.Equal(t, testCloudSuccessorID, delegation["externalSessionId"])
	require.Equal(t, testCloudSessionID, delegation["supersededSessionId"])
}

// Two starts of one session address under one login: the second waits until
// the first has published its session where a start looks, however long that
// takes, then finds it running here and sends Upterm Cloud nothing.
func TestStartPublicationSerialized(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		isolateCloud(t, "")
		saveTestLogin(t, testCloudURL)
		release := make(chan struct{})
		a := &startAPI{answers: []startAnswer{{status: http.StatusCreated}}, deadline: time.Now().Add(2 * time.Hour)}
		a.received = func(n int) {
			if n == 1 {
				<-release
			}
		}
		useCloudTransport(t, a)
		b := testBroker(t, testCloudURL, "work")
		firstDir := claimSession(t, "first")
		releaseAtEnd(t, firstDir)
		releaseAtEnd(t, claimSession(t, "second"))
		firstRun, secondRun := testCloudRun(t), testCloudRun(t)

		var (
			first                 host.Placement
			firstErr, secondErr   error
			firstDone, secondDone = make(chan struct{}), make(chan struct{})
		)
		go func() {
			defer close(firstDone)
			first, firstErr = b.Place(context.Background(), firstRun)
		}()
		synctest.Wait()
		require.Len(t, startsOf(t, a), 1, "the first start is waiting on Upterm Cloud")
		go func() {
			defer close(secondDone)
			_, secondErr = b.Place(context.Background(), secondRun)
		}()
		synctest.Wait()
		close(release)
		<-firstDone
		require.NoError(t, firstErr)

		time.Sleep(time.Minute)
		synctest.Wait()
		select {
		case <-secondDone:
			t.Fatalf("the second start went ahead before the first was published: %v", secondErr)
		default:
		}
		require.Len(t, startsOf(t, a), 1)

		require.NoError(t, firstDir.Update(func(r *sessiondir.Record) {
			r.Delegation = &sessiondir.Delegation{DelegationAssociation: first.Association, DelegationDisplay: first.Display,
				ExternalSessionID: first.ExternalID, RoutingID: first.RoutingID, Relay: first.Relay, GuestAddress: first.GuestAddress}
		}))
		first.Published()
		<-secondDone
		require.EqualError(t, secondErr, runningFirst)
		require.Len(t, startsOf(t, a), 1, "the second start sent Upterm Cloud nothing")
	})
}

// A replacement whose answer is lost is sent again, byte for byte, under its
// own operation, by the invocation that sent it: never the refused start's
// operation, and only ever naming the session Upterm Cloud named.
func TestSupersedeLostResponse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		isolateCloud(t, "")
		saveTestLogin(t, testCloudURL)
		a := &startAPI{answers: []startAnswer{
			conflictAnswer(protocol.CodeAddressOccupied, testCloudSessionID, testLoginID),
			{drop: true}, {status: http.StatusServiceUnavailable}, {status: http.StatusCreated},
		}, deadline: time.Now().Add(2 * time.Minute)}
		p, err := startOnce(t, a, "work")
		require.NoError(t, err)
		require.Equal(t, testCloudSuccessorID, p.ExternalID)
		require.Equal(t, testCloudSessionID, p.Association.SupersededSessionID)

		requests, bodies := a.seen()
		require.Len(t, requests, 4)
		starts := startsOf(t, a)
		refused, replacement := starts[0], starts[1]
		require.Empty(t, refused.SupersedeSessionID)
		require.Equal(t, testCloudSessionID, replacement.SupersedeSessionID)
		require.NotEqual(t, refused.OperationID, replacement.OperationID, "a replacement is an operation of its own")
		for i := 2; i < len(requests); i++ {
			require.Equal(t, bodies[1], bodies[i], "a retry repeats the replacement exactly")
			require.Equal(t, replacement.OperationID, requests[i].Header.Get("Idempotency-Key"))
		}
		// Beyond its operation and the session it names, the replacement is
		// the start Upterm Cloud refused: this run's key, route, label and
		// capabilities.
		refused.OperationID, refused.SupersedeSessionID = replacement.OperationID, replacement.SupersedeSessionID
		require.Equal(t, refused, replacement)
	})
}

// A start that can't tell whether a session running here is at the session
// address replaces nothing, and says so: a running session's record can't be
// read, its lock can't be tested, or the start lock itself can't be had,
// whether before Upterm Cloud is asked or once Upterm Cloud has named this
// login's session.
func TestUnverifiedOwnershipReplacesNothing(t *testing.T) {
	const unverified = "Could not verify local session ownership. No Cloud session was replaced."
	unreadable := func(t *testing.T) {
		dir := claimSession(t, "other")
		releaseAtEnd(t, dir)
		require.NoError(t, os.WriteFile(dir.RecordPath(), []byte("{not json"), 0o600))
	}
	for _, tc := range []struct {
		name    string
		before  func(t *testing.T)
		onFirst func(t *testing.T)
		sent    int
	}{
		{name: "a running session's record can't be parsed", before: unreadable},
		{name: "a running session's lock can't be tested", before: func(t *testing.T) {
			dir := claimSession(t, "other")
			releaseAtEnd(t, dir)
			lock := filepath.Join(filepath.Dir(dir.RecordPath()), "lock")
			require.NoError(t, os.Chmod(lock, 0))
			t.Cleanup(func() { _ = os.Chmod(lock, 0o600) })
		}},
		{name: "the start lock can't be had", before: func(t *testing.T) {
			require.NoError(t, os.MkdirAll(filepath.Join(utils.UptermStateDir(), "delegated"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(utils.UptermStateDir(), "delegated", "locks"), nil, 0o600))
		}},
		{name: "a record can't be parsed once Upterm Cloud named this login's session", onFirst: unreadable, sent: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, "")
			saveTestLogin(t, testCloudURL)
			a := &startAPI{answers: []startAnswer{
				conflictAnswer(protocol.CodeAddressOccupied, testCloudSessionID, testLoginID), {status: http.StatusCreated},
			}, deadline: time.Now().Add(2 * time.Minute)}
			if tc.before != nil {
				tc.before(t)
			}
			if tc.onFirst != nil {
				a.received = func(n int) {
					if n == 1 {
						tc.onFirst(t)
					}
				}
			}
			_, err := startOnce(t, a, "work")
			require.EqualError(t, err, unverified)
			require.Len(t, startsOf(t, a), tc.sent, "nothing replaced")
		})
	}
}

// environOf is the environment the process pid was started with.
func environOf(t *testing.T, pid int) []string {
	t.Helper()
	if raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid)); err == nil {
		return strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
	}
	out, err := exec.Command("ps", "-E", "-ww", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	require.NoError(t, err)
	var env []string
	for _, field := range strings.Fields(string(out)) {
		if name, _, ok := strings.Cut(field, "="); ok && name != "" && strings.ToUpper(name) == name {
			env = append(env, field)
		}
	}
	return env
}

// A running Cloud session holds no credential: neither its daemon's
// environment, the handoff it was started with and its payload included,
// nor its record has the login's bearer or its secret.
func TestRunningSessionHoldsNoCredential(t *testing.T) {
	f := startCloudService(t)
	cloudHostEnv(t, f)
	_, stderr, code := f.cloudHost(t, "home", "--detach", "--accept", "--", "sh", "-c", "while :; do sleep 0.05; done")
	require.Equal(t, 0, code, stderr)
	rec := awaitRecord(t, "home", "is ready", runningAs(sessiondir.StatusReady))

	env := environOf(t, rec.Pid)
	var handoff string
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "UPTERM_DAEMON_HANDOFF="); ok {
			handoff = v
		}
	}
	require.NotEmpty(t, handoff, "the daemon of a Cloud run was started with no handoff: %q", env)
	decoded, err := base64.RawURLEncoding.DecodeString(handoff)
	require.NoError(t, err)
	require.Contains(t, string(decoded), `"as"`, "the handoff carries the run's flags")
	var wire struct {
		Payload []byte `json:"payload"`
	}
	require.NoError(t, json.Unmarshal(decoded, &wire))
	record, err := os.ReadFile(filepath.Join(sessiondir.ResultsRoot(utils.UptermStateDir()), "home", "session.json"))
	require.NoError(t, err)
	require.Contains(t, string(record), testCloudSessionID, "the record holds the delegation")

	for what, text := range map[string]string{"the daemon's environment": strings.Join(env, "\n"), "its handoff": string(decoded), "the handoff's payload": string(wire.Payload), "the record": string(record)} {
		for _, secret := range []string{testPollSecret, strings.TrimPrefix(testPollSecret, protocol.PollSecretPrefix)} {
			require.NotContains(t, text, secret, what)
		}
	}
}
