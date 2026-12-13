//go:build !windows

package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
)

const noKeyLoginLine = "Logged in as owner. No SSH key was found on this computer, so none was added: create one with ssh-keygen, then run upterm login again.\n"

type keyLoginAPI struct {
	base    *fakeCloud
	outcome string
	onPoll  func()
}

func (a *keyLoginAPI) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Path == pollPath && a.onPoll != nil {
		a.onPoll()
	}
	res, err := a.base.RoundTrip(r)
	if err != nil || r.URL.Path != pollPath || a.outcome == "" {
		return res, err
	}
	data, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, err
	}
	_ = res.Body.Close()
	var status map[string]any
	if err = json.Unmarshal(data, &status); err != nil {
		return nil, err
	}
	status["ssh_key"] = a.outcome
	data, err = json.Marshal(status)
	if err != nil {
		return nil, err
	}
	res.Body = io.NopCloser(bytes.NewReader(data))
	return res, nil
}
func runKeyLogin(t *testing.T, a *keyLoginAPI, beforePoll string, args ...string) cliResult {
	t.Helper()
	var result cliResult
	var mu sync.Mutex
	var firstPoll string
	var observed bool
	synctest.Test(t, func(t *testing.T) {
		var out, errOut bytes.Buffer
		if beforePoll != "" {
			a.onPoll = func() {
				mu.Lock()
				defer mu.Unlock()
				if !observed {
					firstPoll = out.String()
					observed = true
				}
			}
		}
		useCloudTransport(t, a)
		root := command.RootWith(Extension())
		root.SetArgs(args)
		root.SetOut(&out)
		root.SetErr(&errOut)
		cmd, err := root.ExecuteC()
		result = cliResult{stdout: out.String(), stderr: errOut.String(), code: command.Exit(cmd, err, &errOut)}
		result.stderr = errOut.String()
	})
	if beforePoll != "" {
		mu.Lock()
		defer mu.Unlock()
		require.True(t, observed, "the first poll must be observed")
		require.Equal(t, beforePoll, firstPoll, "key line must precede the first poll")
	}
	return result
}
func keyLoginPrelude(origin string, key ssh.PublicKey, source string) string {
	return "To log in, open " + origin + "/activate and enter:\n\n    ABCD-2345\n\n" + fmt.Sprintf("This computer's SSH key: %s %s  (%s)\n\n", key.Type(), ssh.FingerprintSHA256(key), source)
}
func loginRequestOf(t *testing.T, a *fakeCloud) protocol.LoginRequest {
	t.Helper()
	requests := a.seen()
	require.Len(t, requests, 2)
	var request protocol.LoginRequest
	require.NoError(t, json.Unmarshal([]byte(requests[0].body), &request))
	return request
}
func TestLoginSendsTheKeyAndSaysWhatBecameOfIt(t *testing.T) {
	for _, tc := range []struct{ outcome, line string }{
		{protocol.LoginKeyAdded, "Logged in as owner. Added this SSH key to your account.\n"},
		{protocol.LoginKeyAlready, "Logged in as owner. This SSH key is already on your account.\n"},
		{protocol.LoginKeyNotAdded, "Logged in as owner. This SSH key was not added to your account; upterm login or https://cloud.test/setup adds it.\n"},
		{"", "Logged in as owner.\n"},
	} {
		name := tc.outcome
		if name == "" {
			name = "unspecified"
		}
		t.Run(name, func(t *testing.T) {
			isolateCloud(t, "")
			key := loginTestSigner(t).PublicKey()
			writeLoginPublic(t, filepath.Join(os.Getenv("HOME"), ".ssh"), "id_ed25519.pub", key)
			a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}, outcome: tc.outcome}
			prefix := keyLoginPrelude(testCloudURL, key, "~/.ssh/id_ed25519.pub")
			res := runKeyLogin(t, a, prefix, "login", "--login-server", testCloudURL)
			require.Equal(t, 0, res.code, res.stderr)
			require.Empty(t, res.stderr)
			require.Equal(t, prefix+tc.line+"Plain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", res.stdout)
			require.Equal(t, key.Marshal(), loginRequestOf(t, a.base).SSHPublicKey)
			login, err := credential.New(utils.UptermStateDir()).Load(testCloudURL)
			require.NoError(t, err)
			require.Equal(t, testPollSecret, login.Credential)
			require.NotContains(t, res.stdout+res.stderr, testPollSecret)
		})
	}
}
func TestLoginOffersANamedCertificate(t *testing.T) {
	isolateCloud(t, "")
	cert := loginTestCertificate(t, loginTestSigner(t).PublicKey(), "fixture")
	path := writeLoginPublic(t, os.Getenv("HOME"), "selected-cert.pub", cert)
	a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}, outcome: protocol.LoginKeyNotAdded}
	prefix := keyLoginPrelude(testCloudURL, cert, "~/selected-cert.pub")
	res := runKeyLogin(t, a, prefix, "login", "--login-server", testCloudURL, "-i", path)
	require.Equal(t, 0, res.code, res.stderr)
	require.Empty(t, res.stderr)
	require.Equal(t, cert.Marshal(), loginRequestOf(t, a.base).SSHPublicKey)
	require.Equal(t, prefix+"Logged in as owner. This SSH key was not added to your account; upterm login or https://cloud.test/setup adds it.\nPlain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", res.stdout)
}
func TestLoginWithNoKeySendsNone(t *testing.T) {
	isolateCloud(t, "")
	a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}}
	res := runKeyLogin(t, a, "", "login", "--login-server", testCloudURL)
	require.Equal(t, 0, res.code, res.stderr)
	require.Empty(t, res.stderr)
	require.Nil(t, loginRequestOf(t, a.base).SSHPublicKey)
	require.Equal(t, "To log in, open "+testCloudURL+"/activate and enter:\n\n    ABCD-2345\n\n"+noKeyLoginLine+"Plain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", res.stdout)
	_, err := os.Stat(filepath.Join(os.Getenv("HOME"), ".ssh"))
	require.ErrorIs(t, err, os.ErrNotExist, "no key generated")
}
func TestLoginWithANamedUnreadableKeyMakesNoRequests(t *testing.T) {
	isolateCloud(t, "")
	a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}}
	res := runKeyLogin(t, a, "", "login", "--login-server", testCloudURL, "--identity", filepath.Join(os.Getenv("HOME"), "missing"))
	require.Equal(t, 1, res.code)
	require.Empty(t, res.stdout)
	require.Contains(t, res.stderr, "missing")
	require.Empty(t, a.base.seen())
}
func TestLoginDoesNotSendAnOversizedKey(t *testing.T) {
	isolateCloud(t, "")
	cert := loginTestCertificate(t, loginTestSigner(t).PublicKey(), strings.Repeat("x", 4096))
	require.Greater(t, len(cert.Marshal()), 4096)
	path := writeLoginPublic(t, os.Getenv("HOME"), "large-cert.pub", cert)
	a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}}
	res := runKeyLogin(t, a, "", "login", "--login-server", testCloudURL, "-i", path)
	require.Equal(t, 0, res.code, res.stderr)
	require.Empty(t, res.stderr)
	require.Nil(t, loginRequestOf(t, a.base).SSHPublicKey)
	require.Equal(t, "To log in, open "+testCloudURL+"/activate and enter:\n\n    ABCD-2345\n\nThis computer's SSH key is over 4096 bytes, so it was not sent.\n\nLogged in as owner. No SSH key was sent because this computer's key is over 4096 bytes.\nPlain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", res.stdout)
}
func TestLoginHintNamesTheServiceWhenTheConfigNamesAnother(t *testing.T) {
	for _, config := range []string{"", serviceConfig("https://a.example")} {
		name := "remembered"
		if config != "" {
			name = "configured other"
		}
		t.Run(name, func(t *testing.T) {
			isolateCloud(t, config)
			a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}}
			res := runKeyLogin(t, a, "", "login", "--login-server", testCloudURL)
			require.Equal(t, 0, res.code, res.stderr)
			command := "upterm host"
			if config != "" {
				command += " --login-server " + testCloudURL
			}
			require.True(t, strings.HasSuffix(res.stdout, "Host a session with:  "+command+" --as NAME\n"), res.stdout)
		})
	}
}
func TestLoginProgramOffersItsIsolatedHomeKey(t *testing.T) {
	isolateCloud(t, "")
	key := loginTestSigner(t).PublicKey()
	writeLoginPublic(t, filepath.Join(os.Getenv("HOME"), ".ssh"), "id_ed25519.pub", key)
	a := &keyLoginAPI{base: &fakeCloud{interval: 5, polls: []pollAnswer{approved}}, outcome: protocol.LoginKeyAdded}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		res, err := a.RoundTrip(r)
		if err != nil {
			t.Error(err)
			w.WriteHeader(500)
			return
		}
		defer func() { _ = res.Body.Close() }()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(res.StatusCode)
		_, _ = io.Copy(w, res.Body)
	}))
	defer srv.Close()
	a.base.mu.Lock()
	a.base.origin = srv.URL
	a.base.mu.Unlock()
	stdout, stderr, code := runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + writeCA(t, srv)}, "login", "--no-browser", "--login-server", srv.URL)
	require.Equal(t, 0, code, stderr)
	require.Empty(t, stderr)
	require.Equal(t, keyLoginPrelude(srv.URL, key, "~/.ssh/id_ed25519.pub")+"Logged in as owner. Added this SSH key to your account.\nPlain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", stdout)
	require.Equal(t, key.Marshal(), loginRequestOf(t, a.base).SSHPublicKey)
}

func TestLoginKeySourceStaysOnOneLine(t *testing.T) {
	for _, source := range []string{"filename", "agent comment"} {
		t.Run(source, func(t *testing.T) {
			isolateCloud(t, "")
			key := loginTestSigner(t).PublicKey()
			var args []string
			var display string
			if source == "filename" {
				path := writeLoginPublic(t, os.Getenv("HOME"), "key\nname\x1b.pub", key)
				args = []string{"-i", path}
				display = "~/key�name�.pub"
			} else {
				socket, _ := serveLoginAgent(t, loginAgentKey(key, "work\nlaptop\x1b[31m"))
				t.Setenv("SSH_AUTH_SOCK", socket)
				display = "agent: work�laptop�[31m"
			}
			a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}}
			prefix := keyLoginPrelude(testCloudURL, key, display)
			res := runKeyLogin(t, a, prefix, append([]string{"login", "--login-server", testCloudURL}, args...)...)
			require.Equal(t, 0, res.code, res.stderr)
			require.Empty(t, res.stderr)
			require.Equal(t, key.Marshal(), loginRequestOf(t, a.base).SSHPublicKey)
			require.Equal(t, prefix+"Logged in as owner.\nPlain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", res.stdout)
		})
	}
}

func TestLoginWithoutAHomeStillWorks(t *testing.T) {
	for _, withAgent := range []bool{false, true} {
		name := "no key"
		if withAgent {
			name = "agent key"
		}
		t.Run(name, func(t *testing.T) {
			isolateCloud(t, "")
			t.Chdir(t.TempDir())
			// A missing home must not turn the default identity directory into CWD.
			writeLoginPublic(t, ".", "id_rsa.pub", loginTestSigner(t).PublicKey())
			t.Setenv("HOME", "")
			require.NoError(t, os.Unsetenv("HOME"))
			key := loginTestSigner(t).PublicKey()
			prefix := "To log in, open " + testCloudURL + "/activate and enter:\n\n    ABCD-2345\n\n"
			beforePoll := ""
			last := noKeyLoginLine
			if withAgent {
				socket, _ := serveLoginAgent(t, loginAgentKey(key, "temporary agent"))
				t.Setenv("SSH_AUTH_SOCK", socket)
				prefix = keyLoginPrelude(testCloudURL, key, "agent: temporary agent")
				beforePoll = prefix
				last = "Logged in as owner.\n"
			}
			a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}}
			res := runKeyLogin(t, a, beforePoll, "login", "--login-server", testCloudURL)
			require.Equal(t, 0, res.code, res.stderr)
			require.Empty(t, res.stderr)
			require.Equal(t, prefix+last+"Plain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\nHost a session with:  upterm host --as NAME\n", res.stdout)
			request := loginRequestOf(t, a.base)
			if withAgent {
				require.Equal(t, key.Marshal(), request.SSHPublicKey)
			} else {
				require.Nil(t, request.SSHPublicKey)
			}
		})
	}
}

// savedKeyLoginState checks that a refused key changes no CLI login or
// unrelated file in the isolated home.
func savedKeyLoginState(t *testing.T) func() {
	t.Helper()
	store := credential.New(utils.UptermStateDir())
	login := saveTestLogin(t, testCloudURL)
	require.NoError(t, store.SetCurrent(testCloudURL))
	loginPath := loginFile(t, testCloudURL)
	currentPath := filepath.Join(utils.UptermStateDir(), "cloud", "current")
	loginBytes, err := os.ReadFile(loginPath)
	require.NoError(t, err)
	currentBytes, err := os.ReadFile(currentPath)
	require.NoError(t, err)
	sentinelPath := filepath.Join(os.Getenv("HOME"), "unchanged-file")
	sentinel := []byte("keep this local file\n")
	require.NoError(t, os.WriteFile(sentinelPath, sentinel, 0600))
	return func() {
		t.Helper()
		got, err := store.Load(testCloudURL)
		require.NoError(t, err)
		require.Equal(t, login, got)
		current, err := store.Current()
		require.NoError(t, err)
		require.Equal(t, testCloudURL, current)
		for path, want := range map[string][]byte{loginPath: loginBytes, currentPath: currentBytes, sentinelPath: sentinel} {
			got, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, want, got, path)
		}
	}
}

func TestLoginRejectsAnExplicitlyEmptyIdentity(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"short flag", []string{"-i", ""}},
		{"long equals", []string{"--identity="}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, "")
			key := loginTestSigner(t).PublicKey()
			writeLoginPublic(t, filepath.Join(os.Getenv("HOME"), ".ssh"), "id_ed25519.pub", key)
			socket, agent := serveLoginAgent(t, loginAgentKey(key, "temporary agent"))
			t.Setenv("SSH_AUTH_SOCK", socket)
			unchanged := savedKeyLoginState(t)
			a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}}
			res := runKeyLogin(t, a, "", append([]string{"login", "--login-server", testCloudURL}, tc.args...)...)
			require.Equal(t, 1, res.code, "requests=%d agent lists=%d", len(a.base.seen()), agent.lists.Load())
			require.Empty(t, res.stdout)
			require.Equal(t, "upterm: --identity must not be empty\n", res.stderr)
			require.Empty(t, a.base.seen())
			require.Zero(t, agent.lists.Load())
			unchanged()
		})
	}
}

func TestLoginWithAnUnreadableKeyDisplaysOneSafeLine(t *testing.T) {
	isolateCloud(t, "")
	unchanged := savedKeyLoginState(t)
	file := filepath.Join(os.Getenv("HOME"), "missing\nkey")
	safe := filepath.Join(os.Getenv("HOME"), "missing�key")
	a := &keyLoginAPI{base: &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}}
	res := runKeyLogin(t, a, "", "login", "--login-server", testCloudURL, "-i", file)
	require.Equal(t, 1, res.code)
	require.Empty(t, res.stdout)
	require.Empty(t, a.base.seen())
	require.True(t, strings.HasSuffix(res.stderr, "\n"), res.stderr)
	require.Equal(t, 1, strings.Count(res.stderr, "\n"), "diagnostic must have only its final newline: %q", res.stderr)
	require.Equal(t, 2, strings.Count(res.stderr, safe), "both filename references must be safe: %q", res.stderr)
	require.NotContains(t, res.stderr, file)
	require.Contains(t, res.stderr, "upterm: read SSH key "+safe+": open "+safe+": ")
	require.Contains(t, res.stderr, "no such file or directory")
	unchanged()
}
