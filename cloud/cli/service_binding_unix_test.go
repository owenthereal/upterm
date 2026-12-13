//go:build !windows

package cli

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type bindingServiceSpy struct {
	server *httptest.Server
	calls  atomic.Int64
}

func newBindingServiceSpy(t *testing.T) *bindingServiceSpy {
	t.Helper()
	s := &bindingServiceSpy{}
	s.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"code": protocol.CodeUnavailable, "message": "fixture unavailable"})
	}))
	t.Cleanup(s.server.Close)
	return s
}

func bindingCA(t *testing.T, spies []*bindingServiceSpy) string {
	t.Helper()
	var bundle []byte
	for _, s := range spies {
		pem, err := os.ReadFile(writeCA(t, s.server))
		require.NoError(t, err)
		bundle = append(bundle, pem...)
	}
	path := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(path, bundle, 0o600))
	return path
}

// bindingProtected checks only persistent inputs, not a command's log or
// runtime artifacts. A rejected selection must not change these bytes.
func bindingProtected(t *testing.T, origins []string) func() {
	t.Helper()
	known := filepath.Join(os.Getenv("HOME"), ".ssh", "known_hosts")
	require.NoError(t, os.MkdirAll(filepath.Dir(known), 0o700))
	require.NoError(t, os.WriteFile(known, []byte("# isolated fixture trust\n"), 0o600))
	paths := []string{known, utils.UptermConfigFilePath(), filepath.Join(utils.UptermStateDir(), "cloud", "current")}
	for _, origin := range origins {
		paths = append(paths, loginFile(t, origin))
	}
	type savedFile struct {
		data   []byte
		exists bool
	}
	before := make(map[string]savedFile)
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			before[path] = savedFile{}
			continue
		}
		require.NoError(t, err)
		before[path] = savedFile{data: data, exists: true}
	}
	return func() {
		for path, want := range before {
			got, err := os.ReadFile(path)
			if !want.exists {
				assert.ErrorIs(t, err, os.ErrNotExist, path)
				continue
			}
			assert.NoError(t, err, path)
			assert.Equal(t, want.data, got, path)
		}
		for _, origin := range origins {
			_, err := credential.New(utils.UptermStateDir()).LoadRelayTrust(origin)
			assert.ErrorIs(t, err, credential.ErrNotFound)
		}
	}
}

// refusingProxy listens on loopback, records the host:port of each CONNECT it
// is sent, and answers 502. Its address goes in HTTPS_PROXY.
func refusingProxy(t *testing.T) (address string, targets func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Host)
		mu.Unlock()
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func TestCloudServiceBindingAtTheCommandLine(t *testing.T) {
	commands := []struct {
		name   string
		args   []string
		suffix []string
	}{
		{name: "login", args: []string{"login", "--no-browser"}},
		{name: "logout", args: []string{"logout"}},
		{name: "whoami", args: []string{"whoami"}},
		{name: "host", args: []string{"host", "--as", "work", "--accept", "--detach"}, suffix: []string{"--", "true"}},
		{name: "list all", args: []string{"session", "list", "--all"}},
	}
	for _, command := range commands {
		for _, mode := range []string{"empty environment", "empty environment null", "empty environment mapping", "explicit B", "explicit A", "explicit empty", "explicit empty equals", "config", "remembered", "obsolete variable", "obsolete variable, explicit flag", "obsolete variable, new variable", "obsolete key", "default", "default, not logged in"} {
			t.Run(command.name+"/"+mode, func(t *testing.T) {
				spies := []*bindingServiceSpy{newBindingServiceSpy(t), newBindingServiceSpy(t), newBindingServiceSpy(t)}
				origins := []string{spies[0].server.URL, spies[1].server.URL, spies[2].server.URL}
				byDefault := mode == "default" || mode == "default, not logged in"
				config := serviceConfig(origins[0])
				if mode == "empty environment null" {
					config = serviceConfig("")
				}
				if mode == "empty environment mapping" {
					config = serviceConfig("{not: a scalar}")
				}
				if mode == "remembered" || byDefault {
					config = ""
				}
				if mode == "obsolete key" {
					config = "extensions:\n  cloud:\n    cloud-url: " + origins[0] + "\n"
				}
				isolateCloud(t, config)
				t.Setenv("USERPROFILE", os.Getenv("HOME"))
				logins := make([]credential.Login, len(origins))
				for i, origin := range origins {
					logins[i] = saveTestLogin(t, origin)
				}
				var defaultLogin credential.Login
				if mode == "default" {
					defaultLogin = saveTestLogin(t, defaultLoginServer)
				}
				if !byDefault {
					require.NoError(t, credential.New(utils.UptermStateDir()).SetCurrent(origins[2]))
				}
				check := bindingProtected(t, append(append([]string(nil), origins...), defaultLoginServer))
				defer check()
				proxy, proxied := refusingProxy(t)
				extra := []string{"UPTERMTEST_CA_FILE=" + bindingCA(t, spies), "HTTPS_PROXY=" + proxy}
				if mode == "obsolete key" {
					for _, flag := range [][]string{nil, {"--login-server", origins[1]}} {
						args := append(append(append([]string(nil), command.args...), flag...), command.suffix...)
						stdout, stderr, code := runBuilt(t, trustingBinary(t), extra, args...)
						counts := []int64{spies[0].calls.Load(), spies[1].calls.Load(), spies[2].calls.Load()}
						assert.Equal(t, 1, code, "args=%q stdout=%q stderr=%q calls=%v", args, stdout, stderr, counts)
						assert.Empty(t, stdout, args)
						assert.Contains(t, stderr, `unknown config key "extensions.cloud.cloud-url"`, args)
						assert.Equal(t, []int64{0, 0, 0}, counts, args)
						assert.Empty(t, proxied(), args)
					}
					return
				}
				args := append([]string(nil), command.args...)
				selected := -1
				refusal := errEmptyService.Error()
				switch mode {
				case "empty environment", "empty environment null", "empty environment mapping":
					extra = append(extra, "UPTERM_LOGIN_SERVER=")
				case "explicit B":
					extra = append(extra, "UPTERM_LOGIN_SERVER=")
					args = append(args, "--login-server", origins[1])
					selected = 1
				case "explicit A":
					extra = append(extra, "UPTERM_LOGIN_SERVER=")
					args = append(args, "--login-server", origins[0])
					selected = 0
				case "explicit empty":
					extra = append(extra, "UPTERM_LOGIN_SERVER="+origins[1])
					args = append(args, "--login-server", "")
				case "explicit empty equals":
					extra = append(extra, "UPTERM_LOGIN_SERVER="+origins[1])
					args = append(args, "--login-server=")
				case "config":
					selected = 0
				case "remembered":
					selected = 2
				case "obsolete variable":
					extra = append(extra, "UPTERM_CLOUD_URL="+origins[1])
					refusal = errObsoleteVariable.Error()
				case "obsolete variable, explicit flag":
					extra = append(extra, "UPTERM_CLOUD_URL="+origins[1])
					args = append(args, "--login-server", origins[0])
					refusal = errObsoleteVariable.Error()
				case "obsolete variable, new variable":
					extra = append(extra, "UPTERM_CLOUD_URL="+origins[1], "UPTERM_LOGIN_SERVER="+origins[2])
					selected = 2
				}
				args = append(args, command.suffix...)
				stdout, stderr, code := runBuilt(t, trustingBinary(t), extra, args...)
				counts := []int64{spies[0].calls.Load(), spies[1].calls.Load(), spies[2].calls.Load()}
				assert.Equal(t, 1, code, "stdout=%q stderr=%q calls=%v", stdout, stderr, counts)
				targets := proxied()
				if mode == "default" || mode == "default, not logged in" && command.name == "login" {
					assert.NotEmpty(t, targets)
					for _, target := range targets {
						assert.Equal(t, "cloud.upterm.dev:443", target)
					}
				} else {
					assert.Empty(t, targets)
				}
				if mode == "default, not logged in" && command.name != "login" {
					wantErr := map[string]string{
						"logout":   "upterm: Not logged in to https://cloud.upterm.dev.\n",
						"whoami":   "upterm: Not logged in. Run upterm login.\n",
						"host":     "upterm: Not logged in to https://cloud.upterm.dev. Run upterm login first.\n(see " + utils.UptermLogFilePath() + ")\n",
						"list all": "upterm: Not logged in, so the sessions on your other computers are not listed. Run upterm login.\n",
					}[command.name]
					assert.Empty(t, stdout)
					assert.Equal(t, wantErr, stderr)
					assert.Equal(t, []int64{0, 0, 0}, counts)
					return
				}
				if selected < 0 && !byDefault {
					assert.Contains(t, stderr, refusal, "calls=%v", counts)
					assert.Empty(t, stdout)
					assert.Equal(t, []int64{0, 0, 0}, counts)
					return
				}
				wantCalls := []int64{0, 0, 0}
				origin, login := defaultLoginServer, defaultLogin
				if selected >= 0 {
					wantCalls[selected] = 1
					if command.name == "host" {
						wantCalls[selected] = 3
					}
					origin, login = origins[selected], logins[selected]
				}
				assert.Equal(t, wantCalls, counts)
				assert.NotContains(t, stderr, errEmptyService.Error())
				wantOut := ""
				wantErr := "upterm: Upterm Cloud is temporarily unavailable. Try again later.\n"
				switch command.name {
				case "logout":
					wantErr = "upterm: Upterm Cloud logout is unconfirmed. Your local credential was kept so you can retry.\n"
				case "whoami":
					wantOut = "owner at " + origin + " (expires " + login.CredentialExpiresAt.UTC().Format("2006-01-02") + ")\n"
					wantErr = "upterm: Upterm Cloud could not confirm this login just now.\n"
				case "host":
					wantErr = "upterm: Upterm Cloud start outcome is unknown. No command was launched. Run the host command again; Upterm Cloud will check the address before starting.\n"
					wantErr += "(see " + utils.UptermLogFilePath() + ")\n"
				case "list all":
					wantErr = "upterm: The sessions on your other computers could not be listed: Upterm Cloud is unavailable or refused.\n"
				}
				assert.Equal(t, wantOut, stdout)
				assert.Equal(t, wantErr, stderr)
				whoamiNoSecret(t, stdout, stderr)
			})
		}
	}
}

func TestOrdinaryListIgnoresAnEmptyCloudEnvironment(t *testing.T) {
	s := newBindingServiceSpy(t)
	isolateCloud(t, serviceConfig(s.server.URL))
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	saveTestLogin(t, s.server.URL)
	sessionsLocal(t)
	out, stderr, code := runBuilt(t, trustingBinary(t), []string{"UPTERM_LOGIN_SERVER=", "UPTERMTEST_CA_FILE=" + bindingCA(t, []*bindingServiceSpy{s})}, "session", "list", "-o", "json")
	require.Equal(t, 0, code, stderr)
	require.Empty(t, stderr)
	rows := sessionsRows(t, out)
	require.Len(t, rows, 1)
	require.Equal(t, "local", rows[0]["name"])
	require.Equal(t, int64(0), s.calls.Load())
}
