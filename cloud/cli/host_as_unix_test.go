//go:build !windows

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/host/sessiondir"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func TestCloudSessionIsNamedAfterItsAddress(t *testing.T) {
	for _, name := range []string{"work", "other"} {
		t.Run(name, func(t *testing.T) {
			f := startCloudService(t)
			cloudHostEnv(t, f)
			args := []string{"host", "--as", "work", "--login-server", f.origin, "--detach", "--accept"}
			if name == "other" {
				args = append(args, "--name", name)
			}
			_, stderr, code := f.upterm(t, append(args, "--", "cat")...)
			require.Equal(t, 0, code, stderr)
			stopAtEnd(t, name)
			awaitRecord(t, name, "is ready", runningAs(sessiondir.StatusReady))

			stdout, stderr, code := f.upterm(t, "session", "list", "-o", "json")
			require.Equal(t, 0, code, stderr)
			var listed []struct{ Name string }
			require.NoError(t, json.Unmarshal([]byte(stdout), &listed))
			require.Equal(t, []struct{ Name string }{{name}}, listed)
			stdout, stderr, code = f.upterm(t, "session", "info", name, "-o", "json")
			require.Equal(t, 0, code, stderr)
			var info struct{ Name, Host string }
			require.NoError(t, json.Unmarshal([]byte(stdout), &info))
			require.Equal(t, name, info.Name)
			require.Equal(t, fmt.Sprintf("ssh://127.0.0.1:%d", f.port), info.Host)

			if name == "work" {
				stdout, stderr, code = f.upterm(t, append(args, "--", "true")...)
				require.Equal(t, 1, code)
				require.Empty(t, stdout)
				require.Equal(t, "upterm: a running session is already named work; attach with upterm attach work, or pick another --name\n", stderr)
				starts, _ := f.sent()
				require.Len(t, starts, 1, "a duplicate name must be refused before an Upterm Cloud request")
			}

			attached := attachNamedCloudSession(t, name)
			t.Cleanup(func() {
				if !t.Failed() {
					return
				}
				t.Logf("final attach PTY output: %q", attached.out.String())
				select {
				case code := <-attached.done:
					t.Logf("uncollected attach exit status: %d", code)
				default:
					t.Log("no uncollected attach exit status")
				}
			})
			var attachment struct {
				CountsKnown             bool
				ClientCount, GuestCount int
			}
			var decodeErr error
			deadline := time.Now().Add(30 * time.Second)
			for {
				stdout, stderr, code = f.upterm(t, "session", "info", name, "-o", "json")
				decodeErr = json.Unmarshal([]byte(stdout), &attachment)
				if code == 0 && decodeErr == nil && attachment.CountsKnown && attachment.ClientCount == 1 && attachment.GuestCount == 0 {
					break
				}
				if !time.Now().Before(deadline) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			require.Equal(t, 0, code, "last attachment lookup: stdout %q stderr %q", stdout, stderr)
			require.NoError(t, decodeErr, "last attachment lookup: %s", stdout)
			require.True(t, attachment.CountsKnown, "last attachment lookup: %s", stdout)
			require.Equal(t, 1, attachment.ClientCount, "last attachment lookup: %s", stdout)
			require.Zero(t, attachment.GuestCount, "last attachment lookup: %s", stdout)
			attached.typeIn(t, "attached-by-name\r")
			require.Eventually(t, func() bool { return strings.Count(attached.output(), "attached-by-name") >= 2 }, 30*time.Second, 20*time.Millisecond, "the hosted cat never echoed the attached terminal input: %s", attached.output())
			attached.typeIn(t, "\r~.")
			require.Equal(t, 0, attached.awaitExit(t), attached.output())
			_, stderr, code = f.upterm(t, "session", "stop", name)
			require.Equal(t, 0, code, stderr)
			f.awaitExit(t)
		})
	}
}

func attachNamedCloudSession(t *testing.T, name string) *foreground {
	t.Helper()
	cmd := exec.Command(uptermBinary(t), "attach", name)
	cmd.Env = builtEnv("TERM=xterm")
	return startForeground(t, cmd)
}

func TestAnonymousSessionSettingsDoNotBlockCloudMode(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "authorized_keys")
	require.NoError(t, os.WriteFile(keyFile, ssh.MarshalAuthorizedKey(newSigner().PublicKey()), 0o600))
	badKeyFile := filepath.Join(t.TempDir(), "bad_keys")
	require.NoError(t, os.WriteFile(badKeyFile, []byte("not a public key\n"), 0o600))
	for _, tc := range []struct {
		name, config, source string
		env                  []string
	}{
		{name: "from the environment", env: []string{"UPTERM_SERVER=ssh://relay.example"}, source: "UPTERM_SERVER"},
		{name: "from an empty variable", env: []string{"UPTERM_AUTHORIZED_USER="}, source: "UPTERM_AUTHORIZED_USER"},
		{name: "from the config file", config: "known-hosts: /dev/null\n", source: "the known-hosts key in CONFIG"},
		{name: "from the environment and the config file", env: []string{"UPTERM_PROXY=http://127.0.0.1:1"}, config: "proxy: http://127.0.0.1:2\n", source: "UPTERM_PROXY"},
		{name: "server in config", config: "server: ssh://selfhosted.example\n", source: "the server key in CONFIG"},
		{name: "readable keys", config: "authorized-keys: " + keyFile + "\n", source: "the authorized-keys key in CONFIG"},
		{name: "missing keys", config: "authorized-keys: " + filepath.Join(t.TempDir(), "missing") + "\n", source: "the authorized-keys key in CONFIG"},
		{name: "malformed keys", config: "authorized-keys: " + badKeyFile + "\n", source: "the authorized-keys key in CONFIG"},
		{name: "unknown provider", config: "authorized-user: nosuchscheme:alice\n", source: "the authorized-user key in CONFIG"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startCloudService(t)
			isolateCloud(t, tc.config)
			saveTestLogin(t, f.origin)
			env := append([]string{"UPTERMTEST_CA_FILE=" + f.caFile}, tc.env...)
			stdout, stderr, code := runBuilt(t, trustingBinary(t), env, "host", "--as", "work", "--login-server", f.origin, "--detach", "--accept", "-o", "json", "--", "true")
			require.Equal(t, 0, code, stderr)
			require.Equal(t, "upterm: ignoring "+strings.ReplaceAll(tc.source, "CONFIG", utils.UptermConfigFilePath())+": this session is hosted with your Upterm account (--as)\n", stderr)
			f.awaitExit(t)
			var info struct{ Host string }
			require.NoError(t, json.Unmarshal([]byte(stdout), &info))
			require.Equal(t, fmt.Sprintf("ssh://127.0.0.1:%d", f.port), info.Host)
			starts, _ := f.sent()
			require.Len(t, starts, 1)
			registrations, _ := f.policy.seen()
			require.Len(t, registrations, 1, "the run must reach the fixture's relay")
		})
	}
	for _, tc := range []struct {
		name, config, flag string
		args               []string
	}{
		{name: "flag over config", config: "server: ssh://selfhosted.example\n", flag: "--server", args: []string{"--server", "ssh://relay.example"}},
		{name: "unknown provider on command line", flag: "--authorized-user", args: []string{"--authorized-user", "nosuchscheme:alice"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := startCloudService(t)
			isolateCloud(t, tc.config)
			args := append([]string{"host", "--as", "work", "--login-server", f.origin, "--accept"}, tc.args...)
			stdout, stderr, code := f.upterm(t, append(args, "--", "true")...)
			require.Equal(t, 1, code)
			require.Empty(t, stdout)
			require.Equal(t, "upterm: Hosting with your Upterm account (--as) cannot be combined with "+tc.flag+".\nRun without --as to use that option.\n", stderr)
			starts, _ := f.sent()
			require.Empty(t, starts)
		})
	}
}

func TestAnEmptyAsIsRefused(t *testing.T) {
	for _, args := range [][]string{{"--as", ""}, {"--as="}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			f := startCloudService(t)
			cloudHostEnv(t, f)
			stdout, stderr, code := f.upterm(t, append(append([]string{"host"}, args...), "--accept", "--", "true")...)
			require.Equal(t, 1, code)
			require.Empty(t, stdout)
			require.Equal(t, "upterm: invalid --as: a name is required\n", stderr)
			_, err := os.Stat(sessiondir.ResultsRoot(utils.UptermStateDir()))
			require.ErrorIs(t, err, os.ErrNotExist, "no session record may be created")
			starts, _ := f.sent()
			require.Empty(t, starts)
		})
	}
}

func TestCloudHostPreparation(t *testing.T) {
	isolateCloud(t, "")
	opts := command.HostOptions{
		Extension: map[string]command.FlagValue{
			"as":           {Value: "Work", Source: command.SourceCommandLine},
			"login-server": {Value: "https://CLOUD.example:443", Source: command.SourceCommandLine},
		},
		Flags: map[string]command.FlagValue{
			"server":          {Value: "ssh://relay.example", Source: command.SourceEnv},
			"authorized-user": {Value: "nosuchscheme:alice", Source: command.SourceConfig},
			"proxy":           {Value: "bad", Source: command.SourceConfig},
		},
	}
	p, err := prepare(context.Background(), opts)
	require.NoError(t, err)
	require.True(t, p.Delegated)
	require.Equal(t, "work", p.DefaultName)
	require.Equal(t, []byte("https://cloud.example"), p.Payload)
	require.Equal(t, []string{
		"ignoring UPTERM_SERVER: this session is hosted with your Upterm account (--as)",
		"ignoring the proxy key in " + utils.UptermConfigFilePath() + ": this session is hosted with your Upterm account (--as)",
		"ignoring the authorized-user key in " + utils.UptermConfigFilePath() + ": this session is hosted with your Upterm account (--as)",
	}, p.Notices)
}

func TestCloudAsNamePreparation(t *testing.T) {
	isolateCloud(t, "")
	for _, name := range []string{"Work", ""} {
		t.Run(name, func(t *testing.T) {
			p, err := prepare(context.Background(), command.HostOptions{Extension: map[string]command.FlagValue{
				"as":           {Value: name, Source: command.SourceCommandLine},
				"login-server": {Value: testCloudURL, Source: command.SourceCommandLine},
			}})
			if name == "" {
				require.EqualError(t, err, "invalid --as: a name is required")
				require.False(t, p.Delegated)
				return
			}
			require.NoError(t, err)
			require.True(t, p.Delegated)
			require.Equal(t, "work", p.DefaultName)
			require.Equal(t, []byte(testCloudURL), p.Payload)
		})
	}
}

func TestAsRefusesWhatIsNotAName(t *testing.T) {
	isolateCloud(t, "")
	const want = `invalid --as: give a name of up to 63 letters, digits, ".", "_" or "-", starting with a letter or digit and not ending in ".", such as --as work. Your username is added for you; leave it out.`
	for _, name := range []string{"octo+work", "no/such", "a\x1b[31m", "trailing.", "-lead", strings.Repeat("a", 64)} {
		t.Run(name, func(t *testing.T) {
			p, err := prepare(context.Background(), command.HostOptions{Extension: map[string]command.FlagValue{
				"as":           {Value: name, Source: command.SourceCommandLine},
				"login-server": {Value: testCloudURL, Source: command.SourceCommandLine},
			}})
			require.EqualError(t, err, want)
			require.False(t, p.Delegated)
			_, err = newBroker(context.Background(), command.Handoff{Payload: []byte(testCloudURL), Options: command.HostOptions{Extension: map[string]command.FlagValue{"as": {Value: name, Source: command.SourceCommandLine}}}})
			require.EqualError(t, err, want)
		})
	}
	p, err := prepare(context.Background(), command.HostOptions{Extension: map[string]command.FlagValue{
		"as":           {Value: strings.Repeat("A", 63), Source: command.SourceCommandLine},
		"login-server": {Value: testCloudURL, Source: command.SourceCommandLine},
	}})
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("a", 63), p.DefaultName)
}

func TestCloudBrokerUsesPreparedService(t *testing.T) {
	isolateCloud(t, "")
	saveTestLogin(t, testCloudURL)
	a := &startAPI{answers: []startAnswer{{status: http.StatusCreated}}, deadline: time.Now().Add(time.Minute)}
	useCloudTransport(t, a)
	b, err := newBroker(context.Background(), command.Handoff{
		Payload: []byte(testCloudURL),
		Options: command.HostOptions{Extension: map[string]command.FlagValue{
			"as":           {Value: "work", Source: command.SourceCommandLine},
			"login-server": {Value: "https://unused.example", Source: command.SourceCommandLine},
		}},
	})
	require.NoError(t, err)
	p, err := b.Place(context.Background(), testCloudRun(t))
	require.NoError(t, err)
	p.Published()
	require.Equal(t, testCloudURL, p.Association.Service)
	requests, _ := a.seen()
	require.Len(t, requests, 1)
	require.Equal(t, testCloudURL, "https://"+requests[0].URL.Host)
}
