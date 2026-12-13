//go:build !windows

package cli

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
)

// These exercise login through real terminal descriptors. Only launching the
// operating system browser is replaced, by an executable recording its argv.
func TestLoginBrowser(t *testing.T) {
	for _, tc := range []struct {
		name                               string
		args                               []string
		remote, redirected, fails, running bool
		launcher                           string
		launches                           bool
	}{
		{name: "local terminal", launches: true},
		{name: "launch fails but login completes", fails: true, launches: true},
		{name: "browser keeps running", running: true, launches: true},
		{name: "missing launcher", launcher: "/no/such/upterm-browser", fails: true},
		{name: "malformed launcher", launcher: "'", fails: true},
		{name: "manual flag", args: []string{"--no-browser"}},
		{name: "remote terminal", remote: true},
		{name: "redirected output", redirected: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := isolateCloud(t, "")
			for _, key := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
				t.Setenv(key, "")
			}
			if tc.remote {
				t.Setenv("SSH_CONNECTION", "192.0.2.1 1 192.0.2.2 2")
			}
			capture := filepath.Join(dir, "browser-args")
			opener := filepath.Join(dir, "browser launcher")
			script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CAPTURE_BROWSER_ARGS\"\n"
			if tc.running {
				script += "echo $$ > \"$CAPTURE_BROWSER_PID\"\nexec sleep 30\n"
			}
			if tc.fails {
				script += "echo 'private launcher details' >&2\nexit 1\n"
			}
			require.NoError(t, os.WriteFile(opener, []byte(script), 0o700))
			t.Setenv("CAPTURE_BROWSER_ARGS", capture)
			pidPath := filepath.Join(dir, "browser-pid")
			t.Setenv("CAPTURE_BROWSER_PID", pidPath)
			t.Cleanup(func() {
				if data, err := os.ReadFile(pidPath); err == nil {
					pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
					if err == nil {
						if process, err := os.FindProcess(pid); err == nil {
							_ = process.Kill()
						}
					}
				}
			})
			t.Setenv("BROWSER", "'"+opener+"' --new-window")
			if tc.launcher != "" {
				t.Setenv("BROWSER", tc.launcher)
			}
			api := &fakeCloud{interval: 5, polls: []pollAnswer{approved}}
			srv := serveCloud(t, api)
			master, tty, err := pty.Open()
			require.NoError(t, err)
			defer func() { _ = master.Close() }()
			defer func() { _ = tty.Close() }()
			output := make(chan string, 1)
			go func() {
				reader := bufio.NewReader(master)
				var result strings.Builder
				for {
					line, err := reader.ReadString('\n')
					result.WriteString(strings.ReplaceAll(line, "\r\n", "\n"))
					if err != nil || strings.HasPrefix(line, "Host a session with:") {
						break
					}
				}
				output <- result.String()
			}()
			var stdout, stderr bytes.Buffer
			root := command.RootWith(Extension())
			root.SetIn(tty)
			if tc.redirected {
				root.SetOut(&stdout)
			} else {
				root.SetOut(tty)
			}
			root.SetErr(&stderr)
			root.SetArgs(append([]string{"login", "--login-server", srv.URL}, tc.args...))
			cmd, err := root.ExecuteContextC(context.Background())
			require.Equal(t, 0, command.Exit(cmd, err, &stderr), stderr.String())
			if tc.redirected {
				require.NoError(t, tty.Close())
			}
			terminalOutput := <-output
			if !tc.redirected {
				stdout.WriteString(terminalOutput)
			}
			plainSSH := ""
			if tc.redirected {
				plainSSH = "Plain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run upterm login in a terminal to set it up.\n"
			}
			require.Equal(t, "To log in, open "+srv.URL+"/activate and enter:\n\n    ABCD-2345\n\nLogged in as owner. No SSH key was found on this computer, so none was added: create one with ssh-keygen, then run upterm login again.\n"+plainSSH+"Host a session with:  upterm host --as NAME\n", stdout.String())
			if tc.launches {
				data, err := os.ReadFile(capture)
				require.NoError(t, err, "interactive login did not launch the browser")
				require.Equal(t, "--new-window\n"+srv.URL+"/activate\n", string(data))
			} else {
				_, err := os.Stat(capture)
				require.ErrorIs(t, err, os.ErrNotExist, "manual login launched a browser")
			}
			if tc.running {
				data, err := os.ReadFile(pidPath)
				require.NoError(t, err)
				pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
				require.NoError(t, err)
				require.NoError(t, syscall.Kill(pid, 0), "polling waited for the browser to close")
			}
			if tc.fails {
				require.Equal(t, "Could not open a browser. Open "+srv.URL+"/activate to continue.\n", stderr.String())
			} else {
				require.Empty(t, stderr.String())
			}
			require.NotContains(t, stdout.String()+stderr.String(), testPollSecret)
			_, err = credential.New(utils.UptermStateDir()).Load(srv.URL)
			require.NoError(t, err, "browser behavior prevented saving the login")
		})
	}
}

func TestLoginDoesNotOpenAnUntrustedVerificationPage(t *testing.T) {
	dir := isolateCloud(t, "")
	for _, key := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		t.Setenv(key, "")
	}
	capture := filepath.Join(dir, "browser-args")
	opener := filepath.Join(dir, "browser")
	require.NoError(t, os.WriteFile(opener, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CAPTURE_BROWSER_ARGS\"\n"), 0o700))
	t.Setenv("CAPTURE_BROWSER_ARGS", capture)
	t.Setenv("BROWSER", opener)
	api := &fakeCloud{interval: 5, polls: []pollAnswer{approved}}
	srv := serveCloud(t, api)
	api.origin = "https://untrusted.example"
	master, tty, err := pty.Open()
	require.NoError(t, err)
	defer func() { _ = master.Close() }()
	defer func() { _ = tty.Close() }()
	var stderr bytes.Buffer
	root := command.RootWith(Extension())
	root.SetIn(tty)
	root.SetOut(tty)
	root.SetErr(&stderr)
	root.SetArgs([]string{"login", "--login-server", srv.URL})
	cmd, err := root.ExecuteContextC(context.Background())
	require.Equal(t, 1, command.Exit(cmd, err, &stderr))
	require.Equal(t, "upterm: Upterm Cloud sent a login response upterm can't use.\n", stderr.String())
	_, err = os.Stat(capture)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Equal(t, 0, api.count(pollPath))
}

// The CLI exits when sign-in is not set up, so a real child process is needed
// to prove that no browser is started.
func TestLoginStartsNoBrowserWhenSignInIsNotSetUp(t *testing.T) {
	for _, tc := range []struct {
		name                      string
		args                      []string
		redirected, remote, fails bool
		opens                     bool
	}{
		{name: "local terminal"},
		{name: "browser startup fails", fails: true},
		{name: "manual flag", args: []string{"--no-browser"}},
		{name: "redirected output", redirected: true},
		{name: "SSH terminal", remote: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := isolateCloud(t, "")
			var requests atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if r.Method != http.MethodPost || r.URL.Path != "/v1/logins" {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"code":"local_oauth_unconfigured"}`)
			}))
			defer srv.Close()
			capture, pidPath := filepath.Join(dir, "browser-args"), filepath.Join(dir, "browser-pid")
			opener := filepath.Join(dir, "browser")
			require.NoError(t, os.WriteFile(opener, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CAPTURE_BROWSER_ARGS\"\necho $$ > \"$CAPTURE_BROWSER_PID\"\nexec sleep 30\n"), 0o700))
			t.Cleanup(func() {
				if data, err := os.ReadFile(pidPath); err == nil {
					if pid, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil {
						_ = syscall.Kill(pid, syscall.SIGKILL)
					}
				}
			})
			master, tty, err := pty.Open()
			require.NoError(t, err)
			defer func() { _ = master.Close() }()
			defer func() { _ = tty.Close() }()
			binary := trustingBinary(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, append([]string{"login", "--login-server", srv.URL + "/"}, tc.args...)...)
			browser := opener
			if tc.fails {
				browser = "/no/such/upterm-browser"
			}
			cmd.Env = builtEnv("UPTERMTEST_CA_FILE="+writeCA(t, srv), "BROWSER="+browser, "CAPTURE_BROWSER_ARGS="+capture, "CAPTURE_BROWSER_PID="+pidPath)
			if tc.remote {
				cmd.Env = append(cmd.Env, "SSH_TTY=/dev/pts/1")
			}
			var stderr, stdout bytes.Buffer
			cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, &stderr
			if tc.redirected {
				cmd.Stdout = &stdout
			}
			err = cmd.Run()
			require.Error(t, err)
			require.NoError(t, ctx.Err(), "login waited for the browser to close")
			require.Equal(t, 1, cmd.ProcessState.ExitCode())
			require.Empty(t, stdout.String())
			wantError := "upterm: This service's GitHub sign-in is not set up yet. Open " + srv.URL + "/setup to finish, then run upterm login --login-server " + srv.URL + " again.\n"
			require.Equal(t, wantError, stderr.String())
			require.EqualValues(t, 1, requests.Load(), "unconfigured login issued a poll")
			if !tc.opens {
				require.Never(t, func() bool {
					_, captured := os.Stat(capture)
					_, started := os.Stat(pidPath)
					return captured == nil || started == nil
				}, time.Second, 10*time.Millisecond, "CLI started a browser when sign-in is not set up")
				data, err := os.ReadFile(capture)
				require.ErrorIs(t, err, os.ErrNotExist)
				require.Empty(t, data)
			}
			_, err = os.Stat(capture)
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}
