//go:build !windows

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/host/sessiondir"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
)

const (
	testAccountID  = "11111111-1111-4111-8111-111111111111"
	testLoginID    = "66666666-6666-4666-8666-666666666666"
	testPollSecret = "utc1_sentinel-poll-secret"
	testCloudURL   = "https://cloud.test"
	pollPath       = "/v1/logins/poll"
	unconfirmed    = "upterm: Upterm Cloud logout is unconfirmed. Your local credential was kept so you can retry.\n"
)

func TestMain(m *testing.M) {
	// Nothing of the environment the tests run in reaches upterm: each test
	// gives it what it needs.
	for _, kv := range os.Environ() {
		if name, _, _ := strings.Cut(kv, "="); strings.HasPrefix(name, "UPTERM_") || name == "DEBUG" {
			_ = os.Unsetenv(name)
		}
	}
	// Before any test gives HOME a directory of its own: the go command finds
	// its build and module caches from there.
	builds.env = os.Environ()
	code := m.Run()
	builds.mu.Lock()
	if builds.dir != "" {
		_ = os.RemoveAll(builds.dir)
	}
	builds.mu.Unlock()
	os.Exit(code)
}

// isolateCloud gives the test, and every upterm it runs, state, runtime and
// config directories and a home of their own, short enough for a session's
// sockets, with config as the config file, and no Upterm Cloud service from
// the environment. It returns the directory that holds them.
func isolateCloud(t *testing.T, config string) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "uc")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	home := filepath.Join(dir, "home")
	require.NoError(t, os.Mkdir(home, 0o700))
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("XDG_RUNTIME_DIR", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	for _, name := range []string{"UPTERM_LOGIN_SERVER", "UPTERM_CLOUD_URL", "DEBUG", "SSH_AUTH_SOCK"} {
		t.Setenv(name, "")
		require.NoError(t, os.Unsetenv(name))
	}
	withConfig(t, config)
	require.NoError(t, os.Mkdir(filepath.Join(dir, "race"), 0o700))
	// After the sessions the test started have been stopped, which their
	// cleanups, registered later, do first.
	t.Cleanup(func() { requireNoRace(t, dir) })
	return dir
}

// raceReports is where a race-built upterm run in builtEnv reports the data
// races it finds, one file per process, the session's daemon included: the
// prefix GORACE's log_path names, under the directory isolateCloud made.
func raceReports() string { return filepath.Join(os.Getenv("XDG_STATE_HOME"), "race", "report") }

// requireNoRace fails the test if a built upterm run in dir's environment
// reported a data race, in a race report or in upterm's log.
func requireNoRace(t *testing.T, dir string) {
	t.Helper()
	reports, err := filepath.Glob(filepath.Join(dir, "race", "report.*"))
	require.NoError(t, err)
	for _, path := range append(reports, filepath.Join(dir, "upterm", "upterm.log")) {
		if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), "DATA RACE") {
			t.Errorf("an upterm the test ran raced (%s):\n%s", filepath.Base(path), b)
		}
	}
}

// withConfig makes config the config file, or leaves none when it is empty.
func withConfig(t *testing.T, config string) {
	t.Helper()
	path := utils.UptermConfigFilePath()
	if config == "" {
		require.NoError(t, os.RemoveAll(path))
		return
	}
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
}

func useCloudTransport(t *testing.T, rt http.RoundTripper) {
	t.Helper()
	orig := cloudTransport
	cloudTransport = rt
	t.Cleanup(func() { cloudTransport = orig })
}

type cliResult struct {
	stdout, stderr string
	code           int
}

// startCLI runs the upterm command line, composed with ext, in this process,
// with args, on in-memory stdout and stderr, as main runs it. A synctest
// bubble can run it: a goroutine reading a pipe is never durably blocked,
// but one writing a buffer is never blocked at all. The run is canceled when
// the test ends, so a failed assertion leaves no goroutine behind to turn
// the failure into a bubble deadlock.
func startCLIWith(t *testing.T, ext *command.Extension, args ...string) <-chan cliResult {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan cliResult, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		root := command.RootWith(ext)
		root.SetArgs(args)
		root.SetOut(&stdout)
		root.SetErr(&stderr)
		cmd, err := root.ExecuteContextC(ctx)
		code := command.Exit(cmd, err, &stderr)
		done <- cliResult{stdout.String(), stderr.String(), code}
	}()
	return done
}

// startCLI is startCLIWith the Cloud command line.
func startCLI(t *testing.T, args ...string) <-chan cliResult {
	return startCLIWith(t, Extension(), args...)
}

// runCLI runs the Cloud command line in this process to its end.
func runCLI(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	res := <-startCLI(t, args...)
	return res.stdout, res.stderr, res.code
}

func saveTestLogin(t *testing.T, origin string) credential.Login {
	t.Helper()
	p := credential.Login{Version: 1, ServiceURL: origin, AccountID: testAccountID, Username: "owner", LoginID: testLoginID, Credential: testPollSecret, CredentialExpiresAt: time.Now().Add(24 * time.Hour).UTC()}
	require.NoError(t, credential.New(utils.UptermStateDir()).Save(origin, p))
	return p
}

func loginFile(t *testing.T, origin string) string {
	t.Helper()
	path, err := credential.New(utils.UptermStateDir()).Path(origin)
	require.NoError(t, err)
	return path
}

// claimSession claims the session name here, as a host starting does.
func claimSession(t *testing.T, name string) *sessiondir.Dir {
	t.Helper()
	dir, err := sessiondir.Claim(context.Background(), sessiondir.ClaimOptions{RuntimeRoot: utils.UptermRuntimeDir(), StateRoot: utils.UptermStateDir(), Name: name})
	require.NoError(t, err)
	return dir
}

// releaseAtEnd releases dir when the test ends.
func releaseAtEnd(t *testing.T, dir *sessiondir.Dir) {
	t.Cleanup(func() { _ = dir.Release(context.Background()) })
}

// builds is the commands the tests built, by package, in a directory of
// their own, and the environment they are built in: the one go test ran the
// package in, whose caches are the ones go test itself used.
var builds struct {
	mu   sync.Mutex
	dir  string
	bins map[string]string
	env  []string
}

// built is the command at pkg, built once with this test's own toolchain and
// module settings, and with CGO_ENABLED=0; with the race detector when this
// test binary has it.
func built(t *testing.T, pkg string) string {
	t.Helper()
	builds.mu.Lock()
	defer builds.mu.Unlock()
	if bin, ok := builds.bins[pkg]; ok {
		return bin
	}
	if builds.dir == "" {
		dir, err := os.MkdirTemp("", "cli-bin")
		require.NoError(t, err)
		builds.dir, builds.bins = dir, map[string]string{}
	}
	bin := filepath.Join(builds.dir, fmt.Sprintf("upterm-%d", len(builds.bins)))
	args, cgo := []string{"build", "-o", bin}, "CGO_ENABLED=0"
	if raceBuild {
		// A race-built test races its upterm too, the session's daemon
		// included. Only on macOS does the race detector run without cgo.
		args = append(args, "-race")
		if runtime.GOOS != "darwin" {
			args, cgo = append(args, "-tags", "netgo,osusergo"), "CGO_ENABLED=1"
		}
	}
	cmd := exec.Command("go", append(args, pkg)...)
	cmd.Env = append(slices.Clip(builds.env), cgo)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "go build %s: %s", pkg, out)
	builds.bins[pkg] = bin
	return bin
}

// uptermBinary is the built cmd/upterm, upterm composed with the Upterm Cloud
// command line.
func uptermBinary(t *testing.T) string {
	return built(t, "github.com/owenthereal/upterm/cmd/upterm")
}

// trustingBinary is cmd/upterm's main built to trust, as well, the certificate
// authority UPTERMTEST_CA_FILE names, for a test whose Upterm Cloud service is
// served on loopback.
func trustingBinary(t *testing.T) string {
	return built(t, "github.com/owenthereal/upterm/cloud/cli/internal/uptermtest")
}

// builtEnv is the environment a built upterm runs in: the home and the
// directories isolateCloud gave the test, where the race detector reports
// to, and extra.
func builtEnv(extra ...string) []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "USER=" + os.Getenv("USER"), "LOGNAME=" + os.Getenv("USER"), "SHELL=/bin/sh"}
	for _, name := range []string{"HOME", "XDG_STATE_HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME"} {
		env = append(env, name+"="+os.Getenv(name))
	}
	if raceBuild {
		env = append(env, "GORACE=log_path="+raceReports())
	}
	return append(env, extra...)
}

// runBuilt runs the built upterm bin with args, in builtEnv(extra...), to its
// end.
func runBuilt(t *testing.T, bin string, extra []string, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = builtEnv(extra...)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	default:
		t.Fatalf("upterm %s: %v", strings.Join(args, " "), err)
	}
	return out.String(), errOut.String(), code
}
