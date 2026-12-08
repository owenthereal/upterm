//go:build !windows

package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/hostkeys"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/term"
)

func TestALineWriteThatFailsNeverLowersTheFloor(t *testing.T) {
	e := relayHome(t)
	old, key := relayPublic(t), relayPublic(t)
	m := relayManifest(t, 6, old)
	r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, m, true)
	require.Empty(t, r.warnings)
	relaySaved(t, e, relayTestOrigin, m)
	before := relayBytes(relayTestOrigin, m, old)
	require.Equal(t, before, relayRead(t, e.file))
	require.NoError(t, os.Chmod(filepath.Dir(e.file), 0500))
	t.Cleanup(func() { require.NoError(t, os.Chmod(filepath.Dir(e.file), 0700)) })
	next := relayManifest(t, 7, key)
	r = applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, next, false)
	require.Empty(t, r.said)
	require.Len(t, r.warnings, 1)
	require.True(t, strings.HasPrefix(r.warnings[0], "Could not update "+e.file+": "), r.warnings)
	require.True(t, strings.HasSuffix(r.warnings[0], ". Plain ssh may ask about the relay's host key."), r.warnings)
	require.Contains(t, r.warnings[0], "permission denied")
	relaySaved(t, e, relayTestOrigin, next)
	require.Equal(t, before, relayRead(t, e.file))
	r = applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, m, false)
	require.Equal(t, []string{relayOlder(relayTestOrigin)}, r.warnings)
	require.Equal(t, before, relayRead(t, e.file))
	relaySaved(t, e, relayTestOrigin, next)
	require.NoError(t, os.Chmod(filepath.Dir(e.file), 0700))
	r = applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, next, false)
	relayNoReport(t, r)
	relaySaved(t, e, relayTestOrigin, next)
	require.Equal(t, relayBytes(relayTestOrigin, next, key), relayRead(t, e.file))
}

func TestASaveFailureLeavesTheRelayFileUntouched(t *testing.T) {
	e := relayHome(t)
	key := relayPublic(t)
	m := relayManifest(t, 6, key)
	require.NoError(t, e.store.SaveRelayTrust(relayTestOrigin, relayRecord(relayTestOrigin, m)))
	relaySeed(t, e, relayTestOrigin, m, key)
	dir := filepath.Join(e.root, "cloud", "relays")
	require.NoError(t, os.Chmod(dir, 0500))
	t.Cleanup(func() { require.NoError(t, os.Chmod(dir, 0700)) })
	relaySaved(t, e, relayTestOrigin, m)
	before := relayRead(t, e.file)
	next := relayManifest(t, 7, relayPublic(t))
	r := applyRelayKeys(context.Background(), e.store, e.file, relayTestOrigin, next, false)
	require.Empty(t, r.said)
	require.Len(t, r.warnings, 1)
	require.True(t, strings.HasPrefix(r.warnings[0], "Could not update "+e.file+": "), r.warnings)
	require.True(t, strings.HasSuffix(r.warnings[0], ". Plain ssh may ask about the relay's host key."), r.warnings)
	require.Contains(t, r.warnings[0], "permission denied")
	relaySaved(t, e, relayTestOrigin, m)
	require.Equal(t, before, relayRead(t, e.file))
}

func relayLoginServer(t *testing.T) (*httptest.Server, *fakeCloud, *relayAPI) {
	t.Helper()
	base := &fakeCloud{interval: 5, polls: []pollAnswer{approved}}
	api := &relayAPI{manifest: relayManifest(t, 2, relayPublic(t))}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == protocol.RelayKeysPath {
			api.serve(w, r)
			return
		}
		base.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	base.mu.Lock()
	base.origin = srv.URL
	base.mu.Unlock()
	return srv, base, api
}
func TestLoginWithNoTerminalSetsUpNothing(t *testing.T) {
	isolateCloud(t, "")
	srv, base, api := relayLoginServer(t)
	stdout, stderr, code := runBuilt(t, trustingBinary(t), []string{"UPTERMTEST_CA_FILE=" + writeCA(t, srv)}, "login", "--no-browser", "--cloud-url", srv.URL)
	require.Equal(t, 0, code, stderr)
	require.Empty(t, stderr)
	require.Contains(t, stdout, "\n"+relayNoTerminal+"\nHost a session with:  upterm host --as NAME\n")
	require.Zero(t, api.calls.Load())
	require.Len(t, base.seen(), 2)
	_, err := credential.New(utils.UptermStateDir()).Load(srv.URL)
	require.NoError(t, err)
	_, err = credential.New(utils.UptermStateDir()).LoadRelayTrust(srv.URL)
	require.ErrorIs(t, err, credential.ErrNotFound)
	_, err = os.Stat(filepath.Join(os.Getenv("HOME"), ".ssh"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestTheRelayQuestionTakesOnlyYes(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		yes, closed bool
	}{{"y", "y", true, false}, {"uppercase y", "Y", true, false}, {"no", "n", false, false}, {"enter", "\r", false, false}, {"other key", "x", false, false}, {"EOF", "\x04", false, false}, {"terminal closed", "", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			isolateCloud(t, "")
			srv, base, api := relayLoginServer(t)
			cmd := exec.Command(trustingBinary(t), "login", "--no-browser", "--cloud-url", srv.URL)
			cmd.Env = builtEnv("UPTERMTEST_CA_FILE="+writeCA(t, srv), "TERM=xterm")
			var output string
			if tc.closed {
				inputMaster, inputSlave, err := pty.Open()
				require.NoError(t, err)
				outputMaster, outputSlave, err := pty.Open()
				require.NoError(t, err)
				defer func() {
					_ = inputMaster.Close()
					_ = inputSlave.Close()
					_ = outputMaster.Close()
					_ = outputSlave.Close()
				}()
				out := &lockedBuffer{}
				cmd.Stdin = inputSlave
				cmd.Stdout = outputSlave
				cmd.Stderr = outputSlave
				require.NoError(t, cmd.Start())
				require.NoError(t, inputSlave.Close())
				require.NoError(t, outputSlave.Close())
				done := make(chan int, 1)
				copied := make(chan struct{})
				go func() { defer close(copied); _, _ = io.Copy(out, outputMaster) }()
				go func() { _ = cmd.Wait(); done <- cmd.ProcessState.ExitCode() }()
				t.Cleanup(func() { _ = cmd.Process.Kill(); _ = inputMaster.Close(); _ = outputMaster.Close(); <-copied })
				require.Eventually(t, func() bool { return strings.Contains(out.String(), "[y/N]") }, 15*time.Second, 20*time.Millisecond, "relay question did not appear: %s", out.String())
				require.NoError(t, inputMaster.Close())
				select {
				case code := <-done:
					require.Equal(t, 0, code, out.String())
				case <-time.After(10 * time.Second):
					t.Fatal("login did not finish after input terminal closed")
				}
				<-copied
				output = strings.ReplaceAll(out.String(), "\r", "")
			} else {
				fg := startOwning(t, cmd)
				fg.awaitKeyRead(t)
				fg.typeIn(t, tc.input)
				require.Equal(t, 0, fg.awaitExit(t), fg.output())
				fg.awaitShows(t, "Host a session with:")
				output = fg.output()
			}
			require.NotContains(t, output, relayNoTerminal)
			require.EqualValues(t, 1, api.calls.Load())
			require.Len(t, base.seen(), 2)
			store := credential.New(utils.UptermStateDir())
			_, err := store.Load(srv.URL)
			require.NoError(t, err)
			file, err := hostkeys.UserFile()
			require.NoError(t, err)
			if tc.yes {
				require.Contains(t, output, relayAdded(file, api.manifest.Relay.Host))
				trust, err := store.LoadRelayTrust(srv.URL)
				require.NoError(t, err)
				require.Equal(t, relayRecord(srv.URL, api.manifest), trust)
				key, err := ssh.ParsePublicKey(api.manifest.HostKeys[0])
				require.NoError(t, err)
				require.Equal(t, relayBytes(srv.URL, api.manifest, key), relayRead(t, file))
			} else {
				require.Contains(t, output, "Nothing was added. Run upterm login again to be asked again.")
				_, err := store.LoadRelayTrust(srv.URL)
				require.ErrorIs(t, err, credential.ErrNotFound)
				_, err = os.Stat(file)
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

// relayShellEnv, when set, makes this test binary TestRelayStandInShell.
const relayShellEnv = "RELAYTEST_STAND_IN_SHELL"

// relayShellCommand is what the stand-in shell runs.
type relayShellCommand struct{ Args, Env []string }

// TestRelayStandInShell stands in for an interactive shell: it leads the
// session of the terminal on its stdin, runs a command on that terminal in a
// process group of its own, in the terminal's foreground, reports the command's wait
// status on file 3, and goes on leading the session until file 4 closes.
// Outliving the command keeps the terminal, and its modes, for the test to
// read: on macOS a session leader's exit revokes its terminal, and a terminal
// opened again starts from the default modes.
func TestRelayStandInShell(t *testing.T) {
	spec := os.Getenv(relayShellEnv)
	if spec == "" {
		t.Skip("run by startOwning, as the leader of a session of its own")
	}
	var c relayShellCommand
	require.NoError(t, json.Unmarshal([]byte(spec), &c))
	cmd := exec.Command(c.Args[0], c.Args[1:]...)
	cmd.Env = c.Env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdin, os.Stdin
	cmd.SysProcAttr = &syscall.SysProcAttr{Foreground: true, Ctty: 0}
	// The command gets neither of the stand-in's own files, so the test's
	// wait for the report can't hang on a command that outlives the stand-in.
	syscall.CloseOnExec(3)
	syscall.CloseOnExec(4)
	// Exec resets a handled signal to its default action but keeps an ignored
	// one ignored: handling these keeps an ignore go test inherited (from
	// `trap '' INT`, or a non-interactive shell's &) out of the command.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGINT, syscall.SIGHUP)
	report := os.NewFile(3, "report")
	if err := cmd.Start(); err != nil {
		_, _ = fmt.Fprint(report, err)
		os.Exit(1)
	}
	_ = cmd.Wait()
	_, _ = fmt.Fprint(report, uint32(cmd.ProcessState.Sys().(syscall.WaitStatus)))
	_ = report.Close()
	_, _ = io.Copy(io.Discard, os.NewFile(4, "hold"))
	os.Exit(0)
}

// onTerminal is the built upterm on a terminal whose far end the test keeps
// open, so that the terminal's modes, and what is left unread in it, can be
// checked once upterm has exited.
type onTerminal struct {
	*foreground
	tty   *os.File
	modes *term.State
	// status is upterm's wait status, set before its exit code is sent.
	status syscall.WaitStatus
}

// startOwning starts cmd on a new terminal as an interactive shell would: in
// the terminal's foreground, in a process group of its own. A stand-in shell
// leads the terminal's session and outlives cmd.
func startOwning(t *testing.T, cmd *exec.Cmd) *onTerminal {
	t.Helper()
	ptmx, tty, err := pty.Open()
	require.NoError(t, err)
	require.NoError(t, pty.Setsize(ptmx, &pty.Winsize{Rows: 40, Cols: 200}))
	modes, err := term.GetState(int(tty.Fd()))
	require.NoError(t, err)
	spec, err := json.Marshal(relayShellCommand{Args: append([]string{cmd.Path}, cmd.Args[1:]...), Env: cmd.Env})
	require.NoError(t, err)
	shell := exec.Command(os.Args[0], "-test.run=^TestRelayStandInShell$", "-test.count=1")
	shell.Env = []string{relayShellEnv + "=" + string(spec)}
	reportR, reportW, err := os.Pipe()
	require.NoError(t, err)
	holdR, holdW, err := os.Pipe()
	require.NoError(t, err)
	shell.ExtraFiles = []*os.File{reportW, holdR}
	// Only stdin: the stand-in itself writes nothing to the terminal.
	shell.Stdin = tty
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	require.NoError(t, shell.Start())
	_ = reportW.Close()
	_ = holdR.Close()

	o := &onTerminal{foreground: &foreground{pty: ptmx, out: &lockedBuffer{}, done: make(chan int, 1)}, tty: tty, modes: modes}
	copied := make(chan struct{})
	go func() { defer close(copied); _, _ = io.Copy(o.out, ptmx) }()
	reported := make(chan struct{})
	go func() {
		defer close(reported)
		b, _ := io.ReadAll(reportR)
		_ = reportR.Close()
		n, err := strconv.ParseUint(string(b), 10, 32)
		if err != nil {
			_, _ = fmt.Fprintf(o.out, "\nthe stand-in shell reported %q\n", b)
			o.done <- -2
			return
		}
		o.status = syscall.WaitStatus(n)
		o.done <- o.status.ExitStatus()
	}()
	t.Cleanup(func() {
		_ = holdW.Close()
		_ = shell.Process.Kill()
		_ = shell.Wait()
		<-reported
		_ = tty.Close()
		_ = ptmx.Close()
		<-copied
	})
	return o
}

// startNotOwning starts cmd on a new terminal that is not its controlling
// terminal, so that it is in no terminal's foreground.
func startNotOwning(t *testing.T, cmd *exec.Cmd) *onTerminal {
	t.Helper()
	ptmx, tty, err := pty.Open()
	require.NoError(t, err)
	require.NoError(t, pty.Setsize(ptmx, &pty.Winsize{Rows: 40, Cols: 200}))
	modes, err := term.GetState(int(tty.Fd()))
	require.NoError(t, err)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
	require.NoError(t, cmd.Start())
	o := &onTerminal{foreground: &foreground{pty: ptmx, out: &lockedBuffer{}, done: make(chan int, 1)}, tty: tty, modes: modes}
	copied := make(chan struct{})
	go func() { defer close(copied); _, _ = io.Copy(o.out, ptmx) }()
	go func() {
		_ = cmd.Wait()
		o.status = cmd.ProcessState.Sys().(syscall.WaitStatus)
		o.done <- cmd.ProcessState.ExitCode()
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = tty.Close()
		_ = ptmx.Close()
		<-copied
	})
	return o
}

// awaitKeyRead waits for the relay question, and then for upterm to put the
// terminal in raw mode to read the answer: a key typed before then may be
// dropped with whatever else was typed ahead.
func (o *onTerminal) awaitKeyRead(t *testing.T) {
	t.Helper()
	o.awaitShows(t, "[y/N] ")
	require.Eventually(t, func() bool {
		now, err := term.GetState(int(o.tty.Fd()))
		return err == nil && !reflect.DeepEqual(now, o.modes)
	}, 30*time.Second, 5*time.Millisecond, "upterm never put the terminal in raw mode:\n%s", o.output())
}

// requireModesAsBefore checks that the terminal's modes are what they were
// before upterm started.
func (o *onTerminal) requireModesAsBefore(t *testing.T) {
	t.Helper()
	now, err := term.GetState(int(o.tty.Fd()))
	require.NoError(t, err)
	require.Equal(t, o.modes, now, "upterm left the terminal's modes changed")
}

// requireNothingAdded checks that login saved the login and nothing of the
// relay's.
func requireNothingAdded(t *testing.T, origin string) {
	t.Helper()
	store := credential.New(utils.UptermStateDir())
	_, err := store.Load(origin)
	require.NoError(t, err)
	_, err = store.LoadRelayTrust(origin)
	require.ErrorIs(t, err, credential.ErrNotFound)
	file, err := hostkeys.UserFile()
	require.NoError(t, err)
	_, err = os.Stat(file)
	require.ErrorIs(t, err, os.ErrNotExist)
}

func relayLogin(t *testing.T, srv *httptest.Server) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(trustingBinary(t), "login", "--no-browser", "--cloud-url", srv.URL)
	cmd.Env = builtEnv("UPTERMTEST_CA_FILE="+writeCA(t, srv), "TERM=xterm")
	return cmd
}

// The answer is echoed on the question's line, and the terminal's modes are
// as they were before login, whichever the answer.
func TestTheRelayQuestionLeavesTheTerminalAsItWas(t *testing.T) {
	for _, tc := range []struct {
		key  string
		echo string
	}{{"y", "y"}, {"n", "n"}} {
		t.Run(tc.key, func(t *testing.T) {
			isolateCloud(t, "")
			srv, _, _ := relayLoginServer(t)
			fg := startOwning(t, relayLogin(t, srv))
			fg.awaitKeyRead(t)
			fg.typeIn(t, tc.key)
			require.Equal(t, 0, fg.awaitExit(t), fg.output())
			fg.awaitShows(t, "Host a session with:")
			require.Contains(t, fg.output(), "[y/N] "+tc.echo+"\n")
			fg.requireModesAsBefore(t)
		})
	}
}

// An arrow key is one key: it answers no, and the rest of its escape
// sequence goes with it rather than to whatever reads the terminal next.
func TestAnArrowKeyAnswersNoAndLeavesNothingForTheShell(t *testing.T) {
	isolateCloud(t, "")
	srv, _, _ := relayLoginServer(t)
	fg := startOwning(t, relayLogin(t, srv))
	fg.awaitKeyRead(t)
	fg.typeIn(t, "\x1b[A")
	require.Equal(t, 0, fg.awaitExit(t), fg.output())
	fg.awaitShows(t, "Host a session with:")
	require.Contains(t, fg.output(), "[y/N] n\nNothing was added. Run upterm login again to be asked again.\n")
	requireNothingAdded(t, srv.URL)
	fg.requireModesAsBefore(t)

	// The terminal is back in line mode: the next line read from it is
	// exactly the line typed now.
	fg.typeIn(t, "\n")
	buf := make([]byte, 64)
	n, err := fg.tty.Read(buf)
	require.NoError(t, err)
	require.Equal(t, "\n", string(buf[:n]))
}

// Ctrl-C at the question interrupts login as it would at any prompt: login
// ends by SIGINT, with the terminal restored and nothing of the relay's
// added. The login itself was saved before the question.
func TestCtrlCAtTheRelayQuestionInterruptsLogin(t *testing.T) {
	isolateCloud(t, "")
	srv, _, _ := relayLoginServer(t)
	fg := startOwning(t, relayLogin(t, srv))
	fg.awaitKeyRead(t)
	fg.typeIn(t, "\x03")
	fg.awaitExit(t)
	require.True(t, fg.status.Signaled(), "login ended with status %#x:\n%s", uint32(fg.status), fg.output())
	require.Equal(t, syscall.SIGINT, fg.status.Signal())
	fg.requireModesAsBefore(t)
	requireNothingAdded(t, srv.URL)
	output := fg.output()
	require.Contains(t, output, "[y/N] \n")
	require.NotContains(t, output, "Nothing was added")
	require.NotContains(t, output, "Host a session with:")
}

// A y typed before the question appears does not answer it: only a key
// pressed after the question counts.
func TestAKeyTypedAheadDoesNotAnswerTheRelayQuestion(t *testing.T) {
	isolateCloud(t, "")
	srv, _, api := relayLoginServer(t)
	requested, release := make(chan struct{}), make(chan struct{})
	var once, released sync.Once
	api.onRequest = func() {
		once.Do(func() { close(requested) })
		<-release
	}
	t.Cleanup(func() { released.Do(func() { close(release) }) })
	fg := startOwning(t, relayLogin(t, srv))
	select {
	case <-requested:
	case <-time.After(30 * time.Second):
		t.Fatalf("login never asked for the relay's keys:\n%s", fg.output())
	}
	// Login printed this line before it asked for the relay's keys, and
	// prints nothing more until they come.
	require.Eventually(t, func() bool { return relayLoggedIn.MatchString(fg.out.String()) }, 30*time.Second, 20*time.Millisecond, fg.output())
	before := len(fg.out.String())
	fg.typeIn(t, "y")
	// The terminal echoes the y: it is held, typed ahead, in the terminal.
	require.Eventually(t, func() bool { return strings.Contains(fg.out.String()[before:], "y") }, 30*time.Second, 20*time.Millisecond, fg.output())
	released.Do(func() { close(release) })
	fg.awaitKeyRead(t)
	fg.typeIn(t, "n")
	require.Equal(t, 0, fg.awaitExit(t), fg.output())
	fg.awaitShows(t, "Host a session with:")
	require.Contains(t, fg.output(), "[y/N] n\nNothing was added. Run upterm login again to be asked again.\n")
	requireNothingAdded(t, srv.URL)
}

var relayLoggedIn = regexp.MustCompile(`Logged in as owner\.[^\n]*\n`)

// Login in no terminal's foreground leaves the terminal's modes alone and
// reads its answer as a line, where y or yes is yes.
func TestTheRelayQuestionReadsALineFromATerminalItDoesNotOwn(t *testing.T) {
	for _, tc := range []struct {
		line string
		yes  bool
	}{{"yes\n", true}, {"yess\n", false}} {
		t.Run(strings.TrimSuffix(tc.line, "\n"), func(t *testing.T) {
			isolateCloud(t, "")
			srv, _, api := relayLoginServer(t)
			fg := startNotOwning(t, relayLogin(t, srv))
			fg.awaitShows(t, "[y/N] ")
			fg.requireModesAsBefore(t)
			fg.typeIn(t, tc.line)
			require.Equal(t, 0, fg.awaitExit(t), fg.output())
			fg.awaitShows(t, "Host a session with:")
			fg.requireModesAsBefore(t)
			file, err := hostkeys.UserFile()
			require.NoError(t, err)
			if tc.yes {
				require.Contains(t, fg.output(), relayAdded(file, api.manifest.Relay.Host))
				return
			}
			require.Contains(t, fg.output(), "Nothing was added. Run upterm login again to be asked again.")
			requireNothingAdded(t, srv.URL)
		})
	}
}

func relayHostService(t *testing.T) (*cloudFixture, *relayAPI) {
	t.Helper()
	f := startCloudService(t)
	target, err := url.Parse(f.origin)
	require.NoError(t, err)
	proxy := httputil.NewSingleHostReverseProxy(target)
	proxy.Transport = cloudTransport
	api := &relayAPI{manifest: relayManifest(t, 2, relayPublic(t))}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == protocol.RelayKeysPath {
			api.serve(w, r)
			return
		}
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	f.origin = srv.URL
	f.caFile = writeCA(t, srv)
	return f, api
}
func TestHostRefreshesAnAuthorizedRelay(t *testing.T) {
	for _, authorized := range []bool{false, true} {
		t.Run(fmt.Sprint(authorized), func(t *testing.T) {
			f, api := relayHostService(t)
			isolateCloud(t, "")
			saveTestProfile(t, f.origin)
			store := credential.New(utils.UptermStateDir())
			file, err := hostkeys.UserFile()
			require.NoError(t, err)
			e := relayTestHome{home: os.Getenv("HOME"), root: utils.UptermStateDir(), file: file, store: store}
			if authorized {
				key := relayPublic(t)
				old := relayManifest(t, 1, key)
				require.NoError(t, store.SaveRelayTrust(f.origin, relayRecord(f.origin, old)))
				relaySeed(t, e, f.origin, old, key)
			}
			stdout, stderr, code := f.upterm(t, "host", "--as", "work", "--cloud-url", f.origin, "--detach", "--accept", "-o", "json", "--", "true")
			require.Equal(t, 0, code, stderr)
			require.Empty(t, stderr)
			var result map[string]any
			require.NoError(t, json.Unmarshal([]byte(stdout), &result))
			require.Equal(t, "delegated", result["access"])
			f.awaitExit(t)
			if authorized {
				require.EqualValues(t, 1, api.calls.Load())
				key, err := ssh.ParsePublicKey(api.manifest.HostKeys[0])
				require.NoError(t, err)
				require.Equal(t, relayBytes(f.origin, api.manifest, key), relayRead(t, file))
				relaySaved(t, e, f.origin, api.manifest)
			} else {
				require.Zero(t, api.calls.Load())
				relayAbsent(t, e, f.origin)
				_, err := os.Stat(filepath.Dir(file))
				require.ErrorIs(t, err, os.ErrNotExist)
			}
		})
	}
}

func TestTheRelayQuestionMakesAStrayPathSafe(t *testing.T) {
	e := relayHome(t)
	home := filepath.Join(filepath.Dir(e.home), "ho\x1b[31m\nme")
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".ssh"), 0700))
	t.Setenv("HOME", home)
	file, err := hostkeys.UserFile()
	require.NoError(t, err)
	old, key := relayPublic(t), relayPublic(t)
	require.NoError(t, os.WriteFile(file, []byte("relay.example "+string(ssh.MarshalAuthorizedKey(old))), 0600))
	ask := &relayAsker{terminal: true}
	refreshRelayTrust(context.Background(), relayClient(t, &relayAPI{manifest: relayManifest(t, 1, key)}, relayTestOrigin), relayTestOrigin, ask)
	require.Len(t, ask.questions, 1)
	lines := strings.Split(ask.questions[0], "\n")
	require.Len(t, lines, 3)
	require.NotContains(t, ask.questions[0], "\x1b")
	require.Contains(t, lines[1], ":1 already trusts a different key ("+ssh.FingerprintSHA256(old)+") for relay.example:22.")
}
