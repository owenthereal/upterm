//go:build !windows

package internal

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/olebedev/emitter"
	"github.com/owenthereal/upterm/internal/termsize"
	"github.com/owenthereal/upterm/server"
	"github.com/owenthereal/upterm/upterm"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// harnessTimeout bounds every wait in the harness, so a host or guest that
// never answers fails the test instead of hanging it.
const harnessTimeout = 10 * time.Second

// hostHarness runs a Server that serves guests over loopback and local
// clients over a unix socket. Tests that need the real SSH server and real
// child processes, rather than a fake Session, build on it.
type hostHarness struct {
	addr        string
	hostKey     ssh.PublicKey
	guestSigner ssh.Signer
	// relaySigner is the harness's stand-in relay: the authority srv trusts,
	// and what a test mints its own guest certificates with.
	relaySigner ssh.Signer

	// attachSocket is the path of the host door's socket, and hostListener is
	// the listener bound to it, so a test can fail the door on its own.
	attachSocket string
	hostListener net.Listener

	// srv is the server under test, and done carries what ServeWithContext
	// returned, so a test can assert the session outlived something.
	srv  *Server
	done <-chan error

	// cancel ends the server's context and stopped closes once
	// ServeWithContext has returned: what startHost's cleanup uses, and what
	// stop uses to end the session before the test does.
	cancel  context.CancelFunc
	stopped <-chan struct{}
	// cancelWith ends it with a cause, as host does with the winning one.
	cancelWith context.CancelCauseFunc
}

// startHost wires srv to a loopback listener, a host-door socket and a
// throwaway host key, then serves it until the test ends. The caller sets
// Command, ForceCommand and whatever else the test is about before passing
// srv in.
func startHost(t *testing.T, srv *Server) *hostHarness {
	t.Helper()

	return startHostWith(t, srv, true, nil)
}

// startHostBehind is startHost with the guest door's listener wrapped, so a
// test can stand something between the host and its guests' connections.
func startHostBehind(t *testing.T, srv *Server, wrap func(net.Listener) net.Listener) *hostHarness {
	t.Helper()

	return startHostWith(t, srv, true, wrap)
}

// startHostNoRelayAuthority is startHost for a test about the nil authority --
// a server whose handshake never recorded a relay key.
func startHostNoRelayAuthority(t *testing.T, srv *Server) *hostHarness {
	t.Helper()

	return startHostWith(t, srv, false, nil)
}

func startHostWith(t *testing.T, srv *Server, setAuthority bool, wrap func(net.Listener) net.Listener) *hostHarness {
	t.Helper()

	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	cert := &server.UserCertSigner{
		User: "guest", SessionID: t.Name(),
		AuthRequest: &server.AuthRequest{AuthorizedKey: ssh.MarshalAuthorizedKey(signer.PublicKey())},
	}
	guestSigner, err := cert.SignCert(signer)
	require.NoError(t, err)

	// The harness's relay: one key stands in for both the session host key and
	// the relay that mints guest certificates, which is all a door that never
	// dials a relay needs.
	if setAuthority && srv.GuestCertAuthority == nil {
		relay := signer.PublicKey()
		srv.GuestCertAuthority = func(k ssh.PublicKey) bool {
			return k != nil && string(k.Marshal()) == string(relay.Marshal())
		}
	}

	// A test that wants to watch the door's key sets HostKey itself.
	if srv.HostKey == nil {
		srv.HostKey = signer
	}
	srv.EventEmitter = emitter.New(1)
	srv.KeepAliveDuration = time.Hour
	// A test that reads the session's log sets Logger itself.
	if srv.Logger == nil {
		srv.Logger = discardLogger()
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	served := ln
	if wrap != nil {
		served = wrap(ln)
	}

	hostLn, err := net.Listen("unix", filepath.Join(shortTempDir(t), "a.sock"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = hostLn.Close() })

	ctx, cancelWith := context.WithCancelCause(t.Context())
	cancel := func() { cancelWith(nil) }
	done := make(chan error, 1)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		done <- srv.ServeWithContext(ctx, served, hostLn)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-stopped:
		case <-time.After(harnessTimeout):
			t.Error("host server did not stop")
		}
	})

	return &hostHarness{addr: ln.Addr().String(),
		attachSocket: hostLn.Addr().String(), hostListener: hostLn, srv: srv,
		hostKey: srv.HostKey.PublicKey(), guestSigner: guestSigner, done: done,
		relaySigner: signer,
		cancel:      cancel, stopped: stopped, cancelWith: cancelWith}
}

// stop ends the session mid-test the way the test's own end does, by
// cancelling the server's context, and reports how long ServeWithContext
// took to return. Bounded by harnessTimeout like the cleanup's own wait,
// which is a no-op once this has returned.
func (h *hostHarness) stop(t *testing.T) time.Duration {
	t.Helper()
	start := time.Now()
	h.cancel()
	select {
	case <-h.stopped:
	case <-time.After(harnessTimeout):
		t.Fatalf("host server did not stop within %s", harnessTimeout)
	}
	return time.Since(start)
}

// dialGuest opens an SSH session to the host with an xterm PTY and starts its
// shell, returning the guest's stdin, stdout and session. It returns its
// errors rather than asserting them, so a test can dial from a goroutine.
func (h *hostHarness) dialGuest(t *testing.T, opts ...dialOption) (io.Writer, io.Reader, *ssh.Session, error) {
	t.Helper()

	cfg := dialConfig{deadline: harnessTimeout}
	for _, opt := range opts {
		opt(&cfg)
	}

	client, raw, err := h.dialGuestConn(t, cfg)
	if err != nil {
		return nil, nil, nil, err
	}
	sess, err := client.NewSession()
	if err != nil {
		return nil, nil, nil, err
	}
	t.Cleanup(func() { _ = sess.Close() })
	if cfg.end != nil {
		*cfg.end = guestEnd{conn: raw, client: client, sess: sess}
	}
	window := termsize.Default
	if cfg.window.Valid() {
		window = cfg.window
	}
	if err := sess.RequestPty("xterm", window.Rows, window.Cols, ssh.TerminalModes{}); err != nil {
		return nil, nil, nil, err
	}
	guestInput, err := sess.StdinPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	t.Cleanup(func() { _ = guestInput.Close() })
	guestOutput, err := sess.StdoutPipe()
	if err != nil {
		return nil, nil, nil, err
	}
	if err := sess.Shell(); err != nil {
		return nil, nil, nil, err
	}
	return guestInput, guestOutput, sess, nil
}

// dialGuestClient completes the handshake on the guest door with the
// harness's guest certificate and opens no session: an authenticated,
// idle connection.
func (h *hostHarness) dialGuestClient(t *testing.T, opts ...dialOption) *ssh.Client {
	t.Helper()

	cfg := dialConfig{deadline: harnessTimeout}
	for _, opt := range opts {
		opt(&cfg)
	}

	client, _, err := h.dialGuestConn(t, cfg)
	require.NoError(t, err)
	return client
}

// dialGuestConn is the connection half of dialGuest and dialGuestClient: the
// guest's handshake, with nothing opened on it. It returns the socket as well
// as the client, for a test that keeps the guest's end.
func (h *hostHarness) dialGuestConn(t *testing.T, cfg dialConfig) (*ssh.Client, net.Conn, error) {
	t.Helper()

	raw, err := net.DialTimeout("tcp", h.addr, harnessTimeout)
	if err != nil {
		return nil, nil, err
	}
	t.Cleanup(func() { _ = raw.Close() })
	if err := raw.SetDeadline(time.Now().Add(cfg.deadline)); err != nil {
		return nil, nil, err
	}
	auth := []ssh.Signer{h.guestSigner}
	if len(cfg.signers) > 0 {
		auth = cfg.signers
	}
	conn, chans, reqs, err := ssh.NewClientConn(raw, h.addr, &ssh.ClientConfig{
		Config: ssh.Config{RekeyThreshold: cfg.rekeyThreshold},
		User:   "guest", Auth: []ssh.AuthMethod{ssh.PublicKeys(auth...)},
		HostKeyCallback: ssh.FixedHostKey(h.hostKey),
	})
	if err != nil {
		return nil, nil, err
	}
	if cfg.requests != nil {
		reqs = cfg.requests.serve(reqs)
	}
	client := ssh.NewClient(conn, chans, reqs)
	t.Cleanup(func() { _ = client.Close() })
	return client, raw, nil
}

// connectGuest is dialGuest for the usual case, where failing to connect is a
// failure of the test.
func (h *hostHarness) connectGuest(t *testing.T, opts ...dialOption) (io.Writer, io.Reader) {
	t.Helper()

	guestInput, guestOutput, _ := h.connectGuestSession(t, opts...)
	return guestInput, guestOutput
}

// connectGuestSession is connectGuest for a test that needs the guest's
// session itself, to wait on the status it is closed with.
func (h *hostHarness) connectGuestSession(t *testing.T, opts ...dialOption) (io.Writer, io.Reader, *ssh.Session) {
	t.Helper()

	guestInput, guestOutput, sess, err := h.dialGuest(t, opts...)
	require.NoError(t, err)
	return guestInput, guestOutput, sess
}

type hostPty struct {
	term       string
	cols, rows int
	// viewer requests the pty without declaring interactivity: a
	// backgrounded `upterm host &`, which displays but does not read.
	viewer bool
}

// gatedConn is a client connection a test can stop reading from: the client
// that is still connected but is no longer taking bytes off the socket, which
// is what the host sees of a terminal under SIGSTOP.
//
// It exists to tell a closed connection from a closed channel. Both leave the
// same error on the session, and an in-process client whose mux is still
// running answers a channel close at once — so a host that closed the channel
// where it meant to close the connection would look identical, while releasing
// nothing that is parked in SSH. With the mux stopped, only the connection
// going away has any effect.
type gatedConn struct {
	net.Conn
	transportID string // SSH handshake ID, used by the host elector

	pause, resume     chan struct{}
	pauseOnce         sync.Once
	resumeOnce        sync.Once
	transportEnded    chan struct{}
	transportEndsOnce sync.Once
}

func newGatedConn(c net.Conn) *gatedConn {
	return &gatedConn{Conn: c,
		pause: make(chan struct{}), resume: make(chan struct{}),
		transportEnded: make(chan struct{})}
}

func (g *gatedConn) Read(p []byte) (int, error) {
	g.held()
	n, err := g.Conn.Read(p)
	// A read already waiting on the socket when the gate closed returns with
	// whatever arrives next. It is held too: otherwise that one packet -- a
	// reply, a window adjustment -- still reaches the mux after pauseReads.
	g.held()
	if err != nil {
		g.transportEndsOnce.Do(func() { close(g.transportEnded) })
	}
	return n, err
}

// held parks a read from pauseReads until resumeReads.
func (g *gatedConn) held() {
	select {
	case <-g.pause:
		<-g.resume
	default:
	}
}

// pauseReads stops the client's mux dead. Nothing reaches it from here on,
// not even what a read already waiting on the socket receives, so the channel
// window is never adjusted, no request is answered, and the host's writes park.
func (g *gatedConn) pauseReads() { g.pauseOnce.Do(func() { close(g.pause) }) }

// resumeReads lets the mux run again, so the client can find out what became
// of it while it was not looking.
func (g *gatedConn) resumeReads() { g.resumeOnce.Do(func() { close(g.resume) }) }

// transportClosed closes once the client's read side ends, which on this
// socket means the host closed the connection rather than the channel on it.
// Only observable after resumeReads: a paused mux reads nothing, including an
// EOF.
func (g *gatedConn) transportClosed() <-chan struct{} { return g.transportEnded }

// parkedConn is a socket whose read says when it is waiting, so a test can
// close the gate on a read that is already under way.
type parkedConn struct {
	net.Conn
	waiting chan struct{}
	arrive  chan []byte
}

func (c *parkedConn) Read(p []byte) (int, error) {
	c.waiting <- struct{}{}
	return copy(p, <-c.arrive), nil
}

// The client's read loop spends its life parked in Read, so that is where
// pauseReads almost always finds it. What arrives next is the one packet a
// test pauses to keep from the mux -- a request's reply, a window adjustment
// -- and handing it over anyway lets the mux act on it.
func TestGatedConnHoldsAReadAlreadyWaiting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		socket := &parkedConn{waiting: make(chan struct{}), arrive: make(chan []byte)}
		gate := newGatedConn(socket)
		delivered := make(chan string, 1)
		go func() {
			buf := make([]byte, 16)
			n, _ := gate.Read(buf)
			delivered <- string(buf[:n])
		}()
		<-socket.waiting
		gate.pauseReads()
		socket.arrive <- []byte("reply")
		synctest.Wait()
		select {
		case got := <-delivered:
			t.Fatalf("a paused gate handed the mux %q", got)
		default:
		}
		gate.resumeReads()
		require.Equal(t, "reply", <-delivered)
	})
}

// dialOption tunes one connection, on either door.
type dialOption func(*dialConfig)

type dialConfig struct {
	deadline time.Duration
	// rekeyThreshold, when non-zero, makes the client renegotiate keys after
	// that many bytes. x/crypto clamps it to its 256-byte minimum.
	rekeyThreshold uint64
	// signers, when non-empty, replaces the harness's guest credential, so a
	// test can offer a certificate of its own making.
	signers []ssh.Signer
	// window, when set, is the terminal size a guest's pty request carries
	// instead of 80x24.
	window termsize.Size
	// requests, when set, answers the connection's global requests in place
	// of x/crypto's own loop, and keeps what the daemon sent.
	requests *requestLog
	// end, when set, is given a guest's connection and session, so a test
	// can say what ended them.
	end *guestEnd
}

// withRekeyThreshold forces key renegotiation early, so a test can watch what
// a rekey signs with.
func withRekeyThreshold(n uint64) dialOption {
	return func(c *dialConfig) { c.rekeyThreshold = n }
}

// withGuestSigners offers these credentials instead of the harness's own, in
// the order given.
func withGuestSigners(signers ...ssh.Signer) dialOption {
	return func(c *dialConfig) { c.signers = signers }
}

// withGuestEnd keeps the guest's connection and session in e, so that a test
// whose read of the session's output fails can say what ended it (see
// guestEnd.cause).
func withGuestEnd(e *guestEnd) dialOption {
	return func(c *dialConfig) { c.end = e }
}

// withWindow has a guest arrive with a terminal of this size rather than
// 80x24.
func withWindow(size termsize.Size) dialOption {
	return func(c *dialConfig) { c.window = size }
}

// withDialDeadline replaces the harness's absolute connection deadline for one
// connection. The tests that move several MiB, and the ones that deliberately
// stop reading for a while, need the room: with the default they could fail
// because a loaded runner ran out of deadline rather than because anything was
// wrong.
//
// Which is not hypothetical, and is why this now reaches the guest door too.
// TestUndrainedViewerDoesNotWedgeTheSession pushes 6 MB through a guest and
// failed in CI at 11.53 s with "stream ended before DONE: EOF" — the deadline
// on the guest's own connection, ten seconds after it dialled, cutting the
// stream off a little over a second short. Twelve local runs passed, and so
// did five under a loaded machine: the deadline is absolute, so what decides
// it is how long the whole test takes.
func withDialDeadline(d time.Duration) dialOption {
	return func(c *dialConfig) { c.deadline = d }
}

// dialHost completes the handshake on the host door with a throwaway key, the
// way upterm attach does, and opens no session: a connection is not yet a
// client.
func (h *hostHarness) dialHost(t *testing.T, opts ...dialOption) *ssh.Client {
	t.Helper()

	client, _ := h.dialHostConn(t, opts...)
	return client
}

// dialHostConn is dialHost for a test that needs the gate on the client's
// reads as well as the client.
func (h *hostHarness) dialHostConn(t *testing.T, opts ...dialOption) (*ssh.Client, *gatedConn) {
	t.Helper()

	cfg := dialConfig{deadline: harnessTimeout}
	for _, opt := range opts {
		opt(&cfg)
	}

	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)

	raw, err := net.DialTimeout("unix", h.attachSocket, harnessTimeout)
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	require.NoError(t, raw.SetDeadline(time.Now().Add(cfg.deadline)))
	gated := newGatedConn(raw)
	// Released whatever the test does, so a mux parked in the gate can never
	// outlive the test that paused it.
	t.Cleanup(gated.resumeReads)
	conn, chans, reqs, err := ssh.NewClientConn(gated, h.attachSocket, &ssh.ClientConfig{
		User: "host", Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.FixedHostKey(h.hostKey),
		ClientVersion:   upterm.AttachSSHClientVersion,
	})
	require.NoError(t, err)
	gated.transportID = hex.EncodeToString(conn.SessionID())
	if cfg.requests != nil {
		reqs = cfg.requests.serve(reqs)
	}
	client := ssh.NewClient(conn, chans, reqs)
	t.Cleanup(func() { _ = client.Close() })
	return client, gated
}

// connectHost attaches through the host door with a throwaway key, the way
// upterm attach does. A nil pty makes it a pipe viewer; a pty that is not a
// viewer declares itself interactive, as attach.Client does with a Stdin.
func (h *hostHarness) connectHost(t *testing.T, pty *hostPty, opts ...dialOption) (io.WriteCloser, io.Reader, *ssh.Session) {
	t.Helper()

	in, out, sess, _ := h.connectHostGated(t, pty, opts...)
	return in, out, sess
}

// connectHostGated is connectHost for a test that needs to stop the client
// reading mid-session.
func (h *hostHarness) connectHostGated(t *testing.T, pty *hostPty, opts ...dialOption) (io.WriteCloser, io.Reader, *ssh.Session, *gatedConn) {
	t.Helper()

	client, gated := h.dialHostConn(t, opts...)
	sess, err := client.NewSession()
	require.NoError(t, err)
	t.Cleanup(func() { _ = sess.Close() })
	if pty != nil {
		require.NoError(t, sess.RequestPty(pty.term, pty.rows, pty.cols, ssh.TerminalModes{}))
		if !pty.viewer {
			require.NoError(t, sess.Setenv(upterm.AttachInteractiveEnvVar, "1"))
		}
	}
	in, err := sess.StdinPipe()
	require.NoError(t, err)
	out, err := sess.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, sess.Shell())
	return in, out, sess, gated
}

// readUntil reads r until marker appears, returning everything read.
func readUntil(t *testing.T, r io.Reader, marker string) string {
	t.Helper()
	return readUntilWithin(t, r, marker, harnessTimeout)
}

// readUntilWithin is readUntil with its own budget, for a marker that arrives
// only behind one of the multi-megabyte payloads. harnessTimeout is sized for
// a client that never answers at all; six megabytes through a pty takes most
// of it on a loaded macOS runner, where the stream tests measure 5-6s against
// its 10, so reading a payload on that budget fails on a slow runner rather
// than on a broken one. The sibling stream tests already give their own
// readers and connections a minute for the same reason.
func readUntilWithin(t *testing.T, r io.Reader, marker string, timeout time.Duration) string {
	t.Helper()
	var seen strings.Builder
	buf := make([]byte, 4096)
	deadline := time.Now().Add(timeout)
	// Reported through t.Fatalf rather than require, which formats the whole
	// of what it was given: handed a six-megabyte haystack it prints all of
	// it, and the padding is never what the failure is about.
	for !strings.Contains(seen.String(), marker) {
		if !time.Now().Before(deadline) {
			t.Fatalf("timed out after %s waiting for %q; saw %s", timeout, marker, summarize(seen.String()))
		}
		n, err := r.Read(buf)
		seen.Write(buf[:n])
		if err != nil {
			if !strings.Contains(seen.String(), marker) {
				t.Fatalf("stream ended before %q: %v; saw %s", marker, err, summarize(seen.String()))
			}
			break
		}
	}
	return seen.String()
}

// summarize is what a failure message shows of a stream that may be megabytes
// of padding: its length, and the tail the marker would have been at the end
// of. Testify renders a message this size and no more — handed the whole of a
// six-megabyte payload it prints "bufio.Scanner: token too long" instead, so
// an unbounded message is how a stream test comes to report nothing at all.
func summarize(s string) string {
	const tail = 256
	if len(s) <= tail {
		return fmt.Sprintf("%d bytes %q", len(s), s)
	}
	return fmt.Sprintf("%d bytes ending %q", len(s), s[len(s)-tail:])
}

// readsALine is a command that prints a marker, waits for one line of input,
// prints what it got, and exits with the given status.
func readsALine(marker string, status int) []string {
	return []string{"sh", "-c", `stty -echo -opost; printf '` + marker + `\n'; IFS= read -r line; printf 'got:%s\n' "$line"; exit ` + strconv.Itoa(status)}
}
