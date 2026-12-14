package server

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/owenthereal/upterm/internal/usage"
	"github.com/owenthereal/upterm/routing"
	"github.com/owenthereal/upterm/upterm"
	"github.com/owenthereal/upterm/ws"
	"github.com/pires/go-proxyproto"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
)

func usageValue(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	var value float64
	for _, f := range families {
		if f.GetName() != "test_server_usage_"+name {
			continue
		}
		for _, m := range f.GetMetric() {
			matches := true
			for k, v := range labels {
				found := false
				for _, l := range m.GetLabel() {
					if l.GetName() == k && l.GetValue() == v {
						found = true
					}
				}
				matches = matches && found
			}
			if matches {
				value += m.GetCounter().GetValue() + m.GetGauge().GetValue() + float64(m.GetHistogram().GetSampleCount())
			}
		}
	}
	return value
}

func usageEndings(t *testing.T, reg *prometheus.Registry) []string {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	var endings []string
	for _, f := range families {
		if f.GetName() != "test_server_usage_connection_ends_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			var stage, reason string
			for _, l := range m.GetLabel() {
				if l.GetName() == "stage" {
					stage = l.GetValue()
				}
				if l.GetName() == "reason" {
					reason = l.GetValue()
				}
			}
			for n := 0; n < int(m.GetCounter().GetValue()); n++ {
				endings = append(endings, stage+"/"+reason)
			}
		}
	}
	sort.Slice(endings, func(i, j int) bool {
		rank := map[string]int{"accept": 0, "handshake": 1, "admission": 2, "upstream": 3, "forward": 4}
		return rank[strings.Split(endings[i], "/")[0]] < rank[strings.Split(endings[j], "/")[0]]
	})
	return endings
}

func awaitUsageEnds(t *testing.T, reg *prometheus.Registry, count float64) {
	t.Helper()
	require.Eventually(t, func() bool { return usageValue(t, reg, "connection_ends_total", nil) == count }, 3*time.Second, time.Millisecond)
}

func TestUsageTransportSSH(t *testing.T) {
	upstream, peers := stockTestUpstream(t, false, TestPrivateKeyContent)
	ln := listenLoopback(t)
	_, addr, reg, signer := stockTestProxyOn(t, RequireProxyV2(ln), 2*time.Second, &stockTestDialer{addr: upstream})
	// A validly parsed but disallowed header is detected lazily at the first SSH I/O.
	bad, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	_, err = io.WriteString(bad, "PROXY TCP4 203.0.113.7 127.0.0.1 4711 2222\r\n")
	require.NoError(t, err)
	_, err = bad.Read(make([]byte, 1))
	require.Error(t, err)
	_ = bad.Close()
	awaitUsageEnds(t, reg, 1)
	raw, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	writeStrictHeader(t, raw)
	// A valid PROXY header followed by EOF is a handshake EOF, never a header fault.
	_, err = raw.Read(make([]byte, 256))
	require.NoError(t, err)
	_ = raw.Close()
	awaitUsageEnds(t, reg, 2)
	raw, err = net.Dial("tcp", addr)
	require.NoError(t, err)
	writeStrictHeader(t, raw)
	cc, ch, rq, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: "session", ClientVersion: upterm.HostSSHClientVersion, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	require.NoError(t, err)
	client := ssh.NewClient(cc, ch, rq)
	select {
	case <-peers:
	case <-time.After(time.Second):
		t.Fatal("no upstream")
	}
	ok, _, err := client.SendRequest("usage-test", true, []byte("payload"))
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, client.Close())
	awaitUsageEnds(t, reg, 3)
	endings := usageEndings(t, reg)
	require.Equal(t, []string{"accept/header", "handshake/eof", "forward/normal"}, endings)
	sharedNativeBytes := usageValue(t, reg, "transport_bytes_total", map[string]string{"boundary": "public"})
	require.Zero(t, sharedNativeBytes)
	require.Zero(t, usageValue(t, reg, "transport_bytes_total", map[string]string{"boundary": "internal"}))
	require.Equal(t, float64(1), usageValue(t, reg, "auth_seconds", nil))
	require.Zero(t, usageValue(t, reg, "connections_active", nil))
}

func TestUsageTransportStreamBytes(t *testing.T) {
	p, reg := newTestMetrics(t)
	leg := newUsageMetrics(p).beginLeg("ssh", "unresolved", time.Now())
	raw, peer := net.Pipe()
	defer func() { _ = raw.Close() }()
	defer func() { _ = peer.Close() }()
	// Run the same lazy PROXY layer as the public listener.
	framed := proxyproto.NewConn(raw, proxyproto.WithPolicy(proxyproto.REQUIRE))
	conn := leg.wrap(framed)
	sent := make(chan error, 1)
	go func() {
		_, err := io.WriteString(peer, "PROXY TCP4 203.0.113.7 127.0.0.1 4711 2222\r\nhello")
		sent <- err
	}()
	b := make([]byte, 5)
	_, err := io.ReadFull(conn, b)
	require.NoError(t, err)
	require.Equal(t, "hello", string(b))
	require.NoError(t, <-sent)
	streamBytes := float64(5)
	observedBytes := usageValue(t, reg, "transport_bytes_total", map[string]string{"direction": "read"})
	require.Equal(t, streamBytes, observedBytes) // exclude PROXY preface
	leg.finish("normal", time.Now())
	leg.finish("error", time.Now())
	require.Equal(t, float64(1), usageValue(t, reg, "connection_ends_total", nil))
	require.Zero(t, usageValue(t, reg, "connections_active", nil))
}

// The listener returns a socket only after Shutdown has cancelled routing.
type usageShutdownListener struct {
	net.Listener
	entered chan struct{}
	release chan struct{}
	conn    net.Conn
	once    sync.Once
}

func (l *usageShutdownListener) Accept() (net.Conn, error) {
	close(l.entered)
	<-l.release
	return l.conn, nil
}
func (l *usageShutdownListener) Close() error { l.once.Do(func() { close(l.release) }); return nil }
func TestUsageTransportAcceptShutdown(t *testing.T) {
	p, reg := newTestMetrics(t)
	a, b := net.Pipe()
	defer func() { _ = b.Close() }()
	ln := &usageShutdownListener{Listener: listenLoopback(t), entered: make(chan struct{}), release: make(chan struct{}), conn: a}
	route := &SSHRouting{MetricsProvider: p}
	done := make(chan error, 1)
	go func() { done <- route.Serve(ln) }()
	<-ln.entered
	require.NoError(t, route.Shutdown())
	require.ErrorIs(t, <-done, ErrListnerClosed)
	terminalOutcomes := int(usageValue(t, reg, "connection_ends_total", nil))
	active := usageValue(t, reg, "connections_active", nil)
	require.Equal(t, 1, terminalOutcomes)
	require.Zero(t, active)
	require.Equal(t, []string{"accept/shutdown"}, usageEndings(t, reg))
}

func TestUsageTransportSSHUnsignedAndUpstream(t *testing.T) {
	for _, unsigned := range []bool{true, false} {
		t.Run(map[bool]string{true: "unsigned", false: "upstream"}[unsigned], func(t *testing.T) {
			_, addr, reg, signer := stockTestProxy(t, time.Second, &stockTestDialer{addr: "127.0.0.1:1"})
			auth := ssh.PublicKeys(signer)
			if unsigned {
				auth = ssh.PublicKeys(refusingSigner{signer})
			}
			client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "session", ClientVersion: upterm.HostSSHClientVersion, Auth: []ssh.AuthMethod{auth}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
			if unsigned {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				_, _, _ = client.SendRequest("host", true, nil)
				_ = client.Close()
			}
			awaitUsageEnds(t, reg, 1)
			if unsigned {
				require.Zero(t, usageValue(t, reg, "auth_seconds", nil))
				require.Equal(t, []string{"handshake/eof"}, usageEndings(t, reg))
			} else {
				require.Equal(t, []string{"upstream/upstream"}, usageEndings(t, reg))
				require.Equal(t, float64(1), usageValue(t, reg, "auth_seconds", nil))
			}
		})
	}
}

func TestUsageTransportWebSocket(t *testing.T) {
	p, reg := newTestMetrics(t)
	h := &wsHandler{usage: newUsageMetrics(p), Logger: slog.New(slog.DiscardHandler), SessionManager: newEmbeddedSessionManager(slog.New(slog.DiscardHandler)), ConnDialer: &stockTestDialer{addr: "127.0.0.1:1"}}
	handler := webHandler(h)
	for _, path := range []string{"/health", "/getting-started"} {
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
	}
	upgradesFromHealthAndHelp := usageValue(t, reg, "connections_total", nil)
	require.Zero(t, upgradesFromHealthAndHelp)
	var plainHTTPStatuses []int
	for _, path := range []string{"/", "/robots.txt"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		plainHTTPStatuses = append(plainHTTPStatuses, w.Code)
	}
	attemptsFromPlainHTTP := usageValue(t, reg, "connections_total", nil)
	require.Zero(t, attemptsFromPlainHTTP)
	require.Equal(t, []int{400, 400}, plainHTTPStatuses)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Connection", "keep-alive, UpGrAdE")
	r.Header.Set("Upgrade", "other, WebSocket")
	handler.ServeHTTP(httptest.NewRecorder(), r)
	upgradeHeaderRefusals := int(usageValue(t, reg, "connection_ends_total", map[string]string{"stage": "accept", "reason": "header"}))
	require.Equal(t, 1, upgradeHeaderRefusals)
	// With application headers, a malformed WebSocket handshake fails at upgrade.
	r = r.Clone(context.Background())
	r.Header.Set(upterm.HeaderUptermClientVersion, upterm.HostSSHClientVersion)
	r.SetBasicAuth("host", "")
	handler.ServeHTTP(httptest.NewRecorder(), r)
	failedUpgrades := int(usageValue(t, reg, "connection_ends_total", map[string]string{"stage": "upgrade"}))
	require.Equal(t, 1, failedUpgrades)
	denied, err := parseDenySources([]string{"192.0.2.0/24"})
	require.NoError(t, err)
	h.deny = sourceDeny{prefixes: denied}
	r = r.Clone(context.Background())
	r.RemoteAddr = "192.0.2.1:1234"
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	deniedUpgradeStatus := w.Code
	require.Equal(t, 403, deniedUpgradeStatus)
	h.deny = sourceDeny{}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	header := http.Header{}
	header.Set(upterm.HeaderUptermClientVersion, upterm.HostSSHClientVersion)
	header.Set("Authorization", "Basic aG9zdDo=")
	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(ts.URL, "http"), header)
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, _, err = conn.ReadMessage()
	require.Error(t, err)
	awaitUsageEnds(t, reg, 4)
	postUpgradeDialFailures := int(usageValue(t, reg, "connection_ends_total", map[string]string{"stage": "upstream", "reason": "dial"}))
	require.Equal(t, 1, postUpgradeDialFailures)
}

func TestUsageTransportSharedListeners(t *testing.T) {
	p, reg := newTestMetrics(t)
	sshln, internal := listenLoopback(t), listenLoopback(t)
	ts := serveListeners(t, Listeners{SSH: sshln, WS: listenLoopback(t), Internal: internal}, func(s *Server) { s.MetricsProvider = p })
	for _, addr := range []string{sshln.Addr().String(), internal.Addr().String(), ts.bridgeAddr(t)} {
		requireSSHListening(t, addr)
	}
	awaitUsageEnds(t, reg, 3)
	require.Equal(t, float64(3), usageValue(t, reg, "connections_total", nil))
	require.Equal(t, float64(1), usageValue(t, reg, "connections_total", map[string]string{"boundary": "public"}))
	require.Equal(t, float64(2), usageValue(t, reg, "connections_total", map[string]string{"boundary": "internal"}))
}

func TestUsageTransportWebSocketRecovered(t *testing.T) {
	for _, resolve := range []bool{false, true} {
		t.Run(map[bool]string{false: "dial", true: "resolution"}[resolve], func(t *testing.T) {
			p, reg := newTestMetrics(t)
			logger := slog.New(slog.DiscardHandler)
			sm := newSessionManagerWithStore(newMemorySessionStore(logger), routing.NewEncodeDecoder(routing.ModeConsul))
			user := "missing"
			if !resolve {
				var err error
				user, err = sm.CreateSession(NewSession("session", "127.0.0.1:1", "host", nil, nil))
				require.NoError(t, err)
			}
			c := openGuestWS(t, &wsHandler{usage: newUsageMetrics(p), ConnDialer: sshProxyDialer{sshProxyAddr: standInSSHProxy(t), nodeAddrFromStore: true, Logger: logger}, SessionManager: sm, Logger: logger}, user)
			_, msg, err := c.ReadMessage()
			require.NoError(t, err)
			require.Equal(t, "from the SSH proxy", string(msg))
			_ = c.Close()
			awaitUsageEnds(t, reg, 1)
			recoveredBridges := int(usageValue(t, reg, "connection_ends_total", map[string]string{"stage": "forward", "reason": "recovered"}))
			require.Equal(t, 1, recoveredBridges)
			require.Equal(t, float64(len("from the SSH proxy")), usageValue(t, reg, "transport_bytes_total", map[string]string{"direction": "write"}))
		})
	}
}

func TestUsageTransportWebSocketOnly(t *testing.T) {
	p, reg := newTestMetrics(t)
	ln := listenLoopback(t)
	ts := serveListeners(t, Listeners{WS: ln}, func(s *Server) { s.MetricsProvider = p })
	requireSSHDServing(t, ts.network)
	r, err := http.NewRequest("GET", "http://"+ln.Addr().String(), nil)
	require.NoError(t, err)
	r.Header.Set("Connection", "upgrade")
	r.Header.Set("Upgrade", "websocket")
	resp, err := http.DefaultClient.Do(r)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, 400, resp.StatusCode)
	awaitUsageEnds(t, reg, 1)
	require.Equal(t, float64(1), usageValue(t, reg, "connections_total", map[string]string{"leg": "websocket"}))
	require.Zero(t, usageValue(t, reg, "connections_total", map[string]string{"leg": "ssh"}))
}

func TestUsageWebSocketOnlyRegistrationCompleteness(t *testing.T) {
	p, reg := newTestMetrics(t)
	reporting, sink := shutdownUsageReporting(t)
	ln := listenLoopback(t)
	ts := serveListenersContext(t, usage.WithReporting(t.Context(), reporting), Listeners{WS: ln}, func(s *Server) { s.MetricsProvider = p })
	requireSSHDServing(t, ts.network)
	addr := ln.Addr().String()
	signer, err := ssh.ParsePrivateKey([]byte(TestPrivateKeyContent))
	require.NoError(t, err)
	endpoint := &url.URL{Scheme: "ws", Host: addr, User: url.User("session")}
	// The raw bridge reaches sshd directly, which authenticates the relay's host certificate.
	const keyID = "ws-only-host"
	cfg := (&testSSHD{addr: addr, signer: signer}).proxyConfig(t, keyID)
	cfg.HostKeyCallback = ssh.FixedHostKey(signer.PublicKey())
	client, err := ws.NewSSHClient(endpoint, cfg, false, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	incoming := client.HandleChannelOpen(forwardedStreamlocalChannelType)
	host := newProven(t)
	ok, body := host.register(t, client, keyID, 1)
	require.True(t, ok, string(body))
	ok, msg := forwardRequest(t, client, streamlocalForwardChannelType, host.id())
	require.True(t, ok, msg)

	endpoint.User = url.UserPassword(host.id(), base64.StdEncoding.EncodeToString([]byte(addr)))
	guest, err := ws.NewWSConnContext(t.Context(), endpoint, true, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = guest.Close() })
	var offer ssh.NewChannel
	select {
	case offer = <-incoming:
	case <-time.After(5 * time.Second):
		t.Fatal("the raw WebSocket guest never reached the registered host")
	}
	ch, requests, err := offer.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	go ssh.DiscardRequests(requests)
	payload := []byte("guest bytes visible only to the host")
	before := usageValue(t, reg, "transport_bytes_total", map[string]string{"leg": "websocket"})
	echoed := make(chan error, 1)
	go func() {
		_, err := io.CopyN(ch, ch, int64(len(payload)))
		echoed <- err
	}()
	require.NoError(t, guest.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = guest.Write(payload)
	require.NoError(t, err)
	got := make([]byte, len(payload))
	_, err = io.ReadFull(guest, got)
	require.NoError(t, err)
	require.Equal(t, payload, got)
	require.NoError(t, <-echoed)
	_ = guest.Close()
	_ = ch.Close()
	require.NoError(t, client.Close())
	awaitUsageEnds(t, reg, 2)
	require.Greater(t, usageValue(t, reg, "transport_bytes_total", map[string]string{"leg": "websocket"}), before)
	require.Eventually(t, func() bool { return len(sink.snapshot()) == 1 }, 10*time.Second, 10*time.Millisecond)
	records := sink.snapshot()
	fields := shutdownWireFields(t, records)
	require.Equal(t, "final", fields["status"])
	require.NotEmpty(t, fields["retired_at"])
	require.Equal(t, "incomplete", fields["completeness"])
	require.Zero(t, records[0].GuestCount)
	require.Zero(t, records[0].Bytes)
	require.Zero(t, records[0].PayloadBytes)
}

func TestUsageTransportGate(t *testing.T) {
	p, reg := newTestMetrics(t)
	f := newHopGateFixture(t, func(pxy *sshProxy) {
		pxy.instruments = newSSHRoutingInstruments(pxy.MetricsProvider)
		pxy.instruments.usage = newUsageMetrics(p)
		pxy.listener = listenerShared
	})
	u, err := f.connect(t, f.auth, f.authority)
	require.NoError(t, err)
	_, err = negotiateHome(t.Context(), u, freshModeRequest(f.route))
	require.NoError(t, err)
	ch, requests, err := u.conn.OpenChannel("session", nil)
	require.NoError(t, err)
	channelClosed := make(chan struct{})
	go func() {
		ssh.DiscardRequests(requests)
		close(channelClosed)
	}()
	_, err = ch.Write([]byte("gate"))
	require.NoError(t, err)
	b := make([]byte, 4)
	_, err = io.ReadFull(ch, b)
	require.NoError(t, err)
	require.Equal(t, "gate", string(b))
	require.NoError(t, ch.Close())
	// Receive the peer's channel-close reply before closing TCP, so unread
	// SSH traffic cannot turn this graceful close into a connection reset.
	select {
	case <-channelClosed:
	case <-time.After(time.Second):
		t.Fatal("channel close exchange did not finish")
	}
	u.Close()
	awaitUsageEnds(t, reg, 1)
	require.Equal(t, []string{"forward/normal"}, usageEndings(t, reg))
	require.Equal(t, float64(1), usageValue(t, reg, "connection_ends_total", map[string]string{"boundary": "internal"}))
	require.Positive(t, usageValue(t, reg, "transport_bytes_total", map[string]string{"boundary": "unresolved"}))
	require.Positive(t, usageValue(t, reg, "transport_bytes_total", map[string]string{"boundary": "internal"}))
	require.Zero(t, usageValue(t, reg, "connections_active", map[string]string{"boundary": "unresolved"}))
	require.Zero(t, usageValue(t, reg, "connections_active", map[string]string{"boundary": "internal"}))
	require.Zero(t, usageValue(t, reg, "connections_active", nil))
}

func TestUsageTransportAdmission(t *testing.T) {
	for _, verdict := range []string{"message", "waiting", "denied"} {
		t.Run(verdict, func(t *testing.T) {
			p, reg := newTestMetrics(t)
			authority := &fakeAuthority{}
			ts := newDelegatedTestServer(t, authority, func(s *Server) { s.MetricsProvider = p })
			var approval *approval
			switch verdict {
			case "message":
				authority.admitWith(showing("not available\n"))
			case "waiting":
				approval = newApproval(time.Now().Add(time.Minute))
				authority.admitWith(waitingOn(waitingMessage, approval))
			case "denied":
				authority.admitWith(func(context.Context, *Guest, GuestRequest) (Admission, error) { return Admission{}, nil })
			}
			guest, _, err := dialDelegatedGuestAs(t, ts.addr, claimPrefix+"work", openSSHVersion, newProven(t).key)
			if verdict == "denied" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				if verdict == "message" {
					stdout, _, err := runSession(t, guest, false, "")
					requireExit(t, err, 1)
					require.Equal(t, "not available\n", stdout)
				} else {
					shell := startWaitingShell(t, guest, approval, waitingMessage, nil, "")
					approval.decideIt(t, awaitOutcome{err: &WaitingEnded{Text: []byte("closed\n")}})
					rest, err := shell.rest(t)
					requireExit(t, err, 1)
					require.Equal(t, "closed\n", rest)
				}
				_ = guest.Close()
			}
			awaitUsageEnds(t, reg, 1)
			reason := verdict
			if verdict == "denied" {
				reason = "refused"
			}
			require.Equal(t, []string{"admission/" + reason}, usageEndings(t, reg))
			require.Zero(t, usageValue(t, reg, "connection_ends_total", map[string]string{"stage": "forward"}))
		})
	}
}

// Stream operations must credit a positive n even when the same call fails.
type usagePartialConn struct{ net.Conn }

func (c usagePartialConn) Read(b []byte) (int, error)  { copy(b, "abc"); return 3, io.EOF }
func (c usagePartialConn) Write(b []byte) (int, error) { return 2, io.ErrClosedPipe }
func TestUsageTransportPartialIO(t *testing.T) {
	p, reg := newTestMetrics(t)
	leg := newUsageMetrics(p).beginLeg("websocket", "public", time.Now())
	c := leg.wrap(usagePartialConn{})
	n, err := c.Read(make([]byte, 5))
	require.Equal(t, 3, n)
	require.ErrorIs(t, err, io.EOF)
	n, err = c.Write([]byte("hello"))
	require.Equal(t, 2, n)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Equal(t, float64(3), usageValue(t, reg, "transport_bytes_total", map[string]string{"direction": "read"}))
	require.Equal(t, float64(2), usageValue(t, reg, "transport_bytes_total", map[string]string{"direction": "write"}))
	leg.finish("error", time.Now())
}

func TestUsageTransportAdmissionTimeout(t *testing.T) {
	for _, screen := range []string{"message", "waiting", "waiting-before-shell"} {
		t.Run(screen, func(t *testing.T) {
			p, reg := newTestMetrics(t)
			authority := &fakeAuthority{}
			ts := newDelegatedTestServer(t, authority, func(s *Server) { s.MetricsProvider = p; s.HandshakeTimeout = 400 * time.Millisecond })
			if screen == "message" {
				authority.admitWith(showing("not available\n"))
			} else {
				expiry := time.Now().Add(time.Minute)
				if screen == "waiting" {
					expiry = time.Now().Add(200 * time.Millisecond)
				}
				authority.admitWith(waitingOn(waitingMessage, newApproval(expiry)))
			}
			guest, _, err := dialDelegatedGuestAs(t, ts.addr, claimPrefix+"work", openSSHVersion, newProven(t).key)
			require.NoError(t, err)
			defer func() { _ = guest.Close() }()
			if screen == "waiting" {
				stdout, _, err := runSession(t, guest, false, "")
				requireExit(t, err, 1)
				require.Contains(t, stdout, expiredMessage)
			}
			awaitUsageEnds(t, reg, 1)
			require.Equal(t, []string{"admission/timeout"}, usageEndings(t, reg))
		})
	}
}

func TestUsageTransportUpstreamTimeout(t *testing.T) {
	ln := listenLoopback(t)
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	_, addr, reg, signer := stockTestProxy(t, 200*time.Millisecond, &stockTestDialer{addr: ln.Addr().String()})
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "host", ClientVersion: upterm.HostSSHClientVersion, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	select {
	case c := <-accepted:
		defer func() { _ = c.Close() }()
	case <-time.After(time.Second):
		t.Fatal("upstream not dialed")
	}
	_, _, _ = client.SendRequest("host", true, nil)
	_ = client.Close()
	awaitUsageEnds(t, reg, 1)
	require.Equal(t, []string{"upstream/timeout"}, usageEndings(t, reg))
}

func TestUsageTransportGateTimeout(t *testing.T) {
	p, reg := newTestMetrics(t)
	f := newHopGateFixture(t, func(pxy *sshProxy) {
		pxy.instruments = newSSHRoutingInstruments(pxy.MetricsProvider)
		pxy.instruments.usage = newUsageMetrics(p)
		pxy.HandshakeTimeout = 200 * time.Millisecond
	})
	u, err := f.connect(t, f.auth, f.authority)
	require.NoError(t, err)
	defer u.Close()
	awaitUsageEnds(t, reg, 1)
	require.Equal(t, []string{"admission/timeout"}, usageEndings(t, reg))
}

func TestUsageTransportComposedUpstreamFailure(t *testing.T) {
	p, reg := newTestMetrics(t)
	f := newHopGateFixtureFor(t, "abcdefghijklmnopqrst", func(pxy *sshProxy) {
		pxy.instruments = newSSHRoutingInstruments(pxy.MetricsProvider)
		pxy.instruments.usage = newUsageMetrics(p)
		pxy.listener = listenerPublic
		pxy.authority = &fakeAuthority{}
		pxy.ConnDialer = &stockTestDialer{addr: "127.0.0.1:1"}
	})
	_, err := ssh.Dial("tcp", f.addr, &ssh.ClientConfig{User: f.route, Auth: []ssh.AuthMethod{ssh.PublicKeys(f.guest)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	require.Error(t, err)
	awaitUsageEnds(t, reg, 1)
	require.Equal(t, []string{"upstream/upstream"}, usageEndings(t, reg))
	require.Zero(t, usageValue(t, reg, "auth_seconds", nil))
}

func TestUsageTransportWebSocketTokens(t *testing.T) {
	for _, tc := range []struct {
		name, connection, upgrade string
		attempts                  float64
	}{
		{"connection only", "upgrade", "", 0},
		{"upgrade only", "", "websocket", 0},
		{"wrong connection", "keep-alive", "websocket", 0},
		{"wrong upgrade", "upgrade", "h2c", 0},
		{"mixed tokens", "keep-alive, UpGrAdE", "h2c, WebSocket", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, reg := newTestMetrics(t)
			h := &wsHandler{usage: newUsageMetrics(p), Logger: slog.New(slog.DiscardHandler)}
			r := httptest.NewRequest("GET", "/", nil)
			r.Header.Set("Connection", tc.connection)
			r.Header.Set("Upgrade", tc.upgrade)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			require.Equal(t, 400, w.Code)
			require.Equal(t, tc.attempts, usageValue(t, reg, "connections_total", nil))
			require.Equal(t, tc.attempts, usageValue(t, reg, "connection_ends_total", nil))
		})
	}
}

func TestUsageTransportSourceRefusal(t *testing.T) {
	prefixes, err := parseDenySources([]string{"127.0.0.0/8"})
	require.NoError(t, err)
	_, addr, reg, _ := stockTestProxy(t, time.Second, &stockTestDialer{addr: "127.0.0.1:1"}, func(p *sshProxy) { p.deny = sourceDeny{prefixes: prefixes}; p.listener = listenerPublic })
	c, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	n, err := c.Read(make([]byte, 256))
	require.Zero(t, n)
	require.ErrorIs(t, err, io.EOF)
	awaitUsageEnds(t, reg, 1)
	require.Equal(t, []string{"accept/refused"}, usageEndings(t, reg))
	require.Zero(t, usageValue(t, reg, "transport_bytes_total", nil))
}

func TestUsageTransportFurthestStage(t *testing.T) {
	p, reg := newTestMetrics(t)
	f := newHopGateFixtureFor(t, "abcdefghijklmnopqrst", func(pxy *sshProxy) {
		pxy.instruments = newSSHRoutingInstruments(pxy.MetricsProvider)
		pxy.instruments.usage = newUsageMetrics(p)
		pxy.listener = listenerPublic
		pxy.authority = &fakeAuthority{}
		pxy.ConnDialer = &stockTestDialer{addr: "127.0.0.1:1"}
	})
	// The first signed key reaches an upstream dial. A later key is refused by
	// local admission, which cannot erase the connection's observed progress.
	_, err := ssh.Dial("tcp", f.addr, &ssh.ClientConfig{User: f.route, Auth: []ssh.AuthMethod{ssh.PublicKeys(f.guest, certTestSigner(t))}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	require.Error(t, err)
	awaitUsageEnds(t, reg, 1)
	require.Equal(t, []string{"upstream/refused"}, usageEndings(t, reg))
	require.Zero(t, usageValue(t, reg, "auth_seconds", nil))
}

func TestUsageTransportGateTimerCause(t *testing.T) {
	for _, delegated := range []bool{false, true} {
		t.Run(map[bool]string{false: "mode_exchange", true: "delegated_assertion_reset"}[delegated], func(t *testing.T) {
			p, reg := newTestMetrics(t)
			options := func(pxy *sshProxy) {
				pxy.instruments = newSSHRoutingInstruments(pxy.MetricsProvider)
				pxy.instruments.usage = newUsageMetrics(p)
				pxy.HandshakeTimeout = 0 // The default stage is 30 seconds, beyond either five-second gate timer.
			}
			var f *hopGateFixture
			if delegated {
				f = delegatedGateHome(t, options)
			} else {
				f = newHopGateFixture(t, options)
			}
			u, err := f.connect(t, f.auth, f.authority)
			require.NoError(t, err)
			defer u.Close()
			var resetAt time.Time
			if delegated {
				// A later mode reply moves the assertion deadline beyond the original timer.
				time.Sleep(750 * time.Millisecond)
				resetAt = time.Now()
				_, err = negotiateHome(t.Context(), u, freshModeRequest(f.route))
				require.NoError(t, err)
			}
			ended := make(chan struct{})
			go func() {
				_ = u.conn.Wait()
				close(ended)
			}()
			select {
			case <-ended:
			case <-time.After(7 * time.Second):
				t.Fatal("the gate timer did not close the peer before the stage context")
			}
			if delegated {
				require.GreaterOrEqual(t, time.Since(resetAt), 5*time.Second, "the assertion did not receive its reset timer budget")
			}
			awaitUsageEnds(t, reg, 1)
			require.Equal(t, []string{"admission/timeout"}, usageEndings(t, reg))
			require.Zero(t, f.dialer.calls.Load())
			require.Zero(t, usageValue(t, reg, "connections_active", nil))
		})
	}
}

func TestUsageTransportAuthorityAdmissionCause(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		t.Run(map[bool]string{false: "deadline", true: "shutdown"}[shutdown], func(t *testing.T) {
			p, reg := newTestMetrics(t)
			authority := &fakeAuthority{}
			pending := make(chan context.Context, 1)
			authority.admitWith(func(ctx context.Context, _ *Guest, _ GuestRequest) (Admission, error) {
				pending <- ctx
				<-ctx.Done()
				return Admission{}, ctx.Err()
			})
			ts := newDelegatedTestServer(t, authority, func(s *Server) { s.MetricsProvider = p; s.HandshakeTimeout = 2 * time.Second })
			key := newProven(t).key
			dialed := make(chan error, 1)
			go func() {
				c, err := ssh.Dial("tcp", ts.addr, &ssh.ClientConfig{User: claimPrefix + "work", Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
				if c != nil {
					_ = c.Close()
				}
				dialed <- err
			}()
			var admissionCtx context.Context
			select {
			case admissionCtx = <-pending:
			case <-time.After(3 * time.Second):
				t.Fatal("Admit was not reached")
			}
			if shutdown {
				require.NoError(t, ts.Shutdown())
			}
			select {
			case err := <-dialed:
				require.Error(t, err)
			case <-time.After(3 * time.Second):
				t.Fatal("the pending admission did not end")
			}
			// The transport deadline can wake the client before the authority's
			// deadline timer runs. Join the context whose cause we assert below.
			select {
			case <-admissionCtx.Done():
			case <-time.After(3 * time.Second):
				t.Fatal("the authority admission context did not finish")
			}
			reason := "timeout"
			if shutdown {
				reason = "shutdown"
				require.ErrorIs(t, admissionCtx.Err(), context.Canceled)
			} else {
				require.ErrorIs(t, admissionCtx.Err(), context.DeadlineExceeded)
			}
			awaitUsageEnds(t, reg, 1)
			require.Equal(t, []string{"admission/" + reason}, usageEndings(t, reg))
			require.Zero(t, usageValue(t, reg, "auth_seconds", nil))
			require.Zero(t, usageValue(t, reg, "connections_active", nil))
		})
	}
}

func TestUsageTransportComposedKeyRefusal(t *testing.T) {
	for _, relayCert := range []bool{false, true} {
		t.Run(map[bool]string{false: "unclaimed_user", true: "relay_certificate_as_guest"}[relayCert], func(t *testing.T) {
			p, reg := newTestMetrics(t)
			authority := &fakeAuthority{}
			ts := newDelegatedTestServer(t, authority, func(s *Server) { s.MetricsProvider = p })
			user := "unknown-user"
			key := newProven(t).key
			if relayCert {
				user = claimPrefix + "work"
				var err error
				key, err = testCertSigner(user, ts.signer)
				require.NoError(t, err)
			}
			_, banners, err := dialDelegatedGuestAs(t, ts.addr, user, openSSHVersion, key)
			require.Error(t, err)
			require.Empty(t, *banners)
			awaitUsageEnds(t, reg, 1)
			require.Equal(t, []string{"handshake/refused"}, usageEndings(t, reg))
			require.Zero(t, usageValue(t, reg, "auth_seconds", nil))
			admissions, _ := authority.guests()
			require.Empty(t, admissions, "a pre-signature refusal reached authority admission")
		})
	}
}

func TestUsageTransportForwardGateRefusal(t *testing.T) {
	for _, replay := range []bool{true, false} {
		t.Run(map[bool]string{true: "replayed_assertion", false: "held_below_assertion"}[replay], func(t *testing.T) {
			p, reg := newTestMetrics(t)
			f := delegatedGateHome(t, func(pxy *sshProxy) {
				pxy.instruments = newSSHRoutingInstruments(pxy.MetricsProvider)
				pxy.instruments.usage = newUsageMetrics(p)
			})
			u, err := f.connect(t, f.auth, f.authority)
			require.NoError(t, err)
			defer u.Close()
			h, err := negotiateHome(t.Context(), u, freshModeRequest(f.route))
			require.NoError(t, err)
			admission := f.admissionOf(h)
			admission.Sequence = 5
			require.NoError(t, assertHomeAdmission(t.Context(), h, admission))
			awaitHost(t, f.peers)
			ch, requests, err := u.conn.OpenChannel("session", nil)
			require.NoError(t, err)
			defer func() { _ = ch.Close() }()
			go ssh.DiscardRequests(requests)
			_, err = ch.Write([]byte("forwarded"))
			require.NoError(t, err)
			b := make([]byte, 9)
			_, err = io.ReadFull(ch, b)
			require.NoError(t, err)
			require.Equal(t, "forwarded", string(b))
			name := upterm.GateAdmitRequestType
			body, err := proto.Marshal(admission)
			require.NoError(t, err)
			if !replay {
				name = upterm.GateHeldRequestType
				body, err = proto.Marshal(&GateHeldRequest{Protocol: 1, ModeNonce: h.(*remoteHome).nonce, Registration: gateRegistration(h.Ref()), Sequence: 4})
				require.NoError(t, err)
			}
			ok, _, _ := u.conn.SendRequest(name, true, body)
			require.False(t, ok)
			awaitUsageEnds(t, reg, 1)
			require.Equal(t, []string{"forward/refused"}, usageEndings(t, reg))
			require.EqualValues(t, 1, f.dialer.calls.Load())
			require.Equal(t, float64(1), usageValue(t, reg, "auth_seconds", nil))
			require.Zero(t, usageValue(t, reg, "connections_active", nil))
		})
	}
}

// Observe the real upstream read error without replacing any I/O behavior.
type usageReadErrorConn struct {
	net.Conn
	errors chan<- error
}

func (c usageReadErrorConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if err != nil {
		select {
		case c.errors <- err:
		default:
		}
	}
	return n, err
}

type usageBeforeSigner struct {
	ssh.Signer
	before func() error
}

func (s usageBeforeSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	if err := s.before(); err != nil {
		return nil, err
	}
	return s.Signer.Sign(r, data)
}

func TestUsageTransportRepeatedAdmissionCause(t *testing.T) {
	for _, refused := range []bool{true, false} {
		t.Run(map[bool]string{true: "later_key_refused", false: "later_upstream_failure"}[refused], func(t *testing.T) {
			const route = "abcdefghijklmnopqrst"
			first, second := certTestSigner(t), certTestSigner(t)
			stalled := stallingListener(t)
			gone := listenLoopback(t)
			unavailable := gone.Addr().String()
			require.NoError(t, gone.Close())
			readErrors := make(chan error, 1)
			var dialer *routeDialer
			dialer = &routeDialer{routes: map[string]func(context.Context) (net.Conn, error){"remote:2222": func(ctx context.Context) (net.Conn, error) {
				if dialer.calls.Load() == 1 {
					c, err := (&net.Dialer{}).DialContext(ctx, "tcp", stalled)
					if err != nil {
						return nil, err
					}
					return usageReadErrorConn{Conn: c, errors: readErrors}, nil
				}
				return (&net.Dialer{}).DialContext(ctx, "tcp", unavailable)
			}}}
			var local *Session
			proxy, addr, reg, _ := stockTestProxy(t, 4*time.Second, dialer, func(p *sshProxy) {
				p.listener = listenerPublic
				p.authority = &fakeAuthority{}
				p.NodeID = "ingress-machine"
				p.SessionManager = newSessionManagerWithStore(newMemorySessionStore(p.Logger), routing.NewEncodeDecoder(routing.ModeConsul))
				local = &Session{ID: route, NodeAddr: p.NodeAddr, Generation: 2, HostPublicKeys: []ssh.PublicKey{p.HostSigners[0].PublicKey()}, ClientAuthorizedKeys: []ssh.PublicKey{first.PublicKey()}, AuthorityHint: AuthorityLocal}
				registry := &gateFixtureRegistry{session: local}
				registry.current.Store(newLocalHome(RegistrationRef{Authority: AuthorityLocal, SessionID: route, RoutingID: route, Generation: 2, RunPublicKeys: [][]byte{p.HostSigners[0].PublicKey().Marshal()}, RegistrationID: []byte("local-host"), HomeNode: p.NodeAddr}))
				p.authorities = registry
				_, err := p.SessionManager.CreateSession(&Session{ID: route, NodeAddr: "remote:2222", Generation: 1, HostPublicKeys: local.HostPublicKeys, AuthorityHint: AuthorityLocal})
				require.NoError(t, err)
			})
			// Move the route only after the first key's refusal reached the client.
			// The second key really signs; its server-side admission sees the new home.
			secondSigner := usageBeforeSigner{Signer: second, before: func() error {
				if refused {
					_, err := proxy.SessionManager.CreateSession(local)
					return err
				}
				return nil
			}}
			var signatures atomic.Int32
			_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: route, Auth: []ssh.AuthMethod{ssh.PublicKeys(countingSigner{Signer: first, signed: &signatures}, countingSigner{Signer: secondSigner, signed: &signatures})}, HostKeyCallback: ssh.InsecureIgnoreHostKey()})
			require.Error(t, err)
			select {
			case readErr := <-readErrors:
				var timeout net.Error
				require.ErrorAs(t, readErr, &timeout)
				require.True(t, timeout.Timeout(), "the first upstream attempt must actually time out")
			case <-time.After(time.Second):
				t.Fatal("the first upstream timeout was not observed")
			}
			require.EqualValues(t, 2, signatures.Load(), "both keys must sign on the same live downstream handshake")
			awaitUsageEnds(t, reg, 1)
			reason := "upstream"
			dials := 2
			if refused {
				reason = "refused"
				dials = 1
			}
			require.EqualValues(t, dials, dialer.calls.Load())
			require.Equal(t, []string{"upstream/" + reason}, usageEndings(t, reg))
			require.Zero(t, usageValue(t, reg, "auth_seconds", nil))
			require.Zero(t, usageValue(t, reg, "connections_active", nil))
		})
	}
}
