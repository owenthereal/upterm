package server

import (
	"bytes"
	"context"
	"io"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	"github.com/owenthereal/upterm/ws"
	"github.com/pkg/sftp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// This suite catches counting a bridge twice, charging an intermediate node,
// losing extended data, and making delivery pressure part of guest forwarding.
// Existing stock-client ftests complement the contract hosts used here.
func TestUsageIntegration(t *testing.T) {
	for _, mode := range []string{"discard", "aggregate", "delivered", "saturated"} {
		for _, path := range []string{"native", "ws_shared", "ws_split"} {
			for _, remote := range []bool{false, true} {
				node := "local"
				if remote {
					node = "two_nodes"
				}
				t.Run(mode+"/"+path+"/"+node, func(t *testing.T) { usageIntegrationRoute(t, mode, path, remote) })
			}
		}
	}
	t.Run("mixed_channels_and_stderr", usageIntegrationChannels)
	t.Run("sftp_roundtrip", usageIntegrationSFTP)
	t.Run("idle_final", usageIntegrationIdle)
	t.Run("overlapping_adoptions", usageIntegrationOverlap)
	// These existing real admission/routing fixtures pin no-guest failures,
	// exact accepting sockets and route refresh alongside the combined cases.
	t.Run("delegated_admission", TestUsageRoutesDelegatedAdmission)
	t.Run("receiving_hop_and_refresh", TestUsageRoutesReceivingHop)
	t.Run("canceled_forward", TestUsageBindingForwardCancel)
	t.Run("accepting_socket_takeover", TestUsageBindingTakeover)
}

type usageIntegrationBlocked struct {
	entered chan struct{}
	active  atomic.Int32
	peak    atomic.Int32
	calls   atomic.Int32
}

func (s *usageIntegrationBlocked) Send(ctx context.Context, batch []usage.Record) usage.Result {
	n := s.active.Add(1)
	defer s.active.Add(-1)
	for old := s.peak.Load(); n > old && !s.peak.CompareAndSwap(old, n); old = s.peak.Load() {
	}
	if s.calls.Add(1) == 1 {
		close(s.entered)
	}
	<-ctx.Done()
	return usage.Result{Outcome: "cancelled"}
}

func usageIntegrationRoute(t *testing.T, mode, path string, remote bool) {
	var tracker *usageTracker
	var r *registrationUsage
	var registry *prometheus.Registry
	var reporting *usage.Reporting
	capture := &shutdownUsageSink{}
	blocked := &usageIntegrationBlocked{entered: make(chan struct{})}
	if mode == "delivered" || mode == "saturated" {
		identity, err := usage.NewIdentity("integration", "local", bytes.Repeat([]byte{7}, 32))
		require.NoError(t, err)
		var sink usage.Sink = capture
		if mode == "saturated" {
			sink = blocked
		}
		reporting = usage.NewReporting(identity, sink)
	}
	discardTransport := func(p *sshProxy) {
		if mode == "discard" {
			p.instruments = newSSHRoutingInstruments(p.MetricsProvider)
			p.instruments.usage = newUsageMetrics(nil)
		}
	}
	configure := func(p *sshProxy) {
		discardTransport(p)
		p.RefuseLegacyHops = false
		p.listener = listenerShared
		if path == "ws_split" {
			p.listener = listenerBridge
			if remote {
				p.listener = listenerInternal
			}
		}
		r, registry = usageRouteBinding(t, p, func(found *usageTracker) {
			tracker = found
			if mode == "discard" {
				tracker.metrics = newUsageMetrics(nil)
			}
			if reporting != nil {
				require.True(t, tracker.configureReporting(reporting.Identity, reporting.Start(tracker.metrics)))
			}
		})
	}
	home := newHopGateFixtureFor(t, sessionRoute, configure)
	t.Cleanup(func() {
		tracker.seal(time.Now())
		reporting.Seal()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		reporting.Close(ctx)
	})
	entry, signer := home.addr, home.signer
	var intermediate *prometheus.Registry
	if remote {
		_, entry, intermediate, signer = stockTestProxy(t, 4*time.Second, &stockTestDialer{addr: home.addr}, func(p *sshProxy) {
			discardTransport(p)
			p.NodeAddr, p.NodeID = "ingress:2222", "ingress-machine"
			p.SessionManager, p.HopSigners = home.proxy.SessionManager, []ssh.Signer{home.authority}
			p.listener = listenerShared
			if path == "ws_split" {
				p.listener = listenerBridge
			}
		})
	}
	var wsURL *url.URL
	var wsRegistry *prometheus.Registry
	if path != "native" {
		p, reg := newTestMetrics(t)
		wsRegistry = reg
		wsMetrics := newUsageMetrics(p)
		if mode == "discard" {
			wsMetrics = newUsageMetrics(nil)
		}
		h := &wsHandler{usage: wsMetrics, Logger: home.proxy.Logger, SessionManager: home.proxy.SessionManager, ConnDialer: sshProxyDialer{sshProxyAddr: entry, Logger: home.proxy.Logger}}
		ts := httptest.NewServer(h)
		t.Cleanup(ts.Close)
		var err error
		wsURL, err = url.Parse(ts.URL)
		require.NoError(t, err)
		wsURL.Scheme, wsURL.User = "ws", url.UserPassword(home.route, "")
	}
	if mode == "saturated" {
		// Fill the actual command-contract queue with idle registration finals.
		// The first batch is held in Send while the remaining queue overflows.
		for i := 0; i < 32; i++ {
			_, idle := reportingAdopt(t, tracker, time.Now())
			idle.retire("host_disconnect", time.Now())
		}
		select {
		case <-blocked.entered:
		case <-time.After(time.Second):
			t.Fatal("sender did not start")
		}
		for i := 0; i < 300; i++ {
			_, idle := reportingAdopt(t, tracker, time.Now())
			idle.retire("host_disconnect", time.Now())
		}
		require.Equal(t, 256.0, usageValue(t, registry, "export_queue_records", nil))
		require.Positive(t, usageValue(t, registry, "export_records_total", map[string]string{"status": "final", "outcome": "full"}))
	}
	clients := make([]*ssh.Client, 0, 2)
	for _, size := range []int{37, 53} {
		cfg := &ssh.ClientConfig{User: home.route, Auth: []ssh.AuthMethod{ssh.PublicKeys(home.guest)}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 3 * time.Second}
		var c *ssh.Client
		var err error
		if wsURL != nil {
			c, err = ws.NewSSHClient(wsURL, cfg, true, nil)
		} else {
			c, err = ssh.Dial("tcp", entry, cfg)
		}
		require.NoError(t, err)
		t.Cleanup(func() { _ = c.Close() })
		clients = append(clients, c)
		ch, reqs, err := c.OpenChannel("session", nil)
		require.NoError(t, err)
		go ssh.DiscardRequests(reqs)
		usageDeliver(t, ch, ch, size)
		require.NoError(t, ch.Close())
	}
	require.Eventually(t, func() bool { return r.totals().Bytes == 180 }, time.Second, time.Millisecond)
	require.Equal(t, uint64(2), r.totals().CurrentGuests)
	for _, c := range clients {
		_ = c.Close()
	}
	require.Eventually(t, func() bool { return r.totals().CurrentGuests == 0 }, time.Second, time.Millisecond)
	r.retire("host_disconnect", time.Now())
	total := r.totals()
	require.Equal(t, uint64(180), total.Bytes)
	var categories uint64
	for _, direction := range total.PayloadBytes {
		for _, n := range direction {
			categories += n
		}
	}
	require.Equal(t, total.Bytes, categories)
	require.Equal(t, uint64(90), total.PayloadBytes[0][0])
	require.Equal(t, uint64(90), total.PayloadBytes[1][0])
	require.Equal(t, uint64(2), total.GuestCount)
	if mode != "discard" {
		require.Equal(t, 180.0, usageValue(t, registry, "payload_bytes_total", nil))
		ingress := "unknown"
		if path == "ws_split" {
			ingress = "websocket"
		}
		require.Equal(t, 2.0, usageValue(t, registry, "guests_total", map[string]string{"ingress": ingress}))

	}
	if intermediate != nil {
		require.Zero(t, usageValue(t, intermediate, "payload_bytes_total", nil))
		require.Zero(t, usageValue(t, intermediate, "guests_total", nil))
	}
	if wsRegistry != nil {
		if mode == "discard" {
			require.Zero(t, usageValue(t, wsRegistry, "transport_bytes_total", nil))
		} else {
			require.Greater(t, usageValue(t, wsRegistry, "transport_bytes_total", nil), 180.0)
		}
	}
	if reporting != nil {
		require.Equal(t, uint64(106), total.MaxGuestBytes)
		require.Equal(t, [3]uint64{2, 2, 2}, total.EntriesLE)
		require.Equal(t, total.EntriesLE, total.ExitsLE)
		tracker.seal(time.Now())
		reporting.BeginStop(time.Now())
		reporting.Seal()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		reporting.Close(ctx)
		if mode == "delivered" {
			records := capture.snapshot()
			require.Len(t, records, 1)
			require.Equal(t, "final", records[0].Status)
			require.Equal(t, total, records[0].Totals)
			usageIntegrationRecord(t, records[0])
		} else {
			require.Equal(t, int32(1), blocked.peak.Load())
			require.Zero(t, usageValue(t, registry, "export_queue_records", nil))
			require.Equal(t, 333.0, usageValue(t, registry, "summary_due_total", map[string]string{"status": "final"}))
		}
	} else {
		require.Empty(t, capture.snapshot())
		require.Zero(t, usageValue(t, registry, "summary_due_total", nil))
	}
}

// Independent literal field names catch accidental identity/payload additions
// to the value crossing the sink boundary. Wire allowlisting is tested by OTLP.
func usageIntegrationRecord(t *testing.T, r usage.Record) {
	t.Helper()
	allowed := map[string]bool{}
	for _, key := range []string{"SchemaVersion", "Sequence", "DeploymentScope", "Region", "KeyVersion", "Session", "Registration", "Generation", "AdoptedAt", "ObservedAt", "RetiredAt", "Status", "Completeness", "EndReason", "Totals"} {
		allowed[key] = true
	}
	for _, key := range []string{"Bytes", "PayloadBytes", "Channels", "EntriesLE", "ExitsLE", "GuestCount", "CurrentGuests", "PeakGuests", "MaxGuestBytes", "PeakMinuteBytes", "ActiveDuration", "FirstGuestDelay", "FirstUseDelay", "LastGuestExitDelay", "HasFirstGuest", "HasFirstUse", "HasLastGuestExit"} {
		allowed[key] = true
	}
	totalsType := reflect.TypeOf(r.Totals)
	for i := 0; i < totalsType.NumField(); i++ {
		require.True(t, allowed[totalsType.Field(i).Name], "unapproved total field %s", totalsType.Field(i).Name)
	}
	typ := reflect.TypeOf(r)
	for i := 0; i < typ.NumField(); i++ {
		require.True(t, allowed[typ.Field(i).Name], "unapproved sink field %s", typ.Field(i).Name)
	}
	require.Equal(t, "complete_so_far", r.Completeness)
	require.NotContains(t, r.Session, sessionRoute)
	require.Len(t, r.Session, 32)
	require.Len(t, r.Registration, 32)
}

func usageIntegrationReporting(t *testing.T) (*usageTracker, *usage.Reporting, *shutdownUsageSink) {
	t.Helper()
	reporting, sink := shutdownUsageReporting(t)
	tracker := newUsageTracker(newUsageMetrics(nil), nil)
	require.True(t, tracker.configureReporting(reporting.Identity, reporting.Start(tracker.metrics)))
	t.Cleanup(func() { tracker.seal(time.Now()); reporting.Seal() })
	return tracker, reporting, sink
}
func usageIntegrationFlush(t *testing.T, tracker *usageTracker, r *usage.Reporting, sink *shutdownUsageSink) []usage.Record {
	t.Helper()
	tracker.seal(time.Now())
	r.BeginStop(time.Now())
	r.Seal()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	r.Close(ctx)
	return sink.snapshot()
}
func usageIntegrationIdle(t *testing.T) {
	tracker, reporting, sink := usageIntegrationReporting(t)
	_, r := reportingAdopt(t, tracker, time.Now())
	tracker.checkpoint(time.Now().Add(time.Hour))
	require.Empty(t, sink.snapshot())
	r.retire("host_disconnect", time.Now())
	records := usageIntegrationFlush(t, tracker, reporting, sink)
	require.Len(t, records, 1)
	require.Equal(t, "final", records[0].Status)
	require.Zero(t, records[0].Bytes)
	require.Zero(t, records[0].GuestCount)
}
func usageIntegrationChannels(t *testing.T) {
	tracker, reporting, sink := usageIntegrationReporting(t)
	_, r := reportingAdopt(t, tracker, time.Now())
	client, host, cancel, done := usageForwardPair(t, registrationGuest(t, r, time.Now()))
	for _, tc := range []struct {
		kind, request string
	}{{"session", "shell"}, {"session", "exec"}, {"direct-tcpip", ""}} {
		ch, reqs, remote, remoteReqs := usageOpen(t, client, host, tc.kind)
		if tc.request != "" {
			usageRequest(t, ch, remoteReqs, tc.request, nil, true)
		}
		go ssh.DiscardRequests(reqs)
		go ssh.DiscardRequests(remoteReqs)
		usageDeliver(t, remote, ch, 11)
		// Concurrent stdout and stderr readers/writers exercise both copy workers.
		finished := make(chan struct{})
		go func() { defer close(finished); usageDeliver(t, ch.Stderr(), remote.Stderr(), 17) }()
		usageDeliver(t, ch, remote, 23)
		<-finished
		_ = ch.Close()
		_ = remote.Close()
	}
	cancel()
	_ = forwardTestReceive(t, done)
	r.retire("host_disconnect", time.Now())
	records := usageIntegrationFlush(t, tracker, reporting, sink)
	require.Len(t, records, 1)
	require.Equal(t, [5]uint64{0, 11, 11, 0, 11}, records[0].PayloadBytes[0])
	require.Equal(t, [5]uint64{0, 40, 40, 0, 40}, records[0].PayloadBytes[1])
	require.Equal(t, uint64(153), records[0].Bytes)
	require.Equal(t, [3]uint64{2, 1, 0}, records[0].Channels)
	require.Zero(t, records[0].CurrentGuests)
}

type usageIntegrationWire struct {
	io.ReadWriteCloser
	read, written atomic.Uint64
}

func (c *usageIntegrationWire) Read(p []byte) (int, error) {
	n, e := c.ReadWriteCloser.Read(p)
	c.read.Add(uint64(n))
	return n, e
}
func (c *usageIntegrationWire) Write(p []byte) (int, error) {
	n, e := c.ReadWriteCloser.Write(p)
	c.written.Add(uint64(n))
	return n, e
}
func usageIntegrationSFTP(t *testing.T) {
	tracker, reporting, sink := usageIntegrationReporting(t)
	_, r := reportingAdopt(t, tracker, time.Now())
	client, host, cancel, done := usageForwardPair(t, registrationGuest(t, r, time.Now()))
	guest := ssh.NewClient(client.conn, client.channels, client.requests)
	defer func() { _ = guest.Close() }()
	wire := &usageIntegrationWire{}
	served := make(chan error, 1)
	go func() {
		incoming := <-host.channels
		ch, reqs, err := incoming.Accept()
		if err != nil {
			served <- err
			return
		}
		defer func() { _ = ch.Close() }()
		req := <-reqs
		if req.Type != "subsystem" || !bytes.Equal(req.Payload, ssh.Marshal(struct{ Name string }{"sftp"})) {
			served <- io.ErrUnexpectedEOF
			return
		}
		if err = req.Reply(true, nil); err != nil {
			served <- err
			return
		}
		go ssh.DiscardRequests(reqs)
		wire.ReadWriteCloser = ch
		server, err := sftp.NewServer(wire)
		if err != nil {
			served <- err
			return
		}
		err = server.Serve()
		_ = server.Close()
		served <- err
	}()
	transfer, err := sftp.NewClient(guest)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "synthetic.bin")
	payload := bytes.Repeat([]byte("sftp payload\x00"), 4096)
	file, err := transfer.Create(path)
	require.NoError(t, err)
	n, err := file.Write(payload)
	require.NoError(t, err)
	require.Equal(t, len(payload), n)
	require.NoError(t, file.Close())
	file, err = transfer.Open(path)
	require.NoError(t, err)
	got, err := io.ReadAll(file)
	require.NoError(t, err)
	require.Equal(t, payload, got)
	require.NoError(t, file.Close())
	require.NoError(t, transfer.Close())
	require.NoError(t, forwardTestReceive(t, served))
	_ = guest.Close()
	cancel()
	_ = forwardTestReceive(t, done)
	r.retire("host_disconnect", time.Now())
	records := usageIntegrationFlush(t, tracker, reporting, sink)
	require.Len(t, records, 1)
	require.Greater(t, wire.read.Load(), uint64(len(payload)))
	require.Greater(t, wire.written.Load(), uint64(len(payload)))
	require.Equal(t, wire.read.Load(), records[0].PayloadBytes[0][3])
	require.Equal(t, wire.written.Load(), records[0].PayloadBytes[1][3])
	require.Equal(t, wire.read.Load()+wire.written.Load(), records[0].Bytes)
	require.Equal(t, records[0].Bytes, records[0].MaxGuestBytes)
	require.Zero(t, records[0].CurrentGuests)
}
func usageIntegrationOverlap(t *testing.T) {
	tracker, reporting, sink := usageIntegrationReporting(t)
	oldHome, old := reportingAdopt(t, tracker, time.Now())
	client, host, cancel, done := usageForwardPair(t, registrationGuest(t, old, time.Now()))
	ch, reqs, remote, remoteReqs := usageOpen(t, client, host, "session")
	go ssh.DiscardRequests(reqs)
	go ssh.DiscardRequests(remoteReqs)
	usageDeliver(t, ch, remote, 19)
	old.retire("superseded", time.Now())
	nextHome, next := reportingAdopt(t, tracker, time.Now())
	require.Equal(t, oldHome.Ref(), nextHome.Ref())
	second, secondHost, cancelSecond, doneSecond := usageForwardPair(t, registrationGuest(t, next, time.Now()))
	ch2, reqs2, remote2, remoteReqs2 := usageOpen(t, second, secondHost, "session")
	go ssh.DiscardRequests(reqs2)
	go ssh.DiscardRequests(remoteReqs2)
	usageDeliver(t, ch2, remote2, 31)
	usageDeliver(t, ch, remote, 23)
	require.Empty(t, sink.snapshot(), "retirement cannot finalize a live guest")
	cancel()
	_ = forwardTestReceive(t, done)
	next.retire("forward_cancel", time.Now())
	usageDeliver(t, ch2, remote2, 37)
	cancelSecond()
	_ = forwardTestReceive(t, doneSecond)
	records := usageIntegrationFlush(t, tracker, reporting, sink)
	require.Len(t, records, 2)
	require.Equal(t, uint64(42), records[0].Bytes)
	require.Equal(t, uint64(68), records[1].Bytes)
	require.Equal(t, records[0].Session, records[1].Session)
	require.NotEqual(t, records[0].Registration, records[1].Registration)
	for _, r := range records {
		require.Equal(t, "final", r.Status)
		require.Zero(t, r.CurrentGuests)
		require.Equal(t, [3]uint64{1, 1, 1}, r.ExitsLE)
	}
}
