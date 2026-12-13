package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	ssh "charm.land/ssh"
	"github.com/owenthereal/upterm/host/api"
	"github.com/owenthereal/upterm/routing"
	"github.com/owenthereal/upterm/upterm"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"
)

type usageBindingFixture struct {
	t       *testing.T
	tracker *usageTracker
	metrics *prometheus.Registry
	work    *sshWorkRef
	daemon  *sshd
	handler *streamlocalForwardHandler
	dialer  SessionDialListener
	now     time.Time
}

func newUsageBindingFixture(t *testing.T, network string) *usageBindingFixture {
	t.Helper()
	p, metrics := newTestMetrics(t)
	logger := slog.New(slog.DiscardHandler)
	sm := newSessionManagerWithStore(newMemorySessionStore(logger), routing.NewEncodeDecoder(routing.ModeEmbedded))
	work := newTestSSHWork(t)
	sessions := newLocalSessions(work.owner, p, sm, logger)
	var provider NetworkProvider = &MemoryProvider{}
	if network == "unix" {
		if runtime.GOOS == "windows" {
			t.Skip("Unix sockets unavailable")
		}
		provider = unixProvider(t)
	} else {
		require.NoError(t, provider.SetOpts(nil))
	}
	dialer := provider.Session()
	tracker := newUsageTracker(newUsageMetrics(p), dialer)
	handler := newStreamlocalForwardHandler(work.owner, sm, dialer, sessions, logger)
	handler.usage = tracker
	daemon := &sshd{SessionManager: sm, sessions: sessions, forwardHandler: handler, Logger: logger, usage: tracker}
	return &usageBindingFixture{t, tracker, metrics, work, daemon, handler, dialer, time.Date(2026, 12, 12, 10, 0, 0, 0, time.UTC)}
}
func (f *usageBindingFixture) adopt() (*Registration, *registrationUsage) {
	f.t.Helper()
	// Route loss permits the same metadata to be registered again while the
	// old local home/listener is still present. Keep both resources for the race.
	f.daemon.sessions.mu.Lock()
	current := f.daemon.sessions.regs["binding"]
	f.daemon.sessions.mu.Unlock()
	if current != nil {
		require.NoError(f.t, f.daemon.SessionManager.Release(context.Background(), current.reg))
	}
	signer, err := gossh.ParsePrivateKey([]byte(TestPrivateKeyContent))
	require.NoError(f.t, err)
	reg, _, err := f.daemon.SessionManager.Register(context.Background(), &Session{ID: "binding", NodeAddr: "127.0.0.1:2222", HostPublicKeys: []gossh.PublicKey{signer.PublicKey()}})
	require.NoError(f.t, err)
	ctx, _ := newTestConnContext(f.t)
	ok, body := f.daemon.adopt(f.work, ctx, reg, nil)
	require.True(f.t, ok, string(body))
	f.tracker.mu.Lock()
	r := f.tracker.registrations[reg.home]
	f.tracker.mu.Unlock()
	return reg, r
}
func (f *usageBindingFixture) bind(reg *Registration) net.Listener {
	f.t.Helper()
	ln, err := f.handler.bind(f.work, reg)
	require.NoError(f.t, err)
	f.t.Cleanup(func() { f.handler.untrack(reg) })
	return ln
}
func (f *usageBindingFixture) connected(ln net.Listener, dial func() (net.Conn, error)) net.Conn {
	f.t.Helper()
	accepted := make(chan net.Conn, 1)
	go func() { c, _ := ln.Accept(); accepted <- c }()
	c, err := dial()
	require.NoError(f.t, err)
	f.t.Cleanup(func() { _ = c.Close() })
	select {
	case peer := <-accepted:
		require.NotNil(f.t, peer)
		f.t.Cleanup(func() { _ = peer.Close() })
	case <-time.After(5 * time.Second):
		f.t.Fatal("local listener did not accept")
	}
	return c
}
func (f *usageBindingFixture) dial(ln net.Listener) net.Conn {
	return f.connected(ln, func() (net.Conn, error) {
		cd := sidewayConnDialer{NodeAddr: "127.0.0.1:2222", SessionDialListener: f.dialer, usage: f.tracker}
		return cd.DialContext(f.t.Context(), &api.Identifier{Type: api.Identifier_CLIENT, Id: "binding", NodeAddr: cd.NodeAddr})
	})
}
func usageRefs(r *registrationUsage) uint64 { r.mu.Lock(); defer r.mu.Unlock(); return r.refs }
func usageIncomplete(r *registrationUsage) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.incomplete
}

// A stable stock dial with no gate Home must retain the accepting owner.
func TestUsageBindingLegacyLocal(t *testing.T) {
	for _, network := range []string{"mem", "unix"} {
		t.Run(network, func(t *testing.T) {
			f := newUsageBindingFixture(t, network)
			reg, original := f.adopt()
			require.NotNil(t, original)
			first := &upstreamConn{raw: f.dial(f.bind(reg))}
			require.Nil(t, first.home)
			guest := first.takeUsage(first.home, Ingress_INGRESS_UNSPECIFIED, f.now)
			require.NotNil(t, guest)
			attributedOwner := guest.registration
			require.Same(t, original, attributedOwner)
			guest.credit(usageHostToGuest, usageUnknown, 17)
			guest.exit(f.now)
			require.Equal(t, uint64(17), original.totals().Bytes)
			require.Nil(t, first.takeUsage(nil, Ingress_INGRESS_SSH, f.now))
		})
	}
}

// Same metadata cannot transfer an old connection to the replacement home.
func TestUsageBindingTakeover(t *testing.T) {
	for _, network := range []string{"mem", "unix"} {
		for _, stage := range []string{"before dial", "before validation", "after validation"} {
			t.Run(network+"/"+stage, func(t *testing.T) {
				f := newUsageBindingFixture(t, network)
				reg, original := f.adopt()
				require.NotNil(t, original)
				ln := f.bind(reg)
				var raw net.Conn
				var pending *usageDial
				if stage != "before dial" {
					pending = f.tracker.reserve(f.dialer, reg.ID())
					raw = f.connected(ln, func() (net.Conn, error) { return f.dialer.DialContext(t.Context(), reg.ID()) })
					if stage == "after validation" {
						var err error
						raw, err = pending.complete(raw, nil)
						require.NoError(t, err)
					}
				}
				next, successor := f.adopt()
				require.NotNil(t, successor)
				rReason := func() string { original.mu.Lock(); defer original.mu.Unlock(); return original.endReason }()
				require.Equal(t, "superseded", rReason)
				require.Equal(t, reg.home.Ref(), next.home.Ref())
				require.NotSame(t, reg.home, next.home)
				nextLn := f.bind(next) // bind evicts the stale listener under its existing lock.
				switch stage {
				case "before dial":
					raw = f.dial(nextLn)
				case "before validation":
					var err error
					raw, err = pending.complete(raw, nil)
					require.NoError(t, err)
				}
				require.False(t, f.handler.untrack(reg), "late untrack must leave successor binding intact")
				upstream := &upstreamConn{raw: raw}
				guest := upstream.takeUsage(nil, Ingress_INGRESS_UNSPECIFIED, f.now)
				require.NotNil(t, guest)
				guest.credit(usageHostToGuest, usageUnknown, 23)
				guest.exit(f.now)
				if stage == "before dial" {
					require.Same(t, successor, guest.registration)
					require.Zero(t, original.totals().GuestCount)
				} else {
					require.Zero(t, successor.totals().GuestCount)
					if stage == "before validation" {
						unresolvedOnAmbiguousDial := int(registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
						require.Equal(t, 1, unresolvedOnAmbiguousDial)
						require.Equal(t, 23.0, registrationMetric(t, f.metrics, "unresolved_bytes_total", nil))
						require.True(t, usageIncomplete(original))
						require.True(t, usageIncomplete(successor))
					} else {
						require.Same(t, original, guest.registration)
						require.Equal(t, uint64(23), original.totals().Bytes)
					}
				}
				outstandingPinsAfterFailure := usageRefs(original) + usageRefs(successor)
				require.Zero(t, outstandingPinsAfterFailure)
			})
		}
	}
}

func TestUsageBindingAdoption(t *testing.T) {
	t.Run("pending rebuild and replacement", func(t *testing.T) {
		f := newUsageBindingFixture(t, "mem")
		pendingAdoptions := int(registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "adopted"}))
		require.Zero(t, pendingAdoptions)
		reg, r := f.adopt()
		require.NotNil(t, r)
		rebuilt, err := f.daemon.SessionManager.store.Reregister(t.Context(), reg)
		require.NoError(t, err)
		require.True(t, f.daemon.sessions.replace(rebuilt))
		f.tracker.adopt(rebuilt.home, f.now)
		adoptionsAcrossLeaseRebuild := int(registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "adopted"}))
		require.Equal(t, 1, adoptionsAcrossLeaseRebuild)
		_, next := f.adopt()
		require.NotSame(t, r, next)
		adoptionsAfterReplacement := int(registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "adopted"}))
		require.Equal(t, 2, adoptionsAfterReplacement)
	})
	t.Run("disconnect while confirmation is in flight", func(t *testing.T) {
		f := newUsageBindingFixture(t, "mem")
		ctx, cancel := newTestConnContext(t)
		gate := newOwnershipGate()
		t.Cleanup(gate.release)
		f.daemon.beforeConfirm = func(*Registration) { gate.hold() }
		reg, _, err := f.daemon.SessionManager.Register(t.Context(), &Session{ID: "binding", NodeAddr: "127.0.0.1:2222"})
		require.NoError(t, err)
		done := make(chan bool, 1)
		go func() { ok, _ := f.daemon.adopt(f.work, ctx, reg, nil); done <- ok }()
		receiveWithin(t, gate.entered, "adoption never reached confirmation")
		cancel()
		gate.release()
		require.False(t, <-done)
		adoptionsAfterMidStoreDisconnect := int(registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "adopted"}))
		finalsAfterMidStoreDisconnect := int(registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "ended"}))
		require.Zero(t, adoptionsAfterMidStoreDisconnect)
		require.Zero(t, finalsAfterMidStoreDisconnect)
	})
}

// Withdrawal must record its cause before untrack's generic cleanup runs.
func TestUsageBindingDelegatedFence(t *testing.T) {
	p, metrics := newTestMetrics(t)
	tracker := newUsageTracker(newUsageMetrics(p), nil)
	srv := delegatedSSHD(t, &fakeAuthority{}, func(s *sshd) { s.usage = tracker; tracker.provider = s.SessionDialListener })
	proof := newProven(t)
	host := originHost(t, srv, "usage", Ingress_INGRESS_SSH)
	ok, body := sendCreate(t, host, originRequest(t, proof, "usage", 1))
	require.True(t, ok, string(body))
	home, ok := srv.sshd.Lookup(proof.id())
	require.True(t, ok)
	tracker.mu.Lock()
	r := tracker.registrations[home.(*localHome)]
	tracker.mu.Unlock()
	require.NotNil(t, r)
	srv.sshd.delegated.mu.Lock()
	var adopted *delegatedHost
	for _, h := range srv.sshd.delegated.hosts {
		adopted = h
	}
	srv.sshd.delegated.mu.Unlock()
	require.NotNil(t, adopted)
	reg := slotOf(srv, proof.id()).reg
	release := adopted.withdraw()
	require.NotNil(t, release)
	r.mu.Lock()
	retirementCauses := []string{r.endReason}
	r.mu.Unlock()
	require.Equal(t, []string{"other"}, retirementCauses)
	release()
	srv.sshd.sessions.end(reg)
	require.Equal(t, 1.0, registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "ended"}))
}

// Parent cancellation calls raw.Close asynchronously. Barriers choose which
// side owns the pin, and repeated closes/takes cannot change that choice.
func TestUsageBindingCloseRace(t *testing.T) {
	for _, closeFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "close first", false: "transfer first"}[closeFirst], func(t *testing.T) {
			f := newUsageBindingFixture(t, "mem")
			reg, r := f.adopt()
			require.NotNil(t, r)
			raw := f.dial(f.bind(reg))
			upstream := &upstreamConn{raw: raw}
			require.Equal(t, uint64(1), usageRefs(r))
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			gate := newOwnershipGate()
			t.Cleanup(gate.release)
			closed := make(chan struct{})
			stop := context.AfterFunc(parent, func() { gate.hold(); _ = raw.Close(); close(closed) })
			defer stop()
			cancel()
			receiveWithin(t, gate.entered, "parent callback did not enter")
			if closeFirst {
				gate.release()
				receiveWithin(t, closed, "raw close did not finish")
			}
			guest := upstream.takeUsage(nil, Ingress_INGRESS_SSH, f.now)
			if closeFirst {
				guestWhenCloseWins := guest
				require.Nil(t, guestWhenCloseWins)
				unresolvedAfterCancellation := int(registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
				require.Zero(t, unresolvedAfterCancellation)
				releasesWhenCloseWins := int(1 - usageRefs(r))
				require.Equal(t, 1, releasesWhenCloseWins)
			} else {
				require.NotNil(t, guest)
				gate.release()
				receiveWithin(t, closed, "raw close did not finish")
				require.Equal(t, uint64(1), usageRefs(r), "socket close released transferred pin")
				guest.exit(f.now)
				guest.exit(f.now)
				guestExitsWhenTransferWins := int(r.totals().GuestCount - r.totals().CurrentGuests)
				require.Equal(t, 1, guestExitsWhenTransferWins)
			}
			_ = raw.Close()
			require.Nil(t, upstream.takeUsage(nil, Ingress_INGRESS_SSH, f.now))
			pinsAfterBothOrders := usageRefs(r)
			require.Zero(t, pinsAfterBothOrders)
		})
	}
}

// An ambiguous connection that never forwards is not a measured gap.
func TestUsageBindingAbandonedAmbiguity(t *testing.T) {
	f := newUsageBindingFixture(t, "mem")
	reg, r := f.adopt()
	ln := f.bind(reg)
	pending := f.tracker.reserve(f.dialer, reg.ID())
	raw := f.connected(ln, func() (net.Conn, error) { return f.dialer.DialContext(t.Context(), reg.ID()) })
	next, successor := f.adopt()
	f.bind(next)
	wrapped, err := pending.complete(raw, nil)
	require.NoError(t, err)
	require.Equal(t, uint64(1), usageRefs(r))
	require.Equal(t, uint64(1), usageRefs(successor))
	require.NoError(t, wrapped.Close())
	require.Nil(t, (&upstreamConn{raw: wrapped}).takeUsage(nil, Ingress_INGRESS_SSH, f.now))
	require.False(t, usageIncomplete(r))
	require.False(t, usageIncomplete(successor))
	require.Zero(t, usageRefs(r)+usageRefs(successor))
	require.Zero(t, registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
	f.tracker.mu.Lock()
	_, retained := f.tracker.registrations[reg.home]
	f.tracker.mu.Unlock()
	require.False(t, retained, "drained old registration remained in tracker")
}

type usageUnsupportedProvider struct{ SessionDialListener }

func TestUsageBindingProviderAndHome(t *testing.T) {
	for _, network := range []string{"mem", "unix"} {
		for _, kind := range []string{"unsupported provider", "different provider", "different home", "remote home"} {
			t.Run(network+"/"+kind, func(t *testing.T) {
				f := newUsageBindingFixture(t, network)
				reg, r := f.adopt()
				ln := f.bind(reg)
				dialer := f.dialer
				var home Home
				switch kind {
				case "unsupported provider":
					dialer = usageUnsupportedProvider{f.dialer}
				case "different provider":
					other := newUsageBindingFixture(t, network)
					otherReg, _ := other.adopt()
					ln = other.bind(otherReg)
					dialer = other.dialer
				case "different home":
					home = newLocalHome(reg.home.Ref())
				case "remote home":
					home = &remoteHome{}
				}
				raw := f.connected(ln, func() (net.Conn, error) { return f.tracker.dial(t.Context(), dialer, reg.ID()) })
				g := (&upstreamConn{raw: raw}).takeUsage(home, Ingress_INGRESS_SSH, f.now)
				require.NotNil(t, g)
				g.credit(usageHostToGuest, usageExec, 19)
				g.exit(f.now)
				g.credit(usageGuestToHost, usageUnknown, 11)
				require.Zero(t, r.totals().GuestCount)
				require.Zero(t, r.totals().Bytes)
				require.True(t, usageIncomplete(r))
				require.Zero(t, usageRefs(r))
				require.Equal(t, 1.0, registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
				require.Equal(t, 19.0, registrationMetric(t, f.metrics, "unresolved_bytes_total", nil))
			})
		}
	}
	t.Run("remote transport", func(t *testing.T) {
		a, b := net.Pipe()
		defer func() { _ = a.Close() }()
		defer func() { _ = b.Close() }()
		require.Nil(t, (&upstreamConn{raw: a}).takeUsage(nil, Ingress_INGRESS_SSH, time.Now()))
	})
}

func TestUsageBindingRetainedAndFrozen(t *testing.T) {
	for _, freeze := range []bool{false, true} {
		t.Run(map[bool]string{false: "drain", true: "cutoff"}[freeze], func(t *testing.T) {
			f := newUsageBindingFixture(t, "mem")
			reg, r := f.adopt()
			raw := f.dial(f.bind(reg))
			f.handler.untrack(reg)
			f.tracker.mu.Lock()
			retained := f.tracker.registrations[reg.home]
			f.tracker.mu.Unlock()
			require.Same(t, r, retained)
			require.Equal(t, uint64(1), usageRefs(r))
			require.Zero(t, registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "ended"}))
			if freeze {
				r.freeze(f.now)
			}
			g := (&upstreamConn{raw: raw}).takeUsage(nil, Ingress_INGRESS_SSH, f.now)
			require.NotNil(t, g)
			g.credit(usageHostToGuest, usageUnknown, 29)
			_ = raw.Close()
			require.Equal(t, uint64(1), usageRefs(r))
			g.exit(f.now)
			if freeze {
				require.Zero(t, r.totals().GuestCount)
				require.Zero(t, r.totals().Bytes)
				require.Equal(t, 29.0, registrationMetric(t, f.metrics, "late_bytes_total", nil))
			} else {
				require.Equal(t, uint64(29), r.totals().Bytes)
			}
			require.Zero(t, usageRefs(r))
			require.Zero(t, registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
			f.tracker.mu.Lock()
			_, retainedAfter := f.tracker.registrations[reg.home]
			f.tracker.mu.Unlock()
			require.False(t, retainedAfter)
			require.Equal(t, 1.0, registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "ended"}))
		})
	}
}

func TestUsageBindingFailedDial(t *testing.T) {
	for _, network := range []string{"mem", "unix"} {
		t.Run(network, func(t *testing.T) {
			f := newUsageBindingFixture(t, network)
			reg, r := f.adopt()
			f.bind(reg)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			raw, err := f.tracker.dial(ctx, f.dialer, reg.ID())
			require.Error(t, err)
			require.Nil(t, raw)
			require.Zero(t, usageRefs(r))
			require.False(t, usageIncomplete(r))
			require.Zero(t, registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
		})
	}
}

// The listener actor can observe disconnect before adopt's cleanup goroutine.
// Its first retirement must retain that proven cause.
func TestUsageBindingHostDisconnectCause(t *testing.T) {
	f := newUsageBindingFixture(t, "mem")
	reg, _, err := f.daemon.SessionManager.Register(t.Context(), &Session{ID: "binding", NodeAddr: "node"})
	require.NoError(t, err)
	_, err = f.daemon.sessions.add(f.work, reg, nil)
	require.NoError(t, err)
	f.tracker.adopt(reg.home, f.now)
	f.tracker.mu.Lock()
	r := f.tracker.registrations[reg.home]
	f.tracker.mu.Unlock()
	ctx, cancel := newTestConnContext(t)
	ownSession(ctx, reg)
	srv := &ssh.Server{ReversePortForwardingCallback: func(ssh.Context, string, uint32) bool { return true }}
	ok, _ := f.handler.Handler(ctx, srv, &gossh.Request{Type: streamlocalForwardChannelType, Payload: gossh.Marshal(streamlocalChannelForwardMsg{SocketPath: reg.ID()})})
	require.True(t, ok)
	cancel()
	receiveWithin(t, reg.home.Done(), "listener did not retire disconnected host")
	r.mu.Lock()
	reason := r.endReason
	r.mu.Unlock()
	require.Equal(t, "host_disconnect", reason)
}

// Drain's direct obligation fence is earlier than both host withdrawal and
// listener cleanup; an operator drain has no shutdown-specific cause.
func TestUsageBindingDelegatedDrain(t *testing.T) {
	p, metrics := newTestMetrics(t)
	tracker := newUsageTracker(newUsageMetrics(p), nil)
	srv := delegatedSSHD(t, &fakeAuthority{}, func(s *sshd) { s.usage = tracker; tracker.provider = s.SessionDialListener })
	proof := newProven(t)
	host := originHost(t, srv, "usage-drain", Ingress_INGRESS_SSH)
	ok, body := sendCreate(t, host, originRequest(t, proof, "usage-drain", 1))
	require.True(t, ok, string(body))
	home, ok := srv.sshd.Lookup(proof.id())
	require.True(t, ok)
	tracker.mu.Lock()
	r := tracker.registrations[home.(*localHome)]
	tracker.mu.Unlock()
	require.NotNil(t, r)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.NoError(t, srv.sshd.delegated.Drain(ctx))
	r.mu.Lock()
	reason := r.endReason
	r.mu.Unlock()
	require.Equal(t, "other", reason)
	require.Equal(t, 1.0, registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "ended"}))
	tracker.mu.Lock()
	n := len(tracker.registrations)
	tracker.mu.Unlock()
	require.Zero(t, n)
}

func TestUsageBindingRetiredAdoption(t *testing.T) {
	for _, cause := range []string{"other", "cutoff"} {
		t.Run(cause, func(t *testing.T) {
			f := newUsageBindingFixture(t, "mem")
			home := newLocalHome(RegistrationRef{})
			if cause == "other" {
				home.retire()
			} else {
				f.tracker.seal(f.now)
			}
			f.tracker.adopt(home, f.now)
			require.Zero(t, registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "adopted"}))
			require.Zero(t, registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "ended"}))
		})
	}
}

type usageDeadlineFailure struct {
	net.Conn
	failAt, calls int
}

func (c *usageDeadlineFailure) SetDeadline(deadline time.Time) error {
	c.calls++
	if c.calls == c.failAt {
		return errUsageDeadline
	}
	return c.Conn.SetDeadline(deadline)
}

var errUsageDeadline = errors.New("test deadline failure")

// Exercise upstreamAttempt's actual failure exits, including the parent
// AfterFunc close, with SSH handshakes over the bound local memory socket.
func TestUsageBindingUpstreamAttempts(t *testing.T) {
	for _, stage := range []string{"deadline", "handshake", "reset deadline", "refusal", "cancellation", "successful retry"} {
		t.Run(stage, func(t *testing.T) {
			f := newUsageBindingFixture(t, "mem")
			reg, r := f.adopt()
			ln := f.bind(reg)
			signer, err := gossh.ParsePrivateKey([]byte(TestPrivateKeyContent))
			require.NoError(t, err)
			accepted := make(chan struct{})
			peerDone := make(chan struct{})
			t.Cleanup(func() { _ = ln.Close(); ownershipJoin(t, peerDone, "binding SSH server") })
			go func() {
				defer close(peerDone)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				close(accepted)
				cfg := &gossh.ServerConfig{NoClientAuth: true}
				cfg.AddHostKey(signer)
				sc, chans, requests, err := gossh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				defer func() { _ = sc.Close() }()
				go gossh.DiscardRequests(requests)
				go func() {
					for ch := range chans {
						_ = ch.Reject(gossh.Prohibited, "test")
					}
				}()
				_ = sc.Wait()
			}()
			cd := sidewayConnDialer{NodeAddr: "127.0.0.1:2222", SessionDialListener: f.dialer, usage: f.tracker}
			id := &api.Identifier{Type: api.Identifier_CLIENT, Id: reg.ID(), NodeAddr: cd.NodeAddr}
			parent, cancelParent := context.WithCancel(t.Context())
			defer cancelParent()
			var captured net.Conn
			dialer := &routeDialer{routes: map[string]func(context.Context) (net.Conn, error){cd.NodeAddr: func(ctx context.Context) (net.Conn, error) {
				c, err := cd.DialContext(ctx, id)
				if err != nil {
					return nil, err
				}
				captured = c
				if tracked, ok := c.(*usageConn); ok {
					if stage == "deadline" {
						tracked.Conn = &usageDeadlineFailure{Conn: tracked.Conn, failAt: 1}
					}
					if stage == "reset deadline" {
						tracked.Conn = &usageDeadlineFailure{Conn: tracked.Conn, failAt: 2}
					}
				}
				if stage == "cancellation" {
					cancelParent()
				}
				return c, nil
			}}}
			routing := &SSHRouting{Auth: &proxyAuth{ConnDialer: dialer, authorities: &localAuthorityRegistry{sessions: f.daemon.sessions}}}
			plan := &preparedRoute{id: id, config: &gossh.ClientConfig{User: "guest", HostKeyCallback: gossh.FixedHostKey(signer.PublicKey())}}
			if stage == "handshake" {
				plan.config.HostKeyCallback = func(string, net.Addr, gossh.PublicKey) error { return errUpstreamHostKeyMismatch }
			}
			if stage == "refusal" {
				plan.home = newLocalHome(reg.home.Ref())
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			first, err := routing.upstreamAttempt(ctx, parent, plan)
			if stage == "successful retry" {
				require.NoError(t, err)
				require.Nil(t, first.home)
				first.Close() // A discarded authenticated attempt, before a route refresh.
				require.Nil(t, first.takeUsage(nil, Ingress_INGRESS_SSH, f.now))
				require.Zero(t, usageRefs(r))
				// The next successful local attempt is independently owned.
				nextRaw := f.dial(ln)
				next := &upstreamConn{raw: nextRaw}
				guest := next.takeUsage(reg.home, Ingress_INGRESS_SSH, f.now)
				require.NotNil(t, guest)
				guest.exit(f.now)
				require.Equal(t, uint64(1), r.totals().GuestCount)
			} else {
				require.Error(t, err)
				require.Nil(t, first)
				require.Nil(t, (&upstreamConn{raw: captured}).takeUsage(nil, Ingress_INGRESS_SSH, f.now))
				require.Zero(t, r.totals().GuestCount)
			}
			require.Zero(t, usageRefs(r))
			require.False(t, usageIncomplete(r))
			require.Zero(t, registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
			receiveWithin(t, accepted, "upstream never reached local socket")
		})
	}
}

// The same production hooks used by ownership tests keep host disconnect
// inside registration, before adopt's final ctx refusal branch.
func TestUsageBindingMidStoreDisconnect(t *testing.T) {
	p, metrics := newTestMetrics(t)
	tracker := newUsageTracker(newUsageMetrics(p), nil)
	gate := newOwnershipGate()
	t.Cleanup(gate.release)
	hostContext := make(chan context.Context, 1)
	ended := make(chan struct{})
	srv := newTestSSHD(t, func(s *sshd) {
		s.usage = tracker
		tracker.provider = s.SessionDialListener
		s.onRegistered = func(ctx context.Context, _ *Registration) { hostContext <- ctx; gate.hold() }
		s.onEnded = func(*Registration) { close(ended) }
	})
	// Rescue before the fixture tries to join its blocked registration actor.
	t.Cleanup(gate.release)
	host := srv.dialAs(t, "usage-midstore")
	proof := newProven(t)
	done := createAsync(t, host, provenRequest(t, proof, "usage-midstore", 1))
	receiveWithin(t, gate.entered, "registration hook not reached")
	ctx := <-hostContext
	require.NoError(t, host.Close())
	receiveWithin(t, ctx.Done(), "sshd host context not canceled")
	gate.release()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("registration request did not return")
	}
	receiveWithin(t, ended, "refused adoption cleanup did not finish")
	adoptionsAfterMidStoreDisconnect := int(registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "adopted"}))
	finalsAfterMidStoreDisconnect := int(registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "ended"}))
	require.Zero(t, adoptionsAfterMidStoreDisconnect)
	require.Zero(t, finalsAfterMidStoreDisconnect)
}

func TestUsageBindingForwardCancel(t *testing.T) {
	for _, bound := range []bool{false, true} {
		t.Run(map[bool]string{false: "no listener", true: "bound listener"}[bound], func(t *testing.T) {
			f := newUsageBindingFixture(t, "mem")
			reg, r := f.adopt()
			if bound {
				f.bind(reg)
			}
			ctx, _ := newTestConnContext(t)
			ownSession(ctx, reg)
			ok, _ := f.handler.Handler(ctx, &ssh.Server{}, &gossh.Request{Type: cancelStreamlocalForwardChannelType, Payload: gossh.Marshal(streamlocalChannelForwardMsg{SocketPath: reg.ID()})})
			require.True(t, ok)
			if bound {
				require.False(t, reg.home.Held())
				r.mu.Lock()
				reason := r.endReason
				r.mu.Unlock()
				require.Equal(t, "forward_cancel", reason)
				f.tracker.stop()
				f.daemon.sessions.end(reg)
				r.mu.Lock()
				reason = r.endReason
				r.mu.Unlock()
				require.Equal(t, "forward_cancel", reason)
				require.Equal(t, 1.0, registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "ended"}))
			} else {
				require.True(t, reg.home.Held(), "cancel without a listener must preserve the existing admission behavior")
				require.Zero(t, registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "retired"}))
			}
		})
	}
}

func TestUsageBindingPendingAdoption(t *testing.T) {
	p, metrics := newTestMetrics(t)
	tracker := newUsageTracker(newUsageMetrics(p), nil)
	store := &publishStore{SessionStore: newMemorySessionStore(slog.New(slog.DiscardHandler)), arrived: make(chan struct{}), resume: make(chan struct{})}
	release := sync.OnceFunc(func() { close(store.resume) })
	srv := delegatedSSHD(t, &fakeAuthority{}, func(s *sshd) {
		s.usage = tracker
		tracker.provider = s.SessionDialListener
		s.SessionManager = newSessionManagerWithStore(store, routing.NewEncodeDecoder(routing.ModeEmbedded))
	})
	t.Cleanup(release)
	proof := newProven(t)
	host := originHost(t, srv, "usage-pending", Ingress_INGRESS_SSH)
	done := createAsync(t, host, originRequest(t, proof, "usage-pending", 1))
	receiveWithin(t, store.arrived, "pending registration never reached store")
	pendingAdoptions := int(registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "adopted"}))
	require.Zero(t, pendingAdoptions)
	tracker.mu.Lock()
	retained := len(tracker.registrations)
	tracker.mu.Unlock()
	require.Zero(t, retained)
	release()
	var reply createResult
	select {
	case reply = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("registration did not complete")
	}
	require.NoError(t, reply.err)
	require.True(t, reply.ok, string(reply.body))
	require.Equal(t, 1.0, registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "adopted"}))
}

func TestUsageBindingFailedConfirmation(t *testing.T) {
	p, metrics := newTestMetrics(t)
	tracker := newUsageTracker(newUsageMetrics(p), nil)
	confirmed := make(chan error, 1)
	srv := newTestSSHD(t, func(s *sshd) {
		s.usage = tracker
		tracker.provider = s.SessionDialListener
		s.beforeConfirm = func(reg *Registration) {
			successor := *reg.Session
			successor.Generation++
			_, _, err := s.SessionManager.Register(context.Background(), &successor)
			confirmed <- err
		}
	})
	proof := newProven(t)
	host := srv.dialAs(t, "usage-confirmation")
	done := createAsync(t, host, provenRequest(t, proof, "usage-confirmation", 1))
	require.NoError(t, <-confirmed)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("superseded confirmation did not return")
	}
	require.NoError(t, srv.sshd.Shutdown())
	require.Zero(t, registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "adopted"}))
	require.Zero(t, registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "ended"}))
}

type usageCloseBarrier struct {
	net.Listener
	gate *ownershipGate
}

func (l *usageCloseBarrier) Close() error { l.gate.hold(); return l.Listener.Close() }

func TestUsageBindingInvalidatesBeforeClose(t *testing.T) {
	f := newUsageBindingFixture(t, "mem")
	reg, r := f.adopt()
	ln, err := f.dialer.Listen(reg.ID())
	require.NoError(t, err)
	gate := newOwnershipGate()
	t.Cleanup(gate.release)
	wrapped := &usageCloseBarrier{Listener: ln, gate: gate}
	f.handler.trackListener(reg, wrapped)
	raw := f.dial(ln)
	done := make(chan struct{})
	go func() { f.handler.evict(f.work, reg); close(done) }()
	receiveWithin(t, gate.entered, "eviction did not reach socket close")
	f.tracker.mu.Lock()
	current := f.tracker.bindings[reg.ID()]
	f.tracker.mu.Unlock()
	require.Nil(t, current, "binding must be invalidated before blocking socket close")
	require.Equal(t, uint64(1), usageRefs(r), "closing listener released a validated connection")
	guest := (&upstreamConn{raw: raw}).takeUsage(nil, Ingress_INGRESS_SSH, f.now)
	require.NotNil(t, guest)
	require.Same(t, r, guest.registration)
	gate.release()
	receiveWithin(t, done, "eviction did not return")
	guest.exit(f.now)
	f.tracker.mu.Lock()
	_, retained := f.tracker.registrations[reg.home]
	f.tracker.mu.Unlock()
	require.False(t, retained)
}

func TestUsageBindingLeaseLossCause(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, _ := newTestMetrics(t)
		logger := slog.New(slog.DiscardHandler)
		store := &leaseStore{t: t, ttl: keeperTTL, memorySessionStore: newMemorySessionStore(logger)}
		store.renew = func(context.Context, *Registration) error { return errConsulDown }
		sm := newSessionManagerWithStore(store, routing.NewEncodeDecoder(routing.ModeEmbedded))
		work := newTestSSHWork(t)
		sessions := newLocalSessions(work.owner, p, sm, logger)
		reg, _, err := sm.Register(t.Context(), &Session{ID: "usage-lease", NodeAddr: "node", Generation: 1})
		require.NoError(t, err)
		peer := newCloser()
		_, err = sessions.add(work, reg, peer)
		require.NoError(t, err)
		t.Cleanup(func() { sessions.end(reg) })
		tracker := newUsageTracker(newUsageMetrics(p), nil)
		tracker.adopt(reg.home, time.Now())
		tracker.mu.Lock()
		r := tracker.registrations[reg.home]
		tracker.mu.Unlock()
		require.NotNil(t, r)
		<-reg.home.Done()
		synctest.Wait()
		require.True(t, peer.isClosed())
		r.mu.Lock()
		reason := r.endReason
		r.mu.Unlock()
		require.Equal(t, "lease_lost", reason)
		tracker.stop()
		sessions.end(reg)
		r.mu.Lock()
		reason = r.endReason
		r.mu.Unlock()
		require.Equal(t, "lease_lost", reason)
	})
}

func TestUsageBindingShutdownCause(t *testing.T) {
	f := newUsageBindingFixture(t, "mem")
	reg, r := f.adopt()
	raw := f.dial(f.bind(reg))
	f.tracker.stop()
	require.True(t, reg.home.Held(), "telemetry stop must not retire serving authority")
	select {
	case <-reg.home.Done():
		t.Fatal("telemetry closed real Home.Done")
	default:
	}
	f.daemon.sessions.end(reg)
	require.False(t, reg.home.Held(), "ordinary retirement must still revoke authority")
	select {
	case <-reg.home.Done():
	default:
		t.Fatal("ordinary retirement left Home.Done open")
	}
	r.mu.Lock()
	reason := r.endReason
	r.mu.Unlock()
	require.Equal(t, "shutdown", reason)
	require.Equal(t, uint64(1), usageRefs(r))
	require.Equal(t, 1.0, registrationMetric(t, f.metrics, "registrations", map[string]string{"state": "draining"}))
	_ = raw.Close()
	require.Equal(t, 1.0, registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": "ended"}))
}

// A replacement may be current before eviction closes the old socket. A
// legacy dial in that interval must forward, but cannot take a new reservation
// on the retired home or charge the successor that has not bound a socket.
func TestUsageBindingRetiredListenerWindow(t *testing.T) {
	for _, draining := range []bool{false, true} {
		t.Run(map[bool]string{false: "finalized original", true: "draining original"}[draining], func(t *testing.T) {
			f := newUsageBindingFixture(t, "mem")
			reg, original := f.adopt()
			ln := f.bind(reg)
			var existing *guestUsage
			if draining {
				existing = (&upstreamConn{raw: f.dial(ln)}).takeUsage(nil, Ingress_INGRESS_SSH, f.now)
				require.NotNil(t, existing)
				defer existing.exit(f.now)
			}
			next, successor := f.adopt() // Deliberately leave the original listener bound.
			original.mu.Lock()
			wasFinished := original.finished
			original.mu.Unlock()
			require.Equal(t, !draining, wasFinished)
			before := original.totals()
			accepted := make(chan net.Conn, 1)
			go func() { peer, _ := ln.Accept(); accepted <- peer }()
			raw, err := f.tracker.dial(t.Context(), f.dialer, reg.ID())
			require.NoError(t, err)
			defer func() { _ = raw.Close() }()
			var peer net.Conn
			select {
			case peer = <-accepted:
			case <-time.After(5 * time.Second):
				t.Fatal("old socket did not accept")
			}
			require.NotNil(t, peer)
			defer func() { _ = peer.Close() }()
			guest := (&upstreamConn{raw: raw}).takeUsage(nil, Ingress_INGRESS_SSH, f.now)
			require.NotNil(t, guest)
			n, err := raw.Write([]byte("old socket"))
			require.NoError(t, err)
			require.Equal(t, 10, n)
			received := make([]byte, 10)
			_, err = io.ReadFull(peer, received)
			require.NoError(t, err)
			require.Equal(t, "old socket", string(received))
			guest.credit(usageGuestToHost, usageUnknown, n)
			guest.exit(f.now)
			require.Equal(t, 1.0, registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
			require.Equal(t, 10.0, registrationMetric(t, f.metrics, "unresolved_bytes_total", nil))
			require.Zero(t, successor.totals().GuestCount)
			require.Zero(t, successor.totals().Bytes)
			require.False(t, usageIncomplete(successor), "successor has no accepting socket in this interval")
			require.Equal(t, before, original.totals(), "unresolved traffic must not revise the old totals")
			require.Equal(t, draining, usageIncomplete(original), "only the still-live candidate can be marked incomplete")
			f.bind(next)
		})
	}
}

func TestUsageBindingServerShutdownCause(t *testing.T) {
	ts := newServingTestServer(t, slog.New(slog.DiscardHandler))
	signer, err := gossh.ParsePrivateKey([]byte(TestPrivateKeyContent))
	require.NoError(t, err)
	client, err := gossh.Dial("tcp", ts.sshAddr, &gossh.ClientConfig{User: "session", ClientVersion: upterm.HostSSHClientVersion, Auth: []gossh.AuthMethod{gossh.PublicKeys(signer)}, HostKeyCallback: gossh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second})
	require.NoError(t, err)
	defer func() { _ = client.Close() }()
	proof := newProven(t)
	ok, body := proof.register(t, client, string(client.SessionID()), 1)
	require.True(t, ok, string(body))
	ts.mux.Lock()
	daemon := ts.daemon
	ts.mux.Unlock()
	home, ok := daemon.Lookup(proof.id())
	require.True(t, ok)
	daemon.usage.mu.Lock()
	r := daemon.usage.registrations[home.(*localHome)]
	daemon.usage.mu.Unlock()
	require.NotNil(t, r)
	require.NoError(t, ts.Shutdown())
	r.mu.Lock()
	reason := r.endReason
	r.mu.Unlock()
	require.Equal(t, "shutdown", reason, "known server stop must precede its induced proxy disconnect")
}

// Unix fixtures must honor the platform's temporary directory. Memory
// fixtures need no writable temporary directory at all.
func TestUsageBindingPortableFixture(t *testing.T) {
	root, err := os.MkdirTemp("", "ub")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	for _, network := range []string{"mem", "unix"} {
		t.Run(network, func(t *testing.T) {
			temporary := root
			if network == "mem" {
				temporary = filepath.Join(root, "does-not-exist")
			}
			t.Setenv("TMPDIR", temporary)
			t.Setenv("TMP", temporary)
			t.Setenv("TEMP", temporary)
			f := newUsageBindingFixture(t, network)
			if network == "unix" {
				dialer := f.dialer.(*unixSessionDialListener)
				require.Equal(t, filepath.Clean(root), filepath.Dir(dialer.SocketDir), "Unix fixture ignored the platform temporary directory")
			}
			reg, r := f.adopt()
			raw := f.dial(f.bind(reg))
			guest := (&upstreamConn{raw: raw}).takeUsage(nil, Ingress_INGRESS_SSH, f.now)
			require.NotNil(t, guest)
			require.Same(t, r, guest.registration)
			guest.exit(f.now)
		})
	}
}

// The old pin can precede replacement while the provider's dial reaches the
// successor. Validation must preserve forwarding without choosing either owner.
func TestUsageBindingReservedBeforeReplacement(t *testing.T) {
	for _, network := range []string{"mem", "unix"} {
		t.Run(network, func(t *testing.T) {
			f := newUsageBindingFixture(t, network)
			reg, original := f.adopt()
			f.bind(reg)
			pending := f.tracker.reserve(f.dialer, reg.ID())
			require.Equal(t, uint64(1), usageRefs(original))
			gate := newOwnershipGate()
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			type dialResult struct {
				conn net.Conn
				err  error
			}
			result := make(chan dialResult, 1)
			received := false
			t.Cleanup(func() {
				gate.release()
				cancel()
				if !received {
					select {
					case r := <-result:
						if r.conn != nil {
							_ = r.conn.Close()
						}
					case <-time.After(5 * time.Second):
						t.Error("reserved dial did not return during cleanup")
					}
				}
			})
			go func() {
				gate.hold()
				raw, err := f.dialer.DialContext(ctx, reg.ID())
				conn, err := pending.complete(raw, err)
				result <- dialResult{conn, err}
			}()
			receiveWithin(t, gate.entered, "dial did not reach the post-reservation barrier")
			next, successor := f.adopt()
			require.Equal(t, reg.home.Ref(), next.home.Ref())
			require.NotSame(t, reg.home, next.home)
			nextLn := f.bind(next)
			accepted := make(chan net.Conn, 1)
			go func() { peer, _ := nextLn.Accept(); accepted <- peer }()
			gate.release()
			var outcome dialResult
			select {
			case outcome = <-result:
				received = true
			case <-time.After(5 * time.Second):
				t.Fatal("successor dial did not complete")
			}
			require.NoError(t, outcome.err)
			require.NotNil(t, outcome.conn)
			defer func() { _ = outcome.conn.Close() }()
			var peer net.Conn
			select {
			case peer = <-accepted:
			case <-time.After(5 * time.Second):
				t.Fatal("successor did not accept the reserved dial")
			}
			require.NotNil(t, peer)
			defer func() { _ = peer.Close() }()
			require.False(t, usageIncomplete(original))
			require.False(t, usageIncomplete(successor))
			require.Zero(t, registrationMetric(t, f.metrics, "unresolved_guests_total", nil), "dial completion alone is not a forwarded guest")
			require.False(t, f.handler.untrack(reg), "late old cleanup cleared the successor")
			guest := (&upstreamConn{raw: outcome.conn}).takeUsage(nil, Ingress_INGRESS_SSH, f.now)
			require.NotNil(t, guest)
			n, err := outcome.conn.Write([]byte("new socket"))
			require.NoError(t, err)
			require.Equal(t, 10, n)
			delivered := make([]byte, 10)
			_, err = io.ReadFull(peer, delivered)
			require.NoError(t, err)
			require.Equal(t, "new socket", string(delivered))
			guest.credit(usageGuestToHost, usageUnknown, n)
			n, err = peer.Write([]byte("reply"))
			require.NoError(t, err)
			require.Equal(t, 5, n)
			replied := make([]byte, 5)
			_, err = io.ReadFull(outcome.conn, replied)
			require.NoError(t, err)
			require.Equal(t, "reply", string(replied))
			guest.credit(usageHostToGuest, usageUnknown, n)
			guest.exit(f.now)
			require.Equal(t, 1.0, registrationMetric(t, f.metrics, "unresolved_guests_total", nil))
			require.Equal(t, 15.0, registrationMetric(t, f.metrics, "unresolved_bytes_total", nil))
			require.Zero(t, original.totals().GuestCount)
			require.Zero(t, successor.totals().GuestCount)
			require.Zero(t, original.totals().Bytes)
			require.Zero(t, successor.totals().Bytes)
			require.True(t, usageIncomplete(original))
			require.True(t, usageIncomplete(successor))
			require.Zero(t, usageRefs(original)+usageRefs(successor))
		})
	}
}
