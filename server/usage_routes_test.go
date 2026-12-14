package server

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owenthereal/upterm/routing"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// Two real forwarding hops must credit only the one reaching the host.
func TestUsageRoutesOneHome(t *testing.T) {
	ingress, _, now := registrationFixture(t, true)
	home, reg, _ := registrationFixture(t, true)
	client, first := forwardTestPair(t, nil, nil)
	middle, second := forwardTestPair(t, nil, nil)
	upstream, host := forwardTestPair(t, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 2)
	go func() { done <- forwardSSHMeasured(ctx, first, middle, abortConnection, discardCounter, nil, nil, nil) }()
	go func() {
		done <- forwardSSHMeasured(ctx, second, upstream, abortConnection, discardCounter, nil, nil, registrationGuest(t, home, now))
	}()
	ch, requests, remote, remoteRequests := usageOpen(t, client, host, "session")
	go ssh.DiscardRequests(requests)
	go ssh.DiscardRequests(remoteRequests)
	usageDeliver(t, ch, remote, 37)
	require.NoError(t, remote.CloseWrite())
	_, err := io.ReadAll(ch)
	require.NoError(t, err)
	cancel()
	_ = forwardTestReceive(t, done)
	_ = forwardTestReceive(t, done)
	payloadAtIngressAndHome := []uint64{ingress.totals().Bytes, home.totals().Bytes}
	servingGuestStarts := int(registrationMetric(t, reg, "guests_total", map[string]string{"ingress": "unknown"}))
	afterExitActive := home.totals().CurrentGuests
	require.Equal(t, []uint64{0, 37}, payloadAtIngressAndHome)
	require.Equal(t, 1, servingGuestStarts)
	require.Zero(t, afterExitActive)
}

// usageRouteBinding attaches an adopted home to a real exclusive local memory
// socket. Its raw bridge reaches the contract SSH host without adding a second
// SSH termination or any usage observer of its own.
func usageRouteBinding(t *testing.T, p *sshProxy, options ...func(*usageTracker)) (*registrationUsage, *prometheus.Registry) {
	t.Helper()
	metrics, reg := newTestMetrics(t)
	provider := &MemoryProvider{}
	require.NoError(t, provider.SetOpts(nil))
	sessions := provider.Session()
	home := p.authorities.(*gateFixtureRegistry).current.Load()
	tracker := newUsageTracker(newUsageMetrics(metrics), sessions)
	for _, option := range options {
		option(tracker)
	}
	tracker.adopt(home, time.Now())
	binding := tracker.publish(home.Ref().RoutingID, home)
	ln, err := sessions.Listen(home.Ref().RoutingID)
	require.NoError(t, err)
	original := p.ConnDialer
	p.ConnDialer = &sidewayConnDialer{NodeAddr: p.NodeAddr, SessionDialListener: sessions, usage: tracker}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = raw.Close() }()
				host, err := original.Dial(nil)
				if err != nil {
					return
				}
				defer func() { _ = host.Close() }()
				done := make(chan struct{})
				go func() { _, _ = io.Copy(host, raw); _ = host.Close(); close(done) }()
				_, _ = io.Copy(raw, host)
				_ = raw.Close()
				<-done
			}()
		}
	}()
	t.Cleanup(func() { tracker.invalidate(binding); _ = ln.Close(); ownershipJoin(t, stopped, "local usage listener") })
	return home.usage, reg
}

func usageEchoGuest(t *testing.T, home *hopGateFixture, addr string, signer ssh.Signer) *ssh.Client {
	t.Helper()
	c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: home.route, Auth: []ssh.AuthMethod{ssh.PublicKeys(home.guest)}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 3 * time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })
	ch, requests, err := c.OpenChannel("session", nil)
	require.NoError(t, err)
	go ssh.DiscardRequests(requests)
	usageDeliver(t, ch, ch, 37)
	require.NoError(t, ch.Close())
	return c
}

func TestUsageRoutesLocal(t *testing.T) {
	for _, composition := range localCompositions {
		for _, listener := range []listenerKind{listenerShared, listenerPublic, listenerBridge, listenerInternal} {
			t.Run(composition+"/"+usageIngressForTest(listener), func(t *testing.T) {
				home := newHopGateFixtureFor(t, sessionRoute)
				var r *registrationUsage
				var usageReg *prometheus.Registry
				authority := &fakeAuthority{}
				_, addr, reg, signer := stockTestProxy(t, 4*time.Second, &stockTestDialer{addr: home.dialer.addr}, func(p *sshProxy) {
					p.NodeAddr, p.NodeID = home.home.Ref().HomeNode, home.home.Ref().HomeNodeID
					p.authorities, p.SessionManager, p.listener = home.registry, home.proxy.SessionManager, listener
					if composition != "none" {
						p.authority, p.AuthorityComposed = authority, true
					}
					if composition == "enabled" {
						p.AuthorityEnabled = true
					}
					r, usageReg = usageRouteBinding(t, p)
				})
				c := usageEchoGuest(t, home, addr, signer)
				_ = c.Close()
				require.Eventually(t, func() bool { return r.totals().Bytes == 74 && r.totals().CurrentGuests == 0 }, time.Second, time.Millisecond)
				require.Equal(t, uint64(1), r.totals().GuestCount)
				ingress := "unknown"
				if listener == listenerPublic {
					ingress = "ssh"
				}
				if listener == listenerBridge {
					ingress = "websocket"
				}
				require.Equal(t, 1.0, registrationMetric(t, usageReg, "guests_total", map[string]string{"ingress": ingress}))
				authenticated, _ := gatherValue(t, reg, "test_server_routing_authenticated_connections_count", map[string]string{"kind": "client"})
				require.Equal(t, 1.0, authenticated)
				require.Zero(t, authority.calls())
			})
		}
	}
}
func usageIngressForTest(listener listenerKind) string {
	return []string{"shared", "public", "internal", "bridge"}[listener]
}

func TestUsageRoutesReceivingHop(t *testing.T) {
	for _, mode := range []string{"legacy", "legacy_shared", "gated_local", "composed_local", "dark_local", "gated_delegated", "refresh"} {
		t.Run(mode, func(t *testing.T) {
			var r *registrationUsage
			var reg *prometheus.Registry
			home := newHopGateFixtureFor(t, sessionRoute, func(p *sshProxy) {
				p.RefuseLegacyHops = mode != "legacy" && mode != "legacy_shared" && mode != "refresh"
				if mode == "gated_delegated" {
					registry := p.authorities.(*gateFixtureRegistry)
					ref := registry.current.Load().Ref()
					ref.Authority, ref.AccountID, ref.SessionID = AuthorityDelegated, fixtureAccountID, externalSessionID
					registry.current.Store(newLocalHome(ref))
				}
				r, reg = usageRouteBinding(t, p)
			})
			if mode == "gated_delegated" {
				home.home = home.registry.current.Load()
			}
			authority := &fakeAuthority{}
			authority.admitWith(allowingHome(home))
			var sm = home.proxy.SessionManager
			var dialer connDialer = &stockTestDialer{addr: home.addr}
			if mode == "refresh" {
				store := &staleStore{memorySessionStore: newMemorySessionStore(home.proxy.Logger)}
				fresh := home.registry.session
				_, err := store.Register(context.Background(), fresh)
				require.NoError(t, err)
				stale := *fresh
				stale.NodeAddr, stale.Generation = "ingress:2222", 6
				store.stale = &stale
				store.afterFresh = func(s *staleStore) { s.stale = &stale }
				sm = newSessionManagerWithStore(store, routing.NewEncodeDecoder(routing.ModeConsul))
				dialer = &routeDialer{routes: map[string]func(context.Context) (net.Conn, error){"ingress:2222": func(context.Context) (net.Conn, error) { return nil, io.EOF }, "home:2222": dialTo(home.addr)}}
			}
			_, addr, ingressReg, signer := stockTestProxy(t, 4*time.Second, dialer, func(p *sshProxy) {
				p.NodeAddr, p.NodeID = "ingress:2222", "ingress-machine"
				p.SessionManager, p.listener = sm, listenerPublic
				if mode == "legacy_shared" {
					p.listener = listenerShared
				}
				p.HopSigners = []ssh.Signer{home.authority}
				if mode == "gated_local" {
					p.RefuseLegacyHops, p.authorities = true, &gateFixtureRegistry{}
				}
				if mode == "gated_delegated" || mode == "composed_local" || mode == "dark_local" {
					enabledIngress(authority, home)(p)
					p.SessionManager = sm
					if mode == "dark_local" {
						p.AuthorityEnabled = false
					}
				}
			})
			c := usageEchoGuest(t, home, addr, signer)
			_ = c.Close()
			require.Eventually(t, func() bool { return r.totals().Bytes == 74 && r.totals().CurrentGuests == 0 }, time.Second, time.Millisecond)
			require.Equal(t, uint64(1), r.totals().GuestCount)
			ingress := "ssh"
			if mode == "legacy_shared" {
				ingress = "unknown"
			}
			require.Equal(t, 1.0, registrationMetric(t, reg, "guests_total", map[string]string{"ingress": ingress}))
			if mode == "gated_delegated" {
				require.Equal(t, 1, authority.calls())
			}
			require.Zero(t, registrationMetric(t, ingressReg, "guests_total", nil))
			authenticated, _ := gatherValue(t, ingressReg, "test_server_routing_authenticated_connections_count", map[string]string{"kind": "client"})
			require.Equal(t, 1.0, authenticated)
		})
	}
}

type usageOpaqueProvider struct{ SessionDialListener }

// The signed admission and final allow check precede transferring the dial's
// reservation. Neither a key query nor a canceled allow creates a guest.
func TestUsageRoutesDelegatedAdmission(t *testing.T) {
	for _, state := range []string{"allow", "cancel", "frozen", "unresolved"} {
		t.Run(state, func(t *testing.T) {
			home := delegatedGateHome(t)
			authority := &fakeAuthority{}
			admitted := make(chan *Guest, 1)
			authority.admitWith(func(_ context.Context, g *Guest, _ GuestRequest) (Admission, error) {
				admitted <- g
				return homeAllow(home, time.Now().Add(45*time.Second)), nil
			})
			entered, release := make(chan struct{}), make(chan struct{})
			unblock := sync.OnceFunc(func() { close(release) })
			defer unblock()
			var r *registrationUsage
			var reg *prometheus.Registry
			_, addr, routingReg, signer := stockTestProxy(t, 4*time.Second, &stockTestDialer{addr: home.dialer.addr}, func(p *sshProxy) {
				enabledIngress(authority, home)(p)
				p.NodeAddr, p.NodeID = home.home.Ref().HomeNode, home.home.Ref().HomeNodeID
				p.authorities, p.SessionManager = home.registry, home.proxy.SessionManager
				r, reg = usageRouteBinding(t, p)
				if state == "unresolved" {
					dialer := p.ConnDialer.(*sidewayConnDialer)
					dialer.SessionDialListener = usageOpaqueProvider{dialer.SessionDialListener}
				}
				p.beforeForward = func() { close(entered); <-release }
			})
			var queried atomic.Bool
			_, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: home.route, Auth: []ssh.AuthMethod{ssh.PublicKeys(probeOnly{home.guest, &queried})}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: time.Second})
			require.Error(t, err)
			require.True(t, queried.Load())
			require.Zero(t, authority.calls())
			require.Zero(t, r.totals().GuestCount)
			require.Zero(t, usageRefs(r))
			c, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: home.route, Auth: []ssh.AuthMethod{ssh.PublicKeys(home.guest)}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: 3 * time.Second})
			require.NoError(t, err)
			t.Cleanup(func() { _ = c.Close() })
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("delegated guest did not reach final allow check")
			}
			guest := forwardTestReceive(t, admitted)
			require.Zero(t, r.totals().GuestCount)
			require.Equal(t, uint64(1), usageRefs(r))
			if state == "cancel" {
				guest.Close()
			}
			if state == "frozen" {
				r.freeze(time.Now())
			}
			sealed := r.totals()
			unblock()
			ch, requests, err := c.OpenChannel("session", nil)
			if state == "cancel" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
				go ssh.DiscardRequests(requests)
				usageDeliver(t, ch, ch, 37)
				require.NoError(t, ch.Close())
			}
			_ = c.Close()
			// Unresolved guests release their registration refs before forwarding.
			// Wait for the proxy to join the writers before checking byte counts.
			require.Eventually(t, func() bool {
				active, found := gatherValue(t, routingReg, "test_server_routing_active_connections_count", nil)
				return found && active == 0 && usageRefs(r) == 0
			}, time.Second, time.Millisecond)
			total := r.totals()
			require.Zero(t, total.CurrentGuests)
			if state == "allow" {
				require.Equal(t, uint64(74), total.Bytes)
				require.Equal(t, uint64(1), total.GuestCount)
			} else {
				require.Zero(t, total.Bytes)
				require.Zero(t, total.GuestCount)
				require.Equal(t, [3]uint64{}, total.Channels)
				require.False(t, total.HasFirstUse)
				require.Zero(t, registrationMetric(t, reg, "payload_bytes_total", nil))
				require.Zero(t, registrationMetric(t, reg, "channels_total", nil))
			}
			if state == "frozen" {
				require.Equal(t, sealed, total)
				require.Equal(t, 74.0, registrationMetric(t, reg, "late_bytes_total", nil))
			}
			if state == "unresolved" {
				require.Equal(t, 1.0, registrationMetric(t, reg, "unresolved_guests_total", nil))
				require.Equal(t, 74.0, registrationMetric(t, reg, "unresolved_bytes_total", nil))
				require.True(t, usageIncomplete(r))
			}
			authenticated, _ := gatherValue(t, routingReg, "test_server_routing_authenticated_connections_count", map[string]string{"kind": "client"})
			want := 1.0
			if state == "cancel" {
				want = 0
			}
			require.Equal(t, want, authenticated)
		})
	}
}
