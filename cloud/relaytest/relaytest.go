// Package relaytest serves uptermd's server with a Cloud relay's extensions
// on loopback listeners, as a test's relay node.
package relaytest

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/go-kit/kit/metrics/provider"
	"github.com/owenthereal/upterm/routing"
	"github.com/owenthereal/upterm/server"
	"golang.org/x/crypto/ssh"
)

// Options is one relay node.
type Options struct {
	// Extensions are what the relay adds to uptermd's server.
	Extensions server.Extensions
	// NodeID and BootID are the node's identity, which an enabled
	// authority requires.
	NodeID, BootID string
	// HostKeys are the node's SSH host keys. The node presents each as it
	// is and, when Hostnames is set, as uptermd's self-signed host
	// certificate of it, as uptermd's server does.
	HostKeys []ssh.Signer
	// Hostnames are the names the host certificates are valid for, as
	// uptermd's --hostname gives them: the address hosts dial.
	Hostnames []string
	// Public is the node's public SSH listener, and Internal its listener
	// for node hops. A nil one is opened on 127.0.0.1 over tcp4.
	Public, Internal net.Listener
	// WS, when set, is the node's WebSocket listener.
	WS net.Listener
	// NodeAddr names the node in the routes it publishes: Public's address
	// when empty.
	NodeAddr string
	// RequireProxyV2 serves Public through server.RequireProxyV2, so every
	// connection on it must begin with a PROXY protocol v2 header of a
	// proxied TCP connection, as uptermd's --ssh-proxy-protocol-required
	// requires.
	RequireProxyV2 bool
	// SessionManager is the node's; an embedded one when nil.
	SessionManager *server.SessionManager
	// Logger is the server's; a discarding one when nil.
	Logger *slog.Logger
	// StopWithin bounds the wait for the node to stop when the test ends:
	// 15 seconds when zero.
	StopWithin time.Duration
}

// Relay is a serving relay node.
type Relay struct {
	Server *server.Server
	// Addr is the public SSH listener's address, and InternalAddr the
	// internal one's.
	Addr, InternalAddr string
	// Runtime is what the extensions' lifecycle was started with: the
	// server's own, recording which fences are raised.
	Runtime server.Runtime
	fences  *fenceRuntime
}

// Raised is the fences the extensions have raised on the relay's delegated
// work and not yet cleared, in no order.
func (r *Relay) Raised() []string { return r.fences.raised() }

// Disruptions counts what the extensions, or anything else holding the
// Runtime, did to the relay's delegated work: each time a clear fence was
// raised, and each drain.
type Disruptions struct{ Raises, Drains int }

// Disruptions is what has been done to the relay's delegated work so far.
func (r *Relay) Disruptions() Disruptions {
	r.fences.mu.Lock()
	defer r.fences.mu.Unlock()
	return Disruptions{Raises: r.fences.raises, Drains: r.fences.drains}
}

// AwaitClear waits within for the extensions to have cleared every fence
// they raised, as a relay's Cloud policy does once its controls are ready.
func (r *Relay) AwaitClear(t testing.TB, within time.Duration) {
	t.Helper()
	deadline := time.Now().Add(within)
	for len(r.Raised()) != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("relay %s still has %v raised after %v", r.Server.NodeID, r.Raised(), within)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Compose is the server o describes, with the node's identity, uptermd's
// gated hops, its host keys and any named certificates, in-memory internal
// transports and a discarding metrics provider. It listens on nothing.
func Compose(t testing.TB, o Options) *server.Server {
	t.Helper()
	logger := o.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	network := &server.MemoryProvider{}
	if err := network.SetOpts(nil); err != nil {
		t.Fatal(err)
	}
	sessions := o.SessionManager
	if sessions == nil {
		var err error
		if sessions, err = server.NewSessionManager(routing.ModeEmbedded, server.WithSessionManagerLogger(logger)); err != nil {
			t.Fatal(err)
		}
	}
	hostSigners := slices.Clone(o.HostKeys)
	if len(o.Hostnames) > 0 {
		for _, key := range o.HostKeys {
			cert, err := (&server.HostCertSigner{Hostnames: o.Hostnames}).SignCert(key)
			if err != nil {
				t.Fatal(err)
			}
			hostSigners = append(hostSigners, cert)
		}
	}
	return &server.Server{
		NodeAddr:         o.NodeAddr,
		NodeID:           o.NodeID,
		BootID:           o.BootID,
		RefuseLegacyHops: true,
		HostSigners:      hostSigners,
		Signers:          o.HostKeys,
		NetworkProvider:  network,
		MetricsProvider:  provider.NewDiscardProvider(),
		SessionManager:   sessions,
		Logger:           logger,
		Extensions:       o.Extensions,
	}
}

// Start serves the relay o describes until the test ends, and returns once
// its extensions' lifecycle has returned from its Start. The test fails if the relay stops
// with an error, or doesn't stop within o.StopWithin.
func Start(t testing.TB, o Options) *Relay {
	t.Helper()
	if o.Public == nil {
		o.Public = listen(t)
	}
	if o.Internal == nil {
		o.Internal = listen(t)
	}
	if o.NodeAddr == "" {
		o.NodeAddr = o.Public.Addr().String()
	}
	started := make(chan *fenceRuntime, 1)
	o.Extensions.Lifecycle = startedLifecycle{Lifecycle: o.Extensions.Lifecycle, started: started}
	srv := Compose(t, o)
	r := &Relay{Server: srv, Addr: o.Public.Addr().String(), InternalAddr: o.Internal.Addr().String()}
	public := o.Public
	if o.RequireProxyV2 {
		public = server.RequireProxyV2(public)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() {
		served <- srv.ServeListeners(ctx, server.Listeners{SSH: public, Internal: o.Internal, WS: o.WS})
	}()
	within := o.StopWithin
	if within == 0 {
		within = 15 * time.Second
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-served:
			if err != nil {
				t.Errorf("relay %s: %v", o.NodeID, err)
			}
		case <-time.After(within):
			t.Errorf("relay %s did not stop", o.NodeID)
		}
	})
	select {
	case r.fences = <-started:
		r.Runtime = r.fences
	case err := <-served:
		served <- err
		t.Fatalf("relay %s did not serve: %v", o.NodeID, err)
	case <-time.After(within):
		t.Fatalf("relay %s's lifecycle never started", o.NodeID)
	}
	return r
}

func listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	return ln
}

// startedLifecycle starts the lifecycle it wraps, if there is one, with the
// runtime it is started with, recording that runtime's fences, and hands on
// the recording runtime once the wrapped Start has returned.
type startedLifecycle struct {
	server.Lifecycle
	started chan<- *fenceRuntime
}

func (l startedLifecycle) Start(ctx context.Context, rt server.Runtime) error {
	recording := &fenceRuntime{Runtime: rt, set: map[string]bool{}}
	if l.Lifecycle != nil {
		if err := l.Lifecycle.Start(ctx, recording); err != nil {
			return err
		}
	}
	l.started <- recording
	return nil
}

func (l startedLifecycle) Stop() {
	if l.Lifecycle != nil {
		l.Lifecycle.Stop()
	}
}

// fenceRuntime is a runtime that records which of its fences are raised,
// how often a clear one was raised, and how often it drained.
type fenceRuntime struct {
	server.Runtime
	mu             sync.Mutex
	set            map[string]bool
	raises, drains int
}

func (r *fenceRuntime) Drain(ctx context.Context) error {
	r.mu.Lock()
	r.drains++
	r.mu.Unlock()
	return r.Runtime.Drain(ctx)
}

func (r *fenceRuntime) Fence(name string) server.Fence {
	return recordedFence{Fence: r.Runtime.Fence(name), runtime: r, name: name}
}

func (r *fenceRuntime) raised() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var names []string
	for name, set := range r.set {
		if set {
			names = append(names, name)
		}
	}
	return names
}

// recordedFence is a fence whose state its runtime records.
type recordedFence struct {
	server.Fence
	runtime *fenceRuntime
	name    string
}

func (f recordedFence) Set() {
	f.runtime.mu.Lock()
	defer f.runtime.mu.Unlock()
	if !f.runtime.set[f.name] {
		f.runtime.raises++
	}
	f.runtime.set[f.name] = true
	f.Fence.Set()
}

func (f recordedFence) Clear() {
	f.runtime.mu.Lock()
	defer f.runtime.mu.Unlock()
	f.runtime.set[f.name] = false
	f.Fence.Clear()
}

// HostKeyCallback accepts a relay that presents key, as it is or as the host
// certificate uptermd signs with it for the host dialled, as a client that
// trusts key as the relay's certificate authority does. A certificate that
// names no host is refused before checking the authority.
func HostKeyCallback(key ssh.PublicKey) ssh.HostKeyCallback {
	checker := &ssh.CertChecker{
		IsHostAuthority: func(auth ssh.PublicKey, _ string) bool { return bytes.Equal(auth.Marshal(), key.Marshal()) },
		HostKeyFallback: ssh.FixedHostKey(key),
	}
	return func(hostname string, remote net.Addr, presented ssh.PublicKey) error {
		if cert, ok := presented.(*ssh.Certificate); ok && len(cert.ValidPrincipals) == 0 {
			return errors.New("relaytest: the relay's host certificate names no host")
		}
		return checker.CheckHostKey(hostname, remote, presented)
	}
}
