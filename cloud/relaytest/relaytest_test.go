package relaytest_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/relaytest"
	"github.com/owenthereal/upterm/server"
	"golang.org/x/crypto/ssh"
)

// gatedLifecycle raises a fence once its gate opens, and only then returns
// from Start.
type gatedLifecycle struct {
	entered  chan struct{}
	gate     chan struct{}
	returned atomic.Bool
}

func (l *gatedLifecycle) Start(_ context.Context, rt server.Runtime) error {
	close(l.entered)
	<-l.gate
	rt.Fence("gated").Set()
	l.returned.Store(true)
	return nil
}

func (l *gatedLifecycle) Stop() {}

// Start returns only once the extensions' lifecycle has returned from its
// own Start, so the fences it raised there are recorded: a relay whose
// lifecycle is still starting is not one whose fences are clear.
func TestStartWaitsForTheLifecycleToStart(t *testing.T) {
	signer := newSigner(t)
	l := &gatedLifecycle{entered: make(chan struct{}), gate: make(chan struct{})}
	started := make(chan *relaytest.Relay, 1)
	go func() {
		started <- relaytest.Start(t, relaytest.Options{Extensions: server.Extensions{Lifecycle: l}, NodeID: "relaytest-node", BootID: "55555555-5555-4555-8555-555555555555", HostKeys: []ssh.Signer{signer}})
	}()
	<-l.entered
	// The gate opens a second after the lifecycle began starting, long after
	// a Start that doesn't wait for it would have returned.
	var opened atomic.Bool
	go func() {
		time.Sleep(time.Second)
		opened.Store(true)
		close(l.gate)
	}()
	var r *relaytest.Relay
	select {
	case r = <-started:
	case <-time.After(15 * time.Second):
		t.Fatal("Start never returned")
	}
	if !opened.Load() || !l.returned.Load() {
		t.Fatalf("Start returned while the lifecycle was still starting: gate opened %v, lifecycle returned %v", opened.Load(), l.returned.Load())
	}
	if raised := r.Raised(); !slices.Equal(raised, []string{"gated"}) {
		t.Fatalf("raised when Start returned: %v, want [gated]", raised)
	}
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

// A relay presents what uptermd's server presents: each host key as it is,
// and as uptermd's self-signed host certificate of it, valid for Hostnames
// and nothing else. HostKeyCallback accepts both, for the host dialled.
func TestRelayPresentsUptermdsHostCertificates(t *testing.T) {
	key := newSigner(t)
	r := relaytest.Start(t, relaytest.Options{NodeID: "relaytest-node", BootID: "55555555-5555-4555-8555-555555555555", HostKeys: []ssh.Signer{key}, Hostnames: []string{"127.0.0.1"}})
	presented := func(algorithms []string) (ssh.PublicKey, error) {
		t.Helper()
		var got ssh.PublicKey
		errSeen := errors.New("seen")
		_, err := ssh.Dial("tcp", r.Addr, &ssh.ClientConfig{User: "x", HostKeyAlgorithms: algorithms, Timeout: 5 * time.Second,
			HostKeyCallback: func(_ string, _ net.Addr, k ssh.PublicKey) error { got = k; return errSeen }})
		if !errors.Is(err, errSeen) {
			return nil, err
		}
		return got, nil
	}
	plain, err := presented([]string{ssh.KeyAlgoED25519})
	if err != nil || plain == nil || string(plain.Marshal()) != string(key.PublicKey().Marshal()) {
		t.Fatalf("the plain host key: %v, %v", plain, err)
	}
	k, err := presented([]string{ssh.CertAlgoED25519v01})
	if err != nil {
		t.Fatalf("no host certificate: %v", err)
	}
	cert, ok := k.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.HostCert || !slices.Equal(cert.ValidPrincipals, []string{"127.0.0.1"}) || string(cert.SignatureKey.Marshal()) != string(key.PublicKey().Marshal()) || string(cert.Key.Marshal()) != string(key.PublicKey().Marshal()) {
		t.Fatalf("the host certificate: %+v", k)
	}
	callback := relaytest.HostKeyCallback(key.PublicKey())
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}
	for _, k := range []ssh.PublicKey{plain, cert} {
		if err := callback("127.0.0.1:22", addr, k); err != nil {
			t.Errorf("HostKeyCallback refused %s: %v", k.Type(), err)
		}
	}
	if err := callback("relay.example:22", addr, cert); err == nil {
		t.Error("HostKeyCallback took the certificate for a host it doesn't name")
	}
	if err := callback("127.0.0.1:22", addr, newSigner(t).PublicKey()); err == nil {
		t.Error("HostKeyCallback took another key")
	}
	// A certificate of the relay's key, for the host dialled, is the relay's
	// only when the relay's key signed it.
	if err := callback("127.0.0.1:22", addr, hostCert(t, key.PublicKey(), newSigner(t), "127.0.0.1")); err == nil {
		t.Error("HostKeyCallback took a certificate of the relay's key that another key signed")
	}
}

// Without configured hostnames a relay offers only its raw host keys;
// configured hostnames add certificates without removing the raw keys.
func TestComposeHostSigners(t *testing.T) {
	key := newSigner(t)
	for _, hostnames := range [][]string{nil, {"127.0.0.1"}} {
		t.Run(strings.Join(hostnames, ","), func(t *testing.T) {
			srv := relaytest.Compose(t, relaytest.Options{HostKeys: []ssh.Signer{key}, Hostnames: hostnames})
			want := 1
			if len(hostnames) > 0 {
				want++
			}
			if len(srv.HostSigners) != want || srv.HostSigners[0] != key {
				t.Fatalf("host signers: %v, want raw key and %d named certificate", srv.HostSigners, want-1)
			}
			if len(hostnames) > 0 {
				cert, ok := srv.HostSigners[1].PublicKey().(*ssh.Certificate)
				if !ok || !slices.Equal(cert.ValidPrincipals, hostnames) {
					t.Fatalf("named certificate: %+v", srv.HostSigners[1].PublicKey())
				}
			}
		})
	}
}

// This inert self-signed host certificate was generated in memory with
// x/crypto v0.58.0, whose standard CertChecker accepted its signature and
// validity for 127.0.0.1 before the public fixture was emitted. Its private
// key was not retained. New SignCert calls refuse its empty principals.
func TestHostKeyCallbackRefusesHostCertificatesWithoutNames(t *testing.T) {
	const encoded = `ssh-ed25519-cert-v01@openssh.com AAAAIHNzaC1lZDI1NTE5LWNlcnQtdjAxQG9wZW5zc2guY29tAAAAIL3TQ1NAS0zWs51Y2djDbR3WaHucwKxJTV6IEryVAZBdAAAAID6j7QuHb0xXpIlAVEPzyY8NEhwkBAohlZHYMYPeG0kqAAAAAAAAAAAAAAACAAAAB3VwdGVybWQAAAAAAAAAAAAAAAD//////////wAAAAAAAAAAAAAAAAAAADMAAAALc3NoLWVkMjU1MTkAAAAgPqPtC4dvTFekiUBUQ/PJjw0SHCQECiGVkdgxg94bSSoAAABTAAAAC3NzaC1lZDI1NTE5AAAAQMZeYCJrtZfrluqDKI17+Eyo8Lf+5u5Brydf2toTbinGLHVjATcjjzEu80rb5ILwfwoFTtbP4ZziJOBDSi6vew0=`
	public, _, _, _, err := ssh.ParseAuthorizedKey([]byte(encoded))
	if err != nil {
		t.Fatal(err)
	}
	cert, ok := public.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.HostCert || len(cert.ValidPrincipals) != 0 || string(cert.Key.Marshal()) != string(cert.SignatureKey.Marshal()) {
		t.Fatalf("not a self-signed host certificate without names: %+v", public)
	}
	callback := relaytest.HostKeyCallback(cert.Key)
	addr := &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}
	if err := callback("127.0.0.1:22", addr, cert.Key); err != nil {
		t.Fatalf("HostKeyCallback refused the fixture's pinned raw key: %v", err)
	}
	if err := callback("127.0.0.1:22", addr, cert); err == nil || err.Error() != "relaytest: the relay's host certificate names no host" {
		t.Fatalf("certificate without names: %v", err)
	}
}

// hostCert is a host certificate of key, signed by authority, valid for
// principals.
func hostCert(t *testing.T, key ssh.PublicKey, authority ssh.Signer, principals ...string) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{Key: key, CertType: ssh.HostCert, KeyId: "uptermd", ValidPrincipals: principals, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, authority); err != nil {
		t.Fatal(err)
	}
	return cert
}

// keptLifecycle keeps the runtime it is started with, raising one fence.
type keptLifecycle struct{ rt server.Runtime }

func (l *keptLifecycle) Start(_ context.Context, rt server.Runtime) error {
	l.rt = rt
	rt.Fence("kept").Set()
	return nil
}

func (l *keptLifecycle) Stop() {}

// Disruptions counts each time a clear fence is raised, but not a raised
// fence raised again, and each drain, by the lifecycle or through the
// relay's Runtime.
func TestDisruptionsCountRaisesAndDrains(t *testing.T) {
	l := &keptLifecycle{}
	r := relaytest.Start(t, relaytest.Options{Extensions: server.Extensions{Lifecycle: l}, NodeID: "relaytest-node", BootID: "55555555-5555-4555-8555-555555555555", HostKeys: []ssh.Signer{newSigner(t)}})
	if d := r.Disruptions(); d != (relaytest.Disruptions{Raises: 1}) {
		t.Fatalf("after Start: %+v", d)
	}
	l.rt.Fence("kept").Set()
	l.rt.Fence("kept").Clear()
	l.rt.Fence("kept").Set()
	l.rt.Fence("other").Set()
	if err := l.rt.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r.Runtime.Drain(context.Background()); err != nil {
		t.Fatal(err)
	}
	if d := r.Disruptions(); d != (relaytest.Disruptions{Raises: 3, Drains: 2}) {
		t.Fatalf("after two raises of clear fences, a repeat and two drains: %+v", d)
	}
}
