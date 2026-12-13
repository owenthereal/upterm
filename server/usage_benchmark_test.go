package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	"github.com/owenthereal/upterm/internal/usage/sentryotlp"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/crypto/ssh"
)

// Performance numbers are meaningful without -race. Wire variants use two
// guests, each concurrently echoing 32 KiB stdout and 16 KiB extended data:
// 196608 successfully delivered bytes per iteration, across both directions.
func BenchmarkUsageForwarding(b *testing.B) {
	for _, mode := range []string{"discard", "metrics", "summaries", "blocked"} {
		b.Run("wire/"+mode, func(b *testing.B) { usageBenchmarkWire(b, mode, false) })
		b.Run("churn/"+mode, func(b *testing.B) { usageBenchmarkWire(b, mode, true) })
	}
	for _, size := range []int{100, 1000, 10000} {
		for _, enabled := range []bool{false, true} {
			b.Run(fmt.Sprintf("live_churn/%d/summaries_%t", size, enabled), func(b *testing.B) { usageBenchmarkLive(b, size, enabled, false) })
		}
		b.Run(fmt.Sprintf("scheduler_scan/%d", size), func(b *testing.B) { usageBenchmarkLive(b, size, true, true) })
	}
	b.Run("otlp_batch32", usageBenchmarkOTLP)
}

type usageBenchmarkSink struct {
	delegate            usage.Sink
	blocked             bool
	calls, active, peak atomic.Int64
}

func (s *usageBenchmarkSink) Send(ctx context.Context, records []usage.Record) usage.Result {
	active := s.active.Add(1)
	defer s.active.Add(-1)
	for old := s.peak.Load(); active > old && !s.peak.CompareAndSwap(old, active); old = s.peak.Load() {
	}
	s.calls.Add(1)
	if s.blocked {
		<-ctx.Done()
		return usage.Result{Outcome: "cancelled"}
	}
	if s.delegate != nil {
		return s.delegate.Send(ctx, records)
	}
	return usage.Result{Accepted: len(records)}
}

type usageBenchmarkObserver struct{ records, bytes atomic.Int64 }

func (o *usageBenchmarkObserver) Records(string, string, int) {}
func (o *usageBenchmarkObserver) Depth(records, bytes int) {
	for old := o.records.Load(); int64(records) > old && !o.records.CompareAndSwap(old, int64(records)); old = o.records.Load() {
	}
	for old := o.bytes.Load(); int64(bytes) > old && !o.bytes.CompareAndSwap(old, int64(bytes)); old = o.bytes.Load() {
	}
}
func usageBenchmarkTracker(b *testing.B, mode string) (*usageTracker, *usage.Exporter, *usageBenchmarkSink, *usageBenchmarkObserver) {
	b.Helper()
	m := newUsageMetrics(nil)
	if mode != "discard" {
		m = newUsageMetrics(newPrometheusProvider("bench", "server", prometheus.NewRegistry()))
	}
	tracker := newUsageTracker(m, nil)
	sink, obs := &usageBenchmarkSink{blocked: mode == "blocked"}, &usageBenchmarkObserver{}
	if mode == "summaries" {
		receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/x-protobuf")
		}))
		b.Cleanup(receiver.Close)
		var err error
		sink.delegate, err = sentryotlp.New(receiver.URL, "syntheticPublicKey", receiver.Client())
		if err != nil {
			b.Fatal(err)
		}
	}

	var exporter *usage.Exporter
	if mode == "summaries" || mode == "blocked" {
		identity, err := usage.NewIdentity("benchmark", "local", bytes.Repeat([]byte{9}, 32))
		if err != nil {
			b.Fatal(err)
		}
		exporter = usage.NewExporter(sink, obs)
		tracker.configureReporting(identity, exporter)
		if mode == "blocked" {
			for i := 0; i < 320; i++ {
				h := usageBenchmarkHome(tracker)
				h.usage.retire("host_disconnect", time.Now())
			}
		}
	}
	return tracker, exporter, sink, obs
}
func usageBenchmarkHome(tracker *usageTracker) *localHome {
	h := newLocalHome(RegistrationRef{Authority: AuthorityLocal, SessionID: "benchmark", Generation: 1})
	tracker.adopt(h, time.Now())
	return h
}
func usageBenchmarkClose(tracker *usageTracker, exporter *usage.Exporter) time.Duration {
	start := time.Now()
	tracker.stop()
	tracker.seal(time.Now())
	if exporter != nil {
		exporter.BeginStop(time.Now())
		exporter.Seal()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		exporter.Close(ctx)
		cancel()
	}
	return time.Since(start)
}

// The fixture handshakes against the repository's synthetic key and checks it
// explicitly. All traffic, including encrypted framing, uses loopback TCP.
func usageBenchmarkPair(b *testing.B, m *usageMetrics) (sshPeer, sshPeer, func()) {
	b.Helper()
	signer, err := ssh.ParsePrivateKey([]byte(TestPrivateKeyContent))
	if err != nil {
		b.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	type result struct {
		peer sshPeer
		err  error
	}
	accepted := make(chan result, 1)
	leg := m.beginLeg("ssh", "unresolved", time.Now())
	go func() {
		raw, e := ln.Accept()
		if e != nil {
			accepted <- result{err: e}
			return
		}
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		leg.stage("handshake")
		c, ch, r, e := ssh.NewServerConn(leg.wrap(raw), cfg)
		leg.authenticated(false, time.Now())
		leg.stage("forward")
		_ = raw.SetDeadline(time.Time{})
		if e != nil {
			_ = raw.Close()
		}
		accepted <- result{sshPeer{c, ch, r}, e}
	}()
	raw, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		b.Fatal(err)
	}
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	c, ch, r, err := ssh.NewClientConn(raw, ln.Addr().String(), &ssh.ClientConfig{User: "benchmark", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey())})
	if err != nil {
		b.Fatal(err)
	}
	_ = raw.SetDeadline(time.Time{})
	server := <-accepted
	_ = ln.Close()
	if server.err != nil {
		b.Fatal(server.err)
	}
	client := sshPeer{c, ch, r}
	return client, server.peer, func() {
		_ = client.conn.Close()
		_ = server.peer.conn.Close()
		_ = client.conn.Wait()
		_ = server.peer.conn.Wait()
		leg.finish("normal", time.Now())
	}
}

type usageBenchmarkGuest struct {
	ch        ssh.Channel
	close     func()
	handshake time.Duration
}

func usageBenchmarkConnect(b *testing.B, guest *guestUsage) usageBenchmarkGuest {
	b.Helper()
	start := time.Now()
	client, down, closeDown := usageBenchmarkPair(b, guest.registration.metrics)
	up, host, closeUp := usageBenchmarkPair(b, nil)
	handshake := time.Since(start)
	ctx, cancel := context.WithCancel(context.Background())
	forwarded := make(chan error, 1)
	go func() {
		forwarded <- forwardSSHMeasured(ctx, down, up, abortConnection, discardCounter, nil, nil, guest)
	}()
	go ssh.DiscardRequests(client.requests)
	go ssh.DiscardRequests(host.requests)
	type opened struct {
		ch       ssh.Channel
		requests <-chan *ssh.Request
		err      error
	}
	pending := make(chan opened, 1)
	go func() { ch, r, e := client.conn.OpenChannel("session", nil); pending <- opened{ch, r, e} }()
	incoming := <-host.channels
	remote, requests, err := incoming.Accept()
	if err != nil {
		b.Fatal(err)
	}
	got := <-pending
	if got.err != nil {
		b.Fatal(got.err)
	}
	go ssh.DiscardRequests(got.requests)
	go func() {
		for r := range requests {
			_ = r.Reply(true, nil)
		}
	}()
	ok, err := got.ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"synthetic echo"}))
	if err != nil || !ok {
		b.Fatalf("exec: %t %v", ok, err)
	}
	var echo sync.WaitGroup
	echo.Add(2)
	go func() { defer echo.Done(); _, _ = io.Copy(remote, remote) }()
	go func() { defer echo.Done(); _, _ = io.Copy(remote.Stderr(), remote.Stderr()) }()
	return usageBenchmarkGuest{got.ch, func() {
		_ = got.ch.Close()
		_ = remote.Close()
		cancel()
		forwardErr := <-forwarded
		closeDown()
		closeUp()
		echo.Wait()
		if !errors.Is(forwardErr, context.Canceled) {
			b.Errorf("forwarder stopped with %v after cancellation", forwardErr)
		}
	}, handshake}
}
func usageBenchmarkExchange(stream io.ReadWriter, payload, received []byte) error {
	if _, err := stream.Write(payload); err != nil {
		return err
	}
	if _, err := io.ReadFull(stream, received); err != nil {
		return err
	}
	if !bytes.Equal(payload, received) {
		return fmt.Errorf("wire payload mismatch")
	}
	return nil
}
func usageBenchmarkWire(b *testing.B, mode string, churn bool) {
	tracker, exporter, sink, obs := usageBenchmarkTracker(b, mode)
	home := usageBenchmarkHome(tracker)
	connect := func() []usageBenchmarkGuest {
		guests := make([]usageBenchmarkGuest, 2)
		for i := range guests {
			guests[i] = usageBenchmarkConnect(b, home.usage.reserve().begin(Ingress_INGRESS_UNSPECIFIED, time.Now()))
		}
		return guests
	}
	var guests []usageBenchmarkGuest
	var handshake time.Duration
	if !churn {
		guests = connect()
		for _, g := range guests {
			handshake += g.handshake
		}
	}
	out, extended := bytes.Repeat([]byte{0x53}, 32768), bytes.Repeat([]byte{0x45}, 16384)
	receives := [][]byte{make([]byte, len(out)), make([]byte, len(extended)), make([]byte, len(out)), make([]byte, len(extended))}
	errs := make(chan error, 4)
	var heapPeak uint64
	b.SetBytes(196608)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if churn {
			guests = connect()
			for _, g := range guests {
				handshake += g.handshake
			}
		}
		for j, g := range guests {
			go func() { errs <- usageBenchmarkExchange(g.ch, out, receives[j*2]) }()
			go func() { errs <- usageBenchmarkExchange(g.ch.Stderr(), extended, receives[j*2+1]) }()
		}
		for range 4 {
			if err := <-errs; err != nil {
				b.Fatal(err)
			}
		}
		if churn {
			for _, g := range guests {
				g.close()
			}
		}
		if i%128 == 0 {
			var mem runtime.MemStats
			runtime.ReadMemStats(&mem)
			heapPeak = max(heapPeak, mem.HeapAlloc)
			if exporter != nil {
				tracker.checkpoint(time.Now().Add(time.Duration(i/128+1) * 15 * time.Minute))
			}
		}
	}
	b.StopTimer()
	if !churn {
		for _, g := range guests {
			g.close()
		}
	}
	if got := home.usage.totals().Bytes; got != uint64(b.N)*196608 {
		b.Fatalf("payload got %d want %d", got, uint64(b.N)*196608)
	}
	home.usage.retire("host_disconnect", time.Now())
	shutdown := usageBenchmarkClose(tracker, exporter)
	divisor := 2
	if churn {
		divisor *= b.N
	}
	b.ReportMetric(float64(handshake.Nanoseconds())/float64(divisor), "handshake-ns/guest")
	b.ReportMetric(float64(shutdown.Nanoseconds()), "shutdown-ns")
	b.ReportMetric(float64(heapPeak), "sampled-heap-B")
	b.ReportMetric(float64(obs.records.Load()), "queue-peak-records")
	b.ReportMetric(float64(obs.bytes.Load()), "queue-peak-B")
	b.ReportMetric(float64(sink.peak.Load()), "inflight-peak")
	if sink.peak.Load() > 1 || obs.records.Load() > 256 || obs.bytes.Load() > 512*1024 {
		b.Fatal("export bounds exceeded")
	}
}
func usageBenchmarkLive(b *testing.B, size int, enabled, scan bool) {
	mode := "metrics"
	if enabled {
		mode = "summaries"
	}
	tracker, exporter, _, obs := usageBenchmarkTracker(b, mode)
	for range size {
		usageBenchmarkHome(tracker)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if scan {
			tracker.checkpoint(time.Now())
			_ = tracker.nextCheckpoint(time.Now())
		} else {
			h := usageBenchmarkHome(tracker)
			h.usage.retire("host_disconnect", time.Now())
			runtime.Gosched() // let the real scheduler consume wakeups with a populated set
		}
	}
	b.StopTimer()
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	stop := time.Now()
	tracker.stop()
	stopTime := time.Since(stop)
	cutoff := time.Now()
	tracker.seal(time.Now())
	cutoffTime := time.Since(cutoff)
	usageBenchmarkClose(tracker, exporter)
	b.ReportMetric(float64(mem.HeapAlloc), "live-heap-B")
	b.ReportMetric(float64(stopTime.Nanoseconds()), "stop-ns")
	b.ReportMetric(float64(cutoffTime.Nanoseconds()), "cutoff-ns")
	b.ReportMetric(float64(obs.records.Load()), "queue-peak-records")
}
func usageBenchmarkOTLP(b *testing.B) {
	var requests, wireBytes atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Encoding") != "gzip" {
			b.Error("missing actual gzip")
		}
		n, err := io.Copy(io.Discard, r.Body)
		if err != nil {
			b.Error(err)
		}
		wireBytes.Add(n)
		requests.Add(1)
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	defer server.Close()
	sender, err := sentryotlp.New(server.URL, "syntheticPublicKey", server.Client())
	if err != nil {
		b.Fatal(err)
	}
	identity, err := usage.NewIdentity("benchmark", "local", bytes.Repeat([]byte{9}, 32))
	if err != nil {
		b.Fatal(err)
	}
	batch := make([]usage.Record, 32)
	now := time.Now()
	for i := range batch {
		r := identity.NewRecord("local", "", fmt.Sprint(i), 1)
		r.Status = "final"
		r.Completeness = "complete_so_far"
		r.EndReason = "host_disconnect"
		r.AdoptedAt = now
		r.ObservedAt = now
		r.RetiredAt = now
		r.Bytes = 196608
		r.GuestCount = 2
		r.MaxGuestBytes = 98304
		r.EntriesLE = [3]uint64{2, 2, 2}
		r.ExitsLE = r.EntriesLE
		batch[i] = r
	}
	var heapPeak uint64
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		result := sender.Send(context.Background(), batch)
		if result.Accepted != 32 {
			b.Fatalf("sender: %+v", result)
		}
		if i%128 == 0 {
			var m runtime.MemStats
			runtime.ReadMemStats(&m)
			heapPeak = max(heapPeak, m.HeapAlloc)
		}
	}
	b.StopTimer()
	if requests.Load() != int64(b.N) {
		b.Fatal("unexpected request count")
	}
	b.ReportMetric(float64(wireBytes.Load())/float64(b.N), "gzip-B/batch")
	b.ReportMetric(float64(heapPeak), "sampled-heap-B")
}
