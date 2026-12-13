package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	"github.com/owenthereal/upterm/routing"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type shutdownUsageSink struct {
	mu      sync.Mutex
	records []usage.Record
}

func (s *shutdownUsageSink) Send(_ context.Context, b []usage.Record) usage.Result {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.records = append(s.records, b...)
	return usage.Result{Accepted: len(b)}
}
func (s *shutdownUsageSink) snapshot() []usage.Record {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]usage.Record(nil), s.records...)
}
func shutdownUsageReporting(t *testing.T) (*usage.Reporting, *shutdownUsageSink) {
	t.Helper()
	i, err := usage.NewIdentity("test", "iad", bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	sink := &shutdownUsageSink{}
	r := usage.NewReporting(i, sink)
	t.Cleanup(func() {
		r.Seal()
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		r.Close(ctx)
	})
	return r, sink
}

func TestUsageShutdownCutoffAndCleanup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tracker, _, metrics, now := reportingFixture(t, false)
		reporting, sink := shutdownUsageReporting(t)
		require.True(t, tracker.configureReporting(reporting.Identity, reporting.Start(tracker.metrics)))
		home, r := reportingAdopt(t, tracker, now)
		guest := registrationGuest(t, r, now)
		guest.credit(usageHostToGuest, usageExec, 37)
		original := errors.New("original cleanup failure")
		store := &shutdownProbeStore{listFn: func() ([]*Session, error) { return nil, original }}
		server := &Server{SessionManager: newSessionManagerWithStore(store, routing.NewEncodeDecoder(routing.ModeEmbedded)), Logger: slog.New(slog.DiscardHandler), served: make(chan struct{}), stopResult: &serverServeStopResult{usage: &serverUsage{tracker: tracker, reporting: reporting}}}
		started := time.Now()
		err := server.Shutdown()
		require.ErrorIs(t, err, original)
		require.ErrorIs(t, err, errShutdownIncomplete)
		require.Equal(t, 8*time.Second, time.Since(started))
		synctest.Wait()
		records := sink.snapshot()
		require.Len(t, records, 1)
		require.Equal(t, "incomplete", records[0].Completeness)
		require.Equal(t, uint64(1), records[0].CurrentGuests)
		require.Equal(t, uint64(37), records[0].Bytes)
		require.True(t, home.Held(), "accounting cutoff must not revoke authority")
		guest.credit(usageHostToGuest, usageExec, 19)
		guest.exit(time.Now())
		require.Equal(t, uint64(37), r.totals().Bytes)
		require.Equal(t, float64(19), registrationMetric(t, metrics, "late_bytes_total", nil))
		server.stopResult.usage.seal()
		synctest.Wait()
		require.Len(t, sink.snapshot(), 1)
	})
}

func TestUsageShutdownCompleteDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tracker, _, _, now := reportingFixture(t, false)
		reporting, sink := shutdownUsageReporting(t)
		require.True(t, tracker.configureReporting(reporting.Identity, reporting.Start(tracker.metrics)))
		_, r := reportingAdopt(t, tracker, now)
		guest := registrationGuest(t, r, now)
		guest.credit(usageHostToGuest, usageShell, 11)
		run := &serverUsage{tracker: tracker, reporting: reporting}
		run.beginStop()
		r.retire("forward_cancel", now)
		time.Sleep(time.Second)
		require.Empty(t, sink.snapshot())
		guest.credit(usageHostToGuest, usageShell, 23)
		guest.exit(time.Now())
		run.seal()
		synctest.Wait()
		records := sink.snapshot()
		require.Len(t, records, 1)
		require.Equal(t, "complete_so_far", records[0].Completeness)
		require.Equal(t, uint64(34), records[0].Bytes)
		require.Zero(t, records[0].CurrentGuests)
		require.Equal(t, [3]uint64{1, 1, 1}, records[0].ExitsLE)
		require.False(t, reporting.Start(nil) != nil, "sealed lifetime must not reopen")
	})
}

type shutdownUsageLifecycle struct {
	start func(context.Context) error
	stops int
}

func (l *shutdownUsageLifecycle) Start(ctx context.Context, _ Runtime) error { return l.start(ctx) }
func (l *shutdownUsageLifecycle) Stop()                                      { l.stops++ }
func TestUsageShutdownStartupFailure(t *testing.T) {
	r, sink := shutdownUsageReporting(t)
	network := &MemoryProvider{}
	require.NoError(t, network.SetOpts(nil))
	p, registry := newTestMetrics(t)
	original := errors.New("start failure")
	lifecycle := &shutdownUsageLifecycle{start: func(ctx context.Context) error { require.Same(t, r, usage.FromContext(ctx)); return original }}
	s := &Server{NetworkProvider: network, MetricsProvider: p, Logger: slog.New(slog.DiscardHandler), Extensions: Extensions{Lifecycle: lifecycle}}
	err := s.ServeListeners(usage.WithReporting(context.Background(), r), Listeners{})
	require.ErrorIs(t, err, original)
	require.Equal(t, 1, lifecycle.stops)
	require.True(t, r.Start(nil) == nil, "failed run must seal before returning")
	require.Empty(t, sink.snapshot())
	require.Equal(t, float64(1), registrationMetric(t, registry, "configuration", map[string]string{"state": "enabled"}))
}

// Publish the same per-run cutoff boundary before the per-registration sweep.
// No lock is shared by ordinary writes; even registrations not yet visited
// must reject all new mutations once they see this boundary.
func TestUsageShutdownCutoffLatch(t *testing.T) {
	tracker, out, metrics, now := reportingFixture(t, true)
	_, a := reportingAdopt(t, tracker, now)
	_, b := reportingAdopt(t, tracker, now)
	ga, gb := registrationGuest(t, a, now), registrationGuest(t, b, now)
	pin := b.reserve()
	require.NotNil(t, pin)
	ga.credit(usageHostToGuest, usageUnknown, 11)
	gb.credit(usageHostToGuest, usageUnknown, 23)
	cutoff := now.Add(time.Second)
	tracker.cutoff.Store(&cutoff)
	ga.credit(usageHostToGuest, usageUnknown, 31)
	gb.credit(usageHostToGuest, usageUnknown, 47)
	require.Equal(t, uint64(11), a.totals().Bytes)
	require.Equal(t, uint64(23), b.totals().Bytes)
	require.Nil(t, b.reserve())
	require.Nil(t, pin.begin(Ingress_INGRESS_SSH, cutoff))
	late := pin.beginLate()
	require.NotNil(t, late)
	channel := newChannelUsage(gb, "session", true)
	channel.acceptedRequest(&ssh.Request{Type: "exec", WantReply: true}, true, true)
	require.Zero(t, b.totals().Channels)
	require.False(t, b.totals().HasFirstUse)
	ga.exit(cutoff)
	gb.exit(cutoff)
	late.exit(cutoff)
	a.retire("host_disconnect", cutoff.Add(time.Second))
	tracker.seal(cutoff)
	records := out.snapshot()
	require.Len(t, records, 2)
	for _, record := range records {
		require.Equal(t, "incomplete", record.Completeness)
		require.Equal(t, uint64(1), record.CurrentGuests)
		require.Zero(t, record.ExitsLE)
		require.Equal(t, cutoff.UTC(), record.ObservedAt)
		require.Equal(t, "shutdown", record.EndReason)
	}
	require.Equal(t, float64(78), registrationMetric(t, metrics, "late_bytes_total", nil))
}
func TestUsageShutdownPublishesCutoffBeforeSweep(t *testing.T) {
	tracker, _, _, now := reportingFixture(t, true)
	_, r := reportingAdopt(t, tracker, now)
	r.mu.Lock()
	done := make(chan struct{})
	go func() { tracker.seal(now); close(done) }()
	// A mutex is not a durable synctest wait. Observe the real publication under
	// the tracker lock, then release the deliberately held registration lock.
	deadline := time.NewTimer(time.Second)
	defer deadline.Stop()
	published, reached := false, false
	for !reached {
		tracker.mu.Lock()
		reached = tracker.sealed
		if reached {
			published = tracker.cutoff.Load() != nil
		}
		tracker.mu.Unlock()
		if reached {
			break
		}
		select {
		case <-deadline.C:
			reached = true
		default:
			time.Sleep(time.Millisecond)
		}
	}
	r.mu.Unlock()
	<-done
	require.True(t, published, "cutoff must publish before waiting for a registration")
}

func TestUsageShutdownBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tracker, _, _, now := reportingFixture(t, false)
		reporting, sink := shutdownUsageReporting(t)
		require.True(t, tracker.configureReporting(reporting.Identity, reporting.Start(tracker.metrics)))
		_, registration := reportingAdopt(t, tracker, now)
		guest := registrationGuest(t, registration, now)
		guest.credit(usageHostToGuest, usageUnknown, 41)
		logger := slog.New(slog.DiscardHandler)
		store := newHangingListStore(logger)
		defer store.release()
		s := &Server{SessionManager: newSessionManagerWithStore(store, routing.NewEncodeDecoder(routing.ModeEmbedded)), Logger: logger, served: make(chan struct{}), stopResult: &serverServeStopResult{usage: &serverUsage{tracker: tracker, reporting: reporting}}}
		done := make(chan error, 1)
		go func() { done <- s.Shutdown() }()
		synctest.Wait()
		time.Sleep(8*time.Second - time.Nanosecond)
		synctest.Wait()
		require.Empty(t, sink.snapshot())
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		require.Len(t, sink.snapshot(), 1, "final should send while cleanup is still pending")
		require.Equal(t, uint64(41), sink.snapshot()[0].Bytes)
		require.Equal(t, uint64(1), sink.snapshot()[0].CurrentGuests)
		select {
		case <-done:
			t.Fatal("cleanup deadline was bypassed")
		default:
		}
		time.Sleep(3 * time.Second)
		synctest.Wait()
		err := <-done
		require.ErrorIs(t, err, errShutdownIncomplete)
		require.ErrorIs(t, err, errSessionCleanupTimeout)
		require.Equal(t, 11*time.Second, time.Since(now))
		guest.exit(time.Now())
	})
}

func TestUsageShutdownFailureBeforeNetwork(t *testing.T) {
	reporting, _ := shutdownUsageReporting(t)
	original := errors.New("extension failed before network setup")
	s := &Server{Logger: slog.New(slog.DiscardHandler), Extensions: Extensions{Lifecycle: &shutdownUsageLifecycle{start: func(context.Context) error { return original }}}}
	require.NotPanics(t, func() {
		require.ErrorIs(t, s.ServeListeners(usage.WithReporting(context.Background(), reporting), Listeners{}), original)
	})
}
