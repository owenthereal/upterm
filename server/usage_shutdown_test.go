package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	"github.com/owenthereal/upterm/internal/usage/sentryotlp"
	"github.com/owenthereal/upterm/routing"
	"github.com/stretchr/testify/require"
	collector "go.opentelemetry.io/proto/slim/otlp/collector/logs/v1"
	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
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
	tracker.cutoff.Store(&usageCutoff{timestamp: func() *time.Time { return &cutoff }})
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
		case err := <-done:
			t.Fatalf("cleanup deadline was bypassed: %v", err)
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

// A registration mutex may be busy with a writer. Observing shutdown cannot
// visit registrations (or their authority locks) ahead of the sshd deadline.
func TestUsageShutdownStopDoesNotVisitRegistrations(t *testing.T) {
	tracker, _, _, now := reportingFixture(t, false)
	home, registration := reportingAdopt(t, tracker, now)
	registration.mu.Lock()
	tracker.mu.Lock()
	done := make(chan struct{})
	go func() { tracker.stop(); close(done) }()
	stoppedWithoutVisit := false
	select {
	case <-done:
		stoppedWithoutVisit = true
	case <-time.After(time.Second):
	}
	tracker.mu.Unlock()
	registration.mu.Unlock()
	<-done
	require.True(t, stoppedWithoutVisit, "telemetry stop waited for a registration before the serving budget could start")
	require.True(t, home.Held())
}

func TestUsageShutdownRetirementTimes(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, earlierSpecific := range []bool{false, true} {
			name := map[bool]string{false: "off", true: "on"}[enabled] + "/" + map[bool]string{false: "shutdown first", true: "specific cause first"}[earlierSpecific]
			t.Run(name, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					tracker, output, _, adopted := reportingFixture(t, enabled)
					home, registration := reportingAdopt(t, tracker, adopted)
					guest := registrationGuest(t, registration, adopted)
					guest.credit(usageHostToGuest, usageUnknown, 11)
					time.Sleep(2 * time.Second)
					if earlierSpecific {
						home.retire("forward_cancel")
					}
					time.Sleep(3 * time.Second)
					tracker.stop() // t=5: provenance, not the retirement/ref-admission boundary.
					require.Equal(t, !earlierSpecific, home.Held())
					time.Sleep(2 * time.Second)
					tracker.stop() // t=7: must not move the first observation.
					guest.credit(usageHostToGuest, usageUnknown, 13)
					time.Sleep(2 * time.Second)
					if !earlierSpecific {
						pin := registration.reserve()
						require.NotNil(t, pin, "still-held registration remains open until ordinary retirement")
						pin.release()
						require.Equal(t, 9*time.Second, registration.totals().ActiveDuration)
					}
					home.retire("host_disconnect") // t=9: the actual authority retirement.
					require.False(t, home.Held())
					require.Nil(t, registration.reserve())
					expectedRetirement := adopted.Add(9 * time.Second)
					expectedCause := "shutdown"
					if earlierSpecific {
						expectedRetirement = adopted.Add(2 * time.Second)
						expectedCause = "forward_cancel"
					}
					registration.mu.Lock()
					retiredAt, reason := registration.retiredAt, registration.endReason
					registration.mu.Unlock()
					require.Equal(t, expectedRetirement, retiredAt)
					require.Equal(t, expectedCause, reason)
					require.Empty(t, output.snapshot(), "a live guest still owns the final")
					time.Sleep(4 * time.Second)
					guest.credit(usageHostToGuest, usageUnknown, 17)
					guest.exit(time.Now()) // t=13: the distinct final observation.
					tracker.seal(time.Now())
					require.Equal(t, uint64(41), registration.totals().Bytes)
					require.Equal(t, expectedRetirement.Sub(adopted), registration.totals().ActiveDuration)
					if enabled {
						records := output.snapshot()
						require.Len(t, records, 1)
						require.Equal(t, expectedRetirement.UTC(), records[0].RetiredAt)
						require.Equal(t, adopted.Add(13*time.Second).UTC(), records[0].ObservedAt)
						require.Equal(t, expectedCause, records[0].EndReason)
						require.Equal(t, "complete_so_far", records[0].Completeness)
						require.Equal(t, uint64(41), records[0].Bytes)
						require.Zero(t, records[0].CurrentGuests)
					} else {
						require.Empty(t, output.snapshot())
					}
				})
			})
		}
	}
}

// The real gated home watches Home.Done and closes the forwarding upstream
// on ordinary retirement. A telemetry stop must not trigger that watcher.
func TestUsageShutdownLiveGatedGuest(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "off", true: "on"}[enabled], func(t *testing.T) {
			var reporting *usage.Reporting
			var sink *shutdownUsageSink
			if enabled {
				reporting, sink = shutdownUsageReporting(t)
			}
			var tracker *usageTracker
			var registration *registrationUsage
			home := newHopGateFixtureFor(t, sessionRoute, func(p *sshProxy) {
				registration, _ = usageRouteBinding(t, p, func(found *usageTracker) {
					tracker = found
					if enabled {
						require.True(t, tracker.configureReporting(reporting.Identity, reporting.Start(tracker.metrics)))
					}
				})
			})
			t.Cleanup(func() { tracker.seal(time.Now()); reporting.Seal() })
			_, addr, _, signer := stockTestProxy(t, 4*time.Second, &stockTestDialer{addr: home.addr}, func(p *sshProxy) {
				p.NodeAddr, p.NodeID = "ingress:2222", "ingress-machine"
				p.SessionManager, p.listener = home.proxy.SessionManager, listenerPublic
				p.HopSigners = []ssh.Signer{home.authority}
				p.RefuseLegacyHops, p.authorities = true, &gateFixtureRegistry{}
			})
			raw, err := net.DialTimeout("tcp", addr, time.Second)
			require.NoError(t, err)
			t.Cleanup(func() { _ = raw.Close() })
			require.NoError(t, raw.SetDeadline(time.Now().Add(5*time.Second)))
			conn, channels, requests, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: home.route, Auth: []ssh.AuthMethod{ssh.PublicKeys(home.guest)}, HostKeyCallback: ssh.FixedHostKey(signer.PublicKey())})
			require.NoError(t, err)
			client := ssh.NewClient(conn, channels, requests)
			t.Cleanup(func() { _ = client.Close() })
			channel, channelRequests, err := client.OpenChannel("session", nil)
			require.NoError(t, err)
			go ssh.DiscardRequests(channelRequests)
			usageDeliver(t, channel, channel, 11)
			require.Eventually(t, func() bool { return registration.totals().Bytes == 22 }, time.Second, time.Millisecond)
			tracker.stop()
			reporting.BeginStop(time.Now())
			require.True(t, home.home.Held(), "telemetry revoked the real gated home")
			select {
			case <-home.home.Done():
				t.Fatal("telemetry closed the gated home")
			default:
			}
			usageDeliver(t, channel, channel, 13)
			require.Eventually(t, func() bool { return registration.totals().Bytes == 48 }, time.Second, time.Millisecond)
			require.Equal(t, uint64(1), registration.totals().CurrentGuests)
			if enabled {
				require.Empty(t, sink.snapshot())
			}
			home.home.retire("host_disconnect") // The normal Home.Done retirement path.
			require.False(t, home.home.Held())
			gone := make(chan struct{})
			go func() {
				_ = client.Wait()
				close(gone)
			}()
			select {
			case <-gone:
			case <-time.After(time.Second):
				t.Fatal("ordinary retirement did not close the real guest")
			}
			require.Eventually(t, func() bool { return registration.totals().CurrentGuests == 0 }, time.Second, time.Millisecond)
			tracker.seal(time.Now())
			reporting.Seal()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			reporting.Close(ctx)
			require.Equal(t, uint64(48), registration.totals().Bytes)
			if enabled {
				records := sink.snapshot()
				require.Len(t, records, 1)
				require.Equal(t, "shutdown", records[0].EndReason)
				require.Equal(t, "complete_so_far", records[0].Completeness)
				require.Equal(t, uint64(48), records[0].Bytes)
				require.Zero(t, records[0].CurrentGuests)
				snapshot := records[0]
				tracker.stop()
				tracker.seal(time.Now())
				require.Equal(t, snapshot, sink.snapshot()[0])
			}
		})
	}
}

// The original sshd deadline includes live store work. Telemetry observes the
// stop immediately, but neither retires that work's authority nor changes the
// deadline while the ordinary owner retires and its guest drains.
func TestUsageShutdownSSHDBudget(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "off", true: "on"}[enabled], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				tracker, output, _, adopted := reportingFixture(t, enabled)
				home, registration := reportingAdopt(t, tracker, adopted)
				guest := registrationGuest(t, registration, adopted)
				work := newSSHSessionWork()
				ref, ok := work.enter()
				require.True(t, ok)
				defer ref.done()
				daemon := &sshd{usage: tracker, work: work}
				done := make(chan error, 1)
				go func() { done <- daemon.Shutdown() }()
				synctest.Wait()
				require.True(t, home.Held())
				require.Equal(t, adopted, time.Now())
				time.Sleep(300 * time.Millisecond)
				guest.credit(usageHostToGuest, usageUnknown, 13)
				require.True(t, home.Held())
				time.Sleep(300 * time.Millisecond)
				home.retire("host_disconnect")
				require.False(t, home.Held())
				time.Sleep(200 * time.Millisecond)
				guest.credit(usageHostToGuest, usageUnknown, 17)
				guest.exit(time.Now())
				select {
				case err := <-done:
					t.Fatalf("sshd bypassed its pending store-work deadline: %v", err)
				default:
				}
				time.Sleep(200 * time.Millisecond)
				synctest.Wait()
				require.ErrorIs(t, <-done, context.DeadlineExceeded)
				require.Equal(t, time.Second, time.Since(adopted))
				require.ErrorIs(t, daemon.Shutdown(), context.DeadlineExceeded)
				require.Equal(t, time.Second, time.Since(adopted), "repeat stop gets no extra budget")
				tracker.seal(time.Now())
				require.Equal(t, uint64(30), registration.totals().Bytes)
				require.Equal(t, 600*time.Millisecond, registration.totals().ActiveDuration)
				if enabled {
					records := output.snapshot()
					require.Len(t, records, 1)
					require.Equal(t, "shutdown", records[0].EndReason)
					require.Equal(t, "complete_so_far", records[0].Completeness)
					require.Equal(t, adopted.Add(600*time.Millisecond).UTC(), records[0].RetiredAt)
					require.Equal(t, adopted.Add(800*time.Millisecond).UTC(), records[0].ObservedAt)
				} else {
					require.Empty(t, output.snapshot())
				}
			})
		})
	}
}

func TestUsageShutdownCutoffBeforeRetirement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tracker, output, metrics, adopted := reportingFixture(t, true)
		home, registration := reportingAdopt(t, tracker, adopted)
		guest := registrationGuest(t, registration, adopted)
		guest.credit(usageHostToGuest, usageUnknown, 11)
		time.Sleep(5 * time.Second)
		tracker.stop()
		time.Sleep(time.Second)
		time.Sleep(time.Second)
		tracker.stop()
		time.Sleep(time.Second)
		tracker.seal(time.Now()) // t=8: cutoff wins before normal retirement.
		require.True(t, home.Held())
		records := output.snapshot()
		require.Len(t, records, 1)
		final := records[0]
		require.Equal(t, "incomplete", final.Completeness)
		require.Equal(t, "shutdown", final.EndReason)
		require.True(t, final.RetiredAt.IsZero(), "accounting cutoff does not observe real retirement")
		require.Equal(t, adopted.Add(8*time.Second).UTC(), final.ObservedAt)
		require.Equal(t, 8*time.Second, final.ActiveDuration)
		require.Equal(t, uint64(1), final.CurrentGuests)
		time.Sleep(time.Second)
		home.retire("host_disconnect") // t=9: serving retirement still owns authority.
		require.False(t, home.Held())
		time.Sleep(4 * time.Second)
		guest.credit(usageHostToGuest, usageUnknown, 17)
		guest.exit(time.Now()) // t=13 cannot repair the incomplete immutable final.
		require.Equal(t, final, output.snapshot()[0])
		require.Equal(t, uint64(11), registration.totals().Bytes)
		require.Equal(t, float64(17), registrationMetric(t, metrics, "late_bytes_total", nil))
	})
}

// Retirement can be observed before a repeated stop but reach accounting
// afterwards. The first stop still owns provenance; its time is not retirement.
func TestUsageShutdownFirstStopWins(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tracker, _, _, adopted := reportingFixture(t, false)
		_, registration := reportingAdopt(t, tracker, adopted)
		time.Sleep(5 * time.Second)
		tracker.stop()
		time.Sleep(time.Second)
		observedRetirement := time.Now()
		time.Sleep(time.Second)
		tracker.stop()
		registration.retire("host_disconnect", observedRetirement)
		require.Equal(t, "shutdown", registration.endReason)
		require.Equal(t, observedRetirement, registration.retiredAt)
		require.Equal(t, 6*time.Second, registration.totals().ActiveDuration)
	})
}

func TestUsageShutdownFirstStopSetsDeliveryDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tracker, _, _, started := reportingFixture(t, false)
		reporting, _ := shutdownUsageReporting(t)
		require.True(t, tracker.configureReporting(reporting.Identity, reporting.Start(tracker.metrics)))
		run := &serverUsage{tracker: tracker, reporting: reporting}
		tracker.stop()
		time.Sleep(5 * time.Second)
		run.beginStop() // A later cancellation callback cannot restart the budget.
		reporting.Close(context.Background())
		run.seal()
		require.Equal(t, 13*time.Second, time.Since(started))
	})
}

// Send the actual frozen registration through the HTTPS sink. Consumers must
// be able to distinguish a known retirement from the last observation of a held home.
func TestUsageShutdownRetirementWire(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(map[bool]string{false: "still held", true: "previously retired"}[known], func(t *testing.T) {
			var records []usage.Record
			var retired, cutoff time.Time
			synctest.Test(t, func(t *testing.T) {
				tracker, output, _, adopted := reportingFixture(t, true)
				home, r := reportingAdopt(t, tracker, adopted)
				g := registrationGuest(t, r, adopted)
				time.Sleep(time.Second)
				if known {
					retired = time.Now()
					home.retire("forward_cancel")
				}
				time.Sleep(time.Second)
				tracker.stop()
				cutoff = time.Now()
				tracker.seal(cutoff)
				require.Equal(t, !known, home.Held())
				records = output.snapshot()
				require.Len(t, records, 1)
				home.retire()
				g.exit(time.Now())
			})

			fields := shutdownWireFields(t, records)
			require.Equal(t, cutoff.UTC().Format(time.RFC3339Nano), fields["observed_at"])
			require.Equal(t, "incomplete", fields["completeness"])
			if known {
				require.Equal(t, retired.UTC().Format(time.RFC3339Nano), fields["retired_at"])
				require.Equal(t, "forward_cancel", fields["end_reason"])
			} else {
				require.NotContains(t, fields, "retired_at")
				require.Equal(t, "shutdown", fields["end_reason"])
			}
		})
	}
}

func shutdownWireFields(t *testing.T, records []usage.Record) map[string]string {
	t.Helper()
	body := make(chan []byte, 1)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		compressed, err := io.ReadAll(req.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		body <- compressed
		w.Header().Set("Content-Type", "application/x-protobuf")
	}))
	defer receiver.Close()
	sink, err := sentryotlp.New(receiver.URL, "syntheticPublicKey", receiver.Client())
	require.NoError(t, err)
	require.Equal(t, 1, sink.Send(t.Context(), records).Accepted)
	reader, err := gzip.NewReader(bytes.NewReader(<-body))
	require.NoError(t, err)
	wire, err := io.ReadAll(reader)
	require.NoError(t, err)
	require.NoError(t, reader.Close())
	var batch collector.ExportLogsServiceRequest
	require.NoError(t, proto.Unmarshal(wire, &batch))
	require.Len(t, batch.ResourceLogs, 1)
	require.Len(t, batch.ResourceLogs[0].ScopeLogs, 1)
	logs := batch.ResourceLogs[0].ScopeLogs[0].LogRecords
	require.Len(t, logs, 1)
	fields := make(map[string]string)
	for _, attr := range logs[0].Attributes {
		fields[attr.Key] = attr.Value.GetStringValue()
	}
	return fields
}

func TestUsageShutdownRetirementObservedBeforeCutoff(t *testing.T) {
	for _, pinned := range []bool{false, true} {
		t.Run(map[bool]string{false: "no references", true: "draining"}[pinned], func(t *testing.T) {
			tracker, output, metrics, adopted := reportingFixture(t, true)
			_, r := reportingAdopt(t, tracker, adopted)
			var pin *usagePin
			if pinned {
				pin = r.reserve()
				require.NotNil(t, pin)
			}
			// The home already observed retirement. Its accounting callback gets
			// the registration lock after seal publishes the cutoff, before the sweep.
			retired := adopted.Add(time.Second)
			tracker.stopAt(adopted.Add(2 * time.Second))
			cutoff := adopted.Add(3 * time.Second)
			tracker.cutoff.Store(&usageCutoff{timestamp: func() *time.Time { return &cutoff }})
			r.retire("forward_cancel", retired)
			tracker.seal(cutoff)
			pin.release()
			records := output.snapshot()
			require.Len(t, records, 1)
			final := records[0]
			require.Equal(t, retired.UTC(), final.RetiredAt)
			require.Equal(t, cutoff.UTC(), final.ObservedAt)
			require.Equal(t, time.Second, final.ActiveDuration)
			require.Equal(t, "forward_cancel", final.EndReason)
			require.Equal(t, "incomplete", final.Completeness)
			for _, state := range []string{"active", "draining"} {
				require.Zero(t, registrationMetric(t, metrics, "registrations", map[string]string{"state": state}))
			}
			for _, event := range []string{"adopted", "retired", "ended"} {
				require.Equal(t, float64(1), registrationMetric(t, metrics, "registrations_total", map[string]string{"event": event}))
			}
		})
	}
}

func TestUsageShutdownDelayedCutoffPublication(t *testing.T) {
	t.Run("adoption before publication reaches the wire", func(t *testing.T) {
		var records []usage.Record
		var adopted, published time.Time
		synctest.Test(t, func(t *testing.T) {
			f := newUsageBindingFixture(t, "mem")
			output := &usageCapture{}
			identity, err := usage.NewIdentity("test-study", "iad", bytes.Repeat([]byte{1}, 32))
			require.NoError(t, err)
			require.True(t, f.tracker.configureReporting(identity, output))
			proposed := f.tracker.stopAt(time.Now())
			time.Sleep(time.Second)
			adopted = time.Now()
			reg, measured := f.adopt()
			require.NotNil(t, measured)
			time.Sleep(time.Second)
			published = time.Now()
			f.tracker.seal(proposed)
			records = output.snapshot()
			require.Len(t, records, 1)
			require.True(t, reg.home.Held())
			reg.home.retire()
		})
		fields := shutdownWireFields(t, records)
		require.Equal(t, published.UTC().Format(time.RFC3339Nano), fields["observed_at"])
		require.Equal(t, adopted.UTC().Format(time.RFC3339Nano), fields["adopted_at"])
		require.Equal(t, time.Second, records[0].ActiveDuration)
		require.Equal(t, "incomplete", fields["completeness"])
		require.NotContains(t, fields, "retired_at")
	})

	t.Run("already offered checkpoint", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tracker, _, _, adopted := reportingFixture(t, false)
			_, r := reportingAdopt(t, tracker, adopted)
			output := &usageCapture{}
			// Drive the due checkpoint explicitly.
			r.reporting = &registrationReporting{output: output, nextDue: adopted.Add(usageCheckpointInterval)}
			g := registrationGuest(t, r, adopted)
			time.Sleep(usageCheckpointInterval)
			proposed := time.Now()
			time.Sleep(time.Second)
			g.credit(usageHostToGuest, usageUnknown, 10000000)
			r.checkpoint(time.Now())
			tracker.seal(proposed)
			records := output.snapshot()
			require.Len(t, records, 2)
			require.Equal(t, "checkpoint", records[0].Status)
			require.Equal(t, "final", records[1].Status)
			require.Equal(t, time.Now().UTC(), records[1].ObservedAt)
			require.False(t, records[1].ObservedAt.Before(records[0].ObservedAt))
			require.Equal(t, records[0].Bytes, records[1].Bytes)
			g.exit(time.Now())
		})
	})
}

// A producer can be preempted while sampling its clock. Publish cutoff during
// that sample, then resume the producer with a timestamp beyond the boundary.
func TestUsageShutdownCreditCrossingPublication(t *testing.T) {
	tracker, output, metrics, now := reportingFixture(t, true)
	_, r := reportingAdopt(t, tracker, now)
	guest := registrationGuest(t, r, now)
	cutoff := now.Add(time.Second)
	r.mu.Lock()
	r.clock = func() time.Time {
		tracker.cutoff.Store(&usageCutoff{timestamp: func() *time.Time { return &cutoff }})
		return cutoff.Add(time.Second)
	}
	r.mu.Unlock()
	guest.credit(usageGuestToHost, usageShell, 23)
	tracker.seal(cutoff)
	records := output.snapshot()
	require.Len(t, records, 1)
	require.Zero(t, records[0].Bytes)
	require.Equal(t, cutoff.UTC(), records[0].ObservedAt)
	require.Equal(t, float64(23), registrationMetric(t, metrics, "late_bytes_total", nil))
	guest.exit(cutoff.Add(time.Second))
}
