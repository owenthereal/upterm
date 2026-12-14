package server

import (
	"bytes"
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type usageCapture struct {
	mu      sync.Mutex
	records []usage.Record
	drop    bool
}

func (o *usageCapture) Offer(r usage.Record) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.records = append(o.records, r)
	return !o.drop
}
func (o *usageCapture) snapshot() []usage.Record {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]usage.Record(nil), o.records...)
}

func reportingFixture(t *testing.T, enabled bool) (*usageTracker, *usageCapture, *prometheus.Registry, time.Time) {
	t.Helper()
	p, metrics := newTestMetrics(t)
	tracker := newUsageTracker(newUsageMetrics(p), nil)
	output := &usageCapture{}
	if enabled {
		identity, err := usage.NewIdentity("test-study", "iad", bytes.Repeat([]byte{0x57}, 32))
		require.NoError(t, err)
		tracker.configureReporting(identity, output)
	}
	t.Cleanup(func() { tracker.seal(time.Now()) })
	return tracker, output, metrics, time.Now()
}
func reportingAdopt(t *testing.T, tracker *usageTracker, now time.Time) (*localHome, *registrationUsage) {
	t.Helper()
	home := newLocalHome(RegistrationRef{Authority: AuthorityLocal, SessionID: "private-session", Generation: 1,
		AccountID: "ignored-private-account", RegistrationID: []byte("private-ssh-id"), RunPublicKeys: [][]byte{[]byte("private-host-key")}})
	tracker.adopt(home, now)
	require.NotNil(t, home.usage)
	return home, home.usage
}
func reportingFields(records []usage.Record) (totals []uint64, statuses []string, sequences []uint64) {
	for _, r := range records {
		totals = append(totals, r.Bytes)
		statuses = append(statuses, r.Status)
		sequences = append(sequences, r.Sequence)
	}
	return
}

// Premature ticks, discarded sub-threshold bytes or redundant retries after
// a failed offer all change these exact cumulative attempts.
func TestUsageReportingCadence(t *testing.T) {
	tracker, output, metrics, now := reportingFixture(t, true)
	_, r := reportingAdopt(t, tracker, now)
	g := registrationGuest(t, r, now)
	for i, n := range []int{6000000, 4000000, 0, 30000000} {
		g.credit(usageHostToGuest, usageUnknown, n)
		tracker.checkpoint(now.Add(time.Duration(i+1)*15*time.Minute - time.Nanosecond))
		tracker.checkpoint(now.Add(time.Duration(i+1) * 15 * time.Minute))
	}
	g.exit(now.Add(time.Hour))
	r.retire("host_disconnect", now.Add(time.Hour))
	observedBytes, statuses, sequences := reportingFields(output.snapshot())
	require.Equal(t, []uint64{10000000, 40000000, 40000000}, observedBytes)
	require.Equal(t, []string{"checkpoint", "checkpoint", "final"}, statuses)
	require.Equal(t, []uint64{1, 2, 3}, sequences)
	require.Equal(t, float64(2), registrationMetric(t, metrics, "checkpoint_skipped_total", nil))
	require.Equal(t, float64(2), registrationMetric(t, metrics, "summary_due_total", map[string]string{"status": "checkpoint"}))
	require.Equal(t, float64(1), registrationMetric(t, metrics, "summary_due_total", map[string]string{"status": "final"}))
}

func TestUsageReportingImmutable(t *testing.T) {
	tracker, output, _, now := reportingFixture(t, true)
	_, r := reportingAdopt(t, tracker, now)
	r.mu.Lock()
	r.clock = func() time.Time { return now }
	r.mu.Unlock()
	g := registrationGuest(t, r, now)
	c := newChannelUsage(g, "session", true)
	c.acceptedRequest(&ssh.Request{Type: "exec", WantReply: true}, true, true)
	g.credit(usageHostToGuest, usageExec, 10000000)
	tracker.checkpoint(now.Add(15 * time.Minute))
	records := output.snapshot()
	require.Len(t, records, 1)
	capturedBeforeMoreWrites := records[0]
	g.credit(usageGuestToHost, usageShell, 41)
	newChannelUsage(g, "direct-tcpip", true)
	g.exit(now.Add(16 * time.Minute))
	r.retire("forward_cancel", now.Add(17*time.Minute))
	require.Equal(t, capturedBeforeMoreWrites, output.snapshot()[0])
	require.Equal(t, uint64(10000000), capturedBeforeMoreWrites.PayloadBytes[usageHostToGuest][usageExec])
	require.Equal(t, [3]uint64{1, 0, 0}, capturedBeforeMoreWrites.Channels)
	require.Equal(t, [3]uint64{1, 1, 1}, capturedBeforeMoreWrites.EntriesLE)
	require.Equal(t, [3]uint64{}, capturedBeforeMoreWrites.ExitsLE)
	require.True(t, capturedBeforeMoreWrites.HasFirstGuest)
	require.Zero(t, capturedBeforeMoreWrites.FirstGuestDelay)
	require.True(t, capturedBeforeMoreWrites.HasFirstUse)
	require.Zero(t, capturedBeforeMoreWrites.FirstUseDelay)
	final := output.snapshot()[1]
	require.Equal(t, "complete_so_far", final.Completeness)
	require.Equal(t, "forward_cancel", final.EndReason)
	require.Equal(t, now.Add(17*time.Minute).UTC(), final.RetiredAt)
	require.Equal(t, 17*time.Minute, final.ActiveDuration)
	require.Equal(t, 16*time.Minute, final.LastGuestExitDelay)
	_, empty := reportingAdopt(t, tracker, now)
	empty.retire("host_disconnect", now)
	_, zeroGuestStatuses, _ := reportingFields(output.snapshot()[2:])
	require.Equal(t, []string{"final"}, zeroGuestStatuses)
	disabled, disabledOutput, _, _ := reportingFixture(t, false)
	_, disabledR := reportingAdopt(t, disabled, now)
	disabledR.retire("host_disconnect", now)
	require.Empty(t, disabledOutput.snapshot())
}

func TestUsageReportingDroppedCheckpoint(t *testing.T) {
	tracker, output, _, now := reportingFixture(t, true)
	output.drop = true
	_, r := reportingAdopt(t, tracker, now)
	g := registrationGuest(t, r, now)
	g.credit(usageGuestToHost, usageUnknown, 30000000)
	tracker.checkpoint(now.Add(15 * time.Minute))
	tracker.checkpoint(now.Add(30 * time.Minute))
	g.credit(usageGuestToHost, usageUnknown, 9000000)
	tracker.checkpoint(now.Add(45 * time.Minute))
	g.exit(now.Add(46 * time.Minute))
	r.retire("lease_lost", now.Add(46*time.Minute))
	totals, statuses, sequences := reportingFields(output.snapshot())
	require.Equal(t, []uint64{30000000, 39000000}, totals)
	require.Equal(t, []string{"checkpoint", "final"}, statuses)
	require.Equal(t, []uint64{1, 2}, sequences)
	require.Equal(t, "complete_so_far", output.snapshot()[1].Completeness)
}

func TestUsageReportingDrainAndCutoff(t *testing.T) {
	tracker, output, metrics, now := reportingFixture(t, true)
	home, r := reportingAdopt(t, tracker, now)
	g := registrationGuest(t, r, now)
	pending := r.reserve()
	r.retire("superseded", now.Add(time.Minute))
	g.credit(usageHostToGuest, usageUnknown, 10000000)
	tracker.checkpoint(now.Add(15 * time.Minute))
	require.Len(t, output.snapshot(), 1, "draining registrations still checkpoint")
	tracker.seal(now.Add(16 * time.Minute))
	tracker.seal(now.Add(17 * time.Minute))
	tracker.checkpoint(now.Add(30 * time.Minute))
	records := output.snapshot()
	require.Len(t, records, 2)
	final := records[1]
	require.Equal(t, "final", final.Status)
	require.Equal(t, "incomplete", final.Completeness)
	require.Equal(t, "superseded", final.EndReason)
	require.Equal(t, time.Minute, final.ActiveDuration)
	require.Equal(t, now.Add(16*time.Minute).UTC(), final.ObservedAt)
	require.Equal(t, uint64(1), final.CurrentGuests)
	require.False(t, final.HasLastGuestExit)
	require.Equal(t, [3]uint64{}, final.ExitsLE)
	require.True(t, home.Held(), "accounting cutoff cannot revoke admission")
	require.Nil(t, pending.begin(Ingress_INGRESS_SSH, now))
	late := pending.beginLate()
	require.NotNil(t, late)
	late.credit(usageHostToGuest, usageUnknown, 7)
	late.exit(now)
	g.credit(usageHostToGuest, usageUnknown, 11)
	g.exit(now.Add(18 * time.Minute))
	require.Equal(t, final, output.snapshot()[1])
	require.Equal(t, final.Totals, r.totals())
	require.Equal(t, float64(18), registrationMetric(t, metrics, "late_bytes_total", nil))
	require.Equal(t, float64(1), registrationMetric(t, metrics, "incomplete_total", nil))
	tracker.mu.Lock()
	require.Empty(t, tracker.registrations)
	tracker.mu.Unlock()
	newHome := newLocalHome(RegistrationRef{})
	tracker.adopt(newHome, now)
	require.Nil(t, newHome.usage)
	require.True(t, newHome.Held())
}

func TestUsageReportingFinalTickRace(t *testing.T) {
	for range 50 {
		tracker, output, _, now := reportingFixture(t, true)
		_, r := reportingAdopt(t, tracker, now)
		g := registrationGuest(t, r, now)
		g.credit(usageHostToGuest, usageUnknown, 10000000)
		start := make(chan struct{})
		var wg sync.WaitGroup
		for _, action := range []func(){
			func() { tracker.checkpoint(now.Add(15 * time.Minute)) },
			func() { r.retire("host_disconnect", now.Add(15*time.Minute)); g.exit(now.Add(15 * time.Minute)) },
			func() { tracker.seal(now.Add(15 * time.Minute)) },
		} {
			wg.Add(1)
			go func() { defer wg.Done(); <-start; action() }()
		}
		close(start)
		wg.Wait()
		records := output.snapshot()
		require.NotEmpty(t, records)
		require.LessOrEqual(t, len(records), 2)
		for i, record := range records {
			require.Equal(t, uint64(i+1), record.Sequence)
		}
		require.Equal(t, "final", records[len(records)-1].Status)
		require.Equal(t, uint64(10000000), records[len(records)-1].Bytes)
		if len(records) == 2 {
			require.Equal(t, "checkpoint", records[0].Status)
		}
	}
}

// The single scheduler must honor each adoption's own phase, coalesce missed
// intervals, and join at seal without a worker on the disabled path.
func TestUsageReportingScheduler(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tracker, output, _, now := reportingFixture(t, true)
		_, first := reportingAdopt(t, tracker, now)
		a := registrationGuest(t, first, now)
		a.credit(usageHostToGuest, usageUnknown, 10000000)
		time.Sleep(7 * time.Minute)
		_, second := reportingAdopt(t, tracker, time.Now())
		b := registrationGuest(t, second, time.Now())
		b.credit(usageHostToGuest, usageUnknown, 10000000)
		time.Sleep(8*time.Minute - time.Nanosecond)
		synctest.Wait()
		require.Empty(t, output.snapshot())
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		require.Len(t, output.snapshot(), 1)
		time.Sleep(7 * time.Minute)
		synctest.Wait()
		require.Len(t, output.snapshot(), 2)
		require.Equal(t, now.Add(15*time.Minute).UTC(), output.snapshot()[0].ObservedAt)
		require.Equal(t, now.Add(22*time.Minute).UTC(), output.snapshot()[1].ObservedAt)
		tracker.seal(time.Now())
		require.Len(t, output.snapshot(), 4)
		a.exit(time.Now())
		b.exit(time.Now())
	})
}

func TestUsageReportingMissedTicks(t *testing.T) {
	tracker, output, _, now := reportingFixture(t, true)
	_, r := reportingAdopt(t, tracker, now)
	g := registrationGuest(t, r, now)
	g.credit(usageHostToGuest, usageUnknown, 30000000)
	tracker.checkpoint(now.Add(61 * time.Minute))
	g.credit(usageHostToGuest, usageUnknown, 10000000)
	tracker.checkpoint(now.Add(74 * time.Minute))
	require.Len(t, output.snapshot(), 1)
	tracker.checkpoint(now.Add(75 * time.Minute))
	totals, _, seq := reportingFields(output.snapshot())
	require.Equal(t, []uint64{30000000, 40000000}, totals)
	require.Equal(t, []uint64{1, 2}, seq)
	g.exit(now)
	r.retire("other", now)
}

type usagePausedOutput struct {
	entered, resume chan struct{}
	usageCapture
}

func (o *usagePausedOutput) Offer(r usage.Record) bool {
	if r.Status == "checkpoint" {
		close(o.entered)
		<-o.resume
	}
	return o.usageCapture.Offer(r)
}

func TestUsageReportingOffersOutsideAccountingLocks(t *testing.T) {
	tracker, _, _, now := reportingFixture(t, false)
	identity, err := usage.NewIdentity("test-study", "", bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	output := &usagePausedOutput{entered: make(chan struct{}), resume: make(chan struct{})}
	tracker.configureReporting(identity, output)
	_, r := reportingAdopt(t, tracker, now)
	g := registrationGuest(t, r, now)
	g.credit(usageHostToGuest, usageUnknown, 10000000)
	ticked := make(chan struct{})
	go func() { tracker.checkpoint(now.Add(15 * time.Minute)); close(ticked) }()
	select {
	case <-output.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("eligible checkpoint was not offered")
	}
	written := make(chan struct{})
	go func() {
		var dest bytes.Buffer
		_, _ = newChannelUsage(g, "session", true).writer(&dest, usageGuestToHost).Write([]byte("forwarded"))
		_ = r.totals()
		_, _ = reportingAdopt(t, tracker, now)
		close(written)
	}()
	select {
	case <-written:
	case <-time.After(3 * time.Second):
		close(output.resume)
		t.Fatal("offer blocked forwarding, totals or tracker adoption")
	}
	sealed := make(chan struct{})
	go func() { tracker.seal(now.Add(16 * time.Minute)); close(sealed) }()
	select {
	case <-sealed:
		close(output.resume)
		t.Fatal("seal returned before an outstanding local offer")
	default:
	}
	close(output.resume)
	<-ticked
	<-sealed
	var records []usage.Record
	for _, record := range output.snapshot() {
		if record.Session == output.snapshot()[0].Session && record.Registration == output.snapshot()[0].Registration {
			records = append(records, record)
		}
	}
	totals, statuses, sequences := reportingFields(records)
	require.Equal(t, []uint64{10000000, 10000009}, totals)
	require.Equal(t, []string{"checkpoint", "final"}, statuses)
	require.Equal(t, []uint64{1, 2}, sequences)
	g.exit(now)
}

// Every registration must freeze before seal waits for any local offer. An
// earlier registration's contended enqueue must not extend another's cutoff.
func TestUsageReportingCutoffBeforeOffers(t *testing.T) {
	for range 10 {
		tracker, _, _, now := reportingFixture(t, false)
		identity, err := usage.NewIdentity("test-study", "", bytes.Repeat([]byte{1}, 32))
		require.NoError(t, err)
		output := &usagePausedOutput{entered: make(chan struct{}), resume: make(chan struct{})}
		tracker.configureReporting(identity, output)
		_, first := reportingAdopt(t, tracker, now)
		a := registrationGuest(t, first, now)
		a.credit(usageHostToGuest, usageUnknown, 10000000)
		ticked := make(chan struct{})
		go func() { tracker.checkpoint(now.Add(15 * time.Minute)); close(ticked) }()
		<-output.entered
		_, second := reportingAdopt(t, tracker, now)
		b := registrationGuest(t, second, now)
		sealed := make(chan struct{})
		go func() { tracker.seal(now.Add(16 * time.Minute)); close(sealed) }()
		frozen := func(r *registrationUsage) bool { r.mu.Lock(); defer r.mu.Unlock(); return r.frozen }
		bothFrozen := false
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if frozen(first) && frozen(second) {
				bothFrozen = true
				break
			}
			time.Sleep(time.Millisecond)
		}
		b.credit(usageHostToGuest, usageUnknown, 9)
		close(output.resume)
		<-ticked
		<-sealed
		a.exit(now)
		b.exit(now)
		require.True(t, bothFrozen, "cutoff waited for an offer before freezing all registrations")
		require.Zero(t, second.totals().Bytes)
	}
}

type usageOutputFunc func(usage.Record) bool

func (f usageOutputFunc) Offer(r usage.Record) bool { return f(r) }

func TestUsageReportingOwnershipLocks(t *testing.T) {
	f := newUsageBindingFixture(t, "mem")
	identity, err := usage.NewIdentity("test-study", "", bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	var home *localHome
	var observed []usage.Record
	f.tracker.configureReporting(identity, usageOutputFunc(func(r usage.Record) bool {
		for _, mu := range []*sync.Mutex{&f.daemon.sessions.mu, &home.usageMu, &f.tracker.mu} {
			if mu.TryLock() {
				mu.Unlock()
			} else {
				t.Error("summary offered while an ownership lock was held")
			}
		}
		require.False(t, home.Held(), "ownership fence must precede emission")
		observed = append(observed, r)
		return true
	}))
	t.Cleanup(func() { f.tracker.seal(time.Now()) })
	reg, _ := f.adopt()
	home = reg.home
	f.daemon.sessions.fence(reg, "lease_lost")
	require.Len(t, observed, 1)
	require.Equal(t, "lease_lost", observed[0].EndReason)
}

func TestUsageReportingChurn(t *testing.T) {
	tracker, output, _, now := reportingFixture(t, true)
	for range 1000 {
		_, r := reportingAdopt(t, tracker, now)
		r.retire("host_disconnect", now)
		tracker.mu.Lock()
		count := len(tracker.registrations)
		tracker.mu.Unlock()
		require.Zero(t, count, "completed registrations are not a pending delivery queue")
	}
	require.Len(t, output.snapshot(), 1000)
}

func TestUsageReportingDisabled(t *testing.T) {
	tracker, output, metrics, now := reportingFixture(t, false)
	// An invalid, empty Identity is intentionally never read when no output
	// exists. The disabled path has no scheduler, token or summary counters.
	require.False(t, tracker.configureReporting(&usage.Identity{}, nil))
	_, r := reportingAdopt(t, tracker, now)
	require.Nil(t, tracker.schedulerDone)
	require.Nil(t, r.reporting)
	require.False(t, r.summarize)
	g := registrationGuest(t, r, now)
	g.credit(usageHostToGuest, usageUnknown, 10000000)
	tracker.checkpoint(now.Add(15 * time.Minute))
	g.exit(now)
	r.retire("host_disconnect", now)
	require.Empty(t, output.snapshot())
	require.Equal(t, [3]uint64{}, r.totals().EntriesLE)
	require.Equal(t, float64(1), registrationMetric(t, metrics, "configuration", map[string]string{"state": "invalid"}))
}

func TestUsageReportingTerminalBeforeTick(t *testing.T) {
	tracker, output, metrics, now := reportingFixture(t, true)
	_, r := reportingAdopt(t, tracker, now)
	g := registrationGuest(t, r, now)
	g.credit(usageHostToGuest, usageUnknown, 10000000)
	g.exit(now.Add(14 * time.Minute))
	// Emulate ownership retirement captured under its lock, while that caller
	// has not yet reached the unlocked emission point.
	observation := r.retireUsage("host_disconnect", now.Add(15*time.Minute))
	tracker.checkpoint(now.Add(15 * time.Minute))
	require.Empty(t, output.snapshot(), "a terminal transition wins over a coincident tick")
	tracker.seal(now.Add(16 * time.Minute))
	records := output.snapshot()
	require.Len(t, records, 1)
	require.Equal(t, "final", records[0].Status)
	require.Equal(t, uint64(1), records[0].Sequence)
	require.Equal(t, "complete_so_far", records[0].Completeness)
	require.Equal(t, now.Add(15*time.Minute).UTC(), records[0].ObservedAt)
	observation.emit()
	require.Equal(t, records, output.snapshot())
	require.Equal(t, float64(1), registrationMetric(t, metrics, "registrations_total", map[string]string{"event": "ended"}))
}

// Exercise the actual concurrent SSH copy workers while a checkpoint remains
// at its local enqueue boundary. Both data directions and stderr must flow.
func TestUsageReportingForwarderDuringOffer(t *testing.T) {
	tracker, _, _, now := reportingFixture(t, false)
	identity, err := usage.NewIdentity("test-study", "", bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	output := &usagePausedOutput{entered: make(chan struct{}), resume: make(chan struct{})}
	tracker.configureReporting(identity, output)
	_, r := reportingAdopt(t, tracker, now)
	g := registrationGuest(t, r, now)
	client, host, cancel, done := usageForwardPair(t, g)
	t.Cleanup(func() {
		select {
		case <-output.resume:
		default:
			close(output.resume)
		}
	})
	ch, requests, remote, remoteRequests := usageOpen(t, client, host, "session")
	go ssh.DiscardRequests(requests)
	go ssh.DiscardRequests(remoteRequests)
	usageDeliver(t, ch, remote, 10000000)
	require.Eventually(t, func() bool { return r.totals().Bytes == 10000000 }, time.Second, time.Millisecond)
	ticked := make(chan struct{})
	go func() { tracker.checkpoint(now.Add(15 * time.Minute)); close(ticked) }()
	select {
	case <-output.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("checkpoint did not reach enqueue")
	}
	usageDeliver(t, remote, ch, 17)
	usageDeliver(t, ch, remote, 23)
	usageDeliver(t, ch.Stderr(), remote.Stderr(), 11)
	require.Eventually(t, func() bool { return r.totals().Bytes == 10000051 }, time.Second, time.Millisecond)
	close(output.resume)
	<-ticked
	cancel()
	require.ErrorIs(t, forwardTestReceive(t, done), context.Canceled)
	r.retire("host_disconnect", time.Now())
	records := output.snapshot()
	require.Len(t, records, 2)
	require.Equal(t, uint64(10000000), records[0].Bytes)
	require.Equal(t, uint64(10000051), records[1].Bytes)
	require.Equal(t, uint64(17), records[1].PayloadBytes[usageGuestToHost][usageUnknown])
	require.Equal(t, uint64(10000034), records[1].PayloadBytes[usageHostToGuest][usageUnknown])
	require.Zero(t, records[1].CurrentGuests)
}

// untrack owns listener state under a shared mutex. A checkpoint's in-flight
// offer must not retain that mutex when retirement joins the final emission.
func TestUsageReportingUntrackDuringOffer(t *testing.T) {
	f := newUsageBindingFixture(t, "mem")
	identity, err := usage.NewIdentity("test-study", "", bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	output := &usagePausedOutput{entered: make(chan struct{}), resume: make(chan struct{})}
	var firstToken string
	f.tracker.configureReporting(identity, usageOutputFunc(func(record usage.Record) bool {
		if record.Status == "final" && record.Registration == firstToken {
			if f.handler.TryLock() {
				f.handler.Unlock()
			} else {
				t.Error("final offered while shared handler mutex was held")
			}
		}
		return output.Offer(record)
	}))
	t.Cleanup(func() { f.tracker.seal(time.Now()) })
	reg, r := f.adopt()
	firstToken = r.reporting.base.Registration
	ln := f.bind(reg)
	var firstClosed atomic.Bool
	f.handler.trackListener(reg, &fenceProbeListener{Listener: ln, closed: func() {
		if !homeRetired(reg.home) {
			t.Error("listener closed before its ownership fence")
		}
		f.tracker.mu.Lock()
		binding := f.tracker.bindings[reg.ID()]
		f.tracker.mu.Unlock()
		if binding != nil {
			t.Error("listener closed before accounting binding invalidation")
		}
		if f.handler.TryLock() {
			f.handler.Unlock()
			t.Error("listener close moved outside the handler ownership lock")
		}
		firstClosed.Store(true)
	}})
	other, _, err := f.daemon.SessionManager.Register(t.Context(), &Session{
		ID: "other-binding", NodeAddr: reg.Session.NodeAddr, HostPublicKeys: reg.Session.HostPublicKeys,
	})
	require.NoError(t, err)
	ctx, _ := newTestConnContext(t)
	ok, refusal := f.daemon.adopt(f.work, ctx, other, nil)
	require.True(t, ok, string(refusal))
	f.bind(other)
	var release sync.Once
	resume := func() { release.Do(func() { close(output.resume) }) }
	t.Cleanup(resume)
	g := registrationGuest(t, r, time.Now())
	g.credit(usageHostToGuest, usageUnknown, 10000000)
	g.exit(time.Now())
	ticked := make(chan struct{})
	go func() { f.tracker.checkpoint(time.Now().Add(15 * time.Minute)); close(ticked) }()
	select {
	case <-output.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("checkpoint did not reach enqueue")
	}
	firstDone := make(chan bool, 1)
	go func() { firstDone <- f.handler.untrack(reg, "forward_cancel") }()
	select {
	case <-reg.home.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("untrack did not fence the home")
	}
	otherDone := make(chan bool, 1)
	go func() { otherDone <- f.handler.untrack(other, "forward_cancel") }()
	unrelatedCompleted := false
	unrelatedReturned := false
	select {
	case untracked := <-otherDone:
		unrelatedReturned = true
		unrelatedCompleted = untracked
	case <-time.After(3 * time.Second):
	}
	closedBeforeOfferJoined := firstClosed.Load()
	resume()
	<-ticked
	require.True(t, <-firstDone)
	if !unrelatedReturned {
		require.True(t, <-otherDone)
	}
	require.True(t, unrelatedCompleted, "a contended summary blocked another listener's untrack")
	require.True(t, closedBeforeOfferJoined, "untrack waited for reporting before closing its listener")
	var records []usage.Record
	for _, record := range output.snapshot() {
		if record.Registration == firstToken {
			records = append(records, record)
		}
	}
	_, statuses, sequences := reportingFields(records)
	require.Equal(t, []string{"checkpoint", "final"}, statuses)
	require.Equal(t, []uint64{1, 2}, sequences)
	require.Equal(t, "forward_cancel", records[1].EndReason)
}

func TestUsageReportingAdoptionDuringStop(t *testing.T) {
	f := newUsageBindingFixture(t, "mem")
	output := &usageCapture{}
	identity, err := usage.NewIdentity("test-study", "iad", bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	require.True(t, f.tracker.configureReporting(identity, output))
	t.Cleanup(func() { f.tracker.seal(time.Now()) })

	f.tracker.stop()
	reg, measured := f.adopt()
	require.True(t, reg.home.Held())
	require.NotNil(t, measured, "a successful adoption before cutoff still counts")
	reg.home.retire("host_disconnect")
	for _, event := range []string{"adopted", "ended"} {
		require.Equal(t, float64(1), registrationMetric(t, f.metrics, "registrations_total", map[string]string{"event": event}))
	}
	records := output.snapshot()
	require.Len(t, records, 1)
	require.Equal(t, "final", records[0].Status)
	require.Equal(t, "shutdown", records[0].EndReason)
	require.Equal(t, "complete_so_far", records[0].Completeness)
	require.Zero(t, records[0].GuestCount)
}

func TestUsageReportingObservationOrder(t *testing.T) {
	t.Run("checkpoint selected before a retirement", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// Keep the scheduler manual so the selected tick can wait for retirement.
			adopted := time.Now()
			output := &usageCapture{}
			r := newRegistrationUsage(nil, adopted)
			r.reporting = &registrationReporting{output: output, nextDue: adopted.Add(usageCheckpointInterval)}
			g := registrationGuest(t, r, adopted)
			g.credit(usageHostToGuest, usageUnknown, 10000000)
			time.Sleep(usageCheckpointInterval)
			tick := time.Now()
			time.Sleep(time.Second)
			r.retire("forward_cancel", time.Now())
			r.checkpoint(tick)
			records := output.snapshot()
			require.Len(t, records, 1)
			require.Equal(t, time.Now().UTC(), records[0].RetiredAt)
			require.Equal(t, time.Now().UTC(), records[0].ObservedAt)
			require.Equal(t, uint64(10000000), records[0].Bytes)
			g.exit(time.Now())
		})
	})
	t.Run("delayed exit releases last reference", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tracker, output, _, adopted := reportingFixture(t, true)
			_, r := reportingAdopt(t, tracker, adopted)
			first := registrationGuest(t, r, adopted)
			second := registrationGuest(t, r, adopted)
			time.Sleep(time.Second)
			r.retire("forward_cancel", time.Now())
			time.Sleep(time.Second)
			delayed := time.Now()
			time.Sleep(time.Second)
			second.credit(usageHostToGuest, usageUnknown, 17)
			second.exit(time.Now())
			first.exit(delayed)
			records := output.snapshot()
			require.Len(t, records, 1)
			final := records[0]
			require.Equal(t, "complete_so_far", final.Completeness)
			require.Equal(t, uint64(17), final.Bytes)
			require.Equal(t, time.Now().UTC(), final.ObservedAt)
			require.Equal(t, 3*time.Second, final.LastGuestExitDelay)
		})
	})
}
