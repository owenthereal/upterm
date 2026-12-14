package server

import (
	"bytes"
	"sync"
	"testing"
	"time"

	"github.com/go-kit/kit/metrics"
	"github.com/go-kit/kit/metrics/provider"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
)

func registrationFixture(t *testing.T, summarize bool) (*registrationUsage, *prometheus.Registry, time.Time) {
	t.Helper()
	p, reg := newTestMetrics(t)
	now := time.Date(2026, 12, 12, 10, 0, 30, 0, time.UTC)
	r := newRegistrationUsage(newUsageMetrics(p), now)
	r.summarize = summarize
	r.clock = func() time.Time { return now }
	return r, reg, now
}

func registrationGuest(t *testing.T, r *registrationUsage, now time.Time) *guestUsage {
	t.Helper()
	p := r.reserve()
	require.NotNil(t, p)
	g := p.begin(Ingress_INGRESS_UNSPECIFIED, now)
	require.NotNil(t, g)
	return g
}

func registrationMetric(t *testing.T, reg *prometheus.Registry, name string, labels map[string]string) float64 {
	t.Helper()
	v, _ := gatherValue(t, reg, "test_server_usage_"+name, labels)
	return v
}

// Entry and exit events must compare with the whole registration's bytes,
// including a different connection that spans every threshold.
func TestUsageRegistrationExposure(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	writer := registrationGuest(t, r, now)
	writeGB := func(n int) {
		for range n {
			writer.credit(usageHostToGuest, usageUnknown, 1000000000)
		}
	}
	writeGB(1)
	a := registrationGuest(t, r, now) // A: 1 through 4 GB, including equality.
	writeGB(2)
	b := registrationGuest(t, r, now) // B: 3 through 6 GB.
	writeGB(1)
	a.exit(now)
	writeGB(2)
	b.exit(now)
	writeGB(1)
	c := registrationGuest(t, r, now) // C arrives after 7 GB.
	writeGB(1)
	c.exit(now)
	writer.exit(now)
	got := r.totals()
	require.Equal(t, [3]uint64{2, 3, 4}, got.EntriesLE)
	require.Equal(t, [3]uint64{0, 1, 4}, got.ExitsLE)
	require.Equal(t, uint64(4), got.GuestCount)
	require.Zero(t, got.CurrentGuests)
	require.Equal(t, uint64(8000000000), got.Bytes)
	require.Equal(t, uint64(3), got.PeakGuests)
}

// Exactly T is still below the crossing; only the next byte exceeds it.
func TestUsageRegistrationExactBoundary(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	writer := registrationGuest(t, r, now)
	writer.credit(usageGuestToHost, usageUnknown, 1000000000)
	other := registrationGuest(t, r, now)
	enteredAtOneGB := r.totals().EntriesLE
	require.Equal(t, [3]uint64{2, 2, 2}, enteredAtOneGB)
	other.exit(now)
	writer.credit(usageHostToGuest, usageUnknown, 1)
	writer.exit(now)
	exitedAtOneGBThenOneByteOver := r.totals().ExitsLE
	require.Equal(t, [3]uint64{1, 2, 2}, exitedAtOneGBThenOneByteOver)
}

func TestUsageRegistrationHigherBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name           string
		gigabytes      int
		entries, exits [3]uint64
	}{
		{"5GB", 5, [3]uint64{1, 2, 2}, [3]uint64{0, 1, 2}},
		{"10GB", 10, [3]uint64{1, 1, 2}, [3]uint64{0, 0, 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _, now := registrationFixture(t, true)
			writer := registrationGuest(t, r, now)
			for range tc.gigabytes {
				writer.credit(usageHostToGuest, usageUnknown, 1000000000)
			}
			other := registrationGuest(t, r, now)
			require.Equal(t, tc.entries, r.totals().EntriesLE)
			other.exit(now)
			writer.credit(usageHostToGuest, usageUnknown, 1)
			writer.exit(now)
			require.Equal(t, tc.exits, r.totals().ExitsLE)
		})
	}
}

// Actual successful writes from independent channel destinations accumulate
// on the same guest; a captured value cannot alias later category updates.
func TestUsageRegistrationWrittenCounts(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	g := registrationGuest(t, r, now)
	var stdout, stderr bytes.Buffer
	n, err := stdout.Write([]byte("hello stdout"))
	require.NoError(t, err)
	g.credit(usageHostToGuest, usageUnknown, n)
	snapshot := r.totals()
	n, err = stderr.Write([]byte("stderr!"))
	require.NoError(t, err)
	g.credit(usageHostToGuest, usageExec, n)
	g.exit(now)
	r.retire("other", now)
	got := r.totals()
	require.Equal(t, uint64(19), got.Bytes)
	require.Equal(t, uint64(19), got.MaxGuestBytes)
	require.Equal(t, uint64(1), got.GuestCount)
	require.Equal(t, uint64(12), got.PayloadBytes[usageHostToGuest][usageUnknown])
	require.Equal(t, uint64(7), got.PayloadBytes[usageHostToGuest][usageExec])
	require.Equal(t, uint64(12), snapshot.Bytes)
	require.Zero(t, snapshot.PayloadBytes[usageHostToGuest][usageExec])
}

// Retirement stops active time, but the final waits for all reserved work.
func TestUsageRegistrationDrain(t *testing.T) {
	r, reg, now := registrationFixture(t, true)
	g := registrationGuest(t, r, now.Add(time.Minute))
	p := r.reserve()
	r.retire("host_disconnect", now.Add(2*time.Minute))
	require.True(t, r.retired)
	require.False(t, r.finished)
	require.Nil(t, r.reserve())
	require.Equal(t, 0.0, registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
	require.Equal(t, 1.0, registrationMetric(t, reg, "registrations", map[string]string{"state": "draining"}))
	g.credit(usageHostToGuest, usageExec, 17)
	g.exit(now.Add(3 * time.Minute))
	require.False(t, r.finished, "an unused pin still holds the drain")
	p.release()
	p.release()
	g.exit(now.Add(10 * time.Minute))
	r.retire("shutdown", now.Add(10*time.Minute))
	got := r.totals()
	activeDuration := got.ActiveDuration
	lastGuestExitDelay := got.LastGuestExitDelay
	finalTransitions := int(registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
	require.Equal(t, 2*time.Minute, activeDuration)
	require.Equal(t, 3*time.Minute, lastGuestExitDelay)
	require.Equal(t, 1, finalTransitions)
	require.Equal(t, "host_disconnect", r.endReason)
	require.Equal(t, uint64(17), got.Bytes)
	require.True(t, r.finished)
	require.Zero(t, r.refs)
	require.Zero(t, registrationMetric(t, reg, "registrations", map[string]string{"state": "active"}))
	require.Zero(t, registrationMetric(t, reg, "registrations", map[string]string{"state": "draining"}))
}

// A partial minute's numerator must survive later minutes, idle time and exits.
func TestUsageRegistrationPeakMinute(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	observed := now
	r.clock = func() time.Time { return observed }
	g := registrationGuest(t, r, now)
	g.credit(usageGuestToHost, usageShell, 31)
	observed = now.Add(29 * time.Second)
	g.credit(usageHostToGuest, usageShell, 30)
	observed = now.Add(30 * time.Second)
	g.credit(usageHostToGuest, usageShell, 60)
	g.exit(now.Add(2 * time.Minute))
	later := registrationGuest(t, r, now.Add(3*time.Minute))
	observed = now.Add(3 * time.Minute)
	later.credit(usageHostToGuest, usageExec, 20)
	later.credit(usageGuestToHost, usageSFTP, 25)
	later.exit(now.Add(4 * time.Minute))
	r.retire("forward_cancel", now.Add(15*time.Minute))
	got := r.totals()
	require.Equal(t, uint64(61), got.PeakMinuteBytes)
	require.Equal(t, uint64(121), got.MaxGuestBytes)
	require.Equal(t, uint64(2), got.GuestCount)
	require.Equal(t, uint64(166), got.Bytes)
	require.Equal(t, uint64(31), got.PayloadBytes[usageGuestToHost][usageShell])
	require.Equal(t, uint64(90), got.PayloadBytes[usageHostToGuest][usageShell])
	require.False(t, got.HasFirstUse, "bytes do not prove a qualifying request")
}

// Sample UTC time inside the accounting lock, so concurrent writers cannot
// carry stale pre-lock timestamps across an aligned-minute boundary.
func TestUsageRegistrationClockAtCredit(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	r.clock = func() time.Time {
		if r.mu.TryLock() {
			r.mu.Unlock()
			t.Error("write clock sampled outside the accounting lock")
		}
		return now.In(time.FixedZone("offset", 30))
	}
	g := registrationGuest(t, r, now)
	g.credit(usageHostToGuest, usageExec, 31)
	now = now.Add(29 * time.Second)
	g.credit(usageGuestToHost, usageExec, 30)
	now = now.Add(time.Second)
	g.credit(usageHostToGuest, usageExec, 60)
	r.retire("shutdown", now)
	g.exit(now)
	require.Equal(t, uint64(61), r.totals().PeakMinuteBytes)
}

func TestUsageRegistrationActiveDuration(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	observed := now.Add(75 * time.Second)
	r.clock = func() time.Time { return observed }
	require.Equal(t, 75*time.Second, r.totals().ActiveDuration)
	r.retire("host_disconnect", now.Add(90*time.Second))
	observed = now.Add(24 * time.Hour)
	require.Equal(t, 90*time.Second, r.totals().ActiveDuration)
}

// Channel writes on one connection accumulate into one lifetime maximum.
func TestUsageRegistrationConcurrentWrites(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	heaviest := registrationGuest(t, r, now)
	heaviest.credit(usageHostToGuest, usageUnknown, 1000)
	heaviest.exit(now)
	g := registrationGuest(t, r, now)
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			for range 100 {
				g.credit(usageDirection(i%2), usageCategory(i%5), 2)
			}
		})
	}
	wg.Wait()
	require.Equal(t, uint64(1600), r.totals().MaxGuestBytes)
	g.exit(now)
	r.retire("other", now)
	got := r.totals()
	require.Equal(t, uint64(2600), got.Bytes)
	require.Equal(t, uint64(1600), got.MaxGuestBytes)
	require.Equal(t, uint64(2600), got.PeakMinuteBytes)
	require.Equal(t, uint64(2), got.GuestCount)
	require.Equal(t, [3]uint64{2, 2, 2}, got.ExitsLE)
}

// A provisional dial is not a guest, and a pin transfers its reference once.
func TestUsageRegistrationPinsAndZeroGuests(t *testing.T) {
	r, reg, now := registrationFixture(t, true)
	p := r.reserve()
	p.release()
	p.release()
	require.Nil(t, p.begin(Ingress_INGRESS_SSH, now))
	r.retire("unbounded private reason", now)
	r.retire("shutdown", now.Add(time.Minute))
	r.freeze(now.Add(2 * time.Minute))
	got := r.totals()
	require.True(t, r.finished)
	require.False(t, r.incomplete)
	require.Equal(t, "other", r.endReason)
	require.Zero(t, r.refs)
	require.Zero(t, got.GuestCount)
	require.Zero(t, got.Bytes)
	require.False(t, got.HasFirstGuest)
	require.False(t, got.HasLastGuestExit)
	require.Equal(t, 1.0, registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
}

func TestUsageRegistrationPinTransfer(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	p := r.reserve()
	r.retire("superseded", now)
	g := p.begin(Ingress_INGRESS_SSH, now)
	require.NotNil(t, g, "a reservation can finish after retirement")
	require.Nil(t, p.begin(Ingress_INGRESS_SSH, now))
	p.release()
	require.False(t, r.finished)
	g.exit(now)
	require.True(t, r.finished)
	require.Zero(t, r.refs)
}

func TestUsageRegistrationPinRaces(t *testing.T) {
	r, reg, now := registrationFixture(t, true)
	guests := make(chan *guestUsage, 32)
	var wg sync.WaitGroup
	for range 32 {
		p := r.reserve()
		wg.Go(func() { p.release() })
		wg.Go(func() { guests <- p.begin(Ingress_INGRESS_WEBSOCKET, now) })
	}
	wg.Wait()
	close(guests)
	var entered []*guestUsage
	for g := range guests {
		if g != nil {
			entered = append(entered, g)
		}
	}
	require.Equal(t, uint64(len(entered)), r.totals().GuestCount)
	require.Equal(t, uint64(len(entered)), r.refs)
	r.retire("shutdown", now)
	for _, g := range entered {
		wg.Go(func() { g.exit(now) })
		wg.Go(func() { g.exit(now) })
	}
	wg.Wait()
	require.Zero(t, r.refs)
	require.Zero(t, r.totals().CurrentGuests)
	require.Equal(t, 1.0, registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
	require.Zero(t, registrationMetric(t, reg, "guests_active", map[string]string{"ingress": "websocket"}))
}

// Cutoff preserves the open guest count and sends successful late bytes only
// to the separate aggregate, even if a guest later exits.
func TestUsageRegistrationFreeze(t *testing.T) {
	r, reg, now := registrationFixture(t, true)
	g := registrationGuest(t, r, now)
	p := r.reserve()
	g.credit(usageHostToGuest, usageUnknown, 7)
	r.freeze(now.Add(time.Minute))
	frozen := r.totals()
	require.True(t, r.incomplete)
	require.True(t, r.finished)
	require.Equal(t, "shutdown", r.endReason)
	require.Equal(t, uint64(1), frozen.CurrentGuests)
	require.False(t, frozen.HasLastGuestExit)
	require.Equal(t, [3]uint64{}, frozen.ExitsLE)
	require.Nil(t, r.reserve())
	require.Nil(t, p.begin(Ingress_INGRESS_SSH, now.Add(2*time.Minute)))
	p.release()
	g.credit(usageHostToGuest, usageUnknown, 11)
	g.exit(now.Add(3 * time.Minute))
	g.exit(now.Add(4 * time.Minute))
	r.freeze(now.Add(4 * time.Minute))
	r.retire("superseded", now.Add(5*time.Minute))
	require.Equal(t, frozen, r.totals())
	require.Zero(t, r.refs)
	require.Equal(t, 11.0, registrationMetric(t, reg, "late_bytes_total", nil))
	require.Equal(t, 1.0, registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
	require.Zero(t, registrationMetric(t, reg, "guests_active", map[string]string{"ingress": "unknown"}))
}

// A proven reservation can reach actual forwarding after accounting freezes.
// Its writes must remain visible only as late bytes, without revising the
// final snapshot or decrementing a guest gauge it never incremented.
func TestUsageRegistrationLateReservedGuest(t *testing.T) {
	r, reg, now := registrationFixture(t, true)
	p := r.reserve()
	r.freeze(now.Add(time.Minute))
	frozen := r.totals()
	require.Equal(t, uint64(1), r.refs)
	require.Nil(t, p.begin(Ingress_INGRESS_SSH, now.Add(2*time.Minute)), "cutoff keeps registration enrollment closed")
	g := p.beginLate()
	require.NotNil(t, g, "an outstanding reservation needs a late-byte sink")
	require.Nil(t, p.begin(Ingress_INGRESS_SSH, now.Add(2*time.Minute)))
	require.Nil(t, p.beginLate())
	p.release()
	p.release()
	require.Equal(t, uint64(1), r.refs, "only the transferred guest can release the pin")
	var dst bytes.Buffer
	n, err := dst.Write([]byte("late stdout"))
	require.NoError(t, err)
	g.credit(usageHostToGuest, usageExec, n)
	n, err = dst.Write([]byte("late stderr!"))
	require.NoError(t, err)
	g.credit(usageHostToGuest, usageExec, n)
	g.credit(usageGuestToHost, usageUnknown, 0)
	g.credit(usageGuestToHost, usageUnknown, -1)
	require.Equal(t, 23.0, registrationMetric(t, reg, "late_bytes_total", nil))
	require.Equal(t, frozen, r.totals())
	require.Zero(t, registrationMetric(t, reg, "guests_total", map[string]string{"ingress": "ssh"}))
	require.Zero(t, registrationMetric(t, reg, "guests_active", map[string]string{"ingress": "ssh"}))
	g.exit(now.Add(3 * time.Minute))
	g.exit(now.Add(4 * time.Minute))
	p.release()
	r.freeze(now.Add(5 * time.Minute))
	r.retire("superseded", now.Add(6*time.Minute))
	require.Equal(t, frozen, r.totals())
	require.Zero(t, r.refs)
	require.Zero(t, registrationMetric(t, reg, "guests_active", map[string]string{"ingress": "ssh"}))
	require.Zero(t, registrationMetric(t, reg, "registrations", map[string]string{"state": "active"}))
	require.Zero(t, registrationMetric(t, reg, "registrations", map[string]string{"state": "draining"}))
	require.Equal(t, 1.0, registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
	families, err := reg.Gather()
	require.NoError(t, err)
	for _, family := range families {
		require.NotContains(t, []string{
			"test_server_usage_guests_total",
			"test_server_usage_guests_active",
			"test_server_usage_guest_seconds",
			"test_server_usage_first_guest_seconds",
		}, family.GetName(), "late-only observers cannot fabricate guest lifecycle metrics under any label")
	}
}

func TestUsageRegistrationLatePinRaces(t *testing.T) {
	r, reg, now := registrationFixture(t, true)
	var pins []*usagePin
	for range 32 {
		pins = append(pins, r.reserve())
	}
	r.freeze(now)
	frozen := r.totals()
	guests := make(chan *guestUsage, len(pins))
	var wg sync.WaitGroup
	for _, p := range pins {
		wg.Go(func() { p.release() })
		wg.Go(func() {
			g := p.begin(Ingress_INGRESS_WEBSOCKET, now)
			if g == nil {
				g = p.beginLate()
			}
			guests <- g
		})
	}
	wg.Wait()
	close(guests)
	var entered []*guestUsage
	for g := range guests {
		if g != nil {
			entered = append(entered, g)
		}
	}
	require.Equal(t, uint64(len(entered)), r.refs)
	for _, g := range entered {
		wg.Go(func() { g.credit(usageHostToGuest, usageUnknown, 7) })
	}
	wg.Wait()
	for _, g := range entered {
		wg.Go(func() { g.exit(now) })
		wg.Go(func() { g.exit(now) })
	}
	wg.Wait()
	require.Equal(t, float64(7*len(entered)), registrationMetric(t, reg, "late_bytes_total", nil))
	require.Equal(t, frozen, r.totals())
	require.Zero(t, r.refs)
	require.Zero(t, registrationMetric(t, reg, "guests_total", map[string]string{"ingress": "websocket"}))
	require.Zero(t, registrationMetric(t, reg, "guests_active", map[string]string{"ingress": "websocket"}))
	require.Equal(t, 1.0, registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
}

func TestUsageRegistrationLateFallbackDisposition(t *testing.T) {
	r, reg, now := registrationFixture(t, true)
	p := r.reserve()
	require.Nil(t, p.beginLate(), "late fallback cannot enroll before cutoff")
	g := p.begin(Ingress_INGRESS_SSH, now)
	require.NotNil(t, g, "rejected fallback leaves a live reservation usable")
	released := r.reserve()
	r.freeze(now)
	released.release()
	require.Nil(t, released.beginLate(), "a canceled reservation cannot resume accounting")
	require.Nil(t, p.beginLate(), "an enrolled guest cannot acquire another observer")
	g.credit(usageHostToGuest, usageExec, 7)
	g.exit(now)
	require.Zero(t, r.refs)
	require.Equal(t, 7.0, registrationMetric(t, reg, "late_bytes_total", nil))
	require.Zero(t, registrationMetric(t, reg, "guests_active", map[string]string{"ingress": "ssh"}))
	require.Equal(t, 1.0, registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
}

// Concurrent credits, exits and repeated cutoff must conserve all successful
// bytes without revising frozen snapshots or finishing a registration twice.
func TestUsageRegistrationConcurrentFreeze(t *testing.T) {
	r, reg, now := registrationFixture(t, true)
	g := registrationGuest(t, r, now)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 100 {
				g.credit(usageHostToGuest, usageExec, 1)
			}
		})
	}
	for range 8 {
		wg.Go(func() { r.freeze(now) })
	}
	wg.Go(func() { r.retire("forward_cancel", now) })
	wg.Wait()
	frozen := r.totals()
	for range 8 {
		wg.Go(func() { g.exit(now) })
	}
	wg.Wait()
	require.Equal(t, 800.0, float64(frozen.Bytes)+registrationMetric(t, reg, "late_bytes_total", nil))
	require.Equal(t, uint64(1), frozen.CurrentGuests)
	require.Equal(t, frozen, r.totals())
	require.Zero(t, r.refs)
	require.Equal(t, 1.0, registrationMetric(t, reg, "registrations_total", map[string]string{"event": "ended"}))
}

// Disabling summaries skips exposure calculations while preserving local
// usage and duration instruments; zero delay is a present first guest.
func TestUsageRegistrationSummariesDisabled(t *testing.T) {
	r, reg, now := registrationFixture(t, false)
	g := registrationGuest(t, r, now)
	g.credit(usageGuestToHost, usageForwarding, 42)
	g.credit(usageHostToGuest, usageUnknown, 0)
	g.credit(usageHostToGuest, usageUnknown, -1)
	g.exit(now.Add(5 * time.Second))
	r.retire("lease_lost", now.Add(15*time.Second))
	got := r.totals()
	require.Zero(t, got.EntriesLE)
	require.Zero(t, got.ExitsLE)
	require.Equal(t, uint64(42), got.Bytes)
	require.Equal(t, uint64(42), got.MaxGuestBytes)
	require.True(t, got.HasFirstGuest)
	require.Zero(t, got.FirstGuestDelay)
	require.False(t, got.HasFirstUse)
	require.Equal(t, 5*time.Second, got.LastGuestExitDelay)
	require.Equal(t, 1.0, registrationMetric(t, reg, "guests_total", map[string]string{"ingress": "unknown"}))
	require.Zero(t, registrationMetric(t, reg, "guests_active", map[string]string{"ingress": "unknown"}))
	firstGuestBounds := []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400}
	lifetimeBounds := append(firstGuestBounds, 604800, 2592000)
	for _, tc := range []struct {
		name   string
		sum    float64
		bounds []float64
	}{
		{"guest_seconds", 5, lifetimeBounds},
		{"registration_seconds", 15, lifetimeBounds},
		{"first_guest_seconds", 0, firstGuestBounds},
	} {
		family := gatherUsageFamily(t, reg, "test_server_usage_"+tc.name)
		require.Len(t, family.GetMetric(), 1)
		h := family.GetMetric()[0].GetHistogram()
		require.Equal(t, uint64(1), h.GetSampleCount())
		require.Equal(t, tc.sum, h.GetSampleSum())
		var bounds []float64
		for _, bucket := range h.GetBucket() {
			bound := bucket.GetUpperBound()
			bounds = append(bounds, bound)
			var count uint64
			if tc.sum <= bound {
				count = 1
			}
			require.Equal(t, count, bucket.GetCumulativeCount(), "%s bucket up to %v seconds", tc.name, bound)
		}
		require.Equal(t, tc.bounds, bounds, "%s bucket bounds", tc.name)
	}
}

func TestUsageRegistrationExternalProvider(t *testing.T) {
	reg := prometheus.NewRegistry()
	previous := prometheus.DefaultRegisterer
	prometheus.DefaultRegisterer = reg
	t.Cleanup(func() { prometheus.DefaultRegisterer = previous })
	r := newRegistrationUsage(newUsageMetrics(provider.NewPrometheusProvider("test", "server")), time.Now())
	now := time.Now()
	p := r.reserve()
	g := p.begin(Ingress_INGRESS_SSH, now)
	r.retire("host_disconnect", now)
	g.exit(now)
	require.Equal(t, 1.0, registrationMetric(t, reg, "guests_total", nil))
	require.Zero(t, registrationMetric(t, reg, "guests_active", nil))
	require.Zero(t, registrationMetric(t, reg, "registrations", nil))
}

// Providers run outside the accounting lock, including late writes and
// terminal transitions, so they cannot hold up another accounting operation.
func TestUsageRegistrationMetricsOutsideLock(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	check := func() {
		if !r.mu.TryLock() {
			t.Error("metric called with registration lock held")
			return
		}
		r.mu.Unlock()
	}
	r.metrics.registrations = usageLockCheckingCounter{r.metrics.registrations, check}
	r.metrics.guests = usageLockCheckingCounter{r.metrics.guests, check}
	r.metrics.lateBytes = usageLockCheckingCounter{r.metrics.lateBytes, check}
	g := registrationGuest(t, r, now)
	r.retire("shutdown", now)
	r.freeze(now)
	g.credit(usageHostToGuest, usageUnknown, 7)
	g.exit(now)
}

type usageLockCheckingCounter struct {
	metrics.Counter
	check func()
}

func (c usageLockCheckingCounter) With(labels ...string) metrics.Counter {
	return usageLockCheckingCounter{c.Counter.With(labels...), c.check}
}

func (c usageLockCheckingCounter) Add(value float64) {
	c.check()
	c.Counter.Add(value)
}
