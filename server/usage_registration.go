package server

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
)

type usageDirection = usage.Direction
type usageCategory = usage.Category

const (
	usageGuestToHost = usage.GuestToHost
	usageHostToGuest = usage.HostToGuest
	usageUnknown     = usage.Unknown
	usageShell       = usage.Shell
	usageExec        = usage.Exec
	usageSFTP        = usage.SFTP
	usageForwarding  = usage.Forwarding
)

// registrationUsage owns one adoption, including its provisional dials and
// guests through drain. mu orders fixed-size accounting only, never I/O or
// metric calls. Pins and guests use that same lock to transfer one reference.
// summarize and clock are set at adoption, before publishing the registration.
type registrationUsage struct {
	metrics                               *usageMetrics
	cutoff                                *atomic.Pointer[usageCutoff]
	stoppedAt                             *atomic.Pointer[time.Time]
	clock                                 func() time.Time
	onEnded                               func()
	reporting                             *registrationReporting
	mu                                    sync.Mutex
	summarize                             bool
	adopted, retiredAt                    time.Time
	finishedAt, observedThrough           time.Time
	refs                                  uint64
	retired, finished, frozen, incomplete bool
	endReason                             string
	total                                 usage.Totals
	minute                                time.Time
	minuteBytes                           uint64
}

type usagePin struct {
	registration *registrationUsage
	consumed     bool // guarded by registration.mu
}

type guestUsage struct {
	registration *registrationUsage
	ingress      string
	started      time.Time
	unresolved   bool
	lateOnly     bool   // aggregate-only observer; never enrolled as a guest
	bytes        uint64 // guarded by registration.mu
	exited       bool   // guarded by registration.mu
}

func newRegistrationUsage(m *usageMetrics, now time.Time) *registrationUsage {
	if m == nil {
		m = newUsageMetrics(nil)
	}
	r := &registrationUsage{metrics: m, adopted: now, observedThrough: now, clock: time.Now}
	m.registrations.With("event", "adopted").Add(1)
	m.currentRegistrations.With("state", "active").Add(1)
	return r
}

func (r *registrationUsage) reserve() *usagePin {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.retired || r.accountingClosed() {
		return nil
	}
	r.refs++
	return &usagePin{registration: r}
}

// begin transfers the pin even after retirement, because a dial reserved
// before retirement can still reach the old listener. Cutoff closes enrollment;
// a caller that actually starts forwarding can then try beginLate. Otherwise
// it releases the unused pin.
func (p *usagePin) begin(ingress Ingress, now time.Time) *guestUsage {
	if p == nil {
		return nil
	}
	r := p.registration
	r.mu.Lock()
	if p.consumed || r.accountingClosed() {
		r.mu.Unlock()
		return nil
	}
	p.consumed = true
	r.observeLocked(now)
	g := &guestUsage{registration: r, ingress: usageIngress(ingress), started: now}
	r.total.GuestCount++
	r.total.CurrentGuests++
	r.total.PeakGuests = max(r.total.PeakGuests, r.total.CurrentGuests)
	if r.summarize {
		countUsageExposure(&r.total.EntriesLE, r.total.Bytes)
	}
	first := !r.total.HasFirstGuest
	if first {
		r.total.HasFirstGuest = true
		r.total.FirstGuestDelay = now.Sub(r.adopted)
	}
	firstDelay := r.total.FirstGuestDelay
	r.mu.Unlock()
	r.metrics.guests.With("ingress", g.ingress).Add(1)
	r.metrics.activeGuests.With("ingress", g.ingress).Add(1)
	if first {
		r.metrics.firstGuestSeconds.Observe(firstDelay.Seconds())
	}
	return g
}

// beginLate transfers a proven reservation after cutoff without enrolling a
// guest in the frozen registration. It is the fallback for actual forwarding
// when begin returns nil. Consumed or canceled pins cannot create an observer.
func (p *usagePin) beginLate() *guestUsage {
	if p == nil {
		return nil
	}
	r := p.registration
	r.mu.Lock()
	defer r.mu.Unlock()
	if p.consumed || !r.accountingClosed() {
		return nil
	}
	p.consumed = true
	return &guestUsage{registration: r, lateOnly: true}
}

func (p *usagePin) release() {
	if p == nil {
		return
	}
	r := p.registration
	r.mu.Lock()
	if p.consumed {
		r.mu.Unlock()
		return
	}
	p.consumed = true
	r.refs--
	transition := r.finishLocked(r.clock())
	r.mu.Unlock()
	r.emitTransition(transition)
}

// credit receives the successful written count, including a positive count
// returned with an error. Sample the clock under mu so concurrent writers
// cannot supply stale timestamps across a minute boundary. Callers pass only
// the successful count. No threshold comparisons occur on the write path.
func (g *guestUsage) credit(dir usageDirection, kind usageCategory, n int) {
	if g == nil || n <= 0 {
		return
	}
	r := g.registration
	r.mu.Lock()
	if g.exited {
		r.mu.Unlock()
		return
	}
	if g.unresolved {
		r.mu.Unlock()
		r.metrics.unresolvedBytes.Add(float64(n))
		return
	}
	writtenAt := r.clock()
	if r.accountingClosed() {
		r.mu.Unlock()
		r.metrics.lateBytes.Add(float64(n))
		return
	}
	bytes := uint64(n)
	g.bytes += bytes
	r.total.Bytes += bytes
	r.total.PayloadBytes[dir][kind] += bytes
	r.total.MaxGuestBytes = max(r.total.MaxGuestBytes, g.bytes)
	r.observeLocked(writtenAt)
	minute := writtenAt.UTC().Truncate(time.Minute)
	if !minute.Equal(r.minute) {
		r.minute, r.minuteBytes = minute, 0
	}
	r.minuteBytes += bytes
	r.total.PeakMinuteBytes = max(r.total.PeakMinuteBytes, r.minuteBytes)
	r.mu.Unlock()
	r.metrics.payloadBytes.With("direction", usageDirectionName(dir), "category", usageCategoryName(kind), "ingress", g.ingress).Add(float64(n))
}

// exit follows the final credited write. After cutoff it releases actual work
// and records the guest duration, without manufacturing an exit in the frozen
// registration snapshot or changing its current guest count. An aggregate-only
// observer never contributes guest lifecycle metrics.
func (g *guestUsage) exit(now time.Time) {
	if g == nil {
		return
	}
	r := g.registration
	r.mu.Lock()
	if g.exited {
		r.mu.Unlock()
		return
	}
	g.exited = true
	if g.unresolved {
		r.mu.Unlock()
		return
	}
	if !r.accountingClosed() {
		r.total.CurrentGuests--
		r.total.HasLastGuestExit = true
		r.total.LastGuestExitDelay = max(r.total.LastGuestExitDelay, now.Sub(r.adopted))
		r.observeLocked(now)
		if r.summarize {
			countUsageExposure(&r.total.ExitsLE, r.total.Bytes)
		}
	}
	r.refs--
	transition := r.finishLocked(now)
	r.mu.Unlock()
	if !g.lateOnly {
		r.metrics.activeGuests.With("ingress", g.ingress).Add(-1)
		r.metrics.guestSeconds.With("ingress", g.ingress).Observe(now.Sub(g.started).Seconds())
	}
	r.emitTransition(transition)
}

func (r *registrationUsage) retire(reason string, now time.Time) {
	r.retireUsage(reason, now).emit()
}

// registrationObservation carries a transition past authority/session locks.
// Ownership fences remain immediate; only their accounting emission moves.
type registrationObservation struct {
	registration *registrationUsage
	transition   registrationTransition
	cutoff       bool
}

func (o registrationObservation) emit() {
	if o.registration != nil {
		o.registration.emitTransition(o.transition)
		if o.cutoff && !o.transition.ended {
			// Another caller captured the terminal transition but may not
			// have reached its offer yet. Cutoff must join it before returning.
			o.registration.finishReporting()
			if o.registration.onEnded != nil {
				o.registration.onEnded()
			}
		}
	}
}

func (r *registrationUsage) retireUsage(reason string, now time.Time) registrationObservation {
	if r == nil {
		return registrationObservation{}
	}
	r.mu.Lock()
	var transition registrationTransition
	var observed time.Time
	if r.refs == 0 && !r.finished {
		observed = r.snapshotTimeLocked(now)
	}
	if barrier := r.cutoffBarrier(); barrier != nil {
		cutoff := barrier.timestamp()
		transition = r.freezeLocked(*cutoff)
		if transition.retired && !now.After(*cutoff) {
			// This callback closed accounting, and the home observed actual
			// retirement through cutoff. Both facts belong in this final.
			r.setRetirementLocked(reason, now)
			transition.activeDuration = r.total.ActiveDuration
		}
	} else {
		transition = r.retireLocked(reason, now, observed)
	}
	r.mu.Unlock()
	return registrationObservation{registration: r, transition: transition}
}

// freeze is the accounting cutoff, not a request to stop or join live work.
// Outstanding references and open guests remain visible in the final totals.
func (r *registrationUsage) freeze(now time.Time) {
	r.freezeUsage(now).emit()
}

func (r *registrationUsage) freezeUsage(now time.Time) registrationObservation {
	if r == nil {
		return registrationObservation{}
	}
	r.mu.Lock()
	transition := r.freezeLocked(now)
	r.mu.Unlock()
	return registrationObservation{registration: r, transition: transition, cutoff: true}
}

func (r *registrationUsage) freezeLocked(cutoff time.Time) registrationTransition {
	if r.finished {
		return registrationTransition{}
	}
	r.frozen, r.incomplete, r.finished = true, true, true
	r.finishedAt = cutoff
	transition := registrationTransition{ended: true}
	if r.retired {
		transition.drainingDelta = -1
	} else {
		// Close the active accounting interval without claiming the home retired.
		r.endReason = "shutdown"
		r.total.ActiveDuration = cutoff.Sub(r.adopted)
		transition.retired = true
		transition.activeDuration = r.total.ActiveDuration
	}
	return transition
}

// observeLocked orders cumulative observations with the events they include.
// Event callers can capture their time before waiting to acquire mu.
func (r *registrationUsage) observeLocked(at time.Time) time.Time {
	if at.After(r.observedThrough) {
		r.observedThrough = at
	}
	return r.observedThrough
}

func (r *registrationUsage) snapshotTimeLocked(at time.Time) time.Time {
	if sampled := r.clock(); sampled.After(at) {
		at = sampled
	}
	if r.observedThrough.After(at) {
		return r.observedThrough
	}
	return at
}

// A producer linearizes at this load while holding its registration lock.
// Seal publishes once, then joins mutations already past that boundary by
// acquiring each registration lock before constructing the final snapshots.
func (r *registrationUsage) cutoffBarrier() *usageCutoff {
	if r.cutoff == nil {
		return nil
	}
	return r.cutoff.Load()
}
func (r *registrationUsage) accountingClosed() bool { return r.frozen || r.cutoffBarrier() != nil }

func (r *registrationUsage) totals() usage.Totals {
	r.mu.Lock()
	defer r.mu.Unlock()
	total := r.total
	if !r.retired && !r.frozen {
		total.ActiveDuration = r.clock().Sub(r.adopted)
	}
	return total
}

// registrationTransition carries only metric deltas out of the critical
// section. State transitions occur once even if their metric calls overlap.
type registrationTransition struct {
	retired, ended bool
	drainingDelta  float64
	activeDuration time.Duration
}

func (r *registrationUsage) setRetirementLocked(reason string, now time.Time) {
	// Shutdown can be observed before ordinary authority retirement. It
	// supplies the cause, never an earlier retirement time or admission cutoff.
	if r.stoppedAt != nil {
		if stopped := r.stoppedAt.Load(); stopped != nil && !now.Before(*stopped) {
			reason = "shutdown"
		}
	}
	r.retired, r.retiredAt = true, now
	r.observeLocked(now)
	r.endReason = usageEndReason(reason)
	r.total.ActiveDuration = now.Sub(r.adopted)
}

func (r *registrationUsage) retireLocked(reason string, now, observed time.Time) registrationTransition {
	if r.retired || r.frozen {
		return registrationTransition{}
	}
	r.setRetirementLocked(reason, now)
	transition := registrationTransition{retired: true, activeDuration: r.total.ActiveDuration}
	if r.refs == 0 {
		r.finished = true
		r.finishedAt = observed
		transition.ended = true
	} else {
		transition.drainingDelta = 1
	}
	return transition
}

func (r *registrationUsage) finishLocked(now time.Time) registrationTransition {
	if !r.retired || r.finished || r.refs != 0 {
		return registrationTransition{}
	}
	observed := r.snapshotTimeLocked(now)
	if r.accountingClosed() {
		return registrationTransition{}
	}
	r.finished = true
	r.finishedAt = observed
	return registrationTransition{ended: true, drainingDelta: -1}
}

func (r *registrationUsage) emitTransition(transition registrationTransition) {
	if transition.retired {
		r.metrics.registrations.With("event", "retired").Add(1)
		r.metrics.currentRegistrations.With("state", "active").Add(-1)
		r.metrics.registrationSeconds.Observe(transition.activeDuration.Seconds())
	}
	if transition.drainingDelta != 0 {
		r.metrics.currentRegistrations.With("state", "draining").Add(transition.drainingDelta)
	}
	if transition.ended {
		r.finishReporting()
		if r.onEnded != nil {
			r.onEnded()
		}
		r.metrics.registrations.With("event", "ended").Add(1)
	}
}

func countUsageExposure(counts *[3]uint64, bytes uint64) {
	for i, threshold := range [3]uint64{1000000000, 5000000000, 10000000000} {
		if bytes <= threshold {
			counts[i]++
		}
	}
}

func usageIngress(ingress Ingress) string {
	switch ingress {
	case Ingress_INGRESS_SSH:
		return "ssh"
	case Ingress_INGRESS_WEBSOCKET:
		return "websocket"
	default:
		return "unknown"
	}
}

func usageEndReason(reason string) string {
	switch reason {
	case "host_disconnect", "forward_cancel", "superseded", "lease_lost", "shutdown":
		return reason
	default:
		return "other"
	}
}
