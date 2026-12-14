package server

import (
	"sync"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
)

const usageCheckpointInterval = 15 * time.Minute

// registrationReporting serializes each snapshot through its nonblocking local
// offer. Writers and totals() take only registrationUsage.mu, never this mutex.
// There is no dispatcher, pending-final collection or registration history.
type registrationReporting struct {
	mu              sync.Mutex
	base            usage.Record
	output          usage.Output
	nextDue         time.Time // guarded by registrationUsage.mu
	checkpointBytes uint64    // guarded by registrationUsage.mu
	sequence        uint64    // guarded by registrationUsage.mu
	finalOffered    bool      // guarded by this mutex
}

// configureReporting is called before the first adoption. A missing side of
// the optional pair never reads the identity or starts a worker. Configuration
// is immutable for a run; command-owned parsing and lifetime are separate.
func (t *usageTracker) configureReporting(identity *usage.Identity, output usage.Output) bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.adopted || t.stoppedAt.Load() != nil || t.sealed || t.schedulerDone != nil {
		return false
	}
	if identity == nil || output == nil {
		if identity != nil || output != nil {
			t.metrics.configuration.With("state", "disabled").Set(0)
			t.metrics.configuration.With("state", "invalid").Set(1)
		}
		return false
	}
	t.identity, t.output = identity, output
	t.wake = make(chan struct{}, 1)
	t.schedulerStop, t.schedulerDone = make(chan struct{}), make(chan struct{})
	t.metrics.configuration.With("state", "disabled").Set(0)
	t.metrics.configuration.With("state", "invalid").Set(0)
	t.metrics.configuration.With("state", "enabled").Set(1)
	go t.schedule()
	return true
}

func (t *usageTracker) wakeScheduler() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

func (t *usageTracker) schedule() {
	defer close(t.schedulerDone)
	timer := time.NewTimer(usageCheckpointInterval)
	defer timer.Stop()
	for {
		timer.Reset(t.nextCheckpoint(time.Now()))
		select {
		case <-t.schedulerStop:
			return
		case <-t.wake:
		case <-timer.C:
		}
		t.checkpoint(time.Now())
	}
}

func (t *usageTracker) nextCheckpoint(now time.Time) time.Duration {
	t.mu.Lock()
	live := make([]*registrationUsage, 0, len(t.registrations))
	for _, r := range t.registrations {
		live = append(live, r)
	}
	t.mu.Unlock()
	delay := usageCheckpointInterval
	for _, r := range live {
		r.mu.Lock()
		if !r.finished && r.reporting != nil {
			delay = min(delay, max(0, r.reporting.nextDue.Sub(now)))
		}
		r.mu.Unlock()
	}
	return delay
}

func (t *usageTracker) checkpoint(now time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.sealed || t.output == nil {
		t.mu.Unlock()
		return
	}
	live := make([]*registrationUsage, 0, len(t.registrations))
	for _, r := range t.registrations {
		live = append(live, r)
	}
	t.mu.Unlock()
	for _, r := range live {
		r.checkpoint(now)
	}
}

func (r *registrationUsage) checkpoint(now time.Time) {
	p := r.reporting
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	r.mu.Lock()
	if r.finished || now.Before(p.nextDue) {
		r.mu.Unlock()
		return
	}
	observed := r.snapshotTimeLocked(now)
	if r.accountingClosed() {
		r.mu.Unlock()
		return
	}
	// Retain adoption phase and coalesce every missed interval into one check.
	p.nextDue = p.nextDue.Add((now.Sub(p.nextDue)/usageCheckpointInterval + 1) * usageCheckpointInterval)
	if r.total.Bytes-p.checkpointBytes < 10000000 {
		r.mu.Unlock()
		r.metrics.checkpointSkipped.Add(1)
		return
	}
	p.checkpointBytes = r.total.Bytes
	record := r.recordLocked("checkpoint", r.observeLocked(observed))
	r.mu.Unlock()
	r.offer(record)
}

func (r *registrationUsage) recordLocked(status string, now time.Time) usage.Record {
	p := r.reporting
	p.sequence++
	record := p.base
	record.Sequence, record.Status = p.sequence, status
	record.AdoptedAt, record.ObservedAt = r.adopted.UTC(), now.UTC()
	record.Totals = r.total
	if r.retired {
		record.RetiredAt = r.retiredAt.UTC()
	} else if !r.frozen {
		record.ActiveDuration = now.Sub(r.adopted)
	}
	record.Completeness = "complete_so_far"
	if r.incomplete {
		record.Completeness = "incomplete"
	}
	if status == "final" {
		record.EndReason = r.endReason
	}
	return record
}

func (r *registrationUsage) offer(record usage.Record) {
	r.metrics.summaryDue.With("status", record.Status).Add(1)
	if record.Completeness == "incomplete" {
		r.metrics.incomplete.Add(1)
	}
	// The output owns delivery/loss metrics and must obey the local nonblocking
	// contract. Loss never changes this registration's accounting completeness.
	r.reporting.output.Offer(record)
}

// finishReporting also joins a final whose transition was captured by a
// retirement but has not yet reached its emission point. The first caller
// offers it; all others wait only for that bounded local Offer to finish.
func (r *registrationUsage) finishReporting() {
	p := r.reporting
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.finalOffered {
		return
	}
	r.mu.Lock()
	if !r.finished {
		r.mu.Unlock()
		return
	}
	record := r.recordLocked("final", r.finishedAt)
	r.mu.Unlock()
	r.offer(record)
	p.finalOffered = true
}

// The pointer closes admissions. Sample its common timestamp only after the
// pointer is visible, so accepted events cannot be later than the cutoff.
type usageCutoff struct {
	timestamp func() *time.Time
}

func newUsageCutoff(earliest time.Time) *usageCutoff {
	return &usageCutoff{timestamp: sync.OnceValue(func() *time.Time {
		observed := time.Now()
		if observed.Before(earliest) {
			observed = earliest
		}
		return &observed
	})}
}

// seal closes accounting admissions, stops the only scheduler and freezes
// unfinished registrations. It does not revoke homes or close serving work.
// Keeping a registration in the live set through its synchronous local offer
// lets cutoff join every already-created offer before the queue is closed.
func (t *usageTracker) seal(now time.Time) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.sealed {
		done := t.sealDone
		t.mu.Unlock()
		<-done
		return
	}
	t.sealed = true
	t.cutoff.CompareAndSwap(nil, newUsageCutoff(now))
	now = *t.cutoff.Load().timestamp()
	t.sealDone = make(chan struct{})
	if t.schedulerStop != nil {
		close(t.schedulerStop)
	}
	live := make([]*registrationUsage, 0, len(t.registrations))
	for _, r := range t.registrations {
		live = append(live, r)
	}
	t.mu.Unlock()
	// Freeze the whole set before joining any serialized local offer. A busy
	// enqueue for one registration must not extend another's accounting window.
	observations := make([]registrationObservation, 0, len(live))
	for _, r := range live {
		observations = append(observations, r.freezeUsage(now))
	}
	for _, observation := range observations {
		observation.emit()
	}
	if t.schedulerDone != nil {
		<-t.schedulerDone
	}
	close(t.sealDone)
}

// serverUsage joins the accounting and delivery lifetimes for one run.
type serverUsage struct {
	tracker   *usageTracker
	reporting *usage.Reporting
}

func (u *serverUsage) beginStop() {
	if u != nil {
		u.reporting.BeginStop(u.tracker.stopAt(time.Now()))
	}
}
func (u *serverUsage) seal() {
	if u == nil {
		return
	}
	u.beginStop()
	u.tracker.seal(time.Now())
	u.reporting.Seal()
}
