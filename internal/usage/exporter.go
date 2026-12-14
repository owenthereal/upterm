package usage

import (
	"context"
	"sync"
	"time"
)

const (
	MaxBatchRecords = 32
	// MaxBatchBytes bounds the sink's serialized protobuf before compression.
	// The sink also bounds compressed output, compressor memory and responses.
	MaxBatchBytes    = 128 * 1024
	requestTimeout   = 2 * time.Second
	flushInterval    = time.Second
	stopBudget       = 13 * time.Second
	throttleFallback = time.Second
)

// Result describes mutually exclusive confirmed dispositions. The unconfirmed
// remainder is unknown. Invalid counts make the whole batch unknown.
// Outcome is one of unknown, timeout, cancelled, throttled, transport_error,
// unauthorized, client_error, server_error, invalid_response, or oversize.
// Other values become unknown. Empty is valid when every record has a
// confirmed disposition. Oversize denotes a local encoding rejection.
// RetryAfter applies to throttled results only. Positive intervals are honored.
// Missing or invalid intervals use a one-second fallback. Shutdown can
// interrupt both waits.
// A non-success HTTP status alone does not establish record-level rejection;
// sinks must leave unconfirmed counts at zero rather than invent a disposition.
type Result struct {
	Accepted, Rejected int
	Outcome            string
	RetryAfter         time.Duration
}

// Sink sends one homogeneous batch synchronously, honors context cancellation,
// and retains no records after return. It must enforce MaxBatchBytes before I/O,
// with no hidden queue, retries, parallel sends or diagnostic logging. A batch
// exceeding its encoding limit is rejected locally with Outcome "oversize".
// Accepted means endpoint acknowledgement, not later ingestion or retrieval.
type Sink interface {
	Send(context.Context, []Record) Result
}

// Observer performs bounded local metric updates, without I/O or reentry into
// Exporter. Records includes intermediate "enqueued" events; exclude those when
// summing terminal dispositions. Depth measures queued records only.
type Observer interface {
	Records(status, outcome string, n int)
	Depth(records, bytes int)
}

type exporterLimits struct{ records, bytes, batch int }

// Exporter owns one bounded queue and exactly one synchronous sending worker.
// BeginStop flushes promptly while producers drain; Seal ends producer offers;
// Close waits within the caller's existing shared shutdown budget.
type Exporter struct {
	mu                        sync.Mutex
	sink                      Sink
	observer                  Observer
	limits                    exporterLimits
	checkpoints, finals       recordQueue
	records, bytes            int
	stopping, sealed, aborted bool
	stopDeadline              time.Time
	stopTimer                 *time.Timer
	inFlight                  int
	inFlightStatus            string
	ctx                       context.Context
	cancel                    context.CancelFunc
	wake, done                chan struct{}
}

var _ Output = (*Exporter)(nil)

func NewExporter(sink Sink, observer Observer) *Exporter {
	return newExporter(sink, observer, exporterLimits{256, 512 * 1024, MaxBatchRecords})
}

func newExporter(sink Sink, observer Observer, limits exporterLimits) *Exporter {
	ctx, cancel := context.WithCancel(context.Background())
	e := &Exporter{sink: sink, observer: observer, limits: limits, ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go e.run()
	return e
}

// Offer never waits for queue capacity or a request. The mutex covers only
// bounded local queue and observer work. A successful offer is not delivery.
func (e *Exporter) Offer(r Record) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	status := exportStatus(r.Status)
	if e.sealed || e.aborted {
		e.observe(status, "sealed", 1)
		return false
	}
	size, reason := recordStorage(r)
	if reason != "" {
		e.observe(status, reason, 1)
		return false
	}
	if size > e.limits.bytes {
		e.observe(status, "oversize", 1)
		return false
	}
	// Only evict when the final can fit after removing checkpoints. A larger
	// final may need more than one eviction to satisfy the byte limit.
	if status == "final" && e.finals.count < e.limits.records && size <= e.limits.bytes-e.finals.bytes {
		for e.records >= e.limits.records || size > e.limits.bytes-e.bytes {
			n := e.remove(&e.checkpoints)
			e.observe("checkpoint", "evicted", 1)
			n.record = Record{}
		}
	}
	if e.records >= e.limits.records || size > e.limits.bytes-e.bytes {
		e.observe(status, "full", 1)
		return false
	}
	n := &queueNode{record: ownRecord(r), queuedAt: time.Now(), bytes: size}
	if status == "final" {
		e.finals.push(n)
	} else {
		e.checkpoints.push(n)
	}
	e.records++
	e.bytes += size
	e.observe(status, "enqueued", 1)
	e.depth()
	e.signal()
	return true
}

// BeginStop preserves offers until Seal, skips the partial-batch wait and caps
// lifetime at now+13s. The command may impose an earlier shared deadline in
// Close. Repeated calls never extend the original deadline.
func (e *Exporter) BeginStop(now time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopping || e.aborted || e.sealed && e.records == 0 && e.inFlight == 0 {
		return
	}
	select {
	case <-e.done:
		return
	default:
	}
	e.stopping = true
	e.stopDeadline = now.Add(stopBudget)
	e.stopTimer = time.AfterFunc(time.Until(e.stopDeadline), e.abort)
	e.signal()
}

// Seal is called only after all producers have finished their final offers.
func (e *Exporter) Seal() {
	e.mu.Lock()
	e.sealed = true
	e.signal()
	e.mu.Unlock()
}

// Close waits for a sealed queue to drain, or abandons pending work at expiry.
// It does not seal active producers. Repeated and concurrent calls are safe;
// cancellation by any caller ends delivery for all callers.
func (e *Exporter) Close(ctx context.Context) {
	select {
	case <-e.done:
		return
	default:
	}
	select {
	case <-e.done:
	case <-ctx.Done():
		e.abort()
	}
}

func (e *Exporter) abort() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.aborted {
		return
	}
	e.aborted = true
	e.cancel()
	if e.stopTimer != nil {
		e.stopTimer.Stop()
	}
	e.observe(e.inFlightStatus, "cancelled", e.inFlight)
	e.inFlight = 0
	e.inFlightStatus = ""
	for _, q := range []*recordQueue{&e.finals, &e.checkpoints} {
		for q.head != nil {
			n := e.remove(q)
			e.observe(n.record.Status, "abandoned", 1)
			n.record = Record{}
		}
	}
	e.depth()
}

func (e *Exporter) run() {
	defer close(e.done)
	defer e.cancel()
	defer func() {
		e.mu.Lock()
		if e.stopTimer != nil {
			e.stopTimer.Stop()
		}
		e.mu.Unlock()
	}()
	var batch [MaxBatchRecords]Record
	var throttleUntil time.Time
	for {
		e.mu.Lock()
		if e.aborted || e.sealed && e.records == 0 {
			e.mu.Unlock()
			return
		}
		q := &e.finals
		if q.head == nil {
			q = &e.checkpoints
		}
		delay := time.Duration(0)
		if q.head != nil {
			if !e.stopping && !e.sealed && q.count < e.limits.batch {
				oldest := q.head.queuedAt
				if e.checkpoints.head != nil && e.checkpoints.head.queuedAt.Before(oldest) {
					oldest = e.checkpoints.head.queuedAt
				}
				delay = time.Until(oldest.Add(flushInterval))
			}
			delay = max(delay, time.Until(throttleUntil))
		}
		if q.head == nil || delay > 0 {
			e.mu.Unlock()
			e.wait(delay)
			continue
		}
		n := min(q.count, e.limits.batch)
		for i := 0; i < n; i++ {
			node := e.remove(q)
			batch[i] = node.record
			node.record = Record{}
		}
		e.inFlight, e.inFlightStatus = n, batch[0].Status
		e.depth()
		deadline := time.Now().Add(requestTimeout)
		if !e.stopDeadline.IsZero() && e.stopDeadline.Before(deadline) {
			deadline = e.stopDeadline
		}
		e.mu.Unlock()

		ctx, cancel := context.WithDeadline(e.ctx, deadline)
		result := e.sink.Send(ctx, batch[:n:n])
		err := ctx.Err()
		cancel()
		e.mu.Lock()
		if !e.aborted {
			e.account(batch[0].Status, n, result, err)
			if result.Outcome == "throttled" {
				delay := result.RetryAfter
				if delay <= 0 {
					delay = throttleFallback
				}
				throttleUntil = time.Now().Add(delay)
			}
		}
		e.inFlight, e.inFlightStatus = 0, ""
		clear(batch[:n])
		e.mu.Unlock()
	}
}

func (e *Exporter) account(status string, n int, r Result, err error) {
	if r.Accepted < 0 || r.Rejected < 0 || r.Accepted > n || r.Rejected > n-r.Accepted {
		e.observe(status, "invalid_response", n)
		return
	}
	e.observe(status, "acknowledged", r.Accepted)
	rejected := "rejected"
	switch r.Outcome {
	case "throttled":
		rejected = "rejected_throttled"
	case "oversize":
		rejected = "oversize"
	}
	e.observe(status, rejected, r.Rejected)
	outcome := exportOutcome(r.Outcome)
	switch err {
	case context.DeadlineExceeded:
		outcome = "timeout"
	case context.Canceled:
		outcome = "cancelled"
	}
	// Only explicitly rejected records can be a local encoding loss.
	if outcome == "oversize" {
		outcome = "unknown"
	}
	e.observe(status, outcome, n-r.Accepted-r.Rejected)
}

func (e *Exporter) wait(delay time.Duration) {
	if delay <= 0 {
		select {
		case <-e.wake:
		case <-e.ctx.Done():
		}
		return
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-e.wake:
	case <-e.ctx.Done():
	case <-timer.C:
	}
}

func (e *Exporter) remove(q *recordQueue) *queueNode {
	n := q.pop()
	e.records--
	e.bytes -= n.bytes
	return n
}
func (e *Exporter) signal() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}
func (e *Exporter) observe(status, outcome string, n int) {
	if e.observer != nil && n > 0 {
		e.observer.Records(exportStatus(status), outcome, n)
	}
}
func (e *Exporter) depth() {
	if e.observer != nil {
		e.observer.Depth(e.records, e.bytes)
	}
}
func exportStatus(status string) string {
	if status == "checkpoint" || status == "final" {
		return status
	}
	return "invalid"
}
func exportOutcome(outcome string) string {
	switch outcome {
	case "timeout", "cancelled", "throttled", "transport_error", "invalid_response", "oversize",
		"unauthorized", "client_error", "server_error":
		return outcome
	default:
		return "unknown"
	}
}
