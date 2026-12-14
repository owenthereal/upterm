package usage

import (
	"context"
	"sync"
	"time"
)

// Reporting owns optional identity and delivery for one server run. A nil
// Reporting is disabled and never starts a worker. Configuration is immutable.
type Reporting struct {
	Identity       *Identity
	sink           Sink
	reason         string
	mu             sync.Mutex
	exporter       *Exporter
	stopped        time.Time
	sealed, closed bool
}

func NewReporting(identity *Identity, sink Sink) *Reporting {
	if identity == nil || sink == nil {
		return InvalidReporting("identity")
	}
	return &Reporting{Identity: identity, sink: sink}
}

// InvalidReporting exposes only a finite configuration reason, never input or
// a parser error. The command warns once; the server keeps aggregate metrics.
func InvalidReporting(reason string) *Reporting {
	switch reason {
	case "reporting", "expansion", "credentials", "identity", "scope", "region", "endpoint", "key_reuse",
		"hmac_key_missing", "hmac_key_unreadable", "hmac_key_oversize", "hmac_key_format",
		"otlp_key_missing", "otlp_key_unreadable", "otlp_key_oversize", "otlp_key_format":
	default:
		reason = "credentials"
	}
	return &Reporting{reason: reason}
}
func (r *Reporting) Reason() string {
	if r == nil {
		return ""
	}
	return r.reason
}

func (r *Reporting) Start(obs Observer) Output {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.Identity == nil || r.sink == nil || r.sealed || r.closed {
		return nil
	}
	if r.exporter == nil {
		r.exporter = NewExporter(r.sink, obs)
		if !r.stopped.IsZero() {
			r.exporter.BeginStop(r.stopped)
		}
	}
	return r.exporter
}
func (r *Reporting) BeginStop(now time.Time) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.stopped.IsZero() {
		r.stopped = now
	}
	if r.exporter != nil {
		r.exporter.BeginStop(r.stopped)
	}
}

// Seal follows the server's producer cutoff, including its final local offers.
func (r *Reporting) Seal() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sealed = true
	if r.exporter != nil {
		r.exporter.Seal()
	}
}

// Close joins delivery within the caller's existing window and the first stop
// plus 13 seconds. It never starts delivery or implicitly seals live producers.
func (r *Reporting) Close(ctx context.Context) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.closed = true
	exporter, stopped := r.exporter, r.stopped
	r.mu.Unlock()
	if exporter == nil {
		return
	}
	if !stopped.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, stopped.Add(stopBudget))
		defer cancel()
	}
	exporter.Close(ctx)
}

type reportingContextKey struct{}

func WithReporting(ctx context.Context, r *Reporting) context.Context {
	return context.WithValue(ctx, reportingContextKey{}, r)
}
func FromContext(ctx context.Context) *Reporting {
	r, _ := ctx.Value(reportingContextKey{}).(*Reporting)
	return r
}
