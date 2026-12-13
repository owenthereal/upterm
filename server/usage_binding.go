package server

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
)

// usageTracker retains adopted homes only through accounting drain. Listener
// bindings have their own identities and lifetime; holding one never holds a
// listener open. No tracker operation takes a session or listener lock.
type usageTracker struct {
	guestPlaneUnobserved bool

	metrics       *usageMetrics
	provider      SessionDialListener
	mu            sync.Mutex
	registrations map[*localHome]*registrationUsage
	bindings      map[string]*usageBinding
	sealed        bool
	adopted       bool
	identity      *usage.Identity
	output        usage.Output
	wake          chan struct{}
	schedulerStop chan struct{}
	schedulerDone chan struct{}
	sealDone      chan struct{}
	cutoff        atomic.Pointer[usageCutoff]
	stoppedAt     atomic.Pointer[time.Time]
}

type usageBinding struct {
	id           string
	home         *localHome
	registration *registrationUsage
}

func newUsageTracker(m *usageMetrics, provider SessionDialListener) *usageTracker {
	if m == nil {
		m = newUsageMetrics(nil)
	}
	m.configuration.With("state", "disabled").Set(1)
	return &usageTracker{metrics: m, provider: provider, registrations: make(map[*localHome]*registrationUsage), bindings: make(map[string]*usageBinding)}
}

func (t *usageTracker) adopt(h *localHome, now time.Time) {
	if t == nil || h == nil {
		return
	}
	h.usageMu.Lock()
	defer h.usageMu.Unlock()
	if !h.Held() || h.usage != nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sealed {
		return
	}
	r := newRegistrationUsage(t.metrics, now)
	r.incomplete = t.guestPlaneUnobserved
	r.cutoff = &t.cutoff
	r.stoppedAt = &t.stoppedAt
	t.adopted = true
	if t.identity != nil && t.output != nil {
		r.summarize = true
		r.reporting = &registrationReporting{base: t.identity.NewRecord(string(h.ref.Authority), h.ref.AccountID, h.ref.SessionID, h.ref.Generation), output: t.output, nextDue: now.Add(usageCheckpointInterval)}
	}
	r.onEnded = func() { t.mu.Lock(); delete(t.registrations, h); t.mu.Unlock() }
	h.usage = r
	t.registrations[h] = r
	t.wakeScheduler()
}

// stop records provenance only. Real authority retirement, reference admission,
// and serving deadlines remain owned by their existing lifecycle paths. The
// shared timestamp avoids visiting homes or waiting on registration locks.
func (t *usageTracker) stop() { t.stopAt(time.Now()) }

func (t *usageTracker) stopAt(now time.Time) time.Time {
	if t == nil {
		return now
	}
	t.stoppedAt.CompareAndSwap(nil, &now)
	return *t.stoppedAt.Load()
}

func (t *usageTracker) publish(id string, h *localHome) *usageBinding {
	if t == nil || h == nil {
		return nil
	}
	h.usageMu.Lock()
	r := h.usage
	h.usageMu.Unlock()
	b := &usageBinding{id: id, home: h, registration: r}
	t.mu.Lock()
	t.bindings[id] = b
	t.mu.Unlock()
	return b
}

func (t *usageTracker) invalidate(b *usageBinding) {
	if t == nil || b == nil {
		return
	}
	t.mu.Lock()
	if t.bindings[b.id] == b {
		delete(t.bindings, b.id)
	}
	t.mu.Unlock()
}

// Only the built-in exclusive providers can prove the accepting socket from
// an unchanged binding. Another memory network or Unix directory is distinct,
// even if it exposes the same session ID and host key.
func (t *usageTracker) exclusive(d SessionDialListener) bool {
	switch p := t.provider.(type) {
	case *memorySessionDialListener:
		q, ok := d.(*memorySessionDialListener)
		return ok && p.memln == q.memln
	case *unixSessionDialListener:
		q, ok := d.(*unixSessionDialListener)
		return ok && p.SocketDir == q.SocketDir
	default:
		return false
	}
}

// usageDial owns at most the two candidates observed on either side of the
// actual dial. Keep pins until forwarding or close: only forwarding proves a
// coverage gap, and a failed or canceled attempt must leave no such mark.
type usageDial struct {
	tracker   *usageTracker
	id        string
	binding   *usageBinding
	pins      []*usagePin
	exclusive bool
}

func (t *usageTracker) reserve(d SessionDialListener, id string) *usageDial {
	attempt := &usageDial{tracker: t, id: id, exclusive: t.exclusive(d)}
	t.mu.Lock()
	attempt.binding = t.bindings[id]
	if b := attempt.binding; b != nil {
		if pin := b.registration.reserve(); pin != nil {
			attempt.pins = append(attempt.pins, pin)
		}
	}
	t.mu.Unlock()
	return attempt
}

func (d *usageDial) complete(raw net.Conn, err error) (net.Conn, error) {
	if err != nil {
		for _, pin := range d.pins {
			pin.release()
		}
		return raw, err
	}
	t := d.tracker
	t.mu.Lock()
	current := t.bindings[d.id]
	// A retired candidate cannot grant a new pin. Keep only a non-owning
	// pointer so actual forwarding can mark it incomplete if it is still
	// draining; an already finished record remains immutable.
	var candidates [2]*registrationUsage
	if d.binding != nil {
		candidates[0] = d.binding.registration
	}
	if current != nil && current != d.binding {
		candidates[1] = current.registration
	}
	valid := d.exclusive && d.binding != nil && current == d.binding && len(d.pins) == 1
	if current != nil && current != d.binding {
		if pin := current.registration.reserve(); pin != nil {
			d.pins = append(d.pins, pin)
		}
	}
	t.mu.Unlock()
	state := usageAmbiguous
	if valid {
		state = usageBound
	}
	return &usageConn{Conn: raw, metrics: t.metrics, binding: d.binding, pins: d.pins, candidates: candidates, state: state}, nil
}

func (t *usageTracker) dial(ctx context.Context, d SessionDialListener, id string) (net.Conn, error) {
	if t == nil {
		return d.DialContext(ctx, id)
	}
	attempt := t.reserve(d, id)
	raw, err := d.DialContext(ctx, id)
	return attempt.complete(raw, err)
}

type usageDisposition uint8

const (
	usageBound usageDisposition = iota
	usageAmbiguous
	usageReleased
	usageTransferred
)

// usageConn sits at the raw transport boundary, including context.AfterFunc's
// cancellation close. A close that wins can never turn into a guest or a gap.
// Once transferred, only the guest's exit releases its reference.
type usageConn struct {
	net.Conn
	metrics    *usageMetrics
	binding    *usageBinding
	mu         sync.Mutex
	pins       []*usagePin
	candidates [2]*registrationUsage
	state      usageDisposition
}

func (c *usageConn) Close() error {
	c.mu.Lock()
	pins := c.pins
	c.pins = nil
	c.candidates = [2]*registrationUsage{}
	if c.state != usageTransferred {
		c.state = usageReleased
	}
	c.mu.Unlock()
	for _, pin := range pins {
		pin.release()
	}
	return c.Conn.Close()
}

func (u *upstreamConn) takeUsage(home Home, ingress Ingress, now time.Time) *guestUsage {
	c, ok := u.raw.(*usageConn)
	if !ok {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.state == usageReleased || c.state == usageTransferred {
		return nil
	}
	bound := c.state == usageBound
	if home != nil {
		local, ok := home.(*localHome)
		bound = bound && ok && local == c.binding.home
	}
	c.state = usageTransferred
	pins := c.pins
	c.pins = nil
	candidates := c.candidates
	c.candidates = [2]*registrationUsage{}
	if bound {
		pin := pins[0]
		if guest := pin.begin(ingress, now); guest != nil {
			return guest
		}
		if guest := pin.beginLate(); guest != nil {
			return guest
		}
		// A consumed reservation is not ambiguous and creates no coverage gap.
		pin.release()
		return nil
	}
	for _, r := range candidates {
		if r == nil {
			continue
		}
		r.mu.Lock()
		if !r.finished {
			r.incomplete = true
		}
		r.mu.Unlock()
	}
	for _, pin := range pins {
		pin.release()
	}
	c.metrics.unresolvedGuests.Add(1)
	return &guestUsage{registration: &registrationUsage{metrics: c.metrics}, unresolved: true}
}
