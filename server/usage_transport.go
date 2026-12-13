package server

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"
)

// usageLeg owns one accepted SSH connection or attempted WebSocket upgrade.
// The active gauge keeps its acceptance label. A verified hop can classify
// later bytes and the outcome without relabelling the unresolved byte prefix.
type usageLeg struct {
	metrics                        *usageMetrics
	kind, boundary, activeBoundary string
	started                        time.Time
	mu                             sync.Mutex
	currentStage, reason           string
	finished                       bool
}

func (m *usageMetrics) beginLeg(kind, boundary string, now time.Time) *usageLeg {
	if m == nil {
		return nil
	}
	l := &usageLeg{metrics: m, kind: kind, boundary: boundary, activeBoundary: boundary, started: now, currentStage: "accept"}
	m.connections.With("leg", kind, "boundary", boundary).Add(1)
	m.activeConnections.With("leg", kind, "boundary", boundary).Add(1)
	return l
}

func (l *usageLeg) wrap(c net.Conn) net.Conn {
	if l == nil {
		return c
	}
	return &usageTransportConn{Conn: c, leg: l}
}

func (l *usageLeg) stage(name string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if usageStageOrder(name) > usageStageOrder(l.currentStage) {
		l.currentStage = name
	}
}

func (l *usageLeg) outcome(stage, reason string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if stage == "accept" || usageStageOrder(stage) >= usageStageOrder(l.currentStage) {
		l.currentStage = stage
	}
	l.reason = reason
}

// Repeated key attempts cannot erase a stage already reached. A lazy header
// fault or pre-banner source refusal is explicitly attributed to acceptance.
func usageStageOrder(stage string) int {
	switch stage {
	case "handshake", "upgrade":
		return 1
	case "admission":
		return 2
	case "upstream":
		return 3
	case "forward":
		return 4
	default:
		return 0
	}
}

func (l *usageLeg) authenticated(internal bool, now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if internal {
		l.boundary = "internal"
	}
	// An earlier refused key offer is superseded by completed authentication.
	l.reason = ""
	l.metrics.authSeconds.With("leg", l.kind).Observe(now.Sub(l.started).Seconds())
}

func (l *usageLeg) finish(reason string, now time.Time) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.finishLocked(reason, now)
}

func (l *usageLeg) finishLocked(reason string, now time.Time) {
	if l.finished {
		return
	}
	l.finished = true
	if reason == "" {
		reason = l.reason
	}
	if reason == "" {
		reason = "normal"
	}
	l.metrics.activeConnections.With("leg", l.kind, "boundary", l.activeBoundary).Add(-1)
	l.metrics.connectionSeconds.With("leg", l.kind).Observe(now.Sub(l.started).Seconds())
	l.metrics.connectionEnds.With("leg", l.kind, "boundary", l.boundary, "stage", l.currentStage, "reason", reason).Add(1)
}

// upstreamFailed freezes the setup result before the rejection exchange can
// replace it with a secondary EOF. Its timeout or shutdown remains explicit.
func (l *usageLeg) upstreamFailed(ctx context.Context, err error) {
	reason := "upstream"
	var timeout net.Error
	switch {
	case ctx.Err() != nil:
		reason = "shutdown"
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()):
		reason = "timeout"
	}
	l.outcome("upstream", reason)
}

// A composed admission can reach an upstream before completing the downstream
// handshake. Retain that observed stage when its setup error refuses the key.
func (l *usageLeg) admissionFailed(ctx context.Context, err error) {
	if l == nil {
		return
	}
	l.mu.Lock()
	stage, reason := l.currentStage, l.reason
	l.mu.Unlock()
	if ctx.Err() != nil {
		l.outcome(stage, "shutdown")
		return
	}
	if reason == "timeout" || reason == "error" {
		return
	}
	if stage == "upstream" && !errors.Is(err, errGuestRefused) && !errors.Is(err, errGateRefused) && !errors.Is(err, errGuestClosed) {
		l.upstreamFailed(ctx, err)
		return
	}
	l.outcome(stage, "refused")
}

// endSSH prefers a cause observed before teardown over the EOF it causes.
func (l *usageLeg) endSSH(ctx context.Context, err error) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	stage, reason := l.currentStage, l.reason
	var timeout net.Error
	switch {
	case reason == "header" || reason == "refused" || reason == "upstream" || reason == "shutdown" || reason == "error":
	case ctx.Err() != nil:
		reason = "shutdown"
	case reason == "timeout":
	case errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &timeout) && timeout.Timeout()):
		reason = "timeout"
	case errors.Is(err, errSourceDenied):
		stage, reason = "accept", "refused"
	case errors.Is(err, errGateRefused) || errors.Is(err, errGuestRefused) || errors.Is(err, errGuestClosed):
		reason = "refused"
	case reason == "waiting" || reason == "message":
		if err != nil && !errors.Is(err, io.EOF) {
			reason = "error"
		}
	case err == nil:
		reason = "normal"
	case errors.Is(err, io.EOF) || leftBeforeAuthenticating(err):
		reason = "eof"
		if stage == "forward" {
			reason = "normal"
		}
	default:
		reason = "error"
	}
	l.currentStage, l.reason = stage, reason
	l.finishLocked("", time.Now())
}

func usageBoundary(kind listenerKind) string {
	switch kind {
	case listenerPublic:
		return "public"
	case listenerInternal, listenerBridge:
		return "internal"
	default:
		return "unresolved"
	}
}

type usageLegContextKey struct{}

func usageLegFrom(ctx context.Context) *usageLeg {
	l, _ := ctx.Value(usageLegContextKey{}).(*usageLeg)
	return l
}

type usageTransportConn struct {
	net.Conn
	leg *usageLeg
}

func (c *usageTransportConn) observe(direction string, n int, err error) {
	l := c.leg
	l.mu.Lock()
	defer l.mu.Unlock()
	if n > 0 {
		l.metrics.transportBytes.With("leg", l.kind, "boundary", l.boundary, "direction", direction).Add(float64(n))
	}
	if isProxyHeaderError(err) {
		l.currentStage, l.reason = "accept", "header"
	}
}
func (c *usageTransportConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.observe("read", n, err)
	return n, err
}
func (c *usageTransportConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.observe("write", n, err)
	return n, err
}
