package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"charm.land/ssh"
	"github.com/go-kit/kit/metrics"
	"github.com/go-kit/kit/metrics/provider"
	"github.com/owenthereal/upterm/internal/liveness"
	"github.com/owenthereal/upterm/internal/registration"
	"github.com/owenthereal/upterm/internal/version"
	"github.com/owenthereal/upterm/upterm"
	"github.com/owenthereal/upterm/utils"
	gossh "golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
	"log/slog"
)

const (
	serverShutDownDeadline = 1 * time.Second
)

type ServerInfo struct {
	NodeAddr string
}

type sshd struct {
	SessionManager *SessionManager
	HostSigners    []gossh.Signer
	// Signers is what the relay mints guest certificates with, and so the only
	// authority whose AuthRequest this door believes. Certificates reaching it
	// were minted by a proxy in this cluster; nothing else should get in.
	Signers             []gossh.Signer
	NodeAddr            string
	NodeID              string
	BootID              string
	SessionDialListener SessionDialListener
	MetricsProvider     provider.Provider
	Logger              *slog.Logger
	// HostGateEnabled is set when the relay admits only the host keys in its
	// --authorized-keys. Without the gate any key gets in, so a host can redial
	// with its session key alone and never touch its agent.
	HostGateEnabled bool

	// deny is the sources whose hosts may not register, judged by the source
	// the host's certificate records.
	deny sourceDeny

	// Authority, when set, decides the delegated registrations this sshd
	// sees, unless AuthorityEnabled is false, when it is dark: it is never
	// asked, and every delegated registration is refused as unavailable.
	// Protocols are the delegated protocols it accepts. delegated is the
	// serving relay's delegated work, where the registrations it accepts are
	// recorded. Without an authority a delegated registration is refused.
	Authority        Authority
	AuthorityEnabled bool
	Protocols        []string
	delegated        *delegatedHosts

	// beforePublish is a test hook, run once a current delegated
	// registration is adopted and immediately before its publication takes
	// the runtime's lock.
	beforePublish func(ctx context.Context)

	// liveness is how long a reconnect-capable host's connection may be silent
	// before it is pinged and then closed; zero is liveness.DefaultTiming. Tests
	// shorten it.
	liveness liveness.Timing

	// hostActivity is where this node's SSH proxy records its connections from
	// hosts. Server always builds one and shares it with the proxy, and it stays
	// empty in a WebSocket-only relay, where there is no proxy to fill it. A host
	// with no entry is judged by its connection to this sshd, which is its own
	// there. Nil only where a test builds the sshd alone.
	hostActivity *hostActivity

	// onRegistered is a test hook, run after the store takes a registration and
	// before this node adopts it: the window in which two registrations can
	// commit in one order and adopt in the other, and in which the host can
	// go. ctx is the host connection's.
	onRegistered func(ctx context.Context, reg *Registration)

	// beforeConfirm is a test hook, run in adopt once add has given reg its
	// slot and immediately before confirm reads the store's view of it: the
	// window in which a delivery can land after the slot exists and before
	// adoption checks the store again. It runs for every adoption, so a hook
	// meant for one registration picks it out by generation.
	beforeConfirm func(reg *Registration)

	// onEnded is a test hook, run on the goroutine adopt starts for each
	// registration that passes confirm, once the owning connection has gone
	// and that goroutine's end(reg) has returned. That includes a
	// registration adopt then refuses because the connection had already
	// gone. The other calls to end don't run it.
	onEnded func(reg *Registration)

	usage          *usageTracker
	work           *sshSessionWork
	server         *ssh.Server
	sessions       *localSessions
	authorities    *localAuthorityRegistry
	forwardHandler *streamlocalForwardHandler
	mux            sync.Mutex
	// stopped records a Shutdown that arrived before Serve. run.Group fires
	// its interrupts once, when the first actor returns, so an actor still
	// starting up misses its shutdown entirely and would then serve forever
	// with nobody left to stop it.
	stopped bool
	// ln is owned before Accept starts, so Shutdown also stops a Serve
	// which has not entered its accept loop yet.
	ln *closeOnceListener
}

// closeOnceListener makes listener cleanup idempotent and retains its result.
type closeOnceListener struct {
	net.Listener
	once sync.Once
	err  error
}

func (l *closeOnceListener) Close() error {
	l.once.Do(func() { l.err = l.Listener.Close() })
	return l.err
}

// localSessions tracks the registrations this process adopted, one per session
// ID: a host that reconnects registers the same ID again, possibly while its
// old connection lingers, so the ID alone can't say whose a resource is.
// It drives sessions_active_count, which counts IDs, so a takeover on this node
// leaves the count alone. Every registration's store entry is released when it
// ends, whether the host cancels its forward or its connection ends first; the
// store makes that conditional, so a replaced registration's cleanup leaves its
// successor's entry in place. Sessions visible in a shared store but
// registered on another node are never touched. It is not persisted; a crash
// loses the count along with the sessions.
type localSessions struct {
	work           *sshSessionWork
	gauge          metrics.Gauge
	sessionManager *SessionManager
	logger         *slog.Logger
	timing         leaseTiming

	mu   sync.Mutex
	regs map[string]*localRegistration // by session ID
}

// localRegistration is a registration this node adopted, and the host
// connection it was made on, which a takeover closes. reg is the handle
// its lease keeper last rebuilt, if the keeper rebuilt one; it changes only
// under localSessions' lock, while the slot is in the map. home is the
// registration's, minted when the slot was made; every handle the slot holds
// carries it.
type localRegistration struct {
	reg  *Registration
	home *localHome
	conn io.Closer
	// stopLease stops the lease keeper; nil when the store's entries don't
	// expire.
	stopLease context.CancelFunc
	// lost tells the lease keeper that the store's watch shows reg's entry
	// gone, or held by an older registration. It holds one report: a second
	// adds nothing the keeper isn't already acting on.
	lost chan struct{}
	// lostEpoch and lostIndex are the epoch and index attached to the latest
	// loss report, from a watch delivery or confirm's own registration,
	// which replace weighs against the handle a rebuild installs.
	lostEpoch, lostIndex uint64
}

func newLocalSessions(work *sshSessionWork, p provider.Provider, sessionManager *SessionManager, logger *slog.Logger) *localSessions {
	gauge := p.NewGauge("sessions_active_count")
	gauge.Set(0) // export the series from startup rather than from the first session
	return &localSessions{
		work:           work,
		gauge:          gauge,
		sessionManager: sessionManager,
		logger:         logger,
		timing:         defaultLeaseTiming,
		regs:           make(map[string]*localRegistration),
	}
}

// add adopts reg for conn, and returns the registration it replaced.
// ErrSuperseded: the one this node serves for the ID came from another
// connection, and reg's generation isn't higher; nothing changes.
//
// The store already ordered reg against the entry it replaced, but two
// registrations can commit in one order and adopt in the other, and the store
// takes any generation once the entry is gone. Checking again here, under the
// lock, means a delayed older registration can never evict a newer one, nor a
// second connection claim the same generation as the first.
//
// reg's lease keeper starts only once reg is accepted, so a refused
// registration is never renewed or rebuilt, and the one it replaced stops
// being kept at the moment it's replaced.
//
// reg gets a home of its own, from its localRef, and the home of the one it
// replaced is retired before anything else of that one is closed or released.
// A second registration of the same identity is a second home.
//
// A delegated registration comes with its home, and is added twice. First as
// a pending reservation, before the store has it: it holds the ID with no
// lease keeper, and nothing finds it. Then once the store has it, which only
// succeeds while its reservation still holds the ID; it then keeps the
// reservation's home, and replaces nothing. Each time, its obligation must
// still be in force: no fence set and none changed since it began.
func (l *localSessions) add(work *sshWorkRef, reg *Registration, conn io.Closer) (*localRegistration, error) {
	var observation registrationObservation
	defer func() { observation.emit() }()
	ttl := l.sessionManager.LeaseTTL()
	if w := reg.obligation; w != nil {
		w.owner.mu.Lock()
		defer w.owner.mu.Unlock()
		if w.epoch != w.owner.epoch || w.owner.refusedLocked() {
			return nil, ErrLeaseLost
		}
		w.fence = func(cause string) registrationObservation { return reg.home.retireUsage(cause) }
	}

	l.mu.Lock()
	cur, ok := l.regs[reg.ID()]
	if reg.home != nil && !reg.pending && (!ok || cur.home != reg.home || !cur.home.Held()) {
		l.mu.Unlock()
		return nil, ErrLeaseLost
	}
	if ok && cur.conn != conn && !mayRegister(reg.Session, cur.reg.Session) {
		l.mu.Unlock()
		return nil, supersededError(reg.Session, cur.reg.Session)
	}
	home := reg.home
	if home == nil {
		ref := reg.localRef
		if ref.Authority == "" {
			ref = RegistrationRef{Authority: AuthorityLocal, SessionID: reg.ID(), Generation: reg.Generation(), RoutingID: reg.ID(), HomeNode: reg.Session.NodeAddr}
		}
		for _, key := range reg.Session.HostPublicKeys {
			ref.RunPublicKeys = append(ref.RunPublicKeys, key.Marshal())
		}
		home = newLocalHome(ref)
	}
	reg.home = home
	lr := &localRegistration{reg: reg, home: home, conn: conn, lost: make(chan struct{}, 1)}
	var (
		keeper     *leaseKeeper
		keeperCtx  context.Context
		keeperWork *sshWorkRef
	)
	if ttl > 0 && !reg.pending {
		keeperWork = work.child()
		keeperCtx, lr.stopLease = context.WithCancel(l.work.keeperContext)
		keeper = &leaseKeeper{
			sm:     l.sessionManager,
			ttl:    ttl,
			timing: l.timing,
			// The home goes before the connection, so nothing that finds it
			// held outlives the close.
			closeConn: func() {
				l.fence(reg, "lease_lost")
				_ = conn.Close()
			},
			replace: l.replace,
			lost:    lr.lost,
			logger:  l.logger.With("session-id", reg.ID(), "generation", reg.Generation()),
		}
	}
	if ok && cur.home != home {
		observation = cur.home.retireUsage("superseded")
	}
	l.regs[reg.ID()] = lr
	if !ok {
		l.gauge.Add(1)
	} else if cur.stopLease != nil {
		cur.stopLease()
	}
	l.mu.Unlock()

	if keeper != nil {
		go func() { defer keeperWork.done(); keeper.run(keeperWork, keeperCtx, reg) }()
	}
	if !ok || cur.home == home {
		return nil, nil
	}
	return cur, nil
}

// replace makes next, a rebuilt handle, the one this node serves for its
// registration, and reports whether it did. It doesn't once that registration
// has ended or been replaced: the rebuild then belongs to no one, and the
// keeper releases it. A rebuild of another home's registration, however
// identical, is one that has ended. Only the handle changes; the slot, its
// home and all else it holds stay as they are.
//
// A loss reported until now was judged against the handle next replaces,
// since reconcile reads the handle and reports under the same lock. It is
// discarded when the delivery that last reported it is from next's epoch and
// no later than next's write: that delivery showed the entry from before the
// rebuild, which the rebuild has answered. A later delivery can show a delete
// that landed between the rebuild's commit and now, and one from another epoch
// doesn't order against next's write, so either report is kept, at the cost of
// at most one more rebuild. Discarding it could leave the loss unanswered until
// the next renewal, since the store need not change again to report it anew.
func (l *localSessions) replace(next *Registration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cur, ok := l.regs[next.ID()]
	if !ok || !cur.reg.Same(next) || (next.home != nil && cur.home != next.home) {
		return false
	}
	next.home = cur.home
	cur.reg = next
	if cur.lostEpoch == next.epoch && cur.lostIndex <= next.index {
		select {
		case <-cur.lost:
		default:
		}
	}
	return true
}

// reconcile checks the registrations this node serves against entries, the
// store's view of every session as of index in epoch, which a watch delivers.
// For each one:
//   - an entry of its own identity: nothing to do;
//   - another registration's entry with a generation at least its own, held
//     by another lease: it is superseded. Its slot, count and lease keeper go,
//     its connection is closed so its guests go with it, and the handle its
//     slot held is released;
//   - no entry, an older registration's, or anything its own lease holds (see
//     heldByOwnLease): its lease keeper is told of the loss, and re-asserts
//     it.
//
// A registration whose write the view predates is skipped; the next delivery
// includes it. Indexes order only within an epoch, so a registration from an
// earlier epoch is reconciled whatever its index. When the index dropped while
// the registration's own write was in flight, the view can predate that write,
// and then tells its keeper of a loss that wasn't, which costs one rebuild.
//
// It runs on the watch's goroutine, so it makes no store calls, and the
// releases and closes it causes happen after the lock is let go.
func (l *localSessions) reconcile(work *sshWorkRef, epoch, index uint64, entries map[string]StoreEntry) {
	type superseded struct {
		conn        io.Closer
		reg         *Registration
		by          *Session
		observation registrationObservation
	}
	var ended []superseded
	l.mu.Lock()
	for id, lr := range l.regs {
		reg := lr.reg
		if reg.epoch == epoch && reg.index > index {
			continue
		}
		cur, ok := entries[id]
		switch {
		case ok && sameIdentity(cur.Session, reg.Session):
		case ok && !heldByOwnLease(cur, reg) && cur.Session.Generation >= reg.Generation():
			observation := l.removeLocked(id, lr, "superseded")
			ended = append(ended, superseded{lr.conn, reg, cur.Session, observation})
		default:
			reportLossLocked(lr, epoch, index)
		}
	}
	l.mu.Unlock()

	for _, s := range ended {
		s.observation.emit()
		l.logger.Warn("closing a superseded registration's connection",
			"session-id", s.reg.ID(), "generation", s.reg.Generation(),
			"by-generation", s.by.Generation, "by-node", s.by.NodeAddr)
		l.retire(work, s.conn, s.reg)
	}
}

// observe is the watch callback. Cache delivery may continue until store Close,
// but after sealing it cannot start another daemon retirement or rebuild.
func (l *localSessions) observe(epoch, index uint64, entries map[string]StoreEntry) {
	work, ok := l.work.enter()
	if !ok {
		return
	}
	defer work.done()
	l.reconcile(work, epoch, index, entries)
}

// confirm checks reg, which add has just accepted, against the store's view
// of its entry. If that shows another registration with a generation at least
// reg's, held by another lease, reg is superseded: it ends as reconcile would
// end it, and confirm returns an error wrapping ErrSuperseded. If it shows no
// entry, or another value in the key reg's own lease holds, reg stays adopted
// and its keeper is told of the loss, as reconcile would tell it. The delivery
// showing any of these can be processed before add, when there is no slot yet
// for reconcile to find; the store's view is updated before reconcile runs, so
// checking it after add covers that order. A lookup that fails otherwise says
// nothing of the entry, and leaves reg adopted with nothing reported: the next
// delivery, or its keeper's next renewal, still finds it out.
func (l *localSessions) confirm(work *sshWorkRef, reg *Registration) error {
	cur, err := l.sessionManager.GetEntry(reg.ID())
	// The store's answer that the entry is absent, however it is wrapped: a
	// Consul read that retried reports it after its earlier attempts' errors.
	var missing *ErrSessionNotFound
	absent := errors.As(err, &missing)
	if !absent && (err != nil || sameIdentity(cur.Session, reg.Session)) {
		return nil
	}
	if absent || heldByOwnLease(cur, reg) {
		// The view is no earlier than reg's own write, and a rebuild that
		// answers it writes later still.
		l.mu.Lock()
		if lr, ok := l.regs[reg.ID()]; ok && lr.reg.Same(reg) && lr.home == reg.home {
			reportLossLocked(lr, reg.epoch, reg.index)
		}
		l.mu.Unlock()
		return nil
	}
	if cur.Session.Generation < reg.Generation() {
		return nil
	}
	l.mu.Lock()
	lr, ok := l.regs[reg.ID()]
	var handle *Registration
	var observation registrationObservation
	if ok && lr.reg.Same(reg) && lr.home == reg.home {
		handle = lr.reg
		observation = l.removeLocked(reg.ID(), lr, "superseded")
	}
	l.mu.Unlock()
	observation.emit()
	// Otherwise reconcile, or a takeover on this node, has already ended it.
	if handle != nil {
		l.retire(work, lr.conn, handle)
	}
	return supersededError(reg.Session, cur.Session)
}

// heldByOwnLease reports whether e's key is held by reg's own lease. Every
// registration moves the lock to its own lease, and a plain write keeps the
// lock, so such a key is still reg's entry, whatever was written into it.
// reg.lease is "" without leases, and so is an unlocked entry's.
func heldByOwnLease(e StoreEntry, reg *Registration) bool {
	return reg.lease != "" && e.Lease == reg.lease
}

// reportLossLocked tells lr's keeper that its entry is lost, as the store's
// view at index in epoch showed. The caller holds l.mu.
func reportLossLocked(lr *localRegistration, epoch, index uint64) {
	lr.lostEpoch, lr.lostIndex = epoch, index
	select {
	case lr.lost <- struct{}{}:
	default:
	}
}

// removeLocked drops lr, the slot for id, which has ended or a newer
// registration has superseded: it retires its home and stops its keeper. The
// caller holds l.mu, and closes the slot's connection and releases its
// handles once it has let go, so both come after the home is retired.
func (l *localSessions) removeLocked(id string, lr *localRegistration, cause string) registrationObservation {
	observation := lr.home.retireUsage(cause)
	delete(l.regs, id)
	l.gauge.Add(-1)
	if lr.stopLease != nil {
		lr.stopLease()
	}
	return observation
}

// fence retires reg's home, and stops its keeper, before a listener close, a
// connection close or a store call that could block. It leaves the slot for
// end, which releases a lease the keeper rebuilt along with reg's own.
func (l *localSessions) fence(reg *Registration, causes ...string) {
	l.fenceUsage(reg, causes...).emit()
}

// fenceUsage keeps the fence and lease stop atomic under the session lock,
// while a caller holding an outer listener lock can defer measurement emission.
func (l *localSessions) fenceUsage(reg *Registration, causes ...string) registrationObservation {
	l.mu.Lock()
	defer l.mu.Unlock()
	var observation registrationObservation
	if cur, ok := l.regs[reg.ID()]; ok && cur.home == reg.home {
		observation = cur.home.retireUsage(causes...)
		if cur.stopLease != nil {
			cur.stopLease()
		}
	}
	return observation
}

// discardPending drops reg's pending reservation, if it still holds the ID,
// retiring its home. There is no store entry to release: the reservation
// never had one.
func (l *localSessions) discardPending(reg *Registration) {
	var observation registrationObservation
	defer func() { observation.emit() }()
	l.mu.Lock()
	defer l.mu.Unlock()
	if cur, ok := l.regs[reg.ID()]; ok && cur.reg.pending && cur.home == reg.home {
		observation = l.removeLocked(reg.ID(), cur, "host_disconnect")
	}
}

// retire closes a superseded registration's connection, and releases reg, the
// handle its slot last held, in the background. The connection's own cleanup
// ends the handle it was adopted with and finds no slot, so a lease the keeper
// rebuilt would otherwise last until it expired. The release is conditional,
// and leaves the successor's entry alone.
func (l *localSessions) retire(work *sshWorkRef, conn io.Closer, reg *Registration) {
	child := work.child()
	go func() {
		defer child.done()
		ctx, cancel := context.WithTimeout(context.Background(), DefaultConsulTimeout)
		defer cancel()
		if err := l.sessionManager.Release(ctx, reg); err != nil {
			l.logger.Error("error releasing a superseded registration", "error", err, "session-id", reg.ID(), "lease", reg.lease)
		}
	}()
	_ = conn.Close()
}

// active reports whether reg is the registration this node serves for its ID:
// adopted, not pending, not ended, not fenced, and not replaced.
func (l *localSessions) active(reg *Registration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cur, ok := l.regs[reg.ID()]
	return ok && !cur.reg.pending && cur.home.Held() && cur.home == reg.home && cur.reg.Same(reg)
}

// end releases reg's store entry, and its slot, count and lease keeper while
// reg is still the one this node serves. It releases every time, because a
// replaced registration still holds a lease of its own; the store leaves an
// entry reg no longer holds alone. The count is released even if the store
// release fails: the host is gone either way.
//
// Every path that ends a registration holds the handle it was adopted with,
// but a rebuild stores the registration under a new lease that only the slot
// knows. So ending the one this node serves releases the slot's handle, and
// reg's too if its lease differs; otherwise a rebuilt entry would outlive its
// host until the lease expired. A slot of another home is another
// registration's, however identical, and is left alone.
func (l *localSessions) end(reg *Registration) {
	release := []*Registration{reg}
	var observation registrationObservation
	l.mu.Lock()
	if cur, ok := l.regs[reg.ID()]; ok && cur.reg.Same(reg) && cur.home == reg.home {
		// The keeper is stopped before the release below, so it can't take
		// that release for a lost lease and rebuild the entry, and the home
		// is retired before it.
		observation = l.removeLocked(reg.ID(), cur, "host_disconnect")
		release = []*Registration{cur.reg}
		if cur.reg.lease != reg.lease {
			release = append(release, reg)
		}
	}
	// Release before touching the store: a Consul call can be slow, and
	// holding the lock across it would stall unrelated session creation.
	l.mu.Unlock()
	observation.emit()

	for _, r := range release {
		ctx, cancel := context.WithTimeout(context.Background(), DefaultConsulTimeout)
		if err := l.sessionManager.Release(ctx, r); err != nil {
			l.logger.Error("error deleting session", "error", err, "session-id", r.ID())
		}
		cancel()
	}
}

// contextKeyOwnedSessions holds, per SSH connection, the registrations made on
// that connection, by session ID. Forward and cancel requests act only on the
// requesting connection's own registration, never on another connection's
// registration of the same ID.
type contextKeyOwnedSessions struct{}

func ownSession(ctx ssh.Context, reg *Registration) {
	ctx.Lock()
	defer ctx.Unlock()
	owned, _ := ctx.Value(contextKeyOwnedSessions{}).(map[string]*Registration)
	if owned == nil {
		owned = make(map[string]*Registration)
		ctx.SetValue(contextKeyOwnedSessions{}, owned)
	}
	owned[reg.ID()] = reg
}

// ownedRegistration returns the registration of sessionID made on this
// connection, or nil if there is none.
func ownedRegistration(ctx ssh.Context, sessionID string) *Registration {
	ctx.Lock()
	defer ctx.Unlock()
	owned, _ := ctx.Value(contextKeyOwnedSessions{}).(map[string]*Registration)
	return owned[sessionID]
}

// madeLocalRegistration reports whether a local registration was made on
// this connection.
func madeLocalRegistration(ctx ssh.Context) bool {
	ctx.Lock()
	defer ctx.Unlock()
	owned, _ := ctx.Value(contextKeyOwnedSessions{}).(map[string]*Registration)
	for _, reg := range owned {
		if reg.obligation == nil {
			return true
		}
	}
	return false
}

func (s *sshd) Shutdown() error {
	s.mux.Lock()
	s.stopped = true
	if s.work == nil {
		s.work = newSSHSessionWork()
	}
	work, ln := s.work, s.ln
	s.mux.Unlock()
	s.usage.stop()
	return work.stop(ln)
}

func (s *sshd) Serve(ln net.Listener) error {
	var signers []ssh.Signer
	for _, signer := range s.HostSigners {
		signers = append(signers, signer)
	}

	once := &closeOnceListener{Listener: ln}
	s.mux.Lock()
	if s.work == nil {
		s.work = newSSHSessionWork()
	}
	if s.stopped {
		s.mux.Unlock()
		_ = once.Close()
		return ErrListnerClosed
	}
	work := s.work
	acceptWork, _ := work.enter()
	sessions := newLocalSessions(work, s.MetricsProvider, s.SessionManager, s.Logger)
	sh := newStreamlocalForwardHandler(work, s.SessionManager, s.SessionDialListener, sessions,
		s.Logger.With("com", "stream-local-handler"))
	s.sessions = sessions
	s.authorities = &localAuthorityRegistry{sessions: sessions}
	s.forwardHandler = sh
	sh.usage = s.usage
	s.ln = once
	s.server = &ssh.Server{
		HostSigners: signers,
		Handler: func(s ssh.Session) {
			_ = s.Exit(1) // disable ssh login
		},
		// A client that leaves mid-handshake, as a host or guest whose own
		// connection dropped does, closes it under the sshd, during
		// authentication too. That is the client's, so it is a warning. Any
		// other failure stays an error, a refusal among them: the relay's own
		// proxy is refused when the sshd doesn't trust its certificate.
		ConnectionFailedCallback: func(conn net.Conn, err error) {
			level := slog.LevelError
			if isExpectedShutdownError(err) || leftBeforeAuthenticating(err) {
				level = slog.LevelWarn
			}
			s.Logger.Log(context.Background(), level, "connection failed", "error", err)
		},
		// Before the handshake, so that every byte the SSH transport reads, the
		// handshake's too, is recorded for the pings to judge the host by.
		ConnCallback: func(ctx ssh.Context, conn net.Conn) net.Conn {
			activity := liveness.NewConn(conn)
			ctx.Lock()
			ctx.SetValue(contextKeyActivity{}, activity)
			ctx.Unlock()
			return activity
		},
		ServerConfigCallback: func(ctx ssh.Context) *gossh.ServerConfig {
			config := &gossh.ServerConfig{
				ServerVersion: version.ServerSSHVersion(),
			}
			return config
		},
		ReversePortForwardingCallback: ssh.ReversePortForwardingCallback(func(ctx ssh.Context, host string, port uint32) (granted bool) {
			s.Logger.Info("attempt to bind", "tunnel-host", host, "tunnel-port", port)
			return true
		}),
		PublicKeyHandler: s.handlePublicKey,
		ChannelHandlers:  make(map[string]ssh.ChannelHandler), // disallow channel requests, e.g. shell
		RequestHandlers: map[string]ssh.RequestHandler{
			streamlocalForwardChannelType:         sh.Handler,
			cancelStreamlocalForwardChannelType:   sh.Handler,
			upterm.ServerCreateSessionRequestType: s.createSessionHandler,
		},
	}
	if s.Authority != nil {
		s.server.RequestHandlers[upterm.ServerDelegatedControlRequestType] = s.delegatedControlHandler
	}
	srv := s.server
	s.mux.Unlock()

	// Observe can deliver independently of accepted SSH peers. Its callback
	// must participate in the same admission cutoff as request handlers.
	s.SessionManager.Observe(sessions.observe)
	err := work.serveSSH(acceptWork, srv, once)
	stopErr := s.Shutdown()
	return errors.Join(err, stopErr)
}

// handlePublicKey admits a peer on the internal node door. Everything that
// reaches it was minted by a proxy in this cluster, so an unrecognized
// authority is refused outright rather than falling back to the offered key:
// this door has no authorized-key check of its own to catch it.
func (s *sshd) handlePublicKey(ctx ssh.Context, key ssh.PublicKey) bool {
	checker := UserCertChecker{IsUserAuthority: s.isOwnAuthority}
	auth, _, err := checker.Authenticate(ctx.User(), key)
	if err != nil {
		s.Logger.Error("error parsing auth request from cert", "error", err)
		return false
	}

	// The proxy minted the host's own SSH session ID into the certificate. It
	// is the one value both ends of that connection share, and so what a
	// session proof is bound to. The request it minted alongside records where
	// the host came from.
	if cert, ok := key.(*gossh.Certificate); ok {
		ctx.Lock()
		ctx.SetValue(contextKeyDownstreamSessionID{}, []byte(cert.KeyId))
		ctx.SetValue(contextKeyHostOrigin{}, originFromAuth(auth))
		ctx.Unlock()
	}

	return true
}

// contextKeyDownstreamSessionID holds the SSH session ID of the host's
// connection to the proxy, which this connection carries.
type contextKeyDownstreamSessionID struct{}

// sessionIdentity returns the session ID and generation req registers. A
// request without a proof is an old host's, and gets a random ID as it always
// has. One with a proof gets the ID derived from its host key, but only if the
// proof verifies over the host's own connection, so neither the ID nor a proof
// captured elsewhere is enough to claim it.
func (s *sshd) sessionIdentity(ctx ssh.Context, req *CreateSessionRequest) (id string, generation uint64, err error) {
	if len(req.HostKeyProof) == 0 {
		return utils.GenerateSessionID(), 0, nil
	}
	// The ID derives from one key, and the proxy accepts the host's end of a
	// guest's connection by these keys: a second key would be one whose holder
	// proved nothing.
	if n := len(req.HostPublicKeys); n != 1 {
		return "", 0, fmt.Errorf("a proof needs exactly one host key, got %d", n)
	}
	key, _, _, _, err := gossh.ParseAuthorizedKey(req.HostPublicKeys[0])
	if err != nil {
		return "", 0, fmt.Errorf("parsing host key: %w", err)
	}
	ctx.Lock()
	sshSessionID, _ := ctx.Value(contextKeyDownstreamSessionID{}).([]byte)
	ctx.Unlock()
	if len(sshSessionID) == 0 {
		return "", 0, errors.New("no host SSH session ID to verify the proof over")
	}
	if err := registration.Verify(key, sshSessionID, req.SessionSecret, req.Generation, req.HostKeyProof); err != nil {
		return "", 0, err
	}
	return registration.ID(key, req.SessionSecret), req.Generation, nil
}

// isOwnAuthority reports whether key is one of this relay's signing keys.
func (s *sshd) isOwnAuthority(key gossh.PublicKey) bool {
	return signerAuthority(s.Signers, key)
}

// adopt makes reg the registration this node serves for its ID, over conn. It
// reports false with a registration.Superseded reply when another connection's
// registration of the same or a newer generation holds the ID here, or the
// store already shows another registration with such a generation (conn is
// then closed too), and false with no reply when conn closed while
// registering. A capable registration that is kept also has conn pinged.
func (s *sshd) adopt(work *sshWorkRef, ctx ssh.Context, reg *Registration, conn *gossh.ServerConn) (ok bool, refusal []byte) {
	prev, err := s.sessions.add(work, reg, conn)
	if err != nil {
		// The store took reg, but the registration adopted here first outranks
		// it. The release is conditional, so it can't touch that one's entry.
		s.Logger.Warn("refused a superseded registration", "error", err, "session-id", reg.ID())
		rctx, cancel := context.WithTimeout(context.Background(), DefaultConsulTimeout)
		defer cancel()
		if err := s.SessionManager.Release(rctx, reg); err != nil {
			s.Logger.Error("error deleting session", "error", err, "session-id", reg.ID())
		}
		return false, []byte(registration.Superseded)
	}
	s.retirePrevious(work, prev, conn, reg)
	if s.beforeConfirm != nil {
		s.beforeConfirm(reg)
	}
	// Another node's newer registration may have reached this node's view of
	// the store before reg had a slot here to reconcile.
	if err := s.sessions.confirm(work, reg); err != nil {
		s.Logger.Warn("refused a registration the store already shows superseded", "error", err, "session-id", reg.ID())
		return false, []byte(registration.Superseded)
	}

	ownSession(ctx, reg)
	// The tunnel handler ends the registration when the host cancels its
	// forward. A host that disconnects before forwarding never reaches that
	// path, so also end it when the owning connection does.
	child := work.child()
	go func() {
		defer child.done()
		<-ctx.Done()
		s.sessions.end(reg)
		if s.onEnded != nil {
			s.onEnded(reg)
		}
	}()

	// The host may have gone while the store call ran. Its registration would
	// then hold the ID for no one, so end it before replying.
	if ctx.Err() != nil {
		s.sessions.end(reg)
		return false, nil
	}
	s.usage.adopt(reg.home, time.Now())
	// Only a capable host's connection is pinged: it redials when the ping
	// closes the connection, and a legacy host can't, so closing its
	// connection would end its session for good.
	if reg.Capable() {
		s.pingOnce(ctx, reg.ID(), conn)
	}
	return true, nil
}

// retirePrevious closes what prev, the registration reg replaced, held on this
// node, if it came over another connection. add has already retired its home.
func (s *sshd) retirePrevious(work *sshWorkRef, prev *localRegistration, conn *gossh.ServerConn, reg *Registration) {
	if prev != nil && prev.conn != conn {
		// A takeover on this node. The old listener goes first, so the new
		// registration can bind the session socket's name, and then the old
		// host connection, so its guests go with it. Neither waits on the
		// store: evict ends prev.reg in the background, so a slow release
		// holds up neither the old connection's close nor the reply that
		// tells the host its new registration is in.
		s.forwardHandler.evict(work, prev.reg)
		_ = prev.conn.Close()
		// A lease the old registration's keeper rebuilt is known only to its
		// slot. The old connection's cleanup releases the handle it was adopted
		// with, and evict ends prev.reg only if it had bound a listener, so
		// release it here. It holds nothing now the new registration holds the
		// entry, and a store with no leases has nothing to release.
		if prev.reg.lease != "" && prev.reg.lease != reg.lease {
			child := work.child()
			go func() { defer child.done(); s.releaseReplaced(prev.reg) }()
		}
	}
}

// contextKeyActivity holds the connection's *liveness.Conn, which records when
// bytes last arrived on it.
type contextKeyActivity struct{}

// contextKeyPinged marks a connection that is already being pinged.
type contextKeyPinged struct{}

// pingOnce starts pinging conn, once however many registrations it makes.
//
// The host's silence is that of the proxy's own connection from the host when
// this node's proxy has recorded one, and that of conn otherwise. conn runs from
// the proxy to this sshd, and the proxy writes to it on its own account (see
// hostActivity), so its reads would keep a host that has gone silent looking
// alive for as long as its guests keep trying. With no entry, conn is the host's
// own connection: a WebSocket-only relay hands the host straight to this sshd.
// The entry is taken once, here: it is the proxy's connection from this host for
// as long as the host is connected, so there is nothing to look up again.
func (s *sshd) pingOnce(ctx ssh.Context, sessionID string, conn *gossh.ServerConn) {
	ctx.Lock()
	pinged, _ := ctx.Value(contextKeyPinged{}).(bool)
	nodeConn, _ := ctx.Value(contextKeyActivity{}).(*liveness.Conn)
	downstreamSessionID, _ := ctx.Value(contextKeyDownstreamSessionID{}).([]byte)
	activity, source := s.hostActivity.lookup(downstreamSessionID), "host-facing"
	if activity == nil {
		activity, source = nodeConn, "node"
	}
	if !pinged && activity != nil {
		ctx.SetValue(contextKeyPinged{}, true)
	}
	ctx.Unlock()
	if pinged {
		return
	}
	// Pinging with a clock that never advances would close every capable host
	// at the end of its first silence, so a connection nothing records the
	// reads of is left alone. Serve wraps every connection, so this is a bug.
	if activity == nil {
		s.Logger.Error("not pinging a host connection that has no record of its reads", "session-id", sessionID)
		return
	}
	logger := s.Logger.With("session-id", sessionID)
	logger.Debug("judging a host's silence by the reads of a connection", "connection", source)
	go pingHost(ctx, conn, activity.LastRead, s.liveness, logger)
}

// releaseReplaced releases a registration a takeover on this node replaced.
// The store releases only an entry reg still holds, so the new registration's
// is left alone.
func (s *sshd) releaseReplaced(reg *Registration) {
	ctx, cancel := context.WithTimeout(context.Background(), DefaultConsulTimeout)
	defer cancel()
	if err := s.SessionManager.Release(ctx, reg); err != nil {
		s.Logger.Error("error releasing a replaced registration", "error", err, "session-id", reg.ID(), "lease", reg.lease)
	}
}

func (s *sshd) createSessionHandler(ctx ssh.Context, srv *ssh.Server, req *gossh.Request) (bool, []byte) {
	work, ok := s.work.enter()
	if !ok {
		return false, nil
	}
	defer work.done()
	return s.handleCreateSession(work, ctx, srv, req)
}

func (s *sshd) handleCreateSession(work *sshWorkRef, ctx ssh.Context, srv *ssh.Server, req *gossh.Request) (bool, []byte) {
	conn := ctx.Value(ssh.ContextKeyConn).(*gossh.ServerConn)
	// A host from a denied source is refused before anything is stored, and
	// told nothing. A host without a certified source isn't refused, and nor is
	// one this node's WebSocket bridge carried: the source its certificate
	// records is the bridge's loopback address, and its client's address was
	// checked at the upgrade. Only this node's SSH proxy records that, on the
	// bridge, in a certificate signed with this node's key.
	if s.deny.any() {
		ctx.Lock()
		origin, _ := ctx.Value(contextKeyHostOrigin{}).(GuestOrigin)
		ctx.Unlock()
		bridged := origin.Ingress == Ingress_INGRESS_WEBSOCKET && origin.NodeAddr == s.NodeAddr
		if ip, err := netip.ParseAddr(origin.Source); err == nil && !bridged && ipDenied(s.deny.prefixes, s.deny.filter, ip.Unmap()) {
			return false, nil
		}
	}

	var sessReq CreateSessionRequest
	if err := proto.Unmarshal(req.Payload, &sessReq); err != nil {
		return false, []byte(err.Error())
	}

	// A delegated registration is never registered as a local one, however
	// it is refused.
	if sessReq.DelegatedSession != nil {
		return s.createDelegatedSession(work, ctx, conn, len(req.Payload), &sessReq)
	}

	sessionID, generation, err := s.sessionIdentity(ctx, &sessReq)
	if err != nil {
		s.Logger.Warn("refused a session proof", "error", err, "node", s.NodeAddr)
		return false, []byte(registration.RefusedProof + ": " + err.Error())
	}

	sessResp, refusal := s.register(work, ctx, conn, &sessReq, sessionID, generation, nil, nil)
	if sessResp == nil {
		return false, refusal
	}
	if host := delegatedHostOf(ctx); host != nil {
		host.registeredLocally()
	}

	b, err := proto.Marshal(sessResp)
	if err != nil {
		return false, []byte(err.Error())
	}

	return true, b
}

// register stores and adopts sessReq's session under sessionID, publishing
// its route, and returns the reply to send. A nil reply is a refusal: refusal
// is its body, registration.Superseded when a newer registration holds the
// ID, and nil when the host's connection closed while registering.
//
// A delegated registration comes with the reference its home is to have, and
// its obligation. Its home is reserved for the ID before the store call, so a
// fence or drain that comes while the store is called retires it.
func (s *sshd) register(work *sshWorkRef, ctx ssh.Context, conn *gossh.ServerConn, sessReq *CreateSessionRequest, sessionID string, generation uint64, delegatedRef *RegistrationRef, obligation *delegatedObligation) (*CreateSessionResponse, []byte) {
	// Store complete session data for routing and session management
	session := NewSession(
		sessionID,
		s.NodeAddr,
		sessReq.HostUser,
		sessReq.HostPublicKeys,
		sessReq.ClientAuthorizedKeys,
	)
	session.Generation = generation

	// Every record this node writes names its authority.
	var pending *Registration
	if delegatedRef != nil {
		session.AuthorityHint = AuthorityDelegated
		pending = &Registration{Session: session, home: newLocalHome(*delegatedRef), pending: true, obligation: obligation}
		prev, err := s.sessions.add(work, pending, conn)
		if err != nil {
			return nil, []byte(registration.Superseded)
		}
		s.retirePrevious(work, prev, conn, pending)
		stop := context.AfterFunc(ctx, func() { s.sessions.discardPending(pending) })
		defer stop()
		defer s.sessions.discardPending(pending)
		if ctx.Err() != nil {
			return nil, nil
		}
	} else {
		session.AuthorityHint = AuthorityLocal
	}

	reg, sshUser, err := s.SessionManager.Register(context.Background(), session)
	if errors.Is(err, ErrSuperseded) {
		s.Logger.Warn("refused a superseded registration", "error", err, "session-id", sessionID)
		return nil, []byte(registration.Superseded)
	}
	if err != nil {
		s.Logger.Error("failed to create session",
			"error", err,
			"session", sessionID,
			"node", s.NodeAddr,
		)
		return nil, []byte(fmt.Sprintf("failed to create session: %v", err))
	}
	if pending != nil {
		reg.home = pending.home
		reg.obligation = pending.obligation
	} else {
		ctx.Lock()
		registrationID, _ := ctx.Value(contextKeyDownstreamSessionID{}).([]byte)
		ctx.Unlock()
		reg.localRef = RegistrationRef{Authority: AuthorityLocal, SessionID: sessionID, Generation: generation, RoutingID: sessionID,
			RegistrationID: registrationID, HomeNode: s.NodeAddr, HomeNodeID: s.NodeID, HomeBootID: s.BootID}
	}
	if s.onRegistered != nil {
		s.onRegistered(ctx, reg)
	}
	if ok, refusal := s.adopt(work, ctx, reg, conn); !ok {
		return nil, refusal
	}

	return &CreateSessionResponse{
		SessionID:        sessionID,
		NodeAddr:         s.NodeAddr,
		SshUser:          sshUser,
		SessionKeyRedial: !s.HostGateEnabled,
	}, nil
}

// leftBeforeAuthenticating reports whether err is a client that left during
// authentication without offering anything the sshd refused. x/crypto reports
// a client whose connection ends mid-authentication as a ServerAuthError of
// what each of its attempts failed with, and an attempt that offers nothing
// fails with ErrNoAuth; a refused key fails with the refusal instead.
func leftBeforeAuthenticating(err error) bool {
	var auth *gossh.ServerAuthError
	if !errors.As(err, &auth) {
		return false
	}
	for _, e := range auth.Errors {
		if !errors.Is(e, gossh.ErrNoAuth) {
			return false
		}
	}
	return true
}
