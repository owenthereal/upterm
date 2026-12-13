// Adapted from github.com/cmoog/sshproxy/reverseproxy.go.
//
// MIT License
//
// Copyright (c) 2021 Charles Moog
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package server

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"github.com/go-kit/kit/metrics"
	"github.com/go-kit/kit/metrics/provider"
	"golang.org/x/crypto/ssh"
)

// sshPeer keeps the raw request and channel streams returned by NewServerConn
// or NewClientConn. Wrapping these in ssh.Client would consume global requests
// and reject unregistered channel types before the forwarder could see them.
type sshPeer struct {
	conn     ssh.Conn
	channels <-chan ssh.NewChannel
	requests <-chan *ssh.Request
}

// An ordinary peer disconnect gets a bounded opportunity to deliver data
// already buffered by SSH. A consumer stalled beyond this grace can lose the
// remaining bytes. This deadline does not apply to live transports or EOF;
// explicit cancellation, shutdown and queue overflow always interrupt it.
const sshForwardDrainTimeout = 5 * time.Second

// A stalled channel whose source has closed is bounded, but how far the bound
// may escalate depends on whose connection it is.
type sshAbortScope int

const (
	// abortChannel closes the stalled channel and stops there. This is the
	// scope for a host connection, whose transport carries the reverse tunnel
	// every guest's traffic rides: tearing it down over one stalled channel
	// would end the session for everyone attached.
	abortChannel sshAbortScope = iota

	// abortConnection may additionally cancel the forwarder, closing both
	// transports. This is the scope for a guest connection, which is that one
	// guest's: forwardSSH runs per accepted downstream connection with its own
	// dialed upstream, so cancelling ends that guest and nothing else.
	//
	// Nothing else, but not nothing: it ends every channel on that connection,
	// not just the stalled one, and ends them abruptly. The escalation fires
	// while both transports are still live, so closedPeer stays -1 above and
	// forwardSSH skips its drain loop entirely — the other channels lose
	// whatever SSH had buffered for them, with no grace at all. Weigh that
	// against sshForwardChannelDrainTimeout before shortening it.
	abortConnection
)

const (
	// sshForwardChannelDrainTimeout bounds how long a direction whose source
	// has closed may stay blocked writing to a destination that has stopped
	// reading, on a connection that is otherwise live. It carries the same
	// trade-off as sshForwardDrainTimeout: a consumer stalled beyond the grace
	// can lose bytes it had not yet received.
	//
	// The two are equal by coincidence of judgement, not by design, and nothing
	// should be read into the match. They never apply at once —
	// abortStalledDirection stands down as soon as the connection starts
	// draining — and that separation is deliberate: when both were armed on one
	// stall, which fired first decided which error the shutdown reported.
	//
	// It bounds total drain time, not lack of progress: a destination draining
	// steadily but slowly is treated exactly like one that stopped, because the
	// copy below is a plain io.Copy and reports nothing until it finishes. So
	// this is also the deadline by which a merely slow consumer is declared
	// stalled — five seconds of real drain is the budget, not five seconds of
	// silence.
	sshForwardChannelDrainTimeout = 5 * time.Second

	// sshForwardChannelAbortGrace is how long the CLOSE sent after that has to
	// take effect. A peer that is reading its socket at all answers a CLOSE in
	// microseconds; one that does not is not reading the socket either, and
	// only transport teardown can release the write.
	//
	// What follows the grace is the expensive step, and only on a guest
	// connection: abortConnection cancels the forwarder, which takes down every
	// other channel on that connection without draining any of them. The grace
	// is short because a peer that has not answered by now will not, not
	// because the next step is cheap.
	sshForwardChannelAbortGrace = time.Second
)

var errSSHChannelDrainStalled = errors.New("ssh: channel drain stalled after source close")

// forwardSSH owns both authenticated connections and joins all workers before
// returning. Ordinary transport completion first drains received channel data,
// answers to channel opens and request tails toward the surviving peer, and
// the reply to a global request the surviving peer sent the one that left;
// forced cancellation closes both transports immediately to release blocked
// opens, requests and writes. rewrite, which may be nil, words the upstream's
// rejections of the downstream's opens as the downstream is sent them.
func forwardSSH(ctx context.Context, downstream, upstream sshPeer, scope sshAbortScope, aborts metrics.Counter, rewrite rejectionRewrite) error {
	return forwardSSHWithin(ctx, downstream, upstream, scope, aborts, rewrite, nil)
}

// forwardPolicy narrows what a downstream may ask of its upstream: the
// channels it may open, and the requests it may make, globally and on each
// channel it opened. Whatever it refuses is refused in its turn, so replies
// keep their order. A downstream held to one is opened no channel by the
// upstream either.
type forwardPolicy interface {
	OpenChannel(channelType string) bool
	// Request reports whether r may go on: made on a channel of channelType,
	// or globally when channelType is "".
	Request(channelType string, r *ssh.Request) bool
}

// errNotPermitted is the rejection of a channel a forwardPolicy refuses.
const errNotPermitted = "not permitted on this connection"

// forwardSSHWithin is forwardSSH holding the downstream to policy, which may
// be nil for none.
func forwardSSHWithin(ctx context.Context, downstream, upstream sshPeer, scope sshAbortScope, aborts metrics.Counter, rewrite rejectionRewrite, policy forwardPolicy) error {
	return forwardSSHMeasured(ctx, downstream, upstream, scope, aborts, rewrite, policy, nil)
}

// forwardSSHMeasured finishes guest accounting only after every forwarding
// worker, including ordinary and extended-data writers, has settled.
func forwardSSHMeasured(ctx context.Context, downstream, upstream sshPeer, scope sshAbortScope, aborts metrics.Counter, rewrite rejectionRewrite, policy forwardPolicy, guest *guestUsage) error {
	defer func() { guest.exit(time.Now()) }()
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	draining := make(chan struct{})
	forwarder := sshForwarder{
		ctx:          ctx,
		cancel:       cancel,
		scope:        scope,
		draining:     draining,
		aborts:       aborts,
		drainTimeout: sshForwardChannelDrainTimeout,
		guest:        guest,
		abortGrace:   sshForwardChannelAbortGrace,
	}
	var workers sync.WaitGroup
	type peerExit struct {
		index int
		err   error
	}
	exited := make(chan peerExit, 2)
	channelsDone := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	opensDone := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	requestsDone := [2]chan struct{}{make(chan struct{}), make(chan struct{})}
	var inFlight [2]sshRequestInFlight
	peers := []sshPeer{downstream, upstream}
	for i, source := range peers {
		destination := peers[1-i]
		// The rejections the downstream is sent are those of its own opens. The
		// downstream's rejections of the upstream's opens pass on as they are.
		opens := forwarder
		opens.direction = usageDirection(i)
		global := forwarder
		global.inFlight = &inFlight[i]
		if i == 0 {
			opens.rewrite = rewrite
			// A gate request is a node's, over its hop: a downstream's of its
			// own is answered false here, and reaches no one.
			global.mayRequest = func(r *ssh.Request) bool { return !gateName(r.Type) }
			if policy != nil {
				opens.mayOpen = policy.OpenChannel
				opens.policy = policy
				global.mayRequest = func(r *ssh.Request) bool { return !gateName(r.Type) && policy.Request("", r) }
			}
		} else if policy != nil {
			opens.mayOpen = func(string) bool { return false }
		}
		workers.Go(func() { exited <- peerExit{i, source.conn.Wait()} })
		workers.Go(func() {
			opens.channels(destination.conn, source.channels, draining, channelsDone[i], opensDone[i])
		})
		workers.Go(func() {
			finished := sync.OnceFunc(func() { close(requestsDone[i]) })
			defer finished()
			// A disconnected source cannot receive an outstanding global reply. Do
			// not hold up drain completion on that reply, but still drain all channel
			// buffers before closing the destination transport to release its sender.
			// Zero grace: finished only signals drain completion, it writes nothing.
			global.requests(destination.conn, source.requests, nil, finished, 0, nil)
		})
	}
	var err error
	closedPeer := -1
	select {
	case <-ctx.Done():
		err = context.Cause(ctx)
	case exit := <-exited:
		closedPeer, err = exit.index, exit.err
	}
	close(draining)
	if closedPeer >= 0 {
		timer := time.NewTimer(sshForwardDrainTimeout)
		firstChannels, secondChannels := channelsDone[0], channelsDone[1]
		sourceRequests := requestsDone[closedPeer]
		// Opens the surviving peer sent toward the one that left. That peer
		// answered them before it left or never will, so each resolves at once,
		// but the answer still has to reach the survivor before its transport
		// closes: another relay node's rejectSSHChannels rejects an open and
		// disconnects in one go.
		survivorOpens := opensDone[1-closedPeer]
		// The global request the surviving peer sent toward the one that left,
		// if it awaits a reply. That peer answered it before it left or never
		// will, so it resolves at once, but the answer, or the false a failed
		// send becomes, still has to reach the survivor before its transport
		// closes: a host answers a request that ends its session and
		// disconnects in one go. One sent on from here on reached a peer
		// already gone, so it has no answer to wait for.
		survivorRequest := inFlight[1-closedPeer].pending()
	drain:
		for firstChannels != nil || secondChannels != nil || sourceRequests != nil || survivorOpens != nil || survivorRequest != nil {
			select {
			case <-firstChannels:
				firstChannels = nil
			case <-secondChannels:
				secondChannels = nil
			case <-sourceRequests:
				sourceRequests = nil
			case <-survivorOpens:
				survivorOpens = nil
			case <-survivorRequest:
				survivorRequest = nil
			case <-ctx.Done():
				err = context.Cause(ctx)
				break drain
			case <-exited:
				break drain // Neither transport can receive more data.
			case <-timer.C:
				err = errors.New("ssh: buffered data drain timed out")
				break drain
			}
		}
		timer.Stop()
	}
	cancel(err)
	_ = downstream.conn.Close()
	_ = upstream.conn.Close()
	workers.Wait()
	return err
}

type sshForwarder struct {
	guest        *guestUsage
	channelUsage *channelUsage
	direction    usageDirection

	ctx    context.Context
	cancel context.CancelCauseFunc
	scope  sshAbortScope

	// draining closes when the connection starts shutting down, which is what
	// hands the stalled-channel bound over to forwardSSH. Nil in tests that
	// exercise a single direction, where nothing else owns that bound.
	draining <-chan struct{}

	// aborts counts stalled-channel aborts, labelled by how far the escalation
	// went. A counter rather than a log line because this fires on a goroutine
	// nothing joins; see abortStalledDirection.
	aborts metrics.Counter

	// Fields rather than direct reads of the constants above, so tests can run
	// the watchdog on a timescale that does not dominate the suite.
	drainTimeout time.Duration
	abortGrace   time.Duration

	// rewrite words a rejection the destination sends as the source is passed
	// it. Nil passes every one on as it is.
	rewrite rejectionRewrite

	// mayOpen, when set, decides which channels the source may open, and
	// mayRequest which of its requests go on; nil allows all. policy, when
	// set, is the source's, and holds its requests on each channel it opens.
	mayOpen    func(channelType string) bool
	mayRequest func(*ssh.Request) bool
	policy     forwardPolicy

	// inFlight, when set, follows the request awaiting a reply, from before
	// it is sent on until its reply has been relayed back to the source.
	// forwardSSH sets it on its global directions only: once a peer leaves,
	// its drain waits on the survivor's.
	inFlight *sshRequestInFlight
}

// sshRequestInFlight follows the one request a serial sender has in flight
// that awaits a reply. Each request gets a channel of its own, closed once,
// so a drain that took one from pending is never held by a request sent on
// later.
type sshRequestInFlight struct {
	mu      sync.Mutex
	relayed chan struct{} // nil when no request is in flight
}

// start marks a request in flight, before it is sent on.
func (r *sshRequestInFlight) start() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.relayed = make(chan struct{})
}

// finish marks its reply relayed back to the source, or never to be.
func (r *sshRequestInFlight) finish() {
	r.mu.Lock()
	defer r.mu.Unlock()
	close(r.relayed)
	r.relayed = nil
}

// pending returns a channel that closes once the request in flight now has
// had its reply relayed, or nil when none is in flight.
func (r *sshRequestInFlight) pending() <-chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.relayed
}

// A peer can pipeline channel opens without waiting for confirmation, and each
// one still awaiting the destination costs a goroutine blocked in OpenChannel,
// so cap how many opens are outstanding at once. Over the cap opens are refused
// rather than queued: blocking this loop would stall the mux for every other
// channel on the connection, and the request path is bounded for the same
// reason. This bounds opens in progress only — an established channel holds no
// permit, so the count of live channels stays as unlimited as SSH itself.
const maxSSHConcurrentChannelOpens = 64

// sshPeerDisconnected is the rejection for an open that reaches the forwarder
// once the connection has started shutting down.
const sshPeerDisconnected = "SSH peer disconnected"

// Once draining starts, stop opening channels and report completion of the
// accepted channels independently of connection Wait. Keep rejecting incoming
// opens until transport shutdown so the surviving mux never loses its reader.
//
// opensDone closes once no more opens will be forwarded and every one already
// forwarded has been answered back to its source, whichever way it went.
func (f sshForwarder) channels(destination ssh.Conn, channels <-chan ssh.NewChannel, draining <-chan struct{}, done, opensDone chan struct{}) {
	var workers sync.WaitGroup
	var accepted sshChannelDrain
	var opening sync.WaitGroup
	defer workers.Wait()
	finish := func() { accepted.wait(); close(done) }
	settle := func() { opening.Wait(); close(opensDone) }
	opens := make(chan struct{}, maxSSHConcurrentChannelOpens)
	for {
		select {
		case <-draining:
			go finish()
			workers.Go(settle)
			for channel := range channels {
				_ = channel.Reject(ssh.ConnectionFailed, sshPeerDisconnected)
			}
			<-done
			return
		case channel, ok := <-channels:
			if !ok {
				workers.Go(settle)
				finish()
				return
			}
			if f.mayOpen != nil && !f.mayOpen(channel.ChannelType()) {
				_ = channel.Reject(ssh.Prohibited, errNotPermitted)
				continue
			}
			select {
			case opens <- struct{}{}:
			default:
				_ = channel.Reject(ssh.ResourceShortage, "too many concurrent channel opens")
				continue
			}
			opening.Add(1)
			workers.Go(func() {
				f.channel(destination, channel, &accepted, func() { <-opens; opening.Done() })
			})
		}
	}
}

// Pending channel opens have no accepted data to drain. Track accepted
// channels separately so an unanswered open cannot delay ordinary shutdown.
// The lock prevents new registrations after wait begins, including when an
// in-flight OpenChannel succeeds just as its source disconnects.
type sshChannelDrain struct {
	mu      sync.Mutex
	closing bool
	workers sync.WaitGroup
}

func (d *sshChannelDrain) start() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closing {
		return false
	}
	d.workers.Add(1)
	return true
}

func (d *sshChannelDrain) wait() {
	d.mu.Lock()
	d.closing = true
	d.mu.Unlock()
	d.workers.Wait()
}

// openDone releases the permit this open holds. It fires as soon as the open
// resolves either way, so the cap counts opens in progress rather than the
// channels they establish — a guest holding a channel open must not consume a
// permit for the life of its session.
func (f sshForwarder) channel(destination ssh.Conn, incoming ssh.NewChannel, accepted *sshChannelDrain, openDone func()) {
	openDone = sync.OnceFunc(openDone)
	defer openDone()
	// Accept only after the destination accepts, preserving CHANNEL_OPEN_FAILURE.
	remote, remoteRequests, err := destination.OpenChannel(incoming.ChannelType(), incoming.ExtraData())
	if err != nil {
		var rejection *ssh.OpenChannelError
		if errors.As(err, &rejection) {
			_ = incoming.Reject(rejection.Reason, f.rewrite.apply(rejection.Message))
		} else {
			_ = incoming.Reject(ssh.ConnectionFailed, err.Error())
		}
		return
	}
	if !accepted.start() {
		_ = incoming.Reject(ssh.ConnectionFailed, sshPeerDisconnected)
		_ = remote.Close()
		ssh.DiscardRequests(remoteRequests)
		return
	}
	defer accepted.workers.Done()
	local, localRequests, err := incoming.Accept()
	if err != nil {
		_ = remote.Close()
		// Even a failed accept must service the already-opened peer's requests.
		ssh.DiscardRequests(remoteRequests)
		return
	}
	openDone() // established: the channel itself holds no permit
	localEndpoint := &sshForwardChannel{Channel: local}
	remoteEndpoint := &sshForwardChannel{Channel: remote}
	// Only the source's own requests are held to its policy; what the
	// destination sends back on the channel, its exit status say, is not.
	toSource, toDestination := f, f
	measured := newChannelUsage(f.guest, incoming.ChannelType(), f.direction == usageGuestToHost)
	toSource.channelUsage, toDestination.channelUsage = measured, measured
	toSource.direction = usageDirection(1 - f.direction)
	toSource.mayRequest, toDestination.mayRequest = nil, nil
	if f.policy != nil {
		channelType := incoming.ChannelType()
		toDestination.mayRequest = func(r *ssh.Request) bool { return f.policy.Request(channelType, r) }
	}
	var workers sync.WaitGroup
	workers.Go(func() { toSource.channelDirection(localEndpoint, remoteEndpoint, remoteRequests) })
	workers.Go(func() { toDestination.channelDirection(remoteEndpoint, localEndpoint, localRequests) })
	workers.Wait()
}

// replies protects replies owed to this endpoint from an ordinary close sent
// by the opposite direction. Cancellation and unanswered-request aborts bypass
// it so they can release blocked senders while request ingress keeps draining.
type sshForwardChannel struct {
	ssh.Channel
	replies sync.Mutex
}

// channelDirection forwards one direction of one channel. It preserves:
//
//   - Byte order within each stream. stdin, stdout and stderr are each a
//     single io.Copy in copySSHChannel.
//   - Request order within this direction. requests dispatches from one serial
//     sender, so replies come back in the order the requests were sent, as
//     RFC 4254 section 4 requires.
//   - Forwarded data before CLOSE, on the ordinary path. requests returns,
//     then streams.Wait(), and only then destination.Close(). Every forwarded
//     byte has returned from its Write before CLOSE is written, and x/crypto
//     serializes channel packets and refuses writes once CLOSE has gone out,
//     so a peer reading until CHANNEL_CLOSE is not truncated here. The aborts
//     are the exception: abortPending closes destination from inside requests,
//     before streams.Wait(); abortStalledDirection closes it from a watchdog
//     once the source has closed and the copy has not drained within
//     sshForwardChannelDrainTimeout; and cancellation, request-queue overflow
//     and sshForwardDrainTimeout close both transports outright. Each of those
//     can cut a Write that has not returned, and copySSHChannel discards the
//     error.
//   - EOF before CLOSE, and half-close survives. See copySSHChannel.
//
// It does not preserve the relative order of ordinary data, extended data and
// requests, and cannot: that information is already gone when we see it.
// x/crypto delivers incoming requests on a buffered Go channel (chanSize = 16,
// handshake.go:26 at v0.55.0) while data lands in a byte buffer, so its mux
// read loop runs ahead and buffers post-request bytes before the request is
// dequeued. Nothing ties a
// request to an offset in the byte stream, so sequencing here would order
// goroutine observations rather than recover packet order. Callers that need
// a resize applied before subsequent stdin cannot get it from the proxy alone;
// the host applies window events and copies stdin in separate actors.
//
// Normal close waits until source data and requests have drained. An explicit
// source CLOSE can instead abort a pending reply (see requests below). In
// particular, EOF alone cannot close a channel: a command may still produce
// output and status after stdin EOF. Treat either endpoint's CLOSE
// symmetrically so a caller can close one channel without leaving its peer
// open for the connection's lifetime.
//
// That symmetry is not enough on its own when the destination has stopped
// reading: the copy below stays blocked in its Write, so the close at the end
// is never reached and the pair is stranded for the connection's lifetime.
// abortStalledDirection bounds it.
func (f sshForwarder) channelDirection(destination, source *sshForwardChannel, requests <-chan *ssh.Request) {
	finished := make(chan struct{})
	defer close(finished)

	// Armed on source closure rather than started with the direction. The
	// watchdog has nothing to do until then, and a daemon carries two
	// directions for every live channel: starting eagerly parks that many
	// goroutines on a select, for the whole life of each channel, against a
	// case that almost never arrives. requests calls this from inside its own
	// loop, so finished is still open when it runs.
	armWatchdog := sync.OnceFunc(func() {
		go f.abortStalledDirection(destination, finished)
	})

	var streams sync.WaitGroup
	streams.Go(func() { copySSHChannel(destination, source, f.channelUsage, f.direction) })
	f.requests(sshChannelRequestSender{destination}, requests, armWatchdog,
		func() { _ = destination.Close() }, sshRequestAbortGrace, &source.replies)
	streams.Wait()
	// The source may send success and CLOSE back-to-back. Its reply worker
	// must deliver that success before this direction closes the destination.
	destination.replies.Lock()
	defer destination.replies.Unlock()
	_ = destination.Close()
}

// abortStalledDirection releases a direction whose destination has stopped
// accepting bytes. channelDirection arms it once the source has closed, so
// reaching here already means that has happened.
//
// It is a watchdog rather than a step in the teardown because every step of
// that teardown is itself a transport write a stalled peer can block. Close
// marshals CHANNEL_CLOSE and calls writePacket, which takes the channel's write
// mutex and writes to the transport — the same mutex a blocked Write already
// holds — so a sequential abort would never reach its own timer in the case it
// exists for. requests has the same problem one step earlier, behind two
// barriers rather than one: a request still dispatched to that blocked sender
// keeps active non-nil, so its loop does not even reach its own exit condition
// while completed never fires, and past the loop its deferred wait for the
// sender would hold it anyway. Neither barrier lifts until the write does.
//
// It stands down the moment the connection itself begins draining, because
// from there forwardSSH's own bound owns the stall: it allows
// sshForwardDrainTimeout for the channel buffers and then closes both
// transports, which releases a blocked write more thoroughly than closing one
// channel does. Two bounds on the same stall would otherwise race — they are
// armed within moments of each other and, before this, ran on identical
// timeouts — and the winner decides which error the shutdown reports. The
// transport's is the one callers are contracted to see.
func (f sshForwarder) abortStalledDirection(destination ssh.Channel, finished <-chan struct{}) {
	if f.settledWithin(finished, f.drainTimeout) {
		return
	}
	// In its own goroutine, for the reason above. A write blocked on an
	// exhausted window does not hold the channel's write mutex, so this is
	// enough whenever the peer is still reading its socket: it answers the
	// CLOSE, and x/crypto's channel teardown fails the pending write.
	go func() { _ = destination.Close() }()

	cancelledConnection := false
	if !f.settledWithin(finished, f.abortGrace) && f.scope == abortConnection {
		// The expensive step: every other channel on this connection goes with
		// it, undrained.
		f.cancel(errSSHChannelDrainStalled)
		cancelledConnection = true
	}

	// Counted rather than logged, and counted last.
	//
	// Every logging shape was wrong here. Writing before the close or the
	// cancel makes those bounds conditional on the handler draining, which is
	// the problem this watchdog exists to prevent. Writing from a goroutine
	// abandons one per stall when the handler stays backpressured. Writing
	// synchronously here abandons the watchdog's own goroutine instead — it is
	// joined by nothing, so "it was about to exit anyway" is precisely what
	// stops being true — and established channels are deliberately uncapped,
	// so either way a wedged handler accumulates goroutines for as long as
	// guests keep stalling.
	//
	// A counter has none of those failure modes: it cannot block, it retains
	// nothing, and it is already how this package reports what it is doing.
	// What it gives up is the per-event detail a log line would carry. For an
	// abortConnection stall that detail survives anyway — the cancel surfaces
	// as errSSHChannelDrainStalled on forwardSSH's return, which serveStock
	// already logs — and for abortChannel the rate is what there is.
	escalation := "channel"
	if cancelledConnection {
		escalation = "connection"
	}
	f.abortCounter().With("escalation", escalation).Add(1)
}

// abortCounter is nil-safe so that every way of building a forwarder,
// including test literals, can escalate without arranging instruments first.
func (f sshForwarder) abortCounter() metrics.Counter {
	if f.aborts == nil {
		return discardCounter
	}
	return f.aborts
}

var discardCounter = provider.NewDiscardProvider().NewCounter("")

// settledWithin reports whether this direction finished, the connection began
// draining, or the context was cancelled before timeout elapsed — the three
// ways the watchdog stops being the thing that has to act.
func (f sshForwarder) settledWithin(finished <-chan struct{}, timeout time.Duration) bool {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-finished:
		return true
	case <-f.draining:
		return true
	case <-f.ctx.Done():
		return true
	case <-timer.C:
		return false
	}
}

// copySSHChannel copies ordinary data and extended data concurrently, so byte
// order holds within each stream but not between them. See channelDirection.
//
// EOF covers both ordinary and extended data; sending it before stderr drains
// would make subsequent stderr writes fail. CloseWrite preserves the other
// direction, including output produced after the caller finishes writing stdin.
func copySSHChannel(destination, source ssh.Channel, channel *channelUsage, direction usageDirection) {
	var streams sync.WaitGroup
	streams.Go(func() { _, _ = io.Copy(channel.writer(destination, direction), source) })
	_, _ = io.Copy(channel.writer(destination.Stderr(), direction), source.Stderr())
	streams.Wait()
	_ = destination.CloseWrite()
}

type sshRequestSender interface {
	SendRequest(string, bool, []byte) (bool, []byte, error)
}

type sshChannelRequestSender struct{ ssh.Channel }

func (s sshChannelRequestSender) SendRequest(name string, wantReply bool, payload []byte) (bool, []byte, error) {
	ok, err := s.Channel.SendRequest(name, wantReply, payload)
	return ok, nil, err
}

// A peer can send requests without SSH flow control while a reply is pending.
// Bound retained requests per direction; overflow closes the connection rather
// than blocking ingress (which would also block the mux's shutdown path).
const (
	maxSSHQueuedRequests     = 256
	maxSSHQueuedRequestBytes = 1 << 20
)

// sshRequestAbortGrace is how long a destination still has to answer a request
// whose source has since disappeared, before the sender waiting on that answer
// is forced free. For a channel direction the release is a CLOSE, and x/crypto
// offers no way to observe that SendRequest has written its packet, so the
// grace is also what keeps that CLOSE from overtaking the request it follows.
// A destination with an answer to give sends it in microseconds.
const sshRequestAbortGrace = 100 * time.Millisecond

// sshRequestJob carries one request to the serial sender. awaitReply is cleared
// when the source is already gone: nobody is left to receive the reply, and a
// send that does not wait for one returns as soon as its packet is written, so
// the CLOSE that ends the direction cannot overtake it.
type sshRequestJob struct {
	request    *ssh.Request
	awaitReply bool
}

// requests keeps reading ingress independently of its single serial sender.
// Closing a transport alone cannot release SendRequest when the mux is stuck
// delivering an incoming request, so ingress continues draining on cancellation.
//
// A source that disappears leaves nobody able to receive a reply. Requests
// dispatched after that point are sent without awaiting one, so they complete
// as soon as they are written and the whole tail still drains in order. Only a
// reply already being awaited when the source went away needs abortPending,
// after sshRequestAbortGrace: for channels it closes the destination channel,
// for globals it waives waiting for the reply during transport drain. Pass a
// zero grace where abortPending writes nothing to the wire.
//
// sourceClosed, which may be nil, fires once when incoming closes: the point at
// which the source can send nothing further. It is distinct from abortPending,
// which fires only when a reply was outstanding at that moment, and it is
// reported from the ingress loop rather than on return, because the serial
// sender may still be blocked writing to a destination that has stopped
// reading. A caller that needs to bound such a destination cannot wait for this
// function to return. It runs synchronously on the ingress loop's goroutine, so
// a slow sourceClosed delays further dispatch and cancellation handling until
// it returns.
func (f sshForwarder) requests(destination sshRequestSender, incoming <-chan *ssh.Request, sourceClosed func(), abortPending func(), grace time.Duration, replies *sync.Mutex) {
	jobs := make(chan sshRequestJob)
	completed := make(chan struct{})
	senderDone := make(chan struct{})
	go func() {
		defer close(senderDone)
		for job := range jobs {
			request := job.request
			// In flight before the send starts, so that a request the
			// destination could answer is in flight by the time forwardSSH
			// learns that the destination left.
			tracked := job.awaitReply && f.inFlight != nil
			if tracked {
				f.inFlight.start()
			}
			locked := job.awaitReply && replies != nil
			if locked {
				replies.Lock()
			}
			var (
				ok      bool
				payload []byte
				err     error
			)
			// A refused request is answered here, in its turn.
			if f.mayRequest == nil || f.mayRequest(request) {
				ok, payload, err = destination.SendRequest(request.Type, job.awaitReply, request.Payload)
			}
			if err != nil {
				ok, payload = false, nil
			}
			if f.direction == usageGuestToHost {
				f.channelUsage.acceptedRequest(request, job.awaitReply, ok)
			}
			// Clear the pending-reply state before replying to the source: once
			// it receives success, it may immediately send exit-status and CLOSE.
			completed <- struct{}{}
			// Only a reply that was actually awaited can be relayed: once the
			// source is gone the request goes out without want_reply, and there
			// is no answer to pass back and nobody left to receive one.
			if job.awaitReply {
				_ = request.Reply(ok, payload)
			}
			if tracked {
				f.inFlight.finish()
			}
			if locked {
				replies.Unlock()
			}
		}
	}()
	defer func() { close(jobs); <-senderDone }()

	var queue []*ssh.Request
	var active *ssh.Request
	awaitingReply := false
	queuedBytes := 0
	cancelled := f.ctx.Done()
	stopping := false
	var abortTimer *time.Timer
	var abortAfter <-chan time.Time
	disarmAbort := func() {
		if abortTimer != nil {
			abortTimer.Stop()
			abortTimer, abortAfter = nil, nil
		}
	}
	defer disarmAbort()
	for incoming != nil || active != nil || len(queue) > 0 {
		var send chan<- sshRequestJob
		var next sshRequestJob
		if active == nil && len(queue) > 0 {
			send = jobs
			next = sshRequestJob{request: queue[0], awaitReply: queue[0].WantReply && incoming != nil}
		}
		select {
		case request, ok := <-incoming:
			if !ok {
				incoming = nil
				if sourceClosed != nil {
					sourceClosed()
				}
				// The reply this send is waiting on can no longer be delivered.
				// Let the destination answer anyway if it is merely slow; the
				// same wait puts the request write safely ahead of the CLOSE
				// abortPending may send.
				if awaitingReply && abortPending != nil {
					if grace <= 0 {
						abortPending()
					} else {
						abortTimer = time.NewTimer(grace)
						abortAfter = abortTimer.C
					}
				}
				continue
			}
			if stopping {
				continue
			}
			size := len(request.Type) + len(request.Payload)
			if len(queue) == maxSSHQueuedRequests || queuedBytes+size > maxSSHQueuedRequestBytes {
				f.cancel(errors.New("ssh: request queue limit exceeded"))
				stopping, queue, queuedBytes = true, nil, 0
				continue
			}
			queue = append(queue, request)
			queuedBytes += size
		case send <- next:
			active, awaitingReply = next.request, next.awaitReply
			queue[0] = nil
			queue = queue[1:]
			queuedBytes -= len(active.Type) + len(active.Payload)
		case <-completed:
			active, awaitingReply = nil, false
			disarmAbort()
		case <-abortAfter:
			disarmAbort()
			abortPending()
		case <-cancelled:
			// Discard queued work, but keep consuming ingress until the mux closes it.
			// The connection owner closes both transports to release the active send.
			stopping, queue, queuedBytes = true, nil, 0
			cancelled = nil
		}
	}
}

// rejectionRewrite words the message of a channel rejection for the peer it is
// sent to. The relay's rejection texts are a wire contract that upterm join and
// other relay nodes match, which leaves them terse for a person reading them in
// plain ssh's "open failed" line; see rejectionRewriteFor.
type rejectionRewrite func(msg string) string

// apply is msg as r words it; a nil r leaves every message as it is.
func (r rejectionRewrite) apply(msg string) string {
	if r == nil {
		return msg
	}
	return r(msg)
}

// rejectSSHChannels reports an upstream failure after downstream authentication
// succeeded. The caller supplies a bounded context; while waiting for the first
// channel, global requests are answered with the cause so they cannot freeze
// the SSH mux and so peers that speak before opening a channel still learn why.
// Channel opens are rejected with the cause as rewrite, which may be nil, words
// it. A global request's reply keeps the cause's own text: a host reads it, and
// OpenSSH ignores it. It owns downstream and returns after closing it and
// joining its workers.
func rejectSSHChannels(ctx context.Context, downstream sshPeer, cause error, rewrite rejectionRewrite) error {
	message := rewrite.apply(cause.Error())
	var workers sync.WaitGroup
	finished := make(chan struct{})
	workers.Go(func() {
		select {
		case <-ctx.Done():
			_ = downstream.conn.Close()
		case <-finished:
		}
	})
	// Not DiscardRequests: it answers (false, nil). A host opens no channel of
	// its own — it sends upterm:server-create-session first and prints the
	// failure reply body verbatim — so an empty body leaves it with no reason.
	// x/crypto carries this payload in SSH_MSG_REQUEST_FAILURE's trailing data.
	workers.Go(func() {
		for request := range downstream.requests {
			if request.WantReply {
				_ = request.Reply(false, []byte(cause.Error()))
			}
		}
	})
	defer func() {
		// Answer the opens the mux has already buffered while the transport is
		// still live. Past Close, Reject has no transport to write to and the
		// peer would see a bare disconnect in place of the reason. These are
		// writes, so a peer that has stopped reading can block them: the
		// deadline watcher above stays armed until the transport is closed,
		// because closing it is the only thing that releases such a write.
		rejectBufferedSSHChannels(downstream.channels, message)
		_ = downstream.conn.Close()
		close(finished)
		// Release the mux's sender for opens that raced the close. These can no
		// longer be answered; draining them only unblocks shutdown.
		for range downstream.channels {
		}
		_ = downstream.conn.Wait()
		workers.Wait()
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case channel, ok := <-downstream.channels:
		if err := ctx.Err(); err != nil {
			return err
		}
		if !ok {
			return io.EOF
		}
		return channel.Reject(ssh.ConnectionFailed, message)
	}
}

// rejectBufferedSSHChannels answers the opens the mux has already queued, with
// message, without blocking on ones that may never arrive.
func rejectBufferedSSHChannels(channels <-chan ssh.NewChannel, message string) {
	for {
		select {
		case channel, ok := <-channels:
			if !ok {
				return
			}
			_ = channel.Reject(ssh.ConnectionFailed, message)
		default:
			return
		}
	}
}
