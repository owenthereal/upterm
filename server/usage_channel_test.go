package server

import (
	"bytes"
	"context"
	"io"
	"net"
	"os/exec"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type usageShortWriter struct{}

func (usageShortWriter) Write([]byte) (int, error) { return 3, io.ErrClosedPipe }

// Missing credit on an error would lose the successfully delivered prefix.
func TestUsageChannelShortWrite(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	g := registrationGuest(t, r, now)
	c := newChannelUsage(g, "session", true)
	n, err := c.writer(usageShortWriter{}, usageHostToGuest).Write([]byte("seven!!"))
	credited := r.totals().Bytes
	require.Equal(t, 3, n)
	require.ErrorIs(t, err, io.ErrClosedPipe)
	require.Equal(t, uint64(3), credited)
	g.exit(now)
}

func usageForwardPair(t *testing.T, guest *guestUsage) (sshPeer, sshPeer, context.CancelFunc, <-chan error) {
	t.Helper()
	client, downstream := forwardTestPair(t, nil, nil)
	upstream, host := forwardTestPair(t, nil, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		done <- forwardSSHMeasured(ctx, downstream, upstream, abortConnection, discardCounter, nil, nil, guest)
	}()
	t.Cleanup(func() { cancel(); ownershipJoin(t, stopped, "measured forwarder") })
	return client, host, cancel, done
}

func usageOpen(t *testing.T, opener, receiver sshPeer, kind string) (ssh.Channel, <-chan *ssh.Request, ssh.Channel, <-chan *ssh.Request) {
	t.Helper()
	type opened struct {
		ch   ssh.Channel
		reqs <-chan *ssh.Request
		err  error
	}
	pending := make(chan opened, 1)
	go func() { ch, requests, err := opener.conn.OpenChannel(kind, nil); pending <- opened{ch, requests, err} }()
	incoming := forwardTestReceive(t, receiver.channels)
	ch, requests, err := incoming.Accept()
	require.NoError(t, err)
	result := forwardTestReceive(t, pending)
	require.NoError(t, result.err)
	t.Cleanup(func() { _ = ch.Close(); _ = result.ch.Close() })
	return result.ch, result.reqs, ch, requests
}

func usageDeliver(t *testing.T, destination io.Reader, source io.Writer, n int) {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, err := source.Write(bytes.Repeat([]byte("x"), n)); done <- err }()
	got := make([]byte, n)
	_, err := io.ReadFull(destination, got)
	require.NoError(t, err)
	require.NoError(t, forwardTestReceive(t, done))
	require.Equal(t, bytes.Repeat([]byte("x"), n), got)
}

func usageRequest(t *testing.T, ch ssh.Channel, requests <-chan *ssh.Request, kind string, payload []byte, ok bool) {
	t.Helper()
	result := make(chan bool, 1)
	go func() { success, err := ch.SendRequest(kind, true, payload); result <- err == nil && success }()
	req := forwardTestReceive(t, requests)
	require.NoError(t, req.Reply(ok, nil))
	require.Equal(t, ok, forwardTestReceive(t, result))
}

// Receiving bytes before allowing the reply, or the reply before writing,
// fixes both schedules while still using the real concurrent SSH workers.
func TestUsageChannelRacingReply(t *testing.T) {
	for _, early := range []bool{true, false} {
		name := "reply_first"
		if early {
			name = "bytes_first"
		}
		t.Run(name, func(t *testing.T) {
			r, _, now := registrationFixture(t, true)
			g := registrationGuest(t, r, now)
			client, host, cancel, done := usageForwardPair(t, g)
			ch, replies, remote, requests := usageOpen(t, client, host, "session")
			go ssh.DiscardRequests(replies)
			result := make(chan bool, 1)
			go func() { ok, err := ch.SendRequest("exec", true, []byte("not retained")); result <- ok && err == nil }()
			req := forwardTestReceive(t, requests)
			if !early {
				require.NoError(t, req.Reply(true, nil))
				require.True(t, forwardTestReceive(t, result))
			}
			usageDeliver(t, ch, remote, 10)
			usageDeliver(t, ch.Stderr(), remote.Stderr(), 7)
			require.Eventually(t, func() bool { return r.totals().Bytes == 17 }, time.Second, time.Millisecond)
			first := r.totals()
			earlyUnknown, earlyExec := first.PayloadBytes[usageHostToGuest][usageUnknown], first.PayloadBytes[usageHostToGuest][usageExec]
			require.Equal(t, uint64(17), earlyUnknown+earlyExec)
			if early {
				require.Equal(t, uint64(17), earlyUnknown)
				require.NoError(t, req.Reply(true, nil))
				require.True(t, forwardTestReceive(t, result))
			} else {
				require.Equal(t, uint64(17), earlyExec)
			}
			usageDeliver(t, ch.Stderr(), remote.Stderr(), 7)
			require.NoError(t, remote.CloseWrite())
			tail, err := io.ReadAll(ch)
			require.NoError(t, err)
			require.Empty(t, tail)
			require.Eventually(t, func() bool { return r.totals().Bytes == 24 }, time.Second, time.Millisecond)
			subsequentExec := r.totals().PayloadBytes[usageHostToGuest][usageExec] - earlyExec
			acceptedOpens := int(r.totals().Channels[0])
			require.Equal(t, uint64(7), subsequentExec)
			require.Equal(t, 1, acceptedOpens)
			require.True(t, r.totals().HasFirstUse)
			cancel()
			require.ErrorIs(t, forwardTestReceive(t, done), context.Canceled)
			require.Zero(t, r.totals().CurrentGuests)
		})
	}
}

// Reversing the opener must not reverse guest-relative byte directions;
// ordinary data and extended data in each direction share the classification.
func TestUsageChannelKindsAndDirections(t *testing.T) {
	for _, tc := range []struct {
		name, kind, request string
		payload             []byte
		reverse             bool
		category            usageCategory
		milestone           bool
	}{
		{"shell", "session", "shell", nil, false, usageShell, true},
		{"exec", "session", "exec", []byte("private command"), false, usageExec, true},
		{"sftp", "session", "subsystem", ssh.Marshal(struct{ Name string }{"sftp"}), false, usageSFTP, true},
		{"forward", "direct-tcpip", "", nil, false, usageForwarding, false},
		{"reverse_forward", "direct-tcpip", "", nil, true, usageForwarding, false},
		{"reverse_session", "session", "exec", nil, true, usageUnknown, false},
		{"other", "private-channel", "exec", nil, false, usageUnknown, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, reg, now := registrationFixture(t, true)
			client, host, cancel, done := usageForwardPair(t, registrationGuest(t, r, now))
			opener, receiver := client, host
			if tc.reverse {
				opener, receiver = host, client
			}
			ch, requests, remote, remoteRequests := usageOpen(t, opener, receiver, tc.kind)
			if tc.request != "" {
				usageRequest(t, ch, remoteRequests, tc.request, tc.payload, true)
			}
			go ssh.DiscardRequests(requests)
			go ssh.DiscardRequests(remoteRequests)
			guestCh, hostCh := ch, remote
			if tc.reverse {
				guestCh, hostCh = remote, ch
			}
			usageDeliver(t, hostCh, guestCh, 3)
			usageDeliver(t, hostCh.Stderr(), guestCh.Stderr(), 5)
			require.NoError(t, guestCh.CloseWrite())
			data, err := io.ReadAll(hostCh)
			require.NoError(t, err)
			require.Empty(t, data)
			usageDeliver(t, guestCh, hostCh, 7)
			usageDeliver(t, guestCh.Stderr(), hostCh.Stderr(), 11)
			require.NoError(t, hostCh.CloseWrite())
			data, err = io.ReadAll(guestCh)
			require.NoError(t, err)
			require.Empty(t, data)
			cancel()
			require.ErrorIs(t, forwardTestReceive(t, done), context.Canceled)
			total := r.totals()
			require.Equal(t, uint64(8), total.PayloadBytes[usageGuestToHost][tc.category])
			require.Equal(t, uint64(18), total.PayloadBytes[usageHostToGuest][tc.category])
			require.Equal(t, uint64(26), total.Bytes)
			require.Equal(t, tc.milestone, total.HasFirstUse)
			require.Zero(t, total.CurrentGuests)
			direction := []string{"guest_to_host", "host_to_guest"}
			category := []string{"unknown", "shell", "exec", "sftp", "forwarding"}[tc.category]
			for i, want := range []float64{8, 18} {
				require.Equal(t, want, registrationMetric(t, reg, "payload_bytes_total", map[string]string{"direction": direction[i], "category": category, "ingress": "unknown"}))
			}
			kind := tc.kind
			if kind == "private-channel" {
				kind = "other"
			}
			require.Equal(t, 1.0, registrationMetric(t, reg, "channels_total", map[string]string{"type": kind}))
		})
	}
}

func TestUsageChannelClassificationEvidence(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	c := newChannelUsage(registrationGuest(t, r, now), "session", true)
	for _, tc := range []struct {
		req         *ssh.Request
		awaited, ok bool
	}{
		{&ssh.Request{Type: "exec", WantReply: true}, true, false},
		{&ssh.Request{Type: "shell"}, false, true},
		{&ssh.Request{Type: "exec", WantReply: true}, false, true},
		{&ssh.Request{Type: "subsystem", WantReply: true, Payload: ssh.Marshal(struct{ Name string }{"other"})}, true, true},
		{&ssh.Request{Type: "subsystem", WantReply: true, Payload: []byte("sftp")}, true, true},
	} {
		c.acceptedRequest(tc.req, tc.awaited, tc.ok)
	}
	var output bytes.Buffer
	_, err := c.writer(&output, usageHostToGuest).Write([]byte("unknown"))
	require.NoError(t, err)
	require.Equal(t, uint64(7), r.totals().PayloadBytes[usageHostToGuest][usageUnknown])
	require.False(t, r.totals().HasFirstUse)
	c.acceptedRequest(&ssh.Request{Type: "shell", WantReply: true}, true, true)
	c.acceptedRequest(&ssh.Request{Type: "exec", WantReply: true}, true, true)
	_, err = c.writer(&output, usageGuestToHost).Write([]byte("locked"))
	require.NoError(t, err)
	require.Equal(t, uint64(6), r.totals().PayloadBytes[usageGuestToHost][usageShell])
	require.True(t, r.totals().HasFirstUse)
}

func TestUsageChannelSpecialDispositions(t *testing.T) {
	for _, state := range []string{"unresolved", "late", "frozen", "exited"} {
		t.Run(state, func(t *testing.T) {
			r, reg, now := registrationFixture(t, true)
			var g *guestUsage
			switch state {
			case "unresolved":
				g = &guestUsage{registration: r, unresolved: true}
			case "late":
				pin := r.reserve()
				r.freeze(now)
				g = pin.beginLate()
			default:
				g = registrationGuest(t, r, now)
				if state == "frozen" {
					r.freeze(now)
				} else {
					g.exit(now)
				}
			}
			before := r.totals()
			c := newChannelUsage(g, "session", true)
			c.acceptedRequest(&ssh.Request{Type: "exec", WantReply: true}, true, true)
			var output bytes.Buffer
			_, err := c.writer(&output, usageHostToGuest).Write([]byte("unowned"))
			require.NoError(t, err)
			g.exit(now)
			require.Equal(t, before, r.totals())
			require.Zero(t, registrationMetric(t, reg, "channels_total", nil))
			require.Zero(t, registrationMetric(t, reg, "payload_bytes_total", nil))
			wantUnresolved, wantLate := 0.0, 0.0
			if state == "unresolved" {
				wantUnresolved = 7
			}
			if state == "late" || state == "frozen" {
				wantLate = 7
			}
			require.Equal(t, wantUnresolved, registrationMetric(t, reg, "unresolved_bytes_total", nil))
			require.Equal(t, wantLate, registrationMetric(t, reg, "late_bytes_total", nil))
		})
	}
}

// The actual OpenSSH client must retain output following exit-status, and the
// measured guest cannot finish before that tail has been written.
func TestUsageChannelStockClient(t *testing.T) {
	binary := requireStockSSHBinary(t)
	r, _, now := registrationFixture(t, true)
	guest := registrationGuest(t, r, now)
	upstream, host := forwardTestPair(t, nil, nil)
	signer := certTestSigner(t)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = ln.Close() }()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			done <- err
			return
		}
		conn, channels, requests, err := ssh.NewServerConn(raw, cfg)
		if err != nil {
			_ = raw.Close()
			done <- err
			return
		}
		done <- forwardSSHMeasured(ctx, sshPeer{conn, channels, requests}, upstream, abortConnection, discardCounter, nil, nil, guest)
	}()
	cmd := exec.CommandContext(ctx, binary, stockSSHClientArgs(ln.Addr().String())...)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	defer func() { _ = stdin.Close() }()
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	require.NoError(t, cmd.Start())
	head, tail := bytes.Repeat([]byte("h"), 4096), bytes.Repeat([]byte("t"), 4096)
	sequence := make(chan error, 1)
	go func() { sequence <- driveStockClientSession(host, head, tail, 0) }()
	require.NoError(t, forwardTestReceive(t, sequence))
	require.NoError(t, cmd.Wait(), stderr.String())
	require.Equal(t, append(head, tail...), stdout.Bytes())
	_ = forwardTestReceive(t, done)
	total := r.totals()
	require.Equal(t, uint64(8192), total.Bytes)
	require.Equal(t, uint64(8192), total.PayloadBytes[usageHostToGuest][usageUnknown]+total.PayloadBytes[usageHostToGuest][usageExec])
	require.True(t, total.HasFirstUse)
	require.Equal(t, [3]uint64{1, 0, 0}, total.Channels)
	require.Zero(t, total.CurrentGuests)
}

// Closing the sending transport leaves data buffered beyond the receiver's
// window. Retirement must wait for both streams and credit their whole drain.
func TestUsageChannelExitAfterDrain(t *testing.T) {
	for _, reverse := range []bool{false, true} {
		name := "host_to_guest"
		if reverse {
			name = "guest_to_host"
		}
		t.Run(name, func(t *testing.T) {
			r, _, now := registrationFixture(t, true)
			client, host, _, done := usageForwardPair(t, registrationGuest(t, r, now))
			receiver, producer := client, host
			direction := usageHostToGuest
			if reverse {
				receiver, producer = host, client
				direction = usageGuestToHost
			}
			stdout, stderr := bytes.Repeat([]byte("o"), 1536*1024), bytes.Repeat([]byte("e"), 1536*1024)
			channel, requests, sent := forwardTestBufferedTransportClose(t, receiver, producer, stdout, stderr)
			require.NoError(t, forwardTestReceive(t, sent))
			r.retire("host_disconnect", now)
			require.Equal(t, uint64(1), r.totals().CurrentGuests)
			require.Equal(t, uint64(1), usageRefs(r))
			select {
			case err := <-done:
				t.Fatalf("forwarder exited before drain: %v", err)
			default:
			}
			extended := make(chan []byte, 1)
			go func() { b, _ := io.ReadAll(channel.Stderr()); extended <- b }()
			actual, err := io.ReadAll(channel)
			require.NoError(t, err)
			require.Equal(t, stdout, actual)
			require.Equal(t, stderr, forwardTestReceive(t, extended))
			status := forwardTestReceive(t, requests)
			require.Equal(t, "exit-status", status.Type)
			_ = forwardTestReceive(t, done)
			total := r.totals()
			require.Equal(t, uint64(3145728), total.Bytes)
			require.Equal(t, uint64(3145728), total.PayloadBytes[direction][usageUnknown])
			require.Zero(t, total.CurrentGuests)
			require.Zero(t, usageRefs(r))
			r.mu.Lock()
			finished := r.finished
			r.mu.Unlock()
			require.True(t, finished)
		})
	}
}

func TestUsageChannelMixedRequests(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	client, host, cancel, done := usageForwardPair(t, registrationGuest(t, r, now))
	for _, tc := range []struct {
		kind, request string
		payload       []byte
		reverse       bool
		up, down      int
	}{
		{"session", "shell", nil, false, 3, 5},
		{"session", "subsystem", ssh.Marshal(struct{ Name string }{"sftp"}), false, 7, 11},
		{"session", "exec", []byte("private"), false, 13, 17},
		{"direct-tcpip", "", nil, false, 19, 23},
		{"forwarded-tcpip", "", nil, true, 29, 31},
	} {
		opener, receiver := client, host
		if tc.reverse {
			opener, receiver = host, client
		}
		ch, requests, remote, remoteRequests := usageOpen(t, opener, receiver, tc.kind)
		if tc.request != "" {
			// A reverse request on a guest-opened session cannot classify it.
			usageRequest(t, remote, requests, "exec", nil, true)
			require.False(t, r.totals().HasFirstUse && r.totals().Bytes == 0)
			usageRequest(t, ch, remoteRequests, tc.request, tc.payload, true)
			// Conflicting successful requests do not change the first category.
			usageRequest(t, ch, remoteRequests, "exec", nil, true)
		}
		go ssh.DiscardRequests(requests)
		go ssh.DiscardRequests(remoteRequests)
		guestCh, hostCh := ch, remote
		if tc.reverse {
			guestCh, hostCh = remote, ch
		}
		usageDeliver(t, hostCh, guestCh, tc.up)
		usageDeliver(t, guestCh, hostCh, tc.down)
		_ = ch.Close()
		_ = remote.Close()
	}
	cancel()
	require.ErrorIs(t, forwardTestReceive(t, done), context.Canceled)
	total := r.totals()
	require.Equal(t, uint64(158), total.Bytes)
	require.Equal(t, [3]uint64{3, 1, 1}, total.Channels)
	require.Equal(t, [5]uint64{29, 3, 13, 7, 19}, total.PayloadBytes[usageGuestToHost])
	require.Equal(t, [5]uint64{31, 5, 17, 11, 23}, total.PayloadBytes[usageHostToGuest])
	require.Equal(t, uint64(1), total.GuestCount)
	require.Zero(t, total.CurrentGuests)
}

func TestUsageChannelUnobservedRequestsAndRefusedOpen(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	client, host, cancel, done := usageForwardPair(t, registrationGuest(t, r, now))
	rejected := make(chan error, 1)
	go func() { _, _, err := client.conn.OpenChannel("session", nil); rejected <- err }()
	incoming := forwardTestReceive(t, host.channels)
	require.NoError(t, incoming.Reject(ssh.Prohibited, "refused"))
	require.Error(t, forwardTestReceive(t, rejected))
	require.Equal(t, [3]uint64{}, r.totals().Channels)
	ch, requests, remote, remoteRequests := usageOpen(t, client, host, "session")
	go ssh.DiscardRequests(requests)
	usageRequest(t, ch, remoteRequests, "exec", nil, false)
	_, err := ch.SendRequest("shell", false, nil)
	require.NoError(t, err)
	noReply := forwardTestReceive(t, remoteRequests)
	require.False(t, noReply.WantReply)
	// An awaited non-classifying probe makes processing the no-reply request
	// observable without a timing assumption.
	usageRequest(t, ch, remoteRequests, "probe", nil, true)
	usageDeliver(t, ch, remote, 17)
	require.Eventually(t, func() bool { return r.totals().Bytes == 17 }, time.Second, time.Millisecond)
	require.Equal(t, uint64(17), r.totals().PayloadBytes[usageHostToGuest][usageUnknown])
	require.False(t, r.totals().HasFirstUse)
	usageRequest(t, ch, remoteRequests, "shell", nil, true)
	require.True(t, r.totals().HasFirstUse, "successful shell with no later data is a milestone")
	cancel()
	require.ErrorIs(t, forwardTestReceive(t, done), context.Canceled)
	require.Equal(t, uint64(17), r.totals().Bytes)
	require.Equal(t, [3]uint64{1, 0, 0}, r.totals().Channels)
}

type usageSilentShortWriter struct{}

func (usageSilentShortWriter) Write([]byte) (int, error) { return 3, nil }

func TestUsageChannelCopyShortWrite(t *testing.T) {
	r, _, now := registrationFixture(t, true)
	g := registrationGuest(t, r, now)
	c := newChannelUsage(g, "session", true)
	n, err := io.Copy(c.writer(usageSilentShortWriter{}, usageGuestToHost), bytes.NewReader([]byte("seven!!")))
	require.Equal(t, int64(3), n)
	require.ErrorIs(t, err, io.ErrShortWrite)
	require.Equal(t, uint64(3), r.totals().Bytes)
	g.exit(now)
}
