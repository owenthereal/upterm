package server

import (
	"io"
	"sync/atomic"

	"golang.org/x/crypto/ssh"
)

// One accepted channel shares a classification across both directions and
// stderr. Only the request worker going from guest to host may classify it.
// The atomic value lets a successful write observe the category without
// ordering stream delivery behind requests or retaining request payloads.
type channelUsage struct {
	guest        *guestUsage
	classifiable bool
	category     atomic.Uint32
}

func newChannelUsage(g *guestUsage, channelType string, guestOpened bool) *channelUsage {
	if g == nil {
		return nil
	}
	c := &channelUsage{guest: g, classifiable: guestOpened && channelType == "session"}
	index, opening := 2, "other"
	switch channelType {
	case "session":
		index, opening = 0, "session"
	case "direct-tcpip":
		index, opening = 1, "direct-tcpip"
		c.category.Store(uint32(usageForwarding))
	}
	r := g.registration
	r.mu.Lock()
	count := !g.exited && !g.unresolved && !g.lateOnly && !r.accountingClosed()
	if count {
		r.total.Channels[index]++
	}
	r.mu.Unlock()
	if count {
		r.metrics.channels.With("type", opening).Add(1)
	}
	return c
}

// acceptedRequest observes the upstream's reply before the downstream receives
// it. Earlier writes keep their category; neither failure nor a request sent
// without awaiting a reply is evidence of first use.
func (c *channelUsage) acceptedRequest(req *ssh.Request, awaited, ok bool) {
	if c == nil || !c.classifiable || !req.WantReply || !awaited || !ok {
		return
	}
	var kind usageCategory
	switch req.Type {
	case "shell":
		kind = usageShell
	case "exec":
		kind = usageExec
	case "subsystem":
		var subsystem struct{ Name string }
		if ssh.Unmarshal(req.Payload, &subsystem) != nil || subsystem.Name != "sftp" {
			return
		}
		kind = usageSFTP
	default:
		return
	}
	g := c.guest
	r := g.registration
	r.mu.Lock()
	defer r.mu.Unlock()
	if g.exited || g.unresolved || g.lateOnly || r.accountingClosed() || c.category.Load() != uint32(usageUnknown) {
		return
	}
	if !r.total.HasFirstUse {
		observed := r.clock()
		if r.accountingClosed() {
			return
		}
		r.total.HasFirstUse = true
		r.observeLocked(observed)
		r.total.FirstUseDelay = observed.Sub(r.adopted)
	}
	c.category.Store(uint32(kind))
}

func (c *channelUsage) writer(w io.Writer, dir usageDirection) io.Writer {
	if c == nil {
		return w
	}
	return usageChannelWriter{destination: w, channel: c, direction: dir}
}

// Deliberately expose only Write so io.Copy cannot bypass accounting through
// a destination's optional ReaderFrom method. Preserve the underlying result,
// including a successful prefix returned together with an error.
type usageChannelWriter struct {
	destination io.Writer
	channel     *channelUsage
	direction   usageDirection
}

func (w usageChannelWriter) Write(p []byte) (int, error) {
	n, err := w.destination.Write(p)
	w.channel.guest.credit(w.direction, usageCategory(w.channel.category.Load()), n)
	return n, err
}

func usageDirectionName(dir usageDirection) string {
	if dir == usageGuestToHost {
		return "guest_to_host"
	}
	return "host_to_guest"
}
func usageCategoryName(kind usageCategory) string {
	switch kind {
	case usageShell:
		return "shell"
	case usageExec:
		return "exec"
	case usageSFTP:
		return "sftp"
	case usageForwarding:
		return "forwarding"
	default:
		return "unknown"
	}
}
