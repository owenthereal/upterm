package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/hostkeys"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/internal/tty"
	"github.com/owenthereal/upterm/utils"
	"golang.org/x/term"
)

// prompter asks for consent only when it has a terminal to ask in.
type prompter interface {
	interactive() bool
	confirm(question string) bool
}

type relayTerminal struct {
	in       io.Reader
	out      io.Writer
	terminal bool
	// keys, when in is a terminal, reads the answer as one key.
	keys keyboard
}

// keyboard is the terminal the relay question takes its answer from.
type keyboard interface {
	// owned reports whether this process may put the terminal in raw mode.
	owned() bool
	// flush drops what was typed and not yet read.
	flush() error
	// readKey reads one key; see tty.ReadKey.
	readKey() (key byte, rest int, err error)
	// interrupt does what Ctrl-C does at the terminal, and does not return.
	interrupt()
}

// stdinKeyboard is the keyboard of a terminal on stdin.
type stdinKeyboard struct{ f *os.File }

func (k stdinKeyboard) owned() bool                 { return tty.Owned(k.f) }
func (k stdinKeyboard) flush() error                { return tty.FlushInput(k.f) }
func (k stdinKeyboard) readKey() (byte, int, error) { return tty.ReadKey(k.f) }
func (k stdinKeyboard) interrupt()                  { tty.Interrupt() }

// terminalPrompter requires terminals on both streams, independently of
// whether this login may launch a browser.
func terminalPrompter(in io.Reader, out io.Writer) prompter {
	input, inOK := in.(interface{ Fd() uintptr })
	output, outOK := out.(interface{ Fd() uintptr })
	interactive := inOK && outOK && term.IsTerminal(int(input.Fd())) && term.IsTerminal(int(output.Fd()))
	p := &relayTerminal{in: in, out: out, terminal: interactive}
	if f, ok := in.(*os.File); ok && interactive {
		p.keys = stdinKeyboard{f}
	}
	return p
}
func (t *relayTerminal) interactive() bool { return t.terminal }

// confirm leaves the cursor after the question's "[y/N] ". On a terminal
// this process owns, the answer is the first key pressed after the question
// appears: y or Y is yes, Ctrl-C interrupts, and any other key is no. The
// answer is echoed once the terminal's modes are restored. Anywhere else the
// answer is a line, as a terminal in line mode delivers it.
func (t *relayTerminal) confirm(question string) bool {
	if !t.terminal {
		return false
	}
	if _, err := fmt.Fprint(t.out, question+" "); err != nil {
		return false
	}
	if t.keys == nil || !t.keys.owned() {
		return lineIsYes(t.in)
	}
	var key byte
	err := t.keys.flush()
	if err == nil {
		key, _, err = t.keys.readKey()
	}
	if errors.Is(err, tty.ErrNoRawMode) {
		return lineIsYes(t.in)
	}
	if err == nil && key == ctrlC {
		_, _ = fmt.Fprintln(t.out)
		t.keys.interrupt()
		return false
	}
	yes := err == nil && (key == 'y' || key == 'Y')
	echo := "n"
	if yes {
		echo = "y"
	}
	_, _ = fmt.Fprintln(t.out, echo)
	return yes
}

// ctrlC is the byte Ctrl-C types in raw mode.
const ctrlC = 0x03

// lineIsYes reads a line from in: y or yes, in any ASCII case, is yes.
func lineIsYes(in io.Reader) bool {
	answer, err := bufio.NewReader(in).ReadString('\n')
	if err != nil {
		return false
	}
	answer = strings.TrimSuffix(strings.TrimSuffix(answer, "\n"), "\r")
	switch answer {
	case "y", "Y", "yes", "yeS", "yEs", "yES", "Yes", "YeS", "YEs", "YES":
		return true
	default:
		return false
	}
}

// relayReport separates ordinary output from warnings without changing the
// command's status when relay trust cannot be refreshed.
type relayReport struct{ said, warnings []string }

func relayUpdateFailure(file string, err error) relayReport {
	return relayReport{warnings: []string{loginKeyDisplay(fmt.Sprintf("Could not update %s: %s. Plain ssh may ask about the relay's host key.", file, err))}}
}
func relayDifferent(origin string, a protocol.RelayAddress) relayReport {
	return relayReport{warnings: []string{loginKeyDisplay(fmt.Sprintf("%s now names a different relay, %s. Run %s in a terminal to set up plain ssh for it.", origin, net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))), hint("upterm login", "", origin)))}}
}
func sameRelay(t credential.RelayTrust, a protocol.RelayAddress) bool {
	return t.Host == a.Host && t.Port == a.Port
}

// refreshRelayTrust does no network or prompting while a file lock is held.
// Unlocked records only decide whether to fetch and ask; apply rechecks them.
func refreshRelayTrust(ctx context.Context, c *client.Client, origin string, ask prompter) relayReport {
	store := credential.New(utils.UptermStateDir())
	_, err := store.LoadRelayTrust(origin)
	if err != nil && !errors.Is(err, credential.ErrNotFound) {
		return relayUpdateFailure("~/.ssh/known_hosts", err)
	}
	if errors.Is(err, credential.ErrNotFound) && (ask == nil || !ask.interactive()) {
		if ask == nil {
			return relayReport{}
		}
		return relayReport{said: []string{"Plain ssh was not set up: upterm asks before it trusts a relay, and there is no terminal to ask in. Run " + hint("upterm login", "", origin) + " in a terminal to set it up."}}
	}
	file, err := hostkeys.UserFile()
	if err != nil {
		return relayUpdateFailure("~/.ssh/known_hosts", err)
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	m, err := c.RelayKeys(fetchCtx)
	cancel()
	if err != nil {
		if ask == nil {
			command.Logger(ctx).Warn("could not fetch the Upterm Cloud relay's host keys", "service", origin, "error", err)
			return relayReport{}
		}
		return relayReport{warnings: []string{"Could not fetch " + origin + "'s relay keys, so plain ssh was not set up. Run " + hint("upterm login", "", origin) + " again to retry."}}
	}
	if m.Relay == (protocol.RelayAddress{}) {
		return relayReport{}
	}
	// Consent follows a fresh advisory snapshot after the request. No value
	// from this read is passed as authority to the locked apply.
	trust, err := store.LoadRelayTrust(origin)
	if err != nil && !errors.Is(err, credential.ErrNotFound) {
		return relayUpdateFailure(file, err)
	}
	if err == nil && sameRelay(trust, m.Relay) {
		return applyRelayKeys(ctx, store, file, origin, m, false)
	}
	if ask == nil || !ask.interactive() {
		return relayDifferent(origin, m.Relay)
	}
	keys, err := protocol.RelayHostKeys(m.HostKeys)
	if err != nil {
		return relayUpdateFailure(file, err)
	}
	applying := hostkeys.Applying(hostkeys.SearchFiles(), hostkeys.Address{Host: m.Relay.Host, Port: m.Relay.Port}, keys)
	if !ask.confirm(relayQuestion(origin, file, m.Relay, applying)) {
		return relayReport{said: []string{"Nothing was added. Run " + hint("upterm login", "", origin) + " again to be asked again."}}
	}
	return applyRelayKeys(ctx, store, file, origin, m, true)
}

// relayQuestion asks to trust the relay at a, naming between its first and
// last lines each line that already makes ssh trust a key there: what it
// trusts, and what it matched, the address with its port or the host alone.
func relayQuestion(origin, file string, a protocol.RelayAddress, lines []hostkeys.AppliedLine) string {
	question := []string{fmt.Sprintf("%s says its sessions are reached through the relay %s (port %d).", origin, a.Host, a.Port)}
	withPort := net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
	for _, line := range lines {
		address := withPort
		if line.HostOnly {
			address = a.Host
		}
		switch {
		case line.Authority:
			question = append(question, loginKeyDisplay(fmt.Sprintf("%s:%d already trusts host certificates signed by a key (%s) for %s.", line.File, line.Line, line.Fingerprint, address)))
		case line.Published:
			question = append(question, loginKeyDisplay(fmt.Sprintf("%s:%d already trusts a key (%s) for %s that %s also publishes.", line.File, line.Line, line.Fingerprint, address, origin)))
		default:
			question = append(question, loginKeyDisplay(fmt.Sprintf("%s:%d already trusts a different key (%s) for %s.", line.File, line.Line, line.Fingerprint, address)))
		}
	}
	question = append(question, fmt.Sprintf("Trust that relay's host keys for plain ssh? upterm would keep them in %s. [y/N]", loginKeyDisplay(file)))
	return strings.Join(question, "\n")
}

// applyRelayKeys serializes every write predicate with the known-hosts file.
// The record is saved first so a failed line write cannot lower the floor.
func applyRelayKeys(ctx context.Context, store *credential.Store, file, origin string, m protocol.RelayKeyManifest, authorize bool) relayReport {
	if m.Relay == (protocol.RelayAddress{}) {
		return relayReport{}
	}
	keys, err := protocol.RelayHostKeys(m.HostKeys)
	if err != nil {
		return relayUpdateFailure(file, err)
	}
	lockCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	release, err := hostkeys.Lock(lockCtx, file)
	if err != nil {
		return relayUpdateFailure(file, err)
	}
	defer release()
	trust, err := store.LoadRelayTrust(origin)
	if err != nil && !errors.Is(err, credential.ErrNotFound) {
		return relayUpdateFailure(file, err)
	}
	recorded := err == nil
	_, marked, _, err := hostkeys.Marked(file, origin)
	if err != nil {
		return relayUpdateFailure(file, err)
	}
	floor := max(trust.Sequence, marked)
	if m.Sequence < floor {
		return relayReport{warnings: []string{origin + " published an older set of relay keys than upterm has already used; known_hosts was left as it is."}}
	}
	a := hostkeys.Address{Host: m.Relay.Host, Port: m.Relay.Port}
	holder, err := hostkeys.Holder(file, a)
	if err != nil {
		return relayUpdateFailure(file, err)
	}
	if holder != "" && holder != origin {
		return relayReport{said: []string{fmt.Sprintf("%s is already trusted for %s, so upterm added nothing for %s.", net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))), holder, origin)}}
	}
	if !authorize && (!recorded || !sameRelay(trust, m.Relay)) {
		return relayDifferent(origin, m.Relay)
	}
	next := credential.RelayTrust{Version: credential.LoginVersion, ServiceURL: origin, Host: a.Host, Port: a.Port, Sequence: m.Sequence}
	if err := store.SaveRelayTrust(origin, next); err != nil {
		return relayUpdateFailure(file, err)
	}
	changed, err := hostkeys.Sync(file, origin, a, m.Sequence, keys)
	if err != nil {
		return relayUpdateFailure(file, err)
	}
	report := relayReport{}
	if authorize && changed {
		report.said = append(report.said, loginKeyDisplay(fmt.Sprintf("Added the relay's host keys to %s. Plain ssh to %s will not ask about them; upterm refreshes them whenever you use Upterm Cloud.", file, a.Host)))
	}
	for _, stray := range hostkeys.Stray(hostkeys.SearchFiles(), a, keys) {
		var warning string
		address := net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port)))
		if stray.Authority {
			warning = fmt.Sprintf("%s:%d trusts host certificates signed by a key (%s) that %s does not publish, for %s. Review that line and remove it by hand if it is not yours.", stray.File, stray.Line, stray.Fingerprint, origin, address)
		} else {
			warning = fmt.Sprintf("%s:%d trusts another key (%s) for %s that %s does not publish. Review that line and remove it by hand if it is not yours.", stray.File, stray.Line, stray.Fingerprint, address, origin)
		}
		report.warnings = append(report.warnings, loginKeyDisplay(warning))
	}
	return report
}
