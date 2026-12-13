package cli

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/host"
	"github.com/owenthereal/upterm/host/sessiondir"
	"github.com/owenthereal/upterm/utils"
)

// The names of the Upterm Cloud flags on upterm host.
const (
	asFlag          = "as"
	loginServerFlag = "login-server"
)

// cloudModeConflicts is every anonymous-session option Cloud mode replaces,
// in the order a refusal names the first one supplied: the relay and how it
// is trusted, then who may join, the per-service user flags last, in the
// order of their names. flags is upterm host's, as Prepare is told them.
func cloudModeConflicts(flags map[string]command.FlagValue) []string {
	names := []string{"server", "known-hosts", "skip-host-key-check", "proxy", "authorized-keys", "authorized-user"}
	// Derived, as upterm's own list of them is: a per-service flag missing
	// here would reach a Cloud run, which ignores it, rather than be refused.
	var services []string
	for name := range flags {
		if strings.HasSuffix(name, "-user") && !slices.Contains(names, name) {
			services = append(services, name)
		}
	}
	slices.Sort(services)
	return append(names, services...)
}

// prepare is upterm host's decision, in the process it runs in, about a run:
// a Cloud run exactly when --as is given, whose flags are checked
// before anything starts: no anonymous-session option on the command line, a
// name, and an Upterm Cloud service. Anonymous-session settings from env or
// config are ignored.
func prepare(ctx context.Context, opts command.HostOptions) (command.Prepared, error) {
	as := opts.Extension[asFlag]
	if as.Source != command.SourceCommandLine {
		return command.Prepared{}, nil
	}
	if as.Value == "" {
		return command.Prepared{}, errors.New("invalid --as: a name is required")
	}
	var notices []string
	for _, name := range cloudModeConflicts(opts.Flags) {
		v, ok := opts.Flags[name]
		if !ok || v.Source == command.SourceDefault {
			continue
		}
		if v.Source == command.SourceCommandLine {
			return command.Prepared{}, cloudMessage("Hosting on Upterm Cloud (--as) cannot be combined with " + flagSource(name, v.Source) + ".\n" +
				"Run without --as to use that option.")
		}
		notices = append(notices, "ignoring "+flagSource(name, v.Source)+": this session is hosted through Upterm Cloud (--as)")
	}
	name, err := asName(as.Value)
	if err != nil {
		return command.Prepared{}, err
	}
	service := opts.Extension[loginServerFlag]
	origin, c, err := chosenService(service.Value, service.Source != command.SourceDefault)
	if err != nil {
		return command.Prepared{}, err
	}
	if _, err := credential.New(utils.UptermStateDir()).Load(origin); err == nil {
		report := refreshRelayTrust(ctx, c, origin, nil)
		notices = append(notices, report.said...)
		notices = append(notices, report.warnings...)
	}
	return command.Prepared{Delegated: true, DefaultName: name, Notices: notices, Payload: []byte(origin)}, nil
}

// errAsName refuses an --as that is not a name, saying what one is without
// repeating the value given.
const errAsName = cloudMessage(`invalid --as: give a name of up to 63 letters, digits, ".", "_" or "-", starting with a letter or digit and not ending in ".", such as --as work. Your username is added for you; leave it out.`)

// asName is the name --as gives, normalized, or errAsName.
func asName(value string) (string, error) {
	name, err := protocol.NormalizeSessionName(value)
	if err != nil {
		return "", errAsName
	}
	return name, nil
}

// flagSource names where the value of the flag name, supplied from source,
// came from, as the notice for an ignored env or config value names it:
// --name from the command line, else its UPTERM_ variable, else its key in
// the config file.
func flagSource(name string, source command.FlagSource) string {
	switch source {
	case command.SourceCommandLine:
		return "--" + name
	case command.SourceEnv:
		return "UPTERM_" + strings.ToUpper(strings.ReplaceAll(name, "-", "_"))
	}
	return fmt.Sprintf("the %s key in %s", name, utils.UptermConfigFilePath())
}

const (
	// startAttempts bounds how many times one invocation sends its start:
	// once, and again after each outcome it couldn't learn.
	startAttempts = 3
	// startRetryWait is how long an invocation waits before it sends a start
	// again.
	startRetryWait = 2 * time.Second
	// runningCheckTimeout bounds each look for a session running here at the
	// session address: one that can't be made in that long is one that can't
	// tell.
	runningCheckTimeout = 5 * time.Second
)

var (
	errReservationExpired = cloudMessage("The Upterm Cloud reservation expired before startup. No command was launched. Run the host command again.")
	errStartUnknown       = cloudMessage("Upterm Cloud start outcome is unknown. No command was launched. Run the host command again; Upterm Cloud will check the address before starting.")
	errOwnershipUnchecked = cloudMessage("Could not verify local session ownership. No Cloud session was replaced.")
)

// What a Cloud session's record shows about it, which upterm's banner,
// session info and notices name it by: the service's setup page, and the
// line about it under the ways in.
const (
	cloudAuthority = "Upterm Cloud"
	setupLinkLabel = "Add another device"
)

// broker places a Cloud run's daemon's run: it reserves a Cloud session for
// it at its session address, on its service, with the CLI login for that
// service.
type broker struct {
	origin string
	client *client.Client
	name   string
	logger *slog.Logger
}

// newBroker is the Broker of a Cloud run's daemon, from the --as its parent
// was given and the service prepare resolved. The login is read when the
// run is placed, and its credential goes no further than the request: not into the
// placement, the session, the record, a log or an error.
func newBroker(ctx context.Context, h command.Handoff) (host.Broker, error) {
	origin, c, err := cloudService(string(h.Payload))
	if err != nil {
		return nil, err
	}
	name, err := asName(h.Options.Extension[asFlag].Value)
	if err != nil {
		return nil, err
	}
	return &broker{origin: origin, client: c, name: name, logger: command.Logger(ctx)}, nil
}

// Place reserves the Cloud session run starts as. A start whose outcome it
// couldn't learn is sent again, unchanged, by the same invocation; every
// invocation is an operation of its own.
//
// A session running here at the session address is never replaced: a start
// looks for one first, and for as long as it looks, and until its own
// session is published where the next start looks, it holds the session
// address's start lock, so two starts can't each find none. When Upterm Cloud
// answers that this login's own session holds the session address and none is
// running here, that session's process is gone, and the start replaces it,
// as an operation of its own naming exactly that session.
func (b *broker) Place(ctx context.Context, run host.Run) (host.Placement, error) {
	stateRoot := utils.UptermStateDir()
	login, err := credential.New(stateRoot).Load(b.origin)
	if errors.Is(err, credential.ErrNotFound) {
		return host.Placement{}, cloudMessage(fmt.Sprintf("Not logged in to %s. Run %s first.", b.origin, hint("upterm login", "", b.origin)))
	}
	if err != nil {
		return host.Placement{}, err
	}
	lock, err := sessiondir.LockDelegatedStart(ctx, stateRoot, b.origin, login.AccountID, b.name)
	if err != nil {
		if ctx.Err() != nil {
			return host.Placement{}, err
		}
		b.logger.Warn("could not take the session address's start lock", "error", err)
		return host.Placement{}, errOwnershipUnchecked
	}
	started, err := startUnlessRunning(ctx, b.client, b.origin, login, b.name, run, b.logger)
	if err != nil {
		_ = lock.Release()
		return host.Placement{}, err
	}
	p := cloudPlacement(b.origin, login, started)
	p.Published = func() { _ = lock.Release() }
	return p, nil
}

// cloudStart is a start Upterm Cloud committed, and when the request it
// answered was sent.
type cloudStart struct {
	result protocol.StartResult
	sentAt time.Time
}

// cloudPlacement is where start placed a run of login on origin:
// the relay it reserved and the keys it pins there, the Cloud session, the
// address guests reach it at, and what its record shows.
func cloudPlacement(origin string, login credential.Login, start cloudStart) host.Placement {
	r := start.result
	return host.Placement{
		RoutingID:    r.RoutingID,
		Relay:        net.JoinHostPort(r.Relay.Host, strconv.Itoa(int(r.Relay.Port))),
		Trust:        host.InitialTrust{Keys: r.Relay.HostKeys, Sequence: r.RelayManifestSequence, SentAt: start.sentAt},
		Protocol:     protocol.CloudProtocol,
		ExternalID:   r.Session.SessionID,
		GuestAddress: r.CanonicalAddress,
		Association: sessiondir.DelegationAssociation{
			Service:             origin,
			Account:             r.Session.AccountID,
			Login:               login.LoginID,
			SupersededSessionID: r.SupersededSessionID,
		},
		Display: sessiondir.DelegationDisplay{
			Authority: cloudAuthority,
			Links:     []sessiondir.DelegationLink{{Label: setupLinkLabel, URL: origin + "/setup"}},
			Notes:     []string{},
		},
	}
}

// startUnlessRunning starts name for run with login on origin, unless a
// session running here is name already. A start Upterm Cloud refuses as
// occupied by this login's own session, which nothing running here is, is sent
// once more as a new operation superseding exactly that session. That is the
// whole of it: whatever Upterm Cloud answers then is what this start says.
func startUnlessRunning(ctx context.Context, c *client.Client, origin string, login credential.Login, name string, run host.Run, logger *slog.Logger) (cloudStart, error) {
	if err := notRunningHere(ctx, origin, login, name, logger); err != nil {
		return cloudStart{}, err
	}
	operation, err := newOperationID()
	if err != nil {
		return cloudStart{}, err
	}
	request := protocol.StartRequest{
		OperationID:       operation,
		SessionName:       name,
		RunPublicKey:      run.RunKey.Marshal(),
		RoutingID:         run.RoutingID,
		CommandLabel:      commandLabel(run.Command),
		ForceCommandLabel: commandLabel(run.ForceCommand),
		Capabilities:      run.Capabilities,
	}
	started, err := startCloudSession(ctx, c, login, request, logger)
	var occupied *client.APIError
	if errors.As(err, &occupied) && occupied.Code == protocol.CodeAddressOccupied &&
		occupied.CurrentLoginID == login.LoginID && occupied.CurrentSessionID != "" {
		// Looked for again, though the lock has been held since the first
		// look: what is replaced is only ever a session nothing here was
		// found running as, the moment before.
		if err := notRunningHere(ctx, origin, login, name, logger); err != nil {
			return cloudStart{}, err
		}
		if request.OperationID, err = newOperationID(); err != nil {
			return cloudStart{}, err
		}
		request.SupersedeSessionID = occupied.CurrentSessionID
		logger.Info("superseding this login's Cloud session, which nothing running here is", "superseded", occupied.CurrentSessionID)
		started, err = startCloudSession(ctx, c, login, request, logger)
	}
	if err != nil {
		return cloudStart{}, startError(err, origin, login, name)
	}
	return started, nil
}

// notRunningHere is nil when no session running here is at the session address
// name of login's account on origin, whichever login started it. When one is,
// it is the conflict naming that session; when that can't be told, because a
// running session's record can't be read or its lock tested, it is
// errOwnershipUnchecked. Running is what sessiondir.LiveDelegatedSessions says
// it is: a held lock, never a record's status or pid.
func notRunningHere(ctx context.Context, origin string, login credential.Login, name string, logger *slog.Logger) error {
	checkCtx, cancel := context.WithTimeout(ctx, runningCheckTimeout)
	defer cancel()
	live, err := sessiondir.LiveDelegatedSessions(checkCtx, utils.UptermStateDir())
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		logger.Warn("could not tell whether a session running here is at the session address", "error", err)
		return errOwnershipUnchecked
	}
	for _, rec := range live {
		if rec.Delegation.Service != origin || rec.Delegation.Account != login.AccountID {
			continue
		}
		address, err := protocol.ParseAddress(rec.Delegation.GuestAddress)
		if err != nil || address.Kind != protocol.SessionAddress {
			logger.Warn("a session running here names a session address upterm can't read", "session", rec.Name)
			return errOwnershipUnchecked
		}
		if address.Name == name {
			return cloudMessage(sessionAddress(login, name) + " is already running on this computer as " + rec.Name + ".\n" +
				"Stop it with: upterm session stop " + rec.Name)
		}
	}
	return nil
}

// sessionAddress is the session address name has under login's username.
func sessionAddress(login credential.Login, name string) string {
	username, _ := protocol.NormalizeUsername(login.Username)
	return username + "+" + name
}

// startCloudSession sends request, and sends it again, unchanged, after an
// outcome it couldn't learn, startAttempts times at most. The start it
// returns is sent at the time the request that committed it was.
func startCloudSession(ctx context.Context, c *client.Client, login credential.Login, request protocol.StartRequest, logger *slog.Logger) (cloudStart, error) {
	for attempt := 1; ; attempt++ {
		sentAt := time.Now()
		result, err := c.Start(ctx, login.AccountID, login.Credential, request)
		if err == nil || !startUnknown(err) || ctx.Err() != nil || attempt == startAttempts {
			return cloudStart{result: result, sentAt: sentAt}, err
		}
		logger.Warn("the Upterm Cloud start's outcome is unknown; sending the same start again", "attempt", attempt, "error", err)
		if err := sleepContext(ctx, startRetryWait); err != nil {
			return cloudStart{}, err
		}
	}
}

// startUnknown is a start whose outcome is unknown: no complete answer, an
// answer this client can't use, or a service failing. Upterm Cloud may have
// committed it, and answers the same start sent again with what it committed.
func startUnknown(err error) bool {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode >= http.StatusInternalServerError
	}
	return errors.Is(err, client.ErrUnavailable) || errors.Is(err, client.ErrInvalidResponse)
}

// startError says what a failed start means, in upterm's words: never a
// response body. name is the normalized session name, and the address a
// conflict names is under login's username.
func startError(err error, origin string, login credential.Login, name string) error {
	address := sessionAddress(login, name)
	belongsElsewhere := cloudMessage(address + " is held by a session from an earlier or different login.\n" +
		"Stop that session at " + origin + ", then try again.")
	notAccepted := cloudMessage(fmt.Sprintf("Upterm Cloud did not accept the CLI login for %s. Run %s again.", origin, hint("upterm login", "", origin)))
	var apiErr *client.APIError
	switch {
	case errors.Is(err, client.ErrReservationExpired):
		return errReservationExpired
	case errors.As(err, &apiErr):
		switch apiErr.Code {
		case protocol.CodeAddressOccupied:
			// Another login's session is the only occupant this can say is
			// someone else's. This login's own reaches here only when
			// Upterm Cloud named no session to supersede, or still found the
			// address occupied once one was: nothing here can say whose that
			// is.
			if apiErr.CurrentLoginID != "" && apiErr.CurrentLoginID != login.LoginID {
				return belongsElsewhere
			}
			return errOwnershipUnchecked
		case protocol.CodeDifferentLogin:
			return belongsElsewhere
		case protocol.CodePredecessorChanged:
			return cloudMessage(address + " changed while starting. No session was replaced.\n" +
				"Run " + hint("upterm session list", "--all", origin) + " to see it, then try again.")
		}
		switch code := apiErr.StatusCode; {
		case code == http.StatusGone:
			return errReservationExpired
		case code == http.StatusUnauthorized:
			return notAccepted
		case code == http.StatusTooManyRequests:
			return errCloudUnavailable
		case code >= http.StatusInternalServerError:
			return errStartUnknown
		}
		return cloudMessage(fmt.Sprintf("Upterm Cloud refused to start the session (HTTP %d). No command was launched.", apiErr.StatusCode))
	case startUnknown(err):
		return errStartUnknown
	}
	return err
}

// newOperationID is a random version 4 UUID, in the one spelling
// Upterm Cloud accepts.
func newOperationID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// maxCommandLabel is the longest label Upterm Cloud takes.
const maxCommandLabel = 128

// commandLabel is how Upterm Cloud shows command: its program's name, with no
// directory, no argument and nothing unprintable, cut to what a label holds.
// "" for no command.
func commandLabel(command []string) string {
	if len(command) == 0 {
		return ""
	}
	var b strings.Builder
	for _, r := range filepath.Base(command[0]) {
		if !unicode.IsPrint(r) || b.Len()+utf8.RuneLen(r) > maxCommandLabel {
			continue
		}
		b.WriteRune(r)
	}
	if strings.TrimSpace(b.String()) == "" {
		return "command"
	}
	return b.String()
}
