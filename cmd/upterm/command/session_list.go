package command

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"unicode"

	"github.com/charmbracelet/x/ansi"
	"github.com/owenthereal/upterm/cmd/upterm/command/internal/tui"
	"github.com/owenthereal/upterm/host/sessiondir"
	"github.com/owenthereal/upterm/utils"
)

// sessionRow is one line of the session table.
type sessionRow struct {
	Current                                           bool
	Name, Status, SessionID, Command, Relay, Computer string
}

// sessionRows are the rows of the listing's sessions, in its order. A
// reconnecting session's status is its word alone: why and since when is what
// `session info` is for. A delegated session's ID column is its guest
// address, from its record: its session ID is a routing ID, which nobody
// joins by.
func sessionRows(sessions []tui.SessionDetail) []sessionRow {
	rows := make([]sessionRow, len(sessions))
	for i, s := range sessions {
		id := s.SessionID
		if s.Delegation != nil {
			id = s.Delegation.GuestAddress
		}
		rows[i] = sessionRow{
			Current:   s.IsCurrent,
			Name:      s.Name,
			Status:    s.Status,
			SessionID: id,
			Command:   s.Command,
			Relay:     s.Host,
		}
	}
	return rows
}

// The columns of the session table. The first holds the mark of the current
// session ahead of its name, so a name starts where the header's does for
// every row.
const (
	columnCommand = 3
	columnRelay   = 4

	// columnGap is the padding between columns.
	columnGap = 2

	currentMark = "* "
	noMark      = "  "
)

var sessionTableHeader = []string{noMark + "NAME", "STATUS", "SESSION ID", "COMMAND", "RELAY"}

// writeSessionTable prints the header and every row. width > 0 (a terminal)
// shortens COMMAND and RELAY cells with "…" to fit; NAME and SESSION ID are
// never cut; width 0 (not a terminal) shortens nothing.
//
// A name and an ID are what a person copies out of the table and what the next
// command is given, so a terminal too narrow for them is a table that runs
// past its edge, not one that names a session wrongly. Whatever width is left
// after them goes to COMMAND and RELAY, and when none is, they are "…".
func writeSessionTable(w io.Writer, rows []sessionRow, width int) {
	writeSessionTableColumns(w, rows, width, false)
}

// writeSessionTableColumns includes COMPUTER only for an --all listing.
func writeSessionTableColumns(w io.Writer, rows []sessionRow, width int, all bool) {
	header := sessionTableHeader
	if all {
		header = append(slices.Clone(header), "COMPUTER")
	}
	lines := make([][]string, 0, len(rows)+1)
	lines = append(lines, header)
	for _, r := range rows {
		mark := noMark
		if r.Current {
			mark = currentMark
		}
		cells := []string{mark + oneLine(r.Name), oneLine(r.Status), oneLine(r.SessionID), oneLine(r.Command), oneLine(r.Relay)}
		if all {
			cells = append(cells, oneLine(r.Computer))
		}
		lines = append(lines, cells)
	}
	if width > 0 {
		if all {
			fitAllToWidth(lines, width)
		} else {
			fitToWidth(lines, width)
		}
	}

	// Padded by hand, to each column's width in terminal columns: tabwriter
	// pads by characters, which leaves the columns after a cell holding a wide
	// character or a combining mark out of line.
	widths := make([]int, len(header))
	for c := range widths {
		widths[c] = columnWidth(lines, c)
	}
	for _, cells := range lines {
		var line strings.Builder
		for c, cell := range cells {
			line.WriteString(cell)
			if c < len(cells)-1 {
				line.WriteString(strings.Repeat(" ", widths[c]-ansi.StringWidth(cell)+columnGap))
			}
		}
		// A row with no relay would end in the padding of the cell before it.
		_, _ = fmt.Fprintln(w, strings.TrimRight(line.String(), " "))
	}
}

// oneLine makes a cell safe to print on one row: a command can hold a newline
// or a tab, which would split its row or push the columns after it out of
// line, and an escape sequence, which a terminal would act on. It runs before a
// cell is measured, because the width functions skip an escape sequence: a cell
// still holding one would be measured as less than it prints.
func oneLine(cell string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, cell)
}

// fitToWidth shortens the COMMAND and RELAY cells of the rows (every line but
// the header's) so a line is no wider than width, where the cells before them
// leave room for that. The header is not cut: it names the column.
//
// What the two columns have is shared so that neither is squeezed while the
// other has room it is not using: a column that fits in half keeps its whole
// width and the other takes the rest.
//
// Neither goes below its header's width. A column is never narrower than its
// header, so a cell cut to less would leave the column as wide as it was and
// the rows past the edge for nothing. When the room is less than the two
// headers together, that is the width they get, and the table is as wide as
// its header line.
func fitToWidth(lines [][]string, width int) {
	before := 0
	for c := range columnCommand {
		before += columnWidth(lines, c) + columnGap
	}
	command, relay := columnWidth(lines, columnCommand), columnWidth(lines, columnRelay)
	room := width - before - columnGap
	if command+relay <= room {
		return
	}

	commandMin := ansi.StringWidth(sessionTableHeader[columnCommand])
	relayMin := ansi.StringWidth(sessionTableHeader[columnRelay])
	room = max(room, commandMin+relayMin)
	half := room / 2
	var commandLimit, relayLimit int
	switch {
	case command <= half:
		commandLimit, relayLimit = command, room-command
	case relay <= half:
		commandLimit, relayLimit = room-relay, relay
	default:
		commandLimit, relayLimit = room-half, half
	}
	// The side below its header takes what it lacks from the other, which has
	// it: the room is at least both headers.
	switch {
	case commandLimit < commandMin:
		commandLimit, relayLimit = commandMin, room-commandMin
	case relayLimit < relayMin:
		commandLimit, relayLimit = room-relayMin, relayMin
	}
	for _, line := range lines[1:] {
		line[columnCommand] = shorten(line[columnCommand], commandLimit)
		line[columnRelay] = shorten(line[columnRelay], relayLimit)
	}
}

// columnWidth is the width of the widest cell of column c, in terminal
// columns.
func columnWidth(lines [][]string, c int) int {
	w := 0
	for _, line := range lines {
		w = max(w, ansi.StringWidth(line[c]))
	}
	return w
}

// shorten cuts cell to limit terminal columns, the last of them "…", when it
// is wider. The cut falls between the characters as they are drawn, never
// inside one, so a wide character that would straddle the limit is dropped
// whole and the cell comes out a column short.
func shorten(cell string, limit int) string {
	return ansi.Truncate(cell, limit, "…")
}

// listInfos is listSessions for `-o json`: the `session info` object of every
// session that exists right now. Each is built as `session info` builds it,
// from the record and then from the daemon's answer where the session
// answers in time, so a script reads the same fields from either command.
func listInfos(ctx context.Context, runtimeRoot, stateRoot string) ([]sessionInfo, error) {
	// Bounded on its own, as listSessions' is: the registry and each socket
	// are separate things a stopped process can hold.
	listCtx, cancel := context.WithTimeout(ctx, sessionQueryTimeout)
	defer cancel()

	records, err := sessiondir.ListLive(listCtx, stateRoot)
	if err != nil {
		return nil, err
	}

	// Never nil: no sessions is an empty array to a script, not null.
	infos := make([]sessionInfo, 0, len(records))
	for i := range records {
		infos = append(infos, listedInfo(ctx, runtimeRoot, &records[i]))
	}
	return infos, nil
}

// listedInfo is the object for one listed session. Per socket, so that one
// that never answers costs the listing its own wait and no other session's.
func listedInfo(ctx context.Context, runtimeRoot string, rec *sessiondir.Record) sessionInfo {
	ctx, cancel := context.WithTimeout(ctx, sessionQueryTimeout)
	defer cancel()

	info, _, err := heldInfo(ctx, runtimeRoot, rec)
	if err != nil {
		// No path to dial is a reason to report the record, not to leave the
		// session out of a listing of what exists.
		return infoFromRecord(rec, rec.Status)
	}
	return info
}

// writeSessionsJSON writes the objects as one array, indented as `session
// info` indents its object.
func writeSessionsJSON(w io.Writer, infos []sessionInfo) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(infos)
}

// fitAllToWidth shares the space after the identity columns between COMMAND,
// RELAY and COMPUTER, never cutting a column below its header's width.
func fitAllToWidth(lines [][]string, width int) {
	room := width
	for c := range columnCommand {
		room -= columnWidth(lines, c) + columnGap
	}
	room -= (len(lines[0]) - columnCommand - 1) * columnGap
	limits := make([]int, len(lines[0]))
	widths := make([]int, len(lines[0]))
	for c := columnCommand; c < len(limits); c++ {
		limits[c] = ansi.StringWidth(lines[0][c])
		widths[c] = columnWidth(lines, c)
		room -= limits[c]
	}
	for room > 0 {
		grew := false
		for c := columnCommand; c < len(limits) && room > 0; c++ {
			if limits[c] < widths[c] {
				limits[c]++
				room--
				grew = true
			}
		}
		if !grew {
			break
		}
	}
	for _, line := range lines[1:] {
		for c := columnCommand; c < len(limits); c++ {
			line[c] = shorten(line[c], limits[c])
		}
	}
}

// listRemoteSessions leaves out only the exact delegated sessions held here.
// Read the records themselves: a daemon's answer can suppress a delegation
// from its display, but cannot change the identity the record holds.
func listRemoteSessions(ctx context.Context, ext *Extension, warnings io.Writer) ([]RemoteSession, error) {
	listCtx, cancel := context.WithTimeout(ctx, sessionQueryTimeout)
	defer cancel()
	records, err := sessiondir.ListLive(listCtx, utils.UptermStateDir())
	if err != nil {
		return nil, err
	}
	type identity struct{ service, account, session string }
	local := make(map[identity]bool)
	for _, r := range records {
		if d := r.Delegation; d != nil {
			local[identity{d.Service, d.Account, d.ExternalSessionID}] = true
		}
	}
	sessions, err := ext.RemoteSessions(ctx, warnings)
	if err != nil {
		// The hook supplies the message; list owns its reporting and status.
		return nil, errors.New(err.Error())
	}
	remote := make([]RemoteSession, 0, len(sessions))
	for _, s := range sessions {
		if !local[identity{s.Service, s.Account, s.SessionID}] {
			remote = append(remote, s)
		}
	}
	slices.SortStableFunc(remote, func(a, b RemoteSession) int { return strings.Compare(a.Address, b.Address) })
	return remote, nil
}

func remoteSessionInfo(s RemoteSession) sessionInfo {
	host, port, err := net.SplitHostPort(s.Relay)
	if err != nil {
		host, port = s.Relay, "22"
	}
	sshCommand := "ssh " + s.Address + "@" + host
	if port != "22" {
		sshCommand += " -p " + port
	}
	return sessionInfo{
		Name: s.Name, Status: s.Status, Command: s.Command, Host: s.Relay, Computer: s.Computer,
		Delegation: &delegationInfo{
			Authority: s.Authority, Service: s.Service, Account: s.Account, Login: s.Login,
			ExternalSessionID: s.SessionID, GuestAddress: s.Address, SSHCommand: sshCommand,
			Links: []delegationLink{}, Notes: []string{},
		},
	}
}
