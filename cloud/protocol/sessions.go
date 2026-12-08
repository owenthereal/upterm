package protocol

import (
	"errors"
	"strings"
)

// SessionsPath is where a credential lists its account's sessions, a page at
// a time.
const SessionsPath = "/v1/sessions"

// MaxSessionListBytes bounds one encoded page, under the 64 KiB a client reads.
const MaxSessionListBytes = 60 << 10

var (
	// ErrInvalidRelayAddress is a relay address that is not a canonical
	// hostname or IP literal with a nonzero port.
	ErrInvalidRelayAddress = errors.New("invalid relay address")
	// ErrInvalidSessionList is a session list that is malformed or not
	// answered to the login it is checked against.
	ErrInvalidSessionList = errors.New("invalid Cloud session list")
)

// RelayAddress is where guests reach a relay, without the host keys a
// RelayDescriptor pins.
type RelayAddress struct {
	Host string `json:"host"` // DNS hostname or IP literal, nothing else
	Port uint16 `json:"port"`
}

// Validate checks the address as RelayDescriptor checks its own: a canonical
// hostname or IP literal and a nonzero port.
func (a RelayAddress) Validate() error {
	if host, ok := canonicalHost(a.Host); !ok || host != a.Host || a.Port == 0 {
		return ErrInvalidRelayAddress
	}
	return nil
}

// UnmarshalJSON ignores fields a newer service adds, but host and port must
// each appear once, under their exact names.
func (a *RelayAddress) UnmarshalJSON(data []byte) error {
	type wire RelayAddress
	var next wire
	fields := []string{"host", "port"}
	present, err := DecodeFields(data, &next, fields, true)
	if err != nil || !allPresent(present, fields) {
		return ErrInvalidRelayAddress
	}
	*a = RelayAddress(next)
	return nil
}

// SessionSummary is one session of an account's list: what the account
// needs to recognize it and reach it. Labels are display-only.
type SessionSummary struct {
	SessionID        string `json:"session_id"`
	CanonicalAddress string `json:"canonical_address"`
	CommandLabel     string `json:"command_label"`
	Phase            string `json:"phase"`
	LoginID          string `json:"login_id"`
	LoginLabel       string `json:"login_label"`
}

// UnmarshalJSON ignores fields a newer service adds, but each known field
// must appear once, under its exact name.
func (s *SessionSummary) UnmarshalJSON(data []byte) error {
	type wire SessionSummary
	var next wire
	fields := []string{"session_id", "canonical_address", "command_label", "phase", "login_id", "login_label"}
	present, err := DecodeFields(data, &next, fields, true)
	if err != nil || !allPresent(present, fields) {
		return ErrInvalidSessionList
	}
	*s = SessionSummary(next)
	return nil
}

// SessionList is one page of an account's sessions, and the relay guests
// reach them through.
type SessionList struct {
	Relay    RelayAddress     `json:"relay"`
	Sessions []SessionSummary `json:"sessions"`
	// Next is the cursor of the following page: the request's after value.
	// Empty on the last page.
	Next string `json:"next,omitempty"`
}

// Validate checks a list answered to the login of username.
func (l SessionList) Validate(username string) error {
	if name, err := NormalizeUsername(username); err != nil || name != username {
		return ErrInvalidSessionList
	}
	if l.Relay.Validate() != nil || l.Next != "" && !ValidUUID(l.Next) {
		return ErrInvalidSessionList
	}
	for _, s := range l.Sessions {
		if !ValidUUID(s.SessionID) || !ValidUUID(s.LoginID) || !validOwnAddress(s.CanonicalAddress, username) {
			return ErrInvalidSessionList
		}
		if s.Phase != "starting" && s.Phase != "ready" {
			return ErrInvalidSessionList
		}
		if !validDisplay(s.CommandLabel, 128, false) || !validDisplay(s.LoginLabel, 64, false) {
			return ErrInvalidSessionList
		}
	}
	return nil
}

// validOwnAddress reports whether address is username's own session address:
// username, "+", and a session name already in canonical form.
func validOwnAddress(address, username string) bool {
	name, ok := strings.CutPrefix(address, username+"+")
	if !ok {
		return false
	}
	canonical, err := NormalizeSessionName(name)
	return err == nil && canonical == name
}

// UnmarshalJSON ignores fields a newer service adds, but each known field
// must appear once, under its exact name; relay and sessions are required,
// and next, when present, is not empty, since an empty one is never written.
// Decoding goes into a temporary value, so a failure leaves the receiver alone.
func (l *SessionList) UnmarshalJSON(data []byte) error {
	type wire SessionList
	var next wire
	required := []string{"relay", "sessions"}
	present, err := DecodeFields(data, &next, append(required, "next"), true)
	if err != nil || !allPresent(present, required) || present["next"] && next.Next == "" {
		return ErrInvalidSessionList
	}
	*l = SessionList(next)
	return nil
}
