package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
)

var (
	ErrInvalidStart = errors.New("invalid Cloud session start")
	// ErrReservationExpired is a start result whose activation deadline had
	// already passed when it arrived. Nothing may launch under it: the next
	// attempt is a new invocation with a new operation.
	ErrReservationExpired = errors.New("the Cloud reservation expired before startup")
)

// maxRelayHostKeys bounds the relay's host key pins in a start result.
const maxRelayHostKeys = 16

// routingIDLen is the length of a derived session ID. It matches the shape of
// random IDs the relay issues today, so connect strings and tooling don't
// change.
const routingIDLen = 20 // the shape of uniuri.NewLen(uniuri.UUIDLen)

// The bounds on a start request's grants are wire syntax only. The limits the
// service applies to a session's grants are its own, configured and lower.
const (
	maxGrants        = 1000
	maxGrantKeys     = 1000
	maxGrantKeyBytes = 4096
	maxGitHubUser    = 39
)

// StartRequest reserves a Cloud session for one host run under a named
// destination. RunPublicKey is canonical SSH wire data (base64 in JSON) of the
// run's own Ed25519 key, not authorized_keys text, a certificate or proof of
// possession: the host proves the key, and the secret its routing ID derives
// from, when it registers. Labels are display-only: no argv, environment or
// working directory belongs in them. Account, login and label come from the
// credential, never from this body.
type StartRequest struct {
	OperationID       string   `json:"operation_id"`
	DestinationName   string   `json:"destination_name"`
	RunPublicKey      []byte   `json:"run_public_key"`
	RoutingID         string   `json:"routing_id"`
	CommandLabel      string   `json:"command_label"`
	ForceCommandLabel string   `json:"force_command_label,omitempty"`
	Capabilities      []string `json:"capabilities"`
	// SupersedeSessionID names the exact predecessor a start replaces, once
	// the host found no live local owner for it. It is not a name selector.
	SupersedeSessionID string `json:"supersede_session_id,omitempty"`
	// DestinationKind says whether DestinationName was chosen by the user or
	// generated for them. Empty means chosen.
	DestinationKind DestinationKind `json:"destination_kind,omitempty"`
	// Grants name the other keys allowed to connect to this session, in the
	// order the user gave them. The owner's own keys need no grant.
	Grants []GrantSource `json:"grants,omitempty"`
}

// DestinationKind says where a destination name came from.
type DestinationKind string

const (
	DestinationChosen    DestinationKind = "chosen"
	DestinationGenerated DestinationKind = "generated"
)

// GrantKind says how a grant names its keys.
type GrantKind string

const (
	GrantGitHub GrantKind = "github" // a GitHub user's keys, snapshotted by the service at start
	GrantKeys   GrantKind = "keys"   // exactly the keys given
)

// GrantSource names keys, besides the owner's, that may connect to one session.
// The service fixes them when the session starts: a GitHub user's keys changing
// later does not change the grant.
type GrantSource struct {
	Kind GrantKind `json:"kind"`
	// GitHubUser is a GitHub login, for GrantGitHub only: 1 to 39 letters,
	// digits and hyphens, none at either end and none doubled.
	GitHubUser string `json:"github_user,omitempty"`
	// Keys are canonical SSH wire encodings of plain public keys (canonical
	// base64 in JSON), for GrantKeys only: 1 to 1,000 distinct keys of at most
	// 4,096 bytes each, never certificates.
	Keys [][]byte `json:"keys,omitempty"`
}

// GrantSummary reports what the service fixed for one requested grant.
type GrantSummary struct {
	GrantID string    `json:"grant_id"`
	Kind    GrantKind `json:"kind"`
	// GitHubID and GitHubLogin identify the GitHub user a GrantGitHub grant's
	// keys were taken from, as the service resolved them.
	GitHubID    int64  `json:"github_id,omitempty"`
	GitHubLogin string `json:"github_login,omitempty"`
	// KeyFingerprints are SHA256 fingerprints of the grant's keys, in key order.
	KeyFingerprints []string `json:"key_fingerprints"`
}

// SessionRef names immutable Cloud identities, never a local LaunchID or route.
type SessionRef struct {
	AccountID string `json:"account_id"`
	SessionID string `json:"session_id"`
}

// RelayDescriptor is where a Cloud run registers, and the only host keys it
// trusts there. It arrives over the authenticated API connection, which is what
// makes the pins trustworthy: a run never asks the relay, a prompt or
// known_hosts which key to believe.
type RelayDescriptor struct {
	Host string `json:"host"` // DNS hostname or IP literal, nothing else
	Port uint16 `json:"port"`
	// HostKeys are canonical SSH wire encodings of plain public keys, never
	// certificates: a presented host certificate is trusted only when one of
	// them signed it.
	HostKeys [][]byte `json:"host_keys"`
}

// StartResult is nonsecret reservation metadata, not permission to start a
// command: the host still has to prove its run key when it registers, and the
// relay has to acknowledge that exact session. No account credential or local
// session name belongs here.
type StartResult struct {
	OperationID      string     `json:"operation_id"`
	Session          SessionRef `json:"session"`
	DestinationID    string     `json:"destination_id"`
	RoutingID        string     `json:"routing_id"`
	CanonicalAddress string     `json:"canonical_address"`
	// ActivationDeadline is when an unstarted reservation lapses. It is
	// metadata for the host, never a permission a guest can hold.
	ActivationDeadline  time.Time       `json:"activation_deadline"`
	Protocol            string          `json:"protocol"`
	Relay               RelayDescriptor `json:"relay"`
	SupersededSessionID string          `json:"superseded_session_id,omitempty"`
	// Grants has one summary per requested grant, in request order.
	Grants []GrantSummary `json:"grants,omitempty"`
	// RelayManifestSequence is the sequence of the relay key manifest whose
	// keys Relay.HostKeys are. Zero means the service did not say.
	RelayManifestSequence uint64 `json:"relay_manifest_sequence"`
}

// Validate checks protocol syntax and the selected account ID before any
// request is sent. The account comes from the authenticated profile, not the
// request JSON. Ownership, occupancy, idempotency and the binding itself belong
// to the service.
func (r StartRequest) Validate(accountID string) error {
	if !ValidUUID(accountID) || !ValidUUID(r.OperationID) || (r.SupersedeSessionID != "" && !ValidUUID(r.SupersedeSessionID)) {
		return ErrInvalidStart
	}
	if _, err := NormalizeDestination(r.DestinationName); err != nil {
		return ErrInvalidStart
	}
	if len(r.RunPublicKey) == 0 || len(r.RunPublicKey) > 4096 {
		return ErrInvalidStart
	}
	key, err := ssh.ParsePublicKey(r.RunPublicKey)
	if err != nil || key.Type() != ssh.KeyAlgoED25519 || !bytes.Equal(key.Marshal(), r.RunPublicKey) {
		return ErrInvalidStart
	}
	if len(r.RoutingID) != routingIDLen {
		return ErrInvalidStart
	}
	for _, c := range []byte(r.RoutingID) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return ErrInvalidStart
		}
	}
	if !validDisplay(r.CommandLabel, 128, false) || !validDisplay(r.ForceCommandLabel, 128, true) || !validCapabilities(r.Capabilities) {
		return ErrInvalidStart
	}
	switch r.DestinationKind {
	case "", DestinationChosen, DestinationGenerated:
	default:
		return ErrInvalidStart
	}
	if !validGrants(r.Grants) {
		return ErrInvalidStart
	}
	return nil
}

// Validate binds a start result to the authenticated account and the request
// it answers, at now, its receipt time. A result that is otherwise sound but
// whose activation deadline is not after now is ErrReservationExpired. The
// deadline is the service's: it has no ceiling here. The result must also
// answer every grant the request named, in order, and no other.
func (r StartResult) Validate(request StartRequest, accountID string, now time.Time) error {
	if request.Validate(accountID) != nil || now.IsZero() || r.Protocol != ManagedProtocol || r.OperationID != request.OperationID || r.RoutingID != request.RoutingID {
		return ErrInvalidStart
	}
	if r.Session.AccountID != accountID || !ValidUUID(r.Session.SessionID) || r.Session.SessionID == request.SupersedeSessionID || !ValidUUID(r.DestinationID) {
		return ErrInvalidStart
	}
	// Supersession is only ever of the predecessor the request named.
	if r.SupersededSessionID != request.SupersedeSessionID {
		return ErrInvalidStart
	}
	address, err := ParseAddress(r.CanonicalAddress)
	if err != nil || address.Kind != NamedAddress || r.CanonicalAddress != address.Owner+"+"+address.Destination {
		return ErrInvalidStart
	}
	if name, _ := NormalizeDestination(request.DestinationName); name != address.Destination {
		return ErrInvalidStart
	}
	if r.Relay.Validate() != nil || r.ActivationDeadline.IsZero() || !answersGrants(request.Grants, r.Grants) {
		return ErrInvalidStart
	}
	if !r.ActivationDeadline.After(now) {
		return ErrReservationExpired
	}
	return nil
}

// Validate checks the relay endpoint and its pins: a canonical hostname or IP
// literal, a nonzero port, and 1 to 16 distinct canonical plain host keys.
func (d RelayDescriptor) Validate() error {
	if host, ok := canonicalHost(d.Host); !ok || host != d.Host || d.Port == 0 {
		return ErrInvalidStart
	}
	if _, err := RelayHostKeys(d.HostKeys); err != nil {
		return ErrInvalidStart
	}
	return nil
}

// RelayHostKeys parses relay host key pins: 1 to 16 distinct canonical SSH
// wire encodings of plain public keys. A certificate is never a pin, nor is an
// encoding that parses to a key marshalling differently, since two spellings of
// one key would make the set ambiguous.
func RelayHostKeys(blobs [][]byte) ([]ssh.PublicKey, error) {
	return plainKeys(blobs, maxRelayHostKeys)
}

// plainKeys parses 1 to limit distinct canonical SSH wire encodings of plain
// public keys, as RelayHostKeys describes.
func plainKeys(blobs [][]byte, limit int) ([]ssh.PublicKey, error) {
	if len(blobs) == 0 || len(blobs) > limit {
		return nil, ErrInvalidStart
	}
	keys := make([]ssh.PublicKey, 0, len(blobs))
	for i, blob := range blobs {
		key, err := ssh.ParsePublicKey(blob)
		if err != nil || !bytes.Equal(key.Marshal(), blob) {
			return nil, ErrInvalidStart
		}
		if _, isCert := key.(*ssh.Certificate); isCert {
			return nil, ErrInvalidStart
		}
		if slices.ContainsFunc(blobs[:i], func(prev []byte) bool { return bytes.Equal(prev, blob) }) {
			return nil, ErrInvalidStart
		}
		keys = append(keys, key)
	}
	return keys, nil
}

// validGrants checks a request's grants as wire syntax: at most 1,000, each a
// GitHub login or a set of plain keys but never both, and no GitHub user twice
// (logins are case-insensitive).
func validGrants(grants []GrantSource) bool {
	if len(grants) > maxGrants {
		return false
	}
	users := make(map[string]bool)
	for _, grant := range grants {
		switch grant.Kind {
		case GrantGitHub:
			if !validGitHubUser(grant.GitHubUser) || len(grant.Keys) != 0 {
				return false
			}
			user := strings.ToLower(grant.GitHubUser)
			if users[user] {
				return false
			}
			users[user] = true
		case GrantKeys:
			if grant.GitHubUser != "" || !validGrantKeys(grant.Keys) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// validGitHubUser reports whether s has the form of a GitHub login: 1 to 39
// ASCII letters, digits and hyphens, with no hyphen at either end or doubled.
func validGitHubUser(s string) bool {
	if s == "" || len(s) > maxGitHubUser || s[0] == '-' || s[len(s)-1] == '-' || strings.Contains(s, "--") {
		return false
	}
	for _, c := range []byte(s) {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// validGrantKeys accepts 1 to 1,000 distinct canonical plain keys of at most
// 4,096 bytes each.
func validGrantKeys(blobs [][]byte) bool {
	for _, blob := range blobs {
		if len(blob) > maxGrantKeyBytes {
			return false
		}
	}
	_, err := plainKeys(blobs, maxGrantKeys)
	return err == nil
}

// answersGrants reports whether summaries answer grants: one per grant, in the
// same order and of the same kind. A summary of a keys grant lists exactly the
// fingerprints of the keys requested; one of a GitHub grant names the user's
// numeric ID and login and lists the keys the service took.
func answersGrants(grants []GrantSource, summaries []GrantSummary) bool {
	if len(summaries) != len(grants) {
		return false
	}
	for i, grant := range grants {
		summary := summaries[i]
		if summary.Kind != grant.Kind || !ValidUUID(summary.GrantID) || !validFingerprints(summary.KeyFingerprints) {
			return false
		}
		switch grant.Kind {
		case GrantKeys:
			if !slices.EqualFunc(grant.Keys, summary.KeyFingerprints, func(blob []byte, fingerprint string) bool { return fingerprintOf(blob) == fingerprint }) {
				return false
			}
		case GrantGitHub:
			if summary.GitHubID < 1 || !validDisplay(summary.GitHubLogin, 128, false) {
				return false
			}
		}
	}
	return true
}

// validFingerprints accepts 1 to 1,000 fingerprints, each well formed.
func validFingerprints(fingerprints []string) bool {
	return len(fingerprints) > 0 && len(fingerprints) <= maxGrantKeys && !slices.ContainsFunc(fingerprints, func(f string) bool { return !validFingerprint(f) })
}

// validFingerprint reports whether s is "SHA256:" and the canonical unpadded
// base64 of a 32-byte digest: 43 characters, the one spelling ssh-keygen prints.
func validFingerprint(s string) bool {
	digest, ok := strings.CutPrefix(s, "SHA256:")
	if !ok || len(digest) != 43 {
		return false
	}
	sum, err := base64.RawStdEncoding.DecodeString(digest)
	return err == nil && len(sum) == sha256.Size && base64.RawStdEncoding.EncodeToString(sum) == digest
}

// fingerprintOf is the SHA256 fingerprint of a key's SSH wire encoding.
func fingerprintOf(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ValidUUID reports whether s is a nonzero UUID in lowercase canonical form,
// the one spelling of every Cloud identifier.
func ValidUUID(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i, c := range []byte(s) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func validDisplay(s string, limit int, optional bool) bool {
	return (optional || strings.TrimSpace(s) != "") && len(s) <= limit && utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) })
}

// validCapabilities accepts a nonempty set of distinct known capabilities: the
// channel and forwarding kinds a host can offer its guests.
func validCapabilities(capabilities []string) bool {
	if len(capabilities) == 0 {
		return false
	}
	for i, capability := range capabilities {
		switch capability {
		case "shell", "exec", "sftp", "direct-tcpip", "forwarded-tcpip", "agent-forwarding":
		default:
			return false
		}
		if slices.Contains(capabilities[:i], capability) {
			return false
		}
	}
	return true
}

// UnmarshalJSON ignores fields a newer service adds, at any depth, but each
// known field must appear once, under its exact name, and every field but
// superseded_session_id, grants and relay_manifest_sequence is required.
// Decoding goes into a temporary value, so a failure leaves the receiver alone.
func (r *StartResult) UnmarshalJSON(data []byte) error {
	var wire struct {
		OperationID         string          `json:"operation_id"`
		Session             SessionRef      `json:"session"`
		DestinationID       string          `json:"destination_id"`
		RoutingID           string          `json:"routing_id"`
		CanonicalAddress    string          `json:"canonical_address"`
		ActivationDeadline  string          `json:"activation_deadline"`
		Protocol            string          `json:"protocol"`
		Relay               RelayDescriptor `json:"relay"`
		SupersededSessionID string          `json:"superseded_session_id"`
		Grants              []GrantSummary  `json:"grants"`
		// A service from before manifests omits the sequence, which reads as zero.
		RelayManifestSequence uint64 `json:"relay_manifest_sequence"`
	}
	required := []string{"operation_id", "session", "destination_id", "routing_id", "canonical_address", "activation_deadline", "protocol", "relay"}
	present, err := DecodeFields(data, &wire, append(required, "superseded_session_id", "grants", "relay_manifest_sequence"), true)
	if err != nil || !allPresent(present, required) {
		return ErrInvalidStart
	}
	deadline, err := ParseTimestamp(wire.ActivationDeadline)
	if err != nil {
		return ErrInvalidStart
	}
	*r = StartResult{
		OperationID:           wire.OperationID,
		Session:               wire.Session,
		DestinationID:         wire.DestinationID,
		RoutingID:             wire.RoutingID,
		CanonicalAddress:      wire.CanonicalAddress,
		ActivationDeadline:    deadline,
		Protocol:              wire.Protocol,
		Relay:                 wire.Relay,
		SupersededSessionID:   wire.SupersededSessionID,
		Grants:                wire.Grants,
		RelayManifestSequence: wire.RelayManifestSequence,
	}
	return nil
}

func (r *SessionRef) UnmarshalJSON(data []byte) error {
	type wire SessionRef
	var next wire
	fields := []string{"account_id", "session_id"}
	present, err := DecodeFields(data, &next, fields, true)
	if err != nil || !allPresent(present, fields) {
		return ErrInvalidStart
	}
	*r = SessionRef(next)
	return nil
}

// UnmarshalJSON requires each host key in canonical standard base64, so one key
// has one spelling on the wire as well as in SSH encoding.
func (d *RelayDescriptor) UnmarshalJSON(data []byte) error {
	var wire struct {
		Host     string   `json:"host"`
		Port     uint16   `json:"port"`
		HostKeys []string `json:"host_keys"`
	}
	fields := []string{"host", "port", "host_keys"}
	present, err := DecodeFields(data, &wire, fields, true)
	if err != nil || !allPresent(present, fields) {
		return ErrInvalidStart
	}
	keys, ok := decodeCanonicalBase64(wire.HostKeys)
	if !ok {
		return ErrInvalidStart
	}
	*d = RelayDescriptor{Host: wire.Host, Port: wire.Port, HostKeys: keys}
	return nil
}

// UnmarshalJSON reads a grant exactly: no field beyond its own three, each at
// most once, the keys in canonical base64, and no field present only to be
// empty, since an empty field is never written.
func (g *GrantSource) UnmarshalJSON(data []byte) error {
	var wire struct {
		Kind       GrantKind `json:"kind"`
		GitHubUser string    `json:"github_user"`
		Keys       []string  `json:"keys"`
	}
	present, err := DecodeFields(data, &wire, []string{"kind", "github_user", "keys"}, false)
	if err != nil || !present["kind"] || present["github_user"] && wire.GitHubUser == "" || present["keys"] && len(wire.Keys) == 0 {
		return ErrInvalidStart
	}
	var keys [][]byte
	if len(wire.Keys) > 0 {
		var ok bool
		if keys, ok = decodeCanonicalBase64(wire.Keys); !ok {
			return ErrInvalidStart
		}
	}
	*g = GrantSource{Kind: wire.Kind, GitHubUser: wire.GitHubUser, Keys: keys}
	return nil
}

// UnmarshalJSON ignores fields a newer service adds, but each known field must
// appear once, under its exact name, and grant_id, kind and key_fingerprints are
// required.
func (g *GrantSummary) UnmarshalJSON(data []byte) error {
	type wire GrantSummary
	var next wire
	required := []string{"grant_id", "kind", "key_fingerprints"}
	present, err := DecodeFields(data, &next, append(required, "github_id", "github_login"), true)
	if err != nil || !allPresent(present, required) {
		return ErrInvalidStart
	}
	*g = GrantSummary(next)
	return nil
}

// decodeCanonicalBase64 decodes standard base64 strings, each of which must be
// the one spelling of its bytes.
func decodeCanonicalBase64(encoded []string) ([][]byte, bool) {
	decoded := make([][]byte, 0, len(encoded))
	for _, text := range encoded {
		blob, err := base64.StdEncoding.Strict().DecodeString(text)
		if err != nil || base64.StdEncoding.EncodeToString(blob) != text {
			return nil, false
		}
		decoded = append(decoded, blob)
	}
	return decoded, true
}

func allPresent(present map[string]bool, fields []string) bool {
	for _, field := range fields {
		if !present[field] {
			return false
		}
	}
	return true
}
