package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

var (
	// ErrInvalidServiceURL never repeats the URL: it can carry credentials.
	ErrInvalidServiceURL = errors.New("the Upterm Cloud service must be an HTTPS origin without credentials, path, query or fragment")
	ErrInvalidLogin      = errors.New("invalid Upterm Cloud login")
	errInvalidObject     = errors.New("invalid JSON object")
)

const (
	LoginPending  = "pending"
	LoginApproved = "approved"
	// PollSecretPrefix starts every poll secret. Once the login is approved,
	// the same secret is its bearer credential.
	PollSecretPrefix = "utc1_"
)

// CanonicalServiceURL is the one spelling of an HTTPS origin: host lowercase,
// the default port dropped, nothing after the authority. It names the saved
// login, so two spellings of one origin must not name two logins.
func CanonicalServiceURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return "", ErrInvalidServiceURL
	}
	host, ok := canonicalHost(u.Hostname())
	if !ok {
		return "", ErrInvalidServiceURL
	}
	port := ""
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", ErrInvalidServiceURL
		}
		if n != 443 {
			port = strconv.FormatUint(n, 10)
		}
	}
	if port != "" {
		return "https://" + net.JoinHostPort(host, port), nil
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return "https://" + host, nil
}

// canonicalHost accepts an IP literal without a zone, or a DNS name of
// letters, digits and inner hyphens, which it lowercases. An all-digit last
// label is a misspelled address (127.000.000.001), not a name.
func canonicalHost(host string) (string, bool) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.String(), addr.Zone() == ""
	}
	if host == "" || len(host) > 253 {
		return "", false
	}
	host = strings.ToLower(host)
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		if strings.ContainsFunc(label, func(r rune) bool { return !ldh(r) }) {
			return "", false
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" {
		return "", false
	}
	return host, true
}

// ldh is a lowercase letter, digit or hyphen: what a DNS label holds.
func ldh(r rune) bool { return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' }

// ValidPollSecret checks syntax only: the prefix, then visible ASCII, which
// an Authorization header carries as is.
func ValidPollSecret(s string) bool {
	rest, ok := strings.CutPrefix(s, PollSecretPrefix)
	if !ok || rest == "" || len(s) > 4096 {
		return false
	}
	for _, c := range []byte(rest) {
		if c < '!' || c > '~' {
			return false
		}
	}
	return true
}

// maxLoginKeyBytes bounds the SSH public key a login request offers.
const maxLoginKeyBytes = 4096

// LoginRequest starts a login. Its label names the login on the approval
// page, where its key, if any, is offered; the service derives everything
// else.
type LoginRequest struct {
	Label string `json:"label"`
	// SSHPublicKey is the canonical SSH wire bytes of one public key, at most
	// 4096 bytes; nil for none. A certificate is well formed here: whether a
	// key may become an owner key is the service's to say on the approval page.
	SSHPublicKey []byte `json:"ssh_public_key,omitempty"`
}

func (r LoginRequest) Validate() error {
	if !validDisplay(r.Label, 64, false) {
		return ErrInvalidLogin
	}
	if r.SSHPublicKey == nil {
		return nil
	}
	if len(r.SSHPublicKey) == 0 || len(r.SSHPublicKey) > maxLoginKeyBytes {
		return ErrInvalidLogin
	}
	key, err := ssh.ParsePublicKey(r.SSHPublicKey)
	if err != nil || !bytes.Equal(key.Marshal(), r.SSHPublicKey) {
		return ErrInvalidLogin
	}
	return nil
}

// UnmarshalJSON reads a request exactly: the label, and at most the key
// besides, each once under its exact name, the key in canonical standard
// base64. A key present only to be empty is refused, since none is written.
func (r *LoginRequest) UnmarshalJSON(data []byte) error {
	var wire struct {
		Label        string `json:"label"`
		SSHPublicKey string `json:"ssh_public_key"`
	}
	present, err := DecodeFields(data, &wire, []string{"label", "ssh_public_key"}, false)
	if err != nil || !present["label"] || present["ssh_public_key"] && wire.SSHPublicKey == "" {
		return ErrInvalidLogin
	}
	next := LoginRequest{Label: wire.Label}
	if present["ssh_public_key"] {
		keys, ok := decodeCanonicalBase64([]string{wire.SSHPublicKey})
		if !ok {
			return ErrInvalidLogin
		}
		next.SSHPublicKey = keys[0]
	}
	*r = next
	return nil
}

// LoginChallenge is what the person approves in a browser: the code shown at
// the verification page. PollSecret is the client's alone; it is never shown,
// logged or put in a URL.
type LoginChallenge struct {
	VerificationURL     string    `json:"verification_url"`
	UserCode            string    `json:"user_code"`
	PollSecret          string    `json:"poll_secret"`
	ExpiresAt           time.Time `json:"expires_at"`
	PollIntervalSeconds uint32    `json:"poll_interval_seconds"`
}

// UnmarshalJSON ignores fields a newer service adds, but each known field
// must appear once, under its exact name, and the expiry must be UTC.
func (c *LoginChallenge) UnmarshalJSON(data []byte) error {
	var wire struct {
		VerificationURL     string `json:"verification_url"`
		UserCode            string `json:"user_code"`
		PollSecret          string `json:"poll_secret"`
		ExpiresAt           string `json:"expires_at"`
		PollIntervalSeconds uint32 `json:"poll_interval_seconds"`
	}
	fields := []string{"verification_url", "user_code", "poll_secret", "expires_at", "poll_interval_seconds"}
	present, err := DecodeFields(data, &wire, fields, true)
	if err != nil || len(present) != len(fields) {
		return ErrInvalidLogin
	}
	expires, err := ParseTimestamp(wire.ExpiresAt)
	if err != nil {
		return ErrInvalidLogin
	}
	*c = LoginChallenge{VerificationURL: wire.VerificationURL, UserCode: wire.UserCode, PollSecret: wire.PollSecret, ExpiresAt: expires, PollIntervalSeconds: wire.PollIntervalSeconds}
	return nil
}

// Validate binds the challenge to the service it came from: the code is
// entered at that service's own /activate page, whose URL carries neither the
// code nor the secret.
func (c LoginChallenge) Validate(serviceURL string) error {
	origin, err := CanonicalServiceURL(serviceURL)
	if err != nil {
		return ErrInvalidLogin
	}
	u, err := url.Parse(c.VerificationURL)
	if err != nil || u.User != nil || u.Path != "/activate" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(c.VerificationURL, "#") {
		return ErrInvalidLogin
	}
	if page, err := CanonicalServiceURL(u.Scheme + "://" + u.Host); err != nil || page != origin {
		return ErrInvalidLogin
	}
	if len(c.UserCode) != 8 || strings.ContainsFunc(c.UserCode, func(r rune) bool { return !base32(r) }) {
		return ErrInvalidLogin
	}
	if !ValidPollSecret(c.PollSecret) || c.ExpiresAt.IsZero() || c.PollIntervalSeconds == 0 {
		return ErrInvalidLogin
	}
	return nil
}

// base32 is a character of RFC 4648's base32 alphabet, which user codes use.
func base32(r rune) bool { return r >= 'A' && r <= 'Z' || r >= '2' && r <= '7' }

// What became of the key a login request offered, as an approved status
// reports it.
const (
	LoginKeyAdded    = "added"
	LoginKeyAlready  = "already"
	LoginKeyNotAdded = "not_added"
)

// LoginStatus answers a poll. Pending carries only the status; approved
// carries the whole identity, the same on every poll, and may say what became
// of the key the request offered.
type LoginStatus struct {
	Status              string    `json:"status"`
	AccountID           string    `json:"account_id,omitempty"`
	Username            string    `json:"username,omitempty"`
	LoginID             string    `json:"login_id,omitempty"`
	CredentialExpiresAt time.Time `json:"credential_expires_at,omitzero"`
	// SSHKey is one of the LoginKey outcomes, on an approved status only.
	// Empty means the service did not say.
	SSHKey string `json:"ssh_key,omitempty"`
}

// UnmarshalJSON ignores fields a newer service adds, but each known field
// must appear at most once, under its exact name: pending with none of the
// identity, approved with all of it, its expiry in UTC, and ssh_key, when
// present, one of the outcomes.
func (s *LoginStatus) UnmarshalJSON(data []byte) error {
	var wire struct {
		Status              string `json:"status"`
		AccountID           string `json:"account_id"`
		Username            string `json:"username"`
		LoginID             string `json:"login_id"`
		CredentialExpiresAt string `json:"credential_expires_at"`
		SSHKey              string `json:"ssh_key"`
	}
	identity := []string{"status", "account_id", "username", "login_id", "credential_expires_at"}
	present, err := DecodeFields(data, &wire, append(identity, "ssh_key"), true)
	if err != nil {
		return ErrInvalidLogin
	}
	next := LoginStatus{Status: wire.Status}
	switch {
	case wire.Status == LoginPending && len(present) == 1:
	case wire.Status == LoginApproved && allPresent(present, identity) && (!present["ssh_key"] || validKeyOutcome(wire.SSHKey)):
		expires, err := ParseTimestamp(wire.CredentialExpiresAt)
		if err != nil {
			return ErrInvalidLogin
		}
		next.AccountID, next.Username, next.LoginID, next.CredentialExpiresAt, next.SSHKey = wire.AccountID, wire.Username, wire.LoginID, expires, wire.SSHKey
	default:
		return ErrInvalidLogin
	}
	*s = next
	return nil
}

// Validate checks the identity an approved status binds: canonical IDs and
// username, and an expiry. The service alone decides whether they are current.
func (s LoginStatus) Validate() error {
	switch s.Status {
	case LoginPending:
		if s.AccountID == "" && s.Username == "" && s.LoginID == "" && s.CredentialExpiresAt.IsZero() && s.SSHKey == "" {
			return nil
		}
	case LoginApproved:
		if validIdentity(s.AccountID, s.Username, s.LoginID, s.CredentialExpiresAt) && (s.SSHKey == "" || validKeyOutcome(s.SSHKey)) {
			return nil
		}
	}
	return ErrInvalidLogin
}

// validIdentity is the identity an approved login binds: canonical IDs and
// username, and an expiry.
func validIdentity(accountID, username, loginID string, expires time.Time) bool {
	name, err := NormalizeUsername(username)
	return err == nil && name == username && ValidUUID(accountID) && ValidUUID(loginID) && !expires.IsZero()
}

func validKeyOutcome(outcome string) bool {
	switch outcome {
	case LoginKeyAdded, LoginKeyAlready, LoginKeyNotAdded:
		return true
	}
	return false
}

// LoginPath is where a credential reads the login it is.
const LoginPath = "/v1/login"

// LoginInfo describes the login a credential belongs to.
type LoginInfo struct {
	AccountID           string    `json:"account_id"`
	Username            string    `json:"username"`
	LoginID             string    `json:"login_id"`
	Label               string    `json:"label"`
	CredentialExpiresAt time.Time `json:"credential_expires_at"`
}

// Validate checks the identity as an approved LoginStatus does, and the
// login's label as a request's.
func (i LoginInfo) Validate() error {
	if !validIdentity(i.AccountID, i.Username, i.LoginID, i.CredentialExpiresAt) || !validDisplay(i.Label, 64, false) {
		return ErrInvalidLogin
	}
	return nil
}

// UnmarshalJSON ignores fields a newer service adds, but each known field
// must appear once, under its exact name, and the expiry must be UTC.
func (i *LoginInfo) UnmarshalJSON(data []byte) error {
	var wire struct {
		AccountID           string `json:"account_id"`
		Username            string `json:"username"`
		LoginID             string `json:"login_id"`
		Label               string `json:"label"`
		CredentialExpiresAt string `json:"credential_expires_at"`
	}
	fields := []string{"account_id", "username", "login_id", "label", "credential_expires_at"}
	present, err := DecodeFields(data, &wire, fields, true)
	if err != nil || !allPresent(present, fields) {
		return ErrInvalidLogin
	}
	expires, err := ParseTimestamp(wire.CredentialExpiresAt)
	if err != nil {
		return ErrInvalidLogin
	}
	*i = LoginInfo{AccountID: wire.AccountID, Username: wire.Username, LoginID: wire.LoginID, Label: wire.Label, CredentialExpiresAt: expires}
	return nil
}

// ParseTimestamp reads the one timestamp form on the wire: RFC 3339 in UTC.
func ParseTimestamp(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || !strings.HasSuffix(s, "Z") || t.IsZero() {
		return time.Time{}, ErrInvalidLogin
	}
	return t.UTC(), nil
}

// DecodeFields decodes the JSON object data into dst, a pointer to a struct
// whose JSON names are fields, and reports which of them were present. A
// repeated field, or a key matching one only case-insensitively (which
// encoding/json would bind to it), is rejected. Other keys, with whatever
// they hold, are ignored when allowUnknown and rejected otherwise. Callers
// bound data's size first.
func DecodeFields(data []byte, dst any, fields []string, allowUnknown bool) (map[string]bool, error) {
	d := json.NewDecoder(bytes.NewReader(data))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, errInvalidObject
	}
	present := make(map[string]bool)
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return nil, errInvalidObject
		}
		key, _ := token.(string)
		switch {
		case slices.Contains(fields, key):
			if present[key] {
				return nil, errInvalidObject
			}
			present[key] = true
		case !allowUnknown || slices.ContainsFunc(fields, func(f string) bool { return strings.EqualFold(f, key) }):
			return nil, errInvalidObject
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, errInvalidObject
		}
	}
	if _, err := d.Token(); err != nil {
		return nil, errInvalidObject
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errInvalidObject
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return nil, errInvalidObject
	}
	return present, nil
}
