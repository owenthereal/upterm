package protocol

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
)

// RelayKeysPath is where the service publishes the relay host keys a Cloud
// host may trust.
const RelayKeysPath = "/v1/relay-keys"

// ErrInvalidManifest is a manifest that is malformed or does not answer the
// request it is checked against.
var ErrInvalidManifest = errors.New("invalid relay key manifest")

const (
	manifestNonceBytes = 32
	// manifestNonceLen is manifestNonceBytes in unpadded base64url.
	manifestNonceLen = 43
)

// NewManifestNonce returns a fresh nonce for one manifest request: 32 random
// bytes in unpadded base64url, 43 characters.
func NewManifestNonce() (string, error) {
	var nonce [manifestNonceBytes]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(nonce[:]), nil
}

// ValidManifestNonce reports whether s is exactly the form NewManifestNonce
// produces: 43 characters that decode as unpadded base64url to 32 bytes and
// encode back to the same text.
func ValidManifestNonce(s string) bool {
	if len(s) != manifestNonceLen {
		return false
	}
	nonce, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(nonce) == manifestNonceBytes && base64.RawURLEncoding.EncodeToString(nonce) == s
}

// RelayKeyManifest is the set of relay host keys the service vouches for, as
// answered to one request. Nonce is the one the request carried, so an answer
// cannot be replayed to a later request; Sequence orders manifests, a greater
// one superseding a smaller. Relay, when the service says, is the address
// guests reach the relays at.
type RelayKeyManifest struct {
	Nonce    string   `json:"nonce"`
	Sequence uint64   `json:"sequence"`
	HostKeys [][]byte `json:"host_keys"` // canonical standard base64 of canonical SSH wire bytes
	// Relay is the zero value when the service did not say, and is then not
	// written.
	Relay RelayAddress `json:"relay,omitzero"`
}

// Validate checks the manifest answers the request that carried sent: its
// nonce is sent exactly, its sequence is at least 1, its keys are 1 to 16
// distinct canonical plain keys, never certificates, and its relay, if any,
// is a valid address.
func (m RelayKeyManifest) Validate(sent string) error {
	if !ValidManifestNonce(sent) || m.Nonce != sent || m.Sequence < 1 {
		return ErrInvalidManifest
	}
	if _, err := RelayHostKeys(m.HostKeys); err != nil {
		return ErrInvalidManifest
	}
	if m.Relay != (RelayAddress{}) && m.Relay.Validate() != nil {
		return ErrInvalidManifest
	}
	return nil
}

// UnmarshalJSON ignores fields a newer service adds, but nonce, sequence and
// host_keys must each appear once, under their exact names, with every key in
// canonical base64. A relay may appear once, never only to be empty, since an
// empty one is never written. Decoding goes into a temporary value, so a
// failure leaves the receiver alone.
func (m *RelayKeyManifest) UnmarshalJSON(data []byte) error {
	var wire struct {
		Nonce    string       `json:"nonce"`
		Sequence uint64       `json:"sequence"`
		HostKeys []string     `json:"host_keys"`
		Relay    RelayAddress `json:"relay"`
	}
	fields := []string{"nonce", "sequence", "host_keys"}
	present, err := DecodeFields(data, &wire, append(fields, "relay"), true)
	if err != nil || !allPresent(present, fields) || present["relay"] && wire.Relay == (RelayAddress{}) {
		return ErrInvalidManifest
	}
	keys, ok := decodeCanonicalBase64(wire.HostKeys)
	if !ok {
		return ErrInvalidManifest
	}
	*m = RelayKeyManifest{Nonce: wire.Nonce, Sequence: wire.Sequence, HostKeys: keys, Relay: wire.Relay}
	return nil
}
