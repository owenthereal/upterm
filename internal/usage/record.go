package usage

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"time"
)

// Record is an immutable cumulative snapshot. It deliberately contains no raw
// identity, key, payload, mutable collection or inherited logging context.
// Generation zero and zero RetiredAt mean unknown; delay presence is in Totals.
type Record struct {
	SchemaVersion, Sequence                                    uint64
	DeploymentScope, Region, KeyVersion, Session, Registration string
	Generation                                                 uint64
	AdoptedAt, ObservedAt, RetiredAt                           time.Time
	Status, Completeness, EndReason                            string
	Totals
}

// Output is the one bounded, nonblocking local delivery queue. Offer must not
// perform I/O or wait for remote delivery. False means this attempt was lost;
// it does not change the completeness of subsequent cumulative snapshots.
type Output interface{ Offer(Record) bool }

// Identity owns a dedicated 32-byte measurement key. Only NewRecord's
// allowlisted values may cross the reporting boundary.
type Identity struct {
	scope, region, keyVersion string
	key                       [32]byte
}

var (
	ErrInvalidScope  = errors.New("invalid usage deployment scope")
	ErrInvalidRegion = errors.New("invalid usage region")
)

func NewIdentity(scope, region string, key []byte) (*Identity, error) {
	if !validScope(scope) {
		return nil, ErrInvalidScope
	}
	if region == "" {
		region = "unknown"
	}
	if !validScope(region) {
		return nil, ErrInvalidRegion
	}
	if len(key) != 32 {
		return nil, errors.New("usage key must contain 32 bytes")
	}
	i := &Identity{scope: scope, region: region}
	copy(i.key[:], key)
	i.keyVersion = i.digest("upterm/usage/key-version/v1", scope)
	return i, nil
}

func validScope(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, c := range []byte(value) {
		alphanumeric := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alphanumeric && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

func (i *Identity) digest(domain string, fields ...string) string {
	mac := hmac.New(sha256.New, i.key[:])
	var size [8]byte
	for _, value := range append([]string{domain}, fields...) {
		binary.BigEndian.PutUint64(size[:], uint64(len(value)))
		_, _ = mac.Write(size[:])
		_, _ = mac.Write([]byte(value))
	}
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

func (i *Identity) Session(authority, account, session string) string {
	if authority != "delegated" {
		account = ""
	}
	return i.digest("upterm/usage/session/v1", i.scope, authority, account, session)
}

// NewRecord starts one adoption. Legacy generation-zero identities are never
// linked to raw session names, including a name reused by a newer host.
func (i *Identity) NewRecord(authority, account, session string, generation uint64) Record {
	var token [16]byte
	_, _ = rand.Read(token[:])
	registration := hex.EncodeToString(token[:])
	pseudonym := ""
	if generation == 0 {
		pseudonym = i.digest("upterm/usage/legacy-session/v1", i.scope, authority, registration)
	} else {
		pseudonym = i.Session(authority, account, session)
	}
	return Record{SchemaVersion: 1, DeploymentScope: i.scope, Region: i.region, KeyVersion: i.keyVersion,
		Session: pseudonym, Registration: registration, Generation: generation}
}
