// Package protocol defines the public Upterm Cloud wire contract.
// It contains no provider integration, account storage, or policy authority.
package protocol

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AddressKind distinguishes service-scoped names from existing opaque routes.
type AddressKind string

const (
	SessionAddress    AddressKind = "named"
	EnrollmentAddress AddressKind = "enrollment"
	PickerAddress     AddressKind = "picker"
	AnonymousAddress  AddressKind = "legacy"
)

// Address is a routing hint, never authorization. Username and Name are
// normalized ASCII; Anonymous preserves an anonymous session's existing
// opaque/embedded route.
type Address struct {
	Kind            AddressKind
	Username        string
	Name            string
	EnrollmentToken string
	Anonymous       string
}

var ErrInvalidAddress = errors.New("invalid session address")

// ParseAddress reads an already URL-decoded SSH username. Only a literal plus
// selects session address syntax. Anonymous routes are left for the existing
// decoder; percent escapes are never decoded here, including an escaped plus.
func ParseAddress(user string) (Address, error) {
	if user == "" {
		return Address{}, ErrInvalidAddress
	}
	if !strings.Contains(user, "+") {
		return Address{Kind: AnonymousAddress, Anonymous: user}, nil
	}
	if strings.Count(user, "+") != 1 {
		return Address{}, ErrInvalidAddress
	}
	username, name, _ := strings.Cut(user, "+")
	username, err := NormalizeUsername(username)
	if err != nil {
		return Address{}, err
	}
	if name == "" {
		return Address{Kind: PickerAddress, Username: username}, nil
	}
	if strings.HasPrefix(name, "_add-") {
		token := strings.TrimPrefix(name, "_add-")
		if len(token) != 6 {
			return Address{}, ErrInvalidAddress
		}
		for _, c := range []byte(token) {
			if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
				return Address{}, ErrInvalidAddress
			}
		}
		return Address{Kind: EnrollmentAddress, Username: username, EnrollmentToken: token}, nil
	}
	name, err = NormalizeSessionName(name)
	if err != nil {
		return Address{}, err
	}
	return Address{Kind: SessionAddress, Username: username, Name: name}, nil
}

// NormalizeUsername validates syntax only. Which names are reserved or taken
// is the service's policy, applied atomically when an account claims a name.
func NormalizeUsername(name string) (string, error) { return normalizeName(name, 39) }

// NormalizeSessionName validates a canonical name or alias without consulting
// service ownership, the local filesystem, or local session names.
func NormalizeSessionName(name string) (string, error) { return normalizeName(name, 63) }

func normalizeName(name string, limit int) (string, error) {
	if len(name) == 0 || len(name) > limit || name[len(name)-1] == '.' {
		return "", ErrInvalidAddress
	}
	normalized := []byte(name)
	for i, c := range normalized {
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
			normalized[i] = c
		}
		alnum := c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
		if !alnum && (i == 0 || c != '.' && c != '_' && c != '-') {
			return "", ErrInvalidAddress
		}
	}
	return string(normalized), nil
}

// FormatSSHURI formats a validated address with an unbracketed hostname or
// IPv6 address and explicit port. Session address plus signs are encoded as
// %2B for URI consumers; plain SSH usernames still contain the literal plus.
func FormatSSHURI(address Address, host string, port uint16) (string, error) {
	if port == 0 || host == "" || !utf8.ValidString(host) || strings.ContainsFunc(host, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || strings.ContainsRune("/@?#%[]\\", r)
	}) {
		return "", ErrInvalidAddress
	}
	if strings.Contains(host, ":") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is6() {
			return "", ErrInvalidAddress
		}
	}
	var user string
	switch address.Kind {
	case EnrollmentAddress:
		if address.Name != "" || address.Anonymous != "" {
			return "", ErrInvalidAddress
		}
		user = address.Username + "+_add-" + address.EnrollmentToken
	case SessionAddress:
		if address.EnrollmentToken != "" {
			return "", ErrInvalidAddress
		}
		if address.Name == "" || address.Anonymous != "" {
			return "", ErrInvalidAddress
		}
		user = address.Username + "+" + address.Name
	case PickerAddress:
		if address.EnrollmentToken != "" || address.Name != "" || address.Anonymous != "" {
			return "", ErrInvalidAddress
		}
		user = address.Username + "+"
	case AnonymousAddress:
		if address.EnrollmentToken != "" || address.Username != "" || address.Name != "" || strings.Contains(address.Anonymous, "+") {
			return "", ErrInvalidAddress
		}
		user = address.Anonymous
	default:
		return "", ErrInvalidAddress
	}
	parsed, err := ParseAddress(user)
	if err != nil || !utf8.ValidString(user) || strings.ContainsFunc(user, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return "", ErrInvalidAddress
	}
	if parsed.Kind == EnrollmentAddress {
		user = parsed.Username + "+_add-" + parsed.EnrollmentToken
	} else if parsed.Kind != AnonymousAddress {
		user = parsed.Username + "+" + parsed.Name
	}
	escaped := strings.ReplaceAll(url.User(user).String(), "+", "%2B")
	uri := fmt.Sprintf("ssh://%s@%s", escaped, net.JoinHostPort(host, strconv.Itoa(int(port))))
	if _, err := url.Parse(uri); err != nil {
		return "", ErrInvalidAddress
	}
	return uri, nil
}
