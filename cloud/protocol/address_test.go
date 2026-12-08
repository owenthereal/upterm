package protocol_test

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/owenthereal/upterm/cloud/protocol"
)

// These cases catch accidental case-sensitive ownership, an ambiguous plus
// split, and sending a session address through an anonymous session's node
// decoder.
func TestCloudAddressNormalization(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want protocol.Address
	}{
		{"Owen+Work", protocol.Address{Kind: protocol.SessionAddress, Username: "owen", Name: "work"}},
		{"Owen+", protocol.Address{Kind: protocol.PickerAddress, Username: "owen"}},
		{"a.b_c-d+1.work_test-x", protocol.Address{Kind: protocol.SessionAddress, Username: "a.b_c-d", Name: "1.work_test-x"}},
		{strings.Repeat("a", 39) + "+" + strings.Repeat("b", 63), protocol.Address{Kind: protocol.SessionAddress, Username: strings.Repeat("a", 39), Name: strings.Repeat("b", 63)}},
		{"Sid:MTI3LjAuMC4xOjIyMjI=", protocol.Address{Kind: protocol.AnonymousAddress, Anonymous: "Sid:MTI3LjAuMC4xOjIyMjI="}},
		{"OpaqueID", protocol.Address{Kind: protocol.AnonymousAddress, Anonymous: "OpaqueID"}},
		{"owner%2Bwork", protocol.Address{Kind: protocol.AnonymousAddress, Anonymous: "owner%2Bwork"}},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, err := protocol.ParseAddress(tc.in)
			if err != nil || got != tc.want {
				t.Fatalf("ParseAddress(%q) = %+v, %v; want %+v", tc.in, got, err, tc.want)
			}
		})
	}
}

func TestCloudAddressRejectsAmbiguity(t *testing.T) {
	for _, in := range []string{"", "+", "+work", "owner++work", "owner+work+more", "owner+:node", "owner:node+work", "owner +work", "owner+ work", "owner+work\n", "owen+\x1b[0m", "owén+work", "owner+❄", "-owner+work", "owner+-work", "owner.+work", "owner+work.", "owner+work%2Bmore", "owner%41+work", "owner+work/else", "owner+work@else", strings.Repeat("a", 40) + "+work", "owner+" + strings.Repeat("b", 64)} {
		t.Run(in, func(t *testing.T) {
			if _, err := protocol.ParseAddress(in); !errors.Is(err, protocol.ErrInvalidAddress) {
				t.Fatalf("accepted %q: %v", in, err)
			}
		})
	}
}

func TestCloudNamesRejectEscapesWithoutReservingPolicyNames(t *testing.T) {
	// Which account handles are reserved is the service's policy; the syntax
	// here must still parse them and apply account-scoped denial.
	for _, name := range []string{"ADMIN", "root", "work_1"} {
		got, err := protocol.NormalizeUsername(name)
		if err != nil || got != strings.ToLower(name) {
			t.Fatalf("normalize %q: %q %v", name, got, err)
		}
	}
	for _, name := range []string{"", "x%41", "x+y", "x:y", " x", "x ", "x.", "é"} {
		if _, err := protocol.NormalizeSessionName(name); !errors.Is(err, protocol.ErrInvalidAddress) {
			t.Fatalf("accepted name %q", name)
		}
	}
}

func TestCloudURIPlusEncoding(t *testing.T) {
	for _, tc := range []struct {
		address    protocol.Address
		host       string
		port       uint16
		want, user string
	}{
		{protocol.Address{Kind: protocol.SessionAddress, Username: "owen", Name: "work"}, "relay.example", 22, "ssh://owen%2Bwork@relay.example:22", "owen+work"},
		{protocol.Address{Kind: protocol.PickerAddress, Username: "owen"}, "::1", 2222, "ssh://owen%2B@[::1]:2222", "owen+"},
		{protocol.Address{Kind: protocol.AnonymousAddress, Anonymous: "sid:node="}, "relay.example", 22, "ssh://sid%3Anode=@relay.example:22", "sid:node="},
	} {
		got, err := protocol.FormatSSHURI(tc.address, tc.host, tc.port)
		if err != nil || got != tc.want {
			t.Fatalf("URI = %q, %v; want %q", got, err, tc.want)
		}
		u, err := url.Parse(got)
		if err != nil || u.User.Username() != tc.user {
			t.Fatalf("URI did not decode exactly once: %q %v", got, err)
		}
	}
}

func TestCloudURIRejectsInvalidComponents(t *testing.T) {
	valid := protocol.Address{Kind: protocol.PickerAddress, Username: "owen"}
	for _, host := range []string{"", "relay/else", "user@relay", "relay:22", "relay\n", "relay?x", "[::1]", "relay|example", "relay^example", "relay`example"} {
		if _, err := protocol.FormatSSHURI(valid, host, 22); err == nil {
			t.Fatalf("accepted host %q", host)
		}
	}
	for _, a := range []protocol.Address{{}, {Kind: protocol.SessionAddress, Username: "owen"}, {Kind: protocol.PickerAddress, Username: "owen", Name: "work"}, {Kind: protocol.SessionAddress, Username: "owen", Name: "work", Anonymous: "sid"}} {
		if _, err := protocol.FormatSSHURI(a, "relay.example", 22); err == nil {
			t.Fatalf("accepted address %+v", a)
		}
	}
	if _, err := protocol.FormatSSHURI(valid, "relay.example", 0); err == nil {
		t.Fatal("accepted zero port")
	}
}

func TestEnrollmentAddress(t *testing.T) {
	for _, token := range []string{"ABC234", "ZZZZZZ", "222777"} {
		input := "Octo+_add-" + token
		a, err := protocol.ParseAddress(input)
		if err != nil || a.Kind != protocol.AddressKind("enrollment") || a.Username != "octo" || a.Name != "" {
			t.Fatalf("enrollment address %q: %+v %v", input, a, err)
		}
		uri, err := protocol.FormatSSHURI(a, "relay.example", 22)
		if err != nil || uri != "ssh://octo%2B_add-"+token+"@relay.example:22" {
			t.Fatalf("enrollment URI %q %v", uri, err)
		}
	}
	for _, input := range []string{"octo+_add-abc234", "octo+_ADD-ABC234", "octo+_add-ABC23", "octo+_add-ABC2345", "octo+_add-ABC018", "octo+_add-ABC234+work"} {
		if _, err := protocol.ParseAddress(input); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}
