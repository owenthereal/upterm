package protocol_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const (
	accountID     = "11111111-1111-4111-8111-111111111111"
	destinationID = "22222222-2222-4222-8222-222222222222"
	sessionID     = "33333333-3333-4333-8333-333333333333"
	otherID       = "44444444-4444-4444-8444-444444444444"
	operationID   = "55555555-5555-4555-8555-555555555555"
)

func newKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func startRequest(t *testing.T) protocol.StartRequest {
	t.Helper()
	key, err := ssh.NewPublicKey(ed25519.NewKeyFromSeed(make([]byte, 32)).Public())
	if err != nil {
		t.Fatal(err)
	}
	return protocol.StartRequest{OperationID: operationID, DestinationName: "work", RunPublicKey: key.Marshal(), RoutingID: "0123456789abcdefghij", CommandLabel: "sh", Capabilities: []string{"shell", "sftp"}}
}

func TestStartRequestRejectsAmbiguousOrUnsafeInput(t *testing.T) {
	for name, change := range map[string]func(*protocol.StartRequest){
		"operation":      func(r *protocol.StartRequest) { r.OperationID = "local-launch-id" },
		"zero operation": func(r *protocol.StartRequest) { r.OperationID = "00000000-0000-0000-0000-000000000000" },
		"no name":        func(r *protocol.StartRequest) { r.DestinationName = "" },
		"bad name":       func(r *protocol.StartRequest) { r.DestinationName = "owner+work" },
		"authorized key text": func(r *protocol.StartRequest) {
			key, _ := ssh.ParsePublicKey(r.RunPublicKey)
			r.RunPublicKey = ssh.MarshalAuthorizedKey(key)
		},
		"trailing key":         func(r *protocol.StartRequest) { r.RunPublicKey = append(r.RunPublicKey, 0) },
		"missing key":          func(r *protocol.StartRequest) { r.RunPublicKey = nil },
		"route":                func(r *protocol.StartRequest) { r.RoutingID = "opaque:node" },
		"long command":         func(r *protocol.StartRequest) { r.CommandLabel = strings.Repeat("x", 129) },
		"command escape":       func(r *protocol.StartRequest) { r.CommandLabel = "sh\x1b[2J" },
		"force newline":        func(r *protocol.StartRequest) { r.ForceCommandLabel = "sh\nsecret" },
		"bad utf8":             func(r *protocol.StartRequest) { r.CommandLabel = "\xff" },
		"unknown capability":   func(r *protocol.StartRequest) { r.Capabilities = []string{"manage-account"} },
		"duplicate capability": func(r *protocol.StartRequest) { r.Capabilities = []string{"shell", "shell"} },
		"empty capabilities":   func(r *protocol.StartRequest) { r.Capabilities = nil },
		"predecessor":          func(r *protocol.StartRequest) { r.SupersedeSessionID = "previous" },
		"uppercase predecessor": func(r *protocol.StartRequest) {
			r.SupersedeSessionID = "ABCDEF00-3333-4333-8333-333333333333"
		},
	} {
		t.Run(name, func(t *testing.T) {
			req := startRequest(t)
			change(&req)
			if err := req.Validate(accountID); err == nil {
				t.Fatal("invalid start accepted")
			}
		})
	}
	req := startRequest(t)
	req.DestinationName, req.SupersedeSessionID, req.ForceCommandLabel = "WoRK", sessionID, "sh -c top"
	req.Capabilities = []string{"shell", "exec", "sftp", "direct-tcpip", "forwarded-tcpip", "agent-forwarding"}
	if err := req.Validate(accountID); err != nil {
		t.Fatal(err)
	}
}

func validResult(t *testing.T, req protocol.StartRequest, now time.Time) protocol.StartResult {
	t.Helper()
	return protocol.StartResult{OperationID: operationID, Session: protocol.SessionRef{AccountID: accountID, SessionID: sessionID}, DestinationID: destinationID, RoutingID: req.RoutingID, CanonicalAddress: "owner+work", ActivationDeadline: now.Add(120 * time.Second), Protocol: protocol.ManagedProtocol,
		Relay: protocol.RelayDescriptor{Host: "relay.example", Port: 22, HostKeys: [][]byte{newKey(t).Marshal()}}}
}

func TestStartResultBindsRequest(t *testing.T) {
	req := startRequest(t)
	now := time.Unix(1000, 0)
	valid := validResult(t, req, now)
	if err := valid.Validate(req, accountID, now); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*protocol.StartResult){
		"account":            func(r *protocol.StartResult) { r.Session.AccountID = otherID },
		"operation":          func(r *protocol.StartResult) { r.OperationID = otherID },
		"missing session":    func(r *protocol.StartResult) { r.Session.SessionID = "" },
		"destination":        func(r *protocol.StartResult) { r.DestinationID = "work" },
		"route":              func(r *protocol.StartResult) { r.RoutingID = "9876543210abcdefghij" },
		"protocol":           func(r *protocol.StartResult) { r.Protocol = "" },
		"picker":             func(r *protocol.StartResult) { r.CanonicalAddress = "owner+" },
		"noncanonical":       func(r *protocol.StartResult) { r.CanonicalAddress = "OWNER+work" },
		"wrong name":         func(r *protocol.StartResult) { r.CanonicalAddress = "owner+other" },
		"unasked supersede":  func(r *protocol.StartResult) { r.SupersededSessionID = otherID },
		"no deadline":        func(r *protocol.StartResult) { r.ActivationDeadline = time.Time{} },
		"relay host":         func(r *protocol.StartResult) { r.Relay.Host = "" },
		"relay host case":    func(r *protocol.StartResult) { r.Relay.Host = "Relay.example" },
		"relay host port":    func(r *protocol.StartResult) { r.Relay.Host = "relay.example:22" },
		"relay userinfo":     func(r *protocol.StartResult) { r.Relay.Host = "user@relay.example" },
		"relay path":         func(r *protocol.StartResult) { r.Relay.Host = "relay.example/ssh" },
		"relay bracketed IP": func(r *protocol.StartResult) { r.Relay.Host = "[::1]" },
		"relay zoned IP":     func(r *protocol.StartResult) { r.Relay.Host = "fe80::1%en0" },
		"relay port":         func(r *protocol.StartResult) { r.Relay.Port = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			got := valid
			change(&got)
			if err := got.Validate(req, accountID, now); !errors.Is(err, protocol.ErrInvalidStart) {
				t.Fatalf("misbound start accepted: %v", err)
			}
		})
	}
	for _, host := range []string{"127.0.0.1", "::1", "relay-1.example"} {
		got := valid
		got.Relay.Host = host
		if err := got.Validate(req, accountID, now); err != nil {
			t.Errorf("relay %q refused: %v", host, err)
		}
	}

	superseding := req
	superseding.SupersedeSessionID = otherID
	got := valid
	got.SupersededSessionID = otherID
	if err := got.Validate(superseding, accountID, now); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*protocol.StartResult){
		"not superseded":  func(r *protocol.StartResult) { r.SupersededSessionID = "" },
		"another":         func(r *protocol.StartResult) { r.SupersededSessionID = destinationID },
		"the predecessor": func(r *protocol.StartResult) { r.Session.SessionID = otherID },
	} {
		t.Run(name, func(t *testing.T) {
			wrong := got
			change(&wrong)
			if err := wrong.Validate(superseding, accountID, now); err == nil {
				t.Fatal("misbound supersession accepted")
			}
		})
	}
}

// A sound result past its deadline is its own failure, the one that ends an
// invocation before launch; the deadline itself has no ceiling.
func TestStartResultActivationDeadline(t *testing.T) {
	req := startRequest(t)
	now := time.Unix(1000, 0)
	for name, tc := range map[string]struct {
		deadline time.Time
		want     error
	}{
		"just before": {now.Add(time.Nanosecond), nil},
		"far ahead":   {time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), nil},
		"at now":      {now, protocol.ErrReservationExpired},
		"past":        {now.Add(-time.Hour), protocol.ErrReservationExpired},
	} {
		t.Run(name, func(t *testing.T) {
			got := validResult(t, req, now)
			got.ActivationDeadline = tc.deadline
			if err := got.Validate(req, accountID, now); !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	// Expiry is reported only for a result that is otherwise sound.
	got := validResult(t, req, now)
	got.ActivationDeadline, got.Protocol = now, "cloud_v0"
	if err := got.Validate(req, accountID, now); !errors.Is(err, protocol.ErrInvalidStart) {
		t.Fatalf("an invalid expired result read as expired: %v", err)
	}
}

// Pins are plain keys, each with one spelling, and a bounded nonempty set.
func TestRelayHostKeys(t *testing.T) {
	a, b := newKey(t), newKey(t)
	ca, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, 32)))
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: a, CertType: ssh.HostCert, ValidPrincipals: []string{"relay.example"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	keys, err := protocol.RelayHostKeys([][]byte{a.Marshal(), b.Marshal()})
	if err != nil || len(keys) != 2 || string(keys[1].Marshal()) != string(b.Marshal()) {
		t.Fatalf("valid pins refused: %v", err)
	}
	many := make([][]byte, 17)
	for i := range many {
		many[i] = newKey(t).Marshal()
	}
	if _, err := protocol.RelayHostKeys(many[:16]); err != nil {
		t.Fatalf("16 pins refused: %v", err)
	}
	for name, blobs := range map[string][][]byte{
		"none":        nil,
		"empty":       {{}},
		"too many":    many,
		"duplicate":   {a.Marshal(), b.Marshal(), a.Marshal()},
		"certificate": {cert.Marshal()},
		"trailing":    {append(a.Marshal(), 0)},
		"garbage":     {[]byte("ssh-ed25519 AAAA")},
		"authorized":  {ssh.MarshalAuthorizedKey(a)},
	} {
		if _, err := protocol.RelayHostKeys(blobs); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// goldenNow is before the golden reservations' activation deadline.
var goldenNow = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)

// goldenEntry is the named wire document of the shared fixture file, compacted.
func goldenEntry(t *testing.T, name string) json.RawMessage {
	t.Helper()
	data, err := os.ReadFile("testdata/cloud-api-v1.json")
	require.NoError(t, err)
	var entries map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &entries))
	entry, ok := entries[name]
	require.True(t, ok, "no golden entry %q", name)
	var compact bytes.Buffer
	require.NoError(t, json.Compact(&compact, entry))
	return compact.Bytes()
}

func golden(t *testing.T, name string) []byte { return goldenEntry(t, name) }

// goldenError is an error response: its HTTP status and body.
func goldenError(t *testing.T, name string) (int, []byte) {
	t.Helper()
	var response struct {
		Status int             `json:"status"`
		Body   json.RawMessage `json:"body"`
	}
	require.NoError(t, json.Unmarshal(goldenEntry(t, name), &response))
	return response.Status, response.Body
}

func decodeStartRequest(t *testing.T, body []byte) protocol.StartRequest {
	t.Helper()
	var req protocol.StartRequest
	require.NoError(t, json.Unmarshal(body, &req))
	return req
}

func decodeStartResult(t *testing.T, body []byte) protocol.StartResult {
	t.Helper()
	var res protocol.StartResult
	require.NoError(t, json.Unmarshal(body, &res))
	return res
}

func withoutField(body []byte, field string) []byte {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		panic(err)
	}
	delete(fields, field)
	out, err := json.Marshal(fields)
	if err != nil {
		panic(err)
	}
	return out
}

// replaceOnce edits wire text, insisting the text it replaces is there once.
func replaceOnce(t *testing.T, body []byte, old, replacement string) []byte {
	t.Helper()
	require.Equal(t, 1, strings.Count(string(body), old), old)
	return []byte(strings.Replace(string(body), old, replacement, 1))
}

func requestRefused(body []byte) bool {
	var req protocol.StartRequest
	return json.Unmarshal(body, &req) != nil || req.Validate(accountID) != nil
}

func resultRefused(body []byte, req protocol.StartRequest) bool {
	var res protocol.StartResult
	return json.Unmarshal(body, &res) != nil || res.Validate(req, accountID, goldenNow) != nil
}

func githubGrants(n int) []protocol.GrantSource {
	grants := make([]protocol.GrantSource, n)
	for i := range grants {
		grants[i] = protocol.GrantSource{Kind: protocol.GrantGitHub, GitHubUser: fmt.Sprintf("user-%d", i)}
	}
	return grants
}

func cloneRequest(req protocol.StartRequest) protocol.StartRequest {
	req.Grants = slices.Clone(req.Grants)
	for i := range req.Grants {
		req.Grants[i].Keys = slices.Clone(req.Grants[i].Keys)
	}
	return req
}

func cloneResult(res protocol.StartResult) protocol.StartResult {
	res.Grants = slices.Clone(res.Grants)
	for i := range res.Grants {
		res.Grants[i].KeyFingerprints = slices.Clone(res.Grants[i].KeyFingerprints)
	}
	return res
}

func TestStartWireIsASuperset(t *testing.T) {
	// What the service answered before grants and sharing existed still decodes and validates,
	// and a request without the new fields still encodes without them.
	legacyBody := golden(t, "start_request_legacy")
	legacy := decodeStartRequest(t, legacyBody)
	require.NoError(t, legacy.Validate(accountID))
	require.Empty(t, legacy.DestinationKind)
	require.Empty(t, legacy.Grants)
	again, err := json.Marshal(legacy)
	require.NoError(t, err)
	require.Equal(t, string(legacyBody), string(again))
	legacyResult := decodeStartResult(t, golden(t, "start_result_legacy"))
	require.NoError(t, legacyResult.Validate(legacy, accountID, goldenNow))
	require.Empty(t, legacyResult.Grants)
	require.Zero(t, legacyResult.RelayManifestSequence)
	for _, kind := range []protocol.DestinationKind{"", protocol.DestinationChosen} {
		chosen := legacy
		chosen.DestinationKind = kind
		require.NoError(t, chosen.Validate(accountID), kind)
	}

	reqBody := golden(t, "start_request_grants_generated")
	req := decodeStartRequest(t, reqBody)
	require.NoError(t, req.Validate(accountID))
	require.Equal(t, protocol.DestinationGenerated, req.DestinationKind)
	require.Len(t, req.Grants, 2)
	require.Equal(t, protocol.GrantGitHub, req.Grants[0].Kind)
	require.Equal(t, "octocat", req.Grants[0].GitHubUser)
	require.Equal(t, protocol.GrantKeys, req.Grants[1].Kind)
	require.Len(t, req.Grants[1].Keys, 2)
	again, err = json.Marshal(req)
	require.NoError(t, err)
	require.Equal(t, string(reqBody), string(again))

	// Request refusals.
	certificate := hostKeyCertificate(t, newKey(t))
	keysGrant := func(keys ...[]byte) protocol.GrantSource {
		return protocol.GrantSource{Kind: protocol.GrantKeys, Keys: keys}
	}
	tooLarge := oversizedKey(t)
	for name, change := range map[string]func(*protocol.StartRequest){
		"1001_grants":           func(r *protocol.StartRequest) { r.Grants = githubGrants(1001) },
		"github_with_keys":      func(r *protocol.StartRequest) { r.Grants[0].Keys = [][]byte{newKey(t).Marshal()} },
		"keys_with_user":        func(r *protocol.StartRequest) { r.Grants[1].GitHubUser = "octocat" },
		"certificate_grant_key": func(r *protocol.StartRequest) { r.Grants[1].Keys = append(r.Grants[1].Keys, certificate) },
		"duplicate_github_user": func(r *protocol.StartRequest) { r.Grants = append(r.Grants, r.Grants[0]) },
		"duplicate_github_user_case": func(r *protocol.StartRequest) {
			r.Grants = append(r.Grants, protocol.GrantSource{Kind: protocol.GrantGitHub, GitHubUser: "OctoCat"})
		},
		"unknown_destination_kind":   func(r *protocol.StartRequest) { r.DestinationKind = "random" },
		"cased_destination_kind":     func(r *protocol.StartRequest) { r.DestinationKind = "Generated" },
		"1001_keys":                  func(r *protocol.StartRequest) { r.Grants[1] = keysGrant(distinctKeys(t, 1001)...) },
		"no_keys":                    func(r *protocol.StartRequest) { r.Grants[1] = keysGrant() },
		"duplicate_key":              func(r *protocol.StartRequest) { r.Grants[1].Keys = append(r.Grants[1].Keys, r.Grants[1].Keys[0]) },
		"trailing_key_bytes":         func(r *protocol.StartRequest) { r.Grants[1] = keysGrant(append(newKey(t).Marshal(), 0)) },
		"authorized_keys_text":       func(r *protocol.StartRequest) { r.Grants[1] = keysGrant(ssh.MarshalAuthorizedKey(newKey(t))) },
		"empty_key":                  func(r *protocol.StartRequest) { r.Grants[1] = keysGrant([]byte{}) },
		"oversized_key":              func(r *protocol.StartRequest) { r.Grants[1] = keysGrant(tooLarge) },
		"oversized_key_among_others": func(r *protocol.StartRequest) { r.Grants[1].Keys = append(r.Grants[1].Keys, tooLarge) },
		"no_grant_kind":              func(r *protocol.StartRequest) { r.Grants[0].Kind = "" },
		"unknown_grant_kind":         func(r *protocol.StartRequest) { r.Grants[0].Kind = "team" },
		"no_github_user":             func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "" },
		"user_leading_hyphen":        func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "-octocat" },
		"user_trailing_hyphen":       func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "octocat-" },
		"user_double_hyphen":         func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "octo--cat" },
		"user_40_characters":         func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = strings.Repeat("a", 40) },
		"user_underscore":            func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "octo_cat" },
		"user_non_ascii":             func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "octoçat" },
		"user_at_sign":               func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "@octocat" },
		"user_padded":                func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = " octocat" },
	} {
		t.Run("request/"+name, func(t *testing.T) {
			got := cloneRequest(req)
			change(&got)
			require.Error(t, got.Validate(accountID))
		})
	}
	// The same refusals at the wire: a grant is exactly its own three fields, each once, in canonical form.
	for name, bad := range map[string][]byte{
		"grant_unknown_field":     replaceOnce(t, reqBody, `"github_user":"octocat"`, `"github_user":"octocat","expires":"1h"`),
		"grant_repeated_kind":     replaceOnce(t, reqBody, `{"kind":"github",`, `{"kind":"github","kind":"github",`),
		"grant_miscased_field":    replaceOnce(t, reqBody, `"github_user":"octocat"`, `"GitHub_User":"octocat"`),
		"grant_no_kind":           replaceOnce(t, reqBody, `{"kind":"github","github_user":"octocat"}`, `{"github_user":"octocat"}`),
		"grant_noncanonical_key":  replaceOnce(t, reqBody, `"keys":["AAAAC3NzaC1lZDI1NTE5AAAAIO1J`, `"keys":["AAAAC3NzaC1lZDI1NTE5AAAAIO1J\n`),
		"grant_key_url_alphabet":  replaceOnce(t, reqBody, `x/8O/oEI6OxFMFdddyaHkzPb2r58`, `x_8O_oEI6OxFMFdddyaHkzPb2r58`),
		"grant_empty_keys":        replaceOnce(t, reqBody, `{"kind":"github","github_user":"octocat"}`, `{"kind":"github","github_user":"octocat","keys":[]}`),
		"grant_null_user":         replaceOnce(t, reqBody, `{"kind":"keys",`, `{"kind":"keys","github_user":null,`),
		"grant_empty_user":        replaceOnce(t, reqBody, `{"kind":"keys",`, `{"kind":"keys","github_user":"",`),
		"grants_not_an_array":     editJSON(t, reqBody, func(f map[string]json.RawMessage) { f["grants"] = json.RawMessage(`"x"`) }),
		"destination_kind_number": replaceOnce(t, reqBody, `"destination_kind":"generated"`, `"destination_kind":1`),
	} {
		t.Run("wire/"+name, func(t *testing.T) {
			require.True(t, json.Valid(bad), "the variant is not JSON: %s", bad)
			require.True(t, requestRefused(bad), name)
		})
	}
	// Service limits are the API's to apply, not the wire's: a request over them is still well formed.
	for name, change := range map[string]func(*protocol.StartRequest){
		"101_grants":       func(r *protocol.StartRequest) { r.Grants = githubGrants(101) },
		"1000_grants":      func(r *protocol.StartRequest) { r.Grants = githubGrants(1000) },
		"101_keys":         func(r *protocol.StartRequest) { r.Grants[1] = keysGrant(distinctKeys(t, 101)...) },
		"1000_keys":        func(r *protocol.StartRequest) { r.Grants[1] = keysGrant(distinctKeys(t, 1000)...) },
		"39_char_user":     func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = strings.Repeat("a", 39) },
		"one_char_user":    func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "a" },
		"numeric_user":     func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "0" },
		"inner_hyphen":     func(r *protocol.StartRequest) { r.Grants[0].GitHubUser = "Octo-Cat-9" },
		"no_grants":        func(r *protocol.StartRequest) { r.Grants = nil },
		"chosen":           func(r *protocol.StartRequest) { r.DestinationKind = protocol.DestinationChosen },
		"unspecified_kind": func(r *protocol.StartRequest) { r.DestinationKind = "" },
		"mixed_key_types":  func(r *protocol.StartRequest) { r.Grants[1] = keysGrant(newKey(t).Marshal(), ecdsaKey(t)) },
	} {
		t.Run("request/accepts/"+name, func(t *testing.T) {
			got := cloneRequest(req)
			change(&got)
			require.NoError(t, got.Validate(accountID))
		})
	}

	// Result.
	resBody := golden(t, "start_result_grants")
	res := decodeStartResult(t, resBody)
	require.NoError(t, res.Validate(req, accountID, goldenNow))
	require.Len(t, res.Grants, 2)
	require.Equal(t, int64(583231), res.Grants[0].GitHubID)
	require.Equal(t, "octocat", res.Grants[0].GitHubLogin)
	require.Equal(t, uint64(1793361600000), res.RelayManifestSequence)
	again, err = json.Marshal(res)
	require.NoError(t, err)
	require.Equal(t, string(resBody), string(again))

	other := ssh.FingerprintSHA256(newKey(t))
	for name, change := range map[string]func(*protocol.StartResult){
		"missing_summary":           func(r *protocol.StartResult) { r.Grants = r.Grants[:1] },
		"no_summaries":              func(r *protocol.StartResult) { r.Grants = nil },
		"extra_summary":             func(r *protocol.StartResult) { r.Grants = append(r.Grants, r.Grants[0]) },
		"reordered_summaries":       func(r *protocol.StartResult) { r.Grants[0], r.Grants[1] = r.Grants[1], r.Grants[0] },
		"keys_fingerprint_mismatch": func(r *protocol.StartResult) { r.Grants[1].KeyFingerprints[0] = other },
		"keys_fingerprints_swapped": func(r *protocol.StartResult) {
			f := r.Grants[1].KeyFingerprints
			f[0], f[1] = f[1], f[0]
		},
		"keys_fingerprint_dropped": func(r *protocol.StartResult) { r.Grants[1].KeyFingerprints = r.Grants[1].KeyFingerprints[:1] },
		"keys_fingerprint_added": func(r *protocol.StartResult) {
			r.Grants[1].KeyFingerprints = append(r.Grants[1].KeyFingerprints, other)
		},
		"github_zero_id":      func(r *protocol.StartResult) { r.Grants[0].GitHubID = 0 },
		"github_negative_id":  func(r *protocol.StartResult) { r.Grants[0].GitHubID = -1 },
		"github_no_keys":      func(r *protocol.StartResult) { r.Grants[0].KeyFingerprints = nil },
		"github_empty_keys":   func(r *protocol.StartResult) { r.Grants[0].KeyFingerprints = []string{} },
		"github_no_login":     func(r *protocol.StartResult) { r.Grants[0].GitHubLogin = "" },
		"github_login_escape": func(r *protocol.StartResult) { r.Grants[0].GitHubLogin = "octocat\x1b[2J" },
		"github_1001_keys": func(r *protocol.StartResult) {
			r.Grants[0].KeyFingerprints = slices.Repeat([]string{other}, 1001)
		},
		"kind_mismatch":       func(r *protocol.StartResult) { r.Grants[0].Kind = protocol.GrantKeys },
		"kind_mismatch_keys":  func(r *protocol.StartResult) { r.Grants[1].Kind = protocol.GrantGitHub },
		"kind_unknown":        func(r *protocol.StartResult) { r.Grants[0].Kind = "team" },
		"no_grant_id":         func(r *protocol.StartResult) { r.Grants[0].GrantID = "" },
		"grant_id_not_a_uuid": func(r *protocol.StartResult) { r.Grants[1].GrantID = "grant-2" },
		"fingerprint_no_prefix": func(r *protocol.StartResult) {
			r.Grants[0].KeyFingerprints[0] = strings.TrimPrefix(other, "SHA256:")
		},
		"fingerprint_other_hash": func(r *protocol.StartResult) {
			r.Grants[0].KeyFingerprints[0] = "SHA1:" + strings.TrimPrefix(other, "SHA256:")
		},
		"fingerprint_lowercase_prefix": func(r *protocol.StartResult) {
			r.Grants[0].KeyFingerprints[0] = "sha256:" + strings.TrimPrefix(other, "SHA256:")
		},
		"fingerprint_short": func(r *protocol.StartResult) { r.Grants[0].KeyFingerprints[0] = other[:len(other)-1] },
		"fingerprint_long":  func(r *protocol.StartResult) { r.Grants[0].KeyFingerprints[0] = other + "A" },
		"fingerprint_padded": func(r *protocol.StartResult) {
			r.Grants[0].KeyFingerprints[0] = other[:len(other)-1] + "="
		},
		"fingerprint_not_base64": func(r *protocol.StartResult) { r.Grants[0].KeyFingerprints[0] = "SHA256:" + strings.Repeat("!", 43) },
		"fingerprint_url_alphabet": func(r *protocol.StartResult) {
			r.Grants[0].KeyFingerprints[0] = "SHA256:" + strings.Repeat("_", 42) + "A"
		},
		"fingerprint_empty": func(r *protocol.StartResult) { r.Grants[0].KeyFingerprints[0] = "" },
		"fingerprint_loose_trailing_bits": func(r *protocol.StartResult) {
			r.Grants[0].KeyFingerprints[0] = "SHA256:" + strings.Repeat("A", 42) + "B"
		},
	} {
		t.Run("result/"+name, func(t *testing.T) {
			got := cloneResult(res)
			change(&got)
			require.Error(t, got.Validate(req, accountID, goldenNow))
		})
	}
	// Summaries for grants nobody asked for.
	unasked := cloneRequest(req)
	unasked.Grants = nil
	require.Error(t, res.Validate(unasked, accountID, goldenNow))

	// A well-formed result may carry many fingerprints for one GitHub user, and any sequence.
	many := cloneResult(res)
	many.Grants[0].KeyFingerprints = slices.Repeat([]string{other}, 1000)
	require.NoError(t, many.Validate(req, accountID, goldenNow))
	require.NoError(t, decodeStartResult(t, withoutField(resBody, "relay_manifest_sequence")).Validate(req, accountID, goldenNow))
	zero := cloneResult(res)
	zero.RelayManifestSequence = 0
	require.NoError(t, zero.Validate(req, accountID, goldenNow))

	// Summaries are read as strictly as the rest of a result, and fields a newer service adds are ignored.
	for name, bad := range map[string][]byte{
		"summary_repeated_field":     replaceOnce(t, resBody, `{"grant_id":"66666666-6666-4666-8666-666666666666",`, `{"grant_id":"66666666-6666-4666-8666-666666666666","grant_id":"66666666-6666-4666-8666-666666666666",`),
		"summary_miscased_field":     replaceOnce(t, resBody, `"github_login":"octocat"`, `"GitHub_Login":"octocat"`),
		"summary_no_fingerprints":    replaceOnce(t, resBody, `"github_login":"octocat","key_fingerprints":["SHA256:LA4QoSmstGCy/UHfdU3jKjnPz56pQzud9OmslMh3g8w"]`, `"github_login":"octocat"`),
		"summary_no_kind":            replaceOnce(t, resBody, `"kind":"github","github_id"`, `"github_id"`),
		"summary_string_github_id":   replaceOnce(t, resBody, `"github_id":583231`, `"github_id":"583231"`),
		"repeated_grants":            replaceOnce(t, resBody, `"grants":[`, `"grants":[],"grants":[`),
		"negative_manifest_sequence": replaceOnce(t, resBody, `"relay_manifest_sequence":1793361600000`, `"relay_manifest_sequence":-1`),
		"repeated_manifest_sequence": replaceOnce(t, resBody, `"relay_manifest_sequence":1793361600000`, `"relay_manifest_sequence":1,"relay_manifest_sequence":1`),
	} {
		t.Run("wire/"+name, func(t *testing.T) {
			require.True(t, json.Valid(bad), "the variant is not JSON: %s", bad)
			require.True(t, resultRefused(bad, req), name)
		})
	}
	future := replaceOnce(t, resBody, `"key_fingerprints":["SHA256:LA4Q`, `"added_later":{"x":[1]},"key_fingerprints":["SHA256:LA4Q`)
	future = replaceOnce(t, future, `"relay_manifest_sequence"`, `"added_too":true,"relay_manifest_sequence"`)
	require.False(t, resultRefused(future, req))
}

func TestNewErrorCodesHaveOneStatus(t *testing.T) {
	for code, status := range map[string]int{"limit_exceeded": 429, "destination_taken": 409, "account_suspended": 403,
		"grant_user_not_found": 400, "grant_has_no_keys": 400, "github_unavailable": 503, "local_oauth_unconfigured": 503} {
		for _, s := range []int{400, 401, 403, 409, 410, 429, 503} {
			require.Equal(t, s == status, protocol.ErrorCodeFor(s, code), "%s at %d", code, s)
		}
	}
	// The codes that existed before keep their statuses.
	for code, status := range map[string]int{
		protocol.CodeInvalidRequest: 400, protocol.CodeInvalidCredential: 401, protocol.CodeForbidden: 403,
		protocol.CodeDestinationOccupied: 409, protocol.CodeDifferentLogin: 409, protocol.CodePredecessorChanged: 409, protocol.CodeOperationConflict: 409,
		protocol.CodeExpired: 410, protocol.CodeRateLimited: 429, protocol.CodeUnavailable: 503,
	} {
		for _, s := range []int{400, 401, 403, 409, 410, 429, 503} {
			require.Equal(t, s == status, protocol.ErrorCodeFor(s, code), "%s at %d", code, s)
		}
	}
	require.False(t, protocol.ErrorCodeFor(http.StatusTeapot, "limit_exceeded"))
	require.False(t, protocol.ErrorCodeFor(http.StatusTooManyRequests, "limit exceeded"))
}

func TestGoldenErrorBodies(t *testing.T) {
	for name, want := range map[string]string{
		"error_limit_exceeded":               protocol.CodeLimitExceeded,
		"error_destination_taken":            protocol.CodeDestinationTaken,
		"error_account_suspended_start":      protocol.CodeAccountSuspended,
		"error_account_suspended_login_poll": protocol.CodeAccountSuspended,
		"error_grant_user_not_found":         protocol.CodeGrantUserNotFound,
		"error_grant_has_no_keys":            protocol.CodeGrantHasNoKeys,
		"error_github_unavailable":           protocol.CodeGitHubUnavailable,
	} {
		t.Run(name, func(t *testing.T) {
			status, body := goldenError(t, name)
			var wire struct {
				Code       string `json:"code"`
				GitHubUser string `json:"github_user"`
			}
			require.NoError(t, json.Unmarshal(body, &wire))
			require.Equal(t, want, wire.Code)
			require.True(t, protocol.ErrorCodeFor(status, wire.Code), "%s answered with %d", wire.Code, status)
			// Only the grant errors name a user.
			require.Equal(t, strings.HasPrefix(want, "grant_"), wire.GitHubUser != "")
		})
	}

	_, body := goldenError(t, "error_limit_exceeded")
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var limit protocol.LimitError
	require.NoError(t, decoder.Decode(&limit))
	require.Equal(t, protocol.LimitError{Code: protocol.CodeLimitExceeded, Limit: "destinations_per_account", Maximum: 1000}, limit)
	again, err := json.Marshal(limit)
	require.NoError(t, err)
	require.Equal(t, string(body), string(again))
}
