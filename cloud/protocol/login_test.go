package protocol_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const (
	loginID    = "66666666-6666-4666-8666-666666666666"
	pollSecret = "utc1_sentinel-poll-secret"
)

// One origin has one spelling, so it names one saved login.
func TestCanonicalServiceURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://cloud.example":       "https://cloud.example",
		"https://Cloud.EXAMPLE/":      "https://cloud.example",
		"HTTPS://cloud.example:443":   "https://cloud.example",
		"https://cloud.example:":      "https://cloud.example",
		"https://cloud.example:8443/": "https://cloud.example:8443",
		"https://cloud.example:08443": "https://cloud.example:8443",
		"https://127.0.0.1:8443":      "https://127.0.0.1:8443",
		"https://[::1]:443":           "https://[::1]",
		"https://[0:0::1]:9000":       "https://[::1]:9000",
	} {
		got, err := protocol.CanonicalServiceURL(in)
		if err != nil || got != want {
			t.Errorf("CanonicalServiceURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "cloud.example", "http://cloud.example", "https://user:secret@cloud.example",
		"https://cloud.example/path", "https://cloud.example/?q=secret", "https://cloud.example/#secret",
		"https://cloud.example?", "https:///", "https://cloud.example:0", "https://cloud.example:65536",
		"https://cloud.example.", "https://cloud_example", "https://clóud.example", "https://-cloud.example",
		"https://cloud..example", "https://[fe80::1%25en0]", "https://cloud.example/%2e",
	} {
		if got, err := protocol.CanonicalServiceURL(in); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("CanonicalServiceURL(%q) = %q, %v; want a nondisclosing error", in, got, err)
		}
	}
}

func TestLoginRequestLabel(t *testing.T) {
	for _, label := range []string{"laptop", "the team's laptop", strings.Repeat("x", 64)} {
		if err := (protocol.LoginRequest{Label: label}).Validate(); err != nil {
			t.Errorf("%q rejected: %v", label, err)
		}
	}
	for _, label := range []string{"", " ", strings.Repeat("x", 65), "laptop\x1b[2J", "a\nb", "\xff"} {
		if err := (protocol.LoginRequest{Label: label}).Validate(); err == nil {
			t.Errorf("%q accepted", label)
		}
	}
}

func challenge(origin string) protocol.LoginChallenge {
	return protocol.LoginChallenge{VerificationURL: origin + "/activate", UserCode: "ABCD2345", PollSecret: pollSecret, ExpiresAt: time.Unix(1000, 0).UTC(), PollIntervalSeconds: 5}
}

// The verification page is the service's own, and carries no code or secret.
func TestLoginChallengeBindsTheService(t *testing.T) {
	const origin = "https://cloud.example"
	if err := challenge(origin).Validate(origin); err != nil {
		t.Fatal(err)
	}
	if err := challenge("https://CLOUD.example:443").Validate(origin); err != nil {
		t.Fatalf("an equivalent spelling of the origin was refused: %v", err)
	}
	for name, change := range map[string]func(*protocol.LoginChallenge){
		"other origin":     func(c *protocol.LoginChallenge) { c.VerificationURL = "https://evil.example/activate" },
		"other port":       func(c *protocol.LoginChallenge) { c.VerificationURL = "https://cloud.example:8443/activate" },
		"http":             func(c *protocol.LoginChallenge) { c.VerificationURL = "http://cloud.example/activate" },
		"other path":       func(c *protocol.LoginChallenge) { c.VerificationURL = origin + "/activate/x" },
		"code in query":    func(c *protocol.LoginChallenge) { c.VerificationURL = origin + "/activate?code=ABCD2345" },
		"empty query":      func(c *protocol.LoginChallenge) { c.VerificationURL = origin + "/activate?" },
		"fragment":         func(c *protocol.LoginChallenge) { c.VerificationURL = origin + "/activate#" + pollSecret },
		"userinfo":         func(c *protocol.LoginChallenge) { c.VerificationURL = "https://u:p@cloud.example/activate" },
		"escaped path":     func(c *protocol.LoginChallenge) { c.VerificationURL = origin + "/%61ctivate" },
		"short code":       func(c *protocol.LoginChallenge) { c.UserCode = "ABCD234" },
		"long code":        func(c *protocol.LoginChallenge) { c.UserCode = "ABCD23456" },
		"lowercase code":   func(c *protocol.LoginChallenge) { c.UserCode = "abcd2345" },
		"display code":     func(c *protocol.LoginChallenge) { c.UserCode = "ABCD-234" },
		"non-base32 code":  func(c *protocol.LoginChallenge) { c.UserCode = "ABCD2389" },
		"escape code":      func(c *protocol.LoginChallenge) { c.UserCode = "ABCD\x1b[2J" },
		"unprefixed":       func(c *protocol.LoginChallenge) { c.PollSecret = "sentinel-poll-secret" },
		"bare prefix":      func(c *protocol.LoginChallenge) { c.PollSecret = "utc1_" },
		"secret space":     func(c *protocol.LoginChallenge) { c.PollSecret = "utc1_a b" },
		"secret newline":   func(c *protocol.LoginChallenge) { c.PollSecret = "utc1_a\nb" },
		"long secret":      func(c *protocol.LoginChallenge) { c.PollSecret = "utc1_" + strings.Repeat("x", 4096) },
		"zero expiry":      func(c *protocol.LoginChallenge) { c.ExpiresAt = time.Time{} },
		"no poll interval": func(c *protocol.LoginChallenge) { c.PollIntervalSeconds = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			c := challenge(origin)
			change(&c)
			if err := c.Validate(origin); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// Pending carries no identity; approved carries all of it, canonical.
func TestLoginStatusShapes(t *testing.T) {
	expires := `"2026-11-22T13:00:00.5Z"`
	approved := `{"status":"approved","account_id":"` + accountID + `","username":"owner","login_id":"` + loginID + `","credential_expires_at":` + expires + `}`
	var got protocol.LoginStatus
	if err := json.Unmarshal([]byte(approved), &got); err != nil || got.Validate() != nil {
		t.Fatalf("approved rejected: %v", err)
	}
	if got.Status != protocol.LoginApproved || got.AccountID != accountID || got.Username != "owner" || got.LoginID != loginID || !got.CredentialExpiresAt.Equal(time.Date(2026, 11, 22, 13, 0, 0, 5e8, time.UTC)) || got.CredentialExpiresAt.Location() != time.UTC {
		t.Fatalf("approved decoded wrongly: %+v", got)
	}
	var pending protocol.LoginStatus
	if err := json.Unmarshal([]byte(`{"status":"pending"}`), &pending); err != nil || pending.Validate() != nil || pending.Status != protocol.LoginPending {
		t.Fatalf("pending rejected: %+v, %v", pending, err)
	}
	if data, err := json.Marshal(pending); err != nil || string(data) != `{"status":"pending"}` {
		t.Fatalf("pending encodes identity fields: %s, %v", data, err)
	}

	for name, body := range map[string]string{
		"pending with account":  `{"status":"pending","account_id":"` + accountID + `"}`,
		"pending with null":     `{"status":"pending","login_id":null}`,
		"denied":                `{"status":"denied"}`,
		"missing status":        `{"account_id":"` + accountID + `"}`,
		"missing account":       strings.Replace(approved, `"account_id":"`+accountID+`",`, "", 1),
		"missing username":      strings.Replace(approved, `"username":"owner",`, "", 1),
		"missing login":         strings.Replace(approved, `"login_id":"`+loginID+`",`, "", 1),
		"missing expiry":        strings.Replace(approved, `,"credential_expires_at":`+expires, "", 1),
		"uppercase account":     strings.Replace(approved, accountID, "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", 1),
		"zero login":            strings.Replace(approved, loginID, "00000000-0000-0000-0000-000000000000", 1),
		"noncanonical username": strings.Replace(approved, `"owner"`, `"Owner"`, 1),
		"bad username":          strings.Replace(approved, `"owner"`, `"own er"`, 1),
		"offset expiry":         strings.Replace(approved, expires, `"2026-11-22T14:00:00+01:00"`, 1),
		"unix expiry":           strings.Replace(approved, expires, `1795352400`, 1),
		"date expiry":           strings.Replace(approved, expires, `"2026-11-22"`, 1),
		"duplicate status":      `{"status":"approved","status":"pending"}`,
		"case alias":            strings.Replace(approved, `"username":`, `"Username":`, 1),
		"fold alias":            `{"ſtatus":"pending"}`,
		"null":                  `null`,
		"array":                 `[]`,
		"trailing":              `{"status":"pending"}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			var s protocol.LoginStatus
			if err := json.Unmarshal([]byte(body), &s); err == nil && s.Validate() == nil {
				t.Fatalf("accepted: %+v", s)
			}
		})
	}
}

// goldenLoginID is the login the fixtures' approved statuses and lists name.
const goldenLoginID = "44444444-4444-4444-8444-444444444444"

// roundTrip decodes a golden entry into v, checks it with validate, and
// requires it to encode back to the entry's exact bytes.
func roundTrip[T any](t *testing.T, name string, validate func(T) error) T {
	t.Helper()
	body := golden(t, name)
	var v T
	require.NoError(t, json.Unmarshal(body, &v), name)
	require.NoError(t, validate(v), name)
	again, err := json.Marshal(v)
	require.NoError(t, err)
	require.Equal(t, string(body), string(again), name)
	return v
}

func TestLoginRequestKeyWire(t *testing.T) {
	req := roundTrip(t, "login_request_key", protocol.LoginRequest.Validate)
	require.Equal(t, "laptop", req.Label)
	key, err := ssh.ParsePublicKey(req.SSHPublicKey)
	require.NoError(t, err)
	require.Equal(t, ssh.KeyAlgoED25519, key.Type())

	// A request without a key encodes as an old client's does.
	again, err := json.Marshal(protocol.LoginRequest{Label: "laptop"})
	require.NoError(t, err)
	require.Equal(t, `{"label":"laptop"}`, string(again))
	var old protocol.LoginRequest
	require.NoError(t, json.Unmarshal([]byte(`{"label":"laptop"}`), &old))
	require.NoError(t, old.Validate())
	require.Nil(t, old.SSHPublicKey)

	validKey := newKey(t).Marshal()
	require.NoError(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: validKey}.Validate())
	require.NoError(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: ecdsaKey(t)}.Validate())
	// A certificate is a well-formed key.
	certificateWireBytes := hostKeyCertificate(t, newKey(t))
	require.NoError(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: certificateWireBytes}.Validate())

	require.Error(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: []byte("not a key")}.Validate())
	require.Error(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: bytes.Repeat([]byte{1}, 4097)}.Validate())
	require.Error(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: append(validKey, 0)}.Validate()) // not canonical
	require.Error(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: oversizedKey(t)}.Validate())
	require.Error(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: ssh.MarshalAuthorizedKey(newKey(t))}.Validate())
	require.Error(t, protocol.LoginRequest{Label: "", SSHPublicKey: validKey}.Validate())

	body := golden(t, "login_request_key")
	for name, bad := range map[string][]byte{
		"noncanonical_key": replaceOnce(t, body, `"ssh_public_key":"AAAAC3NzaC1l`, `"ssh_public_key":"AAAAC3Nza\nC1l`),
		"url_alphabet_key": editJSON(t, body, func(f map[string]json.RawMessage) { f["ssh_public_key"] = jsonOf(t, "AAAA_-") }),
		"empty_key":        editJSON(t, body, func(f map[string]json.RawMessage) { f["ssh_public_key"] = json.RawMessage(`""`) }),
		"null_key":         editJSON(t, body, func(f map[string]json.RawMessage) { f["ssh_public_key"] = json.RawMessage(`null`) }),
		"key_not_a_string": editJSON(t, body, func(f map[string]json.RawMessage) { f["ssh_public_key"] = json.RawMessage(`[1]`) }),
		"repeated_key":     replaceOnce(t, body, `{"label":"laptop",`, `{"label":"laptop","ssh_public_key":"`+b64(validKey)+`",`),
		"miscased_key":     replaceOnce(t, body, `"ssh_public_key"`, `"SSH_Public_Key"`),
		"unknown_field":    editJSON(t, body, func(f map[string]json.RawMessage) { f["account_id"] = jsonOf(t, accountID) }),
		"missing_label":    editJSON(t, body, func(f map[string]json.RawMessage) { delete(f, "label") }),
		"authorized_key": editJSON(t, body, func(f map[string]json.RawMessage) {
			f["ssh_public_key"] = jsonOf(t, b64(ssh.MarshalAuthorizedKey(newKey(t))))
		}),
		"trailing_key_byte": editJSON(t, body, func(f map[string]json.RawMessage) { f["ssh_public_key"] = jsonOf(t, b64(append(validKey, 0))) }),
	} {
		t.Run(name, func(t *testing.T) {
			require.True(t, json.Valid(bad), "the variant is not JSON: %s", bad)
			var r protocol.LoginRequest
			if err := json.Unmarshal(bad, &r); err == nil {
				require.Error(t, r.Validate(), "accepted: %+v", r)
			}
		})
	}
}

// A key the SSH parser accepts but that re-encodes to other bytes is refused:
// its fingerprint and owner-key row come from the bytes stored.
func TestLoginRequestKeyMustBeCanonical(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	wireString := func(b []byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)
	}
	modulus := rsaKey.N.Bytes()
	if modulus[0]&0x80 != 0 {
		modulus = append([]byte{0}, modulus...)
	}
	var encoding []byte
	encoding = append(encoding, wireString([]byte(ssh.KeyAlgoRSA))...)
	encoding = append(encoding, wireString([]byte{0x00, 0x01, 0x00, 0x01})...) // e = 65537, one redundant leading zero
	encoding = append(encoding, wireString(modulus)...)

	key, err := ssh.ParsePublicKey(encoding)
	require.NoError(t, err, "the parser no longer accepts a non-minimal exponent")
	require.NotEqual(t, encoding, key.Marshal(), "the encoding is canonical")
	require.Error(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: encoding}.Validate())
	require.NoError(t, protocol.LoginRequest{Label: "laptop", SSHPublicKey: key.Marshal()}.Validate())
}

func TestLoginStatusKeyOutcome(t *testing.T) {
	for name, want := range map[string]string{
		"login_status_approved_key_added":     protocol.LoginKeyAdded,
		"login_status_approved_key_already":   protocol.LoginKeyAlready,
		"login_status_approved_key_not_added": protocol.LoginKeyNotAdded,
	} {
		s := roundTrip(t, name, protocol.LoginStatus.Validate)
		require.Equal(t, protocol.LoginApproved, s.Status)
		require.Equal(t, accountID, s.AccountID)
		require.Equal(t, "owner", s.Username)
		require.Equal(t, goldenLoginID, s.LoginID)
		require.Equal(t, want, s.SSHKey)
	}
	require.Equal(t, []string{"added", "already", "not_added"}, []string{protocol.LoginKeyAdded, protocol.LoginKeyAlready, protocol.LoginKeyNotAdded})

	added := golden(t, "login_status_approved_key_added")
	approvedWith := func(field string) []byte { return replaceOnce(t, added, `"ssh_key":"added"`, field) }

	// An approved status without ssh_key still decodes (an old server's answer).
	approvedWithoutKey := withoutField(added, "ssh_key")
	var old protocol.LoginStatus
	require.NoError(t, json.Unmarshal(approvedWithoutKey, &old))
	require.NoError(t, old.Validate())
	require.Empty(t, old.SSHKey)
	again, err := json.Marshal(old)
	require.NoError(t, err)
	require.NotContains(t, string(again), "ssh_key")

	// Fields a newer service adds are still ignored beside ssh_key.
	var future protocol.LoginStatus
	require.NoError(t, json.Unmarshal(approvedWith(`"ssh_key":"already","added_later":{"x":[1]}`), &future))
	require.NoError(t, future.Validate())
	require.Equal(t, protocol.LoginKeyAlready, future.SSHKey)

	for name, bad := range map[string][]byte{
		"pending_with_key":       []byte(`{"status":"pending","ssh_key":"added"}`),
		"pending_with_empty_key": []byte(`{"status":"pending","ssh_key":""}`),
		"unknown_outcome":        approvedWith(`"ssh_key":"maybe"`),
		"cased_outcome":          approvedWith(`"ssh_key":"Added"`),
		"empty_outcome":          approvedWith(`"ssh_key":""`),
		"null_outcome":           approvedWith(`"ssh_key":null`),
		"number_outcome":         approvedWith(`"ssh_key":1`),
		"repeated_outcome":       approvedWith(`"ssh_key":"added","ssh_key":"added"`),
		"miscased_outcome":       approvedWith(`"SSH_Key":"added"`),
		"key_without_login":      withoutField(added, "login_id"),
	} {
		t.Run(name, func(t *testing.T) {
			require.True(t, json.Valid(bad), "the variant is not JSON: %s", bad)
			var s protocol.LoginStatus
			if err := json.Unmarshal(bad, &s); err == nil {
				require.Error(t, s.Validate(), "accepted: %+v", s)
			}
		})
	}
	require.Error(t, protocol.LoginStatus{Status: protocol.LoginPending, SSHKey: protocol.LoginKeyAdded}.Validate())
	// Decoding alone refuses a pending status with ssh_key, and an
	// approved one with an outcome it doesn't know.
	var decoded protocol.LoginStatus
	require.Error(t, json.Unmarshal([]byte(`{"status":"pending","ssh_key":"added"}`), &decoded))
	require.Error(t, json.Unmarshal(approvedWith(`"ssh_key":"maybe"`), &decoded))
	bad := old
	bad.SSHKey = "maybe"
	require.Error(t, bad.Validate())
}

func TestLoginInfoWire(t *testing.T) {
	require.Equal(t, "/v1/login", protocol.LoginPath)
	info := roundTrip(t, "login_info", protocol.LoginInfo.Validate)
	require.Equal(t, protocol.LoginInfo{AccountID: accountID, Username: "owner", LoginID: goldenLoginID, Label: "laptop", CredentialExpiresAt: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)}, info)

	for name, change := range map[string]func(*protocol.LoginInfo){
		"account":         func(i *protocol.LoginInfo) { i.AccountID = "account" },
		"zero login":      func(i *protocol.LoginInfo) { i.LoginID = "00000000-0000-0000-0000-000000000000" },
		"uppercase login": func(i *protocol.LoginInfo) { i.LoginID = "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA" },
		"username case":   func(i *protocol.LoginInfo) { i.Username = "Owner" },
		"no username":     func(i *protocol.LoginInfo) { i.Username = "" },
		"no label":        func(i *protocol.LoginInfo) { i.Label = "" },
		"blank label":     func(i *protocol.LoginInfo) { i.Label = " " },
		"long label":      func(i *protocol.LoginInfo) { i.Label = strings.Repeat("x", 65) },
		"label escape":    func(i *protocol.LoginInfo) { i.Label = "laptop\x1b[2J" },
		"no expiry":       func(i *protocol.LoginInfo) { i.CredentialExpiresAt = time.Time{} },
	} {
		t.Run(name, func(t *testing.T) {
			got := info
			change(&got)
			require.Error(t, got.Validate())
		})
	}

	body := golden(t, "login_info")
	for name, bad := range map[string][]byte{
		"missing_label":   withoutField(body, "label"),
		"missing_expiry":  withoutField(body, "credential_expires_at"),
		"missing_account": withoutField(body, "account_id"),
		"offset_expiry":   replaceOnce(t, body, `"2026-12-27T12:00:00Z"`, `"2026-12-27T13:00:00+01:00"`),
		"unix_expiry":     replaceOnce(t, body, `"2026-12-27T12:00:00Z"`, `1798372800`),
		"repeated_label":  replaceOnce(t, body, `"label":"laptop"`, `"label":"laptop","label":"laptop"`),
		"miscased_field":  replaceOnce(t, body, `"username":`, `"Username":`),
		"not_an_object":   []byte(`[]`),
	} {
		t.Run(name, func(t *testing.T) {
			require.True(t, json.Valid(bad), "the variant is not JSON: %s", bad)
			var i protocol.LoginInfo
			if err := json.Unmarshal(bad, &i); err == nil {
				require.Error(t, i.Validate(), "accepted: %+v", i)
			}
		})
	}
	var future protocol.LoginInfo
	require.NoError(t, json.Unmarshal(editJSON(t, body, func(f map[string]json.RawMessage) { f["added_later"] = json.RawMessage(`true`) }), &future))
	require.NoError(t, future.Validate())
}
