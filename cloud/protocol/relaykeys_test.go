package protocol_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

func decodeAndValidate(body []byte, nonce string) error {
	var m protocol.RelayKeyManifest
	if err := json.Unmarshal(body, &m); err != nil {
		return err
	}
	return m.Validate(nonce)
}

func newNonce(t *testing.T) string {
	t.Helper()
	nonce, err := protocol.NewManifestNonce()
	require.NoError(t, err)
	return nonce
}

// editJSON returns body with edit applied to its top-level fields.
func editJSON(t *testing.T, body []byte, edit func(fields map[string]json.RawMessage)) []byte {
	t.Helper()
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &fields))
	edit(fields)
	out, err := json.Marshal(fields)
	require.NoError(t, err)
	return out
}

func jsonOf(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	require.NoError(t, err)
	return b
}

func hostKeyCertificate(t *testing.T, key ssh.PublicKey) []byte {
	t.Helper()
	ca, err := ssh.NewSignerFromKey(ed25519.NewKeyFromSeed(make([]byte, 32)))
	require.NoError(t, err)
	cert := &ssh.Certificate{Key: key, CertType: ssh.HostCert, ValidPrincipals: []string{"relay.example"}, ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, cert.SignCert(rand.Reader, ca))
	return cert.Marshal()
}

// ecdsaKey is a plain key whose base64 form is padded.
func ecdsaKey(t *testing.T) []byte {
	t.Helper()
	pair, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := ssh.NewPublicKey(&pair.PublicKey)
	require.NoError(t, err)
	return key.Marshal()
}

// oversizedKey is a canonical plain security-key encoding past 4096 bytes: its
// application string has no bound of its own.
func oversizedKey(t *testing.T) []byte {
	t.Helper()
	blob := ssh.Marshal(struct {
		Name        string
		KeyBytes    []byte
		Application string
	}{"sk-ssh-ed25519@openssh.com", make([]byte, ed25519.PublicKeySize), strings.Repeat("a", 4200)})
	key, err := ssh.ParsePublicKey(blob)
	require.NoError(t, err)
	require.Equal(t, blob, key.Marshal())
	require.Greater(t, len(blob), 4096)
	return blob
}

func distinctKeys(t *testing.T, n int) [][]byte {
	t.Helper()
	keys := make([][]byte, n)
	for i := range keys {
		keys[i] = newKey(t).Marshal()
	}
	return keys
}

func b64(blob []byte) string { return base64.StdEncoding.EncodeToString(blob) }

func TestRelayKeyManifestWire(t *testing.T) {
	body := golden(t, "manifest_response")
	var echo struct {
		Nonce string `json:"nonce"`
	}
	require.NoError(t, json.Unmarshal(body, &echo))
	nonce := echo.Nonce
	require.True(t, protocol.ValidManifestNonce(nonce))

	var m protocol.RelayKeyManifest
	require.NoError(t, json.Unmarshal(body, &m))
	require.NoError(t, m.Validate(nonce))
	require.Equal(t, uint64(1793361600000), m.Sequence)
	require.Len(t, m.HostKeys, 2)

	// The wire form is byte-for-byte what the service writes.
	again, err := json.Marshal(m)
	require.NoError(t, err)
	require.Equal(t, string(body), string(again))

	// A manifest answers the nonce it was asked with, and only that one.
	require.Error(t, m.Validate(newNonce(t)))
	require.Error(t, m.Validate(""))

	// Fields a newer service adds are ignored.
	var future protocol.RelayKeyManifest
	require.NoError(t, json.Unmarshal(editJSON(t, body, func(f map[string]json.RawMessage) { f["future"] = json.RawMessage(`{"a":[1,{"b":null}]}`) }), &future))
	require.NoError(t, future.Validate(nonce))

	first := b64(m.HostKeys[0])
	paddedText := b64(ecdsaKey(t))
	require.True(t, strings.HasSuffix(paddedText, "="))
	// The character before the padding carries 4 data bits and 2 zero bits;
	// the next alphabet character decodes to the same bytes unless decoding is strict.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	last := strings.IndexByte(alphabet, paddedText[len(paddedText)-2])
	require.Zero(t, last%4)
	trailingBits := paddedText[:len(paddedText)-2] + string(alphabet[last+1]) + "="

	withKeys := func(keys ...string) []byte {
		return editJSON(t, body, func(f map[string]json.RawMessage) { f["host_keys"] = jsonOf(t, keys) })
	}
	sixteen := make([]string, 16)
	for i, k := range distinctKeys(t, 16) {
		sixteen[i] = b64(k)
	}
	seventeen := append(append([]string(nil), sixteen...), b64(newKey(t).Marshal()))

	for name, bad := range map[string][]byte{
		"repeated_nonce":                 []byte(strings.Replace(string(body), "{", `{"nonce":"`+nonce+`",`, 1)),
		"noncanonical_key":               withKeys(first[:20] + "\n" + first[20:]),
		"noncanonical_key_trailing_bits": withKeys(trailingBits),
		"certificate_key":                withKeys(b64(hostKeyCertificate(t, newKey(t)))),
		"zero_sequence":                  editJSON(t, body, func(f map[string]json.RawMessage) { f["sequence"] = json.RawMessage("0") }),
		"negative_sequence":              editJSON(t, body, func(f map[string]json.RawMessage) { f["sequence"] = json.RawMessage("-1") }),
		"fractional_sequence":            editJSON(t, body, func(f map[string]json.RawMessage) { f["sequence"] = json.RawMessage("1.5") }),
		"string_sequence":                editJSON(t, body, func(f map[string]json.RawMessage) { f["sequence"] = json.RawMessage(`"1"`) }),
		"seventeen_keys":                 withKeys(seventeen...),
		"duplicate_key":                  withKeys(first, b64(m.HostKeys[1]), first),
		"no_keys":                        withKeys(),
		"null_keys":                      editJSON(t, body, func(f map[string]json.RawMessage) { f["host_keys"] = json.RawMessage("null") }),
		"missing_host_keys":              editJSON(t, body, func(f map[string]json.RawMessage) { delete(f, "host_keys") }),
		"missing_nonce":                  editJSON(t, body, func(f map[string]json.RawMessage) { delete(f, "nonce") }),
		"missing_sequence":               editJSON(t, body, func(f map[string]json.RawMessage) { delete(f, "sequence") }),
		"miscased_field":                 editJSON(t, body, func(f map[string]json.RawMessage) { f["Nonce"] = f["nonce"] }),
		"authorized_keys_text":           editJSON(t, body, func(f map[string]json.RawMessage) { f["host_keys"] = jsonOf(t, []string{"ssh-ed25519 AAAA"}) }),
		"not_an_object":                  []byte(`[]`),
	} {
		t.Run(name, func(t *testing.T) {
			require.True(t, json.Valid(bad), "the variant is not JSON: %s", bad)
			require.Error(t, decodeAndValidate(bad, nonce), name)
		})
	}

	for name, good := range map[string][]byte{
		"sixteen_keys":         withKeys(sixteen...),
		"largest_sequence":     editJSON(t, body, func(f map[string]json.RawMessage) { f["sequence"] = jsonOf(t, uint64(math.MaxUint64)) }),
		"a_different_key_type": withKeys(first, paddedText),
	} {
		t.Run(name, func(t *testing.T) {
			require.NoError(t, decodeAndValidate(good, nonce), name)
		})
	}
}

// Decoding into a manifest that already holds one leaves it alone on failure.
func TestRelayKeyManifestDecodeIsAtomic(t *testing.T) {
	body := golden(t, "manifest_response")
	var m protocol.RelayKeyManifest
	require.NoError(t, json.Unmarshal(body, &m))
	before := m
	err := json.Unmarshal(editJSON(t, body, func(f map[string]json.RawMessage) { delete(f, "host_keys") }), &m)
	require.Error(t, err)
	require.True(t, errors.Is(err, protocol.ErrInvalidManifest))
	require.Equal(t, before, m)
}

func TestManifestNonceShape(t *testing.T) {
	n, err := protocol.NewManifestNonce()
	require.NoError(t, err)
	require.Len(t, n, 43)
	require.True(t, protocol.ValidManifestNonce(n))
	require.NotEqual(t, n, newNonce(t))

	// The golden nonce counts 0..31 in bytes.
	require.True(t, protocol.ValidManifestNonce("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"))

	// A 32-byte value's last base64url character carries 4 data bits and 2 zero bits, so only
	// 16 of the 64 characters are canonical there; "B" (000001) is never one of them.
	for _, bad := range []string{"", n[:42], n + "A", n[:42] + "B", n + "=", n[:42] + "=", "+" + n[1:], "/" + n[1:], n[:10] + "\n" + n[11:], " " + n[1:]} {
		require.False(t, protocol.ValidManifestNonce(bad), bad)
	}
}

func TestRelayKeyManifestRelay(t *testing.T) {
	// The existing manifest entry, with no relay, still decodes and validates.
	plain := golden(t, "manifest_response")
	var m protocol.RelayKeyManifest
	require.NoError(t, json.Unmarshal(plain, &m))
	require.Zero(t, m.Relay)
	require.NoError(t, m.Validate(m.Nonce))
	// And a manifest with no relay encodes as one did before relays.
	again, err := json.Marshal(m)
	require.NoError(t, err)
	require.Equal(t, string(plain), string(again))

	body := golden(t, "manifest_response_relay")
	var withRelay protocol.RelayKeyManifest
	require.NoError(t, json.Unmarshal(body, &withRelay))
	require.NoError(t, withRelay.Validate(withRelay.Nonce))
	require.Equal(t, protocol.RelayAddress{Host: "relay.example", Port: 22}, withRelay.Relay)
	require.Equal(t, m.HostKeys, withRelay.HostKeys)
	again, err = json.Marshal(withRelay)
	require.NoError(t, err)
	require.Equal(t, string(body), string(again))
	nonce := withRelay.Nonce

	for name, relay := range map[string]protocol.RelayAddress{
		"host case": {Host: "Relay.Example", Port: 22},
		"no port":   {Host: "relay.example"},
		"no host":   {Port: 22},
		"host port": {Host: "relay.example:22", Port: 22},
	} {
		got := withRelay
		got.Relay = relay
		require.Error(t, got.Validate(nonce), name)
	}

	withRelayField := func(raw string) []byte {
		return editJSON(t, body, func(f map[string]json.RawMessage) { f["relay"] = json.RawMessage(raw) })
	}
	for name, bad := range map[string][]byte{
		"null_relay":          withRelayField(`null`),
		"empty_relay":         withRelayField(`{}`),
		"zero_relay":          withRelayField(`{"host":"","port":0}`),
		"relay_without_port":  withRelayField(`{"host":"relay.example"}`),
		"relay_without_host":  withRelayField(`{"port":22}`),
		"relay_host_case":     withRelayField(`{"host":"Relay.Example","port":22}`),
		"relay_zero_port":     withRelayField(`{"host":"relay.example","port":0}`),
		"relay_string":        withRelayField(`"relay.example:22"`),
		"relay_repeated_port": withRelayField(`{"host":"relay.example","port":22,"port":22}`),
		"relay_miscased_host": withRelayField(`{"Host":"relay.example","port":22}`),
		"repeated_relay":      replaceOnce(t, body, `"relay":{`, `"relay":{"host":"relay.example","port":22},"relay":{`),
		"miscased_relay":      replaceOnce(t, body, `"relay":`, `"Relay":`),
	} {
		t.Run(name, func(t *testing.T) {
			require.True(t, json.Valid(bad), "the variant is not JSON: %s", bad)
			require.Error(t, decodeAndValidate(bad, nonce), name)
		})
	}
	// Fields a newer service adds inside the relay are ignored.
	require.NoError(t, decodeAndValidate(withRelayField(`{"host":"relay.example","port":22,"region":"ord"}`), nonce))
}
