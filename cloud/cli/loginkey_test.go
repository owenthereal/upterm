package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"os"
	"path/filepath"
	"testing"
)

func loginTestSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(private)
	require.NoError(t, err)
	return signer
}
func loginTestCertificate(t *testing.T, key ssh.PublicKey, keyID string) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, ValidPrincipals: []string{"octo"}, KeyId: keyID, ValidBefore: ssh.CertTimeInfinity}
	require.NoError(t, cert.SignCert(rand.Reader, loginTestSigner(t)))
	return cert
}
func writeLoginPublic(t *testing.T, dir, name string, key ssh.PublicKey) string {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0700))
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, ssh.MarshalAuthorizedKey(key), 0600))
	return path
}
func requireLoginKey(t *testing.T, got loginKey, ok bool, err error, want ssh.PublicKey, source string) {
	t.Helper()
	require.NoError(t, err)
	require.True(t, ok)
	require.NotNil(t, got.key)
	require.Equal(t, want.Marshal(), got.key.Marshal())
	require.Equal(t, source, got.source)
}
func TestChooseLoginKey(t *testing.T) {
	rsa, ed := loginTestSigner(t).PublicKey(), loginTestSigner(t).PublicKey()
	cert := loginTestCertificate(t, rsa, "")
	for _, tc := range []struct {
		name     string
		files    []string
		keys     []ssh.PublicKey
		identity string
		want     ssh.PublicKey
		source   string
	}{
		{"default file order", []string{"id_rsa.pub", "id_ed25519.pub"}, []ssh.PublicKey{rsa, ed}, "", rsa, "id_rsa.pub"},
		{"automatic certificate excluded", []string{"id_rsa.pub", "id_ed25519.pub"}, []ssh.PublicKey{cert, ed}, "", ed, "id_ed25519.pub"},
		{"explicit identity", []string{"custom.pub", "id_rsa.pub"}, []ssh.PublicKey{ed, rsa}, "custom.pub", ed, "custom.pub"},
		{"explicit certificate", []string{"custom-cert.pub"}, []ssh.PublicKey{cert}, "custom-cert.pub", cert, "custom-cert.pub"},
		{name: "nothing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for i, name := range tc.files {
				writeLoginPublic(t, dir, name, tc.keys[i])
			}
			identity := ""
			if tc.identity != "" {
				identity = filepath.Join(dir, tc.identity)
			}
			got, ok, err := chooseLoginKey(context.Background(), dir, "", identity)
			if tc.want == nil {
				require.NoError(t, err)
				require.False(t, ok)
				require.Nil(t, got.key)
				return
			}
			requireLoginKey(t, got, ok, err, tc.want, filepath.Join(dir, tc.source))
		})
	}
	t.Run("named missing", func(t *testing.T) {
		dir := t.TempDir()
		_, ok, err := chooseLoginKey(context.Background(), dir, "", filepath.Join(dir, "missing"))
		require.Error(t, err)
		require.False(t, ok)
	})
	t.Run("named invalid", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "invalid")
		require.NoError(t, os.WriteFile(path, []byte("not a key"), 0600))
		_, ok, err := chooseLoginKey(context.Background(), dir, "", path)
		require.Error(t, err)
		require.False(t, ok)
	})
}

func TestDefaultIdentityFiles(t *testing.T) {
	require.Equal(t, []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk"}, defaultIdentityFiles)
}
