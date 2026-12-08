package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/owenthereal/upterm/host"
	"github.com/owenthereal/upterm/internal/termtext"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// loginKey is the public key offered at login, and its file or agent comment.
type loginKey struct {
	key    ssh.PublicKey
	source string
}

// defaultIdentityFiles is OpenSSH's supported default identity order, without
// configuration. Public halves beside these files are tried too.
var defaultIdentityFiles = []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk"}

// chooseLoginKey picks what OpenSSH would offer first without configuration:
// matching agent keys in agent order, other agent keys, then default files.
// A named identity stands alone. Automatic choices exclude certificates.
// An empty sshDir disables default-file discovery.
func chooseLoginKey(ctx context.Context, sshDir, agentSocket, identity string) (loginKey, bool, error) {
	if err := ctx.Err(); err != nil {
		return loginKey{}, false, err
	}
	if identity != "" {
		key, err := host.IdentityPublicKey(identity)
		if err != nil {
			return loginKey{}, false, errors.New(loginKeyDisplay(fmt.Sprintf("read SSH key %s: %v", identity, err)))
		}
		return loginKey{key: key, source: identity}, true, nil
	}
	var files []loginKey
	if sshDir != "" {
		for _, name := range defaultIdentityFiles {
			for _, file := range []string{filepath.Join(sshDir, name+".pub"), filepath.Join(sshDir, name)} {
				key, err := host.IdentityPublicKey(file)
				if err != nil {
					continue
				}
				if _, cert := key.(*ssh.Certificate); cert {
					continue
				}
				files = append(files, loginKey{key: key, source: file})
				break
			}
		}
	}
	keys := loginAgentKeys(ctx, agentSocket)
	if err := ctx.Err(); err != nil {
		return loginKey{}, false, err
	}
	for _, key := range keys {
		for _, file := range files {
			if bytes.Equal(key.key.Marshal(), file.key.Marshal()) {
				return file, true, nil
			}
		}
	}
	if len(keys) > 0 {
		return keys[0], true, nil
	}
	if len(files) > 0 {
		return files[0], true, nil
	}
	return loginKey{}, false, nil
}

// loginAgentKeys lists once on its own connection. An absent, broken or
// silent agent contributes no keys; no signature or passphrase is requested.
func loginAgentKeys(ctx context.Context, socket string) []loginKey {
	if socket == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	conn, err := new(net.Dialer).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	listed, err := agent.NewClient(conn).List()
	if err != nil {
		return nil
	}
	var keys []loginKey
	for _, entry := range listed {
		key, err := ssh.ParsePublicKey(entry.Blob)
		if err != nil {
			continue
		}
		if _, cert := key.(*ssh.Certificate); cert {
			continue
		}
		keys = append(keys, loginKey{key: key, source: "agent: " + entry.Comment})
	}
	return keys
}

// loginKeyDisplay keeps local key labels and errors on one terminal line.
func loginKeyDisplay(text string) string {
	return strings.ReplaceAll(string(termtext.Sanitize([]byte(text), false)), "\n", "�")
}
