//go:build !windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type loginTestAgent struct {
	agent.Agent
	keys  []*agent.Key
	lists atomic.Int32
}

func (a *loginTestAgent) List() ([]*agent.Key, error) { a.lists.Add(1); return a.keys, nil }
func loginAgentKey(key ssh.PublicKey, comment string) *agent.Key {
	return &agent.Key{Format: key.Type(), Blob: key.Marshal(), Comment: comment}
}
func listenLoginAgent(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "login-agent-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = listener.Close()
		mu.Lock()
		for _, c := range conns {
			_ = c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() { defer wg.Done(); defer func() { _ = c.Close() }(); serve(c) }()
		}
	}()
	return socket
}
func serveLoginAgent(t *testing.T, keys ...*agent.Key) (string, *loginTestAgent) {
	t.Helper()
	a := &loginTestAgent{Agent: agent.NewKeyring(), keys: keys}
	return listenLoginAgent(t, func(c net.Conn) { _ = agent.ServeAgent(a, c) }), a
}
func TestChooseLoginKeyFromAgent(t *testing.T) {
	rsa, ed, other := loginTestSigner(t).PublicKey(), loginTestSigner(t).PublicKey(), loginTestSigner(t).PublicKey()
	cert := loginTestCertificate(t, other, "")
	for _, tc := range []struct {
		name     string
		keys     []*agent.Key
		identity string
		want     ssh.PublicKey
		source   string
	}{
		{"matching file before unrelated agent key", []*agent.Key{loginAgentKey(other, "other"), loginAgentKey(ed, "ed")}, "", ed, "id_ed25519.pub"},
		{"matching files in agent order", []*agent.Key{loginAgentKey(ed, "ed"), loginAgentKey(rsa, "rsa")}, "", ed, "id_ed25519.pub"},
		{"unrelated agent first", []*agent.Key{loginAgentKey(other, "work laptop")}, "", other, "agent: work laptop"},
		{"agent certificate excluded", []*agent.Key{loginAgentKey(cert, "cert"), loginAgentKey(other, "work laptop")}, "", other, "agent: work laptop"},
		{"explicit before agent", []*agent.Key{loginAgentKey(other, "other")}, "id_rsa.pub", rsa, "id_rsa.pub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeLoginPublic(t, dir, "id_rsa.pub", rsa)
			writeLoginPublic(t, dir, "id_ed25519.pub", ed)
			socket, a := serveLoginAgent(t, tc.keys...)
			identity := ""
			if tc.identity != "" {
				identity = filepath.Join(dir, tc.identity)
			}
			got, ok, err := chooseLoginKey(context.Background(), dir, socket, identity)
			source := tc.source
			if !strings.HasPrefix(source, "agent:") {
				source = filepath.Join(dir, source)
			}
			requireLoginKey(t, got, ok, err, tc.want, source)
			if identity == "" {
				require.EqualValues(t, 1, a.lists.Load(), "list once")
			} else {
				require.Zero(t, a.lists.Load(), "explicit file needs no agent")
			}
		})
	}
}
func TestAnAgentThatDoesNotAnswerIsPassedOver(t *testing.T) {
	for _, silent := range []bool{false, true} {
		name := "missing socket"
		if silent {
			name = "silent agent"
		}
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			key := loginTestSigner(t).PublicKey()
			path := writeLoginPublic(t, dir, "id_ed25519.pub", key)
			socket := filepath.Join(dir, "absent")
			if silent {
				socket = listenLoginAgent(t, func(c net.Conn) { _, _ = io.Copy(io.Discard, c) })
			}
			start := time.Now()
			got, ok, err := chooseLoginKey(context.Background(), dir, socket, "")
			require.Less(t, time.Since(start), 6*time.Second)
			requireLoginKey(t, got, ok, err, key, path)
		})
	}
}
func TestLoginOffersWhatSSHOffersFirst(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	require.NoError(t, err, "the OpenSSH client (ssh) is not on PATH")
	cmd := exec.Command(sshPath, "-F", os.DevNull, "-G", "x")
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}
	out, err := cmd.Output()
	require.NoError(t, err)
	var defaults []string
	for line := range strings.SplitSeq(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || fields[0] != "identityfile" {
			continue
		}
		name := filepath.Base(fields[1])
		for _, known := range []string{"id_rsa", "id_ecdsa", "id_ecdsa_sk", "id_ed25519", "id_ed25519_sk"} {
			if known == name {
				defaults = append(defaults, name)
			}
		}
	}
	require.Equal(t, defaultIdentityFiles, defaults, "OpenSSH default identity order")
	for _, arrangement := range []string{"no agent two files", "one matching after unrelated", "two matching reverse file order", "only unrelated"} {
		t.Run(arrangement, func(t *testing.T) {
			dir := t.TempDir()
			rsa, ed, other := loginTestSigner(t).PublicKey(), loginTestSigner(t).PublicKey(), loginTestSigner(t).PublicKey()
			writeLoginPublic(t, dir, "id_rsa.pub", rsa)
			writeLoginPublic(t, dir, "id_ed25519.pub", ed)
			var socket string
			switch arrangement {
			case "one matching after unrelated":
				socket, _ = serveLoginAgent(t, loginAgentKey(other, "other"), loginAgentKey(ed, "ed"))
			case "two matching reverse file order":
				socket, _ = serveLoginAgent(t, loginAgentKey(ed, "ed"), loginAgentKey(rsa, "rsa"))
			case "only unrelated":
				socket, _ = serveLoginAgent(t, loginAgentKey(other, "other"))
			}
			got, ok, err := chooseLoginKey(context.Background(), dir, socket, "")
			require.NoError(t, err)
			require.True(t, ok)
			require.NotNil(t, got.key)
			var mu sync.Mutex
			var offers [][]byte
			config := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
				mu.Lock()
				offers = append(offers, key.Marshal())
				mu.Unlock()
				return nil, errors.New("fixture refuses every key")
			}}
			config.AddHostKey(loginTestSigner(t))
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer func() { _ = listener.Close() }()
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := listener.Accept()
				if err != nil {
					return
				}
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				_, _, _, _ = ssh.NewServerConn(c, config)
			}()
			port := listener.Addr().(*net.TCPAddr).Port
			agentPath := socket
			if agentPath == "" {
				agentPath = "none"
			}
			args := []string{"-F", os.DevNull, "-o", "BatchMode=yes", "-o", "PreferredAuthentications=publickey", "-o", "IdentityAgent=" + agentPath, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=" + os.DevNull, "-o", "GlobalKnownHostsFile=" + os.DevNull, "-o", "LogLevel=ERROR"}
			for _, name := range defaults {
				args = append(args, "-o", "IdentityFile="+filepath.Join(dir, name))
			}
			args = append(args, "-p", fmt.Sprint(port), "octo@127.0.0.1", "true")
			ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, sshPath, args...)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "SSH_AUTH_SOCK=" + socket}
			out, err := cmd.CombinedOutput()
			require.Error(t, err, "fixture rejects authentication")
			require.NoError(t, ctx.Err(), string(out))
			_ = listener.Close()
			select {
			case <-done:
			case <-time.After(12 * time.Second):
				t.Fatal("local SSH server did not finish")
			}
			mu.Lock()
			defer mu.Unlock()
			require.NotEmpty(t, offers, string(out))
			require.Equal(t, got.key.Marshal(), offers[0], "first public key offered by OpenSSH")
		})
	}
}
