package hostkeys_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/owenthereal/upterm/cloud/hostkeys"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const service = "https://cloud.example"

func key(t *testing.T) ssh.PublicKey {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	k, err := ssh.NewPublicKey(public)
	require.NoError(t, err)
	return k
}

func line(host string, k ssh.PublicKey, comment string) string {
	return host + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) + " " + comment + "\n"
}

func read(t *testing.T, file string) string {
	t.Helper()
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	return string(data)
}

// openedFileInfo is file's FileInfo from an open handle. On Windows a Stat by
// path looks up the file's identity only when os.SameFile compares it, so two
// of them taken at one path always match; a handle's Stat holds the identity
// of the file it was taken from. The handle is closed before this returns.
func openedFileInfo(t *testing.T, file string) os.FileInfo {
	t.Helper()
	f, err := os.Open(file)
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	require.NoError(t, err)
	return info
}

func syncKeys(t *testing.T, file string, a hostkeys.Address, sequence uint64, keys ...ssh.PublicKey) bool {
	t.Helper()
	release, err := hostkeys.Lock(context.Background(), file)
	require.NoError(t, err)
	defer release()
	changed, err := hostkeys.Sync(file, service, a, sequence, keys)
	require.NoError(t, err)
	return changed
}

func TestSyncWritesExactlyThePublishedKeys(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	a := hostkeys.Address{Host: "relay.example", Port: 22}
	one, two, three := key(t), key(t), key(t)
	require.True(t, syncKeys(t, file, a, 3, one, two))
	require.Equal(t, line(a.Host, one, "upterm "+service+" 3")+line(a.Host, two, "upterm "+service+" 3"), read(t, file))
	require.True(t, syncKeys(t, file, a, 4, three))
	require.Equal(t, line(a.Host, three, "upterm "+service+" 4"), read(t, file))
	_, err := os.Stat(file)
	require.NoError(t, err)
	// A chosen old time detects a write even on filesystems with coarse clocks.
	stamp := time.Unix(1_600_000_000, 0)
	require.NoError(t, os.Chtimes(file, stamp, stamp))
	before := openedFileInfo(t, file)
	require.False(t, syncKeys(t, file, a, 4, three))
	after := openedFileInfo(t, file)
	require.Equal(t, before.ModTime(), after.ModTime())
	require.True(t, os.SameFile(before, after))
	got, sequence, ok, err := hostkeys.Marked(file, service)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, a, got)
	require.Equal(t, uint64(4), sequence)
}

func TestLockSerializesReadersThatWrite(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	a := hostkeys.Address{Host: "relay.example", Port: 22}
	keys := make([]ssh.PublicKey, 20)
	for i := range keys {
		keys[i] = key(t)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	for i := range keys {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			release, err := hostkeys.Lock(ctx, file)
			if err != nil {
				t.Error(err)
				return
			}
			defer release()
			_, sequence, _, err := hostkeys.Marked(file, service)
			if err != nil {
				t.Error(err)
				return
			}
			if uint64(i+1) > sequence {
				_, err = hostkeys.Sync(file, service, a, uint64(i+1), []ssh.PublicKey{keys[i]})
				if err != nil {
					t.Error(err)
				}
			}
		}(i)
	}
	wg.Wait()
	require.Equal(t, line(a.Host, keys[19], "upterm "+service+" 20"), read(t, file))
	entries, err := os.ReadDir(filepath.Dir(file))
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	require.Equal(t, []string{"known_hosts", "known_hosts.upterm.lock"}, names)
}

func TestSyncUsesBracketsForAnotherPort(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	k := key(t)
	require.True(t, syncKeys(t, file, hostkeys.Address{Host: "relay.example", Port: 2222}, 1, k))
	require.Equal(t, line("[relay.example]:2222", k, "upterm "+service+" 1"), read(t, file))
}

func TestSyncLeavesEveryOtherLineAlone(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	k := key(t)
	original := "# a comment\r\n\n" + strings.ReplaceAll(line("other.example", k, "personal key"), "\n", "\r\n") +
		line(knownhosts.HashHostname("relay.example"), k, "upterm "+service+" 1") +
		"@cert-authority " + line("relay.example", k, "upterm "+service+" 1") +
		line("relay.example", k, "upterm https://other.example 2") + "# no final newline"
	require.NoError(t, os.WriteFile(file, []byte(original), 0o600))
	require.True(t, syncKeys(t, file, hostkeys.Address{Host: "relay.example", Port: 22}, 3, k))
	require.Equal(t, original+"\n"+line("relay.example", k, "upterm "+service+" 3"), read(t, file))
}

func TestSyncMovesTheServiceToItsNewAddress(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	k := key(t)
	original := line("old.example", k, "upterm "+service+" 1") + "# keep\n" + line("[older.example]:2222", k, "upterm "+service+" 2")
	require.NoError(t, os.WriteFile(file, []byte(original), 0o600))
	require.True(t, syncKeys(t, file, hostkeys.Address{Host: "relay.example", Port: 22}, 3, k))
	require.Equal(t, "# keep\n"+line("relay.example", k, "upterm "+service+" 3"), read(t, file))
}

func TestSyncFollowsASymlink(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprint(existing), func(t *testing.T) {
			dir, targetDir := t.TempDir(), t.TempDir()
			file, target := filepath.Join(dir, "known_hosts"), filepath.Join(targetDir, "keys")
			if existing {
				require.NoError(t, os.WriteFile(target, []byte("# target\n"), 0o600))
			}
			if err := os.Symlink(target, file); err != nil {
				if runtime.GOOS == "windows" {
					t.Skipf("can't create a symlink here: %v", err)
				}
				t.Fatal(err)
			}
			k := key(t)
			require.True(t, syncKeys(t, file, hostkeys.Address{Host: "relay.example", Port: 22}, 1, k))
			info, err := os.Lstat(file)
			require.NoError(t, err)
			require.NotZero(t, info.Mode()&os.ModeSymlink)
			prefix := ""
			if existing {
				prefix = "# target\n"
			}
			require.Equal(t, prefix+line("relay.example", k, "upterm "+service+" 1"), read(t, target))
			_, err = os.Stat(target + ".upterm.lock")
			require.NoError(t, err)
			_, err = os.Lstat(file + ".upterm.lock")
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestSyncKeepsTheMode(t *testing.T) {
	for _, existing := range []bool{false, true} {
		t.Run(fmt.Sprint(existing), func(t *testing.T) {
			file := filepath.Join(t.TempDir(), ".ssh", "known_hosts")
			mode := os.FileMode(0o600)
			if existing {
				require.NoError(t, os.MkdirAll(filepath.Dir(file), 0o700))
				require.NoError(t, os.WriteFile(file, []byte("# keep\n"), 0o644))
				require.NoError(t, os.Chmod(file, 0o644))
				mode = 0o644
			}
			require.True(t, syncKeys(t, file, hostkeys.Address{Host: "relay.example", Port: 22}, 1, key(t)))
			info, err := os.Stat(file)
			require.NoError(t, err)
			dir, err := os.Stat(filepath.Dir(file))
			require.NoError(t, err)
			if runtime.GOOS != "windows" {
				require.Equal(t, mode, info.Mode().Perm())
				require.Equal(t, os.FileMode(0o700), dir.Mode().Perm())
			}
		})
	}
}

func TestSyncFailsWithoutWriting(t *testing.T) {
	if runtime.GOOS == "windows" {
		return // directory write access there is controlled by its DACL
	}
	dir := t.TempDir()
	file := filepath.Join(dir, "known_hosts")
	original := "# keep every byte\n"
	require.NoError(t, os.WriteFile(file, []byte(original), 0o600))
	release, err := hostkeys.Lock(context.Background(), file)
	require.NoError(t, err)
	defer release()
	require.NoError(t, os.Chmod(dir, 0o500))
	defer func() { require.NoError(t, os.Chmod(dir, 0o700)) }()
	changed, err := hostkeys.Sync(file, service, hostkeys.Address{Host: "relay.example", Port: 22}, 1, []ssh.PublicKey{key(t)})
	require.Error(t, err)
	require.False(t, changed)
	require.Equal(t, original, read(t, file))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2)
}

func TestHolder(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	a := hostkeys.Address{Host: "relay.example", Port: 22}
	holder, err := hostkeys.Holder(file, a)
	require.NoError(t, err)
	require.Empty(t, holder)
	require.NoError(t, os.WriteFile(file, []byte(line(a.Host, key(t), "upterm https://a.example 1")), 0o600))
	holder, err = hostkeys.Holder(file, a)
	require.NoError(t, err)
	require.Equal(t, "https://a.example", holder)
	a.Port = 2222
	holder, err = hostkeys.Holder(file, a)
	require.NoError(t, err)
	require.Empty(t, holder)
}

func TestMarkedUsesOnlyExactOwnedLines(t *testing.T) {
	file := filepath.Join(t.TempDir(), "known_hosts")
	k := key(t)
	hashed := knownhosts.HashHostname("relay.example")
	for _, host := range []string{"*.example", "relay.example,other.example", "!relay.example", hashed} {
		// HashHostname salts its output, so naming the subtest after the
		// hashed host would give it a different name on every run.
		name := host
		if host == hashed {
			name = "hashed"
		}
		t.Run(name, func(t *testing.T) {
			require.NoError(t, os.WriteFile(file, []byte(line(host, k, "upterm "+service+" 2")), 0o600))
			_, _, ok, err := hostkeys.Marked(file, service)
			require.NoError(t, err)
			require.False(t, ok)
		})
	}
	for _, comment := range []string{"upterm " + service, "upterm " + service + " 2 extra", "upterm " + service + " nope", "upterm https://Cloud.Example 2"} {
		t.Run(comment, func(t *testing.T) {
			require.NoError(t, os.WriteFile(file, []byte(line("relay.example", k, comment)), 0o600))
			_, _, ok, err := hostkeys.Marked(file, service)
			require.NoError(t, err)
			require.False(t, ok)
		})
	}
	data := line("old.example", k, "upterm "+service+" 2") + line("[relay.example]:2222", k, "upterm "+service+" 5") + line("old.example", k, "upterm "+service+" 3")
	require.NoError(t, os.WriteFile(file, []byte(data), 0o600))
	a, sequence, ok, err := hostkeys.Marked(file, service)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, hostkeys.Address{Host: "relay.example", Port: 2222}, a)
	require.Equal(t, uint64(5), sequence)
}

func TestUserAndSearchFiles(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	file, err := hostkeys.UserFile()
	require.NoError(t, err)
	require.Equal(t, filepath.Join(home, ".ssh", "known_hosts"), file)
	system := []string{"/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"}
	if runtime.GOOS == "windows" {
		t.Setenv("ProgramData", `C:\ProgramData`)
		system = []string{`C:\ProgramData\ssh\ssh_known_hosts`, `C:\ProgramData\ssh\ssh_known_hosts2`}
	}
	require.Equal(t, append([]string{file, filepath.Join(home, ".ssh", "known_hosts2")}, system...), hostkeys.SearchFiles())
	_, err = os.Stat(filepath.Join(home, ".ssh"))
	require.ErrorIs(t, err, os.ErrNotExist, "path discovery creates nothing")
}

type strayCase struct {
	name, hosts, marker, comment       string
	published, accepts, warn, hostOnly bool
}

func strayCases(a hostkeys.Address) []strayCase {
	host := knownhosts.Normalize(net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))))
	return []strayCase{
		{name: "plain", hosts: host, accepts: true, warn: true},
		{name: "comma", hosts: "other.example," + host, accepts: true, warn: true},
		{name: "hashed", hosts: knownhosts.HashHostname(host), accepts: true, warn: true},
		{name: "wildcard", hosts: "[*.example]:2222", accepts: true, warn: true},
		{name: "question", hosts: "[rela?.example]:2222", accepts: true, warn: true},
		{name: "authority", hosts: host, marker: "@cert-authority ", accepts: true, warn: true},
		{name: "authority wildcard", hosts: "*.example", marker: "@cert-authority ", accepts: true, warn: true, hostOnly: true},
		{name: "published", hosts: host, published: true, accepts: true},
		{name: "published comma", hosts: "other.example," + host, published: true, accepts: true},
		{name: "published hashed", hosts: knownhosts.HashHostname(host), published: true, accepts: true},
		{name: "published wildcard", hosts: "[*.example]:2222", published: true, accepts: true},
		{name: "published authority", hosts: host, marker: "@cert-authority ", published: true, accepts: true},
		{name: "published authority wildcard", hosts: "*.example", marker: "@cert-authority ", published: true, accepts: true, hostOnly: true},
		{name: "other port", hosts: "[relay.example]:22"},
		{name: "negation", hosts: "[*.example]:2222,![relay.example]:2222"},
		{name: "negation only", hosts: "!relay.example"},
		{name: "owned", hosts: host, comment: "upterm " + service + " 1", accepts: true},
		{name: "revoked", hosts: host, marker: "@revoked "},
	}
}

func TestStrayFindsWhatSSHWouldTrust(t *testing.T) {
	a := hostkeys.Address{Host: "relay.example", Port: 2222}
	published, other := key(t), key(t)
	for _, tc := range strayCases(a) {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "known_hosts")
			k := other
			if tc.published {
				k = published
			}
			require.NoError(t, os.WriteFile(file, []byte("# before\n\n"+tc.marker+line(tc.hosts, k, tc.comment)), 0o600))
			got := hostkeys.Stray([]string{file}, a, []ssh.PublicKey{published})
			if tc.warn {
				require.Equal(t, []hostkeys.StrayLine{{File: file, Line: 3, Fingerprint: ssh.FingerprintSHA256(k), Authority: tc.marker == "@cert-authority "}}, got)
			} else {
				require.Empty(t, got)
			}
		})
	}
	t.Run("second file and invalid lines", func(t *testing.T) {
		dir := t.TempDir()
		first, second := filepath.Join(dir, "first"), filepath.Join(dir, "second")
		require.NoError(t, os.WriteFile(first, []byte("garbage\n@unknown\n"), 0o600))
		require.NoError(t, os.WriteFile(second, []byte("\n"+line("[relay.example]:2222", other, "")), 0o600))
		got := hostkeys.Stray([]string{filepath.Join(dir, "absent"), dir, first, second}, a, []ssh.PublicKey{published})
		require.Equal(t, []hostkeys.StrayLine{{File: second, Line: 2, Fingerprint: ssh.FingerprintSHA256(other)}}, got)
		require.Equal(t, "garbage\n@unknown\n", read(t, first))
	})
}

func TestApplyingFindsEveryLineSSHWouldTrust(t *testing.T) {
	a := hostkeys.Address{Host: "relay.example", Port: 2222}
	published, other := key(t), key(t)
	for _, tc := range strayCases(a) {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "known_hosts")
			k := other
			if tc.published {
				k = published
			}
			require.NoError(t, os.WriteFile(file, []byte("# before\n\n"+tc.marker+line(tc.hosts, k, tc.comment)), 0o600))
			got := hostkeys.Applying([]string{file}, a, []ssh.PublicKey{published})
			if tc.accepts && tc.comment == "" {
				require.Equal(t, []hostkeys.AppliedLine{{
					StrayLine: hostkeys.StrayLine{File: file, Line: 3, Fingerprint: ssh.FingerprintSHA256(k), Authority: tc.marker == "@cert-authority "},
					Published: tc.published, HostOnly: tc.hostOnly,
				}}, got)
			} else {
				require.Empty(t, got)
			}
		})
	}
}

func TestApplyingMarksALineThatNamesOnlyTheHost(t *testing.T) {
	published, other := key(t), key(t)
	at := func(port uint16) hostkeys.Address { return hostkeys.Address{Host: "relay.example", Port: port} }
	applied := func(file string, n int, k ssh.PublicKey, isPublished, hostOnly bool) hostkeys.AppliedLine {
		return hostkeys.AppliedLine{StrayLine: hostkeys.StrayLine{File: file, Line: n, Fingerprint: ssh.FingerprintSHA256(k)}, Published: isPublished, HostOnly: hostOnly}
	}
	write := func(t *testing.T, contents ...string) []string {
		t.Helper()
		dir := t.TempDir()
		files := make([]string, len(contents))
		for i, content := range contents {
			files[i] = filepath.Join(dir, fmt.Sprint(i))
			require.NoError(t, os.WriteFile(files[i], []byte(content), 0o600))
		}
		return files
	}
	t.Run("the host alone off port 22", func(t *testing.T) {
		files := write(t, line("relay.example", other, ""))
		require.Equal(t, []hostkeys.AppliedLine{applied(files[0], 1, other, false, true)}, hostkeys.Applying(files, at(2222), []ssh.PublicKey{published}))
	})
	t.Run("a published key on the host alone off port 22", func(t *testing.T) {
		files := write(t, line("relay.example", published, ""))
		require.Equal(t, []hostkeys.AppliedLine{applied(files[0], 1, published, true, true)}, hostkeys.Applying(files, at(2222), []ssh.PublicKey{published}))
	})
	t.Run("the address with its port hides the host alone", func(t *testing.T) {
		files := write(t, line("relay.example", other, "")+line("[relay.example]:2222", published, ""))
		require.Equal(t, []hostkeys.AppliedLine{applied(files[0], 2, published, true, false)}, hostkeys.Applying(files, at(2222), []ssh.PublicKey{published}))
	})
	t.Run("the host at port 22", func(t *testing.T) {
		files := write(t, line("relay.example", other, ""))
		require.Equal(t, []hostkeys.AppliedLine{applied(files[0], 1, other, false, false)}, hostkeys.Applying(files, at(22), []ssh.PublicKey{published}))
	})
	t.Run("two files, in order", func(t *testing.T) {
		files := write(t, line("[relay.example]:2222", other, ""), line(knownhosts.HashHostname("[relay.example]:2222"), published, ""))
		require.Equal(t, []hostkeys.AppliedLine{
			applied(files[0], 1, other, false, false),
			applied(files[1], 1, published, true, false),
		}, hostkeys.Applying(files, at(2222), []ssh.PublicKey{published}))
	})
}

func TestStrayHostnameFallback(t *testing.T) {
	a := hostkeys.Address{Host: "relay.example", Port: 2222}
	published, other, portKey := key(t), key(t), key(t)
	port := "[relay.example]:2222"
	fallback := line(a.Host, other, "")
	type location struct {
		file, line int
		key        ssh.PublicKey
		authority  bool
	}
	for _, tc := range []struct {
		name  string
		files []string
		want  []location
	}{
		{name: "isolated ordinary key", files: []string{fallback}, want: []location{{file: 0, line: 1, key: other}}},
		{name: "published port key in same file", files: []string{fallback + line(port, published, "")}},
		{name: "published port key in first file", files: []string{line(port, published, ""), fallback}},
		{name: "published port key in later file", files: []string{fallback, line(port, published, "")}},
		{name: "unpublished port key", files: []string{fallback, line(port, portKey, "")}, want: []location{{file: 1, line: 1, key: portKey}}},
		{name: "same key at both ports", files: []string{fallback, line(port, other, "")}, want: []location{{file: 1, line: 1, key: other}}},
		{name: "hashed port key", files: []string{fallback, line(knownhosts.HashHostname(port), published, "")}},
		{name: "pattern port key", files: []string{fallback, line("[*.example]:2222", published, "")}},
		{name: "other port does not block", files: []string{line("[relay.example]:2200", published, ""), fallback}, want: []location{{file: 1, line: 1, key: other}}},
		{name: "negation does not block", files: []string{line("[*.example]:2222,![relay.example]:2222", published, ""), fallback}, want: []location{{file: 1, line: 1, key: other}}},
		{name: "invalid line does not block", files: []string{port + " invalid\n", fallback}, want: []location{{file: 1, line: 1, key: other}}},
		{name: "authority does not block ordinary fallback", files: []string{"@cert-authority " + line(port, published, ""), fallback}, want: []location{{file: 1, line: 1, key: other}}},
		{name: "ordinary key does not block authority fallback", files: []string{line(port, published, ""), "@cert-authority " + fallback}, want: []location{{file: 1, line: 1, key: other, authority: true}}},
		{name: "other authority does not block authority fallback", files: []string{"@cert-authority " + line(port, published, ""), "@cert-authority " + fallback}, want: []location{{file: 1, line: 1, key: other, authority: true}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			files := make([]string, len(tc.files))
			for i, content := range tc.files {
				files[i] = filepath.Join(dir, fmt.Sprint(i))
				require.NoError(t, os.WriteFile(files[i], []byte(content), 0o600))
			}
			var want []hostkeys.StrayLine
			for _, entry := range tc.want {
				want = append(want, hostkeys.StrayLine{File: files[entry.file], Line: entry.line, Fingerprint: ssh.FingerprintSHA256(entry.key), Authority: entry.authority})
			}
			require.Equal(t, want, hostkeys.Stray(files, a, []ssh.PublicKey{published}))
			for i, content := range tc.files {
				require.Equal(t, content, read(t, files[i]))
			}
		})
	}
}

func TestStrayHostnameFallbackAfterSync(t *testing.T) {
	for _, layout := range []string{"same file", "owned first", "owned last"} {
		t.Run(layout, func(t *testing.T) {
			dir := t.TempDir()
			owned, external := filepath.Join(dir, "owned"), filepath.Join(dir, "external")
			if layout == "same file" {
				external = owned
			}
			a := hostkeys.Address{Host: "relay.example", Port: 2222}
			published, other := key(t), key(t)
			fallback := line(a.Host, other, "")
			require.NoError(t, os.WriteFile(external, []byte(fallback), 0o600))
			require.True(t, syncKeys(t, owned, a, 1, published))
			files := []string{owned}
			switch layout {
			case "owned first":
				files = append(files, external)
			case "owned last":
				files = []string{external, owned}
			}
			require.Empty(t, hostkeys.Stray(files, a, []ssh.PublicKey{published}))
			if layout != "same file" {
				require.Equal(t, fallback, read(t, external))
			}
		})
	}
}

func TestStrayIsWhatSSHWouldAccept(t *testing.T) {
	a := hostkeys.Address{Host: "relay.example", Port: 2222}
	published, other := key(t), key(t)
	for _, tc := range strayCases(a) {
		if tc.marker == "@cert-authority " {
			continue // authority decisions are checked independently with OpenSSH below
		}
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "known_hosts")
			k := other
			if tc.published {
				k = published
			}
			require.NoError(t, os.WriteFile(file, []byte(tc.marker+line(tc.hosts, k, tc.comment)), 0o600))
			callback, err := knownhosts.New(file)
			require.NoError(t, err)
			err = callback("relay.example:2222", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2222}, k)
			require.Equal(t, tc.accepts, err == nil, "Go host verification: %v", err)
			require.Equal(t, tc.warn, len(hostkeys.Stray([]string{file}, a, []ssh.PublicKey{published})) == 1)
		})
	}

	// Use a loopback hostname and its actual ephemeral port: the certificate
	// principal and known-hosts lookup follow the same path as a real relay,
	// without a host-key alias changing the client's port lookup.
	for _, pattern := range []string{"port", "wildcard", "other port"} {
		for _, isPublished := range []bool{false, true} {
			for _, certificate := range []bool{false, true} {
				t.Run(fmt.Sprintf("OpenSSH/%s/published=%t/certificate=%t", pattern, isPublished, certificate), func(t *testing.T) {
					authority := signer(t)
					hostSigner := authority
					if certificate {
						leaf := signer(t)
						cert := &ssh.Certificate{Key: leaf.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"localhost"}, ValidBefore: ssh.CertTimeInfinity}
						require.NoError(t, cert.SignCert(rand.Reader, authority))
						var err error
						hostSigner, err = ssh.NewCertSigner(cert, leaf)
						require.NoError(t, err)
					}
					address, verify := openSSHServer(t, hostSigner)
					_, port, err := net.SplitHostPort(address)
					require.NoError(t, err)
					portNumber, err := strconv.ParseUint(port, 10, 16)
					require.NoError(t, err)
					host := "[localhost]:" + port
					switch pattern {
					case "wildcard":
						host = "*host"
					case "other port":
						host = "[localhost]:22"
					}
					file := filepath.Join(t.TempDir(), "known_hosts")
					require.NoError(t, os.WriteFile(file, []byte("@cert-authority "+line(host, authority.PublicKey(), "")), 0o600))
					accepts := certificate && pattern != "other port"
					verify(file, port, accepts)
					keys := []ssh.PublicKey{published}
					if isPublished {
						keys = []ssh.PublicKey{authority.PublicKey()}
					}
					warns := len(hostkeys.Stray([]string{file}, hostkeys.Address{Host: "localhost", Port: uint16(portNumber)}, keys)) == 1
					require.Equal(t, pattern != "other port" && !isPublished, warns)
				})
			}
		}
	}
}

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(private)
	require.NoError(t, err)
	return signer
}

func openSSHServer(t *testing.T, hostSigner ssh.Signer) (string, func(string, string, bool)) {
	t.Helper()
	sshPath, err := exec.LookPath("ssh")
	require.NoError(t, err, "the OpenSSH client (ssh) is not on PATH")
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	finished := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			finished <- err
			return
		}
		defer func() { _ = conn.Close() }()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		config := &ssh.ServerConfig{NoClientAuth: true}
		config.AddHostKey(hostSigner)
		server, channels, requests, err := ssh.NewServerConn(conn, config)
		if err != nil {
			finished <- err
			return
		}
		defer func() { _ = server.Close() }()
		go ssh.DiscardRequests(requests)
		for incoming := range channels {
			if incoming.ChannelType() != "session" {
				_ = incoming.Reject(ssh.UnknownChannelType, "session required")
				continue
			}
			channel, requests, err := incoming.Accept()
			if err != nil {
				finished <- err
				return
			}
			for request := range requests {
				if request.Type == "exec" {
					_ = request.Reply(true, nil)
					_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
					_ = channel.Close()
					// Wait for the client to end the connection: closing it
					// now would reset it under the client's own channel close
					// and disconnect, and ssh would exit 255. The connection's
					// deadline bounds the wait.
					_ = server.Wait()
					finished <- nil
					return
				}
				_ = request.Reply(false, nil)
			}
			_ = channel.Close()
		}
		finished <- fmt.Errorf("client closed without executing the fixture command")
	}()
	return listener.Addr().String(), func(file, port string, accepts bool) {
		t.Helper()
		dir := t.TempDir()
		empty := filepath.Join(dir, "empty")
		require.NoError(t, os.WriteFile(empty, nil, 0o600))
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, sshPath, "-4", "-F", empty, "-T", "-p", port, "-l", "octo",
			"-o", "UserKnownHostsFile="+file, "-o", "GlobalKnownHostsFile="+empty,
			"-o", "IdentityFile=none", "-o", "CertificateFile=none", "-o", "IdentityAgent=none", "-o", "IdentitiesOnly=yes",
			"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "CheckHostIP=no", "-o", "UpdateHostKeys=no",
			"-o", "VerifyHostKeyDNS=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
			"-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no", "-o", "PubkeyAuthentication=no",
			"-o", "ConnectTimeout=5", "-o", "ConnectionAttempts=1", "localhost", "fixture")
		cmd.Env = append(os.Environ(), "HOME="+dir, "USERPROFILE="+dir, "SSH_AUTH_SOCK=", "LC_ALL=C")
		output, err := cmd.CombinedOutput()
		require.NoError(t, ctx.Err(), "ssh timed out: %s", output)
		if accepts {
			require.NoError(t, err, "ssh: %s", output)
		} else {
			require.Error(t, err, "ssh accepted an untrusted host: %s", output)
			require.Contains(t, string(output), "Host key verification failed.", "failure must be host verification, not transport or authentication")
		}
		select {
		case serverErr := <-finished:
			if accepts {
				require.NoError(t, serverErr)
			}
		case <-ctx.Done():
			t.Fatal("SSH fixture did not finish")
		}
	}
}
