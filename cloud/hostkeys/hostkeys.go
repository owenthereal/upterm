// Package hostkeys keeps upterm's own lines in an OpenSSH known_hosts file:
// the host keys an Upterm Cloud service publishes for its relay.
package hostkeys

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/owenthereal/upterm/cloud/internal/heldfile"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/host/sessiondir"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// Address is a relay's SSH host and port.
type Address struct {
	Host string
	Port uint16
}

func (a Address) normalized() string {
	return knownhosts.Normalize(net.JoinHostPort(a.Host, strconv.Itoa(int(a.Port))))
}

// UserFile is the user's known_hosts file, ~/.ssh/known_hosts.
func UserFile() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".ssh", "known_hosts"), nil
}

// SearchFiles are the files plain ssh looks a host key up in by default:
// the user's known_hosts and known_hosts2, then the system's two.
func SearchFiles() []string {
	var files []string
	if file, err := UserFile(); err == nil {
		files = append(files, file, file+"2")
	}
	return append(files, systemFiles(runtime.GOOS, os.Getenv("ProgramData"))...)
}

// systemFiles are the system's two known_hosts files on goos: under
// programData on Windows, none when that is unset, and /etc/ssh elsewhere.
func systemFiles(goos, programData string) []string {
	if goos != "windows" {
		return []string{"/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"}
	}
	if programData == "" {
		return nil
	}
	file := programData + `\ssh\ssh_known_hosts`
	return []string{file, file + "2"}
}

// Lock serializes upterm's reading and changing of file across processes,
// by the lock on FILE.upterm.lock beside the file a symlink resolves to.
// Every caller that reads in order to write holds it from the read to the write.
func Lock(ctx context.Context, file string) (release func(), err error) {
	file, err = resolveFile(file, 0)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return nil, err
	}
	return sessiondir.LockFile(ctx, file+".upterm.lock")
}

// resolveFile follows existing links, including a dangling link whose target
// Sync will create. Missing parent directories are resolved the same way.
func resolveFile(file string, depth int) (string, error) {
	if depth > 255 {
		return "", errors.New("too many links in the known-hosts path")
	}
	resolved, err := filepath.EvalSymlinks(file)
	if err == nil || !os.IsNotExist(err) {
		return resolved, err
	}
	info, statErr := os.Lstat(file)
	if statErr == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(file)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(filepath.Dir(file), target)
		}
		return resolveFile(target, depth+1)
	}
	if statErr != nil && !os.IsNotExist(statErr) {
		return "", statErr
	}
	parent := filepath.Dir(file)
	if parent == file {
		return "", err
	}
	resolved, err = resolveFile(parent, depth+1)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolved, filepath.Base(file)), nil
}

// owned recognizes only the exact host and three-word comment upterm writes.
// A pattern, hash, comma list, marker or noncanonical origin is never ours.
func owned(line []byte) (a Address, service string, sequence uint64, ok bool) {
	marker, hosts, _, comment, _, err := ssh.ParseKnownHosts(line)
	if err != nil || marker != "" || len(hosts) != 1 {
		return
	}
	fields := strings.Fields(comment)
	if len(fields) != 3 || fields[0] != "upterm" {
		return
	}
	origin, err := protocol.CanonicalServiceURL(fields[1])
	if err != nil || origin != fields[1] {
		return
	}
	sequence, err = strconv.ParseUint(fields[2], 10, 64)
	if err != nil || strconv.FormatUint(sequence, 10) != fields[2] {
		return Address{}, "", 0, false
	}
	a = Address{Host: hosts[0], Port: 22}
	if strings.HasPrefix(hosts[0], "[") {
		host, port, err := net.SplitHostPort(hosts[0])
		if err != nil {
			return Address{}, "", 0, false
		}
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return Address{}, "", 0, false
		}
		a = Address{Host: host, Port: uint16(n)}
	}
	if (protocol.RelayAddress{Host: a.Host, Port: a.Port}).Validate() != nil || a.normalized() != hosts[0] {
		return Address{}, "", 0, false
	}
	return a, origin, sequence, true
}

func readFile(file string) ([]byte, error) {
	data, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		return nil, nil
	}
	return data, err
}

// Marked is what file holds for service: the address its lines name and
// the newest sequence they carry. ok is false when it has none.
func Marked(file, service string) (a Address, sequence uint64, ok bool, err error) {
	data, err := readFile(file)
	if err != nil {
		return Address{}, 0, false, err
	}
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		host, owner, seq, ours := owned(line)
		if ours && owner == service && (!ok || seq > sequence) {
			a, sequence, ok = host, seq, true
		}
	}
	return a, sequence, ok, nil
}

// Holder is the service whose marked lines in file name a: "" when none do.
func Holder(file string, a Address) (service string, err error) {
	data, err := readFile(file)
	if err != nil {
		return "", err
	}
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		host, owner, _, ours := owned(line)
		if ours && host == a {
			return owner, nil
		}
	}
	return "", nil
}

// Sync makes the lines in file marked for service exactly one line for each
// of keys at a, carrying sequence, and reports whether the file changed.
// It creates the file when there is none and writes nothing when nothing
// would change. The caller holds Lock.
func Sync(file, service string, a Address, sequence uint64, keys []ssh.PublicKey) (changed bool, err error) {
	origin, err := protocol.CanonicalServiceURL(service)
	if err != nil || origin != service {
		return false, protocol.ErrInvalidServiceURL
	}
	if err := (protocol.RelayAddress{Host: a.Host, Port: a.Port}).Validate(); err != nil {
		return false, err
	}
	file, err = resolveFile(file, 0)
	if err != nil {
		return false, err
	}
	data, err := readFile(file)
	if err != nil {
		return false, err
	}
	var next []byte
	for _, line := range bytes.SplitAfter(data, []byte("\n")) {
		_, owner, _, ours := owned(line)
		if !ours || owner != service {
			next = append(next, line...)
		}
	}
	if len(keys) != 0 && len(next) != 0 && next[len(next)-1] != '\n' {
		next = append(next, '\n')
	}
	for _, key := range keys {
		next = append(next, a.normalized()+" "...)
		next = append(next, bytes.TrimSuffix(ssh.MarshalAuthorizedKey(key), []byte("\n"))...)
		next = append(next, fmt.Sprintf(" upterm %s %d\n", service, sequence)...)
	}
	if bytes.Equal(data, next) {
		return false, nil
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(file); err == nil {
		mode = info.Mode()
	} else if !os.IsNotExist(err) {
		return false, err
	}
	dir := filepath.Dir(file)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(dir, ".known_hosts-upterm-*")
	if err != nil {
		return false, err
	}
	// A virus scan may be holding the new temporary file.
	defer func() { _ = heldfile.Retry(func() error { return os.Remove(tmp.Name()) }) }()
	defer func() { _ = tmp.Close() }()
	if err := tmp.Chmod(mode); err != nil {
		return false, err
	}
	if _, err := tmp.Write(next); err != nil {
		return false, err
	}
	if err := tmp.Sync(); err != nil {
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	// ssh, upterm's own lookups and other programs read the file without
	// sharing delete access, which on Windows refuses the rename while they
	// have it open.
	if err := heldfile.Retry(func() error { return os.Rename(tmp.Name(), file) }); err != nil {
		return false, err
	}
	return true, nil
}

// StrayLine is a line upterm did not write that makes ssh trust a key at an
// address: the key itself, or any host certificate signed by an authority.
type StrayLine struct {
	File        string
	Line        int
	Fingerprint string
	Authority   bool // an @cert-authority line
}

// AppliedLine is a line Applying finds, with whether its key is one of the
// keys given and whether it matched the host alone.
type AppliedLine struct {
	StrayLine
	Published bool // its key is one of the keys given
	HostOnly  bool // it matched the host alone, not the address with its port
}

// Stray lists the lines in files, not marked as upterm's, that apply to a
// and hold a key that is none of keys: those Applying finds not Published.
func Stray(files []string, a Address, keys []ssh.PublicKey) []StrayLine {
	var stray []StrayLine
	for _, line := range Applying(files, a, keys) {
		if !line.Published {
			stray = append(stray, line.StrayLine)
		}
	}
	return stray
}

// Applying returns, in the order read, every line upterm did not write that
// makes ssh trust a key at a. A line holding one of keys is marked Published.
// Unreadable files contribute nothing.
func Applying(files []string, a Address, keys []ssh.PublicKey) []AppliedLine {
	published := make(map[string]bool, len(keys))
	for _, key := range keys {
		published[string(key.Marshal())] = true
	}
	var candidates []AppliedLine
	address := a.normalized()
	portKnown := false
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for i, line := range bytes.SplitAfter(data, []byte("\n")) {
			marker, hosts, key, _, _, err := ssh.ParseKnownHosts(line)
			if err != nil || (marker != "" && marker != "cert-authority") {
				continue
			}
			atPort := matches(hosts, address)
			// Owned and published ordinary keys still prevent OpenSSH's
			// hostname-only fallback, even when they are in another file.
			if marker == "" && atPort {
				portKnown = true
			}
			if _, _, _, ours := owned(line); ours {
				continue
			}
			if atPort || matches(hosts, a.Host) {
				candidates = append(candidates, AppliedLine{
					StrayLine: StrayLine{File: file, Line: i + 1, Fingerprint: ssh.FingerprintSHA256(key), Authority: marker == "cert-authority"},
					Published: published[string(key.Marshal())],
					HostOnly:  !atPort,
				})
			}
		}
	}
	var applying []AppliedLine
	for _, entry := range candidates {
		// Certificate lookup ignores ordinary entries, and a nonmatching
		// authority does not prevent its own hostname-only fallback.
		if !entry.HostOnly || entry.Authority || !portKnown {
			applying = append(applying, entry)
		}
	}
	return applying
}

func matches(patterns []string, host string) bool {
	matched := false
	for _, pattern := range patterns {
		negated := strings.HasPrefix(pattern, "!")
		if negated {
			pattern = pattern[1:]
		}
		var hit bool
		if strings.HasPrefix(pattern, "|") {
			// Hashed names are a single |1|salt|HMAC-SHA1 entry.
			parts := strings.Split(pattern, "|")
			if len(patterns) != 1 || negated || len(parts) != 4 || parts[1] != "1" {
				continue
			}
			salt, err := base64.StdEncoding.DecodeString(parts[2])
			if err != nil || len(salt) != sha1.Size {
				continue
			}
			digest, err := base64.StdEncoding.DecodeString(parts[3])
			if err != nil || len(digest) != sha1.Size {
				continue
			}
			mac := hmac.New(sha1.New, salt)
			_, _ = mac.Write([]byte(host))
			hit = hmac.Equal(mac.Sum(nil), digest)
		} else {
			hit = wildcard(strings.ToLower(pattern), strings.ToLower(host))
		}
		if hit && negated {
			return false
		}
		matched = matched || hit
	}
	return matched
}

// SSH's * and ? have no filesystem separators or character classes.
func wildcard(pattern, host string) bool {
	star, retry := -1, 0
	p, h := 0, 0
	for h < len(host) {
		switch {
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == host[h]):
			p++
			h++
		case p < len(pattern) && pattern[p] == '*':
			star, retry = p, h
			p++
		case star >= 0:
			p = star + 1
			retry++
			h = retry
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}
