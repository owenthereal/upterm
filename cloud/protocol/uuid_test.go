package protocol_test

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/stretchr/testify/require"
)

// Every line of testdata/uuid-vectors.txt is a quoted string ValidUUID
// accepts or refuses, as the line says. The file is the relay's own UUID
// vectors, byte for byte, so the service and the relay agree on every one.
func TestValidUUID(t *testing.T) {
	f, err := os.Open("testdata/uuid-vectors.txt")
	require.NoError(t, err)
	defer func() { _ = f.Close() }()
	seen := map[bool]int{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		verdict, quoted, ok := strings.Cut(line, " ")
		require.True(t, ok, "a vector is VERDICT QUOTED: %q", line)
		value, err := strconv.Unquote(quoted)
		require.NoError(t, err, "%q", line)
		var want bool
		switch verdict {
		case "accept":
			want = true
		case "refuse":
		default:
			t.Fatalf("unknown verdict in %q", line)
		}
		require.Equal(t, want, protocol.ValidUUID(value), "%q", line)
		seen[want]++
	}
	require.NoError(t, scanner.Err())
	require.NotZero(t, seen[true], "no accepted vectors")
	require.NotZero(t, seen[false], "no refused vectors")
}
