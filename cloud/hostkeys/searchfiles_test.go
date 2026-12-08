package hostkeys

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSystemFiles(t *testing.T) {
	etc := []string{"/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"}
	for _, tc := range []struct {
		goos, programData string
		want              []string
	}{
		{"linux", "", etc},
		{"darwin", `C:\ProgramData`, etc},
		{"windows", `C:\ProgramData`, []string{`C:\ProgramData\ssh\ssh_known_hosts`, `C:\ProgramData\ssh\ssh_known_hosts2`}},
		{"windows", "", nil},
	} {
		require.Equal(t, tc.want, systemFiles(tc.goos, tc.programData), "%s %q", tc.goos, tc.programData)
	}
}
