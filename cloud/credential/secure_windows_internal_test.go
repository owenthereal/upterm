//go:build windows

package credential

import (
	"testing"

	"golang.org/x/sys/windows"
)

// The principals trusted with state are this process's user, Administrators
// and SYSTEM, and no one else. The well-known SIDs are spelled out rather
// than built the way the code under test builds them.
func TestTrustedOwners(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		sid  string
		want bool
	}{
		{"this user", user.User.Sid.String(), true},
		{"Administrators", "S-1-5-32-544", true},
		{"SYSTEM", "S-1-5-18", true},
		{"Guests", "S-1-5-32-546", false},
		{"Everyone", "S-1-1-0", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sid, err := windows.StringToSid(c.sid)
			if err != nil {
				t.Fatalf("parsing %s: %v", c.sid, err)
			}
			if got, err := trustedOwner(sid); err != nil || got != c.want {
				t.Fatalf("trustedOwner(%s) = %v, %v; want %v", c.sid, got, err, c.want)
			}
		})
	}
}
