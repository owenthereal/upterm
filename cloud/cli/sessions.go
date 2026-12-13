package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/utils"
	"github.com/spf13/pflag"
)

// serviceFlagValue is shared by the Cloud commands and host. It tracks
// assignments despite the listing copying the Flag and its Changed bit, and
// preserves a selected empty environment value before configuration.
type serviceFlagValue struct {
	pflag.Value
	supplied bool
}

func (v *serviceFlagValue) Set(value string) error {
	if err := v.Value.Set(value); err != nil {
		return err
	}
	v.supplied = true
	return nil
}

// EmptyEnvIsSet keeps an explicitly empty service above config and current.
func (*serviceFlagValue) EmptyEnvIsSet() bool { return true }

func remoteSessions(loginServer *pflag.Flag) func(context.Context, io.Writer) ([]command.RemoteSession, error) {
	value := &serviceFlagValue{Value: loginServer.Value}
	loginServer.Value = value
	return func(ctx context.Context, warnings io.Writer) ([]command.RemoteSession, error) {
		origin, api, err := chosenService(value.String(), value.supplied)
		notLoggedIn := func() error {
			retry := "upterm login --login-server URL"
			if origin != "" {
				retry = hint("upterm login", "", origin)
			}
			return cloudMessage("Not logged in, so the sessions on your other computers are not listed. Run " + retry + ".")
		}
		if errors.Is(err, errNoService) {
			return nil, notLoggedIn()
		}
		if err != nil {
			return nil, err
		}
		unavailable := cloudMessage("The sessions on your other computers could not be listed: Upterm Cloud is unavailable or refused.")
		p, err := credential.New(utils.UptermStateDir()).Load(origin)
		if errors.Is(err, credential.ErrNotFound) {
			return nil, notLoggedIn()
		}
		if err != nil {
			return nil, unavailable
		}
		rows := []command.RemoteSession{}
		seen := map[string]bool{"": true}
		after := ""
		for {
			page, err := api.Sessions(ctx, p.Credential, p.Username, after)
			if err != nil {
				var apiErr *client.APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
					return nil, cloudMessage("Upterm Cloud did not accept the CLI login for " + origin + ", so the sessions on your other computers are not listed. Run " + hint("upterm login", "", origin) + " again.")
				}
				return nil, unavailable
			}
			relay := page.Relay.Host
			if page.Relay.Port != 22 {
				relay = net.JoinHostPort(relay, strconv.Itoa(int(page.Relay.Port)))
			}
			for _, s := range page.Sessions {
				_, name, _ := strings.Cut(s.CanonicalAddress, "+")
				rows = append(rows, command.RemoteSession{Name: name, Status: s.Phase, Address: s.CanonicalAddress, Command: s.CommandLabel, Relay: relay, Computer: s.LoginLabel, Authority: "Upterm Cloud", Service: origin, Account: p.AccountID, Login: s.LoginID, SessionID: s.SessionID})
			}
			if page.Next == "" {
				break
			}
			if seen[page.Next] {
				return nil, unavailable
			}
			seen[page.Next] = true
			after = page.Next
		}
		report := refreshRelayTrust(ctx, api, origin, nil)
		for _, line := range report.said {
			_, _ = fmt.Fprintf(warnings, "upterm: %s\n", line)
		}
		for _, line := range report.warnings {
			_, _ = fmt.Fprintf(warnings, "upterm: %s\n", line)
		}
		return rows, nil
	}
}
