package cli

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/utils"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// whoamiCmd confirms the CLI login without changing its local copy.
func whoamiCmd(loginServer *pflag.Flag) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "whoami",
		Short: "Show the Upterm Cloud CLI login",
		Long: `Confirm the CLI login with Upterm Cloud and show its account, service,
login label and expiry. If Upterm Cloud cannot confirm it, show the saved
values.

Part of Upterm Cloud, an optional managed service whose commands are in
preview and may change.

Exit status: 0 when Upterm Cloud confirms the login; 1 when there is no CLI
login, Upterm Cloud does not accept or cannot confirm it, the account is
suspended, or for a usage or configuration error.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			origin, api, err := chosenService(loginServer.Value.String(), c.Flags().Changed(loginServerFlag))
			if errors.Is(err, errNoService) {
				return cloudMessage("Not logged in. Run upterm login --login-server URL.")
			}
			if err != nil {
				return err
			}
			login, err := credential.New(utils.UptermStateDir()).Load(origin)
			if errors.Is(err, credential.ErrNotFound) {
				return cloudMessage("Not logged in. Run " + hint("upterm login", "", origin) + ".")
			}
			if err != nil {
				return err
			}
			info, err := api.LoginInfo(c.Context(), login.Credential)
			if err != nil {
				var apiErr *client.APIError
				if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized {
					return cloudMessage("Upterm Cloud did not accept the CLI login for " + origin + ". Run " + hint("upterm login", "", origin) + " again.")
				}
				if _, writeErr := fmt.Fprintf(c.OutOrStdout(), "%s at %s (expires %s)\n", login.Username, origin, login.CredentialExpiresAt.UTC().Format("2006-01-02")); writeErr != nil {
					return writeErr
				}
				if apiErr != nil && apiErr.StatusCode == http.StatusForbidden && apiErr.Code == protocol.CodeAccountSuspended {
					return cloudMessage("This account is suspended.")
				}
				return cloudMessage("Upterm Cloud could not confirm this login just now.")
			}
			if _, err := fmt.Fprintf(c.OutOrStdout(), "%s at %s (login %q, expires %s)\n", info.Username, origin, info.Label, info.CredentialExpiresAt.UTC().Format("2006-01-02")); err != nil {
				return err
			}
			report := refreshRelayTrust(c.Context(), api, origin, nil)
			for _, line := range report.said {
				_, _ = fmt.Fprintf(c.ErrOrStderr(), "upterm: %s\n", line)
			}
			for _, line := range report.warnings {
				_, _ = fmt.Fprintf(c.ErrOrStderr(), "upterm: %s\n", line)
			}
			return nil
		},
	}
	cmd.Flags().AddFlag(loginServer)
	return cmd
}
