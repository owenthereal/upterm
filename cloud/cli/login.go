package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cloud/protocol"
	"github.com/owenthereal/upterm/utils"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/crypto/ssh"
)

// cloudTransport, when a test sets it, carries the Cloud commands' requests:
// to trust a test server's certificate, or to answer in-process inside a
// synctest bubble. Nil outside tests, which is net/http's default transport
// and the system's roots.
var cloudTransport http.RoundTripper

// minLoginPollInterval is the fastest upterm login polls: the interval
// Upterm Cloud advertises, but never less than this.
const minLoginPollInterval = 5 * time.Second

const loginServerHelp = "Base URL of the Upterm login server (default https://cloud.upterm.dev)"

// cloudMessage is a failure told as Upterm Cloud's sentences for the person at
// the terminal, which end with a period as error strings don't.
type cloudMessage string

func (m cloudMessage) Error() string { return string(m) }

const (
	// errLogoutUnconfirmed is a logout whose outcome is unknown: the
	// credential may still work, so it stays saved for a retry.
	errLogoutUnconfirmed = cloudMessage("Logout is unconfirmed. Your local credential was kept so you can retry.")
	errCloudUnavailable  = cloudMessage("Upterm is temporarily unavailable. Try again later.")
)

// loginCmd is upterm login. loginServer is the --login-server upterm host has
// too, so that one setting in the extension's entry of config.yaml, or in
// UPTERM_LOGIN_SERVER, names the service for all of them.
func loginCmd(loginServer *pflag.Flag) *cobra.Command {
	var noBrowser bool
	var identity string
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Log in to your Upterm account",
		Long: `Log in to your Upterm account, approving the login in a browser.

upterm login prints a web address and a code. In a local interactive terminal,
it also tries to open the address in your browser. SSH sessions, redirected
input or output, and Linux without a display or BROWSER use the printed address.
Use --no-browser to open it yourself. BROWSER selects a launcher and its arguments.

Sign in and enter the code; once you approve the login there, upterm saves it
for this user, in a file under upterm's state directory that only you can read.
A new login replaces the one saved for that service.

An account is optional: hosting and joining sessions need none. upterm uses
--login-server, then UPTERM_LOGIN_SERVER, then your configuration, then your
last login. If none is set, it uses https://cloud.upterm.dev.

By default, upterm offers the public half of the SSH key that plain ssh would
offer first without SSH configuration. Use -i to choose a key explicitly. A
key added to your account by browser approval stays there after logout.

Before adding the service's relay keys to known_hosts, upterm asks for
permission. Plain ssh does not refresh these keys. A computer used only for
ssh keeps trusting a withdrawn relay key until the next upterm command that
uses your account refreshes it. An SSH configuration that looks elsewhere for
host keys does not see upterm's entries.

Exit status: 0 once the login is saved; 1 when it is denied, its code expires,
it can't be saved, or for a usage or configuration error.`,
		Example: `  # Log in to your Upterm account:
  upterm login

  # Log in to a service at another address:
  upterm login --login-server https://cloud.example`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			if c.Flags().Changed("identity") && identity == "" {
				return errors.New("--identity must not be empty")
			}
			browse := !noBrowser && loginHasBrowser(c.InOrStdin(), c.OutOrStdout())
			return login(c.Context(), c.OutOrStdout(), c.ErrOrStderr(), loginServer.Value.String(), identity, c.Flags().Changed(loginServerFlag), browse, terminalPrompter(c.InOrStdin(), c.OutOrStdout()))
		},
	}
	cmd.Flags().AddFlag(loginServer)
	cmd.Flags().StringVarP(&identity, "identity", "i", "", "Offer the public half of this SSH key file with the login")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "Print the login address and code without opening a browser")
	return cmd
}

// logoutCmd is upterm logout, with the --login-server loginCmd has.
func logoutCmd(loginServer *pflag.Flag) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "logout",
		Short: "Log out of your Upterm account",
		Long: `Log out of your Upterm account: the service stops accepting the login, and
upterm removes it from this computer. Sessions already running are not
stopped.

If the service can't confirm the logout, the login is kept, so you can run
upterm logout again.

Logging out of your current service clears the remembered service. The next
command uses UPTERM_LOGIN_SERVER or your configuration, else
https://cloud.upterm.dev, and a login still saved for that service is used
again. Logging out of another service leaves the remembered one as it is.

Logging out leaves the relay host keys upterm added to known_hosts, and your
permission to keep them current: the next login to this service refreshes
them without asking again, unless the service has moved to another relay.
To undo that, remove from known_hosts the lines ending in
"upterm SERVICE N", where SERVICE is the service's address, such as
https://cloud.example, and N is a number, and remove the file under
cloud/relays in upterm's state directory whose service_url is that address.

Exit status: 0 once the login is removed; 1 when there is none, when the
service can't confirm the logout, or for a usage or configuration error.`,
		Example: `  # Log out of your Upterm account:
  upterm logout

  # Log out of a service at another address:
  upterm logout --login-server https://cloud.example`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, args []string) error {
			return logout(c.Context(), c.OutOrStdout(), loginServer.Value.String(), c.Flags().Changed(loginServerFlag))
		},
	}
	cmd.Flags().AddFlag(loginServer)
	return cmd
}

// cloudService is the canonical origin --login-server names, and a client for
// it. The URL is never repeated in an error: it can carry credentials.
func cloudService(raw string) (string, *client.Client, error) {
	if raw == "" {
		return "", nil, errors.New("missing flag --login-server: the login server's HTTPS origin, such as https://cloud.example")
	}
	origin, err := protocol.CanonicalServiceURL(raw)
	if err != nil {
		return "", nil, fmt.Errorf("--login-server: %w", err)
	}
	c, err := client.New(origin, &http.Client{Transport: cloudTransport})
	if err != nil {
		return "", nil, fmt.Errorf("--login-server: %w", err)
	}
	return origin, c, nil
}

// login asks Upterm Cloud for a code, shows it, and polls until the login is
// approved, refused or its code expires; then saves it. The poll secret,
// which becomes the login's bearer, is never printed or logged.
func login(ctx context.Context, out, errOut io.Writer, loginServer, identity string, supplied, browse bool, ask prompter) error {
	origin, c, err := chosenService(loginServer, supplied)
	if err != nil {
		return err
	}
	sshDir := ""
	if identity == "" {
		if home, err := os.UserHomeDir(); err == nil {
			sshDir = filepath.Join(home, ".ssh")
		}
	}
	key, found, err := chooseLoginKey(ctx, sshDir, os.Getenv("SSH_AUTH_SOCK"), identity)
	if err != nil {
		return err
	}
	request := protocol.LoginRequest{Label: loginLabel()}
	oversized := false
	if found {
		if wire := key.key.Marshal(); len(wire) > 4096 {
			oversized = true
		} else {
			request.SSHPublicKey = wire
		}
	}
	challenge, err := c.BeginLogin(ctx, request)
	if err != nil {
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && apiErr.Code == protocol.CodeLocalOAuthUnconfigured {
			return cloudMessage(fmt.Sprintf("This service's GitHub sign-in is not set up yet. Open %s/setup to finish, then run %s again.", origin, hint("upterm login", "", origin)))
		}
		return loginError(err, origin)
	}
	if _, err := fmt.Fprintf(out, "To log in, open %s and enter:\n\n    %s-%s\n\n", challenge.VerificationURL, challenge.UserCode[:4], challenge.UserCode[4:]); err != nil {
		return err
	}

	if len(request.SSHPublicKey) > 0 {
		source := loginKeyDisplay(utils.ShortenHomePath(key.source))
		if _, err := fmt.Fprintf(out, "This computer's SSH key: %s %s  (%s)\n\n", key.key.Type(), ssh.FingerprintSHA256(key.key), source); err != nil {
			return err
		}
	} else if oversized {
		if _, err := fmt.Fprint(out, "This computer's SSH key is over 4096 bytes, so it was not sent.\n\n"); err != nil {
			return err
		}
	}

	var browserResult <-chan error
	if browse {
		browserResult = openLoginBrowser(challenge.VerificationURL)
	}

	// Each poll waits one interval after the last answer, so Upterm Cloud never
	// sees two closer together than that. None is sent at or after the
	// code's expiry: it can't be approved then.
	interval := max(time.Duration(challenge.PollIntervalSeconds)*time.Second, minLoginPollInterval)
	for {
		wait, expiring := interval, false
		if left := time.Until(challenge.ExpiresAt); left <= interval {
			wait, expiring = left, true
		}
		timer := time.NewTimer(wait)
	waiting:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
				break waiting
			case err := <-browserResult:
				browserResult = nil
				if err != nil {
					_, _ = fmt.Fprintf(errOut, "Could not open a browser. Open %s to continue.\n", challenge.VerificationURL)
				}
			}
		}
		if expiring {
			return loginExpired(origin)
		}
		status, err := c.PollLogin(ctx, challenge.PollSecret)
		if err != nil {
			// A lost answer or a busy service: the same poll is repeated, which
			// is safe, until the code expires.
			if pollAgain(err) {
				continue
			}
			return loginError(err, origin)
		}
		if status.Status == protocol.LoginPending {
			continue
		}
		login := credential.Login{
			Version:             credential.LoginVersion,
			ServiceURL:          origin,
			AccountID:           status.AccountID,
			Username:            status.Username,
			LoginID:             status.LoginID,
			Credential:          challenge.PollSecret,
			CredentialExpiresAt: status.CredentialExpiresAt,
		}
		store := credential.New(utils.UptermStateDir())
		release, err := lockCurrentService(ctx)
		if err != nil {
			return err
		}
		defer release()
		if err := store.Save(origin, login); err != nil {
			return err
		}
		err = store.SetCurrent(origin)
		release()
		if err != nil {
			return err
		}
		result := ""
		switch {
		case oversized:
			result = " No SSH key was sent because this computer's key is over 4096 bytes."
		case !found:
			result = " No SSH key was found on this computer, so none was added: create one with ssh-keygen, then run " + hint("upterm login", "", origin) + " again."
		case status.SSHKey == protocol.LoginKeyAdded:
			result = " Added this SSH key to your account."
		case status.SSHKey == protocol.LoginKeyAlready:
			result = " This SSH key is already on your account."
		case status.SSHKey == protocol.LoginKeyNotAdded:
			result = " This SSH key was not added to your account; " + hint("upterm login", "", origin) + " or " + origin + "/setup adds it."
		}
		if _, err = fmt.Fprintf(out, "Logged in as %s.%s\n", status.Username, result); err != nil {
			return err
		}
		report := refreshRelayTrust(ctx, c, origin, ask)
		for _, line := range report.said {
			_, _ = fmt.Fprintln(out, line)
		}
		for _, line := range report.warnings {
			_, _ = fmt.Fprintln(errOut, line)
		}
		_, err = fmt.Fprintf(out, "Host a session with:  %s\n", hint("upterm host", "--as NAME", origin))
		return err
	}
}

// loginLabel names this login on Upterm Cloud's approval page: the computer's
// hostname, when a label can carry it.
func loginLabel() string {
	if name, err := os.Hostname(); err == nil && (protocol.LoginRequest{Label: name}).Validate() == nil {
		return name
	}
	return "upterm"
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// pollAgain is a poll failure that another poll may get past: no answer, too
// early, or a service that is failing for now.
func pollAgain(err error) bool {
	var apiErr *client.APIError
	if errors.As(err, &apiErr) {
		return apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode >= 500
	}
	return errors.Is(err, client.ErrUnavailable)
}

func loginExpired(origin string) error {
	return cloudMessage("The login code expired. Run " + hint("upterm login", "", origin) + " again.")
}

// loginError says what a failed login request means, in upterm's words:
// never a response body.
func loginError(err error, origin string) error {
	var apiErr *client.APIError
	switch {
	case errors.As(err, &apiErr):
		switch code := apiErr.StatusCode; {
		case code == http.StatusForbidden:
			return cloudMessage("The login was denied.")
		case code == http.StatusGone:
			return loginExpired(origin)
		case code == http.StatusUnauthorized:
			return cloudMessage("Upterm did not accept this login. Run " + hint("upterm login", "", origin) + " again.")
		case code == http.StatusTooManyRequests || code >= 500:
			return errCloudUnavailable
		default:
			return cloudMessage(fmt.Sprintf("Upterm refused the login (HTTP %d).", code))
		}
	case errors.Is(err, client.ErrUnavailable):
		return errCloudUnavailable
	case errors.Is(err, client.ErrInvalidResponse):
		return cloudMessage("The login server sent a response upterm can't use.")
	}
	return err
}

// logout revokes the CLI login's credential and then removes it. Only
// Upterm Cloud's confirmation, or its not knowing the credential at all,
// removes it: any other outcome may have left it working, so it is kept for a
// retry.
// Sessions are not touched, here or by Upterm Cloud.
func logout(ctx context.Context, out io.Writer, loginServer string, supplied bool) error {
	origin, c, err := chosenService(loginServer, supplied)
	if err != nil {
		return err
	}
	store := credential.New(utils.UptermStateDir())
	login, err := store.Load(origin)
	if errors.Is(err, credential.ErrNotFound) {
		return cloudMessage(fmt.Sprintf("Not logged in to %s.", origin))
	}
	if err != nil {
		return err
	}

	err = c.Logout(ctx, login.Credential)
	var apiErr *client.APIError
	var line string
	switch {
	case err == nil:
		line = fmt.Sprintf("Logged out of %s.", origin)
	case errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusUnauthorized:
		line = fmt.Sprintf("Upterm did not recognize the login for %s; removed it.", origin)
	default:
		return errLogoutUnconfirmed
	}
	release, err := lockCurrentService(ctx)
	if err != nil {
		return err
	}
	defer release()
	latest, err := store.Load(origin)
	if err != nil && !errors.Is(err, credential.ErrNotFound) {
		return err
	}
	if err == nil && latest != login {
		release()
		_, err = fmt.Fprintf(out, "Logged out of the earlier login for %s; the newer local login was kept.\n", origin)
		return err
	}
	if err := store.Delete(origin); err != nil {
		return fmt.Errorf("the login for %s no longer works, but could not be removed: %w", origin, err)
	}
	if err := store.ClearCurrent(origin); err != nil {
		return err
	}
	release()
	_, err = fmt.Fprintln(out, line)
	return err
}
