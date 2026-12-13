// Package cli is the Upterm Cloud command line: upterm login, logout and
// whoami, and upterm host --as, composed into upterm through its extension
// API.
package cli

import (
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// Extension is the Upterm Cloud command line, as upterm composes it:
//   - upterm login, logout and whoami;
//   - upterm host --as, per run, which hosts the session as that
//     session address, placed by a Broker in the session's process;
//   - --login-server, the service, a setting of upterm host and the Cloud
//     commands alike, which config.yaml holds in the extension's entry.
func Extension() *command.Extension {
	flags := pflag.NewFlagSet("cloud", pflag.ContinueOnError)
	flags.String(asFlag, "", "Host as NAME at USERNAME+NAME on your Upterm account, where only you can join.")
	flags.String(loginServerFlag, "", loginServerHelp)
	// One flag, on upterm host and the Cloud commands: whichever runs, its
	// value comes from the same variable and the same config key.
	loginServer := flags.Lookup(loginServerFlag)
	return &command.Extension{
		Name: "cloud",
		Help: command.ExtensionHelp{
			Commands:  "Upterm account (optional)",
			Note:      "Hosting and joining sessions need no account.",
			HostFlags: "Upterm account",
			HostExample: `  # Host a session at your session address USERNAME+work.
  upterm host --as work`,
			HostLong: `Use --as NAME to host at your Upterm account's session address after running
upterm login. --login-server names the service that holds your account. It is
not the relay: --server names the relay for sessions without an account.
Hosting with --as cannot be combined with --server, --known-hosts,
--skip-host-key-check, --proxy, --authorized-keys, --authorized-user or a
per-service user flag on the command line. Values for those settings in the
environment or configuration are ignored with a notice for that run.`,
		},
		Commands: func() []*cobra.Command {
			return []*cobra.Command{loginCmd(loginServer), logoutCmd(loginServer), whoamiCmd(loginServer)}
		},
		HostFlags: []command.HostFlag{
			// One run's choice, not standing configuration: only a command
			// line that asks for Upterm Cloud gets it.
			{Flag: flags.Lookup(asFlag), PerRun: true},
			{Flag: loginServer},
		},
		RemoteSessions:   remoteSessions(loginServer),
		SessionListFlags: []*pflag.Flag{loginServer},
		Prepare:          prepare,
		Broker:           newBroker,
	}
}
