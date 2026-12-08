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
//   - --cloud-url, the service, a setting of upterm host and the Cloud commands
//     alike, which config.yaml holds in the extension's entry.
func Extension() *command.Extension {
	flags := pflag.NewFlagSet("cloud", pflag.ContinueOnError)
	flags.String(asFlag, "", "Host on Upterm Cloud as NAME, at your session address USERNAME+NAME, where only you can join it.")
	flags.String(cloudURLFlag, "", cloudURLHelp)
	// One flag, on upterm host and the Cloud commands: whichever runs, its
	// value comes from the same variable and the same config key.
	cloudURL := flags.Lookup(cloudURLFlag)
	return &command.Extension{
		Name: "cloud",
		Help: command.ExtensionHelp{
			Commands:  "Upterm Cloud (optional, preview)",
			Note:      "Hosting and joining sessions need no account.",
			HostFlags: "Upterm Cloud",
			HostExample: `  # Host a Cloud session at the session address USERNAME+work.
  upterm host --as work`,
			HostLong: `Use --as NAME to host at your account's session address on Upterm Cloud after
running upterm login. Upterm Cloud is an optional managed service in preview,
and its flags may change. Hosting on Upterm Cloud cannot be combined with
--server, --known-hosts, --skip-host-key-check, --proxy, --authorized-keys,
--authorized-user or a per-service user flag on the command line. Values for
those settings in the environment or configuration are ignored with a notice
for that run.`,
		},
		Commands: func() []*cobra.Command {
			return []*cobra.Command{loginCmd(cloudURL), logoutCmd(cloudURL), whoamiCmd(cloudURL)}
		},
		HostFlags: []command.HostFlag{
			// One run's choice, not standing configuration: only a command
			// line that asks for Upterm Cloud gets it.
			{Flag: flags.Lookup(asFlag), PerRun: true},
			{Flag: cloudURL},
		},
		RemoteSessions:   remoteSessions(cloudURL),
		SessionListFlags: []*pflag.Flag{cloudURL},
		Prepare:          prepare,
		Broker:           newBroker,
	}
}
