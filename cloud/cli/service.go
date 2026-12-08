package cli

import (
	"context"
	"strings"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/utils"
)

const (
	errNoService    = cloudMessage("No Upterm Cloud service is set. Run upterm login --cloud-url URL.")
	errEmptyService = cloudMessage("--cloud-url is empty. Give the service's HTTPS origin, or leave the flag out to use the remembered service.")
)

// chosenService takes a supplied flag or setting before the current service.
// An explicitly empty value never falls through to a remembered login.
func chosenService(given string, supplied bool) (string, *client.Client, error) {
	if !supplied {
		setting, err := command.ConfiguredValue("cloud", cloudURLFlag)
		if err != nil {
			return "", nil, err
		}
		given, supplied = setting.Value, setting.Source != command.SourceDefault
	}
	if supplied {
		if given == "" {
			return "", nil, errEmptyService
		}
		return cloudService(given)
	}
	origin, err := credential.New(utils.UptermStateDir()).Current()
	if err != nil {
		return "", nil, err
	}
	if origin == "" {
		return "", nil, errNoService
	}
	return cloudService(origin)
}

// bareService is the service another command without --cloud-url would use.
func bareService() string {
	origin, _, _ := chosenService("", false)
	return origin
}

// hint keeps an actionable command on the same service as its message.
func hint(path, rest, origin string) string {
	if bareService() != origin {
		if strings.HasPrefix(origin, "https://[") {
			origin = `"` + origin + `"`
		}
		path += " --cloud-url " + origin
	}
	if rest != "" {
		return path + " " + rest
	}
	return path
}

// lockCurrentService serializes the CLI's profile and current-service changes.
// The store establishes the private directory before creating the lock file.
func lockCurrentService(ctx context.Context) (func(), error) {
	return credential.New(utils.UptermStateDir()).LockCurrent(ctx)
}
