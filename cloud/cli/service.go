package cli

import (
	"context"
	"os"
	"strings"

	"github.com/owenthereal/upterm/cloud/client"
	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/utils"
)

const errEmptyService = cloudMessage("--login-server is empty. Give the service's HTTPS origin, or leave the flag out to use the remembered service.")

// defaultLoginServer is the service used when none is given, configured or remembered.
const defaultLoginServer = "https://cloud.upterm.dev"

const (
	loginServerVariable     = "UPTERM_LOGIN_SERVER"
	obsoleteServiceVariable = "UPTERM_CLOUD_URL"
	errObsoleteVariable     = cloudMessage("UPTERM_CLOUD_URL has been renamed to UPTERM_LOGIN_SERVER. Update your environment and try again.")
)

// chosenService takes a supplied flag or setting before the current service,
// and defaultLoginServer when there is neither; choosing it saves nothing.
// An explicitly empty value never falls through to a remembered login.
// obsoleteServiceVariable, set to anything, is refused unless
// loginServerVariable is set too: an explicit flag can't lift it, as a
// configured value reaches supplied through the same flag.
func chosenService(given string, supplied bool) (string, *client.Client, error) {
	if _, obsolete := os.LookupEnv(obsoleteServiceVariable); obsolete {
		if _, set := os.LookupEnv(loginServerVariable); !set {
			return "", nil, errObsoleteVariable
		}
	}
	if !supplied {
		setting, err := command.ConfiguredValue("cloud", loginServerFlag)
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
		return cloudService(defaultLoginServer)
	}
	return cloudService(origin)
}

// bareService is the service another command without --login-server would use.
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
		path += " --login-server " + origin
	}
	if rest != "" {
		return path + " " + rest
	}
	return path
}

// lockCurrentService serializes the CLI login and current-service changes.
// The store establishes the private directory before creating the lock file.
func lockCurrentService(ctx context.Context) (func(), error) {
	return credential.New(utils.UptermStateDir()).LockCurrent(ctx)
}
