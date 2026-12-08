package cli

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"runtime"

	"github.com/cli/safeexec"
	"github.com/google/shlex"
	"golang.org/x/term"
)

// loginHasBrowser limits automatic browsing to a local interactive terminal.
// A custom BROWSER can supply a launcher on Linux without a desktop display.
func loginHasBrowser(in io.Reader, out io.Writer) bool {
	input, inOK := in.(*os.File)
	output, outOK := out.(*os.File)
	if !inOK || !outOK || !term.IsTerminal(int(input.Fd())) || !term.IsTerminal(int(output.Fd())) {
		return false
	}
	for _, name := range []string{"SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"} {
		if os.Getenv(name) != "" {
			return false
		}
	}
	return runtime.GOOS != "linux" || os.Getenv("BROWSER") != "" || os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != ""
}

// openLoginBrowser starts the launcher before returning, without a shell. The
// validated HTTPS page is always its own argument. Waiting happens outside
// the polling loop: some browsers stay running until their window closes.
// Their output is discarded, and a failure is reported in our words.
func openLoginBrowser(page string) <-chan error {
	done := make(chan error, 1)
	args, err := loginBrowserArgs()
	if err != nil {
		done <- err
		return done
	}
	path, err := safeexec.LookPath(args[0])
	if err != nil {
		done <- err
		return done
	}
	cmd := exec.Command(path, append(args[1:], page)...)
	if err := cmd.Start(); err != nil {
		done <- err
		return done
	}
	go func() { done <- cmd.Wait() }()
	return done
}

func loginBrowserArgs() ([]string, error) {
	if launcher := os.Getenv("BROWSER"); launcher != "" {
		args, err := shlex.Split(launcher)
		if err != nil {
			return nil, err
		}
		if len(args) == 0 || args[0] == "" {
			return nil, errors.New("empty browser launcher")
		}
		return args, nil
	}
	switch runtime.GOOS {
	case "darwin":
		return []string{"/usr/bin/open"}, nil
	case "windows":
		return []string{"rundll32", "url.dll,FileProtocolHandler"}, nil
	default:
		return []string{"xdg-open"}, nil
	}
}
