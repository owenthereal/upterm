package cli_test

import (
	"bytes"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/owenthereal/upterm/cloud/cli"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func helpRoot(t *testing.T) *cobra.Command {
	t.Helper()
	home := t.TempDir()
	for name, value := range map[string]string{"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": filepath.Join(home, "config"), "XDG_STATE_HOME": filepath.Join(home, "state"), "XDG_RUNTIME_DIR": filepath.Join(home, "runtime"), "SSH_AUTH_SOCK": "", "UPTERM_LOGIN_SERVER": ""} {
		t.Setenv(name, value)
	}
	return command.RootWith(cli.Extension())
}
func renderedHelp(t *testing.T, cmd *cobra.Command) string {
	t.Helper()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	if err := cmd.Help(); err != nil {
		t.Fatal(err)
	}
	return out.String()
}
func helpCommand(t *testing.T, root *cobra.Command, path ...string) *cobra.Command {
	t.Helper()
	cmd, rest, err := root.Find(path)
	if err != nil || len(rest) != 0 {
		t.Fatalf("find %v: rest=%v, err=%v", path, rest, err)
	}
	return cmd
}
func helpSection(t *testing.T, text, heading string) string {
	t.Helper()
	_, tail, ok := strings.Cut(text, heading+"\n")
	if !ok {
		t.Fatalf("missing heading %q in help:\n%s", heading, text)
	}
	var lines []string
	for _, line := range strings.Split(tail, "\n") {
		if line != "" && line[0] != ' ' && line[0] != '\t' && strings.HasSuffix(line, ":") {
			break
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}
func TestCloudCommandsAreSetApartInHelp(t *testing.T) {
	text := renderedHelp(t, helpRoot(t))
	cloud := helpSection(t, text, "Upterm account (optional):")
	available := helpSection(t, text, "Available Commands:")
	entries := regexp.MustCompile(`(?m)^  ([a-z-]+) +[^\n]+$`)
	want := map[string]bool{"login": false, "logout": false, "whoami": false}
	for _, match := range entries.FindAllStringSubmatch(cloud, -1) {
		if _, ok := want[match[1]]; !ok {
			t.Errorf("unexpected Cloud command %q", match[1])
			continue
		}
		if want[match[1]] {
			t.Errorf("duplicate Cloud command %q", match[1])
		}
		want[match[1]] = true
	}
	for name, found := range want {
		if !found {
			t.Errorf("Cloud section lacks %s:\n%s", name, cloud)
		}
		if regexp.MustCompile(`(?m)^  ` + name + ` +`).MatchString(available) {
			t.Errorf("%s remains under Available Commands", name)
		}
	}
	if got := strings.Count(text, "Hosting and joining sessions need no account."); got != 1 {
		t.Errorf("account note count=%d; want 1", got)
	}
}
func TestHostHelpHasACloudHeading(t *testing.T) {
	host := helpCommand(t, helpRoot(t), "host")
	text := renderedHelp(t, host)
	cloud := helpSection(t, text, "Upterm account:")
	for _, name := range []string{"as", "login-server"} {
		if !regexp.MustCompile(`(?m)^\s+--` + name + `(?:\s|=)`).MatchString(cloud) {
			t.Errorf("--%s is not under Upterm account:\n%s", name, cloud)
		}
	}
	flag := host.PersistentFlags().Lookup("as")
	if flag == nil {
		t.Fatal("missing --as")
	}
	if len(flag.Usage) >= 100 || strings.Count(flag.Usage, ".") != 1 {
		t.Errorf("--as needs one sentence under 100 characters: %q", flag.Usage)
	}
	if !strings.Contains(cloud, flag.Usage) {
		t.Errorf("grouped help omits --as description: %q", flag.Usage)
	}
	for _, name := range []string{"--server", "--known-hosts", "--skip-host-key-check", "--proxy", "--authorized-keys", "--authorized-user"} {
		if !strings.Contains(host.Long, name) {
			t.Errorf("long help omits incompatible %s", name)
		}
		if strings.Contains(flag.Usage, name) {
			t.Errorf("--as short help contains refusal %s", name)
		}
	}
	long := strings.Join(strings.Fields(host.Long), " ")
	for _, phrase := range []string{"--as", "upterm login", "per-service user", "command line", "environment", "configuration", "ignored", "notice", "for that run", "--login-server", "It is not the relay"} {
		if !strings.Contains(long, phrase) {
			t.Errorf("host long help lacks %q", phrase)
		}
	}
	if !regexp.MustCompile(`(?m)^\s*# [^\n]+\n\s*upterm host --as work\s*$`).MatchString(text) {
		t.Errorf("missing annotated Cloud host example:\n%s", text)
	}
}
func TestAsHelpNamesTheNameAlone(t *testing.T) {
	flag := helpCommand(t, helpRoot(t), "host").PersistentFlags().Lookup("as")
	if flag == nil {
		t.Fatal("missing --as")
	}
	const want = "Host as NAME at USERNAME+NAME on your Upterm account, where only you can join."
	if flag.Usage != want {
		t.Errorf("--as help = %q, want %q", flag.Usage, want)
	}
}
func TestEveryCloudCommandEndsWithItsExitStatuses(t *testing.T) {
	_ = helpRoot(t)
	want := map[string]string{
		"login":  "Exit status: 0 once the login is saved; 1 when it is denied, its code expires, it can't be saved, or for a usage or configuration error.",
		"logout": "Exit status: 0 once the login is removed; 1 when there is none, when the service can't confirm the logout, or for a usage or configuration error.",
		"whoami": "Exit status: 0 when the service confirms the login; 1 when there is no login, the service does not accept or cannot confirm it, the account is suspended, or for a usage or configuration error.",
	}
	commands := cli.Extension().Commands()
	if len(commands) != len(want) {
		t.Fatalf("Cloud command count=%d; want %d", len(commands), len(want))
	}
	seen := make(map[string]bool)
	for _, cmd := range commands {
		t.Run(cmd.Name(), func(t *testing.T) {
			tail, ok := want[cmd.Name()]
			if !ok {
				t.Fatalf("no independent expected exit statuses for %q", cmd.Name())
			}
			if seen[cmd.Name()] {
				t.Fatalf("duplicate command %q", cmd.Name())
			}
			seen[cmd.Name()] = true
			long := strings.Join(strings.Fields(cmd.Long), " ")
			if !strings.HasSuffix(long, tail) {
				t.Errorf("wrong exit-status suffix:\n%s\nwant suffix:\n%s", long, tail)
			}
			for _, phrase := range []string{"Upterm Cloud", "managed", "preview", "may change", "CLI login"} {
				if strings.Contains(long, phrase) {
					t.Errorf("long help contains %q", phrase)
				}
			}
			if cmd.Name() == "login" && !strings.Contains(long, "An account is optional") {
				t.Error("login lost its account is optional wording")
			}
			if cmd.Name() == "login" {
				for _, phrase := range []string{"public half", "first without SSH configuration", "-i", "browser approval", "after logout", "known_hosts", "permission", "Plain ssh does not refresh", "withdrawn", "next upterm command that uses your account", "looks elsewhere for host keys", "does not see upterm's entries", "--no-browser", "BROWSER"} {
					if !strings.Contains(long, phrase) {
						t.Errorf("login long help lacks %q", phrase)
					}
				}
				if strings.Contains(long, "Logging in changes nothing") {
					t.Error("login retains stale no-change promise")
				}
			}
		})
	}
}
func TestHelpNoLongerNamesTheRemovedFlag(t *testing.T) {
	root := helpRoot(t)
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		if text := renderedHelp(t, cmd); strings.Contains(text, "--destination") {
			t.Errorf("removed flag in %s help:\n%s", cmd.CommandPath(), text)
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(root)
	ext := cli.Extension()
	check := func(where, text string) {
		if strings.Contains(strings.ToLower(text), "destination") {
			t.Errorf("stale destination wording in %s: %q", where, text)
		}
	}
	check("Extension.Help", fmt.Sprintf("%+v", ext.Help))
	for _, cmd := range ext.Commands() {
		check(cmd.Name(), strings.Join([]string{cmd.Use, cmd.Short, cmd.Long, cmd.Example}, "\n"))
		cmd.Flags().VisitAll(func(flag *pflag.Flag) { check(cmd.Name()+" --"+flag.Name, flag.Usage) })
	}
	for _, flag := range ext.HostFlags {
		check("host --"+flag.Flag.Name, flag.Flag.Usage)
	}
}

func TestHelpNamesOneProduct(t *testing.T) {
	root := helpRoot(t)
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		text := renderedHelp(t, cmd)
		for _, phrase := range []string{"Upterm Cloud", "preview", "may change", "cloud-url"} {
			if strings.Contains(text, phrase) {
				t.Errorf("%s help contains %q:\n%s", cmd.CommandPath(), phrase, text)
			}
		}
		for _, child := range cmd.Commands() {
			walk(child)
		}
	}
	walk(root)
	login := strings.Join(strings.Fields(renderedHelp(t, helpCommand(t, root, "login"))), " ")
	const want = "upterm uses --login-server, then UPTERM_LOGIN_SERVER, then your configuration, then your last login. If none is set, it uses https://cloud.upterm.dev."
	if !strings.Contains(login, want) {
		t.Errorf("login help lacks %q:\n%s", want, login)
	}
}

func TestLogoutHelpSaysWhatItLeaves(t *testing.T) {
	long := strings.Join(strings.Fields(helpCommand(t, helpRoot(t), "logout").Long), " ")
	const want = `Logging out leaves the relay host keys upterm added to known_hosts, and your permission to keep them current: the next login to this service refreshes them without asking again, unless the service has moved to another relay. To undo that, remove from known_hosts the lines ending in "upterm SERVICE N", where SERVICE is the service's address, such as https://cloud.example, and N is a number, and remove the file under cloud/relays in upterm's state directory whose service_url is that address.`
	if !strings.Contains(long, want) {
		t.Errorf("logout help lacks what a logout leaves:\n%s", long)
	}
}
