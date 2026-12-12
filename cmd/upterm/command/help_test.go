package command

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
	"unicode"

	"github.com/google/shlex"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// allCommands is every command in the tree under root, root included.
func allCommands(root *cobra.Command) []*cobra.Command {
	cmds := []*cobra.Command{root}
	for _, c := range root.Commands() {
		cmds = append(cmds, allCommands(c)...)
	}
	return cmds
}

// findCommand is the command at path ("upterm session info") in the tree
// Main runs.
func findCommand(t *testing.T, path string) *cobra.Command {
	t.Helper()
	c, rest, err := cliRoot().Find(strings.Fields(path)[1:])
	require.NoError(t, err, path)
	require.Empty(t, rest, path)
	return c
}

// isCompletion is true for cobra's completion command and its subcommands.
func isCompletion(c *cobra.Command) bool {
	for ; c.HasParent(); c = c.Parent() {
		if c.Name() == "completion" && !c.Parent().HasParent() {
			return true
		}
	}
	return false
}

// oneSpaced is s with each run of white space one space, so that a help
// text may wrap anywhere.
func oneSpaced(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// exampleSessionID is the session ID the examples show.
const exampleSessionID = "d3k5fia7m4us73ehblug"

// exitStatuses is what each command's help ends with: when it exits with
// what.
var exitStatuses = map[string]string{
	"upterm host":   "Exit status: the command's own status when it exits; 1 when upterm fails, or the session is stopped or ends by a signal (whatever the command returns while it is torn down); 254 when this terminal is disconnected; 130 for Ctrl-C at a prompt, 143 for a SIGTERM there; 0 after declining at the prompt or detaching (~.). A command's own 1 or 254 reads the same. With --detach: 0 once the session has started, 1 when it can't start; upterm session wait NAME reports the command's status.",
	"upterm attach": "Exit status: 0 after a detach; the session's status once it ends (0 when no guest joined within its join timeout; 1 when it was stopped or ended by a signal); 254 if this terminal was disconnected; 255 if it could not attach, including a usage or configuration error.",
	"upterm join":   "Exits with the session's status when one arrives, 0 when you leave (~.), 130 when stopped, and 255 when it can't join, including a usage or configuration error.",
	"upterm proxy":  "Exit status: 1 when it can't connect to the relay, including a usage or configuration error. Once connected, 0 for end-of-input from ssh unless a relay close or read or write failure is also reported; those failures take precedence and give 1. Errors caused by proxy's own cleanup do not change the result.",

	"upterm session current":    "Exits 4 when not in a session ($UPTERM_ADMIN_SOCKET is unset, or no session answers at it), and 1 for any other failure. With -o, not being in a session prints nothing.",
	"upterm session info":       "Exits 4 when no session has the name, and 1 for any other failure.",
	"upterm session list":       "Exit status: 0, or 1 when the records directory can't be read, or for a usage or configuration error. A session whose own record can't be read is left out of the list.",
	"upterm session ssh-config": "Exits 4 when no session has the name, and 1 for any other failure.",
	"upterm session set":        "Exits 0 when the session took the change, was already claimed, is ending, or has already ended, 4 when no session has the name, and 1 for any other failure -- including a change that could not be confirmed, which may still have taken effect: running set again restarts the window, and 'upterm session info NAME' shows what the session holds.",
	"upterm session stop":       "Exits 4 when no session has the name, and 1 for any other failure.",
	"upterm session wait":       "Exit status follows the session: its command's status when the command exited; 0 when it was stopped, or no guest joined within its join timeout; 128+N when the host or its command was killed by signal N; 125 when the outcome can't be known or read, when no session has the name, or for a usage or configuration error. A command can exit 125 too; 'upterm session info NAME -o json' has the reason. Ctrl-C stops waiting, with 130 on Unix, and leaves the session running.",

	"upterm upgrade":     "Exit status: 0 when upterm is up to date or was replaced; 1 when it couldn't be, a package manager owns it, or its arguments are wrong.",
	"upterm version":     "Exit status: 0, or 1 on failure.",
	"upterm config path": "Exit status: 0, or 1 on failure.",
	"upterm config view": "Exit status: 0, or 1 on failure.",
	"upterm config edit": "Exit status: 0, or 1 on failure.",
}

// Every command that runs ends its help with when it exits with what; the
// root and the groups run nothing of their own, so theirs say nothing of it.
// A new command fails here until it has its line.
func TestEveryLeafCommandEndsWithItsExitStatuses(t *testing.T) {
	seen := make(map[string]bool)
	for _, c := range allCommands(cliRoot()) {
		path := c.CommandPath()
		if c.HasSubCommands() {
			require.NotContains(t, c.Long, "Exit status", path)
			require.NotContains(t, c.Long, "Exits ", path)
			continue
		}
		if c.Hidden || c.Name() == "help" || isCompletion(c) {
			continue
		}
		want, ok := exitStatuses[path]
		require.True(t, ok, "%s has no exit statuses in this test's table", path)
		require.True(t, strings.HasSuffix(oneSpaced(c.Long), oneSpaced(want)),
			"%s's help doesn't end with its exit statuses:\n%s", path, c.Long)
		seen[path] = true
	}
	for path := range exitStatuses {
		require.True(t, seen[path], "%s isn't a command", path)
	}
}

// The usage line --help prints names each argument a command takes.
func TestUsageLinesNameTheirArguments(t *testing.T) {
	setupSessionRoots(t)
	withConfig(t, "")
	for path, want := range map[string]string{
		"upterm host":               "upterm host [flags] [-- COMMAND [ARGS...]]",
		"upterm proxy":              "upterm proxy [flags] URL",
		"upterm upgrade":            "upterm upgrade [VERSION] [flags]",
		"upterm session info":       "upterm session info NAME|ID [flags]",
		"upterm session wait":       "upterm session wait NAME|ID [flags]",
		"upterm session stop":       "upterm session stop NAME|ID [flags]",
		"upterm session set":        "upterm session set NAME|ID [flags]",
		"upterm session ssh-config": "upterm session ssh-config NAME|ID [flags]",
		"upterm attach":             "upterm attach [NAME|ID] [flags]",
	} {
		stdout, _, code := runCLI(t, append(strings.Fields(path)[1:], "--help")...)
		require.Equal(t, 0, code, path)
		_, usage, ok := strings.Cut(stdout, "Usage:\n  ")
		require.True(t, ok, "%s: %s", path, stdout)
		line, _, _ := strings.Cut(usage, "\n")
		require.Equal(t, want, line, path)
	}
}

// The commands that take a session say it may be given by name or by ID,
// and show an ID in an example.
func TestSessionArgumentsAreANameOrAnID(t *testing.T) {
	for _, path := range []string{"upterm attach", "upterm session info", "upterm session wait", "upterm session stop", "upterm session set", "upterm session ssh-config"} {
		c := findCommand(t, path)
		require.Contains(t, oneSpaced(c.Long), oneSpaced(nameOrIDHelp), path)
		require.Contains(t, c.Example, exampleSessionID, path)
	}
}

// A flag that behaves the same in host, join and attach has one help text.
// -i's explicit list behaves the same in host and join, and its default
// doesn't, so the explicit list's text is shared and the rest is each
// command's own.
func TestSharedFlagsShareTheirHelp(t *testing.T) {
	host, join, attach := findCommand(t, "upterm host"), findCommand(t, "upterm join"), findCommand(t, "upterm attach")
	for _, name := range []string{"known-hosts", "skip-host-key-check", "proxy", "escape-char"} {
		require.NotNil(t, host.Flag(name), name)
		require.NotNil(t, join.Flag(name), name)
		require.Equal(t, join.Flag(name).Usage, host.Flag(name).Usage, name)
	}
	require.Equal(t, join.Flag("escape-char").Usage, attach.Flag("escape-char").Usage)

	require.Contains(t, host.Flag("private-key").Usage, identitiesOnlyHelp)
	require.Contains(t, join.Flag("private-key").Usage, identitiesOnlyHelp)
	require.NotEqual(t, join.Flag("private-key").Usage, host.Flag("private-key").Usage)
}

// session current's help lists every variable its template can read, and
// only those: the list's own words, not any mention elsewhere in the help.
func TestSessionCurrentNamesEveryTemplateVariable(t *testing.T) {
	long := findCommand(t, "upterm session current").Long
	_, list, ok := strings.Cut(long, "Template variables:")
	require.True(t, ok, long)
	list, _, _ = strings.Cut(list, ".")
	list = regexp.MustCompile(`\([^)]*\)`).ReplaceAllString(list, "")
	var listed []string
	for _, word := range strings.FieldsFunc(list, func(r rune) bool { return r == ',' || unicode.IsSpace(r) }) {
		if word != "and" {
			listed = append(listed, word)
		}
	}

	var fields []string
	info := reflect.TypeFor[currentInfo]()
	for i := range info.NumField() {
		if f := info.Field(i); f.IsExported() {
			fields = append(fields, f.Name)
		}
	}
	require.ElementsMatch(t, fields, listed)
}

// host's help says how guests' grants work once, in its description: no
// flag repeats it, and nothing still says it the long way, once for file
// transfers alone, at --accept, --read-only and --no-sftp as well.
func TestHostHelpStatesTheGrantRuleOnce(t *testing.T) {
	const rule = "--allow-X lets guests do X without asking, --no-X never lets them, and with neither, upterm asks in your terminal."
	setupSessionRoots(t)
	withConfig(t, "")
	stdout, _, code := runCLI(t, "host", "--help")
	require.Equal(t, 0, code)
	require.Equal(t, 1, strings.Count(oneSpaced(stdout), rule), stdout)
	require.Contains(t, oneSpaced(findCommand(t, "upterm host").Long), rule)
	require.NotContains(t, stdout, "Unless --accept")
	require.NotContains(t, oneSpaced(stdout), "need your approval in the primary host terminal, which can allow the displayed paths")
}

// --accept's help says what it does, all of it.
func TestAcceptSaysWhatItGrants(t *testing.T) {
	require.Equal(t, "Start the session without asking, plus --allow-sftp.", findCommand(t, "upterm host").Flag("accept").Usage)
}

// The help shows where --admin-socket's default comes from, never the path
// in this shell's variable, so generated docs and a pasted help leak none.
func TestSessionCurrentHelpShowsTheVariableNotItsValue(t *testing.T) {
	setupSessionRoots(t)
	withConfig(t, "")
	t.Setenv("UPTERM_ADMIN_SOCKET", "/secret/admin.sock")
	stdout, _, code := runCLI(t, "session", "current", "--help")
	require.Equal(t, 0, code)
	require.NotContains(t, stdout, "/secret/admin.sock")
	require.Contains(t, stdout, `(default "$UPTERM_ADMIN_SOCKET")`)
}

// The ~a help says what each answer decides, in the review's own words.
func TestApprovalHelp(t *testing.T) {
	for _, path := range []string{"upterm host", "upterm attach"} {
		text := findCommand(t, path).Long
		require.Contains(t, text, "~a")
		require.Contains(t, text, "~~a")
		require.Contains(t, text, "confirmation")
		require.Contains(t, text, "approval is unavailable")
		require.Contains(t, oneSpaced(text), "y CODE Enter allows it on its connection; a CODE Enter allows that guest every request of its kind (commands, files or forwards) until the session ends; n CODE Enter denies it; Esc decides later, and the request still expires.")
		require.NotContains(t, text, "complete tuple")
	}
	require.Contains(t, keysLine('!', true), "!a review requests")
	require.Contains(t, keyHint('~', true), "~~a")
}

func TestGuestExecHostHelp(t *testing.T) {
	cmd := hostCmd()
	require.Contains(t, cmd.PersistentFlags().Lookup("login-command").Usage, "host-chosen")
	allowExec := cmd.PersistentFlags().Lookup("allow-exec")
	require.NotNil(t, allowExec)
	require.Contains(t, allowExec.Usage, "stdin can carry further code")
	require.Contains(t, cmd.PersistentFlags().Lookup("no-exec").Usage, "forced exec")
}

// host's help lists its flags under headings, each flag once, and in one set
// of columns across the headings.
func TestHostHelpGroupsItsFlags(t *testing.T) {
	setupSessionRoots(t)
	withConfig(t, "")
	stdout, _, code := runCLI(t, "host", "--help")
	require.Equal(t, 0, code)
	require.NotContains(t, stdout, "\nFlags:\n")

	type group struct {
		heading string
		flags   []string
	}
	want := []group{
		{"Who can join", []string{"authorized-keys", "authorized-user"}},
		{"What guests can do", []string{"allow-exec", "allow-forwarding", "allow-sftp", "force-command", "full-access",
			"login-command", "no-exec", "no-forwarding", "no-sftp", "read-only"}},
		{"Running in the background", []string{"accept", "detach", "join-timeout", "name", "output"}},
		{"Relay", []string{"known-hosts", "private-key", "proxy", "server", "skip-host-key-check"}},
		{"Other flags", []string{"escape-char", "help", "hide-client-ip", "pty-size", "term"}},
		{"Global Flags", []string{"debug"}},
	}
	_, flags, ok := strings.Cut(stdout, "\n\n"+want[0].heading+":\n")
	require.True(t, ok, stdout)
	flagLine := regexp.MustCompile(`^  (?:-\S, |    )--([^\s=\[]+)(?:\[=true\|false\]| \S+)? {2,}`)
	var got []group
	columns := make(map[int]bool)
	for _, line := range strings.Split(want[0].heading+":\n"+flags, "\n") {
		if heading, ok := strings.CutSuffix(line, ":"); ok && !strings.HasPrefix(line, " ") {
			got = append(got, group{heading: heading})
			continue
		}
		if m := flagLine.FindStringSubmatch(line); m != nil {
			last := &got[len(got)-1]
			last.flags = append(last.flags, m[1])
			if last.heading != "Global Flags" {
				columns[len(m[0])] = true
			}
		}
	}
	require.Equal(t, want, got)
	require.Len(t, columns, 1, "the usages start in one column:\n%s", stdout)
}

// host's examples include a door to your own machine and a CI session for
// VS Code, and each of them is a command host accepts.
func TestHostExamples(t *testing.T) {
	host := findCommand(t, "upterm host")
	for _, example := range []string{
		"  upterm host --detach --name home --full-access --authorized-user github:alice --login-command herdr\n",
		"  upterm host --detach --accept --authorized-user github:alice --allow-exec --allow-forwarding=loopback\n",
	} {
		require.Contains(t, host.Example+"\n", example)
	}

	origSupplied, origCommandLine := suppliedFlags, commandLineFlags
	t.Cleanup(func() { suppliedFlags, commandLineFlags = origSupplied, origCommandLine; hostCmd() })
	var n int
	for _, line := range strings.Split(host.Example, "\n") {
		rest, ok := strings.CutPrefix(line, "  upterm host")
		if !ok {
			continue
		}
		n++
		args, err := shlex.Split(rest)
		require.NoError(t, err, line)
		cmd := hostCmd()
		require.NoError(t, cmd.ParseFlags(args), line)
		suppliedFlags, commandLineFlags = map[string]bool{}, map[string]bool{}
		cmd.Flags().Visit(func(f *pflag.Flag) { suppliedFlags[f.Name], commandLineFlags[f.Name] = true, true })
		require.NoError(t, validateShareRequiredFlags(cmd, cmd.Flags().Args()), line)
	}
	require.Greater(t, n, 10, "the examples were found")
}

// demoExtension adds commands and a flag whose help can be set apart.
func demoExtension(help ExtensionHelp) *Extension {
	fs := pflag.NewFlagSet("demo", pflag.ContinueOnError)
	fs.String("gamma", "", "A demo setting.")
	return &Extension{
		Name: "demo",
		Commands: func() []*cobra.Command {
			return []*cobra.Command{
				{Use: "alpha", Short: "Alpha command.", Run: func(*cobra.Command, []string) {}},
				{Use: "beta", Short: "Beta command.", Run: func(*cobra.Command, []string) {}},
			}
		},
		HostFlags: []HostFlag{{Flag: fs.Lookup("gamma")}},
		Help:      help,
	}
}

func demoHelp() ExtensionHelp {
	return ExtensionHelp{
		Commands: "Demo (optional)", Note: "Hosting needs no demo.", HostFlags: "Demo",
		HostExample: "  # Demo:\n  upterm host --gamma x", HostLong: "Demo paragraph.",
	}
}

func TestExtensionCommandsHaveTheirOwnHeading(t *testing.T) {
	setupSessionRoots(t)
	withConfig(t, "")
	stdout, stderr, code := runCLIWith(t, demoExtension(demoHelp()), "--help")
	require.Zero(t, code, stderr)
	before, after, ok := strings.Cut(stdout, "\n\nDemo (optional):\n")
	assert.True(t, ok, stdout)
	_, own, ok := strings.Cut(before, "\n\nAvailable Commands:\n")
	assert.True(t, ok, stdout)
	commandLine := regexp.MustCompile(`(?m)^  ([a-z-]+) +[^\n]+$`)
	var names []string
	for _, m := range commandLine.FindAllStringSubmatch(own, -1) {
		names = append(names, m[1])
	}
	assert.Equal(t, []string{"attach", "completion", "config", "help", "host", "join", "proxy", "session", "upgrade", "version"}, names)
	commands, note, ok := strings.Cut(after, "\n\nHosting needs no demo.")
	assert.True(t, ok, stdout)
	assert.Regexp(t, `^  alpha +Alpha command\.\n  beta +Beta command\.$`, commands)
	assert.True(t, strings.HasPrefix(note, "\n\nFlags:\n"), stdout)
	assert.Equal(t, 1, strings.Count(stdout, "Hosting needs no demo."), stdout)
	assert.NotContains(t, stdout, "Additional Commands:")
}

func TestExtensionHostFlagsHaveTheirOwnHeading(t *testing.T) {
	setupSessionRoots(t)
	withConfig(t, "")
	stdout, stderr, code := runCLIWith(t, demoExtension(demoHelp()), "host", "--help")
	require.Zero(t, code, stderr)
	_, flags, ok := strings.Cut(stdout, "\n\nDemo:\n")
	assert.True(t, ok, stdout)
	flags, _, _ = strings.Cut(flags, "\n\n")
	assert.Regexp(t, `^      --gamma string +A demo setting\.$`, flags)
	_, other, ok := strings.Cut(stdout, "\n\nOther flags:\n")
	assert.True(t, ok, stdout)
	other, _, _ = strings.Cut(other, "\n\n")
	assert.NotContains(t, other, "--gamma")
	assert.Equal(t, 1, strings.Count(stdout, "--gamma string"), stdout)
	_, examples, ok := strings.Cut(stdout, "\nExamples:\n")
	assert.True(t, ok, stdout)
	examples, _, _ = strings.Cut(examples, "\n\nWho can join:")
	assert.True(t, strings.HasSuffix(examples, "\n\n  # Demo:\n  upterm host --gamma x"), examples)
	assert.Contains(t, stdout, "Demo paragraph.\n\nExit status:")
	cmd, _, err := RootWith(demoExtension(demoHelp())).Find([]string{"host"})
	require.NoError(t, err)
	assert.True(t, strings.HasSuffix(cmd.Example, demoHelp().HostExample))
	assert.True(t, strings.HasSuffix(oneSpaced(cmd.Long), oneSpaced(exitStatuses["upterm host"])))
}

func TestHelpIsUnchangedWithoutExtensionHelp(t *testing.T) {
	setupSessionRoots(t)
	withConfig(t, "")
	for _, args := range [][]string{{"--help"}, {"host", "--help"}} {
		stdout, stderr, code := runCLIWith(t, demoExtension(ExtensionHelp{}), args...)
		require.Zero(t, code, stderr)
		assert.NotContains(t, stdout, "Demo (optional):")
		assert.NotContains(t, stdout, "Demo:")
		assert.NotContains(t, stdout, "Hosting needs no demo.")
		assert.NotContains(t, stdout, "Demo paragraph.")
		assert.NotContains(t, stdout, "Additional Commands:")
		var added *regexp.Regexp
		if len(args) == 1 {
			_, commands, ok := strings.Cut(stdout, "\n\nAvailable Commands:\n")
			require.True(t, ok, stdout)
			commands, _, _ = strings.Cut(commands, "\n\n")
			assert.Regexp(t, `(?m)^  alpha +Alpha command\.$`, commands)
			assert.Regexp(t, `(?m)^  beta +Beta command\.$`, commands)
			added = regexp.MustCompile(`(?m)^  (?:alpha|beta) +[^\n]+\n`)
		} else {
			_, flags, ok := strings.Cut(stdout, "\n\nOther flags:\n")
			require.True(t, ok, stdout)
			flags, _, _ = strings.Cut(flags, "\n\n")
			assert.Contains(t, flags, "--gamma string")
			added = regexp.MustCompile(`(?m)^      --gamma string +A demo setting\.\n`)
		}
		baseline, baselineErr, baselineCode := runCLI(t, args...)
		require.Zero(t, baselineCode, baselineErr)
		assert.Equal(t, baseline, added.ReplaceAllString(stdout, ""))
	}
}
