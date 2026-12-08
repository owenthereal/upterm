//go:build !windows

package tty

import (
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"
	"testing"
	"time"

	ptylib "github.com/creack/pty"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const interruptHelperEnv = "UPTERM_TTY_INTERRUPT_HELPER"

// runInterruptHelper runs this test binary's TestInterruptHelper as the
// leader of a session of its own, on a terminal of its own, so that the
// interrupt it raises reaches no process of the test's.
func runInterruptHelper(t *testing.T, mode string) *os.ProcessState {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptHelper$", "-test.count=1")
	cmd.Env = append(os.Environ(), interruptHelperEnv+"="+mode)
	// A child starts with the default action for a signal its parent
	// handles, but keeps one its parent ignores. Handling SIGINT while the
	// child starts keeps an ignore that go test inherited (from `trap '' INT`,
	// or a non-interactive shell's &) out of the child.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt)
	ptmx, err := ptylib.Start(cmd)
	signal.Stop(sigs)
	require.NoError(t, err)
	copied := make(chan struct{})
	go func() { defer close(copied); _, _ = io.Copy(io.Discard, ptmx) }()
	_ = cmd.Wait()
	_ = ptmx.Close()
	<-copied
	return cmd.ProcessState
}

// With no handler for SIGINT, as upterm login has none, the process ends by
// the signal, as it would by Ctrl-C at its terminal.
func TestInterruptEndsTheProcessBySIGINT(t *testing.T) {
	state := runInterruptHelper(t, "default")
	status := state.Sys().(syscall.WaitStatus)
	require.True(t, status.Signaled(), "the process ended with %v", state)
	require.Equal(t, syscall.SIGINT, status.Signal())
}

// A process that started with SIGINT ignored still ends, with the status a
// shell gives an interrupted command.
func TestInterruptExitsWith130WhenSIGINTIsIgnored(t *testing.T) {
	state := runInterruptHelper(t, "ignored")
	status := state.Sys().(syscall.WaitStatus)
	require.False(t, status.Signaled(), "the process ended with %v", state)
	require.Equal(t, 130, status.ExitStatus())
}

// As PID 1, as in a container started with upterm as its command, a
// process's group is 1, and kill(-1) signals every process it may in its PID
// namespace. Interrupt signals its own process group and nothing else.
func TestInterruptSignalsOnlyItsOwnGroupAsPID1(t *testing.T) {
	if os.Getpid() != 1 {
		t.Skip("runs only as PID 1, the one process whose group is 1, such as a container's command")
	}
	// The interrupt reaches this process too, in group 1: handle it. The
	// helper then starts with SIGINT's default action, not an inherited
	// ignore, and ends by the signal.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt)
	defer signal.Stop(sigs)

	bystander := exec.Command(os.Args[0], "-test.run=^TestInterruptHelper$", "-test.count=1")
	bystander.Env = append(os.Environ(), interruptHelperEnv+"=wait")
	bystander.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	require.NoError(t, bystander.Start())
	defer func() { _ = bystander.Process.Kill(); _ = bystander.Wait() }()

	helper := exec.Command(os.Args[0], "-test.run=^TestInterruptHelper$", "-test.count=1")
	helper.Env = append(os.Environ(), interruptHelperEnv+"=default")
	require.NoError(t, helper.Start())
	_ = helper.Wait()

	// The bystander, in a group of its own, is still running: only this
	// kill ends it.
	require.NoError(t, bystander.Process.Kill())
	_ = bystander.Wait()
	ended := bystander.ProcessState.Sys().(syscall.WaitStatus)
	assert.Equal(t, syscall.SIGKILL, ended.Signal(), "a process in another group ended with %v", bystander.ProcessState)

	status := helper.ProcessState.Sys().(syscall.WaitStatus)
	assert.True(t, status.Signaled() && status.Signal() == syscall.SIGINT, "the interrupted process ended with %v", helper.ProcessState)
}

func TestInterruptHelper(t *testing.T) {
	mode := os.Getenv(interruptHelperEnv)
	if mode == "" {
		t.Skip("run by the Interrupt tests, in a session of its own")
	}
	switch mode {
	case "wait":
		time.Sleep(time.Minute)
		t.Fatal("nobody ended the wait")
	case "ignored":
		signal.Ignore(os.Interrupt)
	}
	Interrupt()
	t.Fatal("Interrupt returned")
}
