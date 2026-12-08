//go:build !windows

package cli

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/cmd/upterm/command"
	"github.com/owenthereal/upterm/host/sessiondir"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
)

func executeServiceLogin(ctx context.Context) (cliResult, error) {
	var out, errOut bytes.Buffer
	root := command.RootWith(Extension())
	root.SetArgs([]string{"login", "--no-browser", "--cloud-url", testCloudURL})
	root.SetOut(&out)
	root.SetErr(&errOut)
	cmd, err := root.ExecuteContextC(ctx)
	code := command.Exit(cmd, err, &errOut)
	return cliResult{stdout: out.String(), stderr: errOut.String(), code: code}, err
}

// An approved login must not replace the profile while logout can still be
// comparing and deleting that path under the current-service coordinator.
func TestLoginWaitsToReplaceTheProfileUntilItHoldsCurrent(t *testing.T) {
	isolateCloud(t, "")
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	store := credential.New(utils.UptermStateDir())
	old := saveTestProfile(t, testCloudURL)
	old.LoginID = testOtherLoginID
	old.Credential = "utc1_earlier-login"
	require.NoError(t, store.Save(testCloudURL, old))
	require.NoError(t, store.SetCurrent(testCloudURL))
	profilePath, err := store.Path(testCloudURL)
	require.NoError(t, err)
	currentPath := filepath.Join(utils.UptermStateDir(), "cloud", "current")
	profileBefore, err := os.ReadFile(profilePath)
	require.NoError(t, err)
	currentBefore, err := os.ReadFile(currentPath)
	require.NoError(t, err)
	lockPath := filepath.Join(utils.UptermStateDir(), "cloud", "current.lock")
	release, err := sessiondir.LockFile(context.Background(), lockPath)
	require.NoError(t, err)
	defer release()

	synctest.Test(t, func(t *testing.T) {
		api := &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}
		useCloudTransport(t, api)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		result, err := executeServiceLogin(ctx)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Contains(t, err.Error(), "waiting for the file lock "+lockPath)
		require.Equal(t, 1, result.code, result.stderr)
		require.NotContains(t, result.stdout, "Logged in as")
		require.Equal(t, 1, api.count("/v1/logins"))
		require.Equal(t, 1, api.count(pollPath))
		profileAfter, err := os.ReadFile(profilePath)
		require.NoError(t, err)
		require.Equal(t, profileBefore, profileAfter, "waiting for the coordinator must not publish a replacement profile")
		got, err := store.Load(testCloudURL)
		require.NoError(t, err)
		require.Equal(t, old, got)
		currentAfter, err := os.ReadFile(currentPath)
		require.NoError(t, err)
		require.Equal(t, currentBefore, currentAfter)
	})
	if t.Failed() {
		return
	}
	release()
	synctest.Test(t, func(t *testing.T) {
		api := &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}
		useCloudTransport(t, api)
		result, err := executeServiceLogin(context.Background())
		require.NoError(t, err)
		require.Equal(t, 0, result.code, result.stderr)
		require.Empty(t, result.stderr)
		require.Contains(t, result.stdout, "Logged in as owner.")
		got, err := store.Load(testCloudURL)
		require.NoError(t, err)
		require.Equal(t, testLoginID, got.LoginID)
		require.Equal(t, testPollSecret, got.Credential)
		require.Equal(t, api.expires, got.CredentialExpiresAt)
		current, err := store.Current()
		require.NoError(t, err)
		require.Equal(t, testCloudURL, current)
		require.Equal(t, 1, api.count("/v1/logins"))
		require.Equal(t, 1, api.count(pollPath))
	})
}

func TestFirstLoginCreatesOnlyItsPrivateState(t *testing.T) {
	isolateCloud(t, "")
	t.Setenv("USERPROFILE", os.Getenv("HOME"))
	root := utils.UptermStateDir()
	_, err := os.Stat(filepath.Join(root, "cloud"))
	require.ErrorIs(t, err, os.ErrNotExist)
	synctest.Test(t, func(t *testing.T) {
		api := &fakeCloud{origin: testCloudURL, interval: 5, polls: []pollAnswer{approved}}
		useCloudTransport(t, api)
		result, err := executeServiceLogin(context.Background())
		require.NoError(t, err)
		require.Equal(t, 0, result.code, result.stderr)
		require.Empty(t, result.stderr)
		require.Contains(t, result.stdout, "Logged in as owner.")
		require.Equal(t, 1, api.count("/v1/logins"))
		require.Equal(t, 1, api.count(pollPath))
		store := credential.New(root)
		profile, err := store.Load(testCloudURL)
		require.NoError(t, err)
		require.Equal(t, testLoginID, profile.LoginID)
		require.Equal(t, testPollSecret, profile.Credential)
		current, err := store.Current()
		require.NoError(t, err)
		require.Equal(t, testCloudURL, current)
		profilePath, err := store.Path(testCloudURL)
		require.NoError(t, err)
		relativeProfile, err := filepath.Rel(root, profilePath)
		require.NoError(t, err)
		var files []string
		require.NoError(t, filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err == nil && !entry.IsDir() {
				rel, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				files = append(files, filepath.ToSlash(rel))
			}
			return err
		}))
		require.ElementsMatch(t, []string{"upterm.log", "cloud/current", "cloud/current.lock", filepath.ToSlash(relativeProfile)}, files)
		for _, path := range []string{filepath.Join(root, "cloud"), filepath.Join(root, "cloud", "profiles")} {
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, fs.FileMode(0o700), info.Mode().Perm())
		}
		for _, path := range []string{profilePath, filepath.Join(root, "cloud", "current"), filepath.Join(root, "cloud", "current.lock")} {
			info, err := os.Stat(path)
			require.NoError(t, err)
			require.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
		}
		lock, err := os.ReadFile(filepath.Join(root, "cloud", "current.lock"))
		require.NoError(t, err)
		require.Empty(t, lock)
		_, err = store.LoadRelayTrust(testCloudURL)
		require.ErrorIs(t, err, credential.ErrNotFound)
		_, err = os.Stat(filepath.Join(os.Getenv("HOME"), ".ssh"))
		require.ErrorIs(t, err, os.ErrNotExist)
	})
}
