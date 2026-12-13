package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/owenthereal/upterm/cloud/credential"
	"github.com/owenthereal/upterm/utils"
	"github.com/stretchr/testify/require"
)

const (
	serviceA = "https://cloud.example"
	serviceB = "https://cloud.example:444"
	serviceC = "https://cloud.example:445"
)

func serviceSettings(t *testing.T, env string, envSet bool, config, current string) {
	t.Helper()
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("UPTERM_CLOUD_URL", "")
	require.NoError(t, os.Unsetenv("UPTERM_CLOUD_URL"))
	t.Setenv("UPTERM_LOGIN_SERVER", env)
	if !envSet {
		require.NoError(t, os.Unsetenv("UPTERM_LOGIN_SERVER"))
	}
	if config != "" {
		path := utils.UptermConfigFilePath()
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	}
	if current != "" {
		require.NoError(t, credential.New(utils.UptermStateDir()).SetCurrent(current))
	}
}

func serviceConfig(origin string) string {
	return "extensions:\n  cloud:\n    login-server: " + origin + "\n"
}

func TestChosenServiceOrder(t *testing.T) {
	for _, tc := range []struct {
		name, given, env, config, current, want string
		supplied, envSet                        bool
	}{
		{name: "none", want: defaultLoginServer},
		{name: "current", current: serviceB, want: serviceB},
		{name: "config over current", config: serviceConfig(serviceA), current: serviceB, want: serviceA},
		{name: "environment over config", env: serviceC, envSet: true, config: serviceConfig(serviceA), current: serviceB, want: serviceC},
		{name: "given over all", given: serviceA, supplied: true, env: serviceC, envSet: true, config: serviceConfig(serviceC), current: serviceB, want: serviceA},
		{name: "canonical given", given: "https://CLOUD.example:443/", supplied: true, want: serviceA},
		{name: "unsupplied value", given: serviceA, current: serviceB, want: serviceB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serviceSettings(t, tc.env, tc.envSet, tc.config, tc.current)
			origin, c, err := chosenService(tc.given, tc.supplied)
			require.NoError(t, err)
			require.Equal(t, tc.want, origin)
			require.NotNil(t, c)
		})
	}
}

func TestAnEmptyServiceIsNotAFallback(t *testing.T) {
	for _, tc := range []struct {
		name, env, config, current string
		envSet                     bool
	}{
		{name: "current", current: serviceB},
		{name: "environment", env: serviceA, envSet: true},
		{name: "none"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serviceSettings(t, tc.env, tc.envSet, tc.config, tc.current)
			origin, c, err := chosenService("", true)
			require.ErrorIs(t, err, errEmptyService)
			require.Empty(t, origin)
			require.Nil(t, c)
		})
	}
	for _, tc := range []struct {
		name, env, config string
		envSet            bool
	}{
		{name: "empty environment", envSet: true, config: serviceConfig(serviceA)},
		{name: "empty config", config: serviceConfig("''")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serviceSettings(t, tc.env, tc.envSet, tc.config, serviceB)
			origin, c, err := chosenService("", false)
			require.ErrorIs(t, err, errEmptyService)
			require.Empty(t, origin)
			require.Nil(t, c)
		})
	}
}

func TestTheDefaultNeverReplacesAnError(t *testing.T) {
	t.Run("unreadable current", func(t *testing.T) {
		serviceSettings(t, "", false, "", serviceB)
		require.NoError(t, os.WriteFile(filepath.Join(utils.UptermStateDir(), "cloud", "current"), []byte("not an origin"), 0o600))
		origin, c, err := chosenService("", false)
		require.ErrorIs(t, err, credential.ErrInvalidCurrent)
		require.Empty(t, origin)
		require.Nil(t, c)
	})
	t.Run("empty flag", func(t *testing.T) {
		serviceSettings(t, "", false, "", "")
		origin, c, err := chosenService("", true)
		require.ErrorIs(t, err, errEmptyService)
		require.Empty(t, origin)
		require.Nil(t, c)
	})
	t.Run("empty environment", func(t *testing.T) {
		serviceSettings(t, "", true, "", "")
		origin, c, err := chosenService("", false)
		require.ErrorIs(t, err, errEmptyService)
		require.Empty(t, origin)
		require.Nil(t, c)
	})
	t.Run("not an HTTPS origin", func(t *testing.T) {
		serviceSettings(t, "", false, "", "")
		origin, c, err := chosenService("http://cloud.example", true)
		require.Error(t, err)
		require.Empty(t, origin)
		require.Nil(t, c)
	})
}

func TestTheObsoleteVariableIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name, env, given, config, current string
		supplied                          bool
	}{
		{name: "nothing else", env: serviceA},
		{name: "config", env: serviceA, config: serviceConfig(serviceB)},
		{name: "current", env: serviceA, current: serviceB},
		{name: "given", env: serviceA, given: serviceC, supplied: true},
		{name: "empty", env: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serviceSettings(t, "", false, tc.config, tc.current)
			t.Setenv("UPTERM_CLOUD_URL", tc.env)
			origin, c, err := chosenService(tc.given, tc.supplied)
			require.ErrorIs(t, err, errObsoleteVariable)
			require.Empty(t, origin)
			require.Nil(t, c)
		})
	}
	t.Run("new variable beside it", func(t *testing.T) {
		serviceSettings(t, serviceB, true, "", "")
		t.Setenv("UPTERM_CLOUD_URL", serviceA)
		origin, c, err := chosenService("", false)
		require.NoError(t, err)
		require.Equal(t, serviceB, origin)
		require.NotNil(t, c)
	})
}

func TestHintNamesTheServiceOnlyWhenABareCommandWouldMissIt(t *testing.T) {
	for _, tc := range []struct {
		name, path, rest, env, config, current, want string
		envSet                                       bool
	}{
		{name: "current is enough", path: "upterm host", rest: "--as NAME", current: serviceB, want: "upterm host --as NAME"},
		{name: "config wins over current", path: "upterm host", rest: "--as NAME", config: serviceConfig(serviceA), current: serviceB, want: "upterm host --login-server " + serviceB + " --as NAME"},
		{name: "environment is enough", path: "upterm host", rest: "--as NAME", env: serviceB, envSet: true, want: "upterm host --as NAME"},
		{name: "login without any service", path: "upterm login", want: "upterm login --login-server " + serviceB},
		{name: "list for another service", path: "upterm session list", rest: "--all", config: serviceConfig(serviceA), want: "upterm session list --login-server " + serviceB + " --all"},
		{name: "empty environment blocks current", path: "upterm login", envSet: true, current: serviceB, want: "upterm login --login-server " + serviceB},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serviceSettings(t, tc.env, tc.envSet, tc.config, tc.current)
			require.Equal(t, tc.want, hint(tc.path, tc.rest, serviceB))
		})
	}
}

func TestHintQuotesIPv6Origins(t *testing.T) {
	for _, tc := range []struct {
		name, given, origin, path, rest, env, config, current, want string
		envSet                                                      bool
	}{
		{name: "login standard port", given: "https://[::1]:443/", origin: "https://[::1]", path: "upterm login", want: `upterm login --login-server "https://[::1]"`},
		{name: "host custom port", given: "https://[::1]:444", origin: "https://[::1]:444", path: "upterm host", rest: "--as NAME", want: `upterm host --login-server "https://[::1]:444" --as NAME`},
		{name: "list over config", given: "https://[::1]:444", origin: "https://[::1]:444", path: "upterm session list", rest: "--all", config: serviceConfig(serviceA), want: `upterm session list --login-server "https://[::1]:444" --all`},
		{name: "remembered standard port", given: "https://[::1]", origin: "https://[::1]", path: "upterm login", current: "https://[::1]", want: "upterm login"},
		{name: "remembered custom port", given: "https://[::1]:444", origin: "https://[::1]:444", path: "upterm host", rest: "--as NAME", current: "https://[::1]:444", want: "upterm host --as NAME"},
		{name: "environment is enough", given: "https://[::1]", origin: "https://[::1]", path: "upterm session list", rest: "--all", env: "https://[::1]:443/", envSet: true, want: "upterm session list --all"},
		{name: "DNS unchanged", given: serviceB, origin: serviceB, path: "upterm login", want: "upterm login --login-server " + serviceB},
		{name: "IPv4 unchanged", given: "https://127.0.0.1:444", origin: "https://127.0.0.1:444", path: "upterm host", rest: "--as NAME", want: "upterm host --login-server https://127.0.0.1:444 --as NAME"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serviceSettings(t, tc.env, tc.envSet, tc.config, tc.current)
			origin, _, err := chosenService(tc.given, true)
			require.NoError(t, err, "the origin must be supported before a hint can name it")
			require.Equal(t, tc.origin, origin)
			require.Equal(t, tc.want, hint(tc.path, tc.rest, origin))
		})
	}
}
