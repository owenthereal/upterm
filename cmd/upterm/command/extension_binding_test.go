package command

import (
	"testing"

	"github.com/spf13/pflag"
	"github.com/stretchr/testify/require"
)

func TestUnmarkedExtensionFlagsKeepTheirEmptyEnvironmentRules(t *testing.T) {
	for _, mode := range []string{"config", "default", "command line"} {
		t.Run(mode, func(t *testing.T) {
			restoreFlags(t)
			inProcessHostEnv(t)
			config := "extensions: {fixture: {fixture-service: configured, fixture-keys: [configured]}}\n"
			if mode == "default" {
				config = ""
			}
			withConfig(t, config)
			t.Setenv("UPTERM_FIXTURE_SERVICE", "")
			t.Setenv("UPTERM_FIXTURE_KEYS", "")
			fs := pflag.NewFlagSet("fixture", pflag.ContinueOnError)
			fs.String("fixture-service", "default", "")
			fs.StringSlice("fixture-keys", []string{"default"}, "")
			var got HostOptions
			ext := &Extension{Name: "fixture", HostFlags: []HostFlag{{Flag: fs.Lookup("fixture-service")}, {Flag: fs.Lookup("fixture-keys")}}, Prepare: preparedWith(&got)}
			args := []string{"host", "--accept"}
			wantScalar, wantSlice := "configured", "[configured]"
			if mode == "default" {
				wantScalar, wantSlice = "default", "[]"
			}
			if mode == "command line" {
				args = append(args, "--fixture-service", "explicit", "--fixture-keys", "explicit")
				wantScalar, wantSlice = "explicit", "[explicit]"
			}
			args = append(args, "--", "true")
			stdout, stderr, code := runCLIWith(t, ext, args...)
			require.Equal(t, 1, code)
			require.Empty(t, stdout)
			require.Equal(t, "upterm: "+errStop.Error()+"\n", stderr)
			require.Equal(t, wantScalar, got.Extension["fixture-service"].Value)
			require.Equal(t, wantSlice, got.Extension["fixture-keys"].Value)
		})
	}
}
