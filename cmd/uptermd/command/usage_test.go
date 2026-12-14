package command

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	"github.com/owenthereal/upterm/internal/usage/sentryotlp"
	"github.com/owenthereal/upterm/server"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/require"
)

const usageTestOTLP = "0123456789abcdef0123456789abcdef"

func usageTestHMAC() string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x57}, 32)) }
func usageConfig(t *testing.T) *viper.Viper {
	t.Helper()
	v := viper.New()
	v.Set("usage-reporting", true)
	v.Set("usage-scope", "test-study")
	v.Set("usage-otlp-endpoint", "https://example.invalid/api/1/integration/otlp/v1/logs/")
	t.Setenv("UPTERMD_USAGE_HMAC_KEY", usageTestHMAC())
	t.Setenv("UPTERMD_USAGE_OTLP_KEY", usageTestOTLP)
	return v
}
func TestUsageConfig(t *testing.T) {
	t.Run("disabled is inert", func(t *testing.T) {
		resetUptermdEnv(t)
		unsetEnv(t, "UNSET_USAGE_TEST_VALUE")
		v := usageConfig(t)
		v.Set("usage-reporting", false)
		v.Set("usage-region", "${UNSET_USAGE_TEST_VALUE}")
		v.Set("usage-hmac-key-file", "unused")
		var reads, lookups int
		resolver := usageResolver{readFile: func(string) ([]byte, error) { reads++; return nil, errors.New("secret") }, lookupEnv: func(string) (string, bool) { lookups++; return "secret", true }}
		r := resolver.resolve(v, "https://diagnostic@example.invalid/1")
		require.Nil(t, r)
		require.Zero(t, reads)
		require.Zero(t, lookups)
		require.Nil(t, r.Start(nil))
		require.Empty(t, r.Reason())
		v.Set("usage-reporting", true)
		require.Equal(t, "expansion", resolver.resolve(v, "").Reason())
		require.Zero(t, reads)
		require.Zero(t, lookups)
	})
	for _, tc := range []struct{ name, field, value, reason string }{
		{"missing scope", "usage-scope", "", "scope"}, {"bad scope", "usage-scope", "contains space", "scope"}, {"bad region", "usage-region", "é", "region"}, {"long region", "usage-region", strings.Repeat("x", 65), "region"},
		{"bad endpoint", "usage-otlp-endpoint", "http://example.invalid", "endpoint"}, {"missing variable", "usage-region", "${UNSET_USAGE_TEST_VALUE}", "expansion"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetUptermdEnv(t)
			unsetEnv(t, "UNSET_USAGE_TEST_VALUE")
			v := usageConfig(t)
			v.Set(tc.field, tc.value)
			r := resolveUsage(v, "")
			require.Equal(t, tc.reason, r.Reason())
			require.Nil(t, r.Start(nil))
		})
	}
	t.Run("optional and expanded region", func(t *testing.T) {
		resetUptermdEnv(t)
		v := usageConfig(t)
		r := resolveUsage(v, "")
		require.NotNil(t, r)
		require.NotNil(t, r.Identity)
		require.Equal(t, "unknown", r.Identity.NewRecord("local", "", "session", 1).Region)
		t.Setenv("USAGE_TEST_REGION", "iad")
		v.Set("usage-region", "${USAGE_TEST_REGION}")
		r = resolveUsage(v, "")
		require.Equal(t, "iad", r.Identity.NewRecord("local", "", "session", 1).Region)
	})
	t.Run("dsn alone", func(t *testing.T) {
		resetUptermdEnv(t)
		v := viper.New()
		r := resolveUsage(v, "https://diagnostic@example.invalid/1")
		require.Nil(t, r)
		require.Nil(t, r.Start(nil))
	})
	t.Run("flags exclude secrets", func(t *testing.T) {
		resetUptermdEnv(t)
		root := Root()
		require.Nil(t, root.PersistentFlags().Lookup("usage-hmac-key"))
		require.Nil(t, root.PersistentFlags().Lookup("usage-otlp-key"))
		for _, name := range []string{"usage-reporting", "usage-scope", "usage-region", "usage-hmac-key-file", "usage-otlp-endpoint", "usage-otlp-key-file"} {
			require.NotNil(t, root.PersistentFlags().Lookup(name), name)
		}
	})
}

func TestUsageConfigReportingSwitch(t *testing.T) {
	for _, tc := range []struct{ value, state string }{
		{"2", "invalid"}, {`""`, "invalid"}, {"0", "disabled"}, {"1", "enabled"},
	} {
		t.Run(tc.value, func(t *testing.T) {
			resetUptermdEnv(t)
			t.Setenv("UPTERMD_USAGE_HMAC_KEY", usageTestHMAC())
			t.Setenv("UPTERMD_USAGE_OTLP_KEY", usageTestOTLP)
			path := filepath.Join(t.TempDir(), "uptermd.yaml")
			require.NoError(t, os.WriteFile(path, []byte("usage-reporting: "+tc.value+"\n"), 0600))
			root := Root()
			require.NoError(t, root.ParseFlags([]string{"--config", path, "--usage-scope=test", "--usage-otlp-endpoint=https://example.invalid/logs"}))
			v, opt, err := resolveConfig(root)
			require.NoError(t, err)
			resolver := usageResolver{readFile: readUsageFile, lookupEnv: func(name string) (string, bool) {
				require.Equal(t, "enabled", tc.state, "unexpected credential lookup")
				return os.LookupEnv(name)
			}}
			r := resolver.resolve(v, opt.SentryDSN)
			switch tc.state {
			case "invalid":
				require.Equal(t, "reporting", r.Reason())
				require.Nil(t, r.Start(nil))
			case "disabled":
				require.Nil(t, r)
			case "enabled":
				require.NotNil(t, r.Identity)
			}
		})
	}
}

func TestUsageConfigEmptyKeyFile(t *testing.T) {
	for _, key := range []string{"hmac", "otlp"} {
		for _, source := range []string{"flag", "config", "environment", "flag overrides empty environment"} {
			t.Run(key+" "+source, func(t *testing.T) {
				resetUptermdEnv(t)
				t.Setenv("UPTERMD_USAGE_HMAC_KEY", usageTestHMAC())
				t.Setenv("UPTERMD_USAGE_OTLP_KEY", usageTestOTLP)
				option := "usage-" + key + "-key-file"
				raw := "UPTERMD_USAGE_" + strings.ToUpper(key) + "_KEY"
				args := []string{"--usage-reporting", "--usage-scope=test", "--usage-otlp-endpoint=https://example.invalid/logs"}
				switch source {
				case "flag":
					args = append(args, "--"+option+"=")
				case "config":
					path := filepath.Join(t.TempDir(), "uptermd.yaml")
					require.NoError(t, os.WriteFile(path, []byte(option+": \"\"\n"), 0600))
					args = append(args, "--config", path)
				case "environment":
					t.Setenv(raw+"_FILE", "")
				case "flag overrides empty environment":
					t.Setenv(raw+"_FILE", "")
					path := filepath.Join(t.TempDir(), key)
					require.NoError(t, os.WriteFile(path, []byte(os.Getenv(raw)), 0600))
					args = append(args, "--"+option+"="+path)
				}
				root := Root()
				require.NoError(t, root.ParseFlags(args))
				v, opt, err := resolveConfig(root)
				require.NoError(t, err)
				resolver := usageResolver{readFile: readUsageFile, lookupEnv: func(name string) (string, bool) {
					require.NotEqual(t, raw, name, "an explicit path must prevent raw key lookup")
					return os.LookupEnv(name)
				}}
				r := resolver.resolve(v, opt.SentryDSN)
				if source == "flag overrides empty environment" {
					require.NotNil(t, r.Identity)
					return
				}
				require.Equal(t, key+"_key_missing", r.Reason())
				require.Nil(t, r.Start(nil))
			})
		}
	}
}

func TestUsageConfigCredentialSources(t *testing.T) {
	for _, source := range []string{"environment", "files", "mixed hmac file", "mixed otlp file"} {
		t.Run(source, func(t *testing.T) {
			resetUptermdEnv(t)
			v := usageConfig(t)
			if source == "files" || source == "mixed hmac file" {
				p := filepath.Join(t.TempDir(), "hmac")
				require.NoError(t, os.WriteFile(p, []byte(usageTestHMAC()+"\r\n"), 0600))
				v.Set("usage-hmac-key-file", p)
				t.Setenv("UPTERMD_USAGE_HMAC_KEY", "bad")
			}
			if source == "files" || source == "mixed otlp file" {
				p := filepath.Join(t.TempDir(), "otlp")
				require.NoError(t, os.WriteFile(p, []byte(usageTestOTLP+"\n"), 0600))
				v.Set("usage-otlp-key-file", p)
				t.Setenv("UPTERMD_USAGE_OTLP_KEY", "bad")
			}
			r := resolveUsage(v, "")
			require.NotNil(t, r)
			require.Empty(t, r.Reason())
			require.NotNil(t, r.Identity)
			expected, err := usage.NewIdentity("test-study", "unknown", bytes.Repeat([]byte{0x57}, 32))
			require.NoError(t, err)
			require.Equal(t, expected.NewRecord("local", "", "", 1).KeyVersion, r.Identity.NewRecord("local", "", "", 1).KeyVersion)
		})
	}
	for _, name := range []string{"hmac", "otlp"} {
		t.Run(name+" unset", func(t *testing.T) {
			resetUptermdEnv(t)
			v := usageConfig(t)
			unsetEnv(t, "UPTERMD_USAGE_"+strings.ToUpper(name)+"_KEY")
			r := resolveUsage(v, "")
			require.Equal(t, name+"_key_missing", r.Reason())
			require.Nil(t, r.Start(nil))
		})
		for _, bad := range []string{"empty", "oversize", "malformed", "double newline", "missing file", "empty expanded path", "missing expanded path"} {
			t.Run(name+" "+bad, func(t *testing.T) {
				resetUptermdEnv(t)
				unsetEnv(t, "UNSET_USAGE_TEST_VALUE")
				v := usageConfig(t)
				p := filepath.Join(t.TempDir(), "key")
				value := usageTestHMAC()
				if name == "otlp" {
					value = usageTestOTLP
				}
				want := name + "_key_format"
				switch bad {
				case "empty":
					value = ""
					want = name + "_key_missing"
				case "oversize":
					value = strings.Repeat("x", 4097)
					want = name + "_key_oversize"
				case "malformed":
					value = "bad secret!"
				case "double newline":
					value += "\n\n"
				case "missing file":
					want = name + "_key_unreadable"
				case "empty expanded path":
					p = "${UNSET_USAGE_TEST_VALUE:-}"
					want = name + "_key_missing"
				case "missing expanded path":
					p = "${UNSET_USAGE_TEST_VALUE}"
					want = "expansion"
				}
				if !strings.Contains(bad, "path") && bad != "missing file" {
					require.NoError(t, os.WriteFile(p, []byte(value), 0600))
				}
				v.Set("usage-"+name+"-key-file", p)
				r := resolveUsage(v, "")
				require.NotNil(t, r)
				require.Equal(t, want, r.Reason())
				require.Nil(t, r.Start(nil))
			})
		}
	}
	for _, tc := range []struct {
		name, hmac, otlp, dsn string
		enabled               bool
	}{
		{"explicit project key", usageTestHMAC(), usageTestOTLP, "https://" + usageTestOTLP + "@example.invalid/1", true},
		{"decoded otlp reuse", base64.StdEncoding.EncodeToString([]byte(usageTestOTLP)), usageTestOTLP, "", false},
		{"encoded otlp reuse", strings.Repeat("A", 44), strings.Repeat("A", 44), "", false},
		{"decoded dsn reuse", base64.StdEncoding.EncodeToString([]byte("https://key@example.invalid/12345")), usageTestOTLP, "https://key@example.invalid/12345", false},
		{"dsn public key reuse", base64.StdEncoding.EncodeToString([]byte(usageTestOTLP)), "differentkey", "https://" + usageTestOTLP + "@example.invalid/1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetUptermdEnv(t)
			v := usageConfig(t)
			t.Setenv("UPTERMD_USAGE_HMAC_KEY", tc.hmac)
			t.Setenv("UPTERMD_USAGE_OTLP_KEY", tc.otlp)
			r := resolveUsage(v, tc.dsn)
			require.NotNil(t, r)
			require.Equal(t, tc.enabled, r.Identity != nil)
		})
	}
	t.Run("raw config values ignored", func(t *testing.T) {
		resetUptermdEnv(t)
		v := usageConfig(t)
		unsetEnv(t, "UPTERMD_USAGE_HMAC_KEY", "UPTERMD_USAGE_OTLP_KEY")
		v.Set("usage-hmac-key", usageTestHMAC())
		v.Set("usage-otlp-key", usageTestOTLP)
		r := resolveUsage(v, "")
		require.Equal(t, "hmac_key_missing", r.Reason())
		require.Nil(t, r.Start(nil))
	})
}

// These canonical 32-byte inputs must reach the key-separation checks. The
// malformed reuse fixtures above are rejected earlier by size validation.
func TestUsageConfigKeyReuse(t *testing.T) {
	const fullDSN = "https://key@example.invalid/1234"
	for _, tc := range []struct{ name, hmac, otlp, dsn string }{
		{"encoded OTLP text", usageTestHMAC(), usageTestHMAC(), ""},
		{"decoded full diagnostic DSN", base64.StdEncoding.EncodeToString([]byte(fullDSN)), usageTestOTLP, fullDSN},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resetUptermdEnv(t)
			v := usageConfig(t)
			decoded, err := base64.StdEncoding.Strict().DecodeString(tc.hmac)
			require.NoError(t, err)
			require.Len(t, decoded, 32, "reuse must not fail HMAC size validation first")
			require.Equal(t, tc.hmac, base64.StdEncoding.EncodeToString(decoded))
			if tc.dsn != "" {
				require.Len(t, tc.dsn, 32)
				require.Equal(t, tc.dsn, string(decoded))
				parsed, err := url.Parse(tc.dsn)
				require.NoError(t, err)
				require.Equal(t, "key", parsed.User.Username())
				require.NotEqual(t, string(decoded), parsed.User.Username(), "the public-key comparison must not explain full-DSN rejection")
				require.NotEqual(t, tc.hmac, parsed.User.Username())
			} else {
				require.Equal(t, tc.hmac, tc.otlp)
				require.NotEqual(t, string(decoded), tc.otlp, "only the encoded-text comparison can match")
			}
			t.Setenv("UPTERMD_USAGE_HMAC_KEY", tc.hmac)
			t.Setenv("UPTERMD_USAGE_OTLP_KEY", tc.otlp)
			r := resolveUsage(v, tc.dsn)
			require.NotNil(t, r)
			require.Equal(t, "key_reuse", r.Reason())
			require.Nil(t, r.Identity)
			require.Nil(t, r.Start(nil))
		})
	}
}

type usageBlockedSink struct {
	entered   atomic.Int32
	cancelled atomic.Int32
}

func (s *usageBlockedSink) Send(ctx context.Context, b []usage.Record) usage.Result {
	s.entered.Add(1)
	<-ctx.Done()
	s.cancelled.Add(1)
	return usage.Result{Outcome: "cancelled"}
}
func TestUsageShutdownBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i, err := usage.NewIdentity("test", "", bytes.Repeat([]byte{1}, 32))
		require.NoError(t, err)
		sink := &usageBlockedSink{}
		r := usage.NewReporting(i, sink)
		out := r.Start(nil)
		require.NotNil(t, out)
		require.Same(t, out, r.Start(nil))
		rec := i.NewRecord("local", "", "", 1)
		rec.Status = "final"
		rec.Completeness = "incomplete"
		rec.EndReason = "shutdown"
		rec.AdoptedAt = time.Now()
		rec.ObservedAt = time.Now()
		require.True(t, out.Offer(rec))
		r.BeginStop(time.Now())
		synctest.Wait()
		require.Equal(t, int32(1), sink.entered.Load())
		begin := time.Now()
		var loggerClosed atomic.Bool
		closeUsage(r, func() error { time.Sleep(2 * time.Second); loggerClosed.Store(true); return errors.New("logger error") })
		require.LessOrEqual(t, time.Since(begin), 2*time.Second)
		require.True(t, loggerClosed.Load())
		synctest.Wait()
		require.Equal(t, int32(1), sink.cancelled.Load())
		require.False(t, out.Offer(rec))
		for range 3 {
			closeUsage(r, func() error { return nil })
		}
	})
}

func TestUsageConfigBindings(t *testing.T) {
	for _, source := range []string{"flags", "environment", "config"} {
		t.Run(source, func(t *testing.T) {
			resetUptermdEnv(t)
			t.Setenv("UPTERMD_USAGE_HMAC_KEY", usageTestHMAC())
			t.Setenv("UPTERMD_USAGE_OTLP_KEY", usageTestOTLP)
			t.Setenv("USAGE_TEST_REGION", "iad")
			root := Root()
			args := []string{}
			values := map[string]string{"usage-reporting": "true", "usage-scope": "fixture", "usage-region": "${USAGE_TEST_REGION}", "usage-otlp-endpoint": "https://example.invalid/logs"}
			var config strings.Builder
			for name, value := range values {
				switch source {
				case "flags":
					args = append(args, "--"+name+"="+value)
				case "environment":
					t.Setenv("UPTERMD_"+strings.ToUpper(strings.ReplaceAll(name, "-", "_")), value)
				case "config":
					config.WriteString(name + ": " + value + "\n")
				}
			}
			if source == "config" {
				path := filepath.Join(t.TempDir(), "uptermd.yaml")
				require.NoError(t, os.WriteFile(path, []byte(config.String()), 0600))
				args = append(args, "--config", path)
			}
			require.NoError(t, root.ParseFlags(args))
			v, opt, err := resolveConfig(root)
			require.NoError(t, err)
			r := resolveUsage(v, opt.SentryDSN)
			require.NotNil(t, r)
			require.NotNil(t, r.Identity)
			record := r.Identity.NewRecord("local", "", "", 1)
			require.Equal(t, "fixture", record.DeploymentScope)
			require.Equal(t, "iad", record.Region)
		})
	}
	t.Run("disabled required placeholder survives command decode", func(t *testing.T) {
		resetUptermdEnv(t)
		unsetEnv(t, "UNSET_USAGE_TEST_VALUE")
		root := Root()
		require.NoError(t, root.ParseFlags([]string{"--usage-region=${UNSET_USAGE_TEST_VALUE}"}))
		v, opt, err := resolveConfig(root)
		require.NoError(t, err)
		require.Nil(t, resolveUsage(v, opt.SentryDSN))
	})
	for _, name := range []string{"HMAC", "OTLP"} {
		for _, tc := range []struct{ name, value, cause string }{
			{"empty", "", "missing"},
			{"oversize", strings.Repeat("a", 4097), "oversize"},
			{"malformed", "bad key!", "format"},
			{"literal placeholder", "${UNSET_USAGE_TEST_VALUE}", "format"},
			{"double newline", usageTestHMAC() + "\n\n", "format"},
			{"lone carriage return", usageTestOTLP + "\r", "format"},
			{"long", strings.Repeat("a", 129), "format"},
		} {
			t.Run("invalid environment "+name+" "+tc.name, func(t *testing.T) {
				resetUptermdEnv(t)
				v := usageConfig(t)
				t.Setenv("UPTERMD_USAGE_"+name+"_KEY", tc.value)
				r := resolveUsage(v, "")
				require.Equal(t, strings.ToLower(name)+"_key_"+tc.cause, r.Reason())
				require.Nil(t, r.Identity)
			})
		}
	}
}

type usageCommandLifecycle struct{ start func(context.Context) error }

func (l usageCommandLifecycle) Start(ctx context.Context, _ server.Runtime) error {
	return l.start(ctx)
}
func (l usageCommandLifecycle) Stop() {}

type usageLogBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *usageLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}
func (b *usageLogBuffer) String() string { b.mu.Lock(); defer b.mu.Unlock(); return b.b.String() }

func TestUsageConfigCommand(t *testing.T) {
	for _, mode := range []string{"disabled", "invalid switch", "invalid", "pasted DSN", "unreadable file", "enabled", "early failure"} {
		t.Run(mode, func(t *testing.T) {
			resetUptermdEnv(t)
			unsetEnv(t, "UNSET_USAGE_TEST_VALUE")
			t.Setenv("UPTERMD_USAGE_HMAC_KEY", usageTestHMAC())
			t.Setenv("UPTERMD_USAGE_OTLP_KEY", usageTestOTLP)
			log := &usageLogBuffer{}
			started := make(chan *usage.Reporting, 1)
			original := errors.New("isolated lifecycle startup error")
			root := RootWith(&Extension{Name: "usage-fixture", New: func(ctx context.Context, cfg Config) (server.Extensions, error) {
				require.Nil(t, usage.FromContext(ctx), "reporting must be composed after extensions")
				*cfg.Logger = *slog.New(slog.NewJSONHandler(log, nil))
				return server.Extensions{Lifecycle: usageCommandLifecycle{start: func(ctx context.Context) error {
					started <- usage.FromContext(ctx)
					if mode == "early failure" {
						return original
					}
					return nil
				}}}, nil
			}})
			wsAddr := freeAddr(t)
			args := []string{"--ssh-addr", freeAddr(t), "--ws-addr", wsAddr, "--network=mem", "--usage-scope=test", "--usage-otlp-endpoint=https://example.invalid/logs"}
			if mode == "disabled" || mode == "invalid switch" {
				args = append(args, "--usage-region=${UNSET_USAGE_TEST_VALUE}")
			} else {
				args = append(args, "--usage-reporting")
			}
			var wantReason string
			switch mode {
			case "invalid switch":
				t.Setenv("UPTERMD_USAGE_REPORTING", "treu")
				wantReason = "reporting"
			case "invalid":
				t.Setenv("UPTERMD_USAGE_HMAC_KEY", "private-invalid-credential!")
				wantReason = "hmac_key_format"
			case "pasted DSN":
				t.Setenv("UPTERMD_USAGE_OTLP_KEY", "https://private-key@example.invalid/1")
				wantReason = "otlp_key_format"
			case "unreadable file":
				args = append(args, "--usage-otlp-key-file="+filepath.Join(t.TempDir(), "private-path"))
				wantReason = "otlp_key_unreadable"
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- execute(ctx, root, args...) }()
			var r *usage.Reporting
			select {
			case r = <-started:
			case err := <-done:
				t.Fatalf("did not reach server lifecycle: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("startup did not finish")
			}
			if mode == "early failure" {
				require.ErrorIs(t, <-done, original)
			} else {
				client := &http.Client{Timeout: time.Second}
				require.Eventually(t, func() bool {
					response, err := client.Get("http://" + wsAddr + "/health")
					if err != nil {
						return false
					}
					defer func() { _ = response.Body.Close() }()
					return response.StatusCode == http.StatusOK
				}, 5*time.Second, 10*time.Millisecond)
				cancel()
				select {
				case err := <-done:
					require.NoError(t, err)
				case <-time.After(5 * time.Second):
					t.Fatal("command did not stop")
				}
			}
			switch mode {
			case "disabled":
				require.Nil(t, r)
				require.NotContains(t, log.String(), usageConfigWarning)
			case "invalid switch", "invalid", "pasted DSN", "unreadable file":
				require.Equal(t, wantReason, r.Reason())
				require.Contains(t, log.String(), `"reason":"`+wantReason+`"`)
				require.Equal(t, 1, strings.Count(log.String(), usageConfigWarning))
			default:
				require.NotNil(t, r.Identity)
			}
			require.True(t, r.Start(nil) == nil, "command must close the reporting run")
			for _, secret := range []string{usageTestHMAC(), usageTestOTLP, "treu", "private-invalid-credential!", "private-key", "private-path", "example.invalid"} {
				require.NotContains(t, log.String(), secret)
			}
		})
	}
}

func TestUsageShutdownAbsoluteBudget(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		i, err := usage.NewIdentity("test", "", bytes.Repeat([]byte{1}, 32))
		require.NoError(t, err)
		sink := &usageBlockedSink{}
		r := usage.NewReporting(i, sink)
		out := r.Start(nil)
		start := time.Now()
		r.BeginStop(start)
		time.Sleep(11 * time.Second)
		rec := i.NewRecord("local", "", "", 1)
		rec.Status = "final"
		rec.Completeness = "incomplete"
		rec.EndReason = "shutdown"
		rec.AdoptedAt = start
		rec.ObservedAt = time.Now()
		require.True(t, out.Offer(rec))
		synctest.Wait()
		require.Equal(t, int32(1), sink.entered.Load())
		closeStart := time.Now()
		closeUsage(r, func() error { time.Sleep(2 * time.Second); return nil })
		synctest.Wait()
		require.LessOrEqual(t, time.Since(closeStart), 2*time.Second)
		require.LessOrEqual(t, time.Since(start), 13*time.Second)
		require.Equal(t, int32(1), sink.cancelled.Load())
	})
}

func TestUsageShutdownBlockedResponse(t *testing.T) {
	resetUptermdEnv(t)
	entered, exited := make(chan struct{}), make(chan struct{})
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		_, _ = io.Copy(io.Discard, request.Body)
		close(entered)
		<-request.Context().Done()
		close(exited)
	}))
	defer receiver.Close()
	sink, err := sentryotlp.New(receiver.URL, usageTestOTLP, receiver.Client())
	require.NoError(t, err)
	i, err := usage.NewIdentity("fixture", "", bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	r := usage.NewReporting(i, sink)
	out := r.Start(nil)
	rec := i.NewRecord("local", "", "", 1)
	rec.Status = "final"
	rec.Completeness = "incomplete"
	rec.EndReason = "shutdown"
	rec.AdoptedAt = time.Now()
	rec.ObservedAt = rec.AdoptedAt
	require.True(t, out.Offer(rec))
	// Give the actual local TLS request an absolute budget shorter than Close.
	r.BeginStop(time.Now().Add(-12 * time.Second))
	select {
	case <-entered:
	case <-time.After(2 * time.Second):
		t.Fatal("local request never reached receiver")
	}
	begin := time.Now()
	closeUsage(r, func() error { return nil })
	require.Less(t, time.Since(begin), 2*time.Second)
	select {
	case <-exited:
	case <-time.After(time.Second):
		t.Fatal("close left HTTP response worker running")
	}
	require.False(t, out.Offer(rec))
	closeUsage(r, func() error { return nil })
}

func TestUsageConfigExpandedFiles(t *testing.T) {
	resetUptermdEnv(t)
	v := usageConfig(t)
	dir := t.TempDir()
	t.Setenv("USAGE_FIXTURE_DIR", dir)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "hmac"), []byte(usageTestHMAC()), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "otlp"), []byte(usageTestOTLP), 0600))
	v.Set("usage-hmac-key-file", "${USAGE_FIXTURE_DIR}/hmac")
	v.Set("usage-otlp-key-file", "${USAGE_FIXTURE_DIR}/otlp")
	var lookups int
	resolver := usageResolver{readFile: readUsageFile, lookupEnv: func(name string) (string, bool) { lookups++; return os.LookupEnv(name) }}
	r := resolver.resolve(v, "")
	require.NotNil(t, r.Identity)
	require.Zero(t, lookups)
	v.Set("usage-hmac-key-file", dir)
	r = resolver.resolve(v, "")
	require.Equal(t, "hmac_key_unreadable", r.Reason())
	require.Zero(t, lookups)
}
