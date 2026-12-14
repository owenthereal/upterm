package command

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/owenthereal/upterm/internal/envexpand"
	"github.com/owenthereal/upterm/internal/usage"
	"github.com/owenthereal/upterm/internal/usage/sentryotlp"
	"github.com/spf13/viper"
)

const maxUsageCredential = 4096
const usageConfigWarning = "usage reporting disabled: invalid configuration"

type usageResolver struct {
	readFile  func(string) ([]byte, error)
	lookupEnv func(string) (string, bool)
}

func resolveUsage(v *viper.Viper, diagnosticDSN string) *usage.Reporting {
	return (usageResolver{readFile: readUsageFile, lookupEnv: os.LookupEnv}).resolve(v, diagnosticDSN)
}
func (u usageResolver) resolve(v *viper.Viper, diagnosticDSN string) *usage.Reporting {
	// Do not decode, expand or read any optional field or secret while disabled.
	if !v.IsSet("usage-reporting") {
		return nil
	}
	enabled, err := strconv.ParseBool(v.GetString("usage-reporting"))
	if err != nil {
		return usage.InvalidReporting("reporting")
	}
	if !enabled {
		return nil
	}
	opt := struct{ Scope, Region, HMACFile, Endpoint, OTLPFile string }{
		v.GetString("usage-scope"), v.GetString("usage-region"), v.GetString("usage-hmac-key-file"), v.GetString("usage-otlp-endpoint"), v.GetString("usage-otlp-key-file"),
	}
	if err := envexpand.ExpandStruct(&opt); err != nil {
		return usage.InvalidReporting("expansion")
	}
	hmacText, cause := u.credential(opt.HMACFile, v.IsSet("usage-hmac-key-file"), "UPTERMD_USAGE_HMAC_KEY")
	if cause != "" {
		return usage.InvalidReporting("hmac_key_" + cause)
	}
	otlp, cause := u.credential(opt.OTLPFile, v.IsSet("usage-otlp-key-file"), "UPTERMD_USAGE_OTLP_KEY")
	if cause != "" {
		return usage.InvalidReporting("otlp_key_" + cause)
	}
	key, err := base64.StdEncoding.Strict().DecodeString(hmacText)
	// Re-encoding rejects embedded newlines and alternate textual encodings.
	if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != hmacText {
		return usage.InvalidReporting("hmac_key_format")
	}
	compare := []string{otlp, diagnosticDSN}
	if parsed, err := url.Parse(diagnosticDSN); err == nil && parsed.User != nil {
		compare = append(compare, parsed.User.Username())
	}
	for _, other := range compare {
		if other != "" && (hmacText == other || string(key) == other) {
			return usage.InvalidReporting("key_reuse")
		}
	}
	identity, err := usage.NewIdentity(opt.Scope, opt.Region, key)
	if errors.Is(err, usage.ErrInvalidScope) {
		return usage.InvalidReporting("scope")
	}
	if errors.Is(err, usage.ErrInvalidRegion) {
		return usage.InvalidReporting("region")
	}
	if err != nil {
		return usage.InvalidReporting("identity")
	}
	sink, err := sentryotlp.New(opt.Endpoint, otlp, nil)
	if errors.Is(err, sentryotlp.ErrInvalidPublicKey) {
		return usage.InvalidReporting("otlp_key_format")
	}
	if err != nil {
		return usage.InvalidReporting("endpoint")
	}
	return usage.NewReporting(identity, sink)
}
func (u usageResolver) credential(path string, explicit bool, env string) (value, cause string) {
	if explicit {
		if path == "" {
			return "", "missing"
		}
		raw, err := u.readFile(path)
		if err != nil {
			return "", "unreadable"
		}
		value = string(raw)
	} else {
		// Viper ignores empty environment variables. An empty file option
		// still disallows falling back to the raw key.
		if _, set := u.lookupEnv(env + "_FILE"); set {
			return "", "missing"
		}
		value, _ = u.lookupEnv(env)
	}
	if len(value) > maxUsageCredential {
		return "", "oversize"
	}
	// Only LF or CRLF is a trailing line ending; a lone CR is not accepted.
	if strings.HasSuffix(value, "\r") {
		return "", "format"
	}
	value = strings.TrimSuffix(strings.TrimSuffix(value, "\n"), "\r")
	if value == "" {
		return "", "missing"
	}
	return value, ""
}
func readUsageFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxUsageCredential+1))
}

// The logger already has a two-second diagnostic flush. Delivery shares that
// same interval, with its own earlier absolute stop deadline if one exists.
func closeUsage(r *usage.Reporting, closeLogger func() error) {
	if r == nil {
		_ = closeLogger()
		return
	}
	now := time.Now()
	ctx, cancel := context.WithDeadline(context.Background(), now.Add(2*time.Second))
	defer cancel()
	r.BeginStop(now)
	r.Seal()
	done := make(chan struct{})
	go func() { r.Close(ctx); close(done) }()
	_ = closeLogger()
	<-done
}
