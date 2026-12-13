package command

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/url"
	"os"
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
	if !v.GetBool("usage-reporting") {
		return nil
	}
	opt := struct{ Scope, Region, HMACFile, Endpoint, OTLPFile string }{
		v.GetString("usage-scope"), v.GetString("usage-region"), v.GetString("usage-hmac-key-file"), v.GetString("usage-otlp-endpoint"), v.GetString("usage-otlp-key-file"),
	}
	explicitHMAC, explicitOTLP := opt.HMACFile != "", opt.OTLPFile != ""
	if err := envexpand.ExpandStruct(&opt); err != nil {
		return usage.InvalidReporting("expansion")
	}
	hmacText, err := u.credential(opt.HMACFile, explicitHMAC, "UPTERMD_USAGE_HMAC_KEY")
	if err != nil {
		return usage.InvalidReporting("credentials")
	}
	otlp, err := u.credential(opt.OTLPFile, explicitOTLP, "UPTERMD_USAGE_OTLP_KEY")
	if err != nil {
		return usage.InvalidReporting("credentials")
	}
	key, err := base64.StdEncoding.Strict().DecodeString(hmacText)
	// Re-encoding rejects embedded newlines and alternate textual encodings.
	if err != nil || len(key) != 32 || base64.StdEncoding.EncodeToString(key) != hmacText {
		return usage.InvalidReporting("credentials")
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
	if err != nil {
		return usage.InvalidReporting("identity")
	}
	sink, err := sentryotlp.New(opt.Endpoint, otlp, nil)
	if err != nil {
		return usage.InvalidReporting("endpoint")
	}
	return usage.NewReporting(identity, sink)
}
func (u usageResolver) credential(path string, explicit bool, env string) (string, error) {
	var raw []byte
	if explicit {
		if path == "" {
			return "", errors.New("invalid usage credential")
		}
		var err error
		raw, err = u.readFile(path)
		if err != nil {
			return "", errors.New("invalid usage credential")
		}
	} else {
		value, _ := u.lookupEnv(env)
		if len(value) > maxUsageCredential {
			return "", errors.New("invalid usage credential")
		}
		raw = []byte(value)
	}
	if len(raw) > maxUsageCredential {
		return "", errors.New("invalid usage credential")
	}
	value := strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	// Only LF or CRLF is a trailing line ending; a lone CR is not accepted.
	if strings.HasSuffix(string(raw), "\r") || value == "" {
		return "", errors.New("invalid usage credential")
	}
	return value, nil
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
