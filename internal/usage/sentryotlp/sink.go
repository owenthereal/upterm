// Package sentryotlp implements synchronous, bounded binary OTLP/HTTP delivery.
package sentryotlp

import (
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	"go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp"
	"go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"
	"go.opentelemetry.io/otel/sdk/resource"
)

const (
	maxCompressedBytes         = usage.MaxBatchBytes + 1024
	maxResponseBytes           = 64 * 1024
	maxCompressedResponseBytes = maxResponseBytes + 1024
)

// Sink owns no queue, retry loop or worker. The caller supplies one batch at a
// time; Send retains neither records nor response details after returning.
type Sink struct {
	logger   log.Logger
	exporter *otlploghttp.Exporter
}

var _ usage.Sink = (*Sink)(nil)

var ErrInvalidPublicKey = errors.New("invalid usage public key")

// New requires an explicit HTTPS project endpoint and a public Sentry key.
// Its private client copy cannot follow redirects or attach ambient cookies.
func New(endpoint, publicKey string, client *http.Client) (*Sink, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || strings.Contains(endpoint, "#") {
		return nil, errors.New("invalid usage endpoint")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid usage endpoint")
		}
	}
	if len(publicKey) == 0 || len(publicKey) > 128 {
		return nil, ErrInvalidPublicKey
	}
	for _, c := range []byte(publicKey) {
		alphanumeric := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alphanumeric {
			return nil, ErrInvalidPublicKey
		}
	}
	var hc http.Client
	if client != nil {
		hc = *client
	}
	hc.Jar = nil
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if hc.Transport == nil {
		hc.Transport = http.DefaultTransport
	}
	hc.Transport = transport{hc.Transport}

	exporter, err := otlploghttp.New(context.Background(),
		otlploghttp.WithEndpointURL(u.String()),
		otlploghttp.WithHeaders(map[string]string{
			"X-Sentry-Auth":   "sentry sentry_key=" + publicKey,
			"Accept-Encoding": "gzip", // Keep the wire limit ahead of decompression.
		}),
		otlploghttp.WithHTTPClient(&hc),
		otlploghttp.WithTLSClientConfig(nil), // Do not load unrelated OTLP certificate files.
		otlploghttp.WithTimeout(2*time.Second),
		otlploghttp.WithCompression(otlploghttp.GzipCompression),
		otlploghttp.WithMaxRequestSize(usage.MaxBatchBytes),
		otlploghttp.WithMaxResponseSize(maxResponseBytes),
		otlploghttp.WithRetry(otlploghttp.RetryConfig{Enabled: false}),
	)
	if err != nil {
		return nil, errors.New("invalid usage exporter")
	}
	// WithResource merges OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES.
	// Start empty to exclude SDK defaults. The allowlist bounds attribute
	// counts and lengths, so unrelated SDK limits must not truncate them.
	provider := sdklog.NewLoggerProvider(
		sdklog.WithResource(resource.Empty()),
		sdklog.WithAttributeCountLimit(-1),
		sdklog.WithAttributeValueLengthLimit(-1),
		sdklog.WithProcessor(batchProcessor{}),
	)
	return &Sink{logger: provider.Logger(""), exporter: exporter}, nil
}

// The SDK creates resource-aware records in Emit. Hand each one synchronously
// back to this Send only, without another queue or a global logger.
type batchProcessor struct{}
type batchKey struct{}

func (batchProcessor) Enabled(context.Context, sdklog.EnabledParameters) bool { return true }
func (batchProcessor) Shutdown(context.Context) error                         { return nil }
func (batchProcessor) ForceFlush(context.Context) error                       { return nil }
func (batchProcessor) OnEmit(ctx context.Context, record *sdklog.Record) error {
	records := ctx.Value(batchKey{}).(*[]sdklog.Record)
	record.SetObservedTimestamp(time.Time{}) // Only the measurement timestamp goes on the wire.
	*records = append(*records, record.Clone())
	return nil
}

func (s *Sink) Send(ctx context.Context, batch []usage.Record) usage.Result {
	if len(batch) == 0 {
		return usage.Result{}
	}
	oversize := usage.Result{Rejected: len(batch), Outcome: "oversize"}
	if len(batch) > usage.MaxBatchRecords {
		return oversize
	}
	// The exporter's deadline can be earlier (especially during shutdown).
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	records := make([]sdklog.Record, 0, len(batch))
	// Never inherit a caller's trace or logging context into the records.
	emit := context.WithValue(context.Background(), batchKey{}, &records)
	for _, r := range batch {
		record, err := logRecord(r)
		if err == errOversize {
			return oversize
		}
		if err != nil {
			return usage.Result{Outcome: "unknown"}
		}
		s.logger.Emit(emit, record)
	}

	// Export errors can contain URLs, response messages and other sensitive
	// details. Use only the request's bounded observations for accounting.
	var x exchange
	err := s.exporter.Export(context.WithValue(ctx, exchangeKey{}, &x), records)
	switch {
	case x.retryAfter > 0:
		return usage.Result{Outcome: "throttled", RetryAfter: x.retryAfter}
	case errors.Is(ctx.Err(), context.Canceled):
		return usage.Result{Outcome: "cancelled"}
	case errors.Is(ctx.Err(), context.DeadlineExceeded), errors.Is(err, context.DeadlineExceeded):
		return usage.Result{Outcome: "timeout"}
	case !x.sent:
		// The SDK rejects oversized serialized requests before RoundTrip.
		return oversize
	case x.status == 0:
		return usage.Result{Outcome: "transport_error"}
	case x.status == http.StatusUnauthorized || x.status == http.StatusForbidden:
		return usage.Result{Outcome: "unauthorized"}
	case x.status/100 == 4:
		return usage.Result{Outcome: "client_error"}
	case x.status/100 == 5:
		return usage.Result{Outcome: "server_error"}
	case x.status != http.StatusOK:
		return usage.Result{Outcome: "unknown"}
	case err != nil || x.decoded.N != maxResponseBytes+1:
		return usage.Result{Outcome: "invalid_response"}
	default:
		return usage.Result{Accepted: len(batch)}
	}
}

type exchangeKey struct{}
type exchange struct {
	sent       bool
	decoded    io.LimitedReader
	status     int
	retryAfter time.Duration
}

// The SDK owns encoding, compression and HTTP delivery. Observe the headers
// it doesn't expose and bound wire bytes in addition to its decoded limits.
type transport struct{ http.RoundTripper }

func (t transport) RoundTrip(req *http.Request) (*http.Response, error) {
	x := req.Context().Value(exchangeKey{}).(*exchange)
	// The SDK's gzip body is replayable but has unknown ContentLength.
	// Count a fresh reader so an over-limit request never reaches the network.
	if req.GetBody == nil {
		_ = req.Body.Close()
		return nil, errOversize
	}
	body, err := req.GetBody()
	if err != nil {
		_ = req.Body.Close()
		return nil, err
	}
	n, err := io.Copy(io.Discard, io.LimitReader(body, maxCompressedBytes+1))
	_ = body.Close()
	if err != nil || n > maxCompressedBytes {
		_ = req.Body.Close()
		return nil, errOversize
	}
	x.sent = true
	resp, err := t.RoundTripper.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	x.status = resp.StatusCode
	if x.status == http.StatusTooManyRequests || x.status == http.StatusServiceUnavailable {
		x.retryAfter = retryAfter(resp.Header.Get("Retry-After"), time.Now())
	}
	resp.Body = http.MaxBytesReader(nil, resp.Body, maxCompressedResponseBytes)
	if x.status != http.StatusOK || len(resp.Header.Values("Content-Type")) != 1 || len(resp.Header.Values("Content-Encoding")) > 1 {
		return resp, nil
	}

	mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-protobuf" {
		return resp, nil
	}
	var decoded io.Reader = resp.Body
	switch resp.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		z, err := gzip.NewReader(resp.Body)
		if err != nil {
			_ = resp.Body.Close()
			return nil, err
		}
		decoded = z
		resp.Header.Del("Content-Encoding")
	default:
		return resp, nil
	}
	// Only the canonical empty protobuf is an unequivocal acknowledgement.
	// A partial success (including a warning) or an unknown extension leaves
	// the entire batch unconfirmed, with zero accepted and zero rejected.
	x.decoded = io.LimitedReader{R: decoded, N: maxResponseBytes + 1}
	resp.Body = struct {
		io.Reader
		io.Closer
	}{&x.decoded, resp.Body}
	return resp, nil
}

func retryAfter(value string, now time.Time) time.Duration {
	if seconds, err := strconv.ParseUint(value, 10, 64); err == nil && seconds > 0 && seconds <= math.MaxInt64/uint64(time.Second) {
		return time.Duration(seconds) * time.Second
	}
	if until, err := http.ParseTime(value); err == nil {
		if delay := until.Sub(now); delay > 0 {
			return delay
		}
	}
	return time.Second
}
