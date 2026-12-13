// Package sentryotlp implements synchronous, bounded binary OTLP/HTTP delivery.
package sentryotlp

import (
	"bytes"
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
	collector "go.opentelemetry.io/proto/slim/otlp/collector/logs/v1"
	logs "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	resource "go.opentelemetry.io/proto/slim/otlp/resource/v1"
	"google.golang.org/protobuf/proto"
)

const (
	maxCompressedBytes         = usage.MaxBatchBytes + 1024
	maxResponseBytes           = 64 * 1024
	maxCompressedResponseBytes = maxResponseBytes + 1024
)

// Sink owns no queue, retry loop or worker. The caller supplies one batch at a
// time; Send retains neither records nor response details after returning.
type Sink struct {
	endpoint, auth string
	client         http.Client
}

var _ usage.Sink = (*Sink)(nil)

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
		return nil, errors.New("invalid usage public key")
	}
	for _, c := range []byte(publicKey) {
		alphanumeric := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
		if !alphanumeric {
			return nil, errors.New("invalid usage public key")
		}
	}
	s := &Sink{endpoint: u.String(), auth: "sentry sentry_key=" + publicKey}
	if client != nil {
		s.client = *client
	}
	s.client.Jar = nil
	s.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return s, nil
}

func (s *Sink) Send(ctx context.Context, batch []usage.Record) usage.Result {
	if len(batch) == 0 {
		return usage.Result{}
	}
	if len(batch) > usage.MaxBatchRecords {
		return usage.Result{Rejected: len(batch), Outcome: "oversize"}
	}
	// The exporter's deadline can be earlier (especially during shutdown).
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	records := make([]*logs.LogRecord, 0, len(batch))
	for _, r := range batch {
		log, err := logRecord(r)
		if err == errOversize {
			return usage.Result{Rejected: len(batch), Outcome: "oversize"}
		}
		if err != nil {
			return usage.Result{Outcome: "unknown"}
		}
		records = append(records, log)
	}
	request := &collector.ExportLogsServiceRequest{ResourceLogs: []*logs.ResourceLogs{{Resource: &resource.Resource{}, ScopeLogs: []*logs.ScopeLogs{{LogRecords: records}}}}}
	if proto.Size(request) > usage.MaxBatchBytes {
		return usage.Result{Rejected: len(batch), Outcome: "oversize"}
	}
	body, err := proto.Marshal(request)
	if err != nil {
		return usage.Result{Outcome: "unknown"}
	}
	// Fixed output storage cannot double its capacity like bytes.Buffer. The
	// standard gzip compressor has fixed-size tables/window, independent of input.
	compressed := boundedBuffer{data: make([]byte, 0, maxCompressedBytes)}
	z := gzip.NewWriter(&compressed)
	_, err = z.Write(body)
	closeErr := z.Close()
	if err != nil || closeErr != nil {
		return usage.Result{Rejected: len(batch), Outcome: "oversize"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(compressed.data))
	if err != nil {
		return usage.Result{Outcome: "unknown"}
	}
	req.Header.Set("Content-Type", "application/x-protobuf")
	req.Header.Set("Content-Encoding", "gzip")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("X-Sentry-Auth", s.auth)
	response, err := s.client.Do(req)
	if err != nil {
		return failed(ctx, err, "transport_error")
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode == http.StatusTooManyRequests || response.StatusCode == http.StatusServiceUnavailable {
		return usage.Result{Outcome: "throttled", RetryAfter: retryAfter(response.Header.Get("Retry-After"), time.Now())}
	}
	if response.StatusCode != http.StatusOK {
		return usage.Result{Outcome: "unknown"}
	}
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-protobuf" {
		return usage.Result{Outcome: "invalid_response"}
	}
	data, err := readResponse(response)
	// A cancelled read can finish with a clean EOF. Only acknowledge the
	// response if its body was observed within the request lifetime.
	if err != nil || ctx.Err() != nil {
		return failed(ctx, err, "invalid_response")
	}
	var result collector.ExportLogsServiceResponse
	if err = proto.Unmarshal(data, &result); err != nil {
		return usage.Result{Outcome: "invalid_response"}
	}
	// Unknown-only protobuf is not evidence of acknowledgement. Conservatively
	// reject any unknown fields, including inside partial_success.
	if len(result.ProtoReflect().GetUnknown()) != 0 || result.PartialSuccess != nil && len(result.PartialSuccess.ProtoReflect().GetUnknown()) != 0 {
		return usage.Result{Outcome: "invalid_response"}
	}
	rejected := result.GetPartialSuccess().GetRejectedLogRecords()
	if rejected < 0 || rejected > int64(len(batch)) {
		return usage.Result{Outcome: "invalid_response"}
	}
	return usage.Result{Accepted: len(batch) - int(rejected), Rejected: int(rejected)}
}

// Only bounded vocabulary crosses the sender boundary. Never include errors,
// response messages, endpoint URLs or authentication in the outcome.
func failed(ctx context.Context, err error, outcome string) usage.Result {
	if errors.Is(ctx.Err(), context.Canceled) {
		outcome = "cancelled"
	} else if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		outcome = "timeout"
	}
	return usage.Result{Outcome: outcome}
}

type boundedBuffer struct{ data []byte }

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if len(p) > cap(b.data)-len(b.data) {
		return 0, errOversize
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func readResponse(response *http.Response) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(response.Body, maxCompressedResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxCompressedResponseBytes {
		return nil, errOversize
	}
	var reader io.Reader = bytes.NewReader(raw)
	switch response.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		z, err := gzip.NewReader(reader)
		if err != nil {
			return nil, err
		}
		defer func() { _ = z.Close() }()
		reader = z
	default:
		return nil, errRecord
	}
	decoded, err := io.ReadAll(io.LimitReader(reader, maxResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(decoded) > maxResponseBytes {
		return nil, errOversize
	}
	return decoded, nil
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
