package sentryotlp

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"
	collector "go.opentelemetry.io/proto/slim/otlp/collector/logs/v1"
	common "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logs "go.opentelemetry.io/proto/slim/otlp/logs/v1"
	"google.golang.org/protobuf/proto"
)

const fakePublicKey = "FakePublicSentryKey314159"
const fakeSecret = "DistinctiveMeasurementSecret1234"
const fakeAccount = "private-account-that-must-not-leave"

func recordFixture(t *testing.T) usage.Record {
	t.Helper()
	identity, err := usage.NewIdentity("study", "sjc", []byte(fakeSecret))
	require.NoError(t, err)
	r := identity.NewRecord("delegated", fakeAccount, "private-raw-session", 7)
	r.Sequence = 2
	r.AdoptedAt = time.Date(2026, 12, 1, 1, 2, 3, 456789123, time.FixedZone("private-zone", 3600))
	r.ObservedAt = r.AdoptedAt.Add(17 * time.Minute)
	r.RetiredAt = r.AdoptedAt.Add(16 * time.Minute)
	r.Status, r.Completeness, r.EndReason = "final", "complete_so_far", "host_disconnect"
	r.Bytes, r.PeakMinuteBytes, r.MaxGuestBytes = 10000000001, 61, 9999999999
	r.GuestCount, r.CurrentGuests, r.PeakGuests = 9, 2, 4
	r.ActiveDuration = 16*time.Minute + 999999*time.Nanosecond
	r.FirstGuestDelay, r.FirstUseDelay, r.LastGuestExitDelay = 1234567*time.Nanosecond, 999999*time.Nanosecond, 17*time.Minute
	r.HasFirstGuest, r.HasFirstUse, r.HasLastGuestExit = true, true, true
	r.EntriesLE, r.ExitsLE, r.Channels = [3]uint64{1, 2, 3}, [3]uint64{4, 5, 6}, [3]uint64{7, 8, 9}
	r.PayloadBytes = [usage.DirectionCount][usage.CategoryCount]uint64{{11, 12, 13, 14, 15}, {21, 22, 23, 24, 25}}
	return r
}

func receiver(t *testing.T, handler http.HandlerFunc) (*httptest.Server, *http.Client) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	client := server.Client()
	t.Cleanup(server.Close)
	t.Cleanup(client.CloseIdleConnections)
	return server, client
}

func newSink(t *testing.T, server *httptest.Server, client *http.Client) *Sink {
	t.Helper()
	sink, err := New(server.URL+"/api/project/otlp/v1/logs", fakePublicKey, client)
	require.NoError(t, err)
	return sink
}

func drainRequest(t *testing.T, r *http.Request) {
	t.Helper()
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		t.Errorf("read request body: %v", err)
	}
	if err := r.Body.Close(); err != nil {
		t.Errorf("close request body: %v", err)
	}
}

type receivedRequest struct {
	header           http.Header
	method, path     string
	compressed, body []byte
	err              error
}

func captureRequest(ch chan<- receivedRequest) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		got := receivedRequest{header: r.Header.Clone(), method: r.Method, path: r.URL.Path}
		defer func() { _ = r.Body.Close() }()
		got.compressed, got.err = io.ReadAll(r.Body)
		if got.err == nil {
			var z *gzip.Reader
			z, got.err = gzip.NewReader(bytes.NewReader(got.compressed))
			if got.err == nil {
				got.body, got.err = io.ReadAll(z)
				if closeErr := z.Close(); got.err == nil {
					got.err = closeErr
				}
			}
		}
		ch <- got
		w.Header().Set("Content-Type", "application/x-protobuf")
	}
}

// Removing any field, changing a type/value, or inheriting identity/trace context
// must fail this independent wire allowlist and literal value fixture.
func TestUsageOTLPFields(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
	ch := make(chan receivedRequest, 1)
	server, client := receiver(t, captureRequest(ch))
	r := recordFixture(t)
	sentAt := time.Now()
	require.NotEqual(t, r.ObservedAt, sentAt)
	result := newSink(t, server, client).Send(context.Background(), []usage.Record{r})
	require.Equal(t, 1, result.Accepted)
	got := <-ch
	require.NoError(t, got.err)
	require.Equal(t, "POST", got.method)
	require.Equal(t, "/api/project/otlp/v1/logs", got.path)
	require.Equal(t, "application/x-protobuf", got.header.Get("Content-Type"))
	require.Equal(t, "gzip", got.header.Get("Content-Encoding"))
	require.Equal(t, "sentry sentry_key="+fakePublicKey, got.header.Get("X-Sentry-Auth"))
	for _, forbidden := range []string{fakeSecret, fakeAccount, fakePublicKey, "private-raw-session", "private-zone"} {
		require.NotContains(t, string(got.body), forbidden)
	}
	var request collector.ExportLogsServiceRequest
	require.NoError(t, proto.Unmarshal(got.body, &request))
	require.Len(t, request.ResourceLogs, 1)
	resource := request.ResourceLogs[0]
	require.Empty(t, resource.Resource.GetAttributes())
	requireUsageFields(t, r, resource)
}

func requireUsageFields(t *testing.T, r usage.Record, resource *logs.ResourceLogs) {
	t.Helper()
	require.Empty(t, resource.SchemaUrl)
	require.Len(t, resource.ScopeLogs, 1)
	scope := resource.ScopeLogs[0]
	require.Nil(t, scope.Scope)
	require.Empty(t, scope.SchemaUrl)
	require.Len(t, scope.LogRecords, 1)
	log := scope.LogRecords[0]
	require.Equal(t, uint64(r.ObservedAt.UnixNano()), log.TimeUnixNano)
	require.Zero(t, log.ObservedTimeUnixNano)
	require.Equal(t, int32(9), int32(log.SeverityNumber))
	require.Equal(t, "INFO", log.SeverityText)
	require.Equal(t, "uptermd.usage.registration", log.Body.GetStringValue())
	require.Empty(t, log.TraceId)
	require.Empty(t, log.SpanId)
	require.Zero(t, log.Flags)
	require.Empty(t, log.EventName)
	expectedStrings := map[string]string{
		"deployment_scope": "study", "region": "sjc", "key_version": r.KeyVersion, "session": r.Session, "registration": r.Registration,
		"adopted_at": "2026-12-01T00:02:03.456789123Z", "observed_at": "2026-12-01T00:19:03.456789123Z", "retired_at": "2026-12-01T00:18:03.456789123Z",
		"status": "final", "completeness": "complete_so_far", "end_reason": "host_disconnect",
	}
	expectedInts := map[string]int64{
		"schema_version": 1, "sequence": 2, "generation": 7, "bytes": 10000000001, "peak_minute_bytes": 61, "max_guest_bytes": 9999999999,
		"guest_count": 9, "current_guests": 2, "peak_guests": 4, "active_duration_ms": 960000,
		"first_guest_delay_ms": 1, "first_use_delay_ms": 0, "last_guest_exit_delay_ms": 1020000,
		"entries_le_1gb": 1, "entries_le_5gb": 2, "entries_le_10gb": 3, "exits_le_1gb": 4, "exits_le_5gb": 5, "exits_le_10gb": 6,
		"channels_session": 7, "channels_direct_tcpip": 8, "channels_other": 9,
		"bytes_guest_to_host_unknown": 11, "bytes_guest_to_host_shell": 12, "bytes_guest_to_host_exec": 13, "bytes_guest_to_host_sftp": 14, "bytes_guest_to_host_forwarding": 15,
		"bytes_host_to_guest_unknown": 21, "bytes_host_to_guest_shell": 22, "bytes_host_to_guest_exec": 23, "bytes_host_to_guest_sftp": 24, "bytes_host_to_guest_forwarding": 25,
	}
	var allowedKeys, receivedKeys []string
	for k := range expectedStrings {
		allowedKeys = append(allowedKeys, k)
	}
	for k := range expectedInts {
		allowedKeys = append(allowedKeys, k)
	}
	for _, a := range log.Attributes {
		receivedKeys = append(receivedKeys, a.Key)
		if expected, ok := expectedStrings[a.Key]; ok {
			require.IsType(t, &common.AnyValue_StringValue{}, a.Value.Value)
			require.Equal(t, expected, a.Value.GetStringValue(), a.Key)
		} else {
			expected, ok := expectedInts[a.Key]
			require.True(t, ok, a.Key)
			require.IsType(t, &common.AnyValue_IntValue{}, a.Value.Value)
			require.Equal(t, expected, a.Value.GetIntValue(), a.Key)
		}
	}
	require.ElementsMatch(t, allowedKeys, receivedKeys)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Resource labels are operator-controlled. They must neither replace usage
// fields nor give ambient telemetry settings control of the destination.
func TestUsageOTLPResource(t *testing.T) {
	const endpoint = "https://collector.invalid/api/project/otlp/v1/logs"
	u, err := url.Parse(endpoint)
	require.NoError(t, err)
	jar, err := cookiejar.New(nil)
	require.NoError(t, err)
	jar.SetCookies(u, []*http.Cookie{{Name: "ambient", Value: fakeSecret}})
	for _, prefix := range []string{"OTEL_EXPORTER_OTLP_", "OTEL_EXPORTER_OTLP_LOGS_"} {
		t.Setenv(prefix+"ENDPOINT", "http://stray.invalid/other")
		t.Setenv(prefix+"INSECURE", "true")
		t.Setenv(prefix+"HEADERS", "X-Sentry-Auth=other,Authorization=wrong")
		t.Setenv(prefix+"COMPRESSION", "none")
	}
	t.Setenv("OTEL_LOGRECORD_ATTRIBUTE_COUNT_LIMIT", "1")
	t.Setenv("OTEL_LOGRECORD_ATTRIBUTE_VALUE_LENGTH_LIMIT", "2")
	ctx := trace.ContextWithSpanContext(t.Context(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: trace.TraceID{1}, SpanID: trace.SpanID{2}, TraceFlags: trace.FlagsSampled,
	}))
	for _, tc := range []struct {
		name, service, attrs string
		want                 map[string]string
	}{
		{"unset", "", "", map[string]string{}},
		{"configured", "synthetic-service", "host.name=synthetic-host,region=synthetic-resource",
			map[string]string{"service.name": "synthetic-service", "host.name": "synthetic-host", "region": "synthetic-resource"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTEL_SERVICE_NAME", tc.service)
			t.Setenv("OTEL_RESOURCE_ATTRIBUTES", tc.attrs)
			ch := make(chan receivedRequest, 1)
			client := &http.Client{Jar: jar, Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				require.Equal(t, endpoint, req.URL.String())
				w := httptest.NewRecorder()
				captureRequest(ch)(w, req)
				return w.Result(), nil
			})}
			sink, err := New(endpoint, fakePublicKey, client)
			require.NoError(t, err)
			r := recordFixture(t)
			require.Equal(t, usage.Result{Accepted: 1}, sink.Send(ctx, []usage.Record{r}))
			require.Same(t, jar, client.Jar)
			got := <-ch
			require.NoError(t, got.err)
			require.Equal(t, []string{"sentry sentry_key=" + fakePublicKey}, got.header.Values("X-Sentry-Auth"))
			require.Empty(t, got.header.Values("Authorization"))
			require.Empty(t, got.header.Values("Cookie"))
			var request collector.ExportLogsServiceRequest
			require.NoError(t, proto.Unmarshal(got.body, &request))
			require.Len(t, request.ResourceLogs, 1)
			resource := request.ResourceLogs[0]
			labels := make(map[string]string)
			for _, a := range resource.GetResource().GetAttributes() {
				labels[a.Key] = a.Value.GetStringValue()
			}
			require.Equal(t, tc.want, labels)
			requireUsageFields(t, r, resource)
		})
	}
}

func TestUsageOTLPResourceCountsTowardRequestLimit(t *testing.T) {
	// Each value fits the Windows environment limit, while the combined
	// UTF-8 labels exceed the serialized request limit.
	t.Setenv("OTEL_SERVICE_NAME", strings.Repeat("界", 24*1024))
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "large="+strings.Repeat("界", 24*1024))
	var requests int
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		requests++
		drainRequest(t, req)
		return httptest.NewRecorder().Result(), nil
	})}
	sink, err := New("https://collector.invalid/v1/logs", fakePublicKey, client)
	require.NoError(t, err)
	result := sink.Send(t.Context(), []usage.Record{recordFixture(t)})
	require.Zero(t, requests)
	require.Equal(t, usage.Result{Rejected: 1, Outcome: "oversize"}, result)
}

func TestUsageOTLPAbsentFields(t *testing.T) {
	ch := make(chan receivedRequest, 1)
	server, client := receiver(t, captureRequest(ch))
	r := recordFixture(t)
	r.Generation, r.RetiredAt, r.EndReason = 0, time.Time{}, ""
	r.HasFirstGuest, r.HasFirstUse, r.HasLastGuestExit = false, false, false
	r.Status = "checkpoint"
	require.Equal(t, 1, newSink(t, server, client).Send(context.Background(), []usage.Record{r}).Accepted)
	got := <-ch
	require.NoError(t, got.err)
	var request collector.ExportLogsServiceRequest
	require.NoError(t, proto.Unmarshal(got.body, &request))
	var keys []string
	for _, a := range request.ResourceLogs[0].ScopeLogs[0].LogRecords[0].Attributes {
		keys = append(keys, a.Key)
	}
	require.ElementsMatch(t, []string{
		"schema_version", "sequence", "deployment_scope", "region", "key_version", "session", "registration", "adopted_at", "observed_at", "status", "completeness",
		"bytes", "guest_count", "current_guests", "peak_guests", "max_guest_bytes", "peak_minute_bytes", "active_duration_ms",
		"entries_le_1gb", "entries_le_5gb", "entries_le_10gb", "exits_le_1gb", "exits_le_5gb", "exits_le_10gb", "channels_session", "channels_direct_tcpip", "channels_other",
		"bytes_guest_to_host_unknown", "bytes_guest_to_host_shell", "bytes_guest_to_host_exec", "bytes_guest_to_host_sftp", "bytes_guest_to_host_forwarding",
		"bytes_host_to_guest_unknown", "bytes_host_to_guest_shell", "bytes_host_to_guest_exec", "bytes_host_to_guest_sftp", "bytes_host_to_guest_forwarding",
	}, keys)
}

// Concatenated gzip members can exceed the wire limit even when they
// decompress to a perfectly valid empty acknowledgement.
func TestUsageOTLPCompressedResponseLimit(t *testing.T) {
	var member bytes.Buffer
	require.NoError(t, gzip.NewWriter(&member).Close())
	wire := bytes.Repeat(member.Bytes(), 65*1024/member.Len()+1)
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		drainRequest(t, req)
		w := httptest.NewRecorder()
		w.Header().Set("Content-Type", "application/x-protobuf")
		w.Header().Set("Content-Encoding", "gzip")
		_, err := w.Write(wire)
		require.NoError(t, err)
		return w.Result(), nil
	})}
	sink, err := New("https://collector.invalid/v1/logs", fakePublicKey, client)
	require.NoError(t, err)
	require.Equal(t, usage.Result{Outcome: "invalid_response"}, sink.Send(t.Context(), []usage.Record{recordFixture(t)}))
}

func TestUsageOTLPAmbiguousHeaders(t *testing.T) {
	for _, header := range []string{"Content-Type", "Content-Encoding"} {
		t.Run(header, func(t *testing.T) {
			client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
				drainRequest(t, req)
				w := httptest.NewRecorder()
				w.Header().Set("Content-Type", "application/x-protobuf")
				w.Header().Set("Content-Encoding", "identity")
				w.Header().Add(header, "unexpected")
				return w.Result(), nil
			})}
			sink, err := New("https://collector.invalid/v1/logs", fakePublicKey, client)
			require.NoError(t, err)
			require.Equal(t, usage.Result{Outcome: "invalid_response"}, sink.Send(t.Context(), []usage.Record{recordFixture(t)}))
		})
	}
}

func TestUsageOTLPResponse(t *testing.T) {
	partial := func(rejected int64, message string) []byte {
		b, err := proto.Marshal(&collector.ExportLogsServiceResponse{PartialSuccess: &collector.ExportLogsPartialSuccess{RejectedLogRecords: rejected, ErrorMessage: message}})
		require.NoError(t, err)
		return b
	}
	cases := []struct {
		name                         string
		status                       int
		body                         []byte
		encoding, contentType, retry string
		want                         usage.Result
	}{
		{name: "empty success", status: 200, want: usage.Result{Accepted: 3}},
		{name: "gzip empty success", status: 200, encoding: "gzip", want: usage.Result{Accepted: 3}},
		{name: "partial rejection", status: 200, body: partial(1, fakeSecret), want: usage.Result{Outcome: "invalid_response"}},
		{name: "all rejected", status: 200, body: partial(3, fakeAccount), want: usage.Result{Outcome: "invalid_response"}},
		{name: "warning", status: 200, body: partial(0, fakeSecret), want: usage.Result{Outcome: "invalid_response"}},
		{name: "negative count", status: 200, body: partial(-1, ""), want: usage.Result{Outcome: "invalid_response"}},
		{name: "impossible count", status: 200, body: partial(4, ""), want: usage.Result{Outcome: "invalid_response"}},
		{name: "overflow count", status: 200, body: partial(math.MaxInt64, ""), want: usage.Result{Outcome: "invalid_response"}},
		{name: "malformed", status: 200, body: []byte("not protobuf " + fakeSecret), want: usage.Result{Outcome: "invalid_response"}},
		{name: "unknown only", status: 200, body: []byte{0x10, 1}, want: usage.Result{Outcome: "invalid_response"}},
		{name: "unknown nested only", status: 200, body: []byte{0x0a, 2, 0x18, 1}, want: usage.Result{Outcome: "invalid_response"}},
		{name: "oversized", status: 200, body: partial(0, strings.Repeat("x", 65536)), want: usage.Result{Outcome: "invalid_response"}},
		{name: "exact decoded limit", status: 200, body: partial(0, strings.Repeat("x", 65528)), want: usage.Result{Outcome: "invalid_response"}},
		{name: "gzip partial", status: 200, body: partial(1, ""), encoding: "gzip", want: usage.Result{Outcome: "invalid_response"}},
		{name: "gzip oversized decoded", status: 200, body: partial(0, strings.Repeat("x", 65536)), encoding: "gzip", want: usage.Result{Outcome: "invalid_response"}},
		{name: "gzip invalid", status: 200, body: []byte("not gzip"), encoding: "broken-gzip", want: usage.Result{Outcome: "invalid_response"}},
		{name: "unknown encoding", status: 200, encoding: "br", want: usage.Result{Outcome: "invalid_response"}},
		{name: "wrong content type", status: 200, contentType: "text/html", want: usage.Result{Outcome: "invalid_response"}},
		{name: "throttled", status: 429, body: []byte(fakeSecret), retry: "30", want: usage.Result{Outcome: "throttled", RetryAfter: 30 * time.Second}},
		{name: "unavailable", status: 503, retry: "86400", want: usage.Result{Outcome: "throttled", RetryAfter: 24 * time.Hour}},
		{name: "missing retry", status: 429, want: usage.Result{Outcome: "throttled", RetryAfter: time.Second}},
		{name: "invalid retry", status: 503, retry: "garbage", want: usage.Result{Outcome: "throttled", RetryAfter: time.Second}},
		{name: "negative retry", status: 429, retry: "-3", want: usage.Result{Outcome: "throttled", RetryAfter: time.Second}},
		{name: "overflow retry", status: 429, retry: "99999999999999999999", want: usage.Result{Outcome: "throttled", RetryAfter: time.Second}},
		{name: "bad request", status: 400, body: []byte(fakeAccount), want: usage.Result{Outcome: "client_error"}},
		{name: "unauthorized", status: 401, body: []byte(fakeSecret), want: usage.Result{Outcome: "unauthorized"}},
		{name: "forbidden", status: 403, retry: "30", want: usage.Result{Outcome: "unauthorized"}},
		{name: "other client error", status: 499, want: usage.Result{Outcome: "client_error"}},
		{name: "internal error", status: 500, retry: "30", want: usage.Result{Outcome: "server_error"}},
		{name: "other server error", status: 599, body: []byte(fakeAccount), want: usage.Result{Outcome: "server_error"}},
		{name: "unknown status", status: 600, want: usage.Result{Outcome: "unknown"}},
		{name: "no content", status: 204, want: usage.Result{Outcome: "unknown"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			server, client := receiver(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				drainRequest(t, r)
				contentType := tc.contentType
				if contentType == "" {
					contentType = "application/x-protobuf"
				}
				w.Header().Set("Content-Type", contentType)
				encoding := tc.encoding
				if encoding == "broken-gzip" {
					encoding = "gzip"
				}
				if encoding != "" {
					w.Header().Set("Content-Encoding", encoding)
				}
				w.Header().Set("Retry-After", tc.retry)
				w.WriteHeader(tc.status)
				if tc.encoding == "gzip" {
					z := gzip.NewWriter(w)
					if _, err := z.Write(tc.body); err != nil {
						t.Errorf("write gzip response: %v", err)
					}
					if err := z.Close(); err != nil {
						t.Errorf("finish gzip response: %v", err)
					}
				} else {
					if _, err := w.Write(tc.body); err != nil {
						t.Errorf("write response: %v", err)
					}
				}
			})
			r := recordFixture(t)
			result := newSink(t, server, client).Send(context.Background(), []usage.Record{r, r, r})
			require.Equal(t, tc.want, result)
			require.Equal(t, int32(1), requests.Load())
			require.NotContains(t, fmt.Sprint(result), fakeSecret)
			require.NotContains(t, fmt.Sprint(result), fakeAccount)
		})
	}
}

// A hidden SDK retry or sleep would delay the next batch beyond Retry-After.
// Exercise the real queue with one full batch and a trailing final.
func TestUsageOTLPThrottleAcrossBatches(t *testing.T) {
	for _, status := range []int{429, 503} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				var attempts []time.Duration
				client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					attempts = append(attempts, time.Since(start))
					drainRequest(t, req)
					w := httptest.NewRecorder()
					w.Header().Set("Content-Type", "application/x-protobuf")
					if len(attempts) == 1 {
						w.Header().Set("Retry-After", "3")
						w.WriteHeader(status)
					}
					return w.Result(), nil
				})}
				sink, err := New("https://collector.invalid/v1/logs", fakePublicKey, client)
				require.NoError(t, err)
				exporter := usage.NewExporter(sink, nil)
				r := recordFixture(t)
				for range 33 {
					require.True(t, exporter.Offer(r))
				}
				exporter.Seal()
				exporter.Close(t.Context())
				require.Equal(t, []time.Duration{0, 3 * time.Second}, attempts)
			})
		})
	}
}

func TestUsageOTLPRedirect(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			var targetRequests, sourceRequests atomic.Int32
			target, _ := receiver(t, func(w http.ResponseWriter, r *http.Request) { targetRequests.Add(1) })
			var location string
			source, client := receiver(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					targetRequests.Add(1)
					return
				}
				sourceRequests.Add(1)
				drainRequest(t, r)
				http.Redirect(w, r, location, status)
			})
			for _, destination := range []string{target.URL, source.URL + "/redirected"} {
				location = destination
				result := newSink(t, source, client).Send(context.Background(), []usage.Record{recordFixture(t)})
				require.Equal(t, usage.Result{Outcome: "unknown"}, result)
			}
			require.Equal(t, int32(2), sourceRequests.Load())
			require.Zero(t, targetRequests.Load())
			require.Nil(t, client.CheckRedirect)
		})
	}
}

func TestUsageOTLPConfig(t *testing.T) {
	for _, endpoint := range []string{"http://example.test/logs", "https:///logs", "https:opaque", "https://user:password@example.test/logs", "https://example.test/logs?token=private", "https://example.test/logs?", "https://example.test/logs#private", "https://example.test/logs#", "https://example.test:bad/logs", ""} {
		t.Run(endpoint, func(t *testing.T) {
			sink, err := New(endpoint, fakePublicKey, nil)
			require.Error(t, err)
			require.Nil(t, sink)
			require.Equal(t, "invalid usage endpoint", err.Error())
		})
	}
	for _, key := range []string{"", "has space", "line\r\ninjection", "key=value", "key,other", "nonasciié", strings.Repeat("a", 129)} {
		t.Run(fmt.Sprintf("key %q", key), func(t *testing.T) {
			sink, err := New("https://example.test/logs", key, nil)
			require.EqualError(t, err, "invalid usage public key")
			require.Nil(t, sink)
		})
	}
	sink, err := New("https://example.test/api/project/otlp/v1/logs", fakePublicKey, nil)
	require.NoError(t, err)
	require.NotNil(t, sink)
}

func TestUsageOTLPBounds(t *testing.T) {
	var requests atomic.Int32
	server, client := receiver(t, func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		drainRequest(t, r)
		w.Header().Set("Content-Type", "application/x-protobuf")
	})
	sink := newSink(t, server, client)
	r := recordFixture(t)
	require.Equal(t, usage.Result{Rejected: 33, Outcome: "oversize"}, sink.Send(context.Background(), make([]usage.Record, 33)))
	huge := r
	huge.DeploymentScope = strings.Repeat("x", 128*1024)
	require.Equal(t, usage.Result{Rejected: 1, Outcome: "oversize"}, sink.Send(context.Background(), []usage.Record{huge}))
	for _, mutate := range []func(*usage.Record){
		func(r *usage.Record) { r.Bytes = math.MaxUint64 }, func(r *usage.Record) { r.Generation = math.MaxUint64 },
		func(r *usage.Record) { r.PayloadBytes[1][4] = math.MaxUint64 }, func(r *usage.Record) { r.EntriesLE[2] = math.MaxUint64 },
		func(r *usage.Record) { r.Channels[2] = math.MaxUint64 }, func(r *usage.Record) { r.ActiveDuration = -1 },
		func(r *usage.Record) { r.FirstGuestDelay = -1 }, func(r *usage.Record) { r.ObservedAt = time.Date(2500, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		invalid := r
		mutate(&invalid)
		result := sink.Send(context.Background(), []usage.Record{invalid})
		require.Zero(t, result.Accepted)
		require.Equal(t, "unknown", result.Outcome)
	}
	require.Zero(t, requests.Load())
	require.Equal(t, usage.Result{}, sink.Send(context.Background(), nil))
	require.Zero(t, requests.Load())
}

func TestUsageOTLPWorstCaseBatch(t *testing.T) {
	t.Setenv("OTEL_SERVICE_NAME", "")
	t.Setenv("OTEL_RESOURCE_ATTRIBUTES", "")
	ch := make(chan receivedRequest, 1)
	server, client := receiver(t, captureRequest(ch))
	r := recordFixture(t)
	r.DeploymentScope, r.Region = strings.Repeat("a", 64), strings.Repeat("z", 64)
	r.KeyVersion, r.Session, r.Registration = strings.Repeat("b", 32), strings.Repeat("c", 32), strings.Repeat("d", 32)
	r.Status, r.Completeness, r.EndReason = "checkpoint", "complete_so_far", "host_disconnect"
	r.SchemaVersion, r.Sequence, r.Generation = math.MaxInt64, math.MaxInt64, math.MaxInt64
	r.Bytes, r.GuestCount, r.CurrentGuests, r.PeakGuests, r.MaxGuestBytes, r.PeakMinuteBytes = math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64
	for i := range r.PayloadBytes {
		for j := range r.PayloadBytes[i] {
			r.PayloadBytes[i][j] = math.MaxInt64
		}
	}
	r.Channels, r.EntriesLE, r.ExitsLE = [3]uint64{math.MaxInt64, math.MaxInt64, math.MaxInt64}, [3]uint64{math.MaxInt64, math.MaxInt64, math.MaxInt64}, [3]uint64{math.MaxInt64, math.MaxInt64, math.MaxInt64}
	r.ActiveDuration, r.FirstGuestDelay, r.FirstUseDelay, r.LastGuestExitDelay = math.MaxInt64, math.MaxInt64, math.MaxInt64, math.MaxInt64
	r.AdoptedAt, r.ObservedAt, r.RetiredAt = time.Unix(0, math.MaxInt64), time.Unix(0, math.MaxInt64), time.Unix(0, math.MaxInt64)
	batch := make([]usage.Record, 32)
	for i := range batch {
		batch[i] = r
	}
	require.Equal(t, 32, newSink(t, server, client).Send(context.Background(), batch).Accepted)
	got := <-ch
	require.NoError(t, got.err)
	require.LessOrEqual(t, len(got.body), 128*1024)
	require.LessOrEqual(t, len(got.compressed), 129*1024)
	var request collector.ExportLogsServiceRequest
	require.NoError(t, proto.Unmarshal(got.body, &request))
	require.Len(t, request.ResourceLogs[0].ScopeLogs[0].LogRecords, 32)
	t.Logf("largest valid 32-record batch: protobuf=%d gzip=%d bytes", len(got.body), len(got.compressed))
}

func TestUsageOTLPCancellation(t *testing.T) {
	for _, phase := range []string{"headers", "body"} {
		t.Run(phase, func(t *testing.T) {
			arrived := make(chan struct{})
			exited := make(chan struct{})
			server, client := receiver(t, func(w http.ResponseWriter, r *http.Request) {
				defer close(exited)
				drainRequest(t, r)
				if phase == "body" {
					w.Header().Set("Content-Type", "application/x-protobuf")
					w.WriteHeader(200)
					w.(http.Flusher).Flush()
				}
				close(arrived)
				<-r.Context().Done()
			})
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan usage.Result, 1)
			sink := newSink(t, server, client)
			r := recordFixture(t)
			go func() { done <- sink.Send(ctx, []usage.Record{r}) }()
			select {
			case <-arrived:
			case <-time.After(time.Second):
				t.Fatal("request did not arrive")
			}
			cancel()
			select {
			case result := <-done:
				require.Equal(t, usage.Result{Outcome: "cancelled"}, result)
			case <-time.After(time.Second):
				t.Fatal("request ignored cancellation")
			}
			select {
			case <-exited:
			case <-time.After(time.Second):
				t.Fatal("receiver context not cancelled")
			}
		})
	}
}

// A transport can deliver the headers, then report a clean EOF after the
// request is cancelled. An empty protobuf normally acknowledges the full batch.
type cancelOnEOFTransport struct {
	cancel context.CancelFunc
}

func (tr cancelOnEOFTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_ = req.Body.Close()
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/x-protobuf"}},
		Body:       io.NopCloser(tr),
	}, nil
}

func (tr cancelOnEOFTransport) Read([]byte) (int, error) {
	tr.cancel()
	return 0, io.EOF
}

func TestUsageOTLPCancellationOnCleanEOF(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	client := &http.Client{Transport: cancelOnEOFTransport{cancel: cancel}}
	sink, err := New("https://collector.invalid/v1/logs", fakePublicKey, client)
	require.NoError(t, err)
	got := sink.Send(ctx, []usage.Record{recordFixture(t)})
	require.Equal(t, usage.Result{Outcome: "cancelled"}, got)
}

func TestUsageOTLPTimeoutAndTransport(t *testing.T) {
	server, client := receiver(t, func(w http.ResponseWriter, r *http.Request) {
		drainRequest(t, r)
		<-r.Context().Done()
	})
	sink := newSink(t, server, client)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	require.Equal(t, usage.Result{Outcome: "timeout"}, sink.Send(ctx, []usage.Record{recordFixture(t)}))
	server.Close()
	require.Equal(t, usage.Result{Outcome: "transport_error"}, sink.Send(context.Background(), []usage.Record{recordFixture(t)}))
}

func TestUsageOTLPRetryDate(t *testing.T) {
	until := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	server, client := receiver(t, func(w http.ResponseWriter, r *http.Request) {
		drainRequest(t, r)
		w.Header().Set("Retry-After", until.Format(http.TimeFormat))
		w.WriteHeader(503)
	})
	result := newSink(t, server, client).Send(context.Background(), []usage.Record{recordFixture(t)})
	require.Equal(t, "throttled", result.Outcome)
	require.Zero(t, result.Accepted)
	require.Zero(t, result.Rejected)
	require.InDelta(t, 60*time.Second, result.RetryAfter, float64(2*time.Second))
}
