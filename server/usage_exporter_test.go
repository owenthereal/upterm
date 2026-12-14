package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-kit/kit/metrics/provider"
	"github.com/owenthereal/upterm/internal/usage"
	"github.com/owenthereal/upterm/internal/usage/sentryotlp"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
)

// Catches missing export observer metrics, unbounded labels, and unsupported
// With calls on the existing external-provider fallback.
func TestUsageExporterMetrics(t *testing.T) {
	for _, external := range []bool{false, true} {
		name := "prometheus"
		if external {
			name = "external"
		}
		t.Run(name, func(t *testing.T) {
			p, reg := newTestMetrics(t)
			var metricProvider provider.Provider = p
			if external {
				previous := prometheus.DefaultRegisterer
				prometheus.DefaultRegisterer = reg
				t.Cleanup(func() { prometheus.DefaultRegisterer = previous })
				metricProvider = provider.NewPrometheusProvider("test", "server")
			}
			var observer usage.Observer = newUsageMetrics(metricProvider)
			observer.Records("final", "enqueued", 3)
			observer.Records("final", "acknowledged", 2)
			observer.Records("final", "rejected", 1)
			observer.Records("final", "rejected_throttled", 4)
			observer.Records("private-status", "private-error", 1)
			observer.Depth(3, 2400)
			labels := map[string]string{"status": "final", "outcome": "acknowledged"}
			expected := 2.0
			if external {
				labels = nil
				expected = 11
			}
			count, ok := gatherValue(t, reg, "test_server_usage_export_records_total", labels)
			require.True(t, ok)
			require.Equal(t, expected, count)
			depth, ok := gatherValue(t, reg, "test_server_usage_export_queue_records", nil)
			require.True(t, ok)
			require.Equal(t, 3.0, depth)
			bytes, ok := gatherValue(t, reg, "test_server_usage_export_queue_bytes", nil)
			require.True(t, ok)
			require.Equal(t, 2400.0, bytes)
			if !external {
				throttled, found := gatherValue(t, reg, "test_server_usage_export_records_total", map[string]string{"status": "final", "outcome": "rejected_throttled"})
				require.True(t, found)
				require.Equal(t, 4.0, throttled)
				count, ok = gatherValue(t, reg, "test_server_usage_export_records_total", map[string]string{"status": "invalid", "outcome": "unknown"})
				require.True(t, ok)
				require.Equal(t, 1.0, count)
			}
			observer.Depth(0, 0)
			bytes, _ = gatherValue(t, reg, "test_server_usage_export_queue_bytes", nil)
			require.Zero(t, bytes)
		})
	}
}

// A failed batch must reach Prometheus with its bounded HTTP outcome once
// per record, without also claiming acknowledgment or rejection.
func TestUsageExporterHTTPOutcomes(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{401, "unauthorized"},
		{404, "client_error"},
		{502, "server_error"},
		{204, "unknown"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
			}))
			defer receiver.Close()
			sink, err := sentryotlp.New(receiver.URL, "fixture", receiver.Client())
			require.NoError(t, err)
			p, reg := newTestMetrics(t)
			exporter := usage.NewExporter(sink, newUsageMetrics(p))
			now := time.Now()
			for range 2 {
				require.True(t, exporter.Offer(usage.Record{
					Status: "final", Completeness: "incomplete", EndReason: "shutdown",
					AdoptedAt: now, ObservedAt: now,
				}))
			}
			exporter.Seal()
			exporter.Close(t.Context())
			require.Equal(t, 2.0, usageValue(t, reg, "export_records_total", map[string]string{"status": "final", "outcome": tc.want}))
			require.Equal(t, 2.0, usageValue(t, reg, "export_records_total", map[string]string{"outcome": "enqueued"}))
			require.Equal(t, 4.0, usageValue(t, reg, "export_records_total", nil))
		})
	}
}
