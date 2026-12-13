package server

import (
	"github.com/go-kit/kit/metrics/provider"
	"github.com/owenthereal/upterm/internal/usage"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/require"
	"testing"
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
