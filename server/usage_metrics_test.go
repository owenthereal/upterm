package server

import (
	"strings"
	"testing"

	"github.com/go-kit/kit/metrics/provider"
	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
)

func TestUsageMetricsCompatibility(t *testing.T) {
	for _, external := range []bool{false, true} {
		name := "prometheus"
		if external {
			name = "external"
		}
		t.Run(name, func(t *testing.T) {
			p, reg := newTestMetrics(t)
			var metricProvider provider.Provider = p
			if external {
				defaultRegisterer := prometheus.DefaultRegisterer
				prometheus.DefaultRegisterer = reg
				t.Cleanup(func() { prometheus.DefaultRegisterer = defaultRegisterer })
				metricProvider = provider.NewPrometheusProvider("test", "server")
			}

			old := newSSHRoutingInstruments(metricProvider)
			old.connections.Add(1)
			old.activeConnections.Add(1)
			old.connectionDuration.Observe(1.5)
			oldFamiliesBefore := gatherRoutingFamilies(t, reg)
			m := newUsageMetrics(metricProvider)

			t.Run("active", func(t *testing.T) {
				ssh := m.activeConnections.With("leg", "ssh", "boundary", "unresolved")
				ws := m.activeConnections.With("leg", "websocket", "boundary", "public")
				ssh.Add(1)
				ws.Add(1)
				active := func() float64 {
					if external {
						v, _ := gatherValue(t, reg, "test_server_usage_connections_active", nil)
						return v
					}
					sshValue, _ := gatherValue(t, reg, "test_server_usage_connections_active", map[string]string{"leg": "ssh", "boundary": "unresolved"})
					wsValue, _ := gatherValue(t, reg, "test_server_usage_connections_active", map[string]string{"leg": "websocket", "boundary": "public"})
					return sshValue + wsValue
				}
				combinedActive := active()
				require.Equal(t, 2.0, combinedActive) // two label values on fallback
				ssh.Add(-1)
				ws.Add(-1)
				afterBothClose := active()
				require.Equal(t, 0.0, afterBothClose)
			})

			t.Run("auth_buckets", func(t *testing.T) {
				m.authSeconds.With("leg", "ssh").Observe(0.5)
				m.authSeconds.With("leg", "ssh").Observe(2)
				family := gatherUsageFamily(t, reg, "test_server_usage_auth_seconds")
				require.Len(t, family.GetMetric(), 1)
				metric := family.GetMetric()[0]
				observedHistogramCount := metric.GetHistogram().GetSampleCount()
				if metric.GetSummary() != nil {
					observedHistogramCount = metric.GetSummary().GetSampleCount()
				}
				require.Equal(t, uint64(2), observedHistogramCount)
				if external {
					require.Empty(t, metric.GetLabel())
					require.NotNil(t, metric.GetSummary())
					return
				}
				var countAtOneSecond uint64
				var bounds []float64
				for _, bucket := range metric.GetHistogram().GetBucket() {
					bounds = append(bounds, bucket.GetUpperBound())
					if bucket.GetUpperBound() == 1 {
						countAtOneSecond = bucket.GetCumulativeCount()
					}
				}
				require.Equal(t, uint64(1), countAtOneSecond) // 0.5 s and 2 s
				require.Equal(t, []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30}, bounds)
				require.Len(t, metric.GetLabel(), 1)
				require.Equal(t, "leg", metric.GetLabel()[0].GetName())
				require.Equal(t, "ssh", metric.GetLabel()[0].GetValue())
			})

			oldFamiliesAfter := gatherRoutingFamilies(t, reg)
			require.Equal(t, oldFamiliesBefore, oldFamiliesAfter)
		})
	}

	for _, tc := range []struct {
		name string
		p    provider.Provider
	}{
		{name: "discard", p: provider.NewDiscardProvider()},
		{name: "nil"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.NotPanics(t, func() {
				m := newUsageMetrics(tc.p)
				m.connections.With("leg", "ssh", "boundary", "unresolved").Add(1)
				m.activeConnections.With("leg", "ssh", "boundary", "unresolved").Add(1)
				m.activeConnections.With("leg", "ssh", "boundary", "unresolved").Add(-1)
				m.connectionEnds.With("leg", "ssh", "boundary", "unresolved", "stage", "handshake", "reason", "eof").Add(1)
				m.transportBytes.With("leg", "ssh", "boundary", "unresolved", "direction", "read").Add(7)
				m.authSeconds.With("leg", "ssh").Observe(0.5)
				m.connectionSeconds.With("leg", "ssh").Observe(2)
			})
		})
	}
}

func TestUsageMetricsFamilies(t *testing.T) {
	p, reg := newTestMetrics(t)
	m := newUsageMetrics(p)
	// Reusing the instruments across listener legs must not register collectors
	// again or mix the label values of their samples.
	for _, leg := range []string{"ssh", "websocket"} {
		m.connections.With("leg", leg, "boundary", "public").Add(1)
		m.activeConnections.With("leg", leg, "boundary", "public").Add(1)
		m.connectionEnds.With("leg", leg, "boundary", "public", "stage", "forward", "reason", "normal").Add(1)
		m.transportBytes.With("leg", leg, "boundary", "public", "direction", "write").Add(7)
		m.authSeconds.With("leg", leg).Observe(0.5)
		m.connectionSeconds.With("leg", leg).Observe(2)
	}
	families, err := reg.Gather()
	require.NoError(t, err)
	require.Len(t, families, 6)
	for _, tc := range []struct {
		name   string
		labels map[string]string
		value  float64
	}{
		{"connections_total", map[string]string{"leg": "ssh", "boundary": "public"}, 1},
		{"connections_active", map[string]string{"leg": "ssh", "boundary": "public"}, 1},
		{"connection_ends_total", map[string]string{"leg": "ssh", "boundary": "public", "stage": "forward", "reason": "normal"}, 1},
		{"transport_bytes_total", map[string]string{"leg": "ssh", "boundary": "public", "direction": "write"}, 7},
	} {
		value, ok := gatherValue(t, reg, "test_server_usage_"+tc.name, tc.labels)
		require.True(t, ok, tc.name)
		require.Equal(t, tc.value, value, tc.name)
	}
	lifetimes := gatherUsageFamily(t, reg, "test_server_usage_connection_seconds")
	require.Len(t, lifetimes.GetMetric(), 2)
	for _, metric := range lifetimes.GetMetric() {
		require.Len(t, metric.GetLabel(), 1)
		require.Equal(t, "leg", metric.GetLabel()[0].GetName())
		require.Equal(t, uint64(1), metric.GetHistogram().GetSampleCount())
		var bounds []float64
		for _, bucket := range metric.GetHistogram().GetBucket() {
			bounds = append(bounds, bucket.GetUpperBound())
		}
		require.Equal(t, []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400}, bounds)
	}
}

func gatherRoutingFamilies(t *testing.T, reg *prometheus.Registry) []*dto.MetricFamily {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	var routing []*dto.MetricFamily
	for _, family := range families {
		if strings.HasPrefix(family.GetName(), "test_server_routing_") {
			routing = append(routing, family)
		}
	}
	return routing
}

func gatherUsageFamily(t *testing.T, reg *prometheus.Registry, name string) *dto.MetricFamily {
	t.Helper()
	families, err := reg.Gather()
	require.NoError(t, err)
	for _, family := range families {
		if family.GetName() == name {
			return family
		}
	}
	t.Fatalf("metric family %s not gathered", name)
	return nil
}
