package server

import (
	"strings"
	"testing"
	"time"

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
			for _, family := range oldFamiliesBefore {
				require.Equal(t, strings.TrimPrefix(family.GetName(), "test_server_"), family.GetHelp())
			}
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
		require.Equal(t, []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400, 604800, 2592000}, bounds)
	}
}

func TestUsageMetricsHelp(t *testing.T) {
	p, reg := newTestMetrics(t)
	m := newUsageMetrics(p)
	m.connections.With("leg", "ssh", "boundary", "public").Add(1)
	m.activeConnections.With("leg", "ssh", "boundary", "public").Add(1)
	m.connectionEnds.With("leg", "ssh", "boundary", "public", "stage", "forward", "reason", "normal").Add(1)
	m.transportBytes.With("leg", "ssh", "boundary", "public", "direction", "write").Add(1)
	m.authSeconds.With("leg", "ssh").Observe(1)
	m.connectionSeconds.With("leg", "ssh").Observe(1)
	m.registrations.With("event", "adopted").Add(1)
	m.currentRegistrations.With("state", "active").Add(1)
	m.guests.With("ingress", "ssh").Add(1)
	m.activeGuests.With("ingress", "ssh").Add(1)
	m.guestSeconds.With("ingress", "ssh").Observe(1)
	m.registrationSeconds.Observe(1)
	m.firstGuestSeconds.Observe(1)
	m.payloadBytes.With("direction", "host_to_guest", "category", "shell", "ingress", "ssh").Add(1)
	m.channels.With("type", "session").Add(1)
	m.lateBytes.Add(1)
	m.unresolvedGuests.Add(1)
	m.unresolvedBytes.Add(1)
	m.summaryDue.With("status", "final").Add(1)
	m.checkpointSkipped.Add(1)
	m.incomplete.Add(1)
	m.configuration.With("state", "enabled").Set(1)
	m.Records("final", "enqueued", 1)
	m.Depth(1, 1024)

	want := map[string][]string{
		"connections_total":        {"accepted SSH connections", "WebSocket upgrade attempts"},
		"connections_active":       {"in-flight", "initial boundary"},
		"connection_ends_total":    {"last observed stage", "reason"},
		"transport_bytes_total":    {"SSH stream bytes read and written", "can overlap across legs and with guest payload"},
		"auth_seconds":             {"seconds", "successful SSH authentication"},
		"connection_seconds":       {"seconds", "from acceptance or upgrade attempt until completion"},
		"registrations_total":      {"local registration", "adopted", "retired", "ended"},
		"registrations":            {"current local registrations", "active or draining"},
		"guests_total":             {"guest connections enrolled in local registration accounting"},
		"guests_active":            {"enrolled guest connections still forwarding"},
		"guest_seconds":            {"seconds", "from enrollment until exit"},
		"registration_seconds":     {"seconds", "from adoption to retirement or accounting cutoff"},
		"first_guest_seconds":      {"seconds", "from adoption to the first enrolled guest"},
		"payload_bytes_total":      {"guest channel payload bytes successfully written", "including stderr", "can overlap with transport bytes"},
		"channels_total":           {"accepted guest channels", "opening type"},
		"late_bytes_total":         {"guest channel payload bytes successfully written after accounting cutoff", "excluded from counted guest payload"},
		"unresolved_guests_total":  {"guest connections without a proven local registration"},
		"unresolved_bytes_total":   {"guest channel payload bytes successfully written without proven registration ownership", "excluded from counted guest payload"},
		"summary_due_total":        {"checkpoint and final summaries offered to the exporter"},
		"checkpoint_skipped_total": {"checkpoint ticks skipped", "new payload bytes"},
		"incomplete_total":         {"summaries offered with incomplete accounting"},
		"configuration":            {"summary reporting configuration", "1 for the current state"},
		"export_records_total":     {"summary export events", "including intermediate enqueue events"},
		"export_queue_records":     {"summary records currently queued for export", "excluding in-flight records"},
		"export_queue_bytes":       {"estimated bytes occupied by queued summary records", "excluding in-flight records"},
	}

	families, err := reg.Gather()
	require.NoError(t, err)
	require.Len(t, families, len(want))
	for _, family := range families {
		name := strings.TrimPrefix(family.GetName(), "test_server_usage_")
		t.Run(name, func(t *testing.T) {
			require.Contains(t, want, name)
			for _, phrase := range want[name] {
				require.Contains(t, family.GetHelp(), phrase)
			}
		})
	}
}

func TestUsageMetricsLifetimeBuckets(t *testing.T) {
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
			m := newUsageMetrics(metricProvider)
			now := time.Unix(1700000000, 0)
			const day = 24 * time.Hour
			for _, duration := range []time.Duration{2 * day, 7 * day, 30 * day, 31 * day} {
				m.beginLeg("ssh", "public", now).finish("normal", now.Add(duration))
				r := newRegistrationUsage(m, now)
				guestStart := now.Add(time.Minute)
				g := r.reserve().begin(Ingress_INGRESS_SSH, guestStart)
				r.retire("host_disconnect", now.Add(duration))
				g.exit(guestStart.Add(duration))
			}

			lifetimeBounds := []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400, 604800, 2592000}
			lifetimeCounts := []uint64{0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3}
			for _, tc := range []struct {
				name, label, labelValue string
				bounds                  []float64
				counts                  []uint64
				sum                     float64
			}{
				{"connection_seconds", "leg", "ssh", lifetimeBounds, lifetimeCounts, 6048000},
				{"guest_seconds", "ingress", "ssh", lifetimeBounds, lifetimeCounts, 6048000},
				{"registration_seconds", "", "", lifetimeBounds, lifetimeCounts, 6048000},
				{"first_guest_seconds", "", "", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400}, []uint64{0, 0, 0, 4, 4, 4, 4, 4, 4}, 240},
			} {
				t.Run(tc.name, func(t *testing.T) {
					family := gatherUsageFamily(t, reg, "test_server_usage_"+tc.name)
					require.Len(t, family.GetMetric(), 1)
					m := family.GetMetric()[0]
					if external {
						require.Empty(t, m.GetLabel())
						require.Equal(t, "usage_"+tc.name, family.GetHelp())
						require.Equal(t, dto.MetricType_SUMMARY, family.GetType())
						require.Equal(t, uint64(4), m.GetSummary().GetSampleCount())
						require.Equal(t, tc.sum, m.GetSummary().GetSampleSum())
						return
					}
					if tc.label == "" {
						require.Empty(t, m.GetLabel())
					} else {
						require.Len(t, m.GetLabel(), 1)
						require.Equal(t, tc.label, m.GetLabel()[0].GetName())
						require.Equal(t, tc.labelValue, m.GetLabel()[0].GetValue())
					}
					require.Equal(t, dto.MetricType_HISTOGRAM, family.GetType())
					histogram := m.GetHistogram()
					require.Equal(t, uint64(4), histogram.GetSampleCount())
					require.Equal(t, tc.sum, histogram.GetSampleSum())
					var bounds []float64
					var counts []uint64
					for _, bucket := range histogram.GetBucket() {
						bounds = append(bounds, bucket.GetUpperBound())
						counts = append(counts, bucket.GetCumulativeCount())
					}
					require.Equal(t, tc.bounds, bounds)
					require.Equal(t, tc.counts, counts)
				})
			}
		})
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
