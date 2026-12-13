package server

import (
	"github.com/go-kit/kit/metrics"
	"github.com/go-kit/kit/metrics/provider"
)

// usageMetrics is constructed once per server run and shared by its listeners.
// Labels are bounded connection properties; durations have only the leg label.
type usageMetrics struct {
	connections       metrics.Counter
	activeConnections metrics.Gauge
	connectionEnds    metrics.Counter
	transportBytes    metrics.Counter
	authSeconds       metrics.Histogram
	connectionSeconds metrics.Histogram
}

func newUsageMetrics(p provider.Provider) *usageMetrics {
	if p == nil {
		p = provider.NewDiscardProvider()
	}
	return &usageMetrics{
		connections:       newLabeledCounter(p, "usage_connections_total", "leg", "boundary"),
		activeConnections: newLabeledGauge(p, "usage_connections_active", "leg", "boundary"),
		connectionEnds:    newLabeledCounter(p, "usage_connection_ends_total", "leg", "boundary", "stage", "reason"),
		transportBytes:    newLabeledCounter(p, "usage_transport_bytes_total", "leg", "boundary", "direction"),
		authSeconds:       newBucketHistogram(p, "usage_auth_seconds", []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30}, "leg"),
		connectionSeconds: newBucketHistogram(p, "usage_connection_seconds", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400}, "leg"),
	}
}
