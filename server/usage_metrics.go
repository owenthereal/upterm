package server

import (
	"github.com/go-kit/kit/metrics"
	"github.com/go-kit/kit/metrics/provider"
)

// usageMetrics is constructed once per server run and shared by its listeners.
// Labels are bounded properties; durations have at most one label dimension.
type usageMetrics struct {
	connections       metrics.Counter
	activeConnections metrics.Gauge
	connectionEnds    metrics.Counter
	transportBytes    metrics.Counter
	authSeconds       metrics.Histogram
	connectionSeconds metrics.Histogram

	registrations        metrics.Counter
	currentRegistrations metrics.Gauge
	guests               metrics.Counter
	activeGuests         metrics.Gauge
	guestSeconds         metrics.Histogram
	registrationSeconds  metrics.Histogram
	firstGuestSeconds    metrics.Histogram
	payloadBytes         metrics.Counter
	channels             metrics.Counter
	lateBytes            metrics.Counter
	unresolvedGuests     metrics.Counter
	unresolvedBytes      metrics.Counter
	summaryDue           metrics.Counter
	checkpointSkipped    metrics.Counter
	incomplete           metrics.Counter
	configuration        metrics.Gauge
	exportRecords        metrics.Counter
	exportQueueRecords   metrics.Gauge
	exportQueueBytes     metrics.Gauge
}

func newUsageMetrics(p provider.Provider) *usageMetrics {
	if p == nil {
		p = provider.NewDiscardProvider()
	}
	return &usageMetrics{
		connections:          newLabeledCounter(p, "usage_connections_total", "leg", "boundary"),
		activeConnections:    newLabeledGauge(p, "usage_connections_active", "leg", "boundary"),
		connectionEnds:       newLabeledCounter(p, "usage_connection_ends_total", "leg", "boundary", "stage", "reason"),
		transportBytes:       newLabeledCounter(p, "usage_transport_bytes_total", "leg", "boundary", "direction"),
		authSeconds:          newBucketHistogram(p, "usage_auth_seconds", []float64{0.01, 0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30}, "leg"),
		connectionSeconds:    newBucketHistogram(p, "usage_connection_seconds", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400}, "leg"),
		registrations:        newLabeledCounter(p, "usage_registrations_total", "event"),
		currentRegistrations: newLabeledGauge(p, "usage_registrations", "state"),
		guests:               newLabeledCounter(p, "usage_guests_total", "ingress"),
		activeGuests:         newLabeledGauge(p, "usage_guests_active", "ingress"),
		guestSeconds:         newBucketHistogram(p, "usage_guest_seconds", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400}, "ingress"),
		registrationSeconds:  newBucketHistogram(p, "usage_registration_seconds", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400}),
		firstGuestSeconds:    newBucketHistogram(p, "usage_first_guest_seconds", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400}),
		unresolvedGuests:     newLabeledCounter(p, "usage_unresolved_guests_total"),
		unresolvedBytes:      newLabeledCounter(p, "usage_unresolved_bytes_total"),
		lateBytes:            newLabeledCounter(p, "usage_late_bytes_total"),
		payloadBytes:         newLabeledCounter(p, "usage_payload_bytes_total", "direction", "category", "ingress"),
		channels:             newLabeledCounter(p, "usage_channels_total", "type"),
		summaryDue:           newLabeledCounter(p, "usage_summary_due_total", "status"),
		checkpointSkipped:    newLabeledCounter(p, "usage_checkpoint_skipped_total"),
		incomplete:           newLabeledCounter(p, "usage_incomplete_total"),
		configuration:        newLabeledGauge(p, "usage_configuration", "state"),
		exportRecords:        newLabeledCounter(p, "usage_export_records_total", "status", "outcome"),
		exportQueueRecords:   newLabeledGauge(p, "usage_export_queue_records"),
		exportQueueBytes:     newLabeledGauge(p, "usage_export_queue_bytes"),
	}
}

func (m *usageMetrics) Records(status, outcome string, n int) {
	if n <= 0 {
		return
	}
	if status != "checkpoint" && status != "final" {
		status = "invalid"
	}
	switch outcome {
	case "enqueued", "sealed", "oversize", "invalid", "full", "evicted", "abandoned",
		"acknowledged", "rejected", "rejected_throttled", "timeout", "cancelled", "throttled",
		"transport_error", "invalid_response", "unauthorized", "client_error", "server_error":
	default:
		outcome = "unknown"
	}
	m.exportRecords.With("status", status, "outcome", outcome).Add(float64(n))
}

func (m *usageMetrics) Depth(records, bytes int) {
	m.exportQueueRecords.Set(float64(records))
	m.exportQueueBytes.Set(float64(bytes))
}
