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

var usageMetricHelp = map[string]string{
	"usage_connections_total":        "Total accepted SSH connections and WebSocket upgrade attempts, by leg and initial boundary.",
	"usage_connections_active":       "Current in-flight SSH connections and WebSocket upgrade attempts or bridges, by leg and initial boundary.",
	"usage_connection_ends_total":    "Total completed SSH connections and WebSocket attempts, by leg, boundary, last observed stage and reason.",
	"usage_transport_bytes_total":    "Total SSH stream bytes read and written on SSH and upgraded WebSocket legs. Bytes can overlap across legs and with guest payload.",
	"usage_auth_seconds":             "Time in seconds from SSH acceptance to successful SSH authentication.",
	"usage_connection_seconds":       "Lifetime in seconds from acceptance or upgrade attempt until completion, by leg.",
	"usage_registrations_total":      "Total local registration accounting events by event type (adopted, retired or ended).",
	"usage_registrations":            "Number of current local registrations by accounting state, active or draining.",
	"usage_guests_total":             "Total guest connections enrolled in local registration accounting, by ingress.",
	"usage_guests_active":            "Number of enrolled guest connections still forwarding, by ingress.",
	"usage_guest_seconds":            "Guest lifetime in seconds from enrollment until exit, by ingress.",
	"usage_registration_seconds":     "Active local registration lifetime in seconds from adoption to retirement or accounting cutoff.",
	"usage_first_guest_seconds":      "Delay in seconds from adoption to the first enrolled guest of a local registration.",
	"usage_unresolved_guests_total":  "Total guest connections without a proven local registration.",
	"usage_unresolved_bytes_total":   "Total guest channel payload bytes successfully written without proven registration ownership. These bytes are excluded from counted guest payload.",
	"usage_late_bytes_total":         "Total guest channel payload bytes successfully written after accounting cutoff. These bytes are excluded from counted guest payload.",
	"usage_payload_bytes_total":      "Total guest channel payload bytes successfully written for local registrations, including stderr, by direction, category and ingress. Bytes can overlap with transport bytes.",
	"usage_channels_total":           "Total accepted guest channels credited to local registration accounting, by opening type.",
	"usage_summary_due_total":        "Total checkpoint and final summaries offered to the exporter, by status.",
	"usage_checkpoint_skipped_total": "Total checkpoint ticks skipped for insufficient new payload bytes.",
	"usage_incomplete_total":         "Total summaries offered with incomplete accounting.",
	"usage_configuration":            "Local summary reporting configuration, with 1 for the current state (disabled, invalid or enabled) and 0 for inactive states that have been recorded.",
	"usage_export_records_total":     "Total summary export events by status and outcome, including intermediate enqueue events and terminal outcomes for the same records.",
	"usage_export_queue_records":     "Number of summary records currently queued for export, excluding in-flight records.",
	"usage_export_queue_bytes":       "Total estimated bytes occupied by queued summary records, excluding in-flight records.",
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
		connectionSeconds:    newBucketHistogram(p, "usage_connection_seconds", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400, 604800, 2592000}, "leg"),
		registrations:        newLabeledCounter(p, "usage_registrations_total", "event"),
		currentRegistrations: newLabeledGauge(p, "usage_registrations", "state"),
		guests:               newLabeledCounter(p, "usage_guests_total", "ingress"),
		activeGuests:         newLabeledGauge(p, "usage_guests_active", "ingress"),
		guestSeconds:         newBucketHistogram(p, "usage_guest_seconds", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400, 604800, 2592000}, "ingress"),
		registrationSeconds:  newBucketHistogram(p, "usage_registration_seconds", []float64{1, 5, 15, 60, 300, 900, 3600, 14400, 86400, 604800, 2592000}),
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
