package sentryotlp

import (
	"errors"
	"math"
	"time"

	"github.com/owenthereal/upterm/internal/usage"
	common "go.opentelemetry.io/proto/slim/otlp/common/v1"
	logs "go.opentelemetry.io/proto/slim/otlp/logs/v1"
)

var (
	errOversize = errors.New("usage encoding exceeds limit")
	errRecord   = errors.New("invalid usage record")
)

// logRecord is the complete wire allowlist. It copies scalar values only;
// neither a logging SDK nor ambient resource, scope or trace state participates.
func logRecord(r usage.Record) (*logs.LogRecord, error) {
	for _, field := range []struct {
		value string
		limit int
	}{
		{r.DeploymentScope, 64}, {r.Region, 64}, {r.KeyVersion, 32}, {r.Session, 32}, {r.Registration, 32},
		{r.Status, 10}, {r.Completeness, 15}, {r.EndReason, 15},
	} {
		if len(field.value) > field.limit {
			return nil, errOversize
		}
	}
	if r.Status != "checkpoint" && r.Status != "final" {
		return nil, errRecord
	}
	if r.Completeness != "complete_so_far" && r.Completeness != "incomplete" {
		return nil, errRecord
	}
	switch r.EndReason {
	case "", "host_disconnect", "forward_cancel", "superseded", "lease_lost", "shutdown", "other":
	default:
		return nil, errRecord
	}
	if !validTime(r.AdoptedAt) || !validTime(r.ObservedAt) || !r.RetiredAt.IsZero() && !validTime(r.RetiredAt) {
		return nil, errRecord
	}
	attrs := make([]*common.KeyValue, 0, 43)
	var invalid bool
	str := func(key, value string) {
		attrs = append(attrs, &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: value}}})
	}
	integer := func(key string, value uint64) {
		if value > math.MaxInt64 {
			invalid = true
			return
		}
		attrs = append(attrs, &common.KeyValue{Key: key, Value: &common.AnyValue{Value: &common.AnyValue_IntValue{IntValue: int64(value)}}})
	}
	duration := func(key string, value time.Duration) {
		if value < 0 {
			invalid = true
			return
		}
		integer(key, uint64(value/time.Millisecond))
	}
	integer("schema_version", r.SchemaVersion)
	integer("sequence", r.Sequence)
	str("deployment_scope", r.DeploymentScope)
	str("region", r.Region)
	str("key_version", r.KeyVersion)
	str("session", r.Session)
	str("registration", r.Registration)
	if r.Generation != 0 {
		integer("generation", r.Generation)
	}
	str("adopted_at", r.AdoptedAt.UTC().Format(time.RFC3339Nano))
	str("observed_at", r.ObservedAt.UTC().Format(time.RFC3339Nano))
	if !r.RetiredAt.IsZero() {
		str("retired_at", r.RetiredAt.UTC().Format(time.RFC3339Nano))
	}
	str("status", r.Status)
	str("completeness", r.Completeness)
	if r.EndReason != "" {
		str("end_reason", r.EndReason)
	}
	integer("bytes", r.Bytes)
	integer("guest_count", r.GuestCount)
	integer("current_guests", r.CurrentGuests)
	integer("peak_guests", r.PeakGuests)
	integer("max_guest_bytes", r.MaxGuestBytes)
	integer("peak_minute_bytes", r.PeakMinuteBytes)
	duration("active_duration_ms", r.ActiveDuration)
	if r.HasFirstGuest {
		duration("first_guest_delay_ms", r.FirstGuestDelay)
	}
	if r.HasFirstUse {
		duration("first_use_delay_ms", r.FirstUseDelay)
	}
	if r.HasLastGuestExit {
		duration("last_guest_exit_delay_ms", r.LastGuestExitDelay)
	}
	for i, key := range [...]string{"entries_le_1gb", "entries_le_5gb", "entries_le_10gb"} {
		integer(key, r.EntriesLE[i])
	}
	for i, key := range [...]string{"exits_le_1gb", "exits_le_5gb", "exits_le_10gb"} {
		integer(key, r.ExitsLE[i])
	}
	for i, key := range [...]string{"channels_session", "channels_direct_tcpip", "channels_other"} {
		integer(key, r.Channels[i])
	}
	for direction, keys := range [2][5]string{
		{"bytes_guest_to_host_unknown", "bytes_guest_to_host_shell", "bytes_guest_to_host_exec", "bytes_guest_to_host_sftp", "bytes_guest_to_host_forwarding"},
		{"bytes_host_to_guest_unknown", "bytes_host_to_guest_shell", "bytes_host_to_guest_exec", "bytes_host_to_guest_sftp", "bytes_host_to_guest_forwarding"},
	} {
		for category, key := range keys {
			integer(key, r.PayloadBytes[direction][category])
		}
	}
	if invalid {
		return nil, errRecord
	}
	return &logs.LogRecord{
		TimeUnixNano: uint64(r.ObservedAt.UnixNano()), SeverityNumber: logs.SeverityNumber_SEVERITY_NUMBER_INFO,
		SeverityText: "INFO", Body: &common.AnyValue{Value: &common.AnyValue_StringValue{StringValue: "uptermd.usage.registration"}}, Attributes: attrs,
	}, nil
}

// UnixNano is undefined outside its signed range. Round-trip before conversion
// also keeps timestamp strings bounded to years 1970–2262 and at most 30 bytes.
func validTime(t time.Time) bool { return t.UnixNano() >= 0 && time.Unix(0, t.UnixNano()).Equal(t) }
