package usage

import (
	"context"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"

	"github.com/stretchr/testify/require"
)

type exportSinkFunc func(context.Context, []Record) Result

func (f exportSinkFunc) Send(ctx context.Context, records []Record) Result { return f(ctx, records) }

type exportObservation struct {
	mu                                   sync.Mutex
	counts                               map[[2]string]int
	records, bytes, maxRecords, maxBytes int
}

func (o *exportObservation) Records(status, outcome string, n int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.counts == nil {
		o.counts = make(map[[2]string]int)
	}
	o.counts[[2]string{status, outcome}] += n
}
func (o *exportObservation) Depth(records, bytes int) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.records, o.bytes = records, bytes
	o.maxRecords, o.maxBytes = max(o.maxRecords, records), max(o.maxBytes, bytes)
}
func (o *exportObservation) count(status, outcome string) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.counts[[2]string{status, outcome}]
}
func (o *exportObservation) terminal() int {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := 0
	for labels, count := range o.counts {
		if labels[1] != "enqueued" {
			n += count
		}
	}
	return n
}
func exportRecord(status string, sequence uint64) Record {
	reason := ""
	if status == "final" {
		reason = "host_disconnect"
	}
	return Record{SchemaVersion: 1, Sequence: sequence, DeploymentScope: "test", Region: "unknown",
		KeyVersion: "0123456789abcdef0123456789abcdef", Session: "abcdef0123456789abcdef0123456789", Registration: "fedcba9876543210fedcba9876543210",
		AdoptedAt: time.Now(), ObservedAt: time.Now(), Status: status, Completeness: "complete_so_far", EndReason: reason}
}
func stopExporter(e *Exporter) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e.Close(ctx)
	synctest.Wait()
}

// Catches checkpoint eviction, lost final priority, reordering, and an extra sender.
func TestUsageExporterPriority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		held := make(chan struct{})
		var sent []Record
		active, maxConcurrentSends := 0, 0
		observer := &exportObservation{}
		e := newExporter(exportSinkFunc(func(ctx context.Context, batch []Record) Result {
			active++
			maxConcurrentSends = max(maxConcurrentSends, active)
			defer func() { active-- }()
			sent = append(sent, batch...)
			if len(sent) == 1 {
				select {
				case <-held:
				case <-ctx.Done():
				}
			}
			return Result{Accepted: len(batch)}
		}), observer, exporterLimits{2, 512 * 1024, 1})
		defer stopExporter(e)
		require.True(t, e.Offer(exportRecord("checkpoint", 99)))
		synctest.Wait()
		require.Len(t, sent, 1)
		require.True(t, e.Offer(exportRecord("checkpoint", 1)))
		require.True(t, e.Offer(exportRecord("checkpoint", 2)))
		require.True(t, e.Offer(exportRecord("final", 3)))
		require.True(t, e.Offer(exportRecord("final", 4)))
		acceptedWhenAllFinalsAndFull := e.Offer(exportRecord("final", 5))
		require.False(t, acceptedWhenAllFinalsAndFull)
		require.False(t, e.Offer(exportRecord("checkpoint", 6)))
		evictedCheckpoints := observer.count("checkpoint", "evicted")
		require.Equal(t, 2, evictedCheckpoints)
		require.Equal(t, 0, observer.count("final", "acknowledged"))
		require.Equal(t, 2, observer.count("final", "enqueued"))
		close(held)
		e.Seal()
		e.Close(context.Background())
		require.Equal(t, []uint64{99, 3, 4}, []uint64{sent[0].Sequence, sent[1].Sequence, sent[2].Sequence})
		queuedStatuses := []string{sent[1].Status, sent[2].Status}
		require.Equal(t, []string{"final", "final"}, queuedStatuses)
		require.Equal(t, 1, maxConcurrentSends)
		require.Equal(t, 7, observer.terminal())
		require.Zero(t, observer.bytes)
	})
}

// Catches queue count and retained-byte overflow while the sole request is held.
func TestUsageExporterBounds(t *testing.T) {
	for _, tc := range []struct {
		name     string
		limits   exporterLimits
		accepted int
	}{
		{"default_count", exporterLimits{256, 512 * 1024, 1}, 256},
		{"bytes", exporterLimits{256, 1024, 1}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observer := &exportObservation{}
				calls := 0
				e := newExporter(exportSinkFunc(func(ctx context.Context, batch []Record) Result {
					calls++
					<-ctx.Done()
					return Result{Outcome: "cancelled"}
				}), observer, tc.limits)
				defer stopExporter(e)
				require.True(t, e.Offer(exportRecord("checkpoint", 1)))
				synctest.Wait()
				require.Equal(t, 1, calls)
				for i := 0; i < tc.accepted; i++ {
					require.True(t, e.Offer(exportRecord("checkpoint", uint64(i+2))))
				}
				require.False(t, e.Offer(exportRecord("checkpoint", 999)))
				require.Equal(t, tc.accepted, observer.records)
				require.LessOrEqual(t, observer.bytes, tc.limits.bytes)
				require.Greater(t, observer.bytes, tc.accepted*int(unsafe.Sizeof(Record{})))
				require.Equal(t, 1, calls)
			})
		})
	}
}

// Catches retained substring backing memory, UTC location references, and unbounded fields.
func TestUsageExporterOwnedRecords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var sent []Record
		observer := &exportObservation{}
		e := NewExporter(exportSinkFunc(func(_ context.Context, batch []Record) Result {
			sent = append(sent, batch...)
			return Result{Accepted: len(batch)}
		}), observer)
		defer stopExporter(e)
		r := exportRecord("checkpoint", 1)
		large := strings.Repeat("a", 1024*1024)
		r.DeploymentScope, r.Region = large[:64], large[64:128]
		r.KeyVersion, r.Session, r.Registration = large[128:160], large[160:192], large[192:224]
		r.Status = ("checkpoint" + large)[:10]
		r.Completeness = ("complete_so_far" + large)[:15]
		r.ObservedAt = time.Now().In(time.FixedZone("private location", 3600))
		require.True(t, e.Offer(r))
		e.Seal()
		e.Close(context.Background())
		require.Len(t, sent, 1)
		require.Equal(t, r.Sequence, sent[0].Sequence)
		require.True(t, r.ObservedAt.Equal(sent[0].ObservedAt))
		require.Same(t, time.UTC, sent[0].ObservedAt.Location())
		originals := []string{r.DeploymentScope, r.Region, r.KeyVersion, r.Session, r.Registration, r.Status, r.Completeness}
		copies := []string{sent[0].DeploymentScope, sent[0].Region, sent[0].KeyVersion, sent[0].Session, sent[0].Registration, sent[0].Status, sent[0].Completeness}
		for i := range originals {
			require.Equal(t, originals[i], copies[i])
			require.True(t, unsafe.StringData(originals[i]) != unsafe.StringData(copies[i]), "string %d must own its backing bytes", i)
		}
	})
	for _, tc := range []struct {
		name, outcome string
		mutate        func(*Record)
	}{
		{"scope", "oversize", func(r *Record) { r.DeploymentScope = strings.Repeat("a", 65) }},
		{"pseudonym", "oversize", func(r *Record) { r.Session = strings.Repeat("a", 33) }},
		{"status", "invalid", func(r *Record) { r.Status = "private-status" }},
		{"completeness", "invalid", func(r *Record) { r.Completeness = "private" }},
		{"reason", "invalid", func(r *Record) { r.EndReason = "private reason" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observer := &exportObservation{}
				calls := 0
				e := NewExporter(exportSinkFunc(func(context.Context, []Record) Result { calls++; return Result{} }), observer)
				defer stopExporter(e)
				r := exportRecord("final", 1)
				tc.mutate(&r)
				require.False(t, e.Offer(r))
				e.Seal()
				e.Close(context.Background())
				status := "final"
				if tc.name == "status" {
					status = "invalid"
				}
				require.Equal(t, 1, observer.count(status, tc.outcome))
				require.Zero(t, observer.bytes)
				require.Zero(t, calls)
			})
		})
	}
}

// Catches eager sends, a sliding flush deadline, and delayed stop flushing.
func TestUsageExporterFlush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var sent []Record
		var batchSizes []int
		var sentMu sync.Mutex
		sentCount := func() int { sentMu.Lock(); defer sentMu.Unlock(); return len(sent) }
		e := NewExporter(exportSinkFunc(func(_ context.Context, batch []Record) Result {
			sentMu.Lock()
			defer sentMu.Unlock()
			batchSizes = append(batchSizes, len(batch))
			sent = append(sent, batch...)
			return Result{Accepted: len(batch)}
		}), nil)
		defer stopExporter(e)
		require.True(t, e.Offer(exportRecord("checkpoint", 1)))
		synctest.Wait()
		require.Zero(t, sentCount())
		time.Sleep(999 * time.Millisecond)
		require.True(t, e.Offer(exportRecord("checkpoint", 2)))
		synctest.Wait()
		require.Zero(t, sentCount())
		time.Sleep(time.Millisecond)
		synctest.Wait()
		require.Equal(t, 2, sentCount())
		for i := 0; i < 32; i++ {
			require.True(t, e.Offer(exportRecord("checkpoint", uint64(i+3))))
		}
		synctest.Wait()
		sentMu.Lock()
		require.Equal(t, []int{2, 32}, batchSizes)
		sentMu.Unlock()
		require.True(t, e.Offer(exportRecord("final", 35)))
		synctest.Wait()
		require.Equal(t, 34, sentCount())
		e.BeginStop(time.Now())
		synctest.Wait()
		require.Equal(t, 35, sentCount())
		// Stop continues accepting producers until the explicit seal.
		require.True(t, e.Offer(exportRecord("final", 36)))
		e.Seal()
		require.False(t, e.Offer(exportRecord("final", 37)))
		e.Close(context.Background())
		require.Equal(t, 36, sentCount())
	})
}

// Catches cross-status partial attribution and any replay of a failed batch.
func TestUsageExporterResults(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observer := &exportObservation{}
		var statuses []string
		e := NewExporter(exportSinkFunc(func(_ context.Context, batch []Record) Result {
			statuses = append(statuses, batch[0].Status)
			for _, r := range batch {
				require.Equal(t, batch[0].Status, r.Status)
			}
			if batch[0].Status == "final" {
				return Result{Accepted: 1, Rejected: 1, Outcome: "unknown"}
			}
			return Result{Outcome: "transport_error"}
		}), observer)
		defer stopExporter(e)
		for i := 0; i < 3; i++ {
			require.True(t, e.Offer(exportRecord("checkpoint", uint64(i+1))))
			require.True(t, e.Offer(exportRecord("final", uint64(i+4))))
		}
		e.Seal()
		e.Close(context.Background())
		require.Equal(t, []string{"final", "checkpoint"}, statuses)
		require.Equal(t, 1, observer.count("final", "acknowledged"))
		require.Equal(t, 1, observer.count("final", "rejected"))
		require.Equal(t, 1, observer.count("final", "unknown"))
		require.Equal(t, 3, observer.count("checkpoint", "transport_error"))
		require.Equal(t, 6, observer.terminal())
	})
	for _, result := range []Result{
		{Accepted: -1}, {Rejected: -1}, {Accepted: 2}, {Rejected: 2}, {Accepted: 1, Rejected: 1},
	} {
		t.Run("invalid_counts", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observer := &exportObservation{}
				e := NewExporter(exportSinkFunc(func(context.Context, []Record) Result { return result }), observer)
				defer stopExporter(e)
				require.True(t, e.Offer(exportRecord("final", 1)))
				e.Seal()
				e.Close(context.Background())
				require.Equal(t, 1, observer.count("final", "invalid_response"))
				require.Equal(t, 1, observer.terminal())
			})
		})
	}
}

// Catches immediate retry after throttling, replay, unbounded delay, and delay cancellation.
func TestUsageExporterThrottle(t *testing.T) {
	for _, tc := range []struct {
		name        string
		retry, wait time.Duration
	}{
		{"indicated", 3 * time.Second, 3 * time.Second}, {"fallback", 0, time.Second}, {"long_indicated", 24 * time.Hour, 24 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var sent []uint64
				var sentMu sync.Mutex
				sequences := func() []uint64 { sentMu.Lock(); defer sentMu.Unlock(); return append([]uint64(nil), sent...) }
				observer := &exportObservation{}
				e := newExporter(exportSinkFunc(func(_ context.Context, batch []Record) Result {
					sentMu.Lock()
					defer sentMu.Unlock()
					sent = append(sent, batch[0].Sequence)
					if len(sent) == 1 {
						return Result{Rejected: 1, Outcome: "throttled", RetryAfter: tc.retry}
					}
					return Result{Accepted: 1}
				}), observer, exporterLimits{256, 512 * 1024, 1})
				defer stopExporter(e)
				require.True(t, e.Offer(exportRecord("final", 1)))
				synctest.Wait()
				require.Equal(t, []uint64{1}, sequences())
				require.True(t, e.Offer(exportRecord("final", 2)))
				synctest.Wait()
				time.Sleep(tc.wait - time.Nanosecond)
				synctest.Wait()
				require.Equal(t, []uint64{1}, sequences())
				time.Sleep(time.Nanosecond)
				synctest.Wait()
				require.Equal(t, []uint64{1, 2}, sequences())
				e.Seal()
				e.Close(context.Background())
				require.Equal(t, 1, observer.count("final", "rejected_throttled"))
				require.Equal(t, 2, observer.terminal())
			})
		})
	}
	t.Run("cancel_delay", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			calls := 0
			observer := &exportObservation{}
			e := newExporter(exportSinkFunc(func(context.Context, []Record) Result {
				calls++
				return Result{Rejected: 1, Outcome: "throttled", RetryAfter: time.Minute}
			}), observer, exporterLimits{256, 512 * 1024, 1})
			defer stopExporter(e)
			require.True(t, e.Offer(exportRecord("final", 1)))
			synctest.Wait()
			require.True(t, e.Offer(exportRecord("final", 2)))
			e.Seal()
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			e.Close(ctx)
			synctest.Wait()
			require.Equal(t, 1, calls)
			require.Equal(t, 1, observer.count("final", "abandoned"))
			require.Equal(t, 2, observer.terminal())
			require.Zero(t, observer.bytes)
		})
	})
}

// Catches missing transport deadline and omission of an unconfirmed terminal result.
func TestUsageExporterDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observer := &exportObservation{}
		var elapsed, timeLimit time.Duration
		started := time.Now()
		e := newExporter(exportSinkFunc(func(ctx context.Context, _ []Record) Result {
			deadline, ok := ctx.Deadline()
			require.True(t, ok)
			timeLimit = deadline.Sub(time.Now())
			<-ctx.Done()
			elapsed = time.Since(started)
			return Result{}
		}), observer, exporterLimits{256, 512 * 1024, 1})
		defer stopExporter(e)
		require.True(t, e.Offer(exportRecord("final", 1)))
		e.Seal()
		e.Close(context.Background())
		require.Equal(t, 2*time.Second, timeLimit)
		require.Equal(t, 2*time.Second, elapsed)
		require.Equal(t, 1, observer.count("final", "timeout"))
	})
}

// Catches incomplete cancellation accounting, retained queue references, and double close.
func TestUsageExporterClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observer := &exportObservation{}
		requestCancelled := false
		e := newExporter(exportSinkFunc(func(ctx context.Context, _ []Record) Result {
			<-ctx.Done()
			requestCancelled = true
			// A late result must not overwrite the already terminal unknown disposition.
			return Result{Accepted: 1}
		}), observer, exporterLimits{2, 512 * 1024, 1})
		defer stopExporter(e)
		require.True(t, e.Offer(exportRecord("checkpoint", 1)))
		synctest.Wait()
		require.True(t, e.Offer(exportRecord("checkpoint", 2)))
		require.True(t, e.Offer(exportRecord("final", 3)))
		require.True(t, e.Offer(exportRecord("final", 4)))
		require.False(t, e.Offer(exportRecord("final", 5)))
		e.BeginStop(time.Now())
		e.Seal()
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		e.Close(ctx)
		synctest.Wait()
		require.True(t, requestCancelled)
		require.Equal(t, 1, observer.count("checkpoint", "cancelled"))
		require.Equal(t, 2, observer.count("final", "abandoned"))
		require.Equal(t, 5, observer.terminal())
		require.Zero(t, observer.records)
		remainingQueueBytes := observer.bytes
		require.Zero(t, remainingQueueBytes)
		var closes sync.WaitGroup
		for i := 0; i < 10; i++ {
			closes.Add(1)
			go func() { defer closes.Done(); e.Close(context.Background()); e.Seal(); e.BeginStop(time.Now()) }()
		}
		closes.Wait()
		require.Equal(t, 5, observer.terminal())
	})
	t.Run("absolute_stop_deadline", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			observer := &exportObservation{}
			var cancelled bool
			e := newExporter(exportSinkFunc(func(ctx context.Context, _ []Record) Result { <-ctx.Done(); cancelled = true; return Result{} }), observer, exporterLimits{256, 512 * 1024, 1})
			defer stopExporter(e)
			require.True(t, e.Offer(exportRecord("final", 1)))
			synctest.Wait()
			e.BeginStop(time.Now().Add(-13*time.Second + 100*time.Millisecond))
			e.Seal()
			e.Close(context.Background())
			require.True(t, cancelled)
			require.Equal(t, 1, observer.terminal())
		})
	})
}

// Catches byte-pressure eviction stopping too soon, or evicting checkpoints for
// a final which cannot fit even after all checkpoints have been removed.
func TestUsageExporterByteEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observer := &exportObservation{}
		e := newExporter(exportSinkFunc(func(ctx context.Context, _ []Record) Result { <-ctx.Done(); return Result{} }), observer, exporterLimits{10, 1600, 1})
		defer stopExporter(e)
		require.True(t, e.Offer(exportRecord("checkpoint", 99)))
		synctest.Wait()
		require.True(t, e.Offer(exportRecord("checkpoint", 1)))
		require.True(t, e.Offer(exportRecord("checkpoint", 2)))
		large := exportRecord("final", 3)
		large.DeploymentScope, large.Region = strings.Repeat("a", 64), strings.Repeat("b", 64)
		require.True(t, e.Offer(large))
		require.Equal(t, 1, observer.count("checkpoint", "evicted"))
		require.True(t, e.Offer(exportRecord("final", 4)))
		require.Equal(t, 2, observer.count("checkpoint", "evicted"))
		require.False(t, e.Offer(large))
		require.Equal(t, 2, observer.count("checkpoint", "evicted"))
	})
}

// Catches a fresh final resetting the earlier checkpoint's partial-flush age.
func TestUsageExporterFlushOldestAcrossStatuses(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		sent := make(chan string, 2)
		e := NewExporter(exportSinkFunc(func(_ context.Context, batch []Record) Result {
			sent <- batch[0].Status
			return Result{Accepted: len(batch)}
		}), nil)
		defer stopExporter(e)
		require.True(t, e.Offer(exportRecord("checkpoint", 1)))
		time.Sleep(900 * time.Millisecond)
		require.True(t, e.Offer(exportRecord("final", 2)))
		time.Sleep(100 * time.Millisecond)
		synctest.Wait()
		require.Len(t, sent, 2)
		require.Equal(t, "final", <-sent)
		require.Equal(t, "checkpoint", <-sent)
	})
}

func TestUsageExporterByteEvictionMultiple(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observer := &exportObservation{}
		e := newExporter(exportSinkFunc(func(ctx context.Context, _ []Record) Result { <-ctx.Done(); return Result{} }), observer, exporterLimits{10, 1300, 1})
		defer stopExporter(e)
		require.True(t, e.Offer(exportRecord("checkpoint", 99)))
		synctest.Wait()
		require.True(t, e.Offer(exportRecord("checkpoint", 1)))
		require.True(t, e.Offer(exportRecord("checkpoint", 2)))
		large := exportRecord("final", 3)
		large.DeploymentScope, large.Region = strings.Repeat("a", 64), strings.Repeat("b", 64)
		require.True(t, e.Offer(large))
		require.Equal(t, 2, observer.count("checkpoint", "evicted"))
		require.Equal(t, 1, observer.records)
	})
}

func TestUsageExporterByteEvictionCannotFit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observer := &exportObservation{}
		e := newExporter(exportSinkFunc(func(ctx context.Context, _ []Record) Result { <-ctx.Done(); return Result{} }), observer, exporterLimits{10, 1400, 1})
		defer stopExporter(e)
		require.True(t, e.Offer(exportRecord("checkpoint", 99)))
		synctest.Wait()
		require.True(t, e.Offer(exportRecord("checkpoint", 1)))
		require.True(t, e.Offer(exportRecord("final", 2)))
		large := exportRecord("final", 3)
		large.DeploymentScope, large.Region = strings.Repeat("a", 64), strings.Repeat("b", 64)
		require.False(t, e.Offer(large))
		require.Equal(t, 0, observer.count("checkpoint", "evicted"))
		require.Equal(t, 2, observer.records)
	})
}

// Exercises concurrent producer offers against close, checking every offered
// record has exactly one terminal disposition, including post-close rejection.
func TestUsageExporterConcurrentOffersAndClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observer := &exportObservation{}
		e := NewExporter(exportSinkFunc(func(ctx context.Context, _ []Record) Result { <-ctx.Done(); return Result{} }), observer)
		defer stopExporter(e)
		var work sync.WaitGroup
		work.Add(201)
		for i := 0; i < 200; i++ {
			go func() { defer work.Done(); e.Offer(exportRecord("final", uint64(i))) }()
		}
		go func() {
			defer work.Done()
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			e.Close(ctx)
		}()
		work.Wait()
		synctest.Wait()
		require.Equal(t, 200, observer.terminal())
		require.Zero(t, observer.records)
		require.Zero(t, observer.bytes)
	})
}

// Catches combining confirmed throttling rejection with unconfirmed delivery,
// and free-form sink outcomes escaping into metric labels.
func TestUsageExporterResponsePartition(t *testing.T) {
	for _, tc := range []struct {
		name   string
		result Result
		want   map[string]int
	}{
		{"partial_throttled", Result{Rejected: 1, Outcome: "throttled"}, map[string]int{"rejected_throttled": 1, "throttled": 1}},
		{"local_encoding_reject", Result{Rejected: 2, Outcome: "oversize"}, map[string]int{"oversize": 2}},
		{"unconfirmed_oversize", Result{Outcome: "oversize"}, map[string]int{"unknown": 2}},
		{"unbounded_outcome", Result{Outcome: strings.Repeat("private", 100)}, map[string]int{"unknown": 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				observer := &exportObservation{}
				e := NewExporter(exportSinkFunc(func(context.Context, []Record) Result { return tc.result }), observer)
				defer stopExporter(e)
				require.True(t, e.Offer(exportRecord("final", 1)))
				require.True(t, e.Offer(exportRecord("final", 2)))
				e.Seal()
				e.Close(context.Background())
				for outcome, n := range tc.want {
					require.Equal(t, n, observer.count("final", outcome), outcome)
				}
				require.Equal(t, 2, observer.terminal())
			})
		})
	}
}

func TestUsageExporterOversizeRecord(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		observer := &exportObservation{}
		calls := 0
		e := newExporter(exportSinkFunc(func(context.Context, []Record) Result { calls++; return Result{} }), observer, exporterLimits{256, 500, 32})
		defer stopExporter(e)
		require.False(t, e.Offer(exportRecord("final", 1)))
		e.Seal()
		e.Close(context.Background())
		require.Equal(t, 1, observer.count("final", "oversize"))
		require.Zero(t, observer.records)
		require.Zero(t, observer.bytes)
		require.Zero(t, calls)
	})
}
