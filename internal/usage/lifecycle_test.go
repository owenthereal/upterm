package usage

import (
	"context"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

type lifecycleSink struct {
	contexts chan context.Context
	done     chan struct{}
}

func (s *lifecycleSink) Send(ctx context.Context, b []Record) Result {
	s.contexts <- ctx
	<-ctx.Done()
	close(s.done)
	return Result{Outcome: "cancelled"}
}
func TestUsageReportingLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		identity, err := NewIdentity("fixture", "", make([]byte, 32))
		require.NoError(t, err)
		sink := &lifecycleSink{contexts: make(chan context.Context, 1), done: make(chan struct{})}
		r := NewReporting(identity, sink)
		type diagnosticKey struct{}
		serving, cancelServing := context.WithCancel(context.WithValue(context.Background(), diagnosticKey{}, "private diagnostic context"))
		ctx := WithReporting(serving, r)
		require.Same(t, r, FromContext(ctx))
		require.Nil(t, FromContext(context.Background()))
		output := r.Start(nil)
		record := identity.NewRecord("local", "", "", 1)
		record.Status = "final"
		record.Completeness = "incomplete"
		record.EndReason = "shutdown"
		record.AdoptedAt = time.Now()
		record.ObservedAt = time.Now()
		require.True(t, output.Offer(record))
		r.BeginStop(time.Now())
		sendCtx := <-sink.contexts
		cancelServing()
		require.Nil(t, sendCtx.Err())
		require.Nil(t, sendCtx.Value(diagnosticKey{}))
		r.Seal()
		closeCtx, cancel := context.WithCancel(context.Background())
		cancel()
		var wg sync.WaitGroup
		for range 20 {
			wg.Add(1)
			go func() { defer wg.Done(); r.Close(closeCtx) }()
		}
		wg.Wait()
		<-sink.done
		require.True(t, r.Start(nil) == nil)
		require.False(t, output.Offer(record))
		beforeStart := NewReporting(identity, sink)
		beforeStart.Close(context.Background())
		require.True(t, beforeStart.Start(nil) == nil)
		require.Equal(t, "credentials", InvalidReporting("sensitive unknown reason").Reason())
		require.True(t, InvalidReporting("identity").Start(nil) == nil)
	})
}
