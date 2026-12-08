package heldfile

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

var errHeld, errOther = errors.New("held"), errors.New("other")

func isHeld(err error) bool { return errors.Is(err, errHeld) }

func TestRetryRunsAgainUntilTheFileIsLetGo(t *testing.T) {
	calls := 0
	err := retry(func() error {
		if calls++; calls < 3 {
			return errHeld
		}
		return nil
	}, isHeld, time.Minute)
	if err != nil || calls != 3 {
		t.Fatalf("retry = %v after %d calls; want nil after 3", err, calls)
	}
}

func TestRetryGivesUpWithTheFirstError(t *testing.T) {
	const wait = 100 * time.Millisecond
	calls := 0
	start := time.Now()
	err := retry(func() error {
		calls++
		return fmt.Errorf("attempt %d: %w", calls, errHeld)
	}, isHeld, wait)
	if elapsed := time.Since(start); elapsed < wait {
		t.Fatalf("gave up after %v, before the %v bound", elapsed, wait)
	}
	if calls < 2 {
		t.Fatalf("ran %d times; want it run again while held", calls)
	}
	if err == nil || err.Error() != "attempt 1: held" {
		t.Fatalf("retry = %v; want the first error", err)
	}
}

func TestRetryStopsAtAnotherError(t *testing.T) {
	calls := 0
	err := retry(func() error {
		if calls++; calls == 1 {
			return errHeld
		}
		return errOther
	}, isHeld, time.Minute)
	if err != errOther || calls != 2 {
		t.Fatalf("retry = %v after %d calls; want %v after 2", err, calls, errOther)
	}
}

func TestRetryRunsOnceUnlessHeld(t *testing.T) {
	for _, want := range []error{nil, errOther} {
		calls := 0
		err := retry(func() error { calls++; return want }, isHeld, time.Minute)
		if err != want || calls != 1 {
			t.Fatalf("retry = %v after %d calls; want %v after 1", err, calls, want)
		}
	}
}
