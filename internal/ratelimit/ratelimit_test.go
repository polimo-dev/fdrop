package ratelimit

import (
	"testing"
	"time"
)

func TestAllowConsumesAndRefills(t *testing.T) {
	l := New(3, time.Minute)
	now := time.Now()
	l.now = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		if !l.Allow("ip") {
			t.Fatalf("attempt %d denied while under the limit", i+1)
		}
	}
	if l.Allow("ip") {
		t.Error("fourth attempt allowed past a limit of 3")
	}

	now = now.Add(20 * time.Second) // one token's worth
	if !l.Allow("ip") {
		t.Error("no token available after a third of the window elapsed")
	}
}

// Succeeding at something must not use up the allowance for doing it again;
// only failures are supposed to count against a sign-in limit.
func TestPermittedDoesNotConsume(t *testing.T) {
	l := New(3, time.Minute)

	for i := 0; i < 20; i++ {
		if !l.Permitted("ip") {
			t.Fatalf("Permitted returned false after %d checks and no failures", i)
		}
	}

	for i := 0; i < 3; i++ {
		l.Penalize("ip")
	}
	if l.Permitted("ip") {
		t.Error("Permitted still true after the budget was spent on failures")
	}
}

func TestPenalizeFloorsAtZero(t *testing.T) {
	l := New(2, time.Minute)
	for i := 0; i < 10; i++ {
		l.Penalize("ip")
	}
	// A long run of failures must not bank negative debt that outlasts the
	// window; one window of refill should clear it.
	l.mu.Lock()
	tokens := l.buckets["ip"].tokens
	l.mu.Unlock()
	if tokens < 0 {
		t.Errorf("tokens = %v, want no negative debt", tokens)
	}
}

func TestRetryAfterIsPositiveWhenBlocked(t *testing.T) {
	l := New(2, time.Minute)
	l.Penalize("ip")
	l.Penalize("ip")
	if d := l.RetryAfter("ip"); d < time.Second {
		t.Errorf("RetryAfter = %s, want at least a second", d)
	}
	if d := l.RetryAfter("other"); d != 0 {
		t.Errorf("RetryAfter for an unseen key = %s, want 0", d)
	}
}

func TestSweepDropsIdleBuckets(t *testing.T) {
	l := New(5, time.Minute)
	now := time.Now()
	l.now = func() time.Time { return now }

	l.Allow("a")
	now = now.Add(2 * time.Minute)
	l.Sweep()

	l.mu.Lock()
	n := len(l.buckets)
	l.mu.Unlock()
	if n != 0 {
		t.Errorf("%d buckets left after a full window idle, want 0", n)
	}
}
