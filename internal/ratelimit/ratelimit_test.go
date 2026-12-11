package ratelimit

import (
	"fmt"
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
func TestRefundRestoresTheToken(t *testing.T) {
	l := New(3, time.Minute)

	for i := 0; i < 20; i++ {
		if !l.Allow("ip") {
			t.Fatalf("Allow returned false on attempt %d although every attempt was refunded", i)
		}
		l.Refund("ip")
	}

	for i := 0; i < 3; i++ {
		if !l.Allow("ip") {
			t.Fatalf("Allow returned false on failure %d of 3", i+1)
		}
	}
	if l.Allow("ip") {
		t.Error("Allow still true after the budget was spent on failures")
	}
}

func TestRefundNeverExceedsTheLimit(t *testing.T) {
	l := New(2, time.Minute)
	for i := 0; i < 10; i++ {
		l.Refund("ip")
	}
	l.mu.Lock()
	tokens := l.buckets["ip"].tokens
	l.mu.Unlock()
	if tokens != 2 {
		t.Errorf("tokens = %v after repeated refunds, want the limit of 2", tokens)
	}
}

func TestRetryAfterIsPositiveWhenBlocked(t *testing.T) {
	l := New(2, time.Minute)
	l.Allow("ip")
	l.Allow("ip")
	if d := l.RetryAfter("ip"); d < time.Second {
		t.Errorf("RetryAfter = %s, want at least a second", d)
	}
	if d := l.RetryAfter("other"); d != 0 {
		t.Errorf("RetryAfter for an unseen key = %s, want 0", d)
	}
}

// A flood of fresh addresses must not buy anyone a clean slate. When the table
// fills, room is made by forgetting the clients with the most allowance left;
// the ones already throttled stay throttled.
func TestFullTableKeepsThrottledClients(t *testing.T) {
	l := New(2, time.Minute)
	now := time.Now()
	l.now = func() time.Time { return now }

	l.Allow("attacker")
	l.Allow("attacker")
	if l.Allow("attacker") {
		t.Fatal("attacker was not throttled before the flood")
	}

	// Several tables' worth of fresh keys, each used once.
	for i := 0; i < maxKeys*3; i++ {
		if !l.Allow(fmt.Sprintf("flood-%d", i)) {
			t.Fatalf("fresh key %d was refused: a full table must not lock newcomers out", i)
		}
		if n := len(l.buckets); n > maxKeys {
			t.Fatalf("table grew to %d buckets, want at most %d", n, maxKeys)
		}
	}

	if !l.Exhausted("attacker") {
		t.Error("a throttled key was forgotten when the table filled up")
	}
	if l.Allow("attacker") {
		t.Error("a throttled key was allowed again once the table filled up")
	}

	// Once the flood goes idle the table empties.
	now = now.Add(2 * time.Minute)
	l.Sweep()
	if n := len(l.buckets); n != 0 {
		t.Errorf("%d buckets left after the flood went idle, want 0", n)
	}
}

func TestExhaustedDoesNotConsume(t *testing.T) {
	l := New(2, time.Minute)
	now := time.Now()
	l.now = func() time.Time { return now }

	if l.Exhausted("ip") {
		t.Error("an unseen key reports as exhausted")
	}
	l.Allow("ip")
	for i := 0; i < 10; i++ {
		if l.Exhausted("ip") {
			t.Fatal("Exhausted is true with a token left")
		}
	}
	if !l.Allow("ip") {
		t.Fatal("Exhausted consumed a token")
	}
	if !l.Exhausted("ip") {
		t.Error("Exhausted is false with no tokens left")
	}
	// One token's worth of time later it is usable again.
	now = now.Add(31 * time.Second)
	if l.Exhausted("ip") {
		t.Error("Exhausted is still true after a token has refilled")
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
