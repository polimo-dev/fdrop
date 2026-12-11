// Package ratelimit provides a small in-process token bucket keyed by client IP.
//
// State is intentionally memory-only. Losing it on restart is harmless, and an
// external store such as Redis would cost more memory than this whole service.
package ratelimit

import (
	"cmp"
	"slices"
	"sync"
	"time"
)

// maxKeys bounds memory under a distributed scan.
const maxKeys = 20000

// evictFraction is how much of a full table is dropped to make room. Evicting
// in batches keeps the cost of a flood at one sort per few thousand new keys
// instead of one per request.
const evictFraction = 10

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter allows at most `limit` events per `window` for each key.
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]*bucket
	limit   float64
	window  time.Duration
	now     func() time.Time // swappable for tests
}

// New returns a limiter allowing limit events per window.
func New(limit int, window time.Duration) *Limiter {
	return &Limiter{
		buckets: make(map[string]*bucket),
		limit:   float64(limit),
		window:  window,
		now:     time.Now,
	}
}

// bucketFor returns key's bucket, refilled to the current instant.
func (l *Limiter) bucketFor(key string, now time.Time) *bucket {
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxKeys {
			l.makeRoomLocked(now)
		}
		b = &bucket{tokens: l.limit, last: now}
		l.buckets[key] = b
		return b
	}
	l.refill(b, now)
	return b
}

// refill tops b up for the time elapsed since it was last touched, capped at
// the burst size.
func (l *Limiter) refill(b *bucket, now time.Time) {
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * (l.limit / l.window.Seconds())
	if b.tokens > l.limit {
		b.tokens = l.limit
	}
	b.last = now
}

// Allow consumes one token for key and reports whether the event is permitted.
func (l *Limiter) Allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.bucketFor(key, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Exhausted reports whether key has no token left right now, consuming
// nothing. It lets a caller refuse work for a client that is already over its
// limit before doing that work, where Allow would charge for the asking.
func (l *Limiter) Exhausted(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		return false
	}
	l.refill(b, now)
	return b.tokens < 1
}

// Refund returns one token to key, undoing an earlier Allow.
//
// This is how "only failures count" is expressed without a gap between the
// check and the charge: an attempt takes its token up front, in the same
// critical section that decides whether it may proceed, and gets it back if it
// turns out to have been legitimate. Checking first and charging afterwards
// would let every request that arrives during a slow verification pass the
// check before any of them had been charged.
func (l *Limiter) Refund(key string) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.bucketFor(key, now)
	b.tokens++
	if b.tokens > l.limit {
		b.tokens = l.limit
	}
}

// RetryAfter estimates how long key must wait for one token to become available.
func (l *Limiter) RetryAfter(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok || b.tokens >= 1 {
		return 0
	}
	need := 1 - b.tokens
	secs := need / (l.limit / l.window.Seconds())
	d := time.Duration(secs * float64(time.Second))
	if d < time.Second {
		d = time.Second
	}
	return d
}

// Sweep drops buckets that have fully refilled and so carry no information.
func (l *Limiter) Sweep() {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evictLocked(now)
}

func (l *Limiter) evictLocked(now time.Time) {
	// A bucket idle for a full window is back at max tokens; keeping it around
	// changes no decision.
	for k, b := range l.buckets {
		if now.Sub(b.last) >= l.window {
			delete(l.buckets, k)
		}
	}
}

// makeRoomLocked frees space in a full table.
//
// Idle buckets go first. If that is not enough the table is full of clients
// seen within the last window, which is a flood from many sources, and the
// buckets holding the most tokens are dropped. Those are the cheapest to
// forget: a bucket that has barely been drawn on is nearly indistinguishable
// from the fresh one its key would get next time. Clients that have used up
// their allowance sit at the other end of that order and stay throttled, which
// is the property that matters. Dropping everything instead would hand every
// throttled client a clean slate whenever someone filled the table.
func (l *Limiter) makeRoomLocked(now time.Time) {
	l.evictLocked(now)
	if len(l.buckets) < maxKeys {
		return
	}

	type entry struct {
		key    string
		tokens float64
	}
	entries := make([]entry, 0, len(l.buckets))
	for k, b := range l.buckets {
		l.refill(b, now)
		entries = append(entries, entry{k, b.tokens})
	}
	slices.SortFunc(entries, func(a, b entry) int { return cmp.Compare(b.tokens, a.tokens) })
	for _, e := range entries[:max(1, len(entries)/evictFraction)] {
		delete(l.buckets, e.key)
	}
}

// Run sweeps periodically until done is closed.
func (l *Limiter) Run(done <-chan struct{}) {
	t := time.NewTicker(l.window * 2)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			l.Sweep()
		}
	}
}
