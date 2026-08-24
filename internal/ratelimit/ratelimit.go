// Package ratelimit provides a small in-process token bucket keyed by client IP.
//
// State is intentionally memory-only. Losing it on restart is harmless, and an
// external store such as Redis would cost more memory than this whole service.
package ratelimit

import (
	"sync"
	"time"
)

// maxKeys bounds memory under a distributed scan. Once exceeded, the oldest
// idle buckets are dropped; a limiter that forgets an attacker occasionally is
// still far better than one that OOMs the host.
const maxKeys = 20000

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
			l.evictLocked(now)
		}
		b = &bucket{tokens: l.limit, last: now}
		l.buckets[key] = b
		return b
	}
	// Refill proportionally to elapsed time, capped at the burst size.
	elapsed := now.Sub(b.last).Seconds()
	b.tokens += elapsed * (l.limit / l.window.Seconds())
	if b.tokens > l.limit {
		b.tokens = l.limit
	}
	b.last = now
	return b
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

// Permitted reports whether key has capacity right now, consuming nothing.
//
// Paired with Penalize this separates "may this attempt proceed" from "this
// attempt was wrong", so that succeeding at something does not use up the
// allowance for doing it again. Signing in correctly on several devices in a
// row should not lock anyone out; only failures should count.
func (l *Limiter) Permitted(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.bucketFor(key, now).tokens >= 1
}

// Penalize records one failed attempt against key.
func (l *Limiter) Penalize(key string) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b := l.bucketFor(key, now)
	if b.tokens >= 1 {
		b.tokens--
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
	// Still over budget (an active flood from many sources): drop everything.
	// The alternative is unbounded growth.
	if len(l.buckets) >= maxKeys {
		clear(l.buckets)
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
