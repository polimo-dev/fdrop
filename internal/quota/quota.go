// Package quota tracks total bytes on disk so uploads stop before the volume does.
//
// An unbounded store would eventually fill whatever disk it shares, so total
// usage is capped. Committed bytes come from the database; in-flight bytes are
// counted as they stream in, which is what makes the limit hold when two
// uploads race toward the ceiling at once.
package quota

import (
	"errors"
	"sync"
)

// ErrFull is returned when an upload would push total storage past the cap.
var ErrFull = errors.New("storage quota exceeded")

// Manager tracks committed and in-flight bytes against a fixed cap.
type Manager struct {
	mu        sync.Mutex
	cap       int64
	committed int64
	inflight  int64
}

// New returns a manager enforcing capBytes of total storage.
func New(capBytes int64) *Manager { return &Manager{cap: capBytes} }

// SetCommitted replaces the committed total, normally from SUM(size) in the
// database. Recomputing after every mutation keeps the counter self-healing
// instead of accumulating drift.
func (m *Manager) SetCommitted(n int64) {
	m.mu.Lock()
	m.committed = n
	m.mu.Unlock()
}

// Cap returns the configured ceiling.
func (m *Manager) Cap() int64 { return m.cap }

// Used returns committed plus in-flight bytes.
func (m *Manager) Used() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.committed + m.inflight
}

// Available returns how many more bytes may be stored right now.
func (m *Manager) Available() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if avail := m.cap - m.committed - m.inflight; avail > 0 {
		return avail
	}
	return 0
}

// Reserve accounts for n more in-flight bytes, or returns ErrFull.
func (m *Manager) Reserve(n int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.committed+m.inflight+n > m.cap {
		return ErrFull
	}
	m.inflight += n
	return nil
}

// Release gives back in-flight bytes for an upload that failed or was aborted.
func (m *Manager) Release(n int64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.inflight -= n; m.inflight < 0 {
		m.inflight = 0
	}
}

// Writer streams bytes to an underlying writer while enforcing both the
// per-file limit and the global quota. Reserved returns the number of bytes
// still charged to the in-flight counter.
type Writer struct {
	w        writer
	m        *Manager
	max      int64 // per-file limit
	written  int64
	reserved int64
}

type writer interface{ Write([]byte) (int, error) }

// ErrTooLarge is returned when a single file exceeds the per-file limit.
var ErrTooLarge = errors.New("file exceeds maximum size")

// NewWriter wraps w, rejecting writes past maxFile or past the global cap.
func (m *Manager) NewWriter(w writer, maxFile int64) *Writer {
	return &Writer{w: w, m: m, max: maxFile}
}

func (qw *Writer) Write(p []byte) (int, error) {
	n := int64(len(p))
	if qw.written+n > qw.max {
		return 0, ErrTooLarge
	}
	if err := qw.m.Reserve(n); err != nil {
		return 0, err
	}
	qw.reserved += n

	written, err := qw.w.Write(p)
	qw.written += int64(written)
	if short := n - int64(written); short > 0 {
		// Give back what never made it to disk.
		qw.m.Release(short)
		qw.reserved -= short
	}
	return written, err
}

// Written returns the number of bytes successfully written.
func (qw *Writer) Written() int64 { return qw.written }

// Done releases the writer's in-flight reservation. Call it once the row has
// been committed to the database (so the bytes move from in-flight to
// committed) or once the upload has failed. Idempotent.
func (qw *Writer) Done() {
	qw.m.Release(qw.reserved)
	qw.reserved = 0
}
