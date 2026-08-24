// Package sweeper removes expired uploads.
//
// Deletion is physical: both the database row and the bytes on disk go away.
// A link that has passed its deadline should leave nothing behind.
package sweeper

import (
	"context"
	"log/slog"
	"os"
	"time"

	"github.com/polimo-dev/fdrop/internal/blob"
	"github.com/polimo-dev/fdrop/internal/quota"
	"github.com/polimo-dev/fdrop/internal/store"
)

const (
	// orphanGrace keeps the sweeper away from blobs belonging to an upload that
	// is committed but whose row has not been inserted yet.
	orphanGrace = time.Hour
	// tempGrace is how long an abandoned scratch file survives.
	tempGrace = 6 * time.Hour
)

// Sweeper periodically expires uploads and tidies stray files.
type Sweeper struct {
	store    *store.Store
	blobs    *blob.Store
	quota    *quota.Manager
	log      *slog.Logger
	interval time.Duration
}

// New returns a sweeper running every interval.
func New(st *store.Store, blobs *blob.Store, qm *quota.Manager, log *slog.Logger, interval time.Duration) *Sweeper {
	return &Sweeper{store: st, blobs: blobs, quota: qm, log: log, interval: interval}
}

// Run sweeps once immediately, then on the interval until ctx is done.
//
// The startup pass matters: anything that expired while the container was down
// is still on disk, and nothing else would ever collect it.
func (s *Sweeper) Run(ctx context.Context) {
	s.Once(ctx)

	t := time.NewTicker(s.interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Once(ctx)
		}
	}
}

// Once performs a single sweep.
func (s *Sweeper) Once(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()

	s.expire(ctx)
	s.collectOrphans(ctx)

	if n := s.blobs.SweepTemp(tempGrace); n > 0 {
		s.log.Info("swept abandoned uploads", "count", n)
	}
	if n, err := s.store.PurgeSessions(ctx, time.Now()); err != nil {
		s.log.Error("sweep: purge sessions", "error", err)
	} else if n > 0 {
		s.log.Info("purged expired sessions", "count", n)
	}
	if total, err := s.store.TotalSize(ctx); err == nil {
		s.quota.SetCommitted(total)
	}
}

func (s *Sweeper) expire(ctx context.Context) {
	expired, err := s.store.TakeExpired(ctx, time.Now())
	if err != nil {
		s.log.Error("sweep: take expired", "error", err)
		return
	}
	for _, f := range expired {
		reason := "time"
		if f.Downloads >= f.MaxDownloads {
			reason = "downloads_spent"
		}
		if err := s.blobs.Remove(f.StorageKey); err != nil {
			s.log.Error("sweep: remove blob", "id", f.ID, "key", f.StorageKey, "error", err)
			continue
		}
		s.log.Info("expired", "id", f.ID, "reason", reason, "size", f.Size)
	}
}

// collectOrphans removes blobs with no database row, which is what a crash
// between writing the file and inserting its row leaves behind.
func (s *Sweeper) collectOrphans(ctx context.Context) {
	keys, err := s.blobs.Keys()
	if err != nil {
		s.log.Error("sweep: list blobs", "error", err)
		return
	}
	if len(keys) == 0 {
		return
	}
	live, err := s.store.LiveKeys(ctx)
	if err != nil {
		s.log.Error("sweep: list live keys", "error", err)
		return
	}
	cutoff := time.Now().Add(-orphanGrace)
	for _, key := range keys {
		if live[key] {
			continue
		}
		f, _, err := s.blobs.Open(key)
		if err != nil {
			continue
		}
		info, err := f.Stat()
		f.Close()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if err := s.blobs.Remove(key); err != nil && !os.IsNotExist(err) {
			s.log.Error("sweep: remove orphan", "key", key, "error", err)
			continue
		}
		s.log.Warn("removed orphaned blob", "key", key, "size", info.Size())
	}
}
