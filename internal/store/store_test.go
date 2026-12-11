package store

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func openTemp(t *testing.T) (*Store, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "test.db")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })
	return st, path
}

func insert(t *testing.T, st *Store, key string, maxDownloads int, expires time.Time) string {
	t.Helper()
	f := &File{
		StorageKey:   key,
		Filename:     "doc.txt",
		Size:         3,
		MaxDownloads: maxDownloads,
		CreatedAt:    time.Now(),
		ExpiresAt:    expires,
	}
	id, err := st.Insert(t.Context(), f, 5)
	if err != nil {
		t.Fatalf("Insert: %v", err)
	}
	return id
}

func pending(t *testing.T, st *Store, id string) int {
	t.Helper()
	var n int
	if err := st.db.QueryRowContext(t.Context(),
		`SELECT pending FROM files WHERE id = ?`, id).Scan(&n); err != nil {
		t.Fatalf("read pending: %v", err)
	}
	return n
}

func TestReserveHoldsASlotUntilFinishOrRelease(t *testing.T) {
	st, _ := openTemp(t)
	ctx, now := t.Context(), time.Now()
	id := insert(t, st, "k1", 2, now.Add(time.Hour))

	for i := 0; i < 2; i++ {
		if _, err := st.Reserve(ctx, id, now); err != nil {
			t.Fatalf("Reserve %d: %v", i+1, err)
		}
	}
	if _, err := st.Reserve(ctx, id, now); !errors.Is(err, ErrNotFound) {
		t.Fatalf("third Reserve on a 2-download link: err = %v, want ErrNotFound", err)
	}
	// Still listed and still reachable for metadata: nothing has completed.
	if _, err := st.Get(ctx, id, now); err != nil {
		t.Errorf("Get while transfers are in flight: %v", err)
	}

	// One transfer is dropped: its slot comes back.
	if err := st.Release(ctx, id); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if _, err := st.Reserve(ctx, id, now); err != nil {
		t.Fatalf("Reserve after Release: %v", err)
	}

	spent, err := st.Finish(ctx, id)
	if err != nil || spent {
		t.Fatalf("first Finish: spent = %v, err = %v; want false, nil", spent, err)
	}
	spent, err = st.Finish(ctx, id)
	if err != nil || !spent {
		t.Fatalf("second Finish: spent = %v, err = %v; want true, nil", spent, err)
	}
	if _, err := st.Reserve(ctx, id, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("Reserve on a spent link: err = %v, want ErrNotFound", err)
	}
	if n := pending(t, st, id); n != 0 {
		t.Errorf("pending = %d after every transfer ended, want 0", n)
	}
}

func TestReserveRefusesExpiredAndUnknown(t *testing.T) {
	st, _ := openTemp(t)
	ctx, now := t.Context(), time.Now()
	id := insert(t, st, "k1", 5, now.Add(-time.Minute))

	if _, err := st.Reserve(ctx, id, now); !errors.Is(err, ErrNotFound) {
		t.Errorf("Reserve on an expired link: err = %v, want ErrNotFound", err)
	}
	if _, err := st.Reserve(ctx, "zzzzz", now); !errors.Is(err, ErrNotFound) {
		t.Errorf("Reserve on an unknown id: err = %v, want ErrNotFound", err)
	}
}

func TestReserveIsAtomicUnderConcurrency(t *testing.T) {
	const allowed, callers = 3, 40

	st, _ := openTemp(t)
	now := time.Now()
	id := insert(t, st, "k1", allowed, now.Add(time.Hour))

	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		won int
	)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := st.Reserve(context.Background(), id, now); err == nil {
				mu.Lock()
				won++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	if won != allowed {
		t.Errorf("%d of %d concurrent Reserve calls succeeded, want exactly %d", won, callers, allowed)
	}
}

func TestReleaseAndFinishTolerateAMissingRow(t *testing.T) {
	st, _ := openTemp(t)
	ctx := t.Context()

	if err := st.Release(ctx, "zzzzz"); err != nil {
		t.Errorf("Release on a missing row: %v", err)
	}
	spent, err := st.Finish(ctx, "zzzzz")
	if err != nil || spent {
		t.Errorf("Finish on a missing row: spent = %v, err = %v; want false, nil", spent, err)
	}
}

// A reservation belongs to a transfer in the process that made it. After a
// restart nothing is streaming, so nothing may still be held.
func TestOpenClearsReservationsLeftByAPreviousProcess(t *testing.T) {
	st, path := openTemp(t)
	ctx, now := t.Context(), time.Now()
	id := insert(t, st, "k1", 1, now.Add(time.Hour))
	if _, err := st.Reserve(ctx, id, now); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	st.Close()

	st2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	t.Cleanup(func() { st2.Close() })
	if _, err := st2.Reserve(ctx, id, now); err != nil {
		t.Errorf("Reserve after restart: %v (a reservation outlived its process)", err)
	}
}

// A database written by a build that predates the pending column must open and
// keep its links.
func TestOpenMigratesADatabaseWithoutPending(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatalf("open raw: %v", err)
	}
	now := time.Now()
	_, err = db.Exec(`
CREATE TABLE files (
	id            TEXT    PRIMARY KEY,
	storage_key   TEXT    NOT NULL UNIQUE,
	filename      TEXT    NOT NULL,
	size          INTEGER NOT NULL,
	downloads     INTEGER NOT NULL DEFAULT 0,
	max_downloads INTEGER NOT NULL,
	created_at    INTEGER NOT NULL,
	expires_at    INTEGER NOT NULL
) STRICT;
INSERT INTO files VALUES ('abcde', 'k1', 'old.txt', 3, 1, 3, ?, ?);`,
		now.Unix(), now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("seed old schema: %v", err)
	}
	db.Close()

	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open on an old database: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	f, err := st.Reserve(t.Context(), "abcde", now)
	if err != nil {
		t.Fatalf("Reserve on a migrated row: %v", err)
	}
	if f.Filename != "old.txt" || f.Downloads != 1 || f.MaxDownloads != 3 {
		t.Errorf("migrated row = %+v, want old.txt with 1 of 3 downloads used", f)
	}

	// Opening again must not try to add the column a second time.
	st.Close()
	st3, err := Open(path)
	if err != nil {
		t.Fatalf("second Open after migration: %v", err)
	}
	st3.Close()
}
