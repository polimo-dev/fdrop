// Package store is the SQLite persistence layer.
//
// modernc.org/sqlite is used rather than mattn/go-sqlite3 because it is pure
// Go: CGO_ENABLED=0 keeps the build a single static cross-compiled binary and
// the runtime image down to a few megabytes.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/polimo-dev/fdrop/internal/blob"
	"github.com/polimo-dev/fdrop/internal/id"

	_ "modernc.org/sqlite"
)

// ErrNotFound means the ID does not exist, or exists but is spent or expired.
// Callers must not distinguish these cases to the client: doing so would tell a
// scanner which IDs were once real.
var ErrNotFound = errors.New("store: not found")

// ErrAdminExists means setup has already been completed. Returned rather than
// overwriting, so a public setup page cannot be used to seize an instance that
// is already claimed.
var ErrAdminExists = errors.New("store: administrator already configured")

// idAttempts bounds regeneration when the UNIQUE constraint rejects an ID.
const idAttempts = 10

// File is one stored upload.
type File struct {
	ID           string
	StorageKey   string
	Filename     string
	Size         int64
	Downloads    int
	MaxDownloads int
	CreatedAt    time.Time
	ExpiresAt    time.Time
}

// Remaining is how many downloads are still allowed.
func (f *File) Remaining() int {
	if n := f.MaxDownloads - f.Downloads; n > 0 {
		return n
	}
	return 0
}

// Store wraps the database handle.
type Store struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS files (
	id            TEXT    PRIMARY KEY,
	storage_key   TEXT    NOT NULL UNIQUE,
	filename      TEXT    NOT NULL,
	size          INTEGER NOT NULL,
	downloads     INTEGER NOT NULL DEFAULT 0,
	max_downloads INTEGER NOT NULL,
	created_at    INTEGER NOT NULL,
	expires_at    INTEGER NOT NULL,
	pending       INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE INDEX IF NOT EXISTS idx_files_expires_at ON files(expires_at);

-- Exactly one administrator, enforced by the CHECK: there is no user model
-- here, just the single credential chosen on first run.
CREATE TABLE IF NOT EXISTS admin (
	id            INTEGER PRIMARY KEY CHECK (id = 1),
	username      TEXT    NOT NULL,
	password_hash TEXT    NOT NULL,
	created_at    INTEGER NOT NULL,
	updated_at    INTEGER NOT NULL
) STRICT;

-- Only the digest of a session token is stored, never the token itself.
CREATE TABLE IF NOT EXISTS sessions (
	token_hash TEXT    PRIMARY KEY,
	csrf       TEXT    NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
`

// Open connects to the database at path and applies the schema.
func Open(path string) (*Store, error) {
	// WAL keeps a slow reader from blocking the sweeper; synchronous=NORMAL is
	// the right trade for a service where the files themselves are ephemeral.
	// A 2MB page cache is plenty for a table this small, and the difference
	// matters on a memory-constrained host.
	dsn := "file:" + url.PathEscape(path) + "?" + strings.Join([]string{
		"_pragma=busy_timeout(10000)",
		"_pragma=journal_mode(WAL)",
		"_pragma=synchronous(NORMAL)",
		"_pragma=foreign_keys(1)",
		"_pragma=cache_size(-2000)",
		"_txlock=immediate",
	}, "&")

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: ping: %w", err)
	}
	if _, err := db.ExecContext(ctx, schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: migrate: %w", err)
	}
	if err := migrate(ctx, db); err != nil {
		db.Close()
		return nil, err
	}
	// A reservation only means something while the process that made it is
	// still streaming. Whatever is left over belongs to transfers that died
	// with the previous process.
	if _, err := db.ExecContext(ctx, `UPDATE files SET pending = 0 WHERE pending <> 0`); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: reset reservations: %w", err)
	}
	return &Store{db: db}, nil
}

// migrate brings a database created by an older build up to the current
// schema. CREATE TABLE IF NOT EXISTS leaves an existing table untouched, so
// columns added since have to be added here.
func migrate(ctx context.Context, db *sql.DB) error {
	var n int
	err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM pragma_table_info('files') WHERE name = 'pending'`).Scan(&n)
	if err != nil {
		return fmt.Errorf("store: inspect schema: %w", err)
	}
	if n == 0 {
		if _, err := db.ExecContext(ctx,
			`ALTER TABLE files ADD COLUMN pending INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("store: add pending column: %w", err)
		}
	}
	return nil
}

// Close releases the database handle.
func (s *Store) Close() error { return s.db.Close() }

// Ping checks that the database still answers. Used by /healthz.
func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

// Insert stores metadata for an upload, minting a fresh ID of idLength chars.
//
// Collisions are resolved by the UNIQUE constraint rather than a read-then-write
// check, which would be racy: on a constraint violation the ID is simply
// regenerated. At 34^5 combinations a retry is already rare.
func (s *Store) Insert(ctx context.Context, f *File, idLength int) (string, error) {
	for attempt := 0; attempt < idAttempts; attempt++ {
		newID, err := id.NewUsable(idLength)
		if err != nil {
			return "", err
		}
		_, err = s.db.ExecContext(ctx,
			`INSERT INTO files (id, storage_key, filename, size, downloads, max_downloads, created_at, expires_at)
			 VALUES (?, ?, ?, ?, 0, ?, ?, ?)`,
			newID, f.StorageKey, f.Filename, f.Size, f.MaxDownloads,
			f.CreatedAt.Unix(), f.ExpiresAt.Unix())
		if err == nil {
			f.ID = newID
			return newID, nil
		}
		if !isUniqueViolation(err) {
			return "", fmt.Errorf("store: insert: %w", err)
		}
	}
	return "", fmt.Errorf("store: could not find a free id after %d attempts", idAttempts)
}

func isUniqueViolation(err error) bool {
	// modernc.org/sqlite reports constraint failures in the message; matching on
	// text avoids importing the driver's error type into this layer.
	return strings.Contains(strings.ToUpper(err.Error()), "UNIQUE CONSTRAINT")
}

func isConstraintViolation(err error) bool {
	return strings.Contains(strings.ToUpper(err.Error()), "CONSTRAINT FAILED")
}

const selectCols = `id, storage_key, filename, size, downloads, max_downloads, created_at, expires_at`

func scanFile(row interface{ Scan(...any) error }) (*File, error) {
	var f File
	var created, expires int64
	if err := row.Scan(&f.ID, &f.StorageKey, &f.Filename, &f.Size,
		&f.Downloads, &f.MaxDownloads, &created, &expires); err != nil {
		return nil, err
	}
	f.CreatedAt = time.Unix(created, 0).UTC()
	f.ExpiresAt = time.Unix(expires, 0).UTC()
	return &f, nil
}

// Get returns a file only if it is still live: not expired and with downloads
// left. Anything else is ErrNotFound.
func (s *Store) Get(ctx context.Context, fileID string, now time.Time) (*File, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+selectCols+` FROM files
		 WHERE id = ? AND expires_at > ? AND downloads < max_downloads`,
		fileID, now.Unix())
	f, err := scanFile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get: %w", err)
	}
	return f, nil
}

// Reserve claims one of the file's remaining downloads for a transfer that is
// about to start, and returns the file. ErrNotFound means there is nothing left
// to claim: the ID is unknown, expired, spent, or every remaining download is
// already being streamed to someone else.
//
// Claiming before the first byte is what makes the limit hold under
// concurrency. Counting only when a transfer finishes would let any number of
// requests that start together all pass the check and all receive the file.
// The claim is a single conditional UPDATE, so two requests cannot both take
// the last one.
//
// Every successful Reserve must be followed by exactly one Finish or Release.
func (s *Store) Reserve(ctx context.Context, fileID string, now time.Time) (*File, error) {
	row := s.db.QueryRowContext(ctx,
		`UPDATE files SET pending = pending + 1
		 WHERE id = ? AND expires_at > ? AND downloads + pending < max_downloads
		 RETURNING `+selectCols,
		fileID, now.Unix())
	f, err := scanFile(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: reserve: %w", err)
	}
	return f, nil
}

// Finish turns a reservation into a completed download. spent reports that it
// was the last one allowed, so the caller should delete the file.
func (s *Store) Finish(ctx context.Context, fileID string) (spent bool, err error) {
	var downloads, max int
	err = s.db.QueryRowContext(ctx,
		`UPDATE files SET downloads = downloads + 1, pending = MAX(pending - 1, 0)
		 WHERE id = ?
		 RETURNING downloads, max_downloads`, fileID).
		Scan(&downloads, &max)
	if errors.Is(err, sql.ErrNoRows) {
		// Expired and swept, or deleted by hand, while the transfer ran.
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("store: finish: %w", err)
	}
	return downloads >= max, nil
}

// Release gives back a reservation whose transfer did not complete, so a
// dropped connection does not cost a download.
func (s *Store) Release(ctx context.Context, fileID string) error {
	if _, err := s.db.ExecContext(ctx,
		`UPDATE files SET pending = pending - 1 WHERE id = ? AND pending > 0`, fileID); err != nil {
		return fmt.Errorf("store: release: %w", err)
	}
	return nil
}

// Delete removes a row and returns it, so the caller can unlink the blob.
// Deleting an unknown ID is ErrNotFound.
func (s *Store) Delete(ctx context.Context, fileID string) (*File, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback()

	f, err := scanFile(tx.QueryRowContext(ctx,
		`SELECT `+selectCols+` FROM files WHERE id = ?`, fileID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: delete lookup: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM files WHERE id = ?`, fileID); err != nil {
		return nil, fmt.Errorf("store: delete: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit: %w", err)
	}
	return f, nil
}

// List returns every live file, newest first.
func (s *Store) List(ctx context.Context, now time.Time) ([]*File, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+selectCols+` FROM files
		 WHERE expires_at > ? AND downloads < max_downloads
		 ORDER BY created_at DESC`, now.Unix())
	if err != nil {
		return nil, fmt.Errorf("store: list: %w", err)
	}
	defer rows.Close()

	var out []*File
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			return nil, fmt.Errorf("store: list scan: %w", err)
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// TotalSize sums the bytes of every row, live or not. Rows that are expired but
// not yet swept still occupy disk, so they count against the quota.
func (s *Store) TotalSize(ctx context.Context) (int64, error) {
	var total int64
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(SUM(size), 0) FROM files`).Scan(&total)
	if err != nil {
		return 0, fmt.Errorf("store: total size: %w", err)
	}
	return total, nil
}

// TakeExpired removes every row past its deadline or out of downloads and
// returns them so their blobs can be unlinked.
//
// Removal happens in the same transaction as the read, so a concurrent sweep
// cannot hand the same rows to two deleters.
func (s *Store) TakeExpired(ctx context.Context, now time.Time) ([]*File, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback()

	rows, err := tx.QueryContext(ctx,
		`SELECT `+selectCols+` FROM files
		 WHERE expires_at <= ? OR downloads >= max_downloads`, now.Unix())
	if err != nil {
		return nil, fmt.Errorf("store: expired: %w", err)
	}
	var expired []*File
	for rows.Next() {
		f, err := scanFile(rows)
		if err != nil {
			rows.Close()
			return nil, fmt.Errorf("store: expired scan: %w", err)
		}
		expired = append(expired, f)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(expired) == 0 {
		return nil, nil
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM files WHERE expires_at <= ? OR downloads >= max_downloads`,
		now.Unix()); err != nil {
		return nil, fmt.Errorf("store: expired delete: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit: %w", err)
	}
	return expired, nil
}

// LiveKeys returns the storage keys of every row in the table, used to find
// orphaned blobs left behind by a crash mid-upload.
func (s *Store) LiveKeys(ctx context.Context) (map[string]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT storage_key FROM files`)
	if err != nil {
		return nil, fmt.Errorf("store: keys: %w", err)
	}
	defer rows.Close()

	keys := make(map[string]bool)
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, fmt.Errorf("store: keys scan: %w", err)
		}
		if blob.ValidKey(k) {
			keys[k] = true
		}
	}
	return keys, rows.Err()
}

// ---------------------------------------------------------------- admin

// Admin is the single administrator credential.
type Admin struct {
	Username     string
	PasswordHash string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// AdminExists reports whether setup has been completed.
func (s *Store) AdminExists(ctx context.Context) (bool, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM admin`).Scan(&n); err != nil {
		return false, fmt.Errorf("store: admin exists: %w", err)
	}
	return n > 0, nil
}

// GetAdmin returns the configured administrator, or ErrNotFound before setup.
func (s *Store) GetAdmin(ctx context.Context) (*Admin, error) {
	var a Admin
	var created, updated int64
	err := s.db.QueryRowContext(ctx,
		`SELECT username, password_hash, created_at, updated_at FROM admin WHERE id = 1`).
		Scan(&a.Username, &a.PasswordHash, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get admin: %w", err)
	}
	a.CreatedAt = time.Unix(created, 0).UTC()
	a.UpdatedAt = time.Unix(updated, 0).UTC()
	return &a, nil
}

// CreateAdmin completes setup. The id = 1 primary key is what makes this safe
// against two setup requests racing: the second one loses and gets
// ErrAdminExists rather than replacing the first.
func (s *Store) CreateAdmin(ctx context.Context, username, passwordHash string, now time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO admin (id, username, password_hash, created_at, updated_at)
		 VALUES (1, ?, ?, ?, ?)`,
		username, passwordHash, now.Unix(), now.Unix())
	if err != nil {
		if isUniqueViolation(err) || isConstraintViolation(err) {
			return ErrAdminExists
		}
		return fmt.Errorf("store: create admin: %w", err)
	}
	return nil
}

// SetAdminPassword replaces the stored hash.
func (s *Store) SetAdminPassword(ctx context.Context, passwordHash string, now time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE admin SET password_hash = ?, updated_at = ? WHERE id = 1`,
		passwordHash, now.Unix())
	if err != nil {
		return fmt.Errorf("store: set password: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// -------------------------------------------------------------- sessions

// Session is a live browser session.
type Session struct {
	TokenHash string
	CSRF      string
	ExpiresAt time.Time
}

// CreateSession records a new session by token digest.
func (s *Store) CreateSession(ctx context.Context, tokenHash, csrf string, now, expires time.Time) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (token_hash, csrf, created_at, expires_at) VALUES (?, ?, ?, ?)`,
		tokenHash, csrf, now.Unix(), expires.Unix())
	if err != nil {
		return fmt.Errorf("store: create session: %w", err)
	}
	return nil
}

// GetSession returns a session only while it is still valid.
func (s *Store) GetSession(ctx context.Context, tokenHash string, now time.Time) (*Session, error) {
	var sess Session
	var expires int64
	err := s.db.QueryRowContext(ctx,
		`SELECT token_hash, csrf, expires_at FROM sessions WHERE token_hash = ? AND expires_at > ?`,
		tokenHash, now.Unix()).Scan(&sess.TokenHash, &sess.CSRF, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get session: %w", err)
	}
	sess.ExpiresAt = time.Unix(expires, 0).UTC()
	return &sess, nil
}

// DeleteSession ends one session.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE token_hash = ?`, tokenHash); err != nil {
		return fmt.Errorf("store: delete session: %w", err)
	}
	return nil
}

// DeleteAllSessions ends every session. Used after a password change, so a
// session stolen earlier does not survive the very act meant to shut it out.
func (s *Store) DeleteAllSessions(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM sessions`); err != nil {
		return fmt.Errorf("store: delete sessions: %w", err)
	}
	return nil
}

// PurgeSessions drops expired rows and reports how many went.
func (s *Store) PurgeSessions(ctx context.Context, now time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM sessions WHERE expires_at <= ?`, now.Unix())
	if err != nil {
		return 0, fmt.Errorf("store: purge sessions: %w", err)
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
