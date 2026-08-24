// Package blob stores uploaded file bytes on disk.
//
// Nothing user-controlled ever reaches the filesystem: files are named by a
// random hex key generated here, and the original filename lives only in the
// database. That removes path traversal as a category rather than trying to
// sanitize it away.
package blob

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// keyLen is the hex length of a storage key (16 random bytes).
const keyLen = 32

// ErrBadKey is returned when a key is not a well-formed storage key.
var ErrBadKey = errors.New("blob: malformed storage key")

// Store owns the files/ and tmp/ directories under the data directory.
//
// Blobs live in their own directory rather than beside the database on
// purpose: the sweeper deletes anything in files/ that has no matching row,
// and pointing that at the directory holding fdrop.db would leave a name
// filter as the only thing standing between the sweeper and the database.
type Store struct {
	filesDir string
	tmpDir   string
}

// New prepares the on-disk layout under dataDir.
//
// tmp/ is a sibling of files/ on the same filesystem so that committing an
// upload is a rename, not a copy.
func New(dataDir string) (*Store, error) {
	s := &Store{
		filesDir: filepath.Join(dataDir, "files"),
		tmpDir:   filepath.Join(dataDir, "tmp"),
	}
	for _, dir := range []string{dataDir, s.filesDir, s.tmpDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("blob: create %s: %w", dir, err)
		}
	}
	return s, nil
}

// NewKey returns a fresh random storage key.
func NewKey() (string, error) {
	b := make([]byte, keyLen/2)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("blob: read random: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ValidKey reports whether k is a syntactically valid storage key. Every path
// built from a key goes through this first.
func ValidKey(k string) bool {
	if len(k) != keyLen {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Store) path(key string) (string, error) {
	if !ValidKey(key) {
		return "", ErrBadKey
	}
	return filepath.Join(s.filesDir, key), nil
}

// Temp is an in-progress upload. Bytes are streamed into the tmp directory and
// only moved into files/ once the whole transfer has succeeded, so a truncated
// upload can never be served as a complete file.
type Temp struct {
	f     *os.File
	path  string
	store *Store
	done  bool
}

// NewTemp creates a scratch file for an upload in progress.
func (s *Store) NewTemp() (*Temp, error) {
	f, err := os.CreateTemp(s.tmpDir, "up-*")
	if err != nil {
		return nil, fmt.Errorf("blob: create temp: %w", err)
	}
	return &Temp{f: f, path: f.Name(), store: s}, nil
}

// File exposes the underlying handle for streaming writes.
func (t *Temp) File() *os.File { return t.f }

// Commit flushes the file to stable storage and moves it under key.
func (t *Temp) Commit(key string) error {
	dst, err := t.store.path(key)
	if err != nil {
		return err
	}
	if err := t.f.Sync(); err != nil {
		return fmt.Errorf("blob: sync: %w", err)
	}
	if err := t.f.Close(); err != nil {
		return fmt.Errorf("blob: close: %w", err)
	}
	if err := os.Rename(t.path, dst); err != nil {
		return fmt.Errorf("blob: rename: %w", err)
	}
	if err := os.Chmod(dst, 0o600); err != nil {
		return fmt.Errorf("blob: chmod: %w", err)
	}
	t.done = true
	return nil
}

// Cleanup removes the scratch file unless it was committed. Safe to defer
// unconditionally.
func (t *Temp) Cleanup() {
	if t.done {
		return
	}
	t.f.Close()
	os.Remove(t.path)
}

// Open returns a readable handle and the file's stat info.
func (s *Store) Open(key string) (*os.File, fs.FileInfo, error) {
	p, err := s.path(key)
	if err != nil {
		return nil, nil, err
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, st, nil
}

// Remove deletes the stored file. A missing file is not an error: the caller
// wanted it gone, and it is.
func (s *Store) Remove(key string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("blob: remove: %w", err)
	}
	return nil
}

// Keys lists every storage key currently on disk.
func (s *Store) Keys() ([]string, error) {
	entries, err := os.ReadDir(s.filesDir)
	if err != nil {
		return nil, fmt.Errorf("blob: read dir: %w", err)
	}
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() && ValidKey(e.Name()) {
			keys = append(keys, e.Name())
		}
	}
	return keys, nil
}

// SweepTemp removes scratch files abandoned by a crash or a killed process.
func (s *Store) SweepTemp(olderThan time.Duration) int {
	entries, err := os.ReadDir(s.tmpDir)
	if err != nil {
		return 0
	}
	cutoff := time.Now().Add(-olderThan)
	removed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "up-") {
			continue
		}
		info, err := e.Info()
		if err != nil || info.ModTime().After(cutoff) {
			continue
		}
		if os.Remove(filepath.Join(s.tmpDir, e.Name())) == nil {
			removed++
		}
	}
	return removed
}
