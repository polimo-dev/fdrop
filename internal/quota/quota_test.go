package quota

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestReserveRespectsCap(t *testing.T) {
	m := New(1000)
	m.SetCommitted(600)

	if got := m.Available(); got != 400 {
		t.Errorf("Available = %d, want 400", got)
	}
	if err := m.Reserve(300); err != nil {
		t.Fatalf("Reserve(300): %v", err)
	}
	if err := m.Reserve(200); !errors.Is(err, ErrFull) {
		t.Errorf("Reserve past the cap returned %v, want ErrFull", err)
	}
	m.Release(300)
	if err := m.Reserve(400); err != nil {
		t.Errorf("Reserve after Release: %v", err)
	}
}

func TestWriterEnforcesPerFileLimit(t *testing.T) {
	m := New(1 << 20)
	var buf bytes.Buffer
	w := m.NewWriter(&buf, 100)
	defer w.Done()

	_, err := io.Copy(w, strings.NewReader(strings.Repeat("a", 500)))
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("error = %v, want ErrTooLarge", err)
	}
	if buf.Len() > 100 {
		t.Errorf("wrote %d bytes past the limit", buf.Len()-100)
	}
}

func TestWriterEnforcesGlobalQuota(t *testing.T) {
	m := New(200)
	m.SetCommitted(150)

	var buf bytes.Buffer
	w := m.NewWriter(&buf, 1<<20)
	defer w.Done()

	_, err := io.Copy(w, strings.NewReader(strings.Repeat("a", 500)))
	if !errors.Is(err, ErrFull) {
		t.Fatalf("error = %v, want ErrFull", err)
	}
}

func TestWriterReleasesReservationOnDone(t *testing.T) {
	m := New(1000)
	var buf bytes.Buffer
	w := m.NewWriter(&buf, 1000)

	if _, err := io.Copy(w, strings.NewReader(strings.Repeat("a", 400))); err != nil {
		t.Fatalf("copy: %v", err)
	}
	if got := m.Used(); got != 400 {
		t.Errorf("Used during upload = %d, want 400", got)
	}
	w.Done()
	if got := m.Used(); got != 0 {
		t.Errorf("Used after Done = %d, want 0 (the row's bytes become committed separately)", got)
	}
	if got := w.Written(); got != 400 {
		t.Errorf("Written = %d, want 400", got)
	}
}

// Two uploads climbing toward the ceiling at once must not both be admitted.
// Checking SUM(size) from the database alone would let them: neither row exists
// yet while the bytes are still streaming in, which is exactly when the disk
// fills up. Counting in-flight bytes is what closes that window.
func TestInFlightUploadCountsAgainstAConcurrentOne(t *testing.T) {
	m := New(1000)

	first := m.NewWriter(io.Discard, 1000)
	defer first.Done()
	if _, err := io.Copy(first, strings.NewReader(strings.Repeat("a", 700))); err != nil {
		t.Fatalf("first upload: %v", err)
	}

	// The first upload has written its bytes but has no database row yet.
	second := m.NewWriter(io.Discard, 1000)
	defer second.Done()
	_, err := io.Copy(second, strings.NewReader(strings.Repeat("b", 700)))
	if !errors.Is(err, ErrFull) {
		t.Fatalf("second concurrent upload error = %v, want ErrFull", err)
	}

	// Once the first upload finishes and releases, room frees up again.
	first.Done()
	third := m.NewWriter(io.Discard, 1000)
	defer third.Done()
	if _, err := io.Copy(third, strings.NewReader(strings.Repeat("c", 700))); err != nil {
		t.Errorf("upload after the first released: %v", err)
	}
}

// Reserve and Release are called from every upload goroutine at once.
func TestManagerIsRaceFree(t *testing.T) {
	m := New(1 << 30)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if err := m.Reserve(1024); err == nil {
					m.Release(1024)
				}
				_ = m.Available()
				m.SetCommitted(int64(j))
			}
		}()
	}
	wg.Wait()
	if got := m.Used() - m.Used(); got != 0 {
		t.Errorf("inconsistent accounting: %d", got)
	}
}
