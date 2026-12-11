package server

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strconv"
	"time"

	"github.com/polimo-dev/fdrop/internal/id"
	"github.com/polimo-dev/fdrop/internal/store"
)

// Stalled-transfer protection. A download holds one of the link's remaining
// slots for as long as it runs, so a client that stops reading must not be able
// to hold it forever. The deadline is rolling: it is pushed out after every
// chunk, which bounds the slowest tolerated rate (about 9KB/s) rather than the
// total duration, so a large file over hotel wifi still gets through.
const downloadChunk = 1 << 20

// downloadChunkTimeout is a variable only so tests can shorten it.
var downloadChunkTimeout = 2 * time.Minute

// handleDownload serves GET (and HEAD) /{id}.
//
// The response is the file itself, with no confirmation page in between: the
// whole point is that someone typed this URL by hand on a machine they do not
// own, and a extra click is pure friction there.
//
// Because there is no interstitial, everything that protects the download
// budget has to happen here. A download is claimed before the first byte and
// only becomes permanent once the last byte is out; HEAD and prefetch requests
// never claim one, and never receive the file either.
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	fileID := r.PathValue("id")

	// Every path through this handler waits for the same floor before writing
	// a status line, so latency does not reveal whether an ID exists.
	floor := time.Now().Add(s.cfg.TimingFloor)

	if !id.Valid(fileID) {
		s.miss(w, r, floor, fileID, "malformed")
		return
	}

	// A client that has used up its misses is refused before the lookup, not
	// after it. Limiting only the 404s would leave a scanner free to ignore
	// its 429s and keep probing: every guess that happened to be right would
	// still be answered.
	if key := s.clientKey(r); s.missLimiter.Exhausted(key) {
		waitUntil(r.Context(), floor)
		s.tooManyMisses(w, r, key, fileID)
		return
	}

	// Requests that will not receive the body only look the file up.
	probe := r.Method == http.MethodHead || isPrefetch(r)

	var (
		f   *store.File
		err error
	)
	if probe {
		f, err = s.store.Get(r.Context(), fileID, time.Now())
	} else {
		// Detached from the request on purpose. If the client hung up while
		// the claim was being written, the statement could commit and still
		// report cancellation, and the claim would be neither used nor handed
		// back. This way the claim always has a definite outcome, and a client
		// that has gone away simply fails the transfer below and is released.
		ctx, cancel := detached(r.Context(), 10*time.Second)
		f, err = s.store.Reserve(ctx, fileID, time.Now())
		cancel()
	}
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("lookup failed", "id", fileID, "error", err)
		}
		s.miss(w, r, floor, fileID, "unknown")
		return
	}

	// From here until Finish, the reservation has to be handed back on every
	// way out: a dropped connection must not cost a download, because the
	// recipient will retry the same link.
	finished := probe
	defer func() {
		if finished {
			return
		}
		ctx, cancel := detached(r.Context(), 10*time.Second)
		defer cancel()
		if err := s.store.Release(ctx, fileID); err != nil {
			s.log.Error("release failed", "id", fileID, "error", err)
		}
	}()

	if isPrefetch(r) && r.Method != http.MethodHead {
		// A speculative fetch is declined outright. Serving it the file without
		// counting it, as this handler once did, handed unlimited downloads to
		// anyone willing to add a header. A browser that is refused here simply
		// makes the real request when the user actually follows the link.
		waitUntil(r.Context(), floor)
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "text/plain; charset=utf-8")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Retry-After", "1")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "prefetch declined\n")
		s.log.Info("download", "id", fileID, "result", "prefetch", "ip", s.clientIP(r))
		return
	}

	fh, info, err := s.blobs.Open(f.StorageKey)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			// Out of file descriptors, an I/O error: the file may well still
			// be there. Fail this request and leave the link alone.
			s.log.Error("blob open failed", "id", fileID, "key", f.StorageKey, "error", err)
			waitUntil(r.Context(), floor)
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		}
		// A row without its blob means something went wrong earlier. Drop the
		// row so the link stops advertising a file that is not there.
		s.log.Error("blob missing for live row", "id", fileID, "key", f.StorageKey, "error", err)
		s.purge(r.Context(), fileID)
		s.miss(w, r, floor, fileID, "orphan")
		return
	}
	defer fh.Close()

	size := info.Size()
	if size != f.Size {
		s.log.Warn("size mismatch between database and disk",
			"id", fileID, "db", f.Size, "disk", size)
	}

	h := w.Header()
	// Always octet-stream, never the uploaded content type: serving an HTML or
	// SVG upload inline would turn this into a stored-XSS host on the same
	// origin as the drop page.
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", contentDisposition(f.Filename))
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; sandbox")
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Accept-Ranges", "none")

	waitUntil(r.Context(), floor)

	// HEAD answers with metadata only and never spends a download.
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		s.log.Info("download", "id", fileID, "result", "head", "ip", s.clientIP(r))
		return
	}

	n, err := copyWithProgressDeadline(w, fh, size)
	if err != nil {
		s.log.Info("download", "id", fileID, "result", "aborted",
			"sent", n, "size", size, "ip", s.clientIP(r))
		return
	}
	if n != size {
		s.log.Warn("short write", "id", fileID, "sent", n, "size", size)
		return
	}

	// The transfer succeeded, so the download is real. Use a detached context:
	// the client may hang up the instant it has the last byte, and the counter
	// still has to be recorded.
	ctx, cancel := detached(r.Context(), 10*time.Second)
	defer cancel()

	// Whatever Finish reports, the claim is not handed back: the file has been
	// delivered in full. If recording that failed, the worst case is a link
	// that reads as busy until it expires, which is the safe way to be wrong.
	finished = true
	spent, err := s.store.Finish(ctx, fileID)
	if err != nil {
		s.log.Error("finish failed", "id", fileID, "error", err)
		return
	}
	s.log.Info("download", "id", fileID, "result", "ok",
		"size", size, "spent", spent, "ip", s.clientIP(r))

	if spent {
		s.purge(ctx, fileID)
	}
}

// copyWithProgressDeadline streams size bytes of src to w in chunks, renewing
// the connection's write deadline before each one. A client that stops reading
// fails the transfer once a chunk has made no progress for
// downloadChunkTimeout, instead of pinning the handler indefinitely.
//
// Each chunk still goes through io.CopyN, so the kernel sendfile path stays in
// use when the transport supports it.
func copyWithProgressDeadline(w http.ResponseWriter, src io.Reader, size int64) (int64, error) {
	rc := http.NewResponseController(w)
	// Leave no deadline behind for the next request on a kept-alive connection.
	defer func() { _ = rc.SetWriteDeadline(time.Time{}) }()

	var sent int64
	for sent < size {
		// Not every ResponseWriter has a deadline to set (a test recorder, for
		// one). Streaming without one is what this handler always did.
		_ = rc.SetWriteDeadline(time.Now().Add(downloadChunkTimeout))

		n, err := io.CopyN(w, src, min(downloadChunk, size-sent))
		sent += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				// The blob is shorter than its size on record. Report the short
				// count and let the caller decide; it is not a client failure.
				return sent, nil
			}
			return sent, err
		}
	}
	return sent, nil
}

// purge deletes a row and its blob immediately, without waiting for the sweeper.
// Unlinking a file that an in-flight download still holds open is safe on Unix:
// the reader keeps its handle until it finishes.
func (s *Server) purge(ctx context.Context, fileID string) {
	ctx, cancel := detached(ctx, 10*time.Second)
	defer cancel()

	f, err := s.store.Delete(ctx, fileID)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("purge: delete row", "id", fileID, "error", err)
		}
		return
	}
	if err := s.blobs.Remove(f.StorageKey); err != nil {
		s.log.Error("purge: remove blob", "id", fileID, "key", f.StorageKey, "error", err)
	}
	s.log.Info("expired", "id", fileID, "reason", "downloads_spent", "size", f.Size)
	s.refreshQuota(ctx)
}

// miss answers a request for an ID that is not live.
//
// Expired and never-existed are the same response on purpose: telling them
// apart would confirm to a scanner which IDs used to hold something.
func (s *Server) miss(w http.ResponseWriter, r *http.Request, floor time.Time, fileID, reason string) {
	ip := s.clientIP(r)
	key := s.clientKey(r)
	// The limiter decision is taken before the delay so the wait applies to
	// throttled requests too.
	allowed := s.missLimiter.Allow(key)
	waitUntil(r.Context(), floor)

	if !allowed {
		s.tooManyMisses(w, r, key, fileID)
		return
	}

	s.log.Info("download", "id", fileID, "result", "miss", "reason", reason, "ip", ip)
	s.writeNotFound(w)
}

// tooManyMisses answers a client that has run out of misses. The response is
// the same whether or not the ID it asked for exists.
func (s *Server) tooManyMisses(w http.ResponseWriter, r *http.Request, key, fileID string) {
	w.Header().Set("Retry-After", formatSeconds(s.missLimiter.RetryAfter(key)))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, "too many requests\n")
	s.log.Warn("miss rate limited", "ip", s.clientIP(r), "id", fileID)
}

// writeNotFound renders the shared 404 page. It carries no detail about why:
// no filename, no size, no expiry reason.
func (s *Server) writeNotFound(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(notFoundPage)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusNotFound)
	_, _ = w.Write(notFoundPage)
}
