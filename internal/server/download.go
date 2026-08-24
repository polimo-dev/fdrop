package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/polimo-dev/fdrop/internal/id"
	"github.com/polimo-dev/fdrop/internal/store"
)

// handleDownload serves GET (and HEAD) /{id}.
//
// The response is the file itself, with no confirmation page in between: the
// whole point is that someone typed this URL by hand on a machine they do not
// own, and a extra click is pure friction there.
//
// Because there is no interstitial, everything that protects the download
// budget has to happen here: HEAD and prefetch requests are served without
// spending a download, and the counter only moves once the last byte is out.
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	fileID := r.PathValue("id")

	// Every path through this handler waits for the same floor before writing
	// a status line, so latency does not reveal whether an ID exists.
	floor := time.Now().Add(s.cfg.TimingFloor)

	if !id.Valid(fileID) {
		s.miss(w, r, floor, fileID, "malformed")
		return
	}

	f, err := s.store.Get(r.Context(), fileID, time.Now())
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("lookup failed", "id", fileID, "error", err)
		}
		s.miss(w, r, floor, fileID, "unknown")
		return
	}

	fh, info, err := s.blobs.Open(f.StorageKey)
	if err != nil {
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

	// HEAD answers with metadata only and never spends a download. net/http
	// would discard the body anyway, but io.Copy would still report a full
	// write and the counter would move.
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		s.log.Info("download", "id", fileID, "result", "head", "ip", s.clientIP(r))
		return
	}

	prefetch := isPrefetch(r)

	n, err := io.Copy(w, fh)
	if err != nil {
		// A dropped connection must not cost a download; the recipient will
		// retry the same link.
		s.log.Info("download", "id", fileID, "result", "aborted",
			"sent", n, "size", size, "ip", s.clientIP(r))
		return
	}
	if n != size {
		s.log.Warn("short write", "id", fileID, "sent", n, "size", size)
		return
	}
	if prefetch {
		s.log.Info("download", "id", fileID, "result", "prefetch", "ip", s.clientIP(r))
		return
	}

	// The transfer succeeded, so the download is real. Use a detached context:
	// the client may hang up the instant it has the last byte, and the counter
	// still has to be recorded.
	ctx, cancel := detached(r.Context(), 10*time.Second)
	defer cancel()

	spent, err := s.store.Consume(ctx, fileID)
	if err != nil {
		s.log.Error("consume failed", "id", fileID, "error", err)
		return
	}
	s.log.Info("download", "id", fileID, "result", "ok",
		"size", size, "spent", spent, "ip", s.clientIP(r))

	if spent {
		s.purge(ctx, fileID)
	}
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
	// The limiter decision is taken before the delay so the wait applies to
	// throttled requests too.
	allowed := s.missLimiter.Allow(ip)
	waitUntil(r.Context(), floor)

	if !allowed {
		w.Header().Set("Retry-After", formatSeconds(s.missLimiter.RetryAfter(ip)))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "too many requests\n")
		s.log.Warn("miss rate limited", "ip", ip, "id", fileID)
		return
	}

	s.log.Info("download", "id", fileID, "result", "miss", "reason", reason, "ip", ip)
	s.writeNotFound(w)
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
