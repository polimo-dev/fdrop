package server

import (
	"context"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/polimo-dev/fdrop/internal/blob"
	"github.com/polimo-dev/fdrop/internal/config"
	"github.com/polimo-dev/fdrop/internal/id"
	"github.com/polimo-dev/fdrop/internal/quota"
	"github.com/polimo-dev/fdrop/internal/store"
)

// formSlack is the multipart framing and small fields that ride along with the
// file itself, allowed on top of the per-file byte limit.
const formSlack = 1 << 20

// fieldLimit caps a non-file form field. These are two numbers and a duration.
const fieldLimit = 4 << 10

type fileJSON struct {
	ID           string `json:"id"`
	URL          string `json:"url"`
	Filename     string `json:"filename"`
	Size         int64  `json:"size"`
	Downloads    int    `json:"downloads"`
	MaxDownloads int    `json:"max_downloads"`
	CreatedAt    int64  `json:"created_at"`
	ExpiresAt    int64  `json:"expires_at"`
}

func (s *Server) toJSON(f *store.File) fileJSON {
	return fileJSON{
		ID:           f.ID,
		URL:          s.cfg.LinkFor(f.ID),
		Filename:     f.Filename,
		Size:         f.Size,
		Downloads:    f.Downloads,
		MaxDownloads: f.MaxDownloads,
		CreatedAt:    f.CreatedAt.Unix(),
		ExpiresAt:    f.ExpiresAt.Unix(),
	}
}

type listJSON struct {
	Files  []fileJSON `json:"files"`
	Used   int64      `json:"used_bytes"`
	Total  int64      `json:"total_bytes"`
	Limits limitsJSON `json:"limits"`
}

type limitsJSON struct {
	MaxFileBytes     int64  `json:"max_file_bytes"`
	DefaultDownloads int    `json:"default_downloads"`
	DefaultExpiry    string `json:"default_expiry"`
	MinExpiry        string `json:"min_expiry"`
	MaxExpiry        string `json:"max_expiry"`
	MaxDownloads     int    `json:"max_downloads"`
	IDLength         int    `json:"id_length"`
	BaseURL          string `json:"base_url"`
	AuthEnabled      bool   `json:"auth_enabled"`
}

// shortDuration renders a duration in its most compact single-unit form.
//
// time.Duration.String() always spells out every unit ("1h0m0s"), which is a
// valid duration but matches none of the drop page's <option value> strings —
// so the configured default would silently fail to select. Both forms parse,
// but only this one round-trips through the UI.
func shortDuration(d time.Duration) string {
	switch {
	case d == 0:
		return "0s"
	case d%time.Hour == 0:
		return strconv.FormatInt(int64(d/time.Hour), 10) + "h"
	case d%time.Minute == 0:
		return strconv.FormatInt(int64(d/time.Minute), 10) + "m"
	case d%time.Second == 0:
		return strconv.FormatInt(int64(d/time.Second), 10) + "s"
	default:
		return d.String()
	}
}

func (s *Server) limits() limitsJSON {
	return limitsJSON{
		MaxFileBytes:     s.cfg.MaxFileBytes,
		DefaultDownloads: s.cfg.DefaultDownloads,
		DefaultExpiry:    shortDuration(s.cfg.DefaultExpiry),
		MinExpiry:        shortDuration(config.MinExpiry),
		MaxExpiry:        shortDuration(config.MaxExpiry),
		MaxDownloads:     config.MaxDownloads,
		IDLength:         s.cfg.IDLength,
		BaseURL:          s.cfg.BaseURL,
		AuthEnabled:      s.cfg.AuthEnabled,
	}
}

// handleList returns every live link plus current storage usage.
func (s *Server) handleList(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) {
		return
	}
	files, err := s.store.List(r.Context(), time.Now())
	if err != nil {
		s.log.Error("list failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not load the list.")
		return
	}
	out := make([]fileJSON, 0, len(files))
	for _, f := range files {
		out = append(out, s.toJSON(f))
	}
	writeJSON(w, http.StatusOK, listJSON{
		Files:  out,
		Used:   s.quota.Used(),
		Total:  s.quota.Cap(),
		Limits: s.limits(),
	})
}

// handleDelete removes a link and its bytes on demand.
func (s *Server) handleDelete(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) || !s.checkWrite(w, r) {
		return
	}
	fileID := r.PathValue("id")
	if !id.Valid(fileID) {
		writeAPIError(w, http.StatusBadRequest, "Invalid ID.")
		return
	}
	f, err := s.store.Delete(r.Context(), fileID)
	if errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusNotFound, "Already deleted, or it never existed.")
		return
	}
	if err != nil {
		s.log.Error("delete failed", "id", fileID, "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not delete.")
		return
	}
	if err := s.blobs.Remove(f.StorageKey); err != nil {
		s.log.Error("delete blob failed", "id", fileID, "error", err)
	}
	s.log.Info("deleted", "id", fileID, "size", f.Size, "reason", "manual")
	s.refreshQuota(r.Context())
	w.WriteHeader(http.StatusNoContent)
}

// handleUpload accepts one file and returns its short link.
//
// The body is consumed as a stream. ParseMultipartForm would buffer the whole
// upload before the handler ever ran, which on a 1GB host shared with other
// services is a straight path to the OOM killer.
func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	if !s.requireAuth(w, r) || !s.checkWrite(w, r) {
		return
	}
	ip, client := s.clientIP(r), s.clientKey(r)
	if !s.uploadLimiter.Allow(client) {
		w.Header().Set("Retry-After", formatSeconds(s.uploadLimiter.RetryAfter(client)))
		writeAPIError(w, http.StatusTooManyRequests, "Too many requests. Try again in a moment.")
		return
	}

	// Concurrency is capped low on purpose: this is meant to run on a small
	// VM where a couple of simultaneous streams already saturate the CPU.
	slotCtx, cancelSlot := context.WithTimeout(r.Context(), uploadWait)
	defer cancelSlot()
	select {
	case s.uploadSlots <- struct{}{}:
		defer func() { <-s.uploadSlots }()
	case <-slotCtx.Done():
		if r.Context().Err() != nil {
			return // client gave up
		}
		writeAPIError(w, http.StatusServiceUnavailable, "Too many uploads in progress. Try again in a moment.")
		return
	}

	if avail := s.quota.Available(); avail <= 0 {
		writeAPIError(w, http.StatusInsufficientStorage,
			"Storage is full. Delete an existing link and try again.")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, s.cfg.MaxFileBytes+formSlack)
	mr, err := r.MultipartReader()
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "Not a multipart request.")
		return
	}

	var (
		downloads = s.cfg.DefaultDownloads
		expiry    = s.cfg.DefaultExpiry
		filename  string
		size      int64
		tmp       *blob.Temp
	)
	defer func() {
		if tmp != nil {
			tmp.Cleanup()
		}
	}()

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			s.uploadFailed(w, err)
			return
		}

		switch {
		case part.FormName() == "file" && part.FileName() != "":
			if tmp != nil {
				part.Close()
				writeAPIError(w, http.StatusBadRequest, "Only one file per upload.")
				return
			}
			filename = sanitizeFilename(part.FileName())
			tmp, size, err = s.streamPart(part)
			part.Close()
			if err != nil {
				s.uploadFailed(w, err)
				return
			}

		case part.FormName() == "downloads":
			v, err := readField(part)
			if err != nil {
				s.uploadFailed(w, err)
				return
			}
			n, convErr := strconv.Atoi(v)
			if convErr != nil || n < config.MinDownloads || n > config.MaxDownloads {
				writeAPIError(w, http.StatusBadRequest,
					"Downloads must be between 1 and 100.")
				return
			}
			downloads = n

		case part.FormName() == "expiry":
			v, err := readField(part)
			if err != nil {
				s.uploadFailed(w, err)
				return
			}
			d, convErr := time.ParseDuration(v)
			if convErr != nil || d < config.MinExpiry || d > config.MaxExpiry {
				writeAPIError(w, http.StatusBadRequest,
					"Expiry must be between 5 minutes and 30 days.")
				return
			}
			expiry = d

		default:
			// Drain and ignore unknown fields, bounded so they cannot be used
			// as a memory sink.
			_, _ = io.Copy(io.Discard, io.LimitReader(part, fieldLimit))
			part.Close()
		}
	}

	if tmp == nil {
		writeAPIError(w, http.StatusBadRequest, "No file in the request.")
		return
	}
	if size == 0 {
		writeAPIError(w, http.StatusBadRequest, "Empty files cannot be uploaded.")
		return
	}

	key, err := blob.NewKey()
	if err != nil {
		s.log.Error("key generation failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Upload failed.")
		return
	}
	if err := tmp.Commit(key); err != nil {
		s.log.Error("commit failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not store the file.")
		return
	}

	now := time.Now().UTC()
	rec := &store.File{
		StorageKey:   key,
		Filename:     filename,
		Size:         size,
		MaxDownloads: downloads,
		CreatedAt:    now,
		ExpiresAt:    now.Add(expiry),
	}
	ctx, cancel := detached(r.Context(), 15*time.Second)
	defer cancel()

	newID, err := s.store.Insert(ctx, rec, s.cfg.IDLength)
	if err != nil {
		s.log.Error("insert failed", "error", err)
		_ = s.blobs.Remove(key)
		writeAPIError(w, http.StatusInternalServerError, "Could not create the link.")
		return
	}
	s.refreshQuota(ctx)

	s.log.Info("upload",
		"id", newID, "size", size, "filename", filename,
		"max_downloads", downloads, "expiry", expiry.String(), "ip", ip)

	writeJSON(w, http.StatusCreated, s.toJSON(rec))
}

// streamPart copies one multipart part to a scratch file, enforcing both the
// per-file limit and the global storage quota as the bytes arrive.
func (s *Server) streamPart(part *multipart.Part) (*blob.Temp, int64, error) {
	tmp, err := s.blobs.NewTemp()
	if err != nil {
		return nil, 0, err
	}
	qw := s.quota.NewWriter(tmp.File(), s.cfg.MaxFileBytes)
	// The reservation is released either way; on success the bytes move to the
	// committed total when refreshQuota re-reads the database.
	defer qw.Done()

	// io.Copy's 32KB buffer is the entire memory cost of an upload, however
	// large the file is.
	if _, err := io.Copy(qw, part); err != nil {
		tmp.Cleanup()
		return nil, 0, err
	}
	return tmp, qw.Written(), nil
}

func readField(part *multipart.Part) (string, error) {
	defer part.Close()
	b, err := io.ReadAll(io.LimitReader(part, fieldLimit))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// uploadFailed maps a streaming failure onto the right status code.
func (s *Server) uploadFailed(w http.ResponseWriter, err error) {
	var maxBytes *http.MaxBytesError
	switch {
	case errors.Is(err, quota.ErrTooLarge), errors.As(err, &maxBytes):
		writeAPIError(w, http.StatusRequestEntityTooLarge,
			"File is too large. The limit is "+humanBytes(s.cfg.MaxFileBytes)+".")
	case errors.Is(err, quota.ErrFull):
		writeAPIError(w, http.StatusInsufficientStorage,
			"Not enough storage left. Total capacity is "+humanBytes(s.cfg.MaxTotalBytes)+".")
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, context.Canceled):
		// The client hung up mid-stream; there is nobody left to answer.
		s.log.Info("upload aborted by client")
	default:
		s.log.Error("upload failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Upload failed.")
	}
}

// refreshQuota re-reads the committed byte total from the database. Recomputing
// rather than adjusting keeps the counter from drifting over a long uptime.
func (s *Server) refreshQuota(ctx context.Context) {
	total, err := s.store.TotalSize(ctx)
	if err != nil {
		s.log.Error("quota refresh failed", "error", err)
		return
	}
	s.quota.SetCommitted(total)
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + "B"
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return strconv.FormatFloat(float64(n)/float64(div), 'f', -1, 64) + string("KMGTPE"[exp]) + "B"
}
