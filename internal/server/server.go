// Package server wires the HTTP surface.
//
// One process serves two audiences on the same hostname, separated by
// authentication rather than by network placement:
//
//	GET  /                    page shell            public (renders the gate)
//	GET  /static/{file}       page assets           public
//	GET  /api/session         which screen to show  public
//	POST /api/setup           claim the instance    first run only
//	POST /api/login           sign in               public
//	POST /api/logout          sign out              session
//	POST /api/password        change password       session
//	GET  /api/files           list live links       session
//	POST /api/upload          upload                session
//	DEL  /api/files/{id}      delete                session
//	GET  /{id}                download              public
//	GET  /healthz             health                public
//
// Download links stay open on purpose: the whole point is that someone types
// one into a machine that has no account here.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/polimo-dev/fdrop/internal/blob"
	"github.com/polimo-dev/fdrop/internal/config"
	"github.com/polimo-dev/fdrop/internal/quota"
	"github.com/polimo-dev/fdrop/internal/ratelimit"
	"github.com/polimo-dev/fdrop/internal/store"
)

const (
	// missPerMinute bounds how fast one client can probe the ID space.
	missPerMinute = 20
	// uploadsPerMinute is a courtesy limit on top of authentication.
	uploadsPerMinute = 30
	// uploadWait is how long a request will queue for a free upload slot.
	uploadWait = 45 * time.Second
)

// Server holds every dependency the handlers need.
type Server struct {
	cfg   *config.Config
	store *store.Store
	blobs *blob.Store
	quota *quota.Manager
	log   *slog.Logger

	missLimiter   *ratelimit.Limiter
	uploadLimiter *ratelimit.Limiter
	loginLimiter  *ratelimit.Limiter
	uploadSlots   chan struct{}
	hashSlots     chan struct{}
	done          chan struct{}
}

// New builds a Server and starts its background limiter sweeps.
func New(cfg *config.Config, st *store.Store, blobs *blob.Store, qm *quota.Manager, log *slog.Logger) *Server {
	s := &Server{
		cfg:           cfg,
		store:         st,
		blobs:         blobs,
		quota:         qm,
		log:           log,
		missLimiter:   ratelimit.New(missPerMinute, time.Minute),
		uploadLimiter: ratelimit.New(uploadsPerMinute, time.Minute),
		loginLimiter:  ratelimit.New(loginPerMinute, time.Minute),
		uploadSlots:   make(chan struct{}, cfg.MaxConcurrentUploads),
		hashSlots:     make(chan struct{}, maxConcurrentHashes),
		done:          make(chan struct{}),
	}
	go s.missLimiter.Run(s.done)
	go s.uploadLimiter.Run(s.done)
	go s.loginLimiter.Run(s.done)
	return s
}

// Close stops background goroutines.
func (s *Server) Close() { close(s.done) }

// Handler returns the fully wired mux.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Page shell and assets. Served to anyone: the page itself decides whether
	// to render the setup form, the login form, or the application.
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /static/{file}", s.handleAsset)

	// Authentication.
	mux.HandleFunc("GET /api/session", s.handleSession)
	mux.HandleFunc("POST /api/setup", s.handleSetup)
	mux.HandleFunc("POST /api/login", s.handleLogin)
	mux.HandleFunc("POST /api/logout", s.handleLogout)
	mux.HandleFunc("POST /api/password", s.handlePassword)

	// Management, behind a session.
	mux.HandleFunc("GET /api/files", s.handleList)
	mux.HandleFunc("POST /api/upload", s.handleUpload)
	mux.HandleFunc("DELETE /api/files/{id}", s.handleDelete)

	// Public surface. Registering GET also serves HEAD.
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /robots.txt", s.handleRobots)
	mux.HandleFunc("GET /favicon.ico", s.handleFavicon)
	mux.HandleFunc("GET /{id}", s.handleDownload)

	// Anything else: the same 404 as a dead link, so probing route shapes
	// tells an attacker nothing.
	mux.HandleFunc("/", s.handleFallback)

	return s.recoverer(mux)
}

// recoverer turns a handler panic into a 500 instead of killing the process.
func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// ErrAbortHandler is the documented way to drop a connection;
				// let net/http handle it rather than logging it as a crash.
				if err, ok := rec.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(rec)
				}
				s.log.Error("panic in handler",
					"panic", rec, "method", r.Method, "path", r.URL.Path)
				http.Error(w, "internal server error", http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// clientIP resolves the address a request came from, for logs. Rate limiting
// keys on clientKey, which is derived from it.
//
// X-Forwarded-For is only consulted when the operator has confirmed a proxy is
// in front. Trusting it unconditionally would let anyone reaching the port
// directly forge a fresh identity per request and walk past every limiter.
func (s *Server) clientIP(r *http.Request) string {
	if s.cfg.TrustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			// A proxy appends the real peer, so with one trusted hop the
			// rightmost entry is the only one a client cannot forge.
			parts := strings.Split(xff, ",")
			if ip := strings.TrimSpace(parts[len(parts)-1]); ip != "" {
				return ip
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// clientKey is the identity a client is rate limited under.
//
// For IPv4 that is the address. An IPv6 client is identified by its /64: a
// single subscriber is routinely handed a whole /64, so limiting per address
// would give one machine 2^64 separate allowances to rotate through.
func (s *Server) clientKey(r *http.Request) string {
	ip := s.clientIP(r)
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap().WithZone("")
	if addr.Is4() {
		return addr.String()
	}
	prefix, err := addr.Prefix(64)
	if err != nil {
		return addr.String()
	}
	return prefix.String()
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Error("health check failed", "error", err)
		http.Error(w, "unhealthy", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintln(w, "ok")
}

func (s *Server) handleRobots(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
}

// handleFavicon answers the browser's automatic request cheaply. Without this
// route /favicon.ico would fall through to the download handler and burn a slot
// in the miss rate limiter on every page load.
func (s *Server) handleFavicon(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleFallback(w http.ResponseWriter, r *http.Request) {
	s.writeNotFound(w)
}
