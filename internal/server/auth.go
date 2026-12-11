package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/polimo-dev/fdrop/internal/auth"
	"github.com/polimo-dev/fdrop/internal/config"
	"github.com/polimo-dev/fdrop/internal/store"
)

const (
	sessionCookie = "fdrop_session"
	csrfCookie    = "fdrop_csrf"

	// loginPerMinute throttles password guessing per client. Only failures
	// count: an attempt takes a token before it is checked and gets it back if
	// it succeeds.
	loginPerMinute = 5

	// maxConcurrentHashes caps how many bcrypt computations run at once. Each
	// one occupies a core for a couple of hundred milliseconds, and the
	// per-client limit does not bound attempts spread over many addresses, so
	// without a cap the sign-in form doubles as a way to starve the host.
	maxConcurrentHashes = 2
	// hashWait is how long a request queues for one of those slots before it
	// is turned away.
	hashWait = 10 * time.Second

	// bodyLimit caps a JSON request body. These carry a username and a
	// password, nothing more.
	bodyLimit = 8 << 10
)

// bodyTimeout bounds how long a client may take to send a JSON body. It is a
// variable only so tests can shorten it.
var bodyTimeout = 15 * time.Second

// sessionJSON tells the page which of its three screens to render.
type sessionJSON struct {
	State    string `json:"state"` // disabled | setup | login | ok
	Username string `json:"username,omitempty"`
}

// ---------------------------------------------------------------- cookies

func (s *Server) cookieSecure(r *http.Request) bool {
	switch s.cfg.CookieSecure {
	case config.SecureAlways:
		return true
	case config.SecureNever:
		return false
	}
	// Auto: mark Secure exactly when this request arrived over TLS. Setting it
	// unconditionally would make the cookie unstorable over plain HTTP, and
	// never setting it would leak the session on the deployments that do use
	// TLS.
	if r.TLS != nil {
		return true
	}
	return s.cfg.TrustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) setCookie(w http.ResponseWriter, r *http.Request, name, value string, ttl time.Duration, httpOnly bool) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: httpOnly,
		Secure:   s.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearCookie(w http.ResponseWriter, r *http.Request, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	})
}

// ---------------------------------------------------------------- sessions

// sessionFor resolves the caller's session, or nil.
func (s *Server) sessionFor(r *http.Request) *store.Session {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	sess, err := s.store.GetSession(r.Context(), auth.TokenHash(c.Value), time.Now())
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("session lookup failed", "error", err)
		}
		return nil
	}
	return sess
}

// startSession issues a fresh session cookie and its paired CSRF cookie.
func (s *Server) startSession(w http.ResponseWriter, r *http.Request) error {
	token, err := auth.NewToken()
	if err != nil {
		return err
	}
	csrf, err := auth.NewToken()
	if err != nil {
		return err
	}
	now := time.Now()
	if err := s.store.CreateSession(r.Context(), auth.TokenHash(token), csrf, now, now.Add(s.cfg.SessionTTL)); err != nil {
		return err
	}
	s.setCookie(w, r, sessionCookie, token, s.cfg.SessionTTL, true)
	// Readable by JavaScript on purpose: the page echoes it back in a header,
	// which is the half an attacker on another origin cannot reproduce.
	s.setCookie(w, r, csrfCookie, csrf, s.cfg.SessionTTL, false)
	return nil
}

// requireAuth gates every management endpoint.
func (s *Server) requireAuth(w http.ResponseWriter, r *http.Request) bool {
	if !s.cfg.AuthEnabled {
		return true
	}
	if s.sessionFor(r) != nil {
		return true
	}
	writeAPIError(w, http.StatusUnauthorized, "Sign in required.")
	return false
}

// ---------------------------------------------------------------- CSRF

// crossOriginOK rejects requests a browser marked as coming from elsewhere.
//
// Sec-Fetch-Site is set by the browser and cannot be forged by page script, so
// it blocks cross-site writes even when auth is disabled and there is no CSRF
// token to check. Non-browser clients (curl, scripts) omit it and are allowed.
func crossOriginOK(r *http.Request) bool {
	switch strings.ToLower(r.Header.Get("Sec-Fetch-Site")) {
	case "", "same-origin", "none":
		return true
	default:
		return false
	}
}

// checkWrite guards every mutating endpoint.
func (s *Server) checkWrite(w http.ResponseWriter, r *http.Request) bool {
	if !crossOriginOK(r) {
		s.log.Warn("cross-origin write rejected", "path", r.URL.Path, "ip", s.clientIP(r))
		writeAPIError(w, http.StatusForbidden, "Cross-origin request refused.")
		return false
	}
	// With authentication off there is no ambient authority for a CSRF token to
	// protect, and demanding one would break plain scripted use of an instance
	// that has deliberately been left open.
	if !s.cfg.AuthEnabled {
		return true
	}
	c, err := r.Cookie(csrfCookie)
	if err != nil || c.Value == "" || !auth.SecretEqual(c.Value, r.Header.Get("X-CSRF-Token")) {
		writeAPIError(w, http.StatusForbidden, "Invalid or missing CSRF token. Reload the page.")
		return false
	}
	return true
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	// These bodies are a few hundred bytes. A client that trickles one in is
	// holding a connection open, not typing slowly.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(bodyTimeout))

	r.Body = http.MaxBytesReader(w, r.Body, bodyLimit)
	if err := json.NewDecoder(r.Body).Decode(dst); err != nil {
		// The connection is not reused after a failed read, and the deadline
		// is deliberately left in place. If it was the deadline that fired,
		// net/http has already cancelled the connection's context; clearing
		// the deadline now would let the server drain the rest of the body and
		// keep the connection, and every later request on it would arrive with
		// a dead context. Behind a proxy that connection is shared, so the
		// next request would be some other visitor's.
		w.Header().Set("Connection", "close")
		writeAPIError(w, http.StatusBadRequest, "Malformed request.")
		return false
	}
	_ = rc.SetReadDeadline(time.Time{})
	return true
}

// acquireHash waits for a password-hashing slot. The returned function gives
// the slot back; it is nil when the request was turned away, in which case the
// response has already been written.
//
// A request that is turned away gets its rate-limit token back. Nothing of its
// was checked, and without the refund anyone keeping the slots busy would also
// be spending the administrator's own sign-in attempts for them.
func (s *Server) acquireHash(w http.ResponseWriter, r *http.Request, key string) (release func()) {
	timer := time.NewTimer(hashWait)
	defer timer.Stop()
	select {
	case s.hashSlots <- struct{}{}:
		return func() { <-s.hashSlots }
	case <-r.Context().Done():
		s.loginLimiter.Refund(key)
		return nil
	case <-timer.C:
		s.loginLimiter.Refund(key)
		w.Header().Set("Retry-After", "5")
		writeAPIError(w, http.StatusServiceUnavailable, "The server is busy. Try again shortly.")
		return nil
	}
}

// ---------------------------------------------------------------- handlers

// handleSession reports which screen the page should show. It is the only
// management endpoint that answers without a session, because the page needs
// it before there is anything to authenticate with.
func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AuthEnabled {
		writeJSON(w, http.StatusOK, sessionJSON{State: "disabled"})
		return
	}

	// Make sure a CSRF token exists before the page tries to POST anything.
	if c, err := r.Cookie(csrfCookie); err != nil || c.Value == "" {
		if token, err := auth.NewToken(); err == nil {
			s.setCookie(w, r, csrfCookie, token, s.cfg.SessionTTL, false)
		}
	}

	exists, err := s.store.AdminExists(r.Context())
	if err != nil {
		s.log.Error("admin lookup failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not read configuration.")
		return
	}
	if !exists {
		writeJSON(w, http.StatusOK, sessionJSON{State: "setup"})
		return
	}

	sess := s.sessionFor(r)
	if sess == nil {
		writeJSON(w, http.StatusOK, sessionJSON{State: "login"})
		return
	}
	// Keep the page's CSRF cookie in step with the session it belongs to.
	s.setCookie(w, r, csrfCookie, sess.CSRF, s.cfg.SessionTTL, false)

	admin, err := s.store.GetAdmin(r.Context())
	if err != nil {
		s.log.Error("admin lookup failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not read configuration.")
		return
	}
	writeJSON(w, http.StatusOK, sessionJSON{State: "ok", Username: admin.Username})
}

type setupRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// handleSetup claims an unconfigured instance.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AuthEnabled {
		writeAPIError(w, http.StatusConflict, "Authentication is disabled on this instance.")
		return
	}
	if !s.checkWrite(w, r) {
		return
	}
	ip, key := s.clientIP(r), s.clientKey(r)
	if !s.loginLimiter.Allow(key) {
		s.tooManyAttempts(w, ip, key)
		return
	}

	// Checked before anything expensive happens. On a configured instance this
	// endpoint has nothing to offer, and it must not be a way to make the
	// server hash passwords for whoever asks. The token taken above stays
	// taken: repeated attempts here are someone trying to seize a live
	// instance, not an operator fixing a typo.
	exists, err := s.store.AdminExists(r.Context())
	if err != nil {
		s.log.Error("admin lookup failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not complete setup.")
		return
	}
	if exists {
		s.log.Warn("setup attempted on a configured instance", "ip", ip)
		writeAPIError(w, http.StatusConflict, "This instance is already set up.")
		return
	}

	var req setupRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	// Nothing is being guessed at on an unclaimed instance, so an operator
	// working out what the form accepts is not charged for it.
	if err := auth.ValidateUsername(req.Username); err != nil {
		s.loginLimiter.Refund(key)
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		s.loginLimiter.Refund(key)
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	release := s.acquireHash(w, r, key)
	if release == nil {
		return
	}
	hash, err := auth.HashPassword(req.Password)
	release()
	if err != nil {
		s.log.Error("password hashing failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not complete setup.")
		return
	}
	if err := s.store.CreateAdmin(r.Context(), req.Username, hash, time.Now()); err != nil {
		if errors.Is(err, store.ErrAdminExists) {
			// Lost a race with another setup request.
			s.log.Warn("setup attempted on a configured instance", "ip", ip)
			writeAPIError(w, http.StatusConflict, "This instance is already set up.")
			return
		}
		s.log.Error("setup failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not complete setup.")
		return
	}
	if err := s.startSession(w, r); err != nil {
		s.log.Error("session creation failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Setup succeeded but sign-in failed. Reload the page.")
		return
	}
	s.loginLimiter.Refund(key)
	s.log.Info("setup completed", "username", req.Username, "ip", ip)
	writeJSON(w, http.StatusCreated, sessionJSON{State: "ok", Username: req.Username})
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AuthEnabled {
		writeAPIError(w, http.StatusConflict, "Authentication is disabled on this instance.")
		return
	}
	if !s.checkWrite(w, r) {
		return
	}
	// The token is taken here, before the password is looked at, and handed
	// back only on success. Charging after the check instead would let every
	// request sent during one bcrypt computation through before any of them
	// had been counted.
	ip, key := s.clientIP(r), s.clientKey(r)
	if !s.loginLimiter.Allow(key) {
		s.tooManyAttempts(w, ip, key)
		return
	}

	var req loginRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	admin, err := s.store.GetAdmin(r.Context())
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Error("admin lookup failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not sign in.")
		return
	}

	// Both comparisons always run. Short-circuiting on an unknown username
	// would make a wrong name measurably faster than a wrong password and turn
	// the login form into a username oracle.
	var storedName, storedHash string
	if admin != nil {
		storedName, storedHash = admin.Username, admin.PasswordHash
	}
	release := s.acquireHash(w, r, key)
	if release == nil {
		return
	}
	nameOK := auth.SecretEqual(storedName, req.Username)
	passOK := auth.VerifyPassword(storedHash, req.Password)
	release()

	if admin == nil || !nameOK || !passOK {
		s.log.Warn("failed sign-in", "ip", ip)
		writeAPIError(w, http.StatusUnauthorized, "Incorrect username or password.")
		return
	}

	if err := s.startSession(w, r); err != nil {
		s.log.Error("session creation failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not sign in.")
		return
	}
	s.loginLimiter.Refund(key)
	s.log.Info("signed in", "username", admin.Username, "ip", ip)
	writeJSON(w, http.StatusOK, sessionJSON{State: "ok", Username: admin.Username})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if !s.checkWrite(w, r) {
		return
	}
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		if err := s.store.DeleteSession(r.Context(), auth.TokenHash(c.Value)); err != nil {
			s.log.Error("logout failed", "error", err)
		}
	}
	s.clearCookie(w, r, sessionCookie)
	s.clearCookie(w, r, csrfCookie)
	w.WriteHeader(http.StatusNoContent)
}

type passwordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

// handlePassword changes the administrator password.
func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AuthEnabled {
		writeAPIError(w, http.StatusConflict, "Authentication is disabled on this instance.")
		return
	}
	if !s.requireAuth(w, r) || !s.checkWrite(w, r) {
		return
	}
	ip, key := s.clientIP(r), s.clientKey(r)
	if !s.loginLimiter.Allow(key) {
		s.tooManyAttempts(w, ip, key)
		return
	}

	var req passwordRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	admin, err := s.store.GetAdmin(r.Context())
	if err != nil {
		s.log.Error("admin lookup failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not change the password.")
		return
	}
	// One slot covers both the check and the new hash below.
	release := s.acquireHash(w, r, key)
	if release == nil {
		return
	}
	defer release()
	if !auth.VerifyPassword(admin.PasswordHash, req.CurrentPassword) {
		s.log.Warn("password change rejected: wrong current password", "ip", ip)
		writeAPIError(w, http.StatusUnauthorized, "Current password is incorrect.")
		return
	}
	// The current password was right, so this was not a guess.
	s.loginLimiter.Refund(key)
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		writeAPIError(w, http.StatusBadRequest, err.Error())
		return
	}

	hash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		s.log.Error("password hashing failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not change the password.")
		return
	}
	if err := s.store.SetAdminPassword(r.Context(), hash, time.Now()); err != nil {
		s.log.Error("password update failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Could not change the password.")
		return
	}

	// Drop every existing session, including this one: a password change is
	// how you lock out a session someone else already has. The current browser
	// gets a new one immediately so the operator is not signed out of the page
	// they are standing in.
	if err := s.store.DeleteAllSessions(r.Context()); err != nil {
		s.log.Error("session invalidation failed", "error", err)
	}
	if err := s.startSession(w, r); err != nil {
		s.log.Error("session creation failed", "error", err)
		writeAPIError(w, http.StatusInternalServerError, "Password changed, but the session could not be renewed. Sign in again.")
		return
	}
	s.log.Info("password changed", "username", admin.Username, "ip", ip)
	writeJSON(w, http.StatusOK, sessionJSON{State: "ok", Username: admin.Username})
}

func (s *Server) tooManyAttempts(w http.ResponseWriter, ip, key string) {
	retry := s.loginLimiter.RetryAfter(key)
	w.Header().Set("Retry-After", formatSeconds(retry))
	s.log.Warn("auth rate limited", "ip", ip)
	writeAPIError(w, http.StatusTooManyRequests, "Too many attempts. Try again shortly.")
}
