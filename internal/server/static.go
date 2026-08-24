package server

import (
	"embed"
	"net/http"
	"path"
	"strconv"
)

// The frontend is plain static files compiled into the binary. There is no
// build step, no framework, and no server-side templating — which also means
// no place for user data to be interpolated into markup.
//
//go:embed static
var staticFS embed.FS

var (
	indexPage    = mustAsset("static/index.html")
	notFoundPage = mustAsset("static/404.html")
)

func mustAsset(name string) []byte {
	b, err := staticFS.ReadFile(name)
	if err != nil {
		panic("server: missing embedded asset " + name + ": " + err.Error())
	}
	return b
}

// contentSecurityPolicy is strict because the page needs nothing from anywhere.
// Splitting CSS and JS into their own files (rather than inlining them) is what
// makes 'self' sufficient and keeps 'unsafe-inline' out of the policy.
const contentSecurityPolicy = "default-src 'none'; " +
	"script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"

// handleIndex serves the page shell at the site root.
//
// It is served without authentication because it *is* the sign-in screen; the
// page asks /api/session which of setup, login, or the application to render.
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(indexPage)))
	h.Set("Content-Security-Policy", contentSecurityPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(indexPage)
}

var assetTypes = map[string]string{
	".css": "text/css; charset=utf-8",
	".js":  "text/javascript; charset=utf-8",
	".svg": "image/svg+xml",
}

// handleAsset serves the page's CSS and JS. The {file} wildcard matches a
// single path segment, so there is no traversal to defend against.
func (s *Server) handleAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	ctype, ok := assetTypes[path.Ext(name)]
	if !ok {
		s.writeNotFound(w)
		return
	}
	body, err := staticFS.ReadFile("static/" + name)
	if err != nil {
		s.writeNotFound(w)
		return
	}
	h := w.Header()
	h.Set("Content-Type", ctype)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	h.Set("X-Content-Type-Options", "nosniff")
	// Assets ship with the binary; a container restart is the cache bust.
	h.Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}
