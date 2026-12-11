package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/polimo-dev/fdrop/internal/blob"
	"github.com/polimo-dev/fdrop/internal/config"
	fdid "github.com/polimo-dev/fdrop/internal/id"
	"github.com/polimo-dev/fdrop/internal/quota"
	"github.com/polimo-dev/fdrop/internal/store"
	"github.com/polimo-dev/fdrop/internal/sweeper"
)

// Test credentials for the account newEnv creates.
const (
	testUser = "operator"
	testPass = "correct-horse-battery"
)

type env struct {
	t       *testing.T
	ts      *httptest.Server
	cfg     *config.Config
	store   *store.Store
	blobs   *blob.Store
	quota   *quota.Manager
	log     *slog.Logger
	dataDir string
	client  *http.Client
}

// newEnv builds an instance and, when auth is on, claims it — which is how the
// service actually runs by the time anyone uses it.
func newEnv(t *testing.T, tweaks ...func(*config.Config)) *env {
	t.Helper()
	e := newUnclaimedEnv(t, tweaks...)
	if e.cfg.AuthEnabled {
		e.completeSetup(testUser, testPass)
	}
	return e
}

// newUnclaimedEnv builds an instance that has never been set up.
func newUnclaimedEnv(t *testing.T, tweaks ...func(*config.Config)) *env {
	t.Helper()
	dir := t.TempDir()

	cfg := &config.Config{
		BaseURL:              "https://f.example.test",
		DataDir:              dir,
		IDLength:             5,
		MaxFileBytes:         8 << 20,
		MaxTotalBytes:        64 << 20,
		DefaultDownloads:     1,
		DefaultExpiry:        time.Hour,
		AuthEnabled:          true,
		SessionTTL:           24 * time.Hour,
		MaxConcurrentUploads: 2,
		TrustProxy:           false,
		TimingFloor:          0, // the floor is asserted separately; keep tests fast
		SweepInterval:        time.Minute,
	}
	for _, tw := range tweaks {
		tw(cfg)
	}

	blobs, err := blob.New(cfg.DataDir)
	if err != nil {
		t.Fatalf("blob.New: %v", err)
	}
	st, err := store.Open(filepath.Join(cfg.DataDir, "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { st.Close() })

	qm := quota.New(cfg.MaxTotalBytes)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	srv := New(cfg, st, blobs, qm, log)
	t.Cleanup(srv.Close)

	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	return &env{t: t, ts: ts, cfg: cfg, store: st, blobs: blobs, quota: qm, log: log,
		dataDir: dir, client: newClient(t)}
}

// newClient returns a client that keeps cookies, like a browser.
func newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	return &http.Client{Jar: jar}
}

// anon returns a client with no session, standing in for a stranger.
func (e *env) anon() *http.Client { return newClient(e.t) }

// csrfFor reads the double-submit token the server handed a given client.
// Each client has its own jar, so reading from the wrong one silently produces
// a token that will never match.
func (e *env) csrfFor(client *http.Client) string {
	u, err := url.Parse(e.ts.URL)
	if err != nil {
		e.t.Fatalf("parse url: %v", err)
	}
	for _, c := range client.Jar.Cookies(u) {
		if c.Name == csrfCookie {
			return c.Value
		}
	}
	return ""
}

func (e *env) csrf() string { return e.csrfFor(e.client) }

// doJSON issues a JSON request on the given client, attaching the CSRF header.
func (e *env) doJSON(client *http.Client, method, path string, body any) (*http.Response, map[string]any) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, e.ts.URL+path, rdr)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token := e.csrfFor(client); token != "" {
		req.Header.Set("X-CSRF-Token", token)
	}
	resp, err := client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()

	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp, out
}

// completeSetup walks the real first-run flow: fetch the session state to pick
// up a CSRF token, then claim the instance.
func (e *env) completeSetup(username, password string) {
	e.t.Helper()
	resp, state := e.doJSON(e.client, "GET", "/api/session", nil)
	resp.Body.Close()
	if got := state["state"]; got != "setup" {
		e.t.Fatalf("fresh instance reports state %v, want setup", got)
	}
	resp, _ = e.doJSON(e.client, "POST", "/api/setup",
		map[string]string{"username": username, "password": password})
	if resp.StatusCode != http.StatusCreated {
		e.t.Fatalf("setup status = %d, want 201", resp.StatusCode)
	}
}

// upload posts a file the way the drop page does.
func (e *env) upload(filename string, content []byte, downloads int, expiry string) (*http.Response, fileJSON) {
	e.t.Helper()

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	if downloads > 0 {
		_ = mw.WriteField("downloads", fmt.Sprint(downloads))
	}
	if expiry != "" {
		_ = mw.WriteField("expiry", expiry)
	}
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		e.t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		e.t.Fatalf("write part: %v", err)
	}
	if err := mw.Close(); err != nil {
		e.t.Fatalf("close writer: %v", err)
	}

	req, err := http.NewRequest("POST", e.ts.URL+"/api/upload", &body)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-CSRF-Token", e.csrf())
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("POST /api/upload: %v", err)
	}
	defer resp.Body.Close()

	var out fileJSON
	if resp.StatusCode == http.StatusCreated {
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			e.t.Fatalf("decode upload response: %v", err)
		}
	}
	return resp, out
}

func (e *env) mustUpload(filename string, content []byte, downloads int, expiry string) fileJSON {
	e.t.Helper()
	resp, f := e.upload(filename, content, downloads, expiry)
	if resp.StatusCode != http.StatusCreated {
		e.t.Fatalf("upload status = %d, want 201", resp.StatusCode)
	}
	return f
}

// get issues a request to the local test server for the given ID.
func (e *env) get(method, path string, headers map[string]string) *http.Response {
	e.t.Helper()
	req, err := http.NewRequest(method, e.ts.URL+path, nil)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	return resp
}

func (e *env) blobCount() int {
	e.t.Helper()
	keys, err := e.blobs.Keys()
	if err != nil {
		e.t.Fatalf("blobs.Keys: %v", err)
	}
	return len(keys)
}

// ---------------------------------------------------------------- core flow

func TestUploadReturnsTypeableLink(t *testing.T) {
	e := newEnv(t)
	f := e.mustUpload("report.pdf", []byte("hello fdrop"), 1, "1h")

	if len(f.ID) != 5 {
		t.Errorf("id %q has length %d, want 5", f.ID, len(f.ID))
	}
	for _, r := range f.ID {
		if !strings.ContainsRune(fdid.Alphabet, r) {
			t.Errorf("id %q contains %q outside the alphabet", f.ID, r)
		}
	}
	// The link must point at the public host, never at whatever Host header the
	// upload arrived on.
	if want := "https://f.example.test/" + f.ID; f.URL != want {
		t.Errorf("url = %q, want %q", f.URL, want)
	}
	// Query parameters would mean typing ? and =, which is exactly what this
	// URL shape exists to avoid.
	if strings.ContainsAny(f.URL, "?=&") {
		t.Errorf("url %q is not path-only", f.URL)
	}
}

func TestDownloadIsDirectAndConsumesOnce(t *testing.T) {
	e := newEnv(t)
	content := []byte("print me on someone else's printer")
	f := e.mustUpload("doc.txt", content, 1, "1h")

	resp := e.get("GET", "/"+f.ID, nil)
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !bytes.Equal(got, content) {
		t.Errorf("body = %q, want %q", got, content)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Content-Type = %q, want application/octet-stream", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Errorf("Content-Disposition = %q, want an attachment", cd)
	}
	if cl := resp.Header.Get("Content-Length"); cl != fmt.Sprint(len(content)) {
		t.Errorf("Content-Length = %q, want %d", cl, len(content))
	}

	// One download was allowed, so the second attempt is a 404 and the bytes
	// are physically gone.
	resp2 := e.get("GET", "/"+f.ID, nil)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusNotFound {
		t.Errorf("second download status = %d, want 404", resp2.StatusCode)
	}
	if n := e.blobCount(); n != 0 {
		t.Errorf("%d blobs left on disk after the last download, want 0", n)
	}
}

func TestMultiDownloadLink(t *testing.T) {
	e := newEnv(t)
	f := e.mustUpload("doc.txt", []byte("abc"), 3, "1h")

	for i := 1; i <= 3; i++ {
		resp := e.get("GET", "/"+f.ID, nil)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("download %d status = %d, want 200", i, resp.StatusCode)
		}
	}
	resp := e.get("GET", "/"+f.ID, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("fourth download status = %d, want 404", resp.StatusCode)
	}
}

// ------------------------------------------------- false consumption defense

func TestHeadDoesNotConsume(t *testing.T) {
	e := newEnv(t)
	content := []byte("payload")
	f := e.mustUpload("doc.txt", content, 1, "1h")

	resp := e.get("HEAD", "/"+f.ID, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD status = %d, want 200", resp.StatusCode)
	}
	if cl := resp.Header.Get("Content-Length"); cl != fmt.Sprint(len(content)) {
		t.Errorf("HEAD Content-Length = %q, want %d", cl, len(content))
	}

	resp2 := e.get("GET", "/"+f.ID, nil)
	body, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("GET after HEAD status = %d, want 200 (HEAD must not spend the download)", resp2.StatusCode)
	}
	if !bytes.Equal(body, content) {
		t.Errorf("body = %q, want %q", body, content)
	}
}

// A speculative fetch must not spend the one allowed download, and must not be
// a way to get the file without spending it either: it is declined, and the
// real request that follows is served normally.
func TestPrefetchIsDeclinedAndDoesNotConsume(t *testing.T) {
	headers := []map[string]string{
		{"Sec-Purpose": "prefetch"},
		{"Sec-Purpose": "prefetch;anonymous-client-ip"},
		{"Purpose": "prefetch"},
		{"X-Purpose": "preview"},
		{"X-Moz": "prefetch"},
	}
	for _, h := range headers {
		name := fmt.Sprint(h)
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			content := []byte("payload")
			f := e.mustUpload("doc.txt", content, 1, "1h")

			// Repeated on purpose: no number of these may yield the file.
			for i := 0; i < 3; i++ {
				resp := e.get("GET", "/"+f.ID, h)
				body, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("prefetch status = %d, want 503", resp.StatusCode)
				}
				if bytes.Contains(body, content) {
					t.Fatalf("prefetch response carried the file: %q", body)
				}
				if cd := resp.Header.Get("Content-Disposition"); cd != "" {
					t.Errorf("prefetch response names the file: Content-Disposition = %q", cd)
				}
			}

			resp2 := e.get("GET", "/"+f.ID, nil)
			body2, _ := io.ReadAll(resp2.Body)
			resp2.Body.Close()
			if resp2.StatusCode != http.StatusOK {
				t.Fatalf("real download after %v status = %d, want 200", h, resp2.StatusCode)
			}
			if !bytes.Equal(body2, content) {
				t.Errorf("body = %q, want %q", body2, content)
			}
		})
	}
}

// A transfer cut off halfway is not a download. Losing the link because the
// wifi dropped would be the worst possible failure mode for this service.
func TestAbortedTransferDoesNotConsume(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.MaxFileBytes = 32 << 20 })

	// Larger than any plausible socket buffer, so the server is still writing
	// when the client disappears.
	content := bytes.Repeat([]byte("fdrop"), (12<<20)/8)
	f := e.mustUpload("big.bin", content, 1, "1h")

	u, err := url.Parse(e.ts.URL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	fmt.Fprintf(conn, "GET /%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", f.ID, u.Host)
	if _, err := io.ReadFull(conn, make([]byte, 256)); err != nil {
		t.Fatalf("read partial response: %v", err)
	}
	conn.Close()

	// Give the server time to notice the broken pipe and (wrongly) record a
	// download; the assertion below is only meaningful after that window.
	time.Sleep(500 * time.Millisecond)
	if _, err := e.store.Get(t.Context(), f.ID, time.Now()); err != nil {
		t.Fatalf("link died after an aborted transfer: %v", err)
	}

	resp := e.get("GET", "/"+f.ID, nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("retry after aborted transfer status = %d, want 200", resp.StatusCode)
	}
	if len(body) != len(content) {
		t.Errorf("retry body length = %d, want %d", len(body), len(content))
	}
}

// ------------------------------------------------------------------ expiry

func TestExpiredLinkIs404AndSwept(t *testing.T) {
	e := newEnv(t)
	f := e.mustUpload("doc.txt", []byte("stale"), 5, "1h")

	// Rewind the deadline directly: the API floor is 5 minutes, which is longer
	// than any test should wait.
	rec, err := e.store.Get(t.Context(), f.ID, time.Now())
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if _, err := e.store.Delete(t.Context(), f.ID); err != nil {
		t.Fatalf("store.Delete: %v", err)
	}
	rec.ExpiresAt = time.Now().Add(-time.Minute)
	rec.CreatedAt = time.Now().Add(-time.Hour)
	if _, err := e.store.Insert(t.Context(), rec, 5); err != nil {
		t.Fatalf("store.Insert: %v", err)
	}

	resp := e.get("GET", "/"+rec.ID, nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("expired link status = %d, want 404", resp.StatusCode)
	}
	if n := e.blobCount(); n != 1 {
		t.Fatalf("blobs on disk before sweep = %d, want 1", n)
	}

	sweeper.New(e.store, e.blobs, e.quota, e.log, time.Minute).Once(t.Context())

	if n := e.blobCount(); n != 0 {
		t.Errorf("blobs on disk after sweep = %d, want 0", n)
	}
}

// ----------------------------------------------------------------- security

func TestNotFoundRateLimit(t *testing.T) {
	e := newEnv(t)

	var got429 bool
	for i := 0; i < missPerMinute+5; i++ {
		resp := e.get("GET", "/zzzzz", nil)
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			if resp.Header.Get("Retry-After") == "" {
				t.Error("429 response has no Retry-After header")
			}
			break
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("probe %d status = %d, want 404", i, resp.StatusCode)
		}
	}
	if !got429 {
		t.Errorf("scanning %d IDs never produced a 429", missPerMinute+5)
	}
}

// A valid link must not be collateral damage of the miss limiter.
func TestRateLimitCountsOnlyMisses(t *testing.T) {
	e := newEnv(t)
	f := e.mustUpload("doc.txt", []byte("x"), 100, "1h")

	for i := 0; i < missPerMinute+10; i++ {
		resp := e.get("GET", "/"+f.ID, nil)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("download %d status = %d, want 200", i, resp.StatusCode)
		}
	}
}

func TestExpiredAndUnknownAreIndistinguishable(t *testing.T) {
	e := newEnv(t)
	f := e.mustUpload("doc.txt", []byte("x"), 1, "1h")

	resp := e.get("GET", "/"+f.ID, nil)
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	spent := e.get("GET", "/"+f.ID, nil)
	spentBody, _ := io.ReadAll(spent.Body)
	spent.Body.Close()

	unknown := e.get("GET", "/qqqqq", nil)
	unknownBody, _ := io.ReadAll(unknown.Body)
	unknown.Body.Close()

	if spent.StatusCode != unknown.StatusCode {
		t.Errorf("status differs: spent=%d unknown=%d", spent.StatusCode, unknown.StatusCode)
	}
	if !bytes.Equal(spentBody, unknownBody) {
		t.Error("404 body differs between a spent link and one that never existed")
	}
	// Nothing about the file may leak into the response.
	if strings.Contains(string(spentBody), "doc.txt") {
		t.Error("404 page leaks the filename")
	}
}

func TestUploadedHTMLIsNeverServedInline(t *testing.T) {
	e := newEnv(t)
	f := e.mustUpload("evil.html", []byte("<script>alert(1)</script>"), 1, "1h")

	resp := e.get("GET", "/"+f.ID, nil)
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "application/octet-stream" {
		t.Errorf("Content-Type = %q, want application/octet-stream", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment;") {
		t.Errorf("Content-Disposition = %q, want attachment", cd)
	}
	if nosniff := resp.Header.Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", nosniff)
	}
}

func TestTimingFloorEqualizesResponses(t *testing.T) {
	const floor = 150 * time.Millisecond
	e := newEnv(t, func(c *config.Config) { c.TimingFloor = floor })
	f := e.mustUpload("doc.txt", []byte("x"), 10, "1h")

	measure := func(path string) time.Duration {
		start := time.Now()
		resp := e.get("GET", path, nil)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		return time.Since(start)
	}

	hit := measure("/" + f.ID)
	miss := measure("/qqqqq")

	if hit < floor {
		t.Errorf("hit took %s, want at least the %s floor", hit, floor)
	}
	if miss < floor {
		t.Errorf("miss took %s, want at least the %s floor", miss, floor)
	}
}

// ------------------------------------------------------------------ uploads

func TestUploadRejectsOversizedFile(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.MaxFileBytes = 64 << 10 })
	resp, _ := e.upload("big.bin", bytes.Repeat([]byte("a"), 256<<10), 1, "1h")
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("status = %d, want 413", resp.StatusCode)
	}
	if n := e.blobCount(); n != 0 {
		t.Errorf("%d blobs left after a rejected upload, want 0", n)
	}
}

func TestUploadRejectsWhenStorageIsFull(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.MaxFileBytes = 64 << 10
		c.MaxTotalBytes = 96 << 10
	})
	e.mustUpload("first.bin", bytes.Repeat([]byte("a"), 60<<10), 1, "1h")

	resp, _ := e.upload("second.bin", bytes.Repeat([]byte("b"), 60<<10), 1, "1h")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Errorf("status = %d, want 507", resp.StatusCode)
	}
}

func TestUploadValidatesOptions(t *testing.T) {
	e := newEnv(t)
	tests := []struct {
		name      string
		downloads int
		expiry    string
	}{
		{"downloads above cap", 101, "1h"},
		{"expiry below floor", 1, "1m"},
		{"expiry above ceiling", 1, "1000h"},
		{"unparseable expiry", 1, "tomorrow"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resp, _ := e.upload("doc.txt", []byte("x"), tt.downloads, tt.expiry)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", resp.StatusCode)
			}
		})
	}
}

func TestUploadRejectsEmptyFile(t *testing.T) {
	e := newEnv(t)
	resp, _ := e.upload("empty.txt", nil, 1, "1h")
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

func TestUploadDefaultsComeFromConfig(t *testing.T) {
	e := newEnv(t, func(c *config.Config) {
		c.DefaultDownloads = 7
		c.DefaultExpiry = 3 * time.Hour
	})
	f := e.mustUpload("doc.txt", []byte("x"), 0, "")

	if f.MaxDownloads != 7 {
		t.Errorf("max_downloads = %d, want 7", f.MaxDownloads)
	}
	remaining := time.Unix(f.ExpiresAt, 0).Sub(time.Now())
	if remaining < 2*time.Hour+50*time.Minute || remaining > 3*time.Hour {
		t.Errorf("expiry in %s, want about 3h", remaining)
	}
}

// Korean filenames have to survive the round trip; that is what filename*
// exists for.
func TestKoreanFilenameSurvivesDownload(t *testing.T) {
	e := newEnv(t)
	const name = "출력할 문서.pdf"
	f := e.mustUpload(name, []byte("x"), 1, "1h")

	if f.Filename != name {
		t.Errorf("stored filename = %q, want %q", f.Filename, name)
	}

	resp := e.get("GET", "/"+f.ID, nil)
	defer resp.Body.Close()

	cd := resp.Header.Get("Content-Disposition")

	// Well-formed enough for a standard parser.
	mediatype, params, err := mime.ParseMediaType(cd)
	if err != nil {
		t.Fatalf("parse Content-Disposition %q: %v", cd, err)
	}
	if mediatype != "attachment" {
		t.Errorf("disposition type = %q, want attachment", mediatype)
	}
	if params["filename"] == "" {
		t.Errorf("no ASCII filename fallback in %q", cd)
	}

	// And the RFC 5987 form carries the real name.
	const marker = "filename*=UTF-8''"
	idx := strings.Index(cd, marker)
	if idx < 0 {
		t.Fatalf("Content-Disposition %q has no RFC 5987 filename*", cd)
	}
	decoded, err := url.PathUnescape(cd[idx+len(marker):])
	if err != nil {
		t.Fatalf("unescape filename*: %v", err)
	}
	if decoded != name {
		t.Errorf("filename* decodes to %q, want %q", decoded, name)
	}
}

// -------------------------------------------------------------------- pages

func TestRootServesDropPage(t *testing.T) {
	e := newEnv(t)
	resp := e.get("GET", "/", nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(string(body), "fdrop") {
		t.Error("root page does not look like the drop page")
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "script-src 'self'") {
		t.Errorf("Content-Security-Policy = %q, want a strict script-src", csp)
	}
}

func TestStaticAssetsAreServed(t *testing.T) {
	e := newEnv(t)
	for path, wantType := range map[string]string{
		"/static/app.css": "text/css",
		"/static/app.js":  "text/javascript",
	} {
		resp := e.get("GET", path, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", path, resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, wantType) {
			t.Errorf("GET %s Content-Type = %q, want %s", path, ct, wantType)
		}
	}
	// A single-segment wildcard cannot escape the embedded directory, but check
	// that unknown assets 404 rather than erroring.
	resp := e.get("GET", "/static/nope.css", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Errorf("unknown asset status = %d, want 404", resp.StatusCode)
	}
}

func TestHealthz(t *testing.T) {
	e := newEnv(t)
	resp := e.get("GET", "/healthz", nil)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("status = %d, want 200", resp.StatusCode)
	}
	if strings.TrimSpace(string(body)) != "ok" {
		t.Errorf("body = %q, want ok", body)
	}
}

func TestReservedPathsAreNotTreatedAsIDs(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/healthz", "/robots.txt", "/favicon.ico"} {
		resp := e.get("GET", path, nil)
		resp.Body.Close()
		if resp.StatusCode == http.StatusNotFound {
			t.Errorf("GET %s = 404; the route was shadowed by the download handler", path)
		}
	}
}

// ------------------------------------------------------------------ delete

func TestManualDelete(t *testing.T) {
	e := newEnv(t)
	f := e.mustUpload("doc.txt", []byte("x"), 10, "1h")

	req, _ := http.NewRequest("DELETE", e.ts.URL+"/api/files/"+f.ID, nil)
	req.Header.Set("X-CSRF-Token", e.csrf())
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want 204", resp.StatusCode)
	}
	if n := e.blobCount(); n != 0 {
		t.Errorf("%d blobs left after delete, want 0", n)
	}

	get := e.get("GET", "/"+f.ID, nil)
	get.Body.Close()
	if get.StatusCode != http.StatusNotFound {
		t.Errorf("deleted link status = %d, want 404", get.StatusCode)
	}
}

func TestListReportsLiveLinks(t *testing.T) {
	e := newEnv(t)
	e.mustUpload("a.txt", []byte("aaa"), 1, "1h")
	e.mustUpload("b.txt", []byte("bbbbb"), 1, "1h")

	resp := e.get("GET", "/api/files", nil)
	defer resp.Body.Close()

	var out listJSON
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out.Files) != 2 {
		t.Fatalf("listed %d files, want 2", len(out.Files))
	}
	if out.Used != 8 {
		t.Errorf("used_bytes = %d, want 8", out.Used)
	}
	if out.Limits.IDLength != 5 {
		t.Errorf("limits.id_length = %d, want 5", out.Limits.IDLength)
	}
}

// --------------------------------------------------- page/server agreement

// selectValues pulls the <option value> strings out of one <select> in the
// embedded drop page.
func selectValues(t *testing.T, id string) map[string]bool {
	t.Helper()
	html := string(indexPage)
	open := `<select id="` + id + `">`
	start := strings.Index(html, open)
	if start < 0 {
		t.Fatalf("no <select id=%q> in the drop page", id)
	}
	start += len(open)
	end := strings.Index(html[start:], "</select>")
	if end < 0 {
		t.Fatalf("unterminated <select id=%q>", id)
	}
	out := map[string]bool{}
	for _, m := range regexp.MustCompile(`value="([^"]*)"`).FindAllStringSubmatch(html[start:start+end], -1) {
		out[m[1]] = true
	}
	if len(out) == 0 {
		t.Fatalf("<select id=%q> has no options", id)
	}
	return out
}

// The page selects its default from the string the API reports. If that string
// is not one of the page's own option values the select silently keeps its
// first entry, and the configured default is quietly lost.
func TestReportedDefaultsMatchPageOptions(t *testing.T) {
	expiries := selectValues(t, "expiry")
	downloads := selectValues(t, "downloads")

	for _, d := range []time.Duration{
		5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour,
		24 * time.Hour, 72 * time.Hour, 168 * time.Hour, 720 * time.Hour,
	} {
		e := newEnv(t, func(c *config.Config) {
			c.DefaultExpiry = d
			c.DefaultDownloads = 3
		})
		resp := e.get("GET", "/api/files", nil)
		var out listJSON
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode: %v", err)
		}
		resp.Body.Close()

		if !expiries[out.Limits.DefaultExpiry] {
			t.Errorf("default expiry %s is reported as %q, which is not an option on the page",
				d, out.Limits.DefaultExpiry)
		}
		if !downloads[strconv.Itoa(out.Limits.DefaultDownloads)] {
			t.Errorf("default downloads %d is not an option on the page", out.Limits.DefaultDownloads)
		}
	}
}

// Every choice the page offers must be one the upload endpoint accepts.
func TestEveryPageOptionIsAccepted(t *testing.T) {
	e := newEnv(t)

	for value := range selectValues(t, "expiry") {
		d, err := time.ParseDuration(value)
		if err != nil {
			t.Errorf("expiry option %q is not a Go duration: %v", value, err)
			continue
		}
		if d < config.MinExpiry || d > config.MaxExpiry {
			t.Errorf("expiry option %q is outside the accepted range", value)
		}
	}
	for value := range selectValues(t, "downloads") {
		n, err := strconv.Atoi(value)
		if err != nil {
			t.Errorf("downloads option %q is not an integer: %v", value, err)
			continue
		}
		if n < config.MinDownloads || n > config.MaxDownloads {
			t.Errorf("downloads option %q is outside the accepted range", value)
		}
	}

	// And prove it end to end for the extremes.
	for _, tc := range []struct {
		downloads int
		expiry    string
	}{{1, "5m"}, {100, "720h"}} {
		resp, _ := e.upload("doc.txt", []byte("x"), tc.downloads, tc.expiry)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Errorf("upload with %d/%s = %d, want 201", tc.downloads, tc.expiry, resp.StatusCode)
		}
	}
}

func TestShortDuration(t *testing.T) {
	tests := []struct {
		in   time.Duration
		want string
	}{
		{time.Hour, "1h"},
		{5 * time.Minute, "5m"},
		{24 * time.Hour, "24h"},
		{720 * time.Hour, "720h"},
		{90 * time.Minute, "90m"},
		{30 * time.Second, "30s"},
		{1500 * time.Millisecond, "1.5s"},
		{0, "0s"},
	}
	for _, tt := range tests {
		got := shortDuration(tt.in)
		if got != tt.want {
			t.Errorf("shortDuration(%s) = %q, want %q", tt.in, got, tt.want)
		}
		// Whatever form is emitted has to parse back to the same duration.
		back, err := time.ParseDuration(got)
		if err != nil {
			t.Errorf("shortDuration(%s) = %q does not parse: %v", tt.in, got, err)
		} else if back != tt.in {
			t.Errorf("shortDuration(%s) = %q parses back to %s", tt.in, got, back)
		}
	}
}

// ------------------------------------------------------------------ restart

// Links have to survive a container restart, so nothing that matters may live
// only in memory.
func TestLinksSurviveRestart(t *testing.T) {
	e := newEnv(t)
	content := []byte("still here")
	f := e.mustUpload("doc.txt", content, 1, "1h")

	e.ts.Close()
	if err := e.store.Close(); err != nil {
		t.Fatalf("close store: %v", err)
	}

	st, err := store.Open(filepath.Join(e.dataDir, "test.db"))
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st.Close()
	blobs, err := blob.New(e.dataDir)
	if err != nil {
		t.Fatalf("reopen blobs: %v", err)
	}
	qm := quota.New(e.cfg.MaxTotalBytes)
	srv := New(e.cfg, st, blobs, qm, e.log)
	defer srv.Close()
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Downloading needs no session, so a plain client is the honest test here.
	resp, err := http.Get(ts.URL + "/" + f.ID)
	if err != nil {
		t.Fatalf("GET after restart: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status after restart = %d, want 200", resp.StatusCode)
	}
	if !bytes.Equal(body, content) {
		t.Errorf("body after restart = %q, want %q", body, content)
	}
}

func TestDataDirLayout(t *testing.T) {
	e := newEnv(t)
	e.mustUpload("doc.txt", []byte("x"), 1, "1h")

	for _, sub := range []string{"files", "tmp"} {
		info, err := os.Stat(filepath.Join(e.dataDir, sub))
		if err != nil {
			t.Errorf("stat %s: %v", sub, err)
			continue
		}
		if !info.IsDir() {
			t.Errorf("%s is not a directory", sub)
		}
	}

	// The database sits outside files/, so the orphan sweeper can never reach it.
	if _, err := os.Stat(filepath.Join(e.dataDir, "test.db")); err != nil {
		t.Errorf("database is not at the data directory root: %v", err)
	}
	keys, err := e.blobs.Keys()
	if err != nil {
		t.Fatalf("Keys: %v", err)
	}
	if len(keys) != 1 {
		t.Fatalf("found %d blobs, want 1", len(keys))
	}
	for _, k := range keys {
		if _, err := os.Stat(filepath.Join(e.dataDir, "files", k)); err != nil {
			t.Errorf("blob %q is not under files/: %v", k, err)
		}
		// On-disk names must carry nothing from the upload.
		if strings.Contains(k, "doc") || strings.Contains(k, ".txt") {
			t.Errorf("blob name %q leaks the original filename", k)
		}
	}

	// Staging is empty once an upload lands.
	entries, err := os.ReadDir(filepath.Join(e.dataDir, "tmp"))
	if err != nil {
		t.Fatalf("read tmp: %v", err)
	}
	if len(entries) != 0 {
		t.Errorf("%d files left in tmp after a successful upload, want 0", len(entries))
	}
}
