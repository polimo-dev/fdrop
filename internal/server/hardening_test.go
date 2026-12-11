package server

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/polimo-dev/fdrop/internal/config"
)

// startStalledDownload opens a raw connection, requests the file, reads the
// start of the response and then stops reading. The transfer stays in flight
// on the server until the returned connection is closed.
func (e *env) startStalledDownload(fileID string) net.Conn {
	e.t.Helper()
	u, err := url.Parse(e.ts.URL)
	if err != nil {
		e.t.Fatalf("parse url: %v", err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		e.t.Fatalf("dial: %v", err)
	}
	e.t.Cleanup(func() { conn.Close() })
	fmt.Fprintf(conn, "GET /%s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", fileID, u.Host)
	head := make([]byte, 256)
	if _, err := io.ReadFull(conn, head); err != nil {
		e.t.Fatalf("read partial response: %v", err)
	}
	if !bytes.HasPrefix(head, []byte("HTTP/1.1 200")) {
		e.t.Fatalf("stalled download did not start: %q", head[:32])
	}
	return conn
}

// bigContent is larger than any plausible socket buffer, so the server is
// still writing when the client stops reading.
func bigContent() []byte { return bytes.Repeat([]byte("fdrop"), (12<<20)/8) }

// eventually polls until fn reports true or the deadline passes.
func eventually(t *testing.T, within time.Duration, fn func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if fn() {
			return true
		}
		time.Sleep(20 * time.Millisecond)
	}
	return fn()
}

// A one-download link must go to one recipient even when several requests are
// in flight at the same time. While the first transfer is still running, the
// link has nothing left to give.
func TestInFlightDownloadHoldsTheLastSlot(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.MaxFileBytes = 32 << 20 })
	content := bigContent()
	f := e.mustUpload("big.bin", content, 1, "1h")

	conn := e.startStalledDownload(f.ID)

	for i := 0; i < 3; i++ {
		resp := e.get("GET", "/"+f.ID, nil)
		n, _ := io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("request %d during an in-flight download: status = %d with %d bytes, want 404",
				i, resp.StatusCode, n)
		}
	}

	// The first transfer never finished, so it must not have cost the download.
	conn.Close()
	var body []byte
	ok := eventually(t, 5*time.Second, func() bool {
		resp := e.get("GET", "/"+f.ID, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		body, _ = io.ReadAll(resp.Body)
		return true
	})
	if !ok {
		t.Fatal("link never came back after the in-flight transfer was dropped")
	}
	if len(body) != len(content) {
		t.Errorf("retry body length = %d, want %d", len(body), len(content))
	}
}

// Requests that start together must not all get a copy.
func TestConcurrentDownloadsNeverExceedTheLimit(t *testing.T) {
	const allowed, clients = 2, 12

	e := newEnv(t)
	content := bytes.Repeat([]byte("x"), 4<<20)
	f := e.mustUpload("doc.bin", content, allowed, "1h")

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		full int
	)
	start := make(chan struct{})
	for i := 0; i < clients; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp, err := http.Get(e.ts.URL + "/" + f.ID)
			if err != nil {
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode == http.StatusOK && len(body) == len(content) {
				mu.Lock()
				full++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()

	if full != allowed {
		t.Errorf("%d of %d concurrent requests received the whole file, want exactly %d",
			full, clients, allowed)
	}
	// The server deletes the file after the client has its last byte, so the
	// client can get here first.
	if !eventually(t, 5*time.Second, func() bool { return e.blobCount() == 0 }) {
		t.Errorf("%d blobs left on disk after the last download, want 0", e.blobCount())
	}
}

// A client that stops reading must not hold a link's last download forever.
func TestStalledDownloadIsCutOffAndReleased(t *testing.T) {
	old := downloadChunkTimeout
	downloadChunkTimeout = 300 * time.Millisecond
	t.Cleanup(func() { downloadChunkTimeout = old })

	e := newEnv(t, func(c *config.Config) { c.MaxFileBytes = 32 << 20 })
	content := bigContent()
	f := e.mustUpload("big.bin", content, 1, "1h")

	// Held open and never read from again, for the whole test.
	e.startStalledDownload(f.ID)

	var body []byte
	ok := eventually(t, 10*time.Second, func() bool {
		resp := e.get("GET", "/"+f.ID, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false
		}
		body, _ = io.ReadAll(resp.Body)
		return true
	})
	if !ok {
		t.Fatal("a stalled client kept the link's only download indefinitely")
	}
	if len(body) != len(content) {
		t.Errorf("body length = %d, want %d", len(body), len(content))
	}
}

// Guesses sent in parallel must be counted before they are checked. With the
// charge applied after verification, every request in the burst would pass.
func TestParallelSignInAttemptsAreLimited(t *testing.T) {
	const attempts = 40

	e := newEnv(t)
	c := e.anon()
	resp, _ := e.doJSON(c, "GET", "/api/session", nil)
	resp.Body.Close()

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		checked  int
		throttle int
	)
	start := make(chan struct{})
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			resp, _ := e.doJSON(c, "POST", "/api/login",
				map[string]string{"username": testUser, "password": "wrong"})
			resp.Body.Close()
			mu.Lock()
			defer mu.Unlock()
			switch resp.StatusCode {
			case http.StatusUnauthorized:
				checked++
			case http.StatusTooManyRequests:
				throttle++
			}
		}()
	}
	close(start)
	wg.Wait()

	if checked > loginPerMinute {
		t.Errorf("%d of %d parallel guesses were checked against the password, want at most %d",
			checked, attempts, loginPerMinute)
	}
	if checked+throttle != attempts {
		t.Errorf("%d checked + %d throttled, want %d responses in total", checked, throttle, attempts)
	}
}

// Signing in correctly must keep working however often it is done.
func TestSuccessfulSignInsAreNotRateLimited(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < loginPerMinute*3; i++ {
		c := e.anon()
		resp, _ := e.doJSON(c, "GET", "/api/session", nil)
		resp.Body.Close()
		resp, _ = e.doJSON(c, "POST", "/api/login",
			map[string]string{"username": testUser, "password": testPass})
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("correct sign-in %d status = %d, want 200", i+1, resp.StatusCode)
		}
	}
}

func TestClientKey(t *testing.T) {
	direct := newEnv(t)
	proxied := newEnv(t, func(c *config.Config) { c.TrustProxy = true })

	tests := []struct {
		name       string
		e          *env
		remoteAddr string
		xff        string
		want       string
	}{
		{"ipv4 is keyed by address", direct, "203.0.113.5:4711", "", "203.0.113.5"},
		{"ipv6 is keyed by its /64", direct, "[2001:db8:1:2:aaaa:bbbb:cccc:dddd]:4711", "", "2001:db8:1:2::/64"},
		{"another address in that /64 is the same client", direct, "[2001:db8:1:2::1]:4711", "", "2001:db8:1:2::/64"},
		{"the next /64 is a different client", direct, "[2001:db8:1:3::1]:4711", "", "2001:db8:1:3::/64"},
		{"ipv4-mapped ipv6 is the ipv4 client", direct, "[::ffff:203.0.113.5]:4711", "", "203.0.113.5"},
		{"a zone does not make a new client", direct, "[fe80::1%eth0]:4711", "", "fe80::/64"},
		{"forwarded header is ignored without a trusted proxy", direct, "203.0.113.5:4711", "198.51.100.9", "203.0.113.5"},
		{"trusted proxy: rightmost forwarded entry", proxied, "127.0.0.1:4711", "10.9.9.9, 198.51.100.9", "198.51.100.9"},
		{"trusted proxy: forwarded ipv6 is keyed by its /64", proxied, "127.0.0.1:4711", "2001:db8:5:6::77", "2001:db8:5:6::/64"},
		{"trusted proxy: unparseable entry is used as it stands", proxied, "127.0.0.1:4711", "not-an-address", "not-an-address"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/", nil)
			r.RemoteAddr = tt.remoteAddr
			if tt.xff != "" {
				r.Header.Set("X-Forwarded-For", tt.xff)
			}
			srv := New(tt.e.cfg, tt.e.store, tt.e.blobs, tt.e.quota, tt.e.log)
			t.Cleanup(srv.Close)
			if got := srv.clientKey(r); got != tt.want {
				t.Errorf("clientKey = %q, want %q", got, tt.want)
			}
		})
	}
}

// Rotating through the addresses of one IPv6 /64 must not reset the limit.
func TestMissLimitHoldsAcrossAnIPv6Prefix(t *testing.T) {
	e := newEnv(t, func(c *config.Config) { c.TrustProxy = true })

	var got429 bool
	for i := 0; i < missPerMinute+5; i++ {
		resp := e.get("GET", "/zzzzz", map[string]string{
			"X-Forwarded-For": fmt.Sprintf("2001:db8:1:2::%x", i+1),
		})
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Errorf("%d misses from one /64 never produced a 429", missPerMinute+5)
	}
}

// Once a client is out of misses it gets no more answers at all, including
// for IDs that exist. Throttling only the 404s would leave a scanner free to
// ignore its 429s and collect whatever it guessed right.
func TestThrottledClientCannotProbeLiveLinks(t *testing.T) {
	e := newEnv(t)
	content := []byte("payload")
	f := e.mustUpload("doc.txt", content, 5, "1h")

	for i := 0; i < missPerMinute; i++ {
		resp := e.get("GET", "/zzzzz", nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("probe %d status = %d, want 404", i, resp.StatusCode)
		}
	}

	for _, method := range []string{"HEAD", "GET"} {
		resp := e.get(method, "/"+f.ID, nil)
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusTooManyRequests {
			t.Errorf("%s of a live link by a throttled client: status = %d, want 429", method, resp.StatusCode)
		}
		if bytes.Contains(body, content) {
			t.Errorf("%s by a throttled client returned the file", method)
		}
		if cd := resp.Header.Get("Content-Disposition"); cd != "" {
			t.Errorf("%s by a throttled client revealed the filename: %q", method, cd)
		}
	}

	// The refused requests cost nothing: every download is still there.
	rec, err := e.store.Get(t.Context(), f.ID, time.Now())
	if err != nil {
		t.Fatalf("store.Get: %v", err)
	}
	if rec.Downloads != 0 {
		t.Errorf("downloads = %d after refused requests, want 0", rec.Downloads)
	}
}

// A request body that trickles in is cut off, and the connection it arrived on
// is closed rather than handed back for reuse in a broken state.
func TestSlowJSONBodyIsCutOffAndConnectionClosed(t *testing.T) {
	old := bodyTimeout
	bodyTimeout = 300 * time.Millisecond
	t.Cleanup(func() { bodyTimeout = old })

	e := newEnv(t)
	u, err := url.Parse(e.ts.URL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	conn, err := net.Dial("tcp", u.Host)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()

	// A matching cookie and header pair is all the CSRF check asks of a
	// client with no session, so anyone can get this far.
	fmt.Fprintf(conn, "POST /api/login HTTP/1.1\r\nHost: %s\r\n"+
		"Content-Type: application/json\r\nContent-Length: 200\r\n"+
		"Cookie: fdrop_csrf=tok\r\nX-CSRF-Token: tok\r\n\r\n{\"username\":", u.Host)

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("the server neither answered nor closed the connection: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte("HTTP/1.1 400")) {
		t.Errorf("response = %q, want a 400", firstLine(raw))
	}
	if !bytes.Contains(raw, []byte("Connection: close")) {
		t.Error("response does not announce that the connection is being closed")
	}
}

func firstLine(b []byte) string {
	if i := bytes.IndexByte(b, '\n'); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// On a configured instance the setup endpoint has to say no without doing the
// expensive part first.
func TestSetupOnConfiguredInstanceIsRefusedAndCounted(t *testing.T) {
	e := newEnv(t)
	c := e.anon()
	resp, _ := e.doJSON(c, "GET", "/api/session", nil)
	resp.Body.Close()

	var conflicts, throttled int
	for i := 0; i < loginPerMinute+3; i++ {
		resp, _ := e.doJSON(c, "POST", "/api/setup",
			map[string]string{"username": "intruder", "password": "a-long-enough-password"})
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusConflict:
			conflicts++
		case http.StatusTooManyRequests:
			throttled++
		default:
			t.Fatalf("attempt %d status = %d, want 409 or 429", i, resp.StatusCode)
		}
	}
	if conflicts > loginPerMinute {
		t.Errorf("%d setup attempts were processed, want at most %d", conflicts, loginPerMinute)
	}
	if throttled == 0 {
		t.Error("repeated setup attempts on a claimed instance were never throttled")
	}
}
