package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/polimo-dev/fdrop/internal/config"
)

// noAuthEnv builds an instance with authentication switched off entirely.
func noAuthEnv(t *testing.T) *env {
	return newEnv(t, func(c *config.Config) { c.AuthEnabled = false })
}

// ------------------------------------------------------------------ setup

// A fresh instance asks to be claimed; once claimed it asks to be signed into.
func TestFirstRunSetupFlow(t *testing.T) {
	e := newEnv(t) // newEnv already walked setup

	resp, state := e.doJSON(e.client, "GET", "/api/session", nil)
	resp.Body.Close()
	if state["state"] != "ok" {
		t.Errorf("state after setup = %v, want ok", state["state"])
	}
	if state["username"] != testUser {
		t.Errorf("username = %v, want %q", state["username"], testUser)
	}

	// A stranger arriving now is asked to sign in, not to set up.
	anon := e.anon()
	resp, state = e.doJSON(anon, "GET", "/api/session", nil)
	resp.Body.Close()
	if state["state"] != "login" {
		t.Errorf("stranger sees state %v, want login", state["state"])
	}
	if _, leaked := state["username"]; leaked {
		t.Error("session state leaks the username to an unauthenticated caller")
	}
}

// Setup must be a one-time act, or anyone could reclaim a running instance.
func TestSetupCannotRunTwice(t *testing.T) {
	e := newEnv(t)

	anon := e.anon()
	e.doJSON(anon, "GET", "/api/session", nil) // pick up a CSRF cookie
	resp, body := e.doJSON(e.client, "POST", "/api/setup",
		map[string]string{"username": "intruder", "password": "another-password"})
	resp.Body.Close()

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second setup status = %d, want 409", resp.StatusCode)
	}
	if body["error"] == nil {
		t.Error("409 carries no error message")
	}

	// The original credentials still work.
	fresh := e.anon()
	e.doJSON(fresh, "GET", "/api/session", nil)
	resp, _ = e.doJSON(fresh, "POST", "/api/login",
		map[string]string{"username": testUser, "password": testPass})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("original account broken after a second setup attempt: %d", resp.StatusCode)
	}
}

func TestSetupRejectsWeakInput(t *testing.T) {
	tests := []struct {
		name, username, password string
	}{
		{"short password", "operator", "short"},
		{"empty username", "", "a-good-long-password"},
		{"username with spaces", "one two", "a-good-long-password"},
		{"username with slash", "a/b", "a-good-long-password"},
		{"username too long", strings.Repeat("a", 65), "a-good-long-password"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newUnclaimedEnv(t)
			e.doJSON(e.client, "GET", "/api/session", nil)

			resp, _ := e.doJSON(e.client, "POST", "/api/setup",
				map[string]string{"username": tt.username, "password": tt.password})
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400", resp.StatusCode)
			}

			// A rejected attempt must leave the instance claimable.
			resp, state := e.doJSON(e.client, "GET", "/api/session", nil)
			resp.Body.Close()
			if state["state"] != "setup" {
				t.Errorf("state after a rejected setup = %v, want setup", state["state"])
			}
		})
	}
}

// -------------------------------------------------------------------- login

func TestManagementRequiresAuth(t *testing.T) {
	e := newEnv(t)
	f := e.mustUpload("doc.txt", []byte("secret"), 5, "1h")
	anon := e.anon()

	for _, tc := range []struct{ method, path string }{
		{"GET", "/api/files"},
		{"POST", "/api/upload"},
		{"DELETE", "/api/files/" + f.ID},
		{"POST", "/api/password"},
	} {
		req, err := http.NewRequest(tc.method, e.ts.URL+tc.path, strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := anon.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", tc.method, tc.path, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusCreated ||
			resp.StatusCode == http.StatusNoContent {
			t.Errorf("%s %s succeeded without a session (%d)", tc.method, tc.path, resp.StatusCode)
		}
		if strings.Contains(string(body), "doc.txt") {
			t.Errorf("%s %s leaked a filename to an unauthenticated caller", tc.method, tc.path)
		}
	}
}

// The download link is the one thing that must keep working for someone with
// no account: that is the entire point of the service.
func TestDownloadsStayPublic(t *testing.T) {
	e := newEnv(t)
	content := []byte("print me")
	f := e.mustUpload("doc.txt", content, 1, "1h")

	resp, err := http.Get(e.ts.URL + "/" + f.ID)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	got, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("anonymous download status = %d, want 200", resp.StatusCode)
	}
	if string(got) != string(content) {
		t.Errorf("body = %q, want %q", got, content)
	}
}

// The sign-in page has to be reachable without signing in.
func TestPageShellIsPublic(t *testing.T) {
	e := newEnv(t)
	anon := e.anon()
	for _, path := range []string{"/", "/static/app.js", "/static/app.css"} {
		resp, err := anon.Get(e.ts.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s = %d, want 200", path, resp.StatusCode)
		}
	}
}

func TestLoginRejectsBadCredentials(t *testing.T) {
	e := newEnv(t)
	tests := []struct {
		name, username, password string
	}{
		{"wrong password", testUser, "not-the-password"},
		{"wrong username", "someone-else", testPass},
		{"both wrong", "someone-else", "not-the-password"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := e.anon()
			e.doJSON(c, "GET", "/api/session", nil)
			resp, body := e.doJSON(c, "POST", "/api/login",
				map[string]string{"username": tt.username, "password": tt.password})
			resp.Body.Close()

			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
			// One message for every failure: a distinct "no such user" would
			// turn the form into a username oracle.
			if msg, _ := body["error"].(string); msg != "Incorrect username or password." {
				t.Errorf("error = %q, want the generic message", msg)
			}
		})
	}
}

func TestLoginGrantsAccess(t *testing.T) {
	e := newEnv(t)
	c := e.anon()

	resp := mustGet(t, c, e.ts.URL+"/api/files")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("before login = %d, want 401", resp.StatusCode)
	}

	e.doJSON(c, "GET", "/api/session", nil)
	resp, _ = e.doJSON(c, "POST", "/api/login",
		map[string]string{"username": testUser, "password": testPass})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login = %d, want 200", resp.StatusCode)
	}

	resp = mustGet(t, c, e.ts.URL+"/api/files")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("after login = %d, want 200", resp.StatusCode)
	}
}

func TestLogoutEndsTheSession(t *testing.T) {
	e := newEnv(t)

	resp, _ := e.doJSON(e.client, "POST", "/api/logout", nil)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout = %d, want 204", resp.StatusCode)
	}

	resp = mustGet(t, e.client, e.ts.URL+"/api/files")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("after logout = %d, want 401", resp.StatusCode)
	}
}

func TestLoginRateLimit(t *testing.T) {
	e := newEnv(t)
	c := e.anon()
	e.doJSON(c, "GET", "/api/session", nil)

	var got429 bool
	for i := 0; i < loginPerMinute+3; i++ {
		resp, _ := e.doJSON(c, "POST", "/api/login",
			map[string]string{"username": testUser, "password": "wrong"})
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			if resp.Header.Get("Retry-After") == "" {
				t.Error("429 has no Retry-After header")
			}
			break
		}
	}
	if !got429 {
		t.Errorf("%d bad sign-ins never produced a 429", loginPerMinute+3)
	}
}

// ------------------------------------------------------------- password

func TestPasswordChange(t *testing.T) {
	const newPass = "an-even-better-password"
	e := newEnv(t)

	// A second browser, signed in with the old password.
	other := e.anon()
	e.doJSON(other, "GET", "/api/session", nil)
	resp, _ := e.doJSON(other, "POST", "/api/login",
		map[string]string{"username": testUser, "password": testPass})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second browser login = %d", resp.StatusCode)
	}

	resp, _ = e.doJSON(e.client, "POST", "/api/password", map[string]string{
		"current_password": testPass,
		"new_password":     newPass,
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("password change = %d, want 200", resp.StatusCode)
	}

	// The browser that made the change stays signed in.
	resp = mustGet(t, e.client, e.ts.URL+"/api/files")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("changing the password signed out the browser that did it (%d)", resp.StatusCode)
	}

	// Every other session is gone: a password change is how you evict someone.
	resp = mustGet(t, other, e.ts.URL+"/api/files")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("other session survived the password change (%d)", resp.StatusCode)
	}

	// Old password no longer works, new one does.
	c := e.anon()
	e.doJSON(c, "GET", "/api/session", nil)
	resp, _ = e.doJSON(c, "POST", "/api/login",
		map[string]string{"username": testUser, "password": testPass})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("old password still works (%d)", resp.StatusCode)
	}

	c2 := e.anon()
	e.doJSON(c2, "GET", "/api/session", nil)
	resp, _ = e.doJSON(c2, "POST", "/api/login",
		map[string]string{"username": testUser, "password": newPass})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("new password rejected (%d)", resp.StatusCode)
	}
}

func TestPasswordChangeNeedsCurrentPassword(t *testing.T) {
	e := newEnv(t)
	resp, _ := e.doJSON(e.client, "POST", "/api/password", map[string]string{
		"current_password": "not-the-password",
		"new_password":     "a-brand-new-password",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}

	// The original password must be untouched.
	c := e.anon()
	e.doJSON(c, "GET", "/api/session", nil)
	resp, _ = e.doJSON(c, "POST", "/api/login",
		map[string]string{"username": testUser, "password": testPass})
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("original password stopped working (%d)", resp.StatusCode)
	}
}

func TestPasswordChangeRejectsWeakPassword(t *testing.T) {
	e := newEnv(t)
	resp, _ := e.doJSON(e.client, "POST", "/api/password", map[string]string{
		"current_password": testPass,
		"new_password":     "short",
	})
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", resp.StatusCode)
	}
}

// ------------------------------------------------------------------ CSRF

func TestWritesRequireCSRFToken(t *testing.T) {
	e := newEnv(t)

	// Same session cookie, no X-CSRF-Token header: this is what a cross-origin
	// form post would look like.
	req, err := http.NewRequest("POST", e.ts.URL+"/api/password", strings.NewReader("{}"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("write without a CSRF token = %d, want 403", resp.StatusCode)
	}
}

func TestCrossOriginWritesRejected(t *testing.T) {
	e := newEnv(t)
	req, err := http.NewRequest("POST", e.ts.URL+"/api/logout", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-CSRF-Token", e.csrf())
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site write = %d, want 403", resp.StatusCode)
	}
}

// ------------------------------------------------------ auth disabled

func TestAuthDisabledOpensManagement(t *testing.T) {
	e := noAuthEnv(t)

	resp, state := e.doJSON(e.client, "GET", "/api/session", nil)
	resp.Body.Close()
	if state["state"] != "disabled" {
		t.Fatalf("state = %v, want disabled", state["state"])
	}

	// No session, no CSRF token, plain client: everything still works.
	anon := e.anon()
	resp = mustGet(t, anon, e.ts.URL+"/api/files")
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /api/files = %d, want 200", resp.StatusCode)
	}

	f := e.mustUpload("doc.txt", []byte("open instance"), 1, "1h")
	dl := e.get("GET", "/"+f.ID, nil)
	body, _ := io.ReadAll(dl.Body)
	dl.Body.Close()
	if string(body) != "open instance" {
		t.Errorf("download = %q", body)
	}
}

// Even with auth off, a browser must not be able to drive the API from another
// origin; Sec-Fetch-Site is what makes that distinguishable from curl.
func TestAuthDisabledStillBlocksCrossOrigin(t *testing.T) {
	e := noAuthEnv(t)
	req, err := http.NewRequest("POST", e.ts.URL+"/api/upload", strings.NewReader("x"))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := e.client.Do(req)
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site write with auth off = %d, want 403", resp.StatusCode)
	}
}

func TestAuthDisabledRefusesSetupAndLogin(t *testing.T) {
	e := noAuthEnv(t)
	for _, path := range []string{"/api/setup", "/api/login", "/api/password"} {
		resp, _ := e.doJSON(e.client, "POST", path,
			map[string]string{"username": "x", "password": "yyyyyyyyyy"})
		resp.Body.Close()
		if resp.StatusCode != http.StatusConflict {
			t.Errorf("POST %s with auth off = %d, want 409", path, resp.StatusCode)
		}
	}
}

func mustGet(t *testing.T, c *http.Client, url string) *http.Response {
	t.Helper()
	resp, err := c.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	return resp
}
