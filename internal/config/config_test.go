package config

import (
	"strings"
	"testing"
	"time"
)

func setEnv(t *testing.T, kv map[string]string) {
	t.Helper()
	// Clear everything this package reads so one test cannot leak into another.
	for _, k := range []string{
		"FDROP_PORT", "FDROP_BIND", "FDROP_BASE_URL", "FDROP_DATA_DIR",
		"FDROP_ID_LENGTH", "FDROP_MAX_FILE_MB", "FDROP_MAX_TOTAL_GB",
		"FDROP_DEFAULT_DOWNLOADS", "FDROP_DEFAULT_EXPIRY", "FDROP_AUTH",
		"FDROP_MAX_UPLOADS", "FDROP_TRUST_PROXY", "FDROP_TIMING_FLOOR",
		"FDROP_SWEEP_INTERVAL", "FDROP_LOG_LEVEL", "FDROP_SESSION_TTL",
		"FDROP_COOKIE_SECURE",
	} {
		t.Setenv(k, "")
	}
	for k, v := range kv {
		t.Setenv(k, v)
	}
}

func TestLoadDefaults(t *testing.T) {
	setEnv(t, map[string]string{"FDROP_BASE_URL": "https://f.example.test"})

	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Port != 8080 {
		t.Errorf("Port = %d, want 8080", c.Port)
	}
	if c.Bind != "127.0.0.1" {
		t.Errorf("Bind = %q, want 127.0.0.1 (the app must never face the internet directly)", c.Bind)
	}
	if c.IDLength != 5 {
		t.Errorf("IDLength = %d, want 5", c.IDLength)
	}
	if c.DefaultDownloads != 1 {
		t.Errorf("DefaultDownloads = %d, want 1", c.DefaultDownloads)
	}
	if c.DefaultExpiry != time.Hour {
		t.Errorf("DefaultExpiry = %s, want 1h", c.DefaultExpiry)
	}
	if c.MaxFileBytes != 512<<20 {
		t.Errorf("MaxFileBytes = %d, want 512MB", c.MaxFileBytes)
	}
	if c.MaxTotalBytes != 5<<30 {
		t.Errorf("MaxTotalBytes = %d, want 5GB", c.MaxTotalBytes)
	}
	if !c.AuthEnabled {
		t.Error("AuthEnabled = false, want authentication on by default")
	}
	if c.CookieSecure != SecureAuto {
		t.Errorf("CookieSecure = %v, want SecureAuto", c.CookieSecure)
	}
	// Defaults to false so a directly exposed instance cannot be fooled by a
	// forged X-Forwarded-For into handing out a fresh rate-limit identity.
	if c.TrustProxy {
		t.Error("TrustProxy = true, want false unless explicitly enabled")
	}
}

func TestAuthCanBeDisabled(t *testing.T) {
	setEnv(t, map[string]string{
		"FDROP_BASE_URL": "https://f.example.test",
		"FDROP_AUTH":     "false",
	})
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AuthEnabled {
		t.Error("FDROP_AUTH=false did not disable authentication")
	}
}

func TestCookieSecureModes(t *testing.T) {
	for raw, want := range map[string]SecureMode{
		"auto": SecureAuto, "true": SecureAlways, "false": SecureNever,
	} {
		setEnv(t, map[string]string{
			"FDROP_BASE_URL":      "https://f.example.test",
			"FDROP_COOKIE_SECURE": raw,
		})
		c, err := Load()
		if err != nil {
			t.Fatalf("Load(%q): %v", raw, err)
		}
		if c.CookieSecure != want {
			t.Errorf("FDROP_COOKIE_SECURE=%q gave %v, want %v", raw, c.CookieSecure, want)
		}
	}
}

func TestBaseURLIsRequired(t *testing.T) {
	setEnv(t, nil)
	_, err := Load()
	if err == nil {
		t.Fatal("Load succeeded without FDROP_BASE_URL")
	}
	if !strings.Contains(err.Error(), "FDROP_BASE_URL") {
		t.Errorf("error %q does not name the missing variable", err)
	}
}

func TestBaseURLIsNormalized(t *testing.T) {
	setEnv(t, map[string]string{"FDROP_BASE_URL": "https://f.example.test/"})
	c, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.BaseURL != "https://f.example.test" {
		t.Errorf("BaseURL = %q, want the trailing slash stripped", c.BaseURL)
	}
	if got := c.LinkFor("a3k9m"); got != "https://f.example.test/a3k9m" {
		t.Errorf("LinkFor = %q, want a single slash before the id", got)
	}
}

func TestInvalidValuesAreRejected(t *testing.T) {
	tests := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"id length below minimum", map[string]string{"FDROP_ID_LENGTH": "4"}, "FDROP_ID_LENGTH"},
		{"expiry below floor", map[string]string{"FDROP_DEFAULT_EXPIRY": "1m"}, "FDROP_DEFAULT_EXPIRY"},
		{"expiry above ceiling", map[string]string{"FDROP_DEFAULT_EXPIRY": "1000h"}, "FDROP_DEFAULT_EXPIRY"},
		{"downloads above cap", map[string]string{"FDROP_DEFAULT_DOWNLOADS": "101"}, "FDROP_DEFAULT_DOWNLOADS"},
		{"unparseable duration", map[string]string{"FDROP_DEFAULT_EXPIRY": "soon"}, "FDROP_DEFAULT_EXPIRY"},
		{"non-numeric port", map[string]string{"FDROP_PORT": "eighty"}, "FDROP_PORT"},
		{"scheme-less base url", map[string]string{"FDROP_BASE_URL": "f.example.test"}, "FDROP_BASE_URL"},
		{"per-file above total", map[string]string{"FDROP_MAX_FILE_MB": "2048", "FDROP_MAX_TOTAL_GB": "1"}, "FDROP_MAX_FILE_MB"},
		{"unknown log level", map[string]string{"FDROP_LOG_LEVEL": "chatty"}, "FDROP_LOG_LEVEL"},
		{"bad cookie mode", map[string]string{"FDROP_COOKIE_SECURE": "maybe"}, "FDROP_COOKIE_SECURE"},
		{"bad auth flag", map[string]string{"FDROP_AUTH": "sometimes"}, "FDROP_AUTH"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := map[string]string{"FDROP_BASE_URL": "https://f.example.test"}
			for k, v := range tt.env {
				env[k] = v
			}
			setEnv(t, env)

			_, err := Load()
			if err == nil {
				t.Fatalf("Load accepted %v", tt.env)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not mention %s", err, tt.want)
			}
		})
	}
}

// A misconfigured deploy should need one restart to diagnose, not one per typo.
func TestAllErrorsReportedTogether(t *testing.T) {
	setEnv(t, map[string]string{
		"FDROP_ID_LENGTH":         "2",
		"FDROP_DEFAULT_DOWNLOADS": "999",
	})
	_, err := Load()
	if err == nil {
		t.Fatal("Load succeeded on an invalid configuration")
	}
	for _, want := range []string{"FDROP_BASE_URL", "FDROP_ID_LENGTH", "FDROP_DEFAULT_DOWNLOADS"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error is missing %s:\n%v", want, err)
		}
	}
}
