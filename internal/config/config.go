// Package config loads every runtime knob from the environment.
//
// There is no config file on purpose: the service runs as a single container
// with an env_file, and a second source of truth would only create drift.
package config

import (
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/polimo-dev/fdrop/internal/id"
)

// Bounds that the spec fixes. Values outside these are rejected at startup
// rather than silently clamped, so a typo in the environment is loud.
const (
	MinDownloads = 1
	MaxDownloads = 100

	MinExpiry = 5 * time.Minute
	MaxExpiry = 30 * 24 * time.Hour
)

// Config is the fully validated runtime configuration.
type Config struct {
	Port    int
	Bind    string
	BaseURL string // no trailing slash

	DataDir string

	IDLength int

	MaxFileBytes  int64
	MaxTotalBytes int64

	DefaultDownloads int
	DefaultExpiry    time.Duration

	// AuthEnabled turns the whole login system on or off. Off means every
	// management endpoint is open to anyone who can reach the port, which is
	// only reasonable on a network you already trust.
	AuthEnabled bool

	SessionTTL   time.Duration
	CookieSecure SecureMode

	// Operational knobs, all optional.
	MaxConcurrentUploads int
	TrustProxy           bool
	TimingFloor          time.Duration
	SweepInterval        time.Duration
	LogLevel             slog.Level
}

// SecureMode decides whether session cookies carry the Secure attribute.
type SecureMode int

const (
	// SecureAuto marks cookies Secure only on requests that arrived over TLS.
	// This is the default because fdrop can be deployed either directly or
	// behind a TLS-terminating proxy, and a hardcoded choice breaks one of
	// them: always-on loses the cookie over plain HTTP, always-off drops the
	// protection where it actually matters.
	SecureAuto SecureMode = iota
	SecureAlways
	SecureNever
)

// Addr is the listen address passed to net.Listen.
func (c *Config) Addr() string { return fmt.Sprintf("%s:%d", c.Bind, c.Port) }

// LinkFor builds the public download URL for an ID.
//
// This deliberately ignores the request's Host header. Uploads arrive over the
// private host (drop.example.com) but the link has to point at the public one
// (f.example.com), otherwise the URL is useless on the machine it gets typed
// into.
func (c *Config) LinkFor(fileID string) string { return c.BaseURL + "/" + fileID }

type loader struct{ errs []string }

func (l *loader) fail(format string, args ...any) {
	l.errs = append(l.errs, fmt.Sprintf(format, args...))
}

func (l *loader) str(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		if v = strings.TrimSpace(v); v != "" {
			return v
		}
	}
	return def
}

func (l *loader) required(key string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		l.fail("%s is required", key)
	}
	return v
}

func (l *loader) intVal(key string, def, min, max int) int {
	raw := l.str(key, "")
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		l.fail("%s: %q is not an integer", key, raw)
		return def
	}
	if n < min || n > max {
		l.fail("%s: %d is out of range (%d..%d)", key, n, min, max)
		return def
	}
	return n
}

func (l *loader) dur(key string, def, min, max time.Duration) time.Duration {
	raw := l.str(key, "")
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		l.fail("%s: %q is not a duration (examples: 30m, 1h, 168h)", key, raw)
		return def
	}
	if d < min || d > max {
		l.fail("%s: %s is out of range (%s..%s)", key, d, min, max)
		return def
	}
	return d
}

func (l *loader) boolVal(key string, def bool) bool {
	raw := l.str(key, "")
	if raw == "" {
		return def
	}
	b, err := strconv.ParseBool(raw)
	if err != nil {
		l.fail("%s: %q is not a boolean (true/false)", key, raw)
		return def
	}
	return b
}

// Load reads and validates configuration from the process environment.
// All problems are collected and reported together so a misconfigured deploy
// needs one restart to diagnose, not five.
func Load() (*Config, error) {
	l := &loader{}
	c := &Config{}

	c.Port = l.intVal("FDROP_PORT", 8080, 1, 65535)
	c.Bind = l.str("FDROP_BIND", "127.0.0.1")

	c.BaseURL = strings.TrimRight(l.required("FDROP_BASE_URL"), "/")
	if c.BaseURL != "" {
		u, err := url.Parse(c.BaseURL)
		switch {
		case err != nil:
			l.fail("FDROP_BASE_URL: %v", err)
		case u.Scheme != "http" && u.Scheme != "https":
			l.fail("FDROP_BASE_URL: must start with http:// or https:// (got %q)", c.BaseURL)
		case u.Host == "":
			l.fail("FDROP_BASE_URL: missing host (got %q)", c.BaseURL)
		}
	}

	c.DataDir = l.str("FDROP_DATA_DIR", "./data")

	c.IDLength = l.intVal("FDROP_ID_LENGTH", 5, id.MinLength, id.MaxLength)

	c.MaxFileBytes = int64(l.intVal("FDROP_MAX_FILE_MB", 512, 1, 10240)) << 20
	c.MaxTotalBytes = int64(l.intVal("FDROP_MAX_TOTAL_GB", 5, 1, 1024)) << 30

	c.DefaultDownloads = l.intVal("FDROP_DEFAULT_DOWNLOADS", 1, MinDownloads, MaxDownloads)
	c.DefaultExpiry = l.dur("FDROP_DEFAULT_EXPIRY", time.Hour, MinExpiry, MaxExpiry)

	c.AuthEnabled = l.boolVal("FDROP_AUTH", true)
	c.SessionTTL = l.dur("FDROP_SESSION_TTL", 30*24*time.Hour, time.Minute, 365*24*time.Hour)

	switch strings.ToLower(l.str("FDROP_COOKIE_SECURE", "auto")) {
	case "auto":
		c.CookieSecure = SecureAuto
	case "true", "1", "yes":
		c.CookieSecure = SecureAlways
	case "false", "0", "no":
		c.CookieSecure = SecureNever
	default:
		l.fail("FDROP_COOKIE_SECURE: must be auto, true, or false")
	}

	c.MaxConcurrentUploads = l.intVal("FDROP_MAX_UPLOADS", 2, 1, 32)
	// Defaults to false: with no proxy in front, an attacker could otherwise
	// forge X-Forwarded-For and walk straight past the rate limiters.
	c.TrustProxy = l.boolVal("FDROP_TRUST_PROXY", false)
	c.TimingFloor = l.dur("FDROP_TIMING_FLOOR", 100*time.Millisecond, 0, 5*time.Second)
	c.SweepInterval = l.dur("FDROP_SWEEP_INTERVAL", 5*time.Minute, 10*time.Second, time.Hour)

	switch strings.ToLower(l.str("FDROP_LOG_LEVEL", "info")) {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info":
		c.LogLevel = slog.LevelInfo
	case "warn", "warning":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		l.fail("FDROP_LOG_LEVEL: must be one of debug, info, warn, error")
	}

	if c.MaxFileBytes > c.MaxTotalBytes {
		l.fail("FDROP_MAX_FILE_MB must not exceed FDROP_MAX_TOTAL_GB")
	}

	if len(l.errs) > 0 {
		return nil, fmt.Errorf("invalid configuration:\n  - %s", strings.Join(l.errs, "\n  - "))
	}
	return c, nil
}
