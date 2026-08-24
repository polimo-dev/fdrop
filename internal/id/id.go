// Package id generates short, hand-typeable identifiers.
//
// The alphabet is the single most important design constant in fdrop: the
// whole point of the service is that a link can be read off one screen and
// typed into another by hand, so every visually ambiguous character is gone.
package id

import (
	"crypto/rand"
	"errors"
	"fmt"
)

// Alphabet is the only character set ever used for public IDs.
//
// Lowercase letters plus digits 2-9 (34 characters). Deliberately excluded:
//
//	0        indistinguishable from lowercase o
//	1        indistinguishable from lowercase l
//	A-Z      I/l and O/0 confusion, plus shift key friction while typing
//
// No two characters that remain look alike in common sans-serif fonts.
const Alphabet = "abcdefghijklmnopqrstuvwxyz23456789"

// MinLength is the shortest ID the service will ever mint. 34^5 is roughly
// 45.4 million combinations, which is only safe in combination with short
// default expiry and 404 rate limiting.
const MinLength = 5

// MaxLength is an upper sanity bound; anything longer stops being typeable.
const MaxLength = 20

// ErrTooShort is returned when a caller asks for fewer than MinLength chars.
var ErrTooShort = fmt.Errorf("id: length must be at least %d", MinLength)

// ErrTooLong is returned when a caller asks for more than MaxLength chars.
var ErrTooLong = fmt.Errorf("id: length must be at most %d", MaxLength)

// ErrExhausted is returned when random generation cannot produce a usable ID.
var ErrExhausted = errors.New("id: could not generate a non-reserved id")

// reserved lists identifiers that must never be handed out, because they
// collide with real routes served from the URL root. IDs live directly under
// "/" so that links stay short, which means the namespace is shared with every
// top-level path the app (or a browser, or a crawler) may ask for.
//
// Length alone is not a defense: "admin" is exactly MinLength characters.
var reserved = map[string]bool{
	"admin":       true,
	"healthz":     true,
	"static":      true,
	"assets":      true,
	"favicon":     true,
	"favicon.ico": true,
	"robots":      true,
	"robots.txt":  true,
	"sitemap":     true,
	"sitemap.xml": true,
	"index":       true,
	"index.html":  true,
	"login":       true,
	"logout":      true,
	"setup":       true,
	"session":     true,
	"password":    true,
	"upload":      true,
	"delete":      true,
	"api":         true,
	"metrics":     true,
	"debug":       true,
	"health":      true,
	"status":      true,
	"null":        true,
	"undefined":   true,
}

// Reserved reports whether s is a blacklisted identifier.
func Reserved(s string) bool { return reserved[s] }

// Valid reports whether s could plausibly be an ID: right length bounds and
// drawn entirely from Alphabet. Used to reject obvious garbage before it
// reaches the database.
func Valid(s string) bool {
	if len(s) < MinLength || len(s) > MaxLength {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !inAlphabet(s[i]) {
			return false
		}
	}
	return true
}

func inAlphabet(c byte) bool {
	for i := 0; i < len(Alphabet); i++ {
		if Alphabet[i] == c {
			return true
		}
	}
	return false
}

// New returns a cryptographically random ID of n characters.
//
// Bytes are drawn from crypto/rand and mapped onto Alphabet with rejection
// sampling, so the distribution is exactly uniform. Modulo folding of raw
// bytes (256 % 34 != 0) would bias the first 18 letters, and stripping
// characters out of a base64 string skews the distribution the same way; both
// are avoided on purpose.
func New(n int) (string, error) {
	if n < MinLength {
		return "", ErrTooShort
	}
	if n > MaxLength {
		return "", ErrTooLong
	}
	// Largest multiple of len(Alphabet) that fits in a byte. Any sample at or
	// above this is discarded rather than folded, which is what keeps the
	// mapping unbiased.
	const limit = 256 - (256 % len(Alphabet))

	out := make([]byte, 0, n)
	buf := make([]byte, n+n/2+8) // amortize reads; ~93% of bytes are accepted
	for attempt := 0; attempt < 64; attempt++ {
		if _, err := rand.Read(buf); err != nil {
			return "", fmt.Errorf("id: read random: %w", err)
		}
		for _, b := range buf {
			if int(b) >= limit {
				continue
			}
			out = append(out, Alphabet[int(b)%len(Alphabet)])
			if len(out) == n {
				return string(out), nil
			}
		}
	}
	return "", ErrExhausted
}

// NewUsable returns a random ID that is not on the reserved blacklist.
func NewUsable(n int) (string, error) {
	for i := 0; i < 32; i++ {
		s, err := New(n)
		if err != nil {
			return "", err
		}
		if !Reserved(s) {
			return s, nil
		}
	}
	return "", ErrExhausted
}
