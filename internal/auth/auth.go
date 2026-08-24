// Package auth holds the password and session-token primitives.
//
// There is exactly one administrator. Credentials are not configured through
// the environment: they are chosen through the browser on first run and stored
// hashed, so a deployment never has a password sitting in a compose file.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

// Cost is the bcrypt work factor. At 12 a verification costs roughly 200ms on
// a modern laptop and well under a second on a small cloud VM, which login
// rate limiting keeps from mattering — while making an offline attack on a
// leaked database expensive.
const Cost = 12

const (
	MinPasswordLength = 8
	MaxPasswordLength = 1024
	MaxUsernameLength = 64
)

var (
	ErrPasswordTooShort = fmt.Errorf("password must be at least %d characters", MinPasswordLength)
	ErrPasswordTooLong  = fmt.Errorf("password must be at most %d characters", MaxPasswordLength)
	ErrUsernameInvalid  = errors.New("username must be 1-64 characters, letters digits . _ - only")
)

// dummyHash is a real bcrypt hash of a value nobody knows.
//
// Verifying against it when the username does not match makes a wrong username
// cost the same as a wrong password, so response timing does not reveal which
// half was correct. It is a constant rather than computed at startup so the
// process does not pay bcrypt's cost just to boot.
const dummyHash = "$2a$12$yZf1QlUf53ii.F26VOwUKeS4TJOuui0oU0hBqCfMi9xxpNrvKsZba"

// prehash folds a password of any length into 44 bytes.
//
// bcrypt silently truncates at 72 bytes, which would make every long
// passphrase equivalent to its first 72 characters. Hashing first removes that
// cliff without weakening anything.
func prehash(password string) []byte {
	sum := sha256.Sum256([]byte(password))
	out := make([]byte, base64.StdEncoding.EncodedLen(len(sum)))
	base64.StdEncoding.Encode(out, sum[:])
	return out
}

// ValidatePassword checks length bounds before any hashing happens.
func ValidatePassword(password string) error {
	switch {
	case len(password) < MinPasswordLength:
		return ErrPasswordTooShort
	case len(password) > MaxPasswordLength:
		return ErrPasswordTooLong
	}
	return nil
}

// ValidateUsername keeps the name to a predictable, displayable set.
func ValidateUsername(name string) error {
	if name == "" || len(name) > MaxUsernameLength {
		return ErrUsernameInvalid
	}
	if name != strings.TrimSpace(name) {
		return ErrUsernameInvalid
	}
	for _, r := range name {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			continue
		}
		if r == '.' || r == '_' || r == '-' {
			continue
		}
		return ErrUsernameInvalid
	}
	return nil
}

// HashPassword returns a bcrypt hash suitable for storage.
func HashPassword(password string) (string, error) {
	if err := ValidatePassword(password); err != nil {
		return "", err
	}
	h, err := bcrypt.GenerateFromPassword(prehash(password), Cost)
	if err != nil {
		return "", fmt.Errorf("auth: hash password: %w", err)
	}
	return string(h), nil
}

// VerifyPassword reports whether password matches hash.
//
// An empty hash still runs a full bcrypt comparison against dummyHash, so
// "no such user" and "wrong password" take the same time.
func VerifyPassword(hash, password string) bool {
	if hash == "" {
		hash = dummyHash
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), prehash(password)) == nil
}

// NewToken returns a 256-bit random token, URL-safe.
func NewToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("auth: read random: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// TokenHash is what gets stored. Session cookies are bearer credentials, so
// the database holds only their digest: a leaked backup does not hand anyone a
// live session.
func TokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// SecretEqual compares two secrets without leaking their contents through
// timing.
func SecretEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
