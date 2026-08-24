package id

import (
	"strings"
	"testing"
)

// The alphabet is the reason this project exists; guard it explicitly.
func TestAlphabetHasNoAmbiguousCharacters(t *testing.T) {
	if strings.ContainsAny(Alphabet, "01") {
		t.Errorf("alphabet contains 0 or 1, which are confusable with o and l: %q", Alphabet)
	}
	if Alphabet != strings.ToLower(Alphabet) {
		t.Errorf("alphabet contains uppercase, which forces shift and confuses I/l: %q", Alphabet)
	}
	if len(Alphabet) != 34 {
		t.Errorf("alphabet length = %d, want 34", len(Alphabet))
	}
	seen := map[rune]bool{}
	for _, r := range Alphabet {
		if seen[r] {
			t.Errorf("duplicate character %q in alphabet", r)
		}
		seen[r] = true
	}
}

func TestNewUsesOnlyAlphabet(t *testing.T) {
	for i := 0; i < 500; i++ {
		s, err := New(5)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if len(s) != 5 {
			t.Fatalf("len(%q) = %d, want 5", s, len(s))
		}
		for _, r := range s {
			if !strings.ContainsRune(Alphabet, r) {
				t.Fatalf("id %q contains %q which is outside the alphabet", s, r)
			}
		}
	}
}

func TestNewRejectsBadLengths(t *testing.T) {
	if _, err := New(4); err != ErrTooShort {
		t.Errorf("New(4) error = %v, want ErrTooShort", err)
	}
	if _, err := New(MaxLength + 1); err != ErrTooLong {
		t.Errorf("New(%d) error = %v, want ErrTooLong", MaxLength+1, err)
	}
}

// Rejection sampling should leave the distribution flat. Modulo folding of raw
// bytes would over-represent the first 18 characters by about 14%.
func TestNewIsUnbiased(t *testing.T) {
	const perChar = 400
	total := len(Alphabet) * perChar

	counts := map[byte]int{}
	for produced := 0; produced < total; {
		s, err := New(20)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		for i := 0; i < len(s); i++ {
			counts[s[i]]++
			produced++
		}
	}

	// ~6 standard deviations; a fair generator fails this essentially never.
	lo, hi := perChar*0.7, perChar*1.3
	for i := 0; i < len(Alphabet); i++ {
		c := Alphabet[i]
		n := float64(counts[c])
		if n < lo || n > hi {
			t.Errorf("character %q appeared %d times, want roughly %d (%.0f..%.0f)",
				c, counts[c], perChar, lo, hi)
		}
	}
}

func TestNewUsableSkipsReserved(t *testing.T) {
	for i := 0; i < 200; i++ {
		s, err := NewUsable(5)
		if err != nil {
			t.Fatalf("NewUsable: %v", err)
		}
		if Reserved(s) {
			t.Fatalf("NewUsable returned reserved id %q", s)
		}
	}
}

// "admin" is exactly MinLength characters, so route collisions cannot be
// prevented by length alone.
func TestReservedCoversRealRoutes(t *testing.T) {
	for _, s := range []string{"admin", "healthz", "static", "robots.txt", "favicon.ico"} {
		if !Reserved(s) {
			t.Errorf("Reserved(%q) = false, want true", s)
		}
	}
}

func TestValid(t *testing.T) {
	tests := []struct {
		in   string
		want bool
	}{
		{"a3k9m", true},
		{"abcde", true},
		{"", false},
		{"abcd", false},                  // too short
		{"ABCDE", false},                 // uppercase
		{"abc0e", false},                 // excluded digit
		{"abc1e", false},                 // excluded digit
		{"ab-de", false},                 // punctuation
		{"admin", true},                  // syntactically valid, blocked by Reserved
		{strings.Repeat("a", 21), false}, // too long
		{"한글자다", false},                  // non-ASCII
		{"abcde\x00", false},             // NUL
		{strings.Repeat("a", MaxLength), true},
	}
	for _, tt := range tests {
		if got := Valid(tt.in); got != tt.want {
			t.Errorf("Valid(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}
