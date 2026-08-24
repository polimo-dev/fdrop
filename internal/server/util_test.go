package server

import (
	"mime"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestSanitizeFilename(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"report.pdf", "report.pdf"},
		{"출력할 문서.pdf", "출력할 문서.pdf"},
		{"../../etc/passwd", "passwd"},
		{`C:\Users\me\secret.txt`, "secret.txt"},
		{"/absolute/path.bin", "path.bin"},
		{"with\nnewline.txt", "withnewline.txt"},
		{"with\x00nul.txt", "withnul.txt"},
		{"", "file"},
		{"   ", "file"},
		{".", "file"},
		{"..", "file"},
	}
	for _, tt := range tests {
		if got := sanitizeFilename(tt.in); got != tt.want {
			t.Errorf("sanitizeFilename(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSanitizeFilenameTruncatesSafely(t *testing.T) {
	long := strings.Repeat("한", 500) + ".pdf"
	got := sanitizeFilename(long)
	if len(got) > maxFilenameBytes+8 {
		t.Errorf("length = %d, want at most about %d", len(got), maxFilenameBytes)
	}
	if !strings.HasSuffix(got, ".pdf") {
		t.Errorf("%q lost its extension", got)
	}
	for _, r := range got {
		if r == '\uFFFD' {
			t.Errorf("%q was truncated mid-rune", got)
			break
		}
	}
}

// rawFallback pulls the literal filename="..." out of the header.
//
// mime.ParseMediaType cannot be used for this: per RFC 2231 it gives the
// encoded filename* precedence and returns its decoded value under the plain
// "filename" key, so the ASCII fallback never surfaces.
func rawFallback(t *testing.T, cd string) string {
	t.Helper()
	const marker = `filename="`
	start := strings.Index(cd, marker)
	if start < 0 {
		t.Fatalf("no ASCII filename fallback in %q", cd)
	}
	start += len(marker)
	end := strings.IndexByte(cd[start:], '"')
	if end < 0 {
		t.Fatalf("unterminated filename in %q", cd)
	}
	return cd[start : start+end]
}

func TestContentDispositionIsParseable(t *testing.T) {
	for _, name := range []string{
		"report.pdf",
		"출력할 문서.pdf",
		`quote"and\backslash.txt`,
		"emoji 🖨.txt",
		"plain",
	} {
		cd := contentDisposition(name)

		mediatype, _, err := mime.ParseMediaType(cd)
		if err != nil {
			t.Errorf("contentDisposition(%q) = %q is unparseable: %v", name, cd, err)
			continue
		}
		if mediatype != "attachment" {
			t.Errorf("contentDisposition(%q) type = %q, want attachment", name, mediatype)
		}
		fallback := rawFallback(t, cd)
		if fallback == "" {
			t.Errorf("contentDisposition(%q) = %q has an empty ASCII fallback", name, cd)
		}
		// A client that only understands `filename=` must still get a usable
		// name, not an extensionless dotfile.
		if strings.HasPrefix(fallback, ".") {
			t.Errorf("contentDisposition(%q) fallback %q would save as a dotfile", name, fallback)
		}

		const marker = "filename*=UTF-8''"
		idx := strings.Index(cd, marker)
		if idx < 0 {
			t.Errorf("contentDisposition(%q) = %q has no filename*", name, cd)
			continue
		}
		decoded, err := url.PathUnescape(cd[idx+len(marker):])
		if err != nil {
			t.Errorf("filename* for %q does not decode: %v", name, err)
			continue
		}
		if decoded != name {
			t.Errorf("filename* for %q decodes to %q", name, decoded)
		}
	}
}

// The ASCII fallback goes into a quoted-string, so a quote or backslash in the
// filename would otherwise break out of it.
func TestContentDispositionFallbackForNonASCIINames(t *testing.T) {
	tests := []struct {
		name, want string
	}{
		{"출력할 문서.txt", "download.txt"},
		{"보고서", "download"},
		{"report_한글.pdf", "report_.pdf"},
		{"日本語ファイル.zip", "download.zip"},
	}
	for _, tt := range tests {
		if got := rawFallback(t, contentDisposition(tt.name)); got != tt.want {
			t.Errorf("fallback for %q = %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestContentDispositionFallbackIsQuoteSafe(t *testing.T) {
	cd := contentDisposition(`a"b\c.txt`)
	if _, _, err := mime.ParseMediaType(cd); err != nil {
		t.Fatalf("unparseable: %v", err)
	}
	fallback := rawFallback(t, cd)
	if strings.ContainsAny(fallback, `"\`) {
		t.Errorf("fallback %q still contains a quote or backslash", fallback)
	}
	if fallback != "a_b_c.txt" {
		t.Errorf("fallback = %q, want a_b_c.txt", fallback)
	}
}

func TestIsPrefetch(t *testing.T) {
	tests := []struct {
		header, value string
		want          bool
	}{
		{"Sec-Purpose", "prefetch", true},
		{"Sec-Purpose", "prefetch;anonymous-client-ip", true},
		{"Sec-Purpose", "prerender", false},
		{"Purpose", "prefetch", true},
		{"Purpose", "PREFETCH", true},
		{"X-Purpose", "preview", true},
		{"X-Moz", "prefetch", true},
		{"Accept", "*/*", false},
	}
	for _, tt := range tests {
		r, _ := http.NewRequest("GET", "http://example.test/a3k9m", nil)
		r.Header.Set(tt.header, tt.value)
		if got := isPrefetch(r); got != tt.want {
			t.Errorf("isPrefetch(%s: %s) = %v, want %v", tt.header, tt.value, got, tt.want)
		}
	}

	plain, _ := http.NewRequest("GET", "http://example.test/a3k9m", nil)
	if isPrefetch(plain) {
		t.Error("isPrefetch flagged a plain request")
	}
}

func TestHumanBytes(t *testing.T) {
	tests := []struct {
		in   int64
		want string
	}{
		{512, "512B"},
		{1024, "1KB"},
		{512 << 20, "512MB"},
		{5 << 30, "5GB"},
	}
	for _, tt := range tests {
		if got := humanBytes(tt.in); got != tt.want {
			t.Errorf("humanBytes(%d) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
