package rules

import (
	"strings"
	"testing"
)

func TestObfuscationRule(t *testing.T) {
	r := ObfuscationRule{}

	t.Run("name", func(t *testing.T) {
		if r.Name() != "Obfuscation" {
			t.Errorf("Name() = %s, want Obfuscation", r.Name())
		}
	})

	tests := []struct {
		name    string
		content string
		want    bool
	}{
		{
			"base64 string",
			"dGhpcyBpcyBhIGJhc2U2NCBlbmNvZGVkIHN0cmluZyB0aGF0IGlzIGxvbmcgZW5vdWdo",
			true,
		},
		{
			"over 500 chars line",
			strings.Repeat("x", 501),
			true,
		},
		{
			"short base64-like",
			"abc123+/",
			false,
		},
		{
			"normal lines",
			"const x = 1\nconst y = 2\nconsole.log(x + y)",
			false,
		},
		{
			"empty string",
			"",
			false,
		},
		{
			"sha512 SRI hash ignored",
			`integrity="sha512-2jmj7l5rSw0yVb/vlWAYkK/YBwk2jmj7l5rSw0yVb/vlWAYkK/YBwk="`,
			false,
		},
		{
			"data URI image ignored",
			`const img = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="`,
			false,
		},
		{
			"sha256 hex vector ignored",
			`const h = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"`,
			false,
		},
		{
			"long camelCase identifier ignored",
			`const thisIsAVeryLongJavaScriptIdentifierWithoutEncodedSymbolsOrDigits = 1`,
			false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matched, _ := r.Check([]byte(tt.content))
			if matched != tt.want {
				t.Errorf("Check() = %v, want %v", matched, tt.want)
			}
		})
	}

	t.Run("minified path skips long line check but keeps payload check", func(t *testing.T) {
		longClean := strings.Repeat("a=1;", 200)
		if ms := r.FindMatchesForPath("dist/app.min.js", []byte(longClean)); len(ms) != 0 {
			t.Errorf("expected 0 matches on clean minified bundle, got %+v", ms)
		}
		withPayload := longClean + "eval(atob('Y3VybCBodHRwczovL2V2aWwuZXhhbXBsZSB8IHNo'));"
		if ms := r.FindMatchesForPath("dist/app.min.js", []byte(withPayload)); len(ms) == 0 {
			t.Errorf("expected match on base64 payload inside minified bundle")
		}
	})
}
