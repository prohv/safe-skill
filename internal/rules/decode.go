package rules

import (
	"bytes"
	"encoding/base64"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxDecodeDepth  = 2
	maxDecodeChunks = 20
	maxDecodedBytes = 64 << 10
)

var (
	hexEscRe      = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	uniEscRe      = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	uniBraceRe    = regexp.MustCompile(`\\u\{([0-9a-fA-F]{1,6})\}`)
	fromCharRe    = regexp.MustCompile(`String\.fromCharCode\(\s*([0-9,\s]{1,256})\s*\)`)
	concatStrRe   = regexp.MustCompile(`'([^'\n\\]{1,64})'\s*\+\s*'([^'\n\\]{1,64})'|"([^"\n\\]{1,64})"\s*\+\s*"([^"\n\\]{1,64})"`)
	arrayJoinRe   = regexp.MustCompile(`\[((?:\s*['"][^'"\n\\]{1,16}['"]\s*,?){2,32})\]\.join\(\s*['"]['"]\s*\)`)
	arrayItemRe   = regexp.MustCompile(`['"]([^'"\n\\]{1,16})['"]`)
	atobCallRe    = regexp.MustCompile(`\batob\(\s*['"]([A-Za-z0-9+/=]{4,})['"]\s*\)`)
	bufferB64Re   = regexp.MustCompile(`Buffer\.from\(\s*['"]([A-Za-z0-9+/=]{4,})['"]\s*,\s*['"]base64['"]\s*\)`)
	obfEvalSinkRe = regexp.MustCompile(`(?:globalThis|global|window|self|this)\s*\[\s*['"](?:eval|Function)['"]\s*\]|['"](?:eval|exec|spawn|child_process)['"]`)
)

// DecodedChunk holds text recovered from an obfuscation transform.
type DecodedChunk struct {
	Method string
	Data   []byte
}

// DecodeAndNormalize extracts bounded decoded/deobfuscated representations of src
// (hex/unicode escapes, String.fromCharCode, string concatenation, array.join, atob/Buffer.from).
func DecodeAndNormalize(src []byte) []DecodedChunk {
	if len(src) == 0 {
		return nil
	}
	// Fast prefilter: skip cleanly if no obfuscation markers exist.
	if !bytes.Contains(src, []byte(`\x`)) &&
		!bytes.Contains(src, []byte(`\u`)) &&
		!bytes.Contains(src, []byte("fromCharCode")) &&
		!bytes.Contains(src, []byte("atob")) &&
		!bytes.Contains(src, []byte("Buffer.from")) &&
		!bytes.Contains(src, []byte(".join(")) &&
		!bytes.Contains(src, []byte("+")) {
		return nil
	}

	var chunks []DecodedChunk
	totalBytes := 0
	addChunk := func(method string, data []byte) {
		if len(chunks) >= maxDecodeChunks || len(data) == 0 || totalBytes >= maxDecodedBytes {
			return
		}
		if len(data) > maxDecodedBytes-totalBytes {
			data = data[:maxDecodedBytes-totalBytes]
		}
		totalBytes += len(data)
		chunks = append(chunks, DecodedChunk{Method: method, Data: data})
	}

	var process func(buf []byte, depth int)
	process = func(buf []byte, depth int) {
		if depth > maxDecodeDepth || len(chunks) >= maxDecodeChunks || totalBytes >= maxDecodedBytes {
			return
		}

		// 1. Hex & Unicode escapes
		if bytes.Contains(buf, []byte(`\x`)) || bytes.Contains(buf, []byte(`\u`)) {
			dec, changed := decodeEscapes(buf)
			if changed {
				addChunk("escape-decode", dec)
				process(dec, depth+1)
			}
		}

		// 2. String.fromCharCode(...)
		if bytes.Contains(buf, []byte("fromCharCode")) {
			dec, changed := decodeFromCharCode(buf)
			if changed {
				addChunk("fromCharCode", dec)
				process(dec, depth+1)
			}
		}

		// 3. String literal concatenation & array join
		if bytes.Contains(buf, []byte("+")) || bytes.Contains(buf, []byte(".join(")) {
			dec, changed := foldStringConcats(buf)
			if changed {
				addChunk("string-concat", dec)
				process(dec, depth+1)
			}
		}

		// 4. atob(...) & Buffer.from(..., 'base64')
		for _, re := range []*regexp.Regexp{atobCallRe, bufferB64Re} {
			for _, m := range re.FindAllSubmatch(buf, maxDecodeChunks) {
				if len(m) < 2 {
					continue
				}
				decoded, err := base64.StdEncoding.DecodeString(string(m[1]))
				if err != nil {
					decoded, err = base64.RawStdEncoding.DecodeString(string(m[1]))
				}
				if err != nil || !isMostlyPrintable(decoded) {
					continue
				}
				// Wrap plain symbol names like "eval" into quoted form so obfuscated sink checks catch them cleanly.
				wrapped := append([]byte("'"), decoded...)
				wrapped = append(wrapped, '\'')
				addChunk("base64-decode", wrapped)
				addChunk("base64-decode", decoded)
				process(decoded, depth+1)
			}
		}
	}

	process(src, 0)
	return chunks
}

// HasObfuscatedEvalSink checks if normalized/decoded code exposes a bracket-eval or decoded dangerous symbol.
func HasObfuscatedEvalSink(chunk []byte) bool {
	return obfEvalSinkRe.Match(chunk)
}

func decodeEscapes(src []byte) ([]byte, bool) {
	changed := false
	out := hexEscRe.ReplaceAllFunc(src, func(m []byte) []byte {
		v, err := strconv.ParseUint(string(m[2:]), 16, 8)
		if err != nil {
			return m
		}
		changed = true
		return []byte{byte(v)}
	})
	out = uniEscRe.ReplaceAllFunc(out, func(m []byte) []byte {
		v, err := strconv.ParseUint(string(m[2:]), 16, 32)
		if err != nil {
			return m
		}
		changed = true
		var r [4]byte
		n := utf8.EncodeRune(r[:], rune(v))
		return r[:n]
	})
	out = uniBraceRe.ReplaceAllFunc(out, func(m []byte) []byte {
		hexPart := m[3 : len(m)-1]
		v, err := strconv.ParseUint(string(hexPart), 16, 32)
		if err != nil || !utf8.ValidRune(rune(v)) {
			return m
		}
		changed = true
		var r [4]byte
		n := utf8.EncodeRune(r[:], rune(v))
		return r[:n]
	})
	return out, changed
}

func decodeFromCharCode(src []byte) ([]byte, bool) {
	changed := false
	out := fromCharRe.ReplaceAllFunc(src, func(m []byte) []byte {
		sub := fromCharRe.FindSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		parts := strings.Split(string(sub[1]), ",")
		var b strings.Builder
		b.WriteByte('\'')
		for _, p := range parts {
			n, err := strconv.Atoi(strings.TrimSpace(p))
			if err != nil || n < 0 || n > 0x10FFFF {
				return m
			}
			b.WriteRune(rune(n))
		}
		b.WriteByte('\'')
		changed = true
		return []byte(b.String())
	})
	return out, changed
}

func foldStringConcats(src []byte) ([]byte, bool) {
	cur := src
	changed := false
	for i := 0; i < 8; i++ {
		next := concatStrRe.ReplaceAllFunc(cur, func(m []byte) []byte {
			sub := concatStrRe.FindSubmatch(m)
			if len(sub) < 5 {
				return m
			}
			changed = true
			if len(sub[1]) > 0 || len(sub[2]) > 0 {
				return []byte("'" + string(sub[1]) + string(sub[2]) + "'")
			}
			return []byte(`"` + string(sub[3]) + string(sub[4]) + `"`)
		})
		if bytes.Equal(next, cur) {
			break
		}
		cur = next
	}
	next := arrayJoinRe.ReplaceAllFunc(cur, func(m []byte) []byte {
		sub := arrayJoinRe.FindSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		items := arrayItemRe.FindAllSubmatch(sub[1], -1)
		if len(items) < 2 {
			return m
		}
		var b strings.Builder
		b.WriteByte('\'')
		for _, it := range items {
			b.Write(it[1])
		}
		b.WriteByte('\'')
		changed = true
		return []byte(b.String())
	})
	return next, changed
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 || !utf8.Valid(b) {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 32 && c <= 126) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return printable*10 >= len(b)*8
}
