package rules

import (
	"bytes"
	"math"
	"path/filepath"
	"regexp"
	"strings"

	"safeskill/internal/types"
)

type ObfuscationRule struct{}

var (
	base64TokenRe = regexp.MustCompile(`[A-Za-z0-9+/]{32,}={0,2}`)
	sriPrefixRe   = regexp.MustCompile(`sha(?:256|384|512)-$`)
	dataAssetRe   = regexp.MustCompile(`(?i)data:(?:image|font|audio|video)/[A-Za-z0-9.+_-]+;base64,$`)
)

func (r ObfuscationRule) ID() string             { return "SS-OBF-001" }
func (r ObfuscationRule) Name() string           { return "Obfuscation" }
func (r ObfuscationRule) CWE() string            { return "CWE-506" }
func (r ObfuscationRule) Kind() types.SignalKind { return types.KindThreat }
func (r ObfuscationRule) Confidence() float64    { return types.ConfidenceMedium }
func (r ObfuscationRule) Severity() int          { return types.SeverityMedium }

func (r ObfuscationRule) Check(content []byte) (bool, string) {
	ms := r.FindMatches(content)
	if len(ms) == 0 {
		return false, ""
	}
	return true, ms[0].Message
}

func (r ObfuscationRule) FindMatches(content []byte) []types.Match {
	return r.FindMatchesForPath("", content)
}

// FindMatchesForPath skips naive >500-char line triggers on known minified bundle paths
// while preserving charset-gated Shannon entropy checks for embedded payloads.
func (r ObfuscationRule) FindMatchesForPath(relPath string, content []byte) []types.Match {
	var matches []types.Match

	for _, loc := range base64TokenRe.FindAllIndex(content, 40) {
		tok := content[loc[0]:loc[1]]
		if isBenignHighEntropyContext(content, loc[0], tok) {
			continue
		}
		if isLikelyEncodedPayload(tok) {
			matches = append(matches, types.Match{
				Offset:     loc[0],
				Length:     loc[1] - loc[0],
				Message:    "contains high-entropy encoded payload",
				Kind:       r.Kind(),
				Confidence: r.Confidence(),
			})
			if len(matches) >= 20 {
				break
			}
		}
	}

	if !IsMinifiedPath(relPath) {
		if off, length, ok := findLongLine(content, 500); ok {
			matches = append(matches, types.Match{
				Offset:     off,
				Length:     length,
				Message:    "contains heavily obfuscated lines",
				Kind:       r.Kind(),
				Confidence: r.Confidence(),
			})
		}
	}
	return matches
}

// IsMinifiedPath reports whether relPath looks like a minified or compiled bundle artifact.
func IsMinifiedPath(relPath string) bool {
	if relPath == "" {
		return false
	}
	norm := strings.ToLower(filepath.ToSlash(relPath))
	base := filepath.Base(norm)
	if strings.HasSuffix(base, ".min.js") || strings.HasSuffix(base, ".min.mjs") || strings.HasSuffix(base, ".bundle.js") {
		return true
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == "dist" || seg == "build" {
			return true
		}
	}
	return false
}

func isBenignHighEntropyContext(content []byte, start int, tok []byte) bool {
	ctxStart := start - 64
	if ctxStart < 0 {
		ctxStart = 0
	}
	prefix := content[ctxStart:start]
	if sriPrefixRe.Match(prefix) || dataAssetRe.Match(prefix) {
		return true
	}
	if isPureHex(tok) && len(tok) < 128 {
		return true
	}
	return false
}

func isPureHex(b []byte) bool {
	for _, c := range b {
		isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
		if !isHex {
			return false
		}
	}
	return true
}

func isLikelyEncodedPayload(tok []byte) bool {
	var hasUpper, hasLower, hasDigit, hasB64Sym bool
	for _, c := range tok {
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			hasDigit = true
		case c == '+' || c == '/' || c == '=':
			hasB64Sym = true
		}
	}
	// Require mixed base64 characteristics (prevents flagging plain camelCase identifiers).
	if !((hasUpper && hasLower) && (hasDigit || hasB64Sym)) {
		return false
	}
	return shannonEntropy(tok) >= 4.2
}

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

func findLongLine(content []byte, maxLen int) (offset, length int, found bool) {
	pos := 0
	for pos < len(content) {
		idx := bytes.IndexByte(content[pos:], '\n')
		var lineLen int
		var nextPos int
		if idx == -1 {
			lineLen = len(content) - pos
			nextPos = len(content)
		} else {
			lineLen = idx
			if lineLen > 0 && content[pos+lineLen-1] == '\r' {
				lineLen--
			}
			nextPos = pos + idx + 1
		}
		if lineLen > maxLen {
			return pos, lineLen, true
		}
		pos = nextPos
	}
	return 0, 0, false
}
