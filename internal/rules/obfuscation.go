package rules

import (
	"bytes"
	"regexp"

	"safeskill/internal/types"
)

type ObfuscationRule struct{}

var base64Re = regexp.MustCompile(`[A-Za-z0-9+/]{40,}={0,2}`)

func (r ObfuscationRule) ID() string           { return "SS-OBF-001" }
func (r ObfuscationRule) Name() string         { return "Obfuscation" }
func (r ObfuscationRule) CWE() string          { return "CWE-506" }
func (r ObfuscationRule) Kind() types.SignalKind { return types.KindThreat }
func (r ObfuscationRule) Confidence() float64  { return types.ConfidenceMedium }
func (r ObfuscationRule) Severity() int        { return types.SeverityMedium }

func (r ObfuscationRule) Check(content []byte) (bool, string) {
	if base64Re.Match(content) {
		return true, "contains base64-encoded data"
	}
	if _, _, ok := findLongLine(content, 500); ok {
		return true, "contains heavily obfuscated lines"
	}
	return false, ""
}

func (r ObfuscationRule) FindMatches(content []byte) []types.Match {
	var matches []types.Match
	for _, loc := range base64Re.FindAllIndex(content, 20) {
		matches = append(matches, types.Match{
			Offset:     loc[0],
			Length:     loc[1] - loc[0],
			Message:    "contains base64-encoded data",
			Kind:       r.Kind(),
			Confidence: r.Confidence(),
		})
	}
	if off, length, ok := findLongLine(content, 500); ok {
		matches = append(matches, types.Match{
			Offset:     off,
			Length:     length,
			Message:    "contains heavily obfuscated lines",
			Kind:       r.Kind(),
			Confidence: r.Confidence(),
		})
	}
	return matches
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
