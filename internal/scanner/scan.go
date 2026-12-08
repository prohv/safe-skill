package scanner

import (
	"bytes"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"safeskill/internal/manifest"
	"safeskill/internal/rules"
	"safeskill/internal/types"
)

const maxSnippetRunes = 80

// ScanBytes runs all rules against content and returns location-aware signals grouped per rule within the file.
func ScanBytes(relPath string, content []byte, ruleList []types.Rule) []types.Signal {
	normPath := filepath.ToSlash(relPath)
	base := strings.ToLower(filepath.Base(normPath))
	ext := strings.ToLower(filepath.Ext(normPath))

	// Parse package.json structurally instead of running raw code/URL regexes across metadata.
	if base == "package.json" {
		sigs, _ := manifest.ScanPackageJSON(normPath, content)
		return sigs
	}

	// Non-package.json JSON files (schemas, lockfiles, configs) are pure data; do not trigger code/URL FPs.
	if ext == ".json" {
		return nil
	}

	codeContent := content
	switch ext {
	case ".js", ".mjs", ".cjs", ".ts", ".tsx":
		codeContent = stripJSComments(content)
	}

	var lineStarts []int
	var signals []types.Signal

	for _, rule := range ruleList {
		var matches []types.Match
		if obf, ok := rule.(rules.ObfuscationRule); ok {
			matches = obf.FindMatchesForPath(normPath, content)
		} else {
			matches = rule.FindMatches(codeContent)
		}
		if len(matches) == 0 {
			continue
		}
		if lineStarts == nil {
			lineStarts = buildLineStarts(content)
		}

		// Group matches within this file by (message, decodedFrom) to preserve count and first location.
		type groupKey struct {
			msg         string
			decodedFrom string
		}
		grouped := make(map[groupKey]*types.Signal)
		var order []groupKey

		for _, m := range matches {
			k := groupKey{msg: m.Message, decodedFrom: m.DecodedFrom}
			if existing, ok := grouped[k]; ok {
				existing.Count++
				continue
			}
			line, col := offsetToLineCol(lineStarts, m.Offset)
			kind := m.Kind
			if kind == "" {
				kind = rule.Kind()
			}
			conf := m.Confidence
			if conf == 0 {
				conf = rule.Confidence()
			}
			sig := &types.Signal{
				RuleID:      rule.ID(),
				Rule:        rule.Name(),
				Kind:        kind,
				CWE:         rule.CWE(),
				Message:     m.Message,
				Severity:    rule.Severity(),
				Confidence:  conf,
				File:        normPath,
				Line:        line,
				Col:         col,
				Snippet:     extractSnippet(content, m.Offset, m.Length),
				Count:       1,
				DecodedFrom: m.DecodedFrom,
			}
			grouped[k] = sig
			order = append(order, k)
		}

		for _, k := range order {
			signals = append(signals, *grouped[k])
		}
	}

	return signals
}

func buildLineStarts(content []byte) []int {
	starts := []int{0}
	pos := 0
	for pos < len(content) {
		idx := bytes.IndexByte(content[pos:], '\n')
		if idx == -1 {
			break
		}
		starts = append(starts, pos+idx+1)
		pos += idx + 1
	}
	return starts
}

func offsetToLineCol(starts []int, offset int) (line, col int) {
	if offset < 0 {
		return 1, 1
	}
	idx := sort.Search(len(starts), func(i int) bool {
		return starts[i] > offset
	}) - 1
	if idx < 0 {
		idx = 0
	}
	return idx + 1, (offset - starts[idx]) + 1
}

func extractSnippet(content []byte, offset, length int) string {
	if offset < 0 || offset >= len(content) {
		return ""
	}
	end := offset + length
	if end > len(content) || length <= 0 {
		end = len(content)
	}
	// Expand slightly to line boundaries when small, otherwise slice match.
	lineStart := bytes.LastIndexByte(content[:offset], '\n') + 1
	lineEnd := bytes.IndexByte(content[offset:], '\n')
	if lineEnd == -1 {
		lineEnd = len(content)
	} else {
		lineEnd += offset
	}
	raw := content[lineStart:lineEnd]
	if len(raw) > maxSnippetRunes*2 && end > offset {
		raw = content[offset:end]
	}
	s := strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(string(raw)))
	if utf8.RuneCountInString(s) <= maxSnippetRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxSnippetRunes-3]) + "..."
}
