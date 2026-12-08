package rules

import (
	"bytes"
	"regexp"

	"safeskill/internal/types"
)

type patternSpec struct {
	literal []byte
	re      *regexp.Regexp
	msg     string
}

func matchAnyPattern(content []byte, specs []patternSpec) (bool, string) {
	for _, s := range specs {
		if len(s.literal) > 0 && !bytes.Contains(content, s.literal) {
			continue
		}
		if s.re.Match(content) {
			return true, s.msg
		}
	}
	return false, ""
}

func findPatternMatches(content []byte, specs []patternSpec, kind types.SignalKind, conf float64) []types.Match {
	var matches []types.Match
	for _, s := range specs {
		if len(s.literal) > 0 && !bytes.Contains(content, s.literal) {
			continue
		}
		locs := s.re.FindAllIndex(content, 20)
		for _, loc := range locs {
			matches = append(matches, types.Match{
				Offset:     loc[0],
				Length:     loc[1] - loc[0],
				Message:    s.msg,
				Kind:       kind,
				Confidence: conf,
			})
		}
	}
	return matches
}
