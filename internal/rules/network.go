package rules

import (
	"regexp"

	"safeskill/internal/types"
)

type NetworkRule struct{}

var networkSpecs = []patternSpec{
	{literal: []byte("fetch"), re: regexp.MustCompile(`\bfetch\s*\(`), msg: "makes external network requests"},
	{literal: []byte("axios"), re: regexp.MustCompile(`\baxios\b`), msg: "makes external network requests"},
	{literal: []byte("XMLHttpRequest"), re: regexp.MustCompile(`XMLHttpRequest`), msg: "makes external network requests"},
	{literal: []byte("require"), re: regexp.MustCompile(`require\(['"](?:https?|net|dgram|dns)['"]\)`), msg: "makes external network requests"},
	{literal: []byte("request"), re: regexp.MustCompile(`\bhttps?\.(?:request|get)\s*\(`), msg: "makes external network requests"},
	{literal: []byte("dns"), re: regexp.MustCompile(`\bdns\.(?:resolve|lookup)\s*\(`), msg: "performs DNS network lookups"},
}

func (r NetworkRule) ID() string             { return "SS-NET-001" }
func (r NetworkRule) Name() string           { return "NetworkAccess" }
func (r NetworkRule) CWE() string            { return "CWE-200" }
func (r NetworkRule) Kind() types.SignalKind { return types.KindCapability }
func (r NetworkRule) Confidence() float64    { return types.ConfidenceMedium }
func (r NetworkRule) Severity() int          { return 15 }

func (r NetworkRule) Check(content []byte) (bool, string) {
	return matchAnyPattern(content, networkSpecs)
}

func (r NetworkRule) FindMatches(content []byte) []types.Match {
	return findPatternMatches(content, networkSpecs, r.Kind(), r.Confidence())
}
