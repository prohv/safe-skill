package rules

import (
	"regexp"

	"safeskill/internal/types"
)

type DynamicEvalRule struct{}

var dynamicEvalSpecs = []patternSpec{
	{literal: []byte("eval"), re: regexp.MustCompile(`\beval\s*\(`), msg: "uses dynamic code evaluation"},
	{literal: []byte("Function"), re: regexp.MustCompile(`new\s+Function\s*\(`), msg: "uses dynamic code evaluation"},
}

func (r DynamicEvalRule) ID() string             { return "SS-EVAL-001" }
func (r DynamicEvalRule) Name() string           { return "DynamicEval" }
func (r DynamicEvalRule) CWE() string            { return "CWE-94" }
func (r DynamicEvalRule) Kind() types.SignalKind { return types.KindCapability }
func (r DynamicEvalRule) Confidence() float64    { return types.ConfidenceMedium }
func (r DynamicEvalRule) Severity() int          { return types.SeverityHigh }

func (r DynamicEvalRule) Check(content []byte) (bool, string) {
	return matchAnyPattern(content, dynamicEvalSpecs)
}

func (r DynamicEvalRule) FindMatches(content []byte) []types.Match {
	return findPatternMatches(content, dynamicEvalSpecs, r.Kind(), r.Confidence())
}
