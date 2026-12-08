package rules

import (
	"regexp"

	"safeskill/internal/types"
)

type ShellExecRule struct{}

var shellExecSpecs = []patternSpec{
	{literal: []byte("curl"), re: regexp.MustCompile(`curl\s.*\|.*\s?(?:ba)?sh`), msg: "pipes curl/wget to shell"},
	{literal: []byte("wget"), re: regexp.MustCompile(`wget\s.*\|.*\s?(?:ba)?sh`), msg: "pipes curl/wget to shell"},
}

func (r ShellExecRule) ID() string           { return "SS-EXEC-001" }
func (r ShellExecRule) Name() string         { return "ShellExec" }
func (r ShellExecRule) CWE() string          { return "CWE-78" }
func (r ShellExecRule) Kind() types.SignalKind { return types.KindThreat }
func (r ShellExecRule) Confidence() float64  { return types.ConfidenceHigh }
func (r ShellExecRule) Severity() int        { return types.SeverityCritical }

func (r ShellExecRule) Check(content []byte) (bool, string) {
	return matchAnyPattern(content, shellExecSpecs)
}

func (r ShellExecRule) FindMatches(content []byte) []types.Match {
	return findPatternMatches(content, shellExecSpecs, r.Kind(), r.Confidence())
}
