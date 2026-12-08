package rules

import (
	"regexp"

	"safeskill/internal/types"
)

type ShellExecRule struct{}

var shellExecSpecs = []patternSpec{
	{literal: []byte("curl"), re: regexp.MustCompile(`curl\s.*\|.*\s?(?:(?:ba|da|z)?sh|python3?|node|perl|ruby|php)`), msg: "pipes curl/wget to interpreter"},
	{literal: []byte("wget"), re: regexp.MustCompile(`wget\s.*\|.*\s?(?:(?:ba|da|z)?sh|python3?|node|perl|ruby|php)`), msg: "pipes curl/wget to interpreter"},
	{literal: []byte("iwr"), re: regexp.MustCompile(`(?i)\biwr\b[^|]*\|\s*(?:iex|invoke-expression)\b`), msg: "pipes remote download to PowerShell iex"},
	{literal: []byte("Invoke-WebRequest"), re: regexp.MustCompile(`(?i)\bInvoke-WebRequest\b[^|]*\|\s*(?:iex|Invoke-Expression)\b`), msg: "pipes remote download to PowerShell iex"},
	{literal: []byte("bash"), re: regexp.MustCompile(`(?:ba)?sh\s+-c\s+["'][^"']*(?:curl|wget)\b`), msg: "executes remote download via shell -c"},
}

func (r ShellExecRule) ID() string             { return "SS-EXEC-001" }
func (r ShellExecRule) Name() string           { return "ShellExec" }
func (r ShellExecRule) CWE() string            { return "CWE-78" }
func (r ShellExecRule) Kind() types.SignalKind { return types.KindThreat }
func (r ShellExecRule) Confidence() float64    { return types.ConfidenceHigh }
func (r ShellExecRule) Severity() int          { return types.SeverityCritical }

func (r ShellExecRule) Check(content []byte) (bool, string) {
	return matchAnyPattern(content, shellExecSpecs)
}

func (r ShellExecRule) FindMatches(content []byte) []types.Match {
	return findPatternMatches(content, shellExecSpecs, r.Kind(), r.Confidence())
}
