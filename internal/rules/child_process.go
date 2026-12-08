package rules

import (
	"regexp"

	"safeskill/internal/types"
)

type ChildProcessRule struct{}

var childProcessSpecs = []patternSpec{
	{literal: []byte("exec"), re: regexp.MustCompile(`\bexec\s*\(`), msg: "uses child process execution"},
	{literal: []byte("spawn"), re: regexp.MustCompile(`\bspawn\s*\(`), msg: "uses child process execution"},
	{literal: []byte("child_process"), re: regexp.MustCompile(`child_process`), msg: "uses child process execution"},
}

func (r ChildProcessRule) ID() string             { return "SS-PROC-001" }
func (r ChildProcessRule) Name() string           { return "ChildProcess" }
func (r ChildProcessRule) CWE() string            { return "CWE-78" }
func (r ChildProcessRule) Kind() types.SignalKind { return types.KindCapability }
func (r ChildProcessRule) Confidence() float64    { return types.ConfidenceLow }
func (r ChildProcessRule) Severity() int          { return types.SeverityLow * 2 }

func (r ChildProcessRule) Check(content []byte) (bool, string) {
	return matchAnyPattern(content, childProcessSpecs)
}

func (r ChildProcessRule) FindMatches(content []byte) []types.Match {
	return findPatternMatches(content, childProcessSpecs, r.Kind(), r.Confidence())
}
