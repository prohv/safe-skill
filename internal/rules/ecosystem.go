package rules

import (
	"path/filepath"
	"regexp"
	"strings"

	"safeskill/internal/types"
)

// PathMatcher is optionally implemented by rules that depend on the relative file path.
type PathMatcher interface {
	FindMatchesForPath(relPath string, content []byte) []types.Match
}

type CIWorkflowRule struct{}

var (
	prTargetRe   = regexp.MustCompile(`(?m)^\s*pull_request_target\s*:`)
	prHeadRefRe  = regexp.MustCompile(`github\.event\.pull_request\.head`)
	ciPipeExecRe = regexp.MustCompile(`(?:curl|wget)\s.*\|.*\s?(?:ba)?sh`)
)

func (r CIWorkflowRule) ID() string             { return "SS-CI-001" }
func (r CIWorkflowRule) Name() string           { return "CIWorkflowAbuse" }
func (r CIWorkflowRule) CWE() string            { return "CWE-94" }
func (r CIWorkflowRule) Kind() types.SignalKind { return types.KindThreat }
func (r CIWorkflowRule) Confidence() float64    { return types.ConfidenceHigh }
func (r CIWorkflowRule) Severity() int          { return types.SeverityCritical }

func (r CIWorkflowRule) Check(content []byte) (bool, string) {
	ms := r.FindMatches(content)
	if len(ms) == 0 {
		return false, ""
	}
	return true, ms[0].Message
}

func (r CIWorkflowRule) FindMatches(content []byte) []types.Match {
	var matches []types.Match
	if prTargetRe.Match(content) && prHeadRefRe.Match(content) {
		loc := prTargetRe.FindIndex(content)
		matches = append(matches, types.Match{
			Offset:     loc[0],
			Length:     loc[1] - loc[0],
			Message:    "GitHub workflow uses pull_request_target with untrusted PR head checkout",
			Kind:       r.Kind(),
			Confidence: r.Confidence(),
		})
	}
	if loc := ciPipeExecRe.FindIndex(content); loc != nil {
		matches = append(matches, types.Match{
			Offset:     loc[0],
			Length:     loc[1] - loc[0],
			Message:    "GitHub workflow pipes remote script to shell",
			Kind:       r.Kind(),
			Confidence: r.Confidence(),
		})
	}
	return matches
}

func (r CIWorkflowRule) FindMatchesForPath(relPath string, content []byte) []types.Match {
	norm := strings.ToLower(filepath.ToSlash(relPath))
	if !strings.Contains(norm, ".github/workflows/") {
		return nil
	}
	return r.FindMatches(content)
}

type PythonRule struct{}

var pythonSpecs = []patternSpec{
	{literal: []byte("pickle.loads"), re: regexp.MustCompile(`\bpickle\.loads?\s*\(`), msg: "deserializes untrusted data with pickle"},
	{literal: []byte("marshal.loads"), re: regexp.MustCompile(`\bmarshal\.loads?\s*\(`), msg: "deserializes bytecode with marshal"},
	{literal: []byte("shell"), re: regexp.MustCompile(`subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True`), msg: "invokes subprocess with shell=True"},
	{literal: []byte("cmdclass"), re: regexp.MustCompile(`cmdclass\s*=`), msg: "overrides setup.py install cmdclass"},
}

func (r PythonRule) ID() string             { return "SS-PY-001" }
func (r PythonRule) Name() string           { return "PythonExecRisk" }
func (r PythonRule) CWE() string            { return "CWE-94" }
func (r PythonRule) Kind() types.SignalKind { return types.KindThreat }
func (r PythonRule) Confidence() float64    { return types.ConfidenceHigh }
func (r PythonRule) Severity() int          { return types.SeverityHigh }

func (r PythonRule) Check(content []byte) (bool, string) {
	return matchAnyPattern(content, pythonSpecs)
}

func (r PythonRule) FindMatches(content []byte) []types.Match {
	return findPatternMatches(content, pythonSpecs, r.Kind(), r.Confidence())
}

func (r PythonRule) FindMatchesForPath(relPath string, content []byte) []types.Match {
	if strings.ToLower(filepath.Ext(relPath)) != ".py" {
		return nil
	}
	return r.FindMatches(content)
}
