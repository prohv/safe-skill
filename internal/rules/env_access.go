package rules

import (
	"regexp"

	"safeskill/internal/types"
)

type EnvAccessRule struct{}

var envAccessSpecs = []patternSpec{
	{literal: []byte("process.env"), re: regexp.MustCompile(`process\.env`), msg: "accesses environment variables"},
	{literal: []byte("os.environ"), re: regexp.MustCompile(`os\.environ`), msg: "accesses environment variables"},
	{literal: []byte("getenv"), re: regexp.MustCompile(`\bgetenv\s*\(`), msg: "accesses environment variables"},
	{literal: []byte("$ENV{"), re: regexp.MustCompile(`\$ENV\{`), msg: "accesses environment variables"},
}

func (r EnvAccessRule) ID() string           { return "SS-ENV-001" }
func (r EnvAccessRule) Name() string         { return "EnvAccess" }
func (r EnvAccessRule) CWE() string          { return "CWE-200" }
func (r EnvAccessRule) Kind() types.SignalKind { return types.KindCapability }
func (r EnvAccessRule) Confidence() float64  { return types.ConfidenceMedium }
func (r EnvAccessRule) Severity() int        { return types.SeverityMedium }

func (r EnvAccessRule) Check(content []byte) (bool, string) {
	return matchAnyPattern(content, envAccessSpecs)
}

func (r EnvAccessRule) FindMatches(content []byte) []types.Match {
	return findPatternMatches(content, envAccessSpecs, r.Kind(), r.Confidence())
}
