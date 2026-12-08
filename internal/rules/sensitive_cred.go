package rules

import (
	"regexp"

	"safeskill/internal/types"
)

type SensitiveCredRule struct{}

var sensitiveCredSpecs = []patternSpec{
	{literal: []byte(".npmrc"), re: regexp.MustCompile(`(?i)\.npmrc\b`), msg: "accesses npm credential config (.npmrc)"},
	{literal: []byte(".ssh"), re: regexp.MustCompile(`(?i)\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)`), msg: "accesses SSH private key path"},
	{literal: []byte(".aws"), re: regexp.MustCompile(`(?i)\.aws/credentials`), msg: "accesses AWS credentials file"},
	{literal: []byte("/etc/passwd"), re: regexp.MustCompile(`/etc/(?:passwd|shadow)\b`), msg: "accesses system account file"},
	{literal: []byte(".git-credentials"), re: regexp.MustCompile(`(?i)\.git-credentials`), msg: "accesses git credentials file"},
}

func (r SensitiveCredRule) ID() string             { return "SS-CRED-001" }
func (r SensitiveCredRule) Name() string           { return "SensitiveCredAccess" }
func (r SensitiveCredRule) CWE() string            { return "CWE-522" }
func (r SensitiveCredRule) Kind() types.SignalKind { return types.KindThreat }
func (r SensitiveCredRule) Confidence() float64    { return types.ConfidenceHigh }
func (r SensitiveCredRule) Severity() int          { return types.SeverityHigh }

func (r SensitiveCredRule) Check(content []byte) (bool, string) {
	return matchAnyPattern(content, sensitiveCredSpecs)
}

func (r SensitiveCredRule) FindMatches(content []byte) []types.Match {
	return findPatternMatches(content, sensitiveCredSpecs, r.Kind(), r.Confidence())
}
