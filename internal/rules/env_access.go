package rules

import (
	"regexp"

	"safeskill/internal/types"
)

type EnvAccessRule struct{}

var (
	benignEnvKeys = map[string]bool{
		"NODE_ENV": true, "CI": true, "DEBUG": true, "TEST": true,
		"PORT": true, "HOST": true, "TZ": true, "LANG": true,
		"TERM": true, "COLOR": true, "FORCE_COLOR": true, "NO_COLOR": true,
	}
	processEnvPropRe = regexp.MustCompile(`process\.env\.([A-Za-z_][A-Za-z0-9_]*)`)
	envAccessSpecs   = []patternSpec{
		{literal: []byte("process.env"), re: regexp.MustCompile(`process\.env`), msg: "accesses environment variables"},
		{literal: []byte("os.environ"), re: regexp.MustCompile(`os\.environ`), msg: "accesses environment variables"},
		{literal: []byte("getenv"), re: regexp.MustCompile(`\bgetenv\s*\(`), msg: "accesses environment variables"},
		{literal: []byte("$ENV{"), re: regexp.MustCompile(`\$ENV\{`), msg: "accesses environment variables"},
	}
)

func (r EnvAccessRule) ID() string             { return "SS-ENV-001" }
func (r EnvAccessRule) Name() string           { return "EnvAccess" }
func (r EnvAccessRule) CWE() string            { return "CWE-200" }
func (r EnvAccessRule) Kind() types.SignalKind { return types.KindCapability }
func (r EnvAccessRule) Confidence() float64    { return types.ConfidenceMedium }
func (r EnvAccessRule) Severity() int          { return 15 }

func (r EnvAccessRule) Check(content []byte) (bool, string) {
	ms := r.FindMatches(content)
	if len(ms) == 0 {
		return false, ""
	}
	return true, ms[0].Message
}

func (r EnvAccessRule) FindMatches(content []byte) []types.Match {
	raw := findPatternMatches(content, envAccessSpecs, r.Kind(), r.Confidence())
	if len(raw) == 0 {
		return nil
	}
	var out []types.Match
	for _, m := range raw {
		// Check if this process.env hit targets a known benign runtime/config key.
		end := m.Offset + 48
		if end > len(content) {
			end = len(content)
		}
		window := content[m.Offset:end]
		if sub := processEnvPropRe.FindSubmatch(window); len(sub) == 2 {
			if benignEnvKeys[string(sub[1])] {
				continue
			}
		}
		out = append(out, m)
	}
	return out
}
