package manifest

import (
	"encoding/json"
	"path"
	"regexp"
	"strings"

	"safeskill/internal/types"
)

var lifecycleHooks = []string{
	"preinstall", "install", "postinstall",
	"preuninstall", "uninstall", "postuninstall",
	"prepare", "prepack", "postpack",
	"prepublish", "prepublishOnly",
}

var (
	hookPipeRe       = regexp.MustCompile(`(?i)(?:curl|wget|iwr|invoke-webrequest)\b[^|]*\|\s*(?:(?:ba|da|z)?sh|python3?|node|perl|ruby|php|iex|invoke-expression)\b`)
	hookSubshellRe   = regexp.MustCompile(`(?i)(?:ba|da|z)?sh\s+-c\s+["'].*(?:curl|wget)\b`)
	hookInlineExecRe = regexp.MustCompile(`(?i)(?:\bnode\s+(?:-e|--eval)\b|\bpython3?\s+-c\b|\bperl\s+-e\b|\bruby\s+-e\b|\bpowershell(?:\.exe)?\s+.*(?:-enc|-encodedcommand)\b|\bnpx\s+(?:--yes\s+)?https?://|\bnpm\s+install\s+https?://)`)
	hookRemoteURLRe  = regexp.MustCompile(`(?i)(?:curl|wget|iwr|invoke-webrequest|fetch)\b.*https?://`)
	localScriptRe    = regexp.MustCompile(`(?:node|sh|bash|python3?)\s+([./A-Za-z0-9_\-]+\.(?:js|mjs|cjs|sh|py))`)
)

type packageJSON struct {
	Name    string            `json:"name"`
	Version string            `json:"version"`
	Scripts map[string]string `json:"scripts"`
}

// ScanPackageJSON parses package.json structurally, scanning lifecycle scripts while
// ignoring benign metadata URLs (repository, homepage, bugs). It returns findings
// and any relative script paths referenced by lifecycle hooks.
func ScanPackageJSON(relPath string, content []byte) ([]types.Signal, []string) {
	var pkg packageJSON
	if err := json.Unmarshal(content, &pkg); err != nil {
		return []types.Signal{{
			RuleID:     "SS-MAN-000",
			Rule:       "MalformedManifest",
			Kind:       types.KindHygiene,
			CWE:        "CWE-20",
			Message:    "malformed package.json",
			Severity:   types.SeverityMedium,
			Confidence: types.ConfidenceHigh,
			File:       relPath,
			Line:       1,
			Col:        1,
			Count:      1,
		}}, nil
	}

	if len(pkg.Scripts) == 0 {
		return nil, nil
	}

	baseDir := path.Dir(relPath)
	var signals []types.Signal
	var targets []string

	for _, hook := range lifecycleHooks {
		cmd, ok := pkg.Scripts[hook]
		if !ok || strings.TrimSpace(cmd) == "" {
			continue
		}

		for _, m := range localScriptRe.FindAllStringSubmatch(cmd, -1) {
			if len(m) > 1 {
				target := path.Clean(path.Join(baseDir, m[1]))
				targets = append(targets, strings.TrimPrefix(target, "./"))
			}
		}

		switch {
		case hookPipeRe.MatchString(cmd) || hookSubshellRe.MatchString(cmd):
			signals = append(signals, types.Signal{
				RuleID:     "SS-EXEC-001",
				Rule:       "ShellExec",
				Kind:       types.KindThreat,
				CWE:        "CWE-78",
				Message:    "lifecycle hook " + hook + " pipes remote content to interpreter",
				Severity:   types.SeverityCritical,
				Confidence: types.ConfidenceHigh,
				File:       relPath,
				Line:       1,
				Col:        1,
				Snippet:    truncateSnippet(hook + ": " + cmd),
				Count:      1,
			})
		case hookInlineExecRe.MatchString(cmd):
			signals = append(signals, types.Signal{
				RuleID:     "SS-HOOK-002",
				Rule:       "LifecycleInlineExec",
				Kind:       types.KindThreat,
				CWE:        "CWE-94",
				Message:    "lifecycle hook " + hook + " executes inline/remote code",
				Severity:   types.SeverityCritical,
				Confidence: types.ConfidenceHigh,
				File:       relPath,
				Line:       1,
				Col:        1,
				Snippet:    truncateSnippet(hook + ": " + cmd),
				Count:      1,
			})
		case hookRemoteURLRe.MatchString(cmd):
			signals = append(signals, types.Signal{
				RuleID:     "SS-HOOK-003",
				Rule:       "LifecycleRemoteFetch",
				Kind:       types.KindThreat,
				CWE:        "CWE-494",
				Message:    "lifecycle hook " + hook + " fetches remote URL",
				Severity:   types.SeverityHigh,
				Confidence: types.ConfidenceMedium,
				File:       relPath,
				Line:       1,
				Col:        1,
				Snippet:    truncateSnippet(hook + ": " + cmd),
				Count:      1,
			})
		}
	}

	return signals, targets
}

func truncateSnippet(s string) string {
	s = strings.TrimSpace(strings.NewReplacer("\r", " ", "\n", " ", "\t", " ").Replace(s))
	if len(s) <= 80 {
		return s
	}
	return s[:77] + "..."
}
