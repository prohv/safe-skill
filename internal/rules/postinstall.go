package rules

import (
	"encoding/json"
	"regexp"
	"strings"

	"safeskill/internal/types"
)

type PostinstallHookRule struct{}

func (r PostinstallHookRule) Name() string  { return "PostinstallHook" }
func (r PostinstallHookRule) Severity() int { return types.SeverityHigh }

var postinstallSuspicious = []string{
	`curl`,
	`wget`,
	`\bexec\b`,
	`eval`,
	`\bsh\b`,
	`\bbash\b`,
	`nc\s`,
	`ncat`,
	`\.exe`,
}

func (r PostinstallHookRule) Check(content string) (bool, string) {
	if !strings.Contains(content, `"scripts"`) {
		return false, ""
	}

	var pkg struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(content), &pkg); err != nil {
		return false, ""
	}

	for _, name := range []string{"postinstall", "preinstall", "install"} {
		if script, ok := pkg.Scripts[name]; ok {
			for _, pattern := range postinstallSuspicious {
				if matched, _ := regexp.MatchString(pattern, script); matched {
					return true, "package lifecycle script runs: " + name + "=" + script
				}
			}
		}
	}

	return false, ""
}
