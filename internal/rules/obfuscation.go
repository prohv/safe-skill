package rules

import (
	"math"
	"regexp"
	"strings"

	"safeskill/internal/types"
)

type ObfuscationRule struct{}

func (r ObfuscationRule) Name() string     { return "Obfuscation" }
func (r ObfuscationRule) Severity() int    { return types.SeverityMedium }

func (r ObfuscationRule) Check(content string) (bool, string) {
	if matched, _ := regexp.MatchString(`[A-Za-z0-9+/]{40,}={0,2}`, content); matched {
		return true, "contains base64-encoded data"
	}

	for _, line := range strings.Split(content, "\n") {
		if len(line) > 500 && entropy(line) > 4.5 {
			return true, "contains heavily obfuscated lines"
		}
	}

	return false, ""
}

func entropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	counts := make(map[rune]int)
	for _, r := range s {
		counts[r]++
	}
	var e float64
	n := float64(len(s))
	for _, c := range counts {
		f := float64(c) / n
		e -= f * math.Log2(f)
	}
	return e
}
