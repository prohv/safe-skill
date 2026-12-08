package engine

import "safeskill/internal/types"

func ApplyBoosts(signals []types.Signal, score int) int {
	has := func(name string) bool {
		for _, s := range signals {
			if s.Rule == name {
				return true
			}
		}
		return false
	}

	if has("Obfuscation") && has("DynamicEval") {
		score += 30
	}
	if has("NetworkAccess") && has("EnvAccess") {
		score += 25
	}
	for _, s := range signals {
		if s.Severity >= types.SeverityCritical {
			return 100
		}
	}

	return score
}

// Score computes the risk score using optional rule weight overrides and
// same-file capability-to-threat correlation.
func Score(signals []types.Signal, ruleWeights map[string]int) int {
	if len(signals) == 0 {
		return 0
	}

	effectiveWeight := func(s types.Signal) (int, bool) {
		if ruleWeights != nil {
			if w, ok := ruleWeights[s.RuleID]; ok {
				return w, w > 0
			}
			if w, ok := ruleWeights[s.Rule]; ok {
				return w, w > 0
			}
		}
		return s.Severity, s.Severity > 0
	}

	uniqueSev := make(map[string]int)
	byFile := make(map[string]map[string]bool)
	hasCritical := false

	for _, s := range signals {
		sev, enabled := effectiveWeight(s)
		if !enabled {
			continue
		}
		if sev >= types.SeverityCritical {
			hasCritical = true
		}
		key := s.RuleID
		if key == "" {
			key = s.Rule
		}
		if sev > uniqueSev[key] {
			uniqueSev[key] = sev
		}
		fileKey := s.File
		if byFile[fileKey] == nil {
			byFile[fileKey] = make(map[string]bool)
		}
		byFile[fileKey][s.Rule] = true
	}

	if hasCritical {
		return 100
	}

	score := 0
	for _, sev := range uniqueSev {
		score += sev
	}

	// Same-file correlation boosts: capabilities alone stay SAFE;
	// paired capabilities + threats in the same file escalate risk.
	var obfEvalBoosted, netEnvBoosted, credNetBoosted, evalNetBoosted bool
	for _, rulesInFile := range byFile {
		hasNet := rulesInFile["NetworkAccess"] || rulesInFile["SuspiciousEndpoint"]
		if !obfEvalBoosted && rulesInFile["Obfuscation"] && rulesInFile["DynamicEval"] {
			score += 30
			obfEvalBoosted = true
		}
		if !netEnvBoosted && rulesInFile["EnvAccess"] && hasNet {
			score += 40
			netEnvBoosted = true
		}
		if !credNetBoosted && rulesInFile["SensitiveCredAccess"] && (hasNet || rulesInFile["DynamicEval"]) {
			score += 40
			credNetBoosted = true
		}
		if !evalNetBoosted && rulesInFile["DynamicEval"] && (rulesInFile["SuspiciousEndpoint"] || (rulesInFile["NetworkAccess"] && rulesInFile["EnvAccess"])) {
			score += 25
			evalNetBoosted = true
		}
	}

	return score
}
