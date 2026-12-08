package scanner

import (
	"fmt"
	"sort"

	"safeskill/internal/types"
)

func Aggregate(results []Result) ([]types.Signal, int) {
	seen := make(map[string]types.Signal)
	for _, r := range results {
		for _, s := range r.Signals {
			if s.File == "" && r.Path != "" {
				s.File = r.Path
			}
			if s.Count == 0 {
				s.Count = 1
			}
			key := fmt.Sprintf("%s|%s|%s|%s", s.RuleID, s.Rule, s.File, s.DecodedFrom)
			if s.RuleID == "" {
				key = fmt.Sprintf("%s|%s|%s|%s", s.Rule, s.Message, s.File, s.DecodedFrom)
			}
			if existing, ok := seen[key]; ok {
				existing.Count += s.Count
				seen[key] = existing
			} else {
				seen[key] = s
			}
		}
	}

	signals := make([]types.Signal, 0, len(seen))
	scoredRules := make(map[string]int)
	for _, s := range seen {
		signals = append(signals, s)
		ruleKey := s.Rule
		if s.RuleID != "" {
			ruleKey = s.RuleID
		}
		if s.Severity > scoredRules[ruleKey] {
			scoredRules[ruleKey] = s.Severity
		}
	}

	var score int
	for _, sev := range scoredRules {
		score += sev
	}

	sort.Slice(signals, func(i, j int) bool {
		if signals[i].Severity != signals[j].Severity {
			return signals[i].Severity > signals[j].Severity
		}
		if signals[i].File != signals[j].File {
			return signals[i].File < signals[j].File
		}
		return signals[i].Line < signals[j].Line
	})

	return signals, score
}
