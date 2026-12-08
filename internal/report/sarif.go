package report

import (
	"encoding/json"
	"fmt"

	"safeskill/internal/types"
)

const sarifSchemaURL = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name    string      `json:"name"`
	Version string      `json:"version"`
	Rules   []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string                 `json:"id"`
	Name             string                 `json:"name"`
	ShortDescription sarifMessage           `json:"shortDescription"`
	Properties       map[string]interface{} `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int           `json:"startLine,omitempty"`
	StartColumn int           `json:"startColumn,omitempty"`
	Snippet     *sarifMessage `json:"snippet,omitempty"`
}

// SARIF formats the report as a SARIF 2.1.0 JSON document.
func (r *Report) SARIF() (string, error) {
	ruleSeen := make(map[string]bool)
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(r.Signals))

	for _, s := range r.Signals {
		rid := s.RuleID
		if rid == "" {
			rid = s.Rule
		}
		if !ruleSeen[rid] {
			ruleSeen[rid] = true
			props := map[string]interface{}{
				"security-severity": fmt.Sprintf("%.1f", float64(s.Severity)/10.0),
			}
			if s.CWE != "" {
				props["tags"] = []string{"security", s.CWE}
			}
			rules = append(rules, sarifRule{
				ID:               rid,
				Name:             s.Rule,
				ShortDescription: sarifMessage{Text: s.Message},
				Properties:       props,
			})
		}

		res := sarifResult{
			RuleID:  rid,
			Level:   sarifLevel(s.Severity),
			Message: sarifMessage{Text: s.Message},
		}
		if s.File != "" {
			reg := &sarifRegion{
				StartLine:   s.Line,
				StartColumn: s.Col,
			}
			if s.Snippet != "" {
				reg.Snippet = &sarifMessage{Text: s.Snippet}
			}
			res.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysicalLocation{
					ArtifactLocation: sarifArtifact{URI: s.File},
					Region:           reg,
				},
			}}
		}
		results = append(results, res)
	}

	doc := sarifLog{
		Schema:  sarifSchemaURL,
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:    "SafeSkill",
					Version: ToolVersion,
					Rules:   rules,
				},
			},
			Results: results,
		}},
	}

	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func sarifLevel(sev int) string {
	switch {
	case sev >= types.SeverityHigh:
		return "error"
	case sev >= types.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}
