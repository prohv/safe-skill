package cli

import (
	"strings"
	"testing"

	"safeskill/internal/report"
	"safeskill/internal/types"
)

func TestExitCodeForStatus(t *testing.T) {
	tests := []struct {
		status string
		failOn string
		want   int
	}{
		{"SAFE", "blocked", 0},
		{"WARNING", "blocked", 0},
		{"BLOCKED", "blocked", 2},
		{"WARNING", "warning", 1},
		{"BLOCKED", "warning", 2},
		{"BLOCKED", "none", 0},
		{"SAFE", "bogus", 3},
	}
	for _, tt := range tests {
		if got := ExitCodeForStatus(tt.status, tt.failOn); got != tt.want {
			t.Errorf("ExitCodeForStatus(%q, %q) = %d, want %d", tt.status, tt.failOn, got, tt.want)
		}
	}
}

func TestFormatPrettyAndColors(t *testing.T) {
	if !strings.Contains(ColorStatus("BLOCKED"), "BLOCKED") || !strings.Contains(ColorStatus("SAFE"), "SAFE") {
		t.Error("ColorStatus missing status label")
	}
	r := report.New([]types.Signal{
		{RuleID: "SS-EVAL-001", Rule: "DynamicEval", Message: "eval", Severity: 50, File: "a.js", Line: 3, Col: 1, Count: 2, Snippet: "eval('x')"},
	}, 50, "WARNING")
	out := FormatPretty(r, true)
	for _, want := range []string{"SS-EVAL-001", "a.js:3:1", "count=2", "snippet: eval('x')"} {
		if !strings.Contains(out, want) {
			t.Errorf("FormatPretty output missing %q:\n%s", want, out)
		}
	}
}
