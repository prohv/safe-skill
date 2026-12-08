package cli

import (
	"fmt"
	"os"
	"strings"

	"safeskill/internal/report"
)

func Red(s string) string    { return "\033[31m" + s + "\033[0m" }
func Yellow(s string) string { return "\033[33m" + s + "\033[0m" }
func Green(s string) string  { return "\033[32m" + s + "\033[0m" }
func Bold(s string) string   { return "\033[1m" + s + "\033[0m" }

func ColorStatus(status string) string {
	switch status {
	case "SAFE":
		return Green(status)
	case "WARNING":
		return Yellow(status)
	case "BLOCKED":
		return Red(status)
	default:
		return status
	}
}

func IsTerminal() bool {
	stat, err := os.Stdout.Stat()
	if err != nil {
		return false
	}
	return (stat.Mode() & os.ModeCharDevice) != 0
}

// ExitCodeForStatus maps scan status + --fail-on policy to CI exit codes:
// 0 = pass, 1 = warning threshold hit, 2 = blocked threshold hit, 3 = invalid policy/error.
func ExitCodeForStatus(status, failOn string) int {
	switch strings.ToLower(failOn) {
	case "none":
		return 0
	case "warning":
		if status == "BLOCKED" {
			return 2
		}
		if status == "WARNING" {
			return 1
		}
		return 0
	case "", "blocked":
		if status == "BLOCKED" {
			return 2
		}
		return 0
	default:
		return 3
	}
}

// FormatPretty renders a concise human-readable summary of a report.
func FormatPretty(r *report.Report, explain bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s (Risk: %d, Report: %s)\n", ColorStatus(r.Status), r.Risk, r.ID)
	if r.Summary != "" {
		fmt.Fprintf(&b, "Summary: %s\n", r.Summary)
	}
	if len(r.Signals) == 0 {
		b.WriteString("No signals detected.\n")
		return b.String()
	}
	for _, s := range r.Signals {
		loc := s.File
		if s.Line > 0 {
			loc = fmt.Sprintf("%s:%d:%d", s.File, s.Line, s.Col)
		}
		fmt.Fprintf(&b, "  - [%s] %s (%s, sev=%d", s.RuleID, s.Message, loc, s.Severity)
		if s.Count > 1 {
			fmt.Fprintf(&b, ", count=%d", s.Count)
		}
		if s.DecodedFrom != "" {
			fmt.Fprintf(&b, ", decoded=%s", s.DecodedFrom)
		}
		b.WriteString(")\n")
		if explain && s.Snippet != "" {
			fmt.Fprintf(&b, "      snippet: %s\n", s.Snippet)
		}
	}
	if explain && r.Skipped != nil {
		fmt.Fprintf(&b, "Skipped/Suppressed: symlinks=%d oversized=%d errors=%d suppressed=%d\n",
			r.Skipped.Symlinks, r.Skipped.Oversized, r.Skipped.Errors, r.Skipped.Suppressed)
	}
	return b.String()
}
