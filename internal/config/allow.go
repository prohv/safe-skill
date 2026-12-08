package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"safeskill/internal/types"
)

// Suppression defines an allowlist rule for suppressing known benign findings.
type Suppression struct {
	RuleID  string `json:"rule_id"`
	Path    string `json:"path"`
	Reason  string `json:"reason"`
	Expires string `json:"expires,omitempty"`
}

// AllowFile represents .safeskill/allow.json.
type AllowFile struct {
	Suppressions []Suppression `json:"suppressions"`
}

// LoadAllow loads an allowlist file, returning (nil, nil) if it does not exist.
func LoadAllow(path string) (*AllowFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var af AllowFile
	if err := json.Unmarshal(data, &af); err != nil {
		return nil, fmt.Errorf("allowlist: %w", err)
	}
	return &af, nil
}

// FilterSignals removes signals matching active (non-expired) suppressions.
func (a *AllowFile) FilterSignals(signals []types.Signal, now time.Time) (kept []types.Signal, suppressed int, warnings []string) {
	if a == nil || len(a.Suppressions) == 0 {
		return signals, 0, nil
	}

	var active []Suppression
	for _, s := range a.Suppressions {
		if s.Expires != "" {
			exp, err := parseExpiry(s.Expires)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("suppression for %s has invalid expires %q; ignored", s.RuleID, s.Expires))
				continue
			}
			if now.After(exp) {
				warnings = append(warnings, fmt.Sprintf("suppression for %s (%s) expired on %s", s.RuleID, s.Path, s.Expires))
				continue
			}
		}
		active = append(active, s)
	}

	for _, sig := range signals {
		if matchesAnySuppression(sig, active) {
			suppressed++
			continue
		}
		kept = append(kept, sig)
	}
	return kept, suppressed, warnings
}

func parseExpiry(raw string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t, nil
	}
	t, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return time.Time{}, err
	}
	return t.Add(24*time.Hour - time.Nanosecond), nil
}

func matchesAnySuppression(sig types.Signal, list []Suppression) bool {
	normFile := filepath.ToSlash(sig.File)
	for _, sup := range list {
		if !matchRule(sup.RuleID, sig) {
			continue
		}
		if matchGlob(sup.Path, normFile) {
			return true
		}
	}
	return false
}

func matchRule(pattern string, sig types.Signal) bool {
	if pattern == "" || pattern == "*" {
		return true
	}
	return strings.EqualFold(pattern, sig.RuleID) || strings.EqualFold(pattern, sig.Rule)
}

func matchGlob(pattern, target string) bool {
	if pattern == "" || pattern == "*" || pattern == "**" {
		return true
	}
	pattern = filepath.ToSlash(pattern)
	if strings.HasPrefix(pattern, "**/") {
		suffix := strings.TrimPrefix(pattern, "**/")
		if ok, _ := filepath.Match(suffix, filepath.Base(target)); ok {
			return true
		}
		return strings.HasSuffix(target, suffix)
	}
	if ok, _ := filepath.Match(pattern, target); ok {
		return true
	}
	return false
}
