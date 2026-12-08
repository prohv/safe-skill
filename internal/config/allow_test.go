package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"safeskill/internal/types"
)

func TestAllowFile_FilterSignalsAndExpiry(t *testing.T) {
	dir := t.TempDir()
	missing, err := LoadAllow(filepath.Join(dir, "missing.json"))
	if err != nil || missing != nil {
		t.Fatalf("missing allowlist = (%v, %v), want (nil, nil)", missing, err)
	}

	allowPath := filepath.Join(dir, "allow.json")
	raw := `{
		"suppressions": [
			{"rule_id": "SS-NET-001", "path": "src/*.js", "reason": "API client", "expires": "2030-01-01"},
			{"rule_id": "SS-EVAL-001", "path": "*", "reason": "Expired exception", "expires": "2020-01-01"}
		]
	}`
	if err := os.WriteFile(allowPath, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	af, err := LoadAllow(allowPath)
	if err != nil {
		t.Fatalf("LoadAllow error: %v", err)
	}

	sigs := []types.Signal{
		{RuleID: "SS-NET-001", Rule: "NetworkAccess", File: "src/client.js"},
		{RuleID: "SS-EVAL-001", Rule: "DynamicEval", File: "evil.js"},
	}

	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	kept, suppressed, warnings := af.FilterSignals(sigs, now)
	if suppressed != 1 {
		t.Errorf("suppressed = %d, want 1", suppressed)
	}
	if len(kept) != 1 || kept[0].RuleID != "SS-EVAL-001" {
		t.Errorf("kept = %+v, want only SS-EVAL-001", kept)
	}
	if len(warnings) != 1 {
		t.Errorf("expected 1 expiry warning, got %v", warnings)
	}
}
