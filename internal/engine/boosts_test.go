package engine

import (
	"testing"

	"safeskill/internal/types"
)

func sig(name string, sev int) types.Signal {
	return types.Signal{Rule: name, Severity: sev}
}

func sigs(signals ...types.Signal) []types.Signal {
	return signals
}

func TestApplyBoosts(t *testing.T) {
	tests := []struct {
		name    string
		signals []types.Signal
		want    int
	}{
		{"no signals", sigs(), 0},
		{"one signal no boost", sigs(sig("ShellExec", 50)), 50},
		{"obfuscation + eval", sigs(sig("Obfuscation", 20), sig("DynamicEval", 50)), 100},
		{"network + env", sigs(sig("NetworkAccess", 30), sig("EnvAccess", 30)), 85},
		{"postinstall + exec", sigs(sig("PostinstallHook", 50), sig("ShellExec", 50)), 100},
		{"obfuscation alone", sigs(sig("Obfuscation", 20)), 20},
		{"eval alone", sigs(sig("DynamicEval", 50)), 50},
		{"all three pairs", sigs(
			sig("Obfuscation", 20), sig("DynamicEval", 50),
			sig("NetworkAccess", 30), sig("EnvAccess", 30),
			sig("ShellExec", 50),
		), 235},
		{"critical overrides all", sigs(sig("ShellExec", 80)), 100},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			baseScore := 0
			for _, s := range tt.signals {
				baseScore += s.Severity
			}
			got := ApplyBoosts(tt.signals, baseScore)
			if got != tt.want {
				t.Errorf("ApplyBoosts() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestScore_SameFileCorrelationAndPolicyOverrides(t *testing.T) {
	t.Run("single capability stays SAFE", func(t *testing.T) {
		s := Score([]types.Signal{
			{RuleID: "SS-NET-001", Rule: "NetworkAccess", Severity: 15, File: "client.js"},
		}, nil)
		if Classify(s) != StatusSafe {
			t.Errorf("single NetworkAccess classified as %s (score=%d), want SAFE", Classify(s), s)
		}
	})

	t.Run("cross-file env and net do not falsely trigger same-file exfil boost", func(t *testing.T) {
		s := Score([]types.Signal{
			{RuleID: "SS-ENV-001", Rule: "EnvAccess", Severity: 15, File: "config.js"},
			{RuleID: "SS-NET-001", Rule: "NetworkAccess", Severity: 15, File: "client.js"},
		}, nil)
		if s != 30 {
			t.Errorf("cross-file score = %d, want 30 (no same-file boost)", s)
		}
	})

	t.Run("same-file env and net escalates to BLOCKED", func(t *testing.T) {
		s := Score([]types.Signal{
			{RuleID: "SS-ENV-001", Rule: "EnvAccess", Severity: 15, File: "evil.js"},
			{RuleID: "SS-NET-001", Rule: "NetworkAccess", Severity: 15, File: "evil.js"},
		}, nil)
		if Classify(s) != StatusBlocked {
			t.Errorf("same-file Env+Net score = %d (%s), want BLOCKED", s, Classify(s))
		}
	})

	t.Run("policy weights can disable or boost rules", func(t *testing.T) {
		s := Score([]types.Signal{
			{RuleID: "SS-NET-001", Rule: "NetworkAccess", Severity: 15, File: "a.js"},
		}, map[string]int{"SS-NET-001": 0})
		if s != 0 {
			t.Errorf("disabled rule score = %d, want 0", s)
		}
	})
}
