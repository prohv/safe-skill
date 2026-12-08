package rules

import "testing"

func TestChildProcessRule(t *testing.T) {
	r := ChildProcessRule{}

	if r.ID() != "SS-PROC-001" || r.Name() != "ChildProcess" {
		t.Fatalf("unexpected rule metadata: id=%s name=%s", r.ID(), r.Name())
	}

	tests := []struct {
		name    string
		content string
		want    bool
	}{
		{"exec call", `exec('ls -la')`, true},
		{"spawn call", `spawn('node', ['a.js'])`, true},
		{"child_process require", `const cp = require('child_process')`, true},
		{"clean identifier", `const executionCount = 3`, false},
		{"empty", ``, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			matched, _ := r.Check([]byte(tt.content))
			if matched != tt.want {
				t.Errorf("Check(%q) = %v, want %v", tt.content, matched, tt.want)
			}
		})
	}
}
