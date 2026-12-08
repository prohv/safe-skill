package rules

import "testing"

func TestSuspiciousEndpointRule(t *testing.T) {
	r := SuspiciousEndpointRule{}
	if r.ID() != "SS-NET-002" {
		t.Fatalf("unexpected ID %s", r.ID())
	}
	tests := []struct {
		name string
		src  string
		want bool
	}{
		{"discord webhook", `fetch('https://discord.com/api/webhooks/123/abc')`, true},
		{"slack webhook", `fetch('https://hooks.slack.com/services/T0/B0/X')`, true},
		{"raw ip", `fetch('http://198.51.100.42:8080/drop')`, true},
		{"loopback allowed", `fetch('http://127.0.0.1:8080/health')`, false},
		{"normal domain", `fetch('https://api.stripe.com/v1')`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, _ := r.Check([]byte(tt.src))
			if got != tt.want {
				t.Errorf("Check(%q) = %v, want %v", tt.src, got, tt.want)
			}
		})
	}
}
