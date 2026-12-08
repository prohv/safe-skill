package rules

import "testing"

func TestSensitiveCredRule(t *testing.T) {
	r := SensitiveCredRule{}
	if r.ID() != "SS-CRED-001" {
		t.Fatalf("unexpected ID %s", r.ID())
	}
	tests := []struct {
		name string
		src  string
		want bool
	}{
		{"npmrc", `fs.readFileSync('/home/user/.npmrc')`, true},
		{"ssh id_rsa", `fs.readFileSync('~/.ssh/id_rsa')`, true},
		{"aws creds", `readFile('~/.aws/credentials')`, true},
		{"etc passwd", `cat /etc/passwd`, true},
		{"clean path", `fs.readFileSync('./package.json')`, false},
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
