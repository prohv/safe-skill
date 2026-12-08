package types

type Signal struct {
	RuleID      string     `json:"rule_id,omitempty"`
	Rule        string     `json:"rule"`
	Kind        SignalKind `json:"kind,omitempty"`
	CWE         string     `json:"cwe,omitempty"`
	Message     string     `json:"message"`
	Severity    int        `json:"severity"`
	Confidence  float64    `json:"confidence,omitempty"`
	File        string     `json:"file,omitempty"`
	Line        int        `json:"line,omitempty"`
	Col         int        `json:"col,omitempty"`
	Snippet     string     `json:"snippet,omitempty"`
	Count       int        `json:"count,omitempty"`
	DecodedFrom string     `json:"decoded_from,omitempty"`
}
