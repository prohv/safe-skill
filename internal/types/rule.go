package types

type SignalKind string

const (
	KindCapability SignalKind = "capability"
	KindThreat     SignalKind = "threat"
	KindHygiene    SignalKind = "hygiene"
)

const (
	ConfidenceLow    = 0.3
	ConfidenceMedium = 0.6
	ConfidenceHigh   = 0.9
)

// Match represents a single rule match location inside a scanned file.
type Match struct {
	Offset      int
	Length      int
	Message     string
	Kind        SignalKind
	Confidence  float64
	DecodedFrom string
}

type Rule interface {
	ID() string
	Name() string
	CWE() string
	Kind() SignalKind
	Confidence() float64
	Severity() int
	Check(content []byte) (bool, string)
	FindMatches(content []byte) []Match
}

const (
	SeverityLow      = 10
	SeverityMedium   = 30
	SeverityHigh     = 50
	SeverityCritical = 80
)
