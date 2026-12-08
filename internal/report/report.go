package report

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"safeskill/internal/types"
)

const (
	SchemaVersion  = "1.1"
	ToolVersion    = "0.1.0"
	RulesetVersion = "1.0"
	maxMsgRunes    = 120
)

var (
	// ErrInvalidID is returned when a report ID fails UUID v4 validation.
	ErrInvalidID = errors.New("invalid report id")
	idPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	secretRegexp = regexp.MustCompile(`(_authToken\s*=?\s*[^\s"']+|[Bb]earer\s+[A-Za-z0-9._\-]{8,}|gh[pousr]_[A-Za-z0-9]{16,}|npm_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9\-]{10,}|sk-[A-Za-z0-9]{16,})`)
)

type SkippedCounts struct {
	Symlinks   int `json:"symlinks,omitempty"`
	Oversized  int `json:"oversized,omitempty"`
	Errors     int `json:"errors,omitempty"`
	Suppressed int `json:"suppressed,omitempty"`
}

type Report struct {
	SchemaVersion  string         `json:"schema_version"`
	ToolVersion    string         `json:"tool_version"`
	RulesetVersion string         `json:"ruleset_version"`
	ID             string         `json:"report_id"`
	Timestamp      string         `json:"timestamp"`
	DurationMs     int64          `json:"duration_ms"`
	Risk           int            `json:"risk"`
	Status         string         `json:"status"`
	Signals        []types.Signal `json:"signals"`
	Summary        string         `json:"summary"`
	Skipped        *SkippedCounts `json:"skipped,omitempty"`
}

func New(signals []types.Signal, score int, status string) *Report {
	clean := sanitizeSignals(signals)
	return &Report{
		SchemaVersion:  SchemaVersion,
		ToolVersion:    ToolVersion,
		RulesetVersion: RulesetVersion,
		ID:             genID(),
		Timestamp:      time.Now().UTC().Format(time.RFC3339),
		Risk:           score,
		Status:         status,
		Signals:        clean,
		Summary:        summarize(clean),
	}
}

func sanitizeSignals(signals []types.Signal) []types.Signal {
	if len(signals) == 0 {
		return nil
	}
	out := make([]types.Signal, len(signals))
	for i, s := range signals {
		s.Message = sanitizeText(s.Message, maxMsgRunes)
		if s.Snippet != "" {
			s.Snippet = sanitizeText(s.Snippet, 80)
		}
		out[i] = s
	}
	return out
}

func sanitizeText(msg string, limit int) string {
	scrubbed := secretRegexp.ReplaceAllString(msg, "[REDACTED]")
	if utf8.RuneCountInString(scrubbed) <= limit {
		return scrubbed
	}
	runes := []rune(scrubbed)
	return string(runes[:limit-3]) + "..."
}

// ValidID reports whether id is a canonical lowercase UUID v4 string.
func ValidID(id string) bool {
	return idPattern.MatchString(id)
}

func safeReportPath(dir, id string) (string, error) {
	if !ValidID(id) {
		return "", ErrInvalidID
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	target := filepath.Join(absDir, id+".json")
	rel, err := filepath.Rel(absDir, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", ErrInvalidID
	}
	return target, nil
}

func (r *Report) JSON() (string, error) {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func Save(dir string, r *Report) error {
	if r == nil {
		return errors.New("save: nil report")
	}
	target, err := safeReportPath(dir, r.ID)
	if err != nil {
		return fmt.Errorf("save: %w", err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("save: %w", err)
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return fmt.Errorf("save: %w", err)
	}
	return os.WriteFile(target, data, 0600)
}

func Load(dir string, id string) (*Report, error) {
	target, err := safeReportPath(dir, id)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	var r Report
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("load: %w", err)
	}
	return &r, nil
}

func genID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%s-%s-%s-%s-%s",
		hex.EncodeToString(b[0:4]),
		hex.EncodeToString(b[4:6]),
		hex.EncodeToString(b[6:8]),
		hex.EncodeToString(b[8:10]),
		hex.EncodeToString(b[10:16]),
	)
}

func summarize(signals []types.Signal) string {
	if len(signals) == 0 {
		return "No threats detected"
	}
	return signals[0].Message
}
