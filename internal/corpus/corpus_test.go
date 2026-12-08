package corpus

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"safeskill/internal/engine"
	"safeskill/internal/proxy"
)

type Expect struct {
	ID               string   `json:"id"`
	Category         string   `json:"category"` // "malicious" | "benign"
	MITRE            []string `json:"mitre,omitempty"`
	OWASP            []string `json:"owasp,omitempty"`
	ExpectedStatus   string   `json:"expected_status"`
	BaselineEnforced bool     `json:"baseline_enforced"`
}

func TestCorpus_DualAxisEvaluation(t *testing.T) {
	corpusRoot := filepath.Join("..", "..", "testdata", "corpus")
	entries, err := os.ReadDir(corpusRoot)
	if err != nil {
		t.Fatalf("read corpus dir: %v", err)
	}

	var malTotal, malDetected, benignTotal, benignFP int
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pkgDir := filepath.Join(corpusRoot, e.Name())
		raw, err := os.ReadFile(filepath.Join(pkgDir, "expect.json"))
		if err != nil {
			t.Fatalf("%s: read expect.json: %v", e.Name(), err)
		}
		var exp Expect
		if err := json.Unmarshal(raw, &exp); err != nil {
			t.Fatalf("%s: parse expect.json: %v", e.Name(), err)
		}

		res, err := proxy.RunScan(pkgDir, 2)
		if err != nil {
			t.Fatalf("%s: RunScan error: %v", e.Name(), err)
		}

		switch exp.Category {
		case "malicious":
			malTotal++
			if res.Status == engine.StatusBlocked {
				malDetected++
			}
		case "benign":
			benignTotal++
			if res.Status != engine.StatusSafe {
				benignFP++
			}
		default:
			t.Fatalf("%s: unknown category %q", e.Name(), exp.Category)
		}

		t.Run(exp.ID, func(t *testing.T) {
			if !exp.BaselineEnforced {
				if res.Status != exp.ExpectedStatus {
					t.Logf("[BASELINE GAP] %s: got %s (score=%d), target=%s", exp.ID, res.Status, res.Score, exp.ExpectedStatus)
				}
				return
			}
			if res.Status != exp.ExpectedStatus {
				t.Errorf("%s: status = %s (score=%d, signals=%+v), want %s",
					exp.ID, res.Status, res.Score, res.Signals, exp.ExpectedStatus)
			}
		})
	}

	if malTotal == 0 || benignTotal == 0 {
		t.Fatalf("expected both malicious (%d) and benign (%d) fixtures", malTotal, benignTotal)
	}
	recall := float64(malDetected) / float64(malTotal) * 100
	fpRate := float64(benignFP) / float64(benignTotal) * 100
	t.Logf("Corpus Metrics: Malicious Recall = %d/%d (%.1f%%), Benign FP Rate = %d/%d (%.1f%%)",
		malDetected, malTotal, recall, benignFP, benignTotal, fpRate)
	if recall < 95.0 {
		t.Errorf("malicious recall %.1f%% below 95.0%% CI gate", recall)
	}
	if fpRate > 2.0 {
		t.Errorf("benign FP rate %.1f%% exceeds 2.0%% CI gate", fpRate)
	}
}
