package proxy

import (
	"time"

	"safeskill/internal/engine"
	"safeskill/internal/report"
	"safeskill/internal/rules"
	"safeskill/internal/scanner"
	"safeskill/internal/types"
)

type ScanResult struct {
	Signals   []types.Signal
	Score     int
	Status    string
	Report    *report.Report
	WalkStats scanner.WalkStats
}

func RunScan(dir string, workers int) (*ScanResult, error) {
	start := time.Now()
	files, stats, err := scanner.WalkDetailed(dir, 1<<20)
	if err != nil {
		return nil, err
	}

	pool := scanner.NewPool(workers, rules.BuiltinRules())
	results := pool.RunWithRoot(dir, files)
	if err := scanner.CollectErrors(results); err != nil {
		return nil, err
	}
	signals, score := scanner.Aggregate(results)
	score = engine.ApplyBoosts(signals, score)
	status := engine.Classify(score)
	r := report.New(signals, score, status)
	r.DurationMs = time.Since(start).Milliseconds()
	if stats.SymlinksSkipped > 0 || stats.OversizedSkipped > 0 || stats.ErrorCount > 0 {
		r.Skipped = &report.SkippedCounts{
			Symlinks:  stats.SymlinksSkipped,
			Oversized: stats.OversizedSkipped,
			Errors:    stats.ErrorCount,
		}
	}

	return &ScanResult{
		Signals:   signals,
		Score:     score,
		Status:    status,
		Report:    r,
		WalkStats: stats,
	}, nil
}
