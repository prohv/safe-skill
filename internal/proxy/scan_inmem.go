package proxy

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"time"

	"safeskill/internal/engine"
	"safeskill/internal/report"
	"safeskill/internal/rules"
	"safeskill/internal/scanner"
	"safeskill/internal/types"
)

type ExtractedFile struct {
	Name    string
	Content []byte
}

func clampWorkers(workers int) int {
	if workers <= 0 {
		return 4
	}
	if workers > 64 {
		return 64
	}
	return workers
}

func ScanTarballInMemory(body []byte, workers int) (*ScanResult, error) {
	start := time.Now()
	workers = clampWorkers(workers)
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var files []ExtractedFile
	var totalRead int64
	var skipped report.SkippedCounts

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}

		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			skipped.Symlinks++
			continue
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}

		// Guard against zip-slip style traversal or excessive path depth inside archive metadata.
		clean := filepath.Clean(hdr.Name)
		if !isSubPath(".", filepath.Join(".", clean)) || relDepth(".", filepath.Join(".", clean)) > maxExtractDepth {
			continue
		}

		// Only buffer scannable source files in memory.
		if !scanner.IsSourceFile(clean) {
			continue
		}

		if hdr.Size < 0 || hdr.Size > maxExtractSize {
			skipped.Oversized++
			continue
		}
		if totalRead+hdr.Size > maxTotalExtract {
			return nil, fmt.Errorf("tarball extracted size exceeds %d byte limit", maxTotalExtract)
		}

		content, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil {
			return nil, fmt.Errorf("read entry %s: %w", clean, err)
		}
		if int64(len(content)) > hdr.Size {
			return nil, fmt.Errorf("entry %s exceeds declared size %d", clean, hdr.Size)
		}

		files = append(files, ExtractedFile{Name: clean, Content: content})
		totalRead += int64(len(content))
	}

	results := scanFilesInParallel(files, workers, rules.BuiltinRules())

	signals, score := scanner.Aggregate(results)
	score = engine.ApplyBoosts(signals, score)
	status := engine.Classify(score)
	r := report.New(signals, score, status)
	r.DurationMs = time.Since(start).Milliseconds()
	if skipped.Symlinks > 0 || skipped.Oversized > 0 {
		r.Skipped = &skipped
	}

	return &ScanResult{
		Signals: signals,
		Score:   score,
		Status:  status,
		Report:  r,
	}, nil
}

func scanFilesInParallel(files []ExtractedFile, workers int, rules []types.Rule) []scanner.Result {
	jobs := make(chan ExtractedFile, len(files))
	results := make(chan scanner.Result, len(files))

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				var signals []types.Signal
				for _, rule := range rules {
					if matched, msg := rule.Check(f.Content); matched {
						signals = append(signals, types.Signal{
							RuleID:     rule.ID(),
							Rule:       rule.Name(),
							Kind:       rule.Kind(),
							CWE:        rule.CWE(),
							Message:    msg,
							Severity:   rule.Severity(),
							Confidence: rule.Confidence(),
						})
					}
				}
				if len(signals) > 0 {
					results <- scanner.Result{Path: f.Name, Signals: signals}
				}
			}
		}()
	}

	for _, f := range files {
		jobs <- f
	}
	close(jobs)

	wg.Wait()
	close(results)

	var out []scanner.Result
	for r := range results {
		out = append(out, r)
	}
	return out
}
