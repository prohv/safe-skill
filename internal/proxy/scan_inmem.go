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
	return ScanTarballInMemoryWithWeights(body, workers, nil)
}

func ScanTarballInMemoryWithWeights(body []byte, workers int, ruleWeights map[string]int) (*ScanResult, error) {
	start := time.Now()
	workers = clampWorkers(workers)
	gz, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var files []ExtractedFile
	var extraResults []scanner.Result
	var totalRead int64
	var skipped report.SkippedCounts
	builtin := rules.BuiltinRules()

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

		// Only buffer scannable source files (or extensionless shebang scripts) in memory.
		isShebangCandidate := filepath.Ext(clean) == "" && !scanner.IsSourceFile(clean)
		if !scanner.IsSourceFile(clean) && !isShebangCandidate {
			continue
		}

		if hdr.Size < 0 {
			continue
		}
		if totalRead+hdr.Size > maxTotalExtract {
			return nil, fmt.Errorf("tarball extracted size exceeds %d byte limit", maxTotalExtract)
		}
		if hdr.Size > maxExtractSize {
			skipped.Oversized++
			head, tail, err := readTarHeadTail(tr, hdr.Size)
			if err != nil {
				return nil, fmt.Errorf("read oversized entry %s: %w", clean, err)
			}
			totalRead += hdr.Size
			if sigs := scanner.ScanOversizedBytes(clean, head, tail, hdr.Size, builtin); len(sigs) > 0 {
				extraResults = append(extraResults, scanner.Result{Path: filepath.ToSlash(clean), Signals: sigs})
			}
			continue
		}

		content, err := io.ReadAll(io.LimitReader(tr, hdr.Size+1))
		if err != nil {
			return nil, fmt.Errorf("read entry %s: %w", clean, err)
		}
		if int64(len(content)) > hdr.Size {
			return nil, fmt.Errorf("entry %s exceeds declared size %d", clean, hdr.Size)
		}
		if isShebangCandidate && !scanner.HasExecutableShebang(content) {
			continue
		}

		files = append(files, ExtractedFile{Name: clean, Content: content})
		totalRead += int64(len(content))
	}

	results := scanFilesInParallel(files, workers, builtin)
	results = append(results, extraResults...)

	signals, _ := scanner.Aggregate(results)
	score := engine.Score(signals, ruleWeights)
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
				signals := scanner.ScanBytes(f.Name, f.Content, rules)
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

func readTarHeadTail(r io.Reader, size int64) (head, tail []byte, err error) {
	const chunk = 256 << 10
	headBuf := make([]byte, chunk)
	n, err := io.ReadFull(io.LimitReader(r, size), headBuf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, nil, err
	}
	head = headBuf[:n]
	remaining := size - int64(n)
	if remaining <= 0 {
		return head, nil, nil
	}
	if scanner.IsBinaryContent(head) {
		if _, err := io.CopyN(io.Discard, r, remaining); err != nil {
			return head, nil, err
		}
		return head, nil, nil
	}
	if remaining <= chunk {
		tailBuf := make([]byte, remaining)
		tn, err := io.ReadFull(r, tailBuf)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return head, nil, err
		}
		return head, tailBuf[:tn], nil
	}
	if _, err := io.CopyN(io.Discard, r, remaining-chunk); err != nil {
		return head, nil, err
	}
	tailBuf := make([]byte, chunk)
	tn, err := io.ReadFull(r, tailBuf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return head, nil, err
	}
	return head, tailBuf[:tn], nil
}
