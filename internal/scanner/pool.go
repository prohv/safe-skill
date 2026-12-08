package scanner

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"safeskill/internal/types"
)

type Job struct {
	Path    string
	RelPath string
}

type Result struct {
	Path    string
	Signals []types.Signal
	Err     error
}

type Pool struct {
	workers int
	rules   []types.Rule
}

func NewPool(workers int, rules []types.Rule) *Pool {
	if workers < 1 {
		workers = 4
	} else if workers > 64 {
		workers = 64
	}
	return &Pool{workers: workers, rules: rules}
}

func (p *Pool) Run(files []string) []Result {
	return p.RunWithRoot("", files)
}

func (p *Pool) RunWithRoot(root string, files []string) []Result {
	jobs := make(chan Job, len(files))
	results := make(chan Result, len(files))

	var wg sync.WaitGroup
	for i := 0; i < p.workers; i++ {
		wg.Add(1)
		go p.worker(jobs, results, &wg)
	}

	for _, f := range files {
		rel := f
		if root != "" {
			if r, err := filepath.Rel(root, f); err == nil {
				rel = r
			}
		}
		jobs <- Job{Path: f, RelPath: filepath.ToSlash(rel)}
	}
	close(jobs)

	wg.Wait()
	close(results)

	var out []Result
	for r := range results {
		out = append(out, r)
	}
	return out
}

func (p *Pool) worker(jobs <-chan Job, results chan<- Result, wg *sync.WaitGroup) {
	defer wg.Done()
	sniff := make([]byte, binarySniffBytes)
	for job := range jobs {
		f, err := os.Open(job.Path)
		if err != nil {
			results <- Result{Path: job.RelPath, Err: err}
			continue
		}
		n, err := io.ReadFull(f, sniff)
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			f.Close()
			results <- Result{Path: job.RelPath, Err: err}
			continue
		}
		if IsBinaryContent(sniff[:n]) {
			f.Close()
			continue
		}
		rest, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			results <- Result{Path: job.RelPath, Err: err}
			continue
		}
		content := make([]byte, n+len(rest))
		copy(content, sniff[:n])
		copy(content[n:], rest)
		signals := ScanBytes(job.RelPath, content, p.rules)
		if len(signals) > 0 {
			results <- Result{Path: job.RelPath, Signals: signals}
		}
	}
}

// CollectErrors returns the first read error encountered during a pool run, if any.
func CollectErrors(results []Result) error {
	for _, r := range results {
		if r.Err != nil {
			return fmt.Errorf("read %s: %w", r.Path, r.Err)
		}
	}
	return nil
}
