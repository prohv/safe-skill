package scanner

import (
	"os"
	"path/filepath"
	"strings"
)

var sourceExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true,
	".ts": true, ".tsx": true,
	".json": true,
	".sh": true, ".bash": true,
	".py": true,
}

var skipDirs = map[string]bool{
	"node_modules": true,
	".git":         true,
	".safeskill":   true,
}

// IsSourceFile reports whether path has a scannable source or script extension.
func IsSourceFile(path string) bool {
	return sourceExts[strings.ToLower(filepath.Ext(path))]
}

const defaultMaxSize = 1 << 20

// WalkStats records files skipped or errored during directory traversal.
type WalkStats struct {
	SymlinksSkipped  int      `json:"symlinks_skipped,omitempty"`
	OversizedSkipped int      `json:"oversized_skipped,omitempty"`
	ErrorCount       int      `json:"error_count,omitempty"`
	Oversized        []string `json:"-"`
}

func Walk(root string) ([]string, error) {
	return WalkWithLimit(root, defaultMaxSize)
}

func WalkWithLimit(root string, maxSize int64) ([]string, error) {
	files, _, err := WalkDetailed(root, maxSize)
	return files, err
}

func WalkDetailed(root string, maxSize int64) ([]string, WalkStats, error) {
	var files []string
	var stats WalkStats
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			stats.ErrorCount++
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			stats.SymlinksSkipped++
			return nil
		}
		if d.IsDir() && skipDirs[d.Name()] {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		if !IsSourceFile(path) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			stats.ErrorCount++
			return err
		}
		if info.Size() > maxSize {
			stats.OversizedSkipped++
			stats.Oversized = append(stats.Oversized, path)
			return nil
		}
		files = append(files, path)
		return nil
	})
	return files, stats, err
}
