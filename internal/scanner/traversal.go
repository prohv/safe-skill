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
	".sh":   true, ".bash": true, ".ps1": true,
	".py":  true,
	".yml": true, ".yaml": true,
}

var sourceBasenames = map[string]bool{
	"dockerfile": true,
	"makefile":   true,
}

var skipDirs = map[string]bool{
	"node_modules": true,
	".git":         true,
	".safeskill":   true,
}

// IsSourceFile reports whether path has a scannable source, script, or CI/build file name.
func IsSourceFile(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if sourceExts[ext] {
		return true
	}
	return sourceBasenames[strings.ToLower(filepath.Base(path))]
}

// HasExecutableShebang reports whether data begins with a script shebang (#!).
func HasExecutableShebang(head []byte) bool {
	if len(head) < 4 || head[0] != '#' || head[1] != '!' {
		return false
	}
	line := string(head)
	if idx := strings.IndexByte(line, '\n'); idx != -1 {
		line = line[:idx]
	}
	lower := strings.ToLower(line)
	for _, interp := range []string{"sh", "bash", "python", "node", "env", "pwsh"} {
		if strings.Contains(lower, interp) {
			return true
		}
	}
	return false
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
			if filepath.Ext(path) != "" || !hasShebangFile(path) {
				return nil
			}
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

func hasShebangFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, 128)
	n, _ := f.Read(buf)
	return HasExecutableShebang(buf[:n])
}
