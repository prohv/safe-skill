package scanner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"safeskill/internal/types"
)

const (
	binarySniffBytes   = 8 << 10   // 8 KB
	oversizedChunkSize = 256 << 10 // 256 KB head + 256 KB tail
)

// IsBinaryContent reports whether the buffer contains a NUL byte within the sniff window.
func IsBinaryContent(buf []byte) bool {
	if len(buf) > binarySniffBytes {
		buf = buf[:binarySniffBytes]
	}
	return bytes.IndexByte(buf, 0) != -1
}

// ReadHeadTailFile reads up to 256 KB from the start and 256 KB from the end of path
// without loading an entire oversized file into memory.
func ReadHeadTailFile(path string) (head, tail []byte, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, 0, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, nil, 0, err
	}
	size = info.Size()

	headBuf := make([]byte, oversizedChunkSize)
	n, err := io.ReadFull(f, headBuf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, nil, size, err
	}
	head = headBuf[:n]
	if IsBinaryContent(head) || size <= int64(n) {
		return head, nil, size, nil
	}

	tailStart := size - oversizedChunkSize
	if tailStart < int64(n) {
		tailStart = int64(n)
	}
	tailLen := size - tailStart
	if tailLen <= 0 {
		return head, nil, size, nil
	}
	if _, err := f.Seek(tailStart, io.SeekStart); err != nil {
		return head, nil, size, err
	}
	tailBuf := make([]byte, tailLen)
	tn, err := io.ReadFull(f, tailBuf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return head, nil, size, err
	}
	return head, tailBuf[:tn], size, nil
}

// ScanOversizedBytes emits an explicit OversizedFile hygiene signal and scans the
// bounded head+tail slices so padded payloads past the 1 MB cap cannot evade detection.
func ScanOversizedBytes(relPath string, head, tail []byte, size int64, ruleList []types.Rule) []types.Signal {
	normPath := filepath.ToSlash(relPath)
	signals := []types.Signal{{
		RuleID:     "SS-HYG-001",
		Rule:       "OversizedFile",
		Kind:       types.KindHygiene,
		CWE:        "CWE-400",
		Message:    fmt.Sprintf("source file (%d bytes) exceeds scan limit; head+tail scanned", size),
		Severity:   15,
		Confidence: types.ConfidenceHigh,
		File:       normPath,
		Line:       1,
		Col:        1,
		Count:      1,
	}}

	if IsBinaryContent(head) {
		return signals
	}
	combined := make([]byte, 0, len(head)+1+len(tail))
	combined = append(combined, head...)
	if len(tail) > 0 {
		combined = append(combined, '\n')
		combined = append(combined, tail...)
	}
	return append(signals, ScanBytes(normPath, combined, ruleList)...)
}
