package rules

import "testing"

func FuzzDecodeAndObfuscation(f *testing.F) {
	f.Add([]byte(`globalThis['\x65\x76\x61\x6c']('x')`))
	f.Add([]byte(`String.fromCharCode(101,118,97,108)`))
	f.Add([]byte(`atob('ZmV0Y2goImh0dHBzOi8vZXZpbC5leGFtcGxlIik=')`))
	f.Add([]byte(`'a'+'b'+'c'`))
	f.Add([]byte("\xff\xfe\x00\x01"))

	r := ObfuscationRule{}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 128<<10 {
			return
		}
		chunks := DecodeAndNormalize(data)
		if len(chunks) > maxDecodeChunks {
			t.Fatalf("chunks exceeded maxDecodeChunks: %d", len(chunks))
		}
		var total int
		for _, c := range chunks {
			total += len(c.Data)
			_ = HasObfuscatedEvalSink(c.Data)
		}
		if total > maxDecodedBytes {
			t.Fatalf("decoded bytes exceeded maxDecodedBytes: %d", total)
		}
		_ = r.FindMatches(data)
	})
}
