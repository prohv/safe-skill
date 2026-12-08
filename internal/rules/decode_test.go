package rules

import (
	"bytes"
	"testing"
)

func TestDecodeAndNormalize(t *testing.T) {
	t.Run("hex and unicode escapes", func(t *testing.T) {
		chunks := DecodeAndNormalize([]byte(`globalThis['\x65\x76\x61\x6c']('x')`))
		if len(chunks) == 0 || !bytes.Contains(chunks[0].Data, []byte(`'eval'`)) {
			t.Fatalf("expected decoded 'eval', got %+v", chunks)
		}
		chunks2 := DecodeAndNormalize([]byte(`globalThis['\u0065\u0076\u0061\u006c']`))
		if len(chunks2) == 0 || !bytes.Contains(chunks2[0].Data, []byte(`'eval'`)) {
			t.Fatalf("expected decoded unicode 'eval', got %+v", chunks2)
		}
	})

	t.Run("fromCharCode", func(t *testing.T) {
		chunks := DecodeAndNormalize([]byte(`String.fromCharCode(101,118,97,108)`))
		if len(chunks) == 0 || !bytes.Contains(chunks[0].Data, []byte(`'eval'`)) {
			t.Fatalf("expected decoded fromCharCode, got %+v", chunks)
		}
	})

	t.Run("string concat and array join", func(t *testing.T) {
		chunks := DecodeAndNormalize([]byte(`globalThis['ev' + 'al']; ['e','x','e','c'].join('')`))
		if len(chunks) == 0 {
			t.Fatal("expected decoded chunks")
		}
		joined := chunks[0].Data
		if !bytes.Contains(joined, []byte(`'eval'`)) || !bytes.Contains(joined, []byte(`'exec'`)) {
			t.Fatalf("expected folded eval and exec, got %q", string(joined))
		}
	})

	t.Run("atob and Buffer.from base64", func(t *testing.T) {
		chunks := DecodeAndNormalize([]byte(`atob('ZmV0Y2goImh0dHBzOi8vZXZpbC5leGFtcGxlIik=')`))
		var found bool
		for _, c := range chunks {
			if bytes.Contains(c.Data, []byte("fetch(")) {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected decoded fetch() call, got %+v", chunks)
		}
	})
}
