package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestLoad_ValidAndMissingAndMalformed(t *testing.T) {
	dir := t.TempDir()

	if _, err := Load(filepath.Join(dir, "missing.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing file err = %v, want os.ErrNotExist", err)
	}

	badPath := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(badPath, []byte(`{"threshold":`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badPath); err == nil {
		t.Fatal("expected error for malformed JSON")
	}

	goodPath := filepath.Join(dir, "good.json")
	if err := os.WriteFile(goodPath, []byte(`{"threshold":55,"workers":6,"cache":{"enabled":true,"ttl":"12h"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(goodPath)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if cfg.Threshold != 55 || cfg.Workers != 6 {
		t.Errorf("unexpected config values: %+v", cfg)
	}
}

func TestCacheTTL(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		ttl     string
		want    time.Duration
		wantErr bool
	}{
		{"valid 24h", true, "24h", 24 * time.Hour, false},
		{"disabled", false, "24h", 0, false},
		{"zero string", true, "0", 0, false},
		{"empty", true, "", 0, false},
		{"invalid duration", true, "not-a-duration", 0, true},
		{"negative duration", true, "-5s", 0, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg FileConfig
			cfg.Cache.Enabled = tt.enabled
			cfg.Cache.TTL = tt.ttl
			got, err := cfg.CacheTTL()
			if (err != nil) != tt.wantErr {
				t.Fatalf("CacheTTL() err = %v, wantErr=%v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("CacheTTL() = %v, want %v", got, tt.want)
			}
		})
	}
}
