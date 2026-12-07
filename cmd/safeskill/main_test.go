package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewProxyServer_FailsClosedOnMalformedConfig(t *testing.T) {
	tmp := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmp); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(origWD)

	if err := os.MkdirAll(".safeskill", 0700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(".safeskill", "config.json")

	// Malformed JSON must abort proxy initialization.
	if err := os.WriteFile(cfgPath, []byte(`{"threshold":`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newProxyServer(nil); err == nil {
		t.Fatal("expected error for malformed .safeskill/config.json")
	}

	// Invalid cache TTL must abort proxy initialization.
	if err := os.WriteFile(cfgPath, []byte(`{"cache":{"enabled":true,"ttl":"bogus"}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newProxyServer(nil); err == nil {
		t.Fatal("expected error for invalid cache.ttl in .safeskill/config.json")
	}
}
