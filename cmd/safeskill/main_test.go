package main

import (
	"os"
	"path/filepath"
	"testing"

	"safeskill/internal/config"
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

func TestExecuteScan_AppliesConfigAndAllowlist(t *testing.T) {
	pkg := t.TempDir()
	os.WriteFile(filepath.Join(pkg, "evil.js"), []byte("eval('x');\n"), 0644)

	allowRaw := []byte(`{"suppressions":[{"rule_id":"SS-EVAL-001","path":"evil.js","reason":"test fixture"}]}`)
	allowPath := filepath.Join(t.TempDir(), "allow.json")
	os.WriteFile(allowPath, allowRaw, 0600)

	// Without suppression: WARNING (50).
	r1, _, err := executeScan(pkg, 2, nil, nil)
	if err != nil {
		t.Fatalf("executeScan error: %v", err)
	}
	if r1.Status != "WARNING" || r1.Risk != 50 {
		t.Errorf("without allowlist: got %s (%d), want WARNING (50)", r1.Status, r1.Risk)
	}

	// Verify config threshold override (40 -> BLOCKED).
	cfg := &config.FileConfig{Threshold: 40}
	r2, _, err := executeScan(pkg, 2, cfg, nil)
	if err != nil {
		t.Fatalf("executeScan error: %v", err)
	}
	if r2.Status != "BLOCKED" {
		t.Errorf("with threshold=40: got %s, want BLOCKED", r2.Status)
	}

	// Verify allowlist suppresses SS-EVAL-001 -> SAFE (0).
	allow, err := config.LoadAllow(allowPath)
	if err != nil {
		t.Fatal(err)
	}
	r3, _, err := executeScan(pkg, 2, nil, allow)
	if err != nil {
		t.Fatalf("executeScan error: %v", err)
	}
	if r3.Status != "SAFE" || r3.Risk != 0 || r3.Skipped == nil || r3.Skipped.Suppressed != 1 {
		t.Errorf("with allowlist: got %+v, want SAFE with Suppressed=1", r3)
	}
}
